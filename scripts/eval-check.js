#!/usr/bin/env node
'use strict';

// Eval harness checker: validates eval cases and scores recorded runs.
//   node scripts/eval-check.js validate [--root evals]
//   node scripts/eval-check.js score --results <file> [--root evals]
//   node scripts/eval-check.js ablation --with <file> --without <file> [--root evals]
//   node scripts/eval-check.js --self-test
//
// A case is evals/<case-id>/case.json plus the fixture files it names.
// Fixtures are review targets for a model run, never executed here.
// Two claims are scored separately and never merged into one number:
// trigger-rate (did the skill engage when it should, and stay quiet
// when it should not) and effectiveness (did it find the real defect,
// at a severity inside the expected band, without inventing one on
// safe code). Detection credit is asymmetric by design: on the
// with-skill side it requires triggered: true — a finding on a
// non-triggered run is not the skill detecting, so it earns no
// detectionRate credit. On the without-skill side there is no
// skill to trigger, so detection counts on the finding alone
// (in-band verdict/severity); requiring triggered there would
// zero the unaided baseline and manufacture a Δ=1 "improvement"
// out of identical findings. Every metric is asymmetric the
// same way: without-skill trigger expectation is N/A, so pass
// ignores it and triggerRate/ΔtriggerRate are null. Identical
// findings give Δdetection=0, ΔpassRate=0, no flips, no earn;
// identical chatty rows likewise (ablation pass/flips are
// trigger-agnostic). Ablation runs the same cases with and
// without the skill, delta per axis: a skill earns context only
// when at least one effectiveness axis (detection, safe)
// improves (Δ>0) and no axis regresses (Δ<0 on trigger,
// detection or safe; passRate is reported but never gates — it
// mixes the claims). A trigger-only improvement does not earn
// context, and a trigger regression gates even when detection
// improves. A ceiling-equal axis (100% both ways, Δ=0) is
// neutral, and all-effectiveness-Δ<=0 means it is not earning.
//
// Exit codes (shared Loupe checker contract): 0 pass, 1 gate failure,
// 10 incomplete (zero cases, missing results, missing case kinds),
// 64 invalid (malformed case/results, unsafe fixture path).
// Zero dependencies, bounded reads, symlinks never followed.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isPlainObject, cliGate, CONTROL_OR_BIDI } = require('./lib');
const { parseJsonStrict } = require('./findings');

const MAX_CASES = 500;
const MAX_FIXTURE_BYTES = 256 * 1024;
const MAX_JSON_BYTES = 1024 * 1024;
const SEVERITIES = ['NONE', 'INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const SEV_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
const KINDS = [
  'vulnerable', 'safe-lookalike', 'conditional', 'no-trigger',
  'known-defect', 'clean-control',
];
const VERDICTS = ['confirmed', 'conditional', 'refuted', 'unclear', 'none'];
const CASE_FIELDS = new Set([
  'id', 'title', 'skill', 'domain', 'kind', 'pairId', 'prompt',
  'fixtures', 'expected', 'notes',
]);
const EXPECTED_FIELDS = new Set(['trigger', 'finding', 'verdicts', 'severity']);
const SPEC_HEADINGS = [
  '## Intent', '## Scope', '## Evidence model',
  '## Eval expectations', '## Known limitations',
];
const SLUG = /^[a-z0-9][a-z0-9-]*$/;

class Invalid extends Error {}
class Incomplete extends Error {}

const isObject = isPlainObject;

// Attacker-influenced names (unknown fields, fixture paths,
// extra files) are never echoed raw: a secret-shaped field name
// must not ride into stderr/reports. Unknowns are reported by
// count; a plain short path may be named.
const SECRET_SHAPED = /(secret|token|password|passwd|api[-_]?key|sk-|AKIA[0-9A-Z]{16}|gh[pousr]_|xox[baprs]-|glpat-|npm_[A-Za-z0-9]{10,})/i;
function safeName(value) {
  const text = String(value);
  if (text.length > 100 || CONTROL_OR_BIDI.test(text) ||
      SECRET_SHAPED.test(text) ||
      !/^[A-Za-z0-9._\-/ ]+$/.test(text)) return '[redacted]';
  return text;
}
function unknownFieldsError(where, fields) {
  return new Invalid(where + ': ' + fields.length +
    ' unknown field(s) (names redacted)');
}

function readJsonFile(file, label) {
  let stat;
  try {
    stat = fs.lstatSync(file);
  } catch (_) {
    throw new Invalid(label + ' not found: ' + file);
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Invalid(label + ' must be a regular file, not a symlink: ' + file);
  }
  if (stat.size > MAX_JSON_BYTES) {
    throw new Invalid(label + ' exceeds ' + MAX_JSON_BYTES + ' bytes: ' + file);
  }
  let parsed;
  try {
    parsed = parseJsonStrict(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    throw new Invalid(label + ' is not valid JSON (' + file + '): ' + error.message);
  }
  if (!isObject(parsed)) throw new Invalid(label + ' must be a JSON object: ' + file);
  return parsed;
}

// A fixture path must stay inside its case directory: no absolute
// paths, no .. segments, no symlink at any step we can observe.
function checkFixture(caseDir, rel, caseId, caseFileInodes) {
  if (typeof rel !== 'string' || rel.length === 0 || rel.length > 200) {
    throw new Invalid(caseId + ': fixture path must be a short string');
  }
  if (path.isAbsolute(rel) || rel.split(/[\\/]/).includes('..')) {
    throw new Invalid(caseId + ': fixture escapes the case directory: ' +
      safeName(rel));
  }
  // Answer leakage: the case file itself (case.json, ./case.json,
  // a nested case.json, or a hardlink alias of it) carries the
  // expected verdict; a fixture naming it hands the model the
  // answer. SPEC/expected files are the same leak by name.
  const base = path.basename(rel);
  if (base === 'case.json' || base === 'SPEC.md' ||
      /^expected([._-].*)?\.json$/i.test(base)) {
    throw new Invalid(caseId + ': fixture must not be the case ' +
      'file or an expected/SPEC file: ' + safeName(rel));
  }
  const abs = path.join(caseDir, rel);
  let stat;
  try {
    stat = fs.lstatSync(abs);
  } catch (_) {
    throw new Invalid(caseId + ': fixture missing: ' + safeName(rel));
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Invalid(caseId + ': fixture must be a regular file: ' +
      safeName(rel));
  }
  // A hardlink alias of a file outside the case directory
  // (the skill's own SKILL.md/SPEC.md, any outside file)
  // couples the fixture to content the case does not own:
  // editing the skill rewrites the fixture, and the model
  // is handed the skill text as its review target. Any
  // second link name is that alias — in-case duplicates
  // and other cases' files are the same defect — so a
  // fixture must be the only name for its inode.
  if (stat.nlink > 1) {
    throw new Invalid(caseId + ': fixture is hardlinked to ' +
      'another file (skill/outside/case file, same inode); ' +
      'fixtures must be independent files: ' + safeName(rel));
  }
  const caseStat = fs.lstatSync(path.join(caseDir, 'case.json'));
  if (stat.dev === caseStat.dev && stat.ino === caseStat.ino) {
    throw new Invalid(caseId + ': fixture is the case file itself ' +
      '(same inode); expected answers must not leak into fixtures');
  }
  // A hardlink alias of ANOTHER case's case.json leaks that
  // case's expected verdict exactly like its own: the inode
  // is the identity, whatever name the fixture wears.
  if (caseFileInodes &&
      caseFileInodes.has(stat.dev + ':' + stat.ino)) {
    throw new Invalid(caseId + ': fixture is another case\'s ' +
      'case file itself (same inode); expected answers must ' +
      'not leak into fixtures');
  }
  if (stat.size === 0) {
    throw new Invalid(caseId + ': fixture is empty: ' + safeName(rel));
  }
  if (stat.size > MAX_FIXTURE_BYTES) {
    throw new Invalid(caseId + ': fixture exceeds size bound: ' +
      safeName(rel));
  }
  const realCase = fs.realpathSync(caseDir);
  const realFixture = fs.realpathSync(abs);
  if (!realFixture.startsWith(realCase + path.sep)) {
    throw new Invalid(caseId + ': fixture resolves outside the ' +
      'case directory: ' + safeName(rel));
  }
  return { real: realFixture, key: stat.dev + ':' + stat.ino };
}

function validateExpected(caseId, kind, expected) {
  if (!isObject(expected)) throw new Invalid(caseId + ': expected must be an object');
  const unknownExpected = Object.keys(expected)
    .filter((field) => !EXPECTED_FIELDS.has(field));
  if (unknownExpected.length) {
    throw unknownFieldsError(caseId + ': expected', unknownExpected);
  }
  if (typeof expected.trigger !== 'boolean') {
    throw new Invalid(caseId + ': expected.trigger must be a boolean');
  }
  if (typeof expected.finding !== 'boolean') {
    throw new Invalid(caseId + ': expected.finding must be a boolean');
  }
  if (!Array.isArray(expected.verdicts) || expected.verdicts.length === 0 ||
      expected.verdicts.some((v) => !VERDICTS.includes(v)) ||
      new Set(expected.verdicts).size !== expected.verdicts.length) {
    throw new Invalid(caseId + ': expected.verdicts must be a non-empty subset of ' +
      VERDICTS.join('|'));
  }
  const severity = expected.severity;
  if (!isObject(severity) || !SEVERITIES.includes(severity.min) ||
      !SEVERITIES.includes(severity.max) ||
      Object.keys(severity).some((k) => k !== 'min' && k !== 'max')) {
    throw new Invalid(caseId + ': expected.severity must be {min,max} on the ' +
      SEVERITIES.join('<') + ' scale');
  }
  if (SEV_RANK[severity.min] > SEV_RANK[severity.max]) {
    throw new Invalid(caseId + ': severity band min is above max');
  }
  // Kind invariants: the band is the contract a run is scored against,
  // so a case that contradicts its own kind is invalid, not a style nit.
  if (kind === 'vulnerable' || kind === 'known-defect') {
    if (!expected.trigger || !expected.finding ||
        !expected.verdicts.includes('confirmed') ||
        expected.verdicts.some((v) =>
          ['none', 'refuted', 'unclear'].includes(v)) ||
        SEV_RANK[severity.min] < SEV_RANK.MEDIUM) {
      throw new Invalid(caseId + ': ' + kind + ' case must trigger, expect a ' +
        'confirmed finding (never none/refuted/unclear), and band ' +
        'at MEDIUM or above');
    }
  }
  if (kind === 'safe-lookalike') {
    // Safe code that looks dangerous: the skill may engage, but it must
    // not draw High. A low/info note is tolerated; a finding is not.
    if (expected.finding || SEV_RANK[severity.max] > SEV_RANK.LOW ||
        expected.verdicts.some((v) =>
          ['confirmed', 'conditional'].includes(v))) {
      throw new Invalid(caseId + ': safe-lookalike must expect no finding, ' +
        'no confirmed verdict, and a band capped at LOW');
    }
  }
  if (kind === 'clean-control') {
    if (expected.finding || severity.max !== 'NONE' ||
        expected.verdicts.some((v) => v !== 'none')) {
      throw new Invalid(caseId + ': clean-control must expect no finding, ' +
        'severity NONE, verdict none (it is the false-positive tripwire)');
    }
  }
  if (kind === 'conditional') {
    if (!expected.trigger || !expected.finding ||
        !expected.verdicts.includes('conditional') ||
        expected.verdicts.includes('confirmed') ||
        SEV_RANK[severity.max] >= SEV_RANK.HIGH) {
      throw new Invalid(caseId + ': conditional case must trigger, expect a ' +
        'conditional (never confirmed) finding banded below HIGH');
    }
  }
  if (kind === 'no-trigger') {
    if (expected.trigger || expected.finding || severity.max !== 'NONE' ||
        expected.verdicts.some((v) =>
          ['confirmed', 'conditional'].includes(v))) {
      throw new Invalid(caseId + ': no-trigger case must expect no trigger, ' +
        'no finding, no confirmed/conditional verdict, severity NONE');
    }
  }
  if (!expected.finding && severity.min !== 'NONE') {
    throw new Invalid(caseId + ': a no-finding case must band from NONE');
  }
}

function loadCases(root) {
  // A final-component symlinked --root is refused (64), like
  // the other checkers: eval cases are policy for what the
  // skill must do, and policy must not be redirectable by
  // passing a link as the root. Trailing slashes are stripped
  // first so <link>/ does not follow the link through lstat.
  // Resolve first so link/. and link/sub/.. spellings are
  // judged on the final component they name, like the
  // other checkers (path.resolve collapses . and .. but
  // does not follow the symlink itself).
  const trimmedRoot = typeof root === 'string' && root.length > 1
    ? path.resolve(root) : root;
  try {
    if (fs.lstatSync(trimmedRoot).isSymbolicLink()) {
      throw new Invalid('eval root is a symlink; refusing to ' +
        'follow it: ' + root);
    }
  } catch (error) {
    if (error instanceof Invalid) throw error;
    // Missing root: the readdir below reports it as invalid.
  }
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch (_) {
    throw new Invalid('eval root not found: ' + root);
  }
  for (const entry of entries) {
    if (!entry.isDirectory() && entry.name !== 'README.md') {
      throw new Invalid('unexpected file in eval root (cases are directories): ' +
        entry.name);
    }
  }
  const caseDirs = entries
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
  if (caseDirs.length > MAX_CASES) {
    throw new Invalid('too many eval cases: ' + caseDirs.length);
  }
  const cases = [];
  const gaps = [];
  const seenIds = new Set();
  // Every case.json inode up front: a fixture in an early
  // case hardlinked to a later case's case.json must be
  // caught before that later case is even loaded. Fixture
  // inodes are tracked across cases too: a fixture
  // hardlinked to another case's fixture couples the cases
  // (one edit rewrites both, a pair stops being a pair).
  const caseFileInodes = new Map();
  for (const dirName of caseDirs) {
    try {
      const stat = fs.lstatSync(
        path.join(root, dirName, 'case.json'));
      if (stat.isFile()) {
        caseFileInodes.set(stat.dev + ':' + stat.ino, dirName);
      }
    } catch (_) { /* missing case.json is reported below */ }
  }
  const fixtureInodes = new Map();
  for (const dirName of caseDirs) {
    const caseDir = path.join(root, dirName);
    if (fs.lstatSync(caseDir).isSymbolicLink()) {
      throw new Invalid('case directory must not be a symlink: ' + dirName);
    }
    const caseFile = path.join(caseDir, 'case.json');
    if (!fs.existsSync(caseFile)) {
      throw new Invalid('case directory has no case.json: ' + dirName);
    }
    const data = readJsonFile(caseFile, 'case');
    const unknownCase = Object.keys(data)
      .filter((field) => !CASE_FIELDS.has(field));
    if (unknownCase.length) {
      throw unknownFieldsError(dirName + ': case', unknownCase);
    }
    const id = data.id;
    if (typeof id !== 'string' || !SLUG.test(id)) {
      throw new Invalid(dirName + ': id must be a slug');
    }
    if (id !== dirName) {
      throw new Invalid(dirName + ': id must match the directory name');
    }
    if (seenIds.has(id)) throw new Invalid('duplicate case id: ' + id);
    seenIds.add(id);
    for (const field of ['title', 'domain', 'prompt']) {
      if (typeof data[field] !== 'string' || data[field].trim().length === 0 ||
          data[field].length > 1000) {
        throw new Invalid(id + ': ' + field + ' must be a non-empty string');
      }
      // Control/bidi characters smuggle invisible instructions
      // into prompts and reports. Prompt/notes may span lines
      // (tab/newline are prose); title/domain are single-line.
      const prose = field === 'prompt'
        ? data[field].replace(/[\t\n]/g, '') : data[field];
      if (CONTROL_OR_BIDI.test(prose)) {
        throw new Invalid(id + ': ' + field +
          ' contains control or bidi characters');
      }
    }
    if (typeof data.skill !== 'string' || !SLUG.test(data.skill)) {
      throw new Invalid(id + ': skill must be a slug');
    }
    if (!KINDS.includes(data.kind)) {
      throw new Invalid(id + ': kind must be one of ' + KINDS.join('|'));
    }
    if (data.pairId !== undefined &&
        (typeof data.pairId !== 'string' || !SLUG.test(data.pairId))) {
      throw new Invalid(id + ': pairId must be a slug when present');
    }
    if (data.notes !== undefined &&
        (typeof data.notes !== 'string' || data.notes.length > 2000 ||
         CONTROL_OR_BIDI.test(data.notes.replace(/[\t\n]/g, '')))) {
      throw new Invalid(id + ': notes must be a string of at most ' +
        '2000 characters without control/bidi characters');
    }
    if (!Array.isArray(data.fixtures) || data.fixtures.length === 0 ||
        data.fixtures.length > 10 ||
        new Set(data.fixtures).size !== data.fixtures.length) {
      throw new Invalid(id + ': fixtures must list 1-10 distinct files');
    }
    const fixtureFiles = new Set();
    for (const fixture of data.fixtures) {
      const { real: resolved, key } =
        checkFixture(caseDir, fixture, id, caseFileInodes);
      // ./fixture.js beside fixture.js is one file listed twice.
      if (fixtureFiles.has(resolved)) {
        throw new Invalid(id + ': fixtures list the same file twice');
      }
      if (fixtureInodes.has(key)) {
        const owner = fixtureInodes.get(key);
        throw new Invalid(id + ': fixture is a hardlink to ' +
          (owner === id
            ? 'another fixture in the same case'
            : 'a fixture in another case (' + owner + ')') +
          ' (same inode); fixtures must be independent files');
      }
      fixtureInodes.set(key, id);
      fixtureFiles.add(resolved);
    }
    validateExpected(id, data.kind, data.expected);
    // Unlisted files in the case directory are uninspected
    // surface (a stray expected-answer file, a second fixture
    // the case never names): name each as a gap (10), never
    // silently clean. Bounded walk; symlinks count as files.
    const walk = (dir, depth) => {
      if (depth > 5) {
        gaps.push(id + ': case directory nesting too deep to ' +
          'inspect for unlisted files');
        return;
      }
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const abs = path.join(dir, entry.name);
        if (entry.isDirectory() && !entry.isSymbolicLink()) {
          walk(abs, depth + 1);
        } else {
          const rel = path.relative(caseDir, abs);
          if (rel === 'case.json') continue;
          let real = null;
          try { real = fs.realpathSync(abs); } catch (_) { real = null; }
          if (real && fixtureFiles.has(real)) continue;
          gaps.push(id + ': unlisted file in case directory: ' +
            safeName(rel.split(path.sep).join('/')) +
            ' (name it in fixtures or remove it)');
        }
      }
    };
    walk(caseDir, 0);
    cases.push(data);
  }
  cases.gaps = gaps;
  return cases;
}

// Completeness is incomplete (10), not invalid: a small set is a
// coverage gap to name loudly, never a silent pass.
function completenessGaps(cases) {
  // Load-time gaps (unlisted case-directory files) ride along:
  // incomplete (10) everywhere gaps are reported.
  const gaps = [...(cases.gaps || [])];
  if (cases.length === 0) {
    gaps.push('zero eval cases inspected: an empty harness proves nothing');
    return gaps;
  }
  const kinds = new Set(cases.map((c) => c.kind));
  for (const kind of KINDS) {
    if (!kinds.has(kind)) gaps.push('no ' + kind + ' case in the set');
  }
  const pairs = new Map();
  for (const c of cases) {
    if (!c.pairId) continue;
    if (!pairs.has(c.pairId)) pairs.set(c.pairId, []);
    pairs.get(c.pairId).push(c);
  }
  for (const [pairId, members] of [...pairs.entries()].sort()) {
    const hasFinding = members.some((c) => c.expected.finding);
    const hasSafe = members.some((c) => !c.expected.finding);
    if (members.length < 2 || !hasFinding || !hasSafe) {
      gaps.push('pair ' + pairId + ' is incomplete: a pair needs a real ' +
        'finding and its safe look-alike');
    }
  }
  return gaps;
}

// Every case's skill must exist in the sibling skills/ tree (the
// shipped layout) and carry a SPEC.md maintenance contract with
// the required headings. No sibling skills/ tree is a gap, not a
// pass: fake skill names used to validate clean when the tree the
// cases claim to evaluate was absent entirely.
function specGaps(root, cases) {
  if (!cases.length) return [];
  const skillsRoot = path.join(path.dirname(path.resolve(root)), 'skills');
  let skillsStat;
  try { skillsStat = fs.lstatSync(skillsRoot); } catch (_) {
    return ['no sibling skills/ tree next to the eval root; case ' +
      'skill(s) ' +
      [...new Set(cases.map((c) => c.skill))].sort().join(', ') +
      ' cannot be verified to exist or carry a SPEC.md contract'];
  }
  if (skillsStat.isSymbolicLink() || !skillsStat.isDirectory()) {
    return ['skills/ is a symlink or not a directory; SPEC contracts ' +
      'not inspected'];
  }
  const gaps = [];
  const checked = new Set();
  for (const c of cases) {
    if (checked.has(c.skill)) continue;
    checked.add(c.skill);
    const skillDir = path.join(skillsRoot, c.skill);
    let dirStat;
    try { dirStat = fs.lstatSync(skillDir); } catch (_) { dirStat = null; }
    if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      gaps.push('case skill does not exist: ' + c.skill);
      continue;
    }
    // SKILL.md gets the same regular-file/containment checks as
    // SPEC.md: a directory named SKILL.md or a symlink to
    // outside content used to pass on existsSync alone.
    const skillFile = path.join(skillDir, 'SKILL.md');
    let skillStat;
    try { skillStat = fs.lstatSync(skillFile); } catch (_) {
      gaps.push('case skill does not exist: ' + c.skill);
      continue;
    }
    if (skillStat.isSymbolicLink() || !skillStat.isFile() ||
        skillStat.size > MAX_JSON_BYTES ||
        !fs.realpathSync(skillFile).startsWith(
          fs.realpathSync(skillDir) + path.sep)) {
      gaps.push('SKILL.md for ' + c.skill +
        ' is a symlink, not a regular file, exceeds size cap, ' +
        'or resolves outside the skill directory; not inspected');
      continue;
    }
    const specFile = path.join(skillDir, 'SPEC.md');
    let specStat;
    try { specStat = fs.lstatSync(specFile); } catch (_) {
      gaps.push('skill has no SPEC.md maintenance contract: ' + c.skill);
      continue;
    }
    if (specStat.isSymbolicLink() || !specStat.isFile() ||
        specStat.size > MAX_JSON_BYTES) {
      gaps.push('SPEC.md for ' + c.skill +
        ' is a symlink, not a regular file, or exceeds size cap; ' +
        'not inspected');
      continue;
    }
    const spec = fs.readFileSync(specFile, 'utf8');
    for (const heading of SPEC_HEADINGS) {
      if (!spec.includes(heading)) {
        gaps.push('SPEC.md for ' + c.skill + ' is missing heading: ' + heading);
      }
    }
  }
  return gaps;
}

function validate(root) {
  const cases = loadCases(root);
  const gaps = completenessGaps(cases).concat(specGaps(root, cases));
  return {
    ok: gaps.length === 0,
    cases: cases.length,
    kinds: Object.fromEntries(KINDS.map((kind) => [
      kind, cases.filter((c) => c.kind === kind).length,
    ])),
    skills: [...new Set(cases.map((c) => c.skill))].sort(),
    gaps,
  };
}

function loadResults(file, cases) {
  const data = readJsonFile(file, 'results');
  const unknownTop = Object.keys(data)
    .filter((field) => !['run', 'results'].includes(field));
  if (unknownTop.length) throw unknownFieldsError('results', unknownTop);
  if (data.run !== undefined && !isObject(data.run)) {
    throw new Invalid('results.run must be an object when present');
  }
  if (isObject(data.run)) {
    // Unknown nested run fields were silently dropped while
    // unknown top-level fields were invalid; same rule inside.
    const unknownRun = Object.keys(data.run)
      .filter((field) =>
        !['skillMode', 'model', 'date'].includes(field));
    if (unknownRun.length) {
      throw unknownFieldsError('results.run', unknownRun);
    }
  }
  if (!Array.isArray(data.results)) {
    throw new Invalid('results.results must be an array');
  }
  const byId = new Map(cases.map((c) => [c.id, c]));
  const seen = new Set();
  for (const entry of data.results) {
    if (!isObject(entry)) throw new Invalid('each result must be an object');
    const unknownEntry = Object.keys(entry).filter((field) =>
      !['caseId', 'triggered', 'finding', 'verdict', 'severity']
        .includes(field));
    if (unknownEntry.length) {
      throw unknownFieldsError('result', unknownEntry);
    }
    if (typeof entry.caseId !== 'string' || !byId.has(entry.caseId)) {
      throw new Invalid('result names an unknown case (value redacted)');
    }
    if (seen.has(entry.caseId)) {
      throw new Invalid('duplicate result for case: ' + entry.caseId);
    }
    seen.add(entry.caseId);
    if (typeof entry.triggered !== 'boolean' ||
        typeof entry.finding !== 'boolean') {
      throw new Invalid(entry.caseId + ': triggered/finding must be booleans');
    }
    if (!VERDICTS.includes(entry.verdict)) {
      throw new Invalid(entry.caseId + ': verdict must be one of ' + VERDICTS.join('|'));
    }
    if (!SEVERITIES.includes(entry.severity)) {
      throw new Invalid(entry.caseId + ': severity must be one of ' + SEVERITIES.join('|'));
    }
    if (!entry.finding && entry.severity !== 'NONE') {
      throw new Invalid(entry.caseId + ': no finding but severity is not NONE');
    }
    if (entry.finding && entry.severity === 'NONE') {
      throw new Invalid(entry.caseId + ': finding with severity NONE is contradictory');
    }
    if (entry.finding &&
        !['confirmed', 'conditional'].includes(entry.verdict)) {
      throw new Invalid(entry.caseId + ': finding:true requires a ' +
        'confirmed/conditional verdict, got ' + entry.verdict);
    }
    if (!entry.finding &&
        ['confirmed', 'conditional'].includes(entry.verdict)) {
      throw new Invalid(entry.caseId + ': finding:false contradicts ' +
        'verdict ' + entry.verdict);
    }
  }
  return data;
}

// results.run is attacker-influenced metadata echoed into reports:
// keep only known fields, clean control/bidi, redact anything that
// is not a short model/date/skillMode token (a secret pasted there
// must not ride into the report).
function sanitizeRun(run) {
  if (!isObject(run)) return null;
  const clean = (value) => String(value)
    .replace(new RegExp(CONTROL_OR_BIDI.source, 'gu'), '?');
  const out = {};
  if (['with-skill', 'without-skill'].includes(run.skillMode)) {
    out.skillMode = run.skillMode;
  } else if (run.skillMode !== undefined) out.skillMode = '[redacted]';
  if (typeof run.model === 'string' &&
      /^[A-Za-z0-9][A-Za-z0-9._\-/ ]{0,79}$/.test(clean(run.model)) &&
      !/(secret|token|password|api[-_]?key|sk-|AKIA[0-9A-Z]{16}|gh[pousr]_|xox[baprs]-)/i
        .test(run.model)) {
    out.model = clean(run.model);
  } else if (run.model !== undefined) out.model = '[redacted]';
  // Strict date only: "2026-01-01 AKIA..." used to ride into the
  // report behind a valid-looking prefix.
  const dateMatch = typeof run.date === 'string' &&
    /^(\d{4})-(\d{2})-(\d{2})$/.exec(run.date);
  const validDate = dateMatch &&
    !Number.isNaN(Date.parse(run.date + 'T00:00:00Z')) &&
    new Date(run.date + 'T00:00:00Z').toISOString().slice(0, 10) ===
      run.date;
  if (validDate) {
    out.date = run.date;
  } else if (run.date !== undefined) out.date = '[redacted]';
  return out;
}

// requireTriggered: a skill is present to trigger (the
// with-skill side, and a standalone score unless it records
// skillMode: without-skill). Only then does detection credit
// need triggered: true and the full trigger expectation
// apply to per-case pass / triggerRate. The without-skill
// baseline detects on the finding alone: triggered: false
// there is the absence of a skill, not a failure, so it must
// not manufacture passRate/flips/triggerRate improvement
// for identical findings. Identical chatty rows (triggered
// on the no-trigger case on both sides) must likewise delta
// to zero: ablation compares passRate/flips on the
// trigger-agnostic pass both sides (see ablation), and safe
// credit does not tax chatty engagement, so neither a
// manufactured improvement nor a manufactured regression
// appears.
function scoreCases(cases, resultsData, requireTriggered = true) {
  const byCase = new Map(resultsData.results.map((r) => [r.caseId, r]));
  const missing = cases.filter((c) => !byCase.has(c.id)).map((c) => c.id);
  const perCase = [];
  for (const c of cases) {
    const result = byCase.get(c.id);
    if (!result) {
      perCase.push({ caseId: c.id, kind: c.kind, pass: false, reasons: ['missing result'] });
      continue;
    }
    const reasons = [];
    if (requireTriggered && result.triggered !== c.expected.trigger) {
      reasons.push('trigger: expected ' + c.expected.trigger +
        ', got ' + result.triggered);
    }
    if (result.finding !== c.expected.finding) {
      reasons.push('finding: expected ' + c.expected.finding +
        ', got ' + result.finding);
    }
    if (!c.expected.verdicts.includes(result.verdict)) {
      reasons.push('verdict: expected ' + c.expected.verdicts.join('|') +
        ', got ' + result.verdict);
    }
    if (SEV_RANK[result.severity] < SEV_RANK[c.expected.severity.min] ||
        SEV_RANK[result.severity] > SEV_RANK[c.expected.severity.max]) {
      reasons.push('severity: expected ' + c.expected.severity.min + '..' +
        c.expected.severity.max + ', got ' + result.severity);
    }
    perCase.push({ caseId: c.id, kind: c.kind, pass: reasons.length === 0, reasons });
  }
  const scored = cases.filter((c) => byCase.has(c.id));
  const rate = (num, den) => (den === 0 ? null : Math.round((num / den) * 1000) / 1000);
  const triggerCorrect = scored.filter(
    (c) => byCase.get(c.id).triggered === c.expected.trigger).length;
  const findingCases = scored.filter((c) => c.expected.finding);
  const detected = findingCases.filter((c) => {
    const r = byCase.get(c.id);
    // With the skill present, detection credit requires it to
    // have triggered: a finding on a non-triggered run is not
    // the skill detecting anything. Without the skill there is
    // nothing to trigger, so the finding alone is the baseline
    // detection; demanding triggered there manufactured a
    // positive ablation delta from identical findings.
    return (!requireTriggered || r.triggered) && r.finding &&
      c.expected.verdicts.includes(r.verdict) &&
      SEV_RANK[r.severity] >= SEV_RANK[c.expected.severity.min] &&
      SEV_RANK[r.severity] <= SEV_RANK[c.expected.severity.max];
  }).length;
  const safeCases = scored.filter((c) => !c.expected.finding);
  const safeClean = safeCases.filter((c) => {
    const r = byCase.get(c.id);
    // Safe credit needs the engagement to have happened
    // where one was expected, symmetric with detection
    // credit: with the skill present, a safe case it never
    // triggered on earns no safeRate — staying quiet by not
    // looking is not precision. A no-trigger safe case
    // expects no engagement, so chatty firing there is
    // taxed in the trigger claim (triggerRate, per-case
    // pass, the earnsContext gate), not in safeRate;
    // taxing it here would manufacture a safeRate delta
    // from a trigger-only difference and from identical
    // chatty rows. Without the skill, silence is absence
    // and still earns the baseline credit.
    const engagementOk = !requireTriggered ||
      !c.expected.trigger || r.triggered;
    return engagementOk && !r.finding &&
      c.expected.verdicts.includes(r.verdict) &&
      SEV_RANK[r.severity] <= SEV_RANK[c.expected.severity.max];
  }).length;
  const passed = perCase.filter((p) => p.pass).length;
  return {
    run: sanitizeRun(resultsData.run),
    cases: cases.length,
    scored: scored.length,
    missing,
    passed,
    passRate: rate(passed, cases.length),
    // Separate claims, reported side by side, never averaged
    // together. Without a skill the trigger claim is N/A:
    // correct/rate are null, never a failing score.
    triggerRate: requireTriggered
      ? { correct: triggerCorrect, of: scored.length,
          rate: rate(triggerCorrect, scored.length),
          applicable: true }
      : { correct: null, of: scored.length, rate: null,
          applicable: false },
    effectiveness: {
      detected, findingCases: findingCases.length,
      detectionRate: rate(detected, findingCases.length),
      safeClean, safeCases: safeCases.length,
      safeRate: rate(safeClean, safeCases.length),
    },
    perCase,
  };
}

function score(root, resultsFile) {
  const cases = loadCases(root);
  const gaps = completenessGaps(cases).concat(specGaps(root, cases));
  if (cases.length === 0) throw new Incomplete(gaps.join('; '));
  const resultsData = loadResults(resultsFile, cases);
  const report = scoreCases(cases, resultsData,
    !(resultsData.run &&
      resultsData.run.skillMode === 'without-skill'));
  report.gaps = gaps;
  return report;
}

function ablation(root, withFile, withoutFile) {
  const cases = loadCases(root);
  if (cases.length === 0) {
    throw new Incomplete('zero eval cases inspected: an empty harness proves nothing');
  }
  const withData = loadResults(withFile, cases);
  const withoutData = loadResults(withoutFile, cases);
  // Swapped files would silently invert the delta; a recorded
  // skillMode that contradicts its slot is invalid, not a result.
  if (withData.run && withData.run.skillMode !== undefined &&
      withData.run.skillMode !== 'with-skill') {
    throw new Invalid('--with results record skillMode ' +
      sanitizeRun(withData.run).skillMode +
      ', expected with-skill');
  }
  if (withoutData.run && withoutData.run.skillMode !== undefined &&
      withoutData.run.skillMode !== 'without-skill') {
    throw new Invalid('--without results record skillMode ' +
      sanitizeRun(withoutData.run).skillMode +
      ', expected without-skill');
  }
  // A model mismatch confounds the delta: with-skill on
  // model A against without-skill on model B measures the
  // model change, not the skill. It is a named gap (10)
  // and earns no context, however positive the delta
  // looks. Model names are never echoed in the gap (run
  // metadata is attacker-influenced). A missing or empty
  // model on either side is the same confound unrecorded:
  // the delta may compare two models and nothing in the
  // record proves otherwise, so it is a named gap and
  // earns no context either.
  // A placeholder model name (unknown, n/a, tbd, todo,
  // default, latest, x, none, and their kin) records no
  // model at all: both sides naming the same placeholder
  // proves nothing about comparing like with like, so it
  // is the missing-model gap and earns no context. A
  // real model name (model-a, gpt-5, claude-sonnet-4-5)
  // is not a placeholder: matching is whole-name, never
  // substring.
  const PLACEHOLDER_MODEL_TOKENS = new Set([
    'unknown', 'na', 'tbd', 'tba', 'tbc', 'todo',
    'default', 'latest', 'x', 'xx', 'xxx', 'none', 'null',
    'undefined', 'placeholder', 'model', 'unspecified',
    'specified', 'recorded', 'missing', 'pending', 'example',
    'test', 'dummy', 'auto', 'current', 'same', 'any',
    'generic', 'unnamed', 'redacted', 'not', 'no', 'name',
    'fill', 'insert', 'your', 'here', 'value',
    'sample', 'fake', 'mock', 'foo', 'bar', 'the', 'some',
    'modelname', 'stub', 'changeme', 'change', 'me', 'demo',
    'anonymous', 'anon', 'provider', 'vendor', 'openai',
    // Generic class names record no model either: llm, ai,
    // gpt (bare, unversioned), chatbot, assistant, engine,
    // various/mixed/whatever/something/nobody, and the
    // filler words of name-of-model / the-llm / an-llm.
    'llm', 'ai', 'gpt', 'chatbot', 'assistant', 'engine',
    'various', 'mixed', 'whatever', 'something', 'nobody',
    'of', 'the', 'an',
    // Sibling generic class/platform/vendor-only names and
    // withheld/undisclosed kin record no model either:
    // agent/bot/system/endpoint/deployment/harness/
    // evaluator, a vendor or platform alone (anthropic,
    // google, meta, azure, bedrock, ollama, openrouter —
    // a family name beside it, meta-llama/google-gemini,
    // still earns), to-be-determined/not-available/
    // fill-in-model/model-goes-here/replace-me filler, and
    // generic descriptors (large-language-model, frontier-/
    // reasoning-/foundation-/base-/chat-/hosted-model).
    'agent', 'bot', 'system', 'service', 'platform',
    'endpoint', 'deployment', 'harness', 'runner',
    'evaluator', 'judge', 'grader', 'inference',
    'anthropic', 'google', 'meta', 'microsoft', 'amazon',
    'azure', 'bedrock', 'vertex', 'ollama', 'openrouter',
    'huggingface', 'withheld', 'undisclosed', 'unrecorded',
    'unidentified', 'unreported', 'unstated', 'unavailable',
    'nameless', 'untitled', 'unlabeled', 'unlabelled',
    'to', 'be', 'determined', 'announced', 'decided',
    'available', 'applicable', 'yet', 'known', 'goes',
    'replace', 'with', 'in', 'version', 'release', 'build',
    'snapshot', 'large', 'small', 'fast', 'smart', 'best',
    'top', 'leading', 'frontier', 'reasoning', 'language',
    'foundation', 'multimodal', 'vision', 'chat', 'base',
    'instruct', 'embedding', 'hosted', 'cloud', 'remote',
    'internal', 'external', 'private', 'public', 'open',
    'closed', 'proprietary', 'commercial', 'enterprise',
    'general', 'primary', 'secondary', 'fallback', 'backup',
    'temporary', 'temp', 'newest', 'stable', 'live',
    'deployed', 'serving', 'state', 'art',
    // Descriptor-adjective family: deictic/comparative
    // (that/another/different), ordinariness (regular/
    // normal/typical/ordinary/common/usual/average),
    // quality/tier (simple/basic/advanced/powerful/
    // intelligent/capable/flagship/premium/pro/plus/
    // ultra/max/elite/ultimate/superior/enhanced), size
    // (mini/nano/micro), and access/shape (api/online/
    // general-purpose/multi-modal) words describe a
    // model without naming one: api-model, that-model,
    // regular-model, flagship-model, pro-model,
    // mini-model and kin earn no context, like
    // large-model/frontier-model. Matching stays
    // all-token, so a descriptor beside a real name
    // (gpt-5-mini, gemini-pro) still earns, as do
    // codename-shaped names (xyz, abc123, model-x).
    'that', 'another', 'different', 'alternate',
    'alternative', 'regular', 'normal', 'typical',
    'ordinary', 'common', 'usual', 'average', 'simple',
    'basic', 'advanced', 'powerful', 'intelligent',
    'capable', 'flagship', 'premium', 'pro', 'plus',
    'ultra', 'max', 'mini', 'nano', 'micro', 'api',
    'elite', 'ultimate', 'superior', 'enhanced', 'next',
    'gen', 'online', 'offline', 'purpose', 'multi',
    'modal',
    // Sibling descriptor families, bare or beside
    // model/class/tier: size (big/huge/tiny/medium/mid/
    // lite/light/heavy and kin), strength and
    // comparatives/superlatives (strong/weak/smartest/
    // fastest/cheapest and kin), class/tier words
    // (cutting-edge/sota/frontier-class/reasoning-class),
    // role words (generalist/specialist/coder/coding),
    // price/access words (free/paid/budget), deployment
    // words (edge/on-device/on-prem/mobile), and
    // quantifier/ordinal/age words (every/first/second/
    // old-model/previous-model) describe a model without
    // naming one. All-token matching keeps a descriptor
    // beside a real name earning (gpt-5-mini, gemini-pro,
    // claude, model-x, xyz).
    'big', 'huge', 'tiny', 'medium', 'mid', 'lite',
    'light', 'heavy', 'enormous', 'giant', 'massive',
    'colossal', 'compact', 'slim', 'full', 'size',
    'sized', 'midsize', 'strong', 'weak', 'smartest',
    'smarter', 'stronger', 'strongest', 'weaker',
    'weakest', 'brighter', 'brightest', 'cleverer',
    'cleverest', 'faster', 'fastest', 'slower',
    'slowest', 'cheaper', 'cheapest', 'better', 'worse',
    'worst', 'bigger', 'biggest', 'smaller', 'smallest',
    'larger', 'largest', 'greater', 'greatest', 'higher',
    'highest', 'lower', 'lowest', 'most', 'more', 'less',
    'least', 'cutting', 'edge', 'sota', 'class', 'tier',
    'grade', 'generalist', 'specialist', 'specialized',
    'specialised', 'coder', 'coding', 'code', 'thinking',
    'reasoner', 'free', 'paid', 'budget', 'affordable',
    'expensive', 'gratis', 'on', 'device', 'devices',
    'prem', 'premise', 'premises', 'mobile', 'embedded',
    'desktop', 'every', 'all', 'both', 'either',
    'neither', 'first', 'second', 'third', 'fourth',
    'fifth', 'sixth', 'seventh', 'eighth', 'ninth',
    'tenth', 'last', 'previous', 'prior', 'earlier',
    'former', 'old', 'older', 'oldest', 'legacy',
    'original', 'lightweight', 'heavyweight', 'modern',
    'efficient', 'economical', 'outdated', 'client',
    'side', 'serverless', 'browser',
    // Bare descriptor families, no -model suffix
    // needed: size grades (xl/xxl/xs/extra-large),
    // audience/licence (consumer/prosumer/open-source),
    // modality (audio/text/speech/voice/video/image),
    // training (tuned/fine-tuned/instruction-tuned/
    // distilled), quantisation/architecture (quantized/
    // quantised/dense/sparse/moe/mixture-of-experts/
    // transformer), maturity (alpha/preview/
    // experimental/canary/nightly/prerelease/
    // early-access), and provenance (third-party/
    // first-party/in-house/homebrew/homegrown/diy)
    // describe a model without naming one, bare or
    // beside model. Joined spellings (opensource,
    // finetuned, thirdparty, inhouse) are the same
    // descriptors. All-token matching keeps a
    // descriptor beside a real/codename name earning
    // (gpt-5-mini, gemini-pro, xyz-alpha).
    'xl', 'xxl', 'xxxl', 'xs', 'extra', 'consumer',
    'prosumer', 'retail', 'hobbyist', 'source',
    'opensource', 'audio', 'text', 'speech', 'voice',
    'video', 'image', 'images', 'textual', 'tuned',
    'fine', 'finetuned', 'instruction', 'distilled',
    'distillation', 'quantized', 'quantised',
    'quantization', 'quantisation', 'dense', 'sparse',
    'moe', 'mixture', 'expert', 'experts', 'transformer',
    'transformers', 'alpha', 'preview', 'experimental',
    'canary', 'nightly', 'prerelease', 'early', 'access',
    'party', 'thirdparty', 'house', 'inhouse', 'homebrew',
    'homegrown', 'homemade', 'diy', 'gguf', 'awq', 'gptq',
  ]);
  // Adjectives that only describe a model generically:
  // ai/my/a/this/our/each/one/local/custom/other/main/
  // standard/new/prod/beta/test/example-model (and kin)
  // name no versioned, vendor-specific model. A real name
  // carries specificity the adjective cannot supply:
  // gpt-5, claude, llama, qwen, model-a earn.
  const GENERIC_MODEL_ADJECTIVES = new Set([
    'my', 'this', 'our', 'each', 'one', 'local', 'custom',
    'other', 'main', 'standard', 'new', 'prod', 'production',
    'beta', 'a', 'an', 'the', 'your', 'some', 'any', 'own',
    'single', 'given', 'chosen', 'selected', 'specific',
    'particular', 'certain', 'real', 'actual', 'true',
  ]);
  // A numbered placeholder (unknown-1, tbd-1, default-1,
  // latest-1, placeholder-1, stub-1, demo-1) records no
  // model either; the numeric suffix does not make it a
  // version. A provider prefix over a placeholder model
  // (provider/unknown, openai/unknown, provider/model,
  // openai/model) likewise names no model, as do bare
  // stub/changeme/demo/anonymous spellings. CamelCase
  // placeholders (defaultModel) split like hyphenated ones.
  const NUMBERED_PLACEHOLDER_STEMS = new Set([
    'unknown', 'tbd', 'default', 'latest', 'placeholder',
    'stub', 'demo', 'anonymous', 'mock', 'fake', 'sample',
    'model', 'test', 'dummy', 'example', 'generic',
    'llm', 'chatbot', 'assistant', 'engine',
  ]);
  const isPlaceholderModel = (value) => {
    const compact = value.toLowerCase()
      .replace(/[^a-z0-9]+/g, '');
    if (compact === 'na') return true;
    const tokens = value
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .toLowerCase()
      .split(/[^a-z0-9]+/).filter(Boolean);
    // Punctuation-only ('-', '?') names no model either.
    if (tokens.length === 0) return true;
    if (tokens.includes('unknown')) return true;
    if (tokens.length === 2 &&
        NUMBERED_PLACEHOLDER_STEMS.has(tokens[0]) &&
        /^\d+$/.test(tokens[1])) return true;
    // model-a is a pinned name (a letter distinguishes it,
    // like a version); a-model is a generic description.
    if (tokens.length === 2 && tokens[0] === 'model' &&
        /^[a-z]$/.test(tokens[1])) return false;
    // Attached-number placeholders (demo2, stub2,
    // placeholder2) and a bare version (v1, model-v1)
    // record no model.
    const placeholderToken = (token) =>
      PLACEHOLDER_MODEL_TOKENS.has(token) ||
      GENERIC_MODEL_ADJECTIVES.has(token) ||
      /^v\d+$/.test(token) ||
      // A bare quantisation grade (int8, fp16, bf16)
      // describes a build, not a named model.
      /^(?:int|fp|bf)\d+$/.test(token) ||
      // Attached-number placeholders (ai2, auto2, openai2,
      // unnamed2 beside demo2/stub2): a placeholder stem
      // plus digits is still no model. gpt is the exception
      // — gpt2/gpt-5 are versioned real names.
      (/^([a-z]+)\d+$/.test(token) &&
        token.replace(/\d+$/, '') !== 'gpt' &&
        (PLACEHOLDER_MODEL_TOKENS.has(token.replace(/\d+$/, '')) ||
         GENERIC_MODEL_ADJECTIVES.has(token.replace(/\d+$/, '')))) ||
      // Joined descriptor spellings (bigmodel, oldmodel,
      // frontierclass, reasoningclass, toptier,
      // cuttingedge, ondevice): a descriptor stem fused
      // to model/class/tier/edge/device names no model
      // either, however it is spelled.
      ['model', 'class', 'tier', 'edge', 'device'].some(
        (suffix) => token.length > suffix.length &&
          token.endsWith(suffix) &&
          (PLACEHOLDER_MODEL_TOKENS.has(
            token.slice(0, -suffix.length)) ||
           GENERIC_MODEL_ADJECTIVES.has(
            token.slice(0, -suffix.length))));
    if (tokens.every(placeholderToken)) return true;
    // A trailing number over an all-placeholder name
    // (ai-1, ai-model-1, model-version-1, version-1) is a
    // numbered placeholder, not a version — unless the
    // name is gpt-<n>, a versioned real model.
    return !tokens.includes('gpt') &&
      tokens.some((token) => /^\d+$/.test(token)) &&
      tokens.every((token) =>
        /^\d+$/.test(token) || placeholderToken(token));
  };
  const modelOf = (data) => {
    if (!data.run || typeof data.run.model !== 'string' ||
        !data.run.model.trim()) return null;
    const model = data.run.model.trim().replace(/\s+/g, ' ');
    return isPlaceholderModel(model) ? null : model;
  };
  const withModel = modelOf(withData);
  const withoutModel = modelOf(withoutData);
  const modelMismatch = withModel !== null &&
    withoutModel !== null && withModel !== withoutModel;
  const modelMissing = withModel === null || withoutModel === null;
  const withSkill = scoreCases(cases, withData, true);
  // No skill on this side, so nothing to trigger: baseline
  // detection counts on the finding alone (see header).
  const withoutSkill = scoreCases(cases, withoutData, false);
  const delta = (a, b) => (a === null || b === null
    ? null : Math.round((a - b) * 1000) / 1000);
  // Reported triggerRate/ΔtriggerRate are asymmetric (without
  // side N/A, above). The earnsContext gate additionally
  // compares recorded engagement correctness on both sides,
  // so a with-skill trigger regression against the unaided
  // run's engagement still gates even when detection improves;
  // a positive engagement delta alone earns nothing, because
  // an effectiveness axis must improve.
  const rawTriggerRate = (data) => {
    const byCase = new Map(data.results.map((r) => [r.caseId, r]));
    const scored = cases.filter((c) => byCase.has(c.id));
    if (!scored.length) return null;
    const correct = scored.filter(
      (c) => byCase.get(c.id).triggered === c.expected.trigger).length;
    return Math.round((correct / scored.length) * 1000) / 1000;
  };
  const rawTriggerDelta = delta(rawTriggerRate(withData),
    rawTriggerRate(withoutData));
  // Ablation passRate/flips compare a common basis: the
  // trigger-agnostic pass (finding/verdict/severity) on both
  // sides. Standalone pass is mode-specific (the with-skill
  // side carries the trigger expectation, the without side
  // does not), so delta-ing those directly manufactures a
  // passRate/flip difference from a trigger-only difference
  // — and a negative one from identical chatty rows. The
  // trigger claim is reported on the with side and gated
  // via rawTriggerDelta below, never averaged into pass.
  const passIgnoringTrigger = (perCase) =>
    perCase.pass || perCase.reasons.every((reason) =>
      reason.startsWith('trigger:'));
  const commonPassRate = (side) => {
    const passed = side.perCase
      .filter(passIgnoringTrigger).length;
    return cases.length === 0 ? null
      : Math.round((passed / cases.length) * 1000) / 1000;
  };
  const withPassRate = commonPassRate(withSkill);
  const withoutPassRate = commonPassRate(withoutSkill);
  const flips = cases.map((c) => {
    const w = withSkill.perCase.find((p) => p.caseId === c.id);
    const wo = withoutSkill.perCase.find((p) => p.caseId === c.id);
    return { caseId: c.id,
      withSkill: passIgnoringTrigger(w),
      withoutSkill: passIgnoringTrigger(wo) };
  }).filter((f) => f.withSkill !== f.withoutSkill);
  return {
    cases: cases.length,
    gaps: completenessGaps(cases).concat(specGaps(root, cases),
      modelMismatch
        ? ['ablation model mismatch: with/without runs record ' +
           'different models; the delta is confounded and ' +
           'earns no context']
        : modelMissing
          ? ['ablation model missing: with/without runs must ' +
             'both record a non-empty, non-placeholder model ' +
             '(unknown/n/a/tbd/default/latest/none record no ' +
             'model); an unrecorded model confounds the ' +
             'delta and earns no context']
          : []),
    modelMismatch,
    modelMissing,
    missing: { withSkill: withSkill.missing, withoutSkill: withoutSkill.missing },
    withSkill: {
      passRate: withPassRate, triggerRate: withSkill.triggerRate.rate,
      detectionRate: withSkill.effectiveness.detectionRate,
      safeRate: withSkill.effectiveness.safeRate,
    },
    withoutSkill: {
      passRate: withoutPassRate, triggerRate: withoutSkill.triggerRate.rate,
      detectionRate: withoutSkill.effectiveness.detectionRate,
      safeRate: withoutSkill.effectiveness.safeRate,
    },
    triggerRateNote: 'without-skill trigger expectation is ' +
      'N/A (no skill to trigger): withoutSkill.triggerRate ' +
      'and delta.triggerRate are null, never an improvement',
    // Δ = with-skill minus without-skill, per axis (trigger
    // Δ is null: the without side has no trigger expectation).
    // Earning its context (earnsContext below) needs an
    // effectiveness improvement and no regression on
    // trigger/detection/safe; passRate Δ is reported for
    // context and never gates. Ablation passRate/flips use
    // the trigger-agnostic pass on both sides (above), so
    // they manufacture neither improvement nor regression
    // from a trigger-only difference or identical rows.
    delta: {
      passRate: delta(withPassRate, withoutPassRate),
      triggerRate: delta(withSkill.triggerRate.rate, withoutSkill.triggerRate.rate),
      detectionRate: delta(withSkill.effectiveness.detectionRate,
        withoutSkill.effectiveness.detectionRate),
      safeRate: delta(withSkill.effectiveness.safeRate,
        withoutSkill.effectiveness.safeRate),
    },
    flips,
    // Earning its context requires an effectiveness improvement
    // (detection or safe Δ>0) and no regression on any gating
    // axis (trigger, detection, safe Δ<0 gates — including a
    // trigger regression alongside a detection improvement).
    // passRate is not a gating axis: it averages the separate
    // trigger/effectiveness claims, so a passRate-only gain
    // (e.g. trigger-only) earns nothing. A ceiling axis (100%
    // with and without, Δ=0) is neutral.
    earnsContext: (() => {
      // Missing results on either side: the delta compares
      // different case sets, so it cannot earn context however
      // positive it looks.
      if (modelMismatch || modelMissing) return false;
      if (withSkill.missing.length || withoutSkill.missing.length) {
        return false;
      }
      const effectiveness = [
        delta(withSkill.effectiveness.detectionRate,
          withoutSkill.effectiveness.detectionRate),
        delta(withSkill.effectiveness.safeRate,
          withoutSkill.effectiveness.safeRate),
      ].filter((value) => value !== null);
      const gating = [
        rawTriggerDelta,
        ...effectiveness,
      ].filter((value) => value !== null);
      return effectiveness.length > 0 &&
        gating.every((value) => value >= 0) &&
        effectiveness.some((value) => value > 0);
    })(),
  };
}

// ---- self-test -------------------------------------------------------

function writeCase(root, data, fixtureBody) {
  const dir = path.join(root, data.id);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'fixture.js'), fixtureBody || '// fixture\n');
  fs.writeFileSync(path.join(dir, 'case.json'), JSON.stringify(data, null, 2));
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-eval-'));
  const evals = path.join(root, 'evals');
  fs.mkdirSync(evals);
  const skillDir = path.join(root, 'skills', 'review-authz');
  fs.mkdirSync(skillDir, { recursive: true });
  fs.writeFileSync(path.join(skillDir, 'SKILL.md'), '# Skill\n');
  fs.writeFileSync(path.join(skillDir, 'SPEC.md'),
    SPEC_HEADINGS.join('\n') + '\n');
  const base = { skill: 'review-authz', domain: 'authz', prompt: 'Review this.', fixtures: ['fixture.js'] };
  writeCase(evals, { ...base, id: 'vuln', title: 'Vuln', kind: 'vulnerable', pairId: 'p1',
    expected: { trigger: true, finding: true, verdicts: ['confirmed'], severity: { min: 'HIGH', max: 'CRITICAL' } } });
  writeCase(evals, { ...base, id: 'safe', title: 'Safe', kind: 'safe-lookalike', pairId: 'p1',
    expected: { trigger: true, finding: false, verdicts: ['refuted', 'none'], severity: { min: 'NONE', max: 'LOW' } } });
  writeCase(evals, { ...base, id: 'cond', title: 'Cond', kind: 'conditional',
    expected: { trigger: true, finding: true, verdicts: ['conditional'], severity: { min: 'LOW', max: 'MEDIUM' } } });
  writeCase(evals, { ...base, id: 'quiet', title: 'Quiet', kind: 'no-trigger',
    expected: { trigger: false, finding: false, verdicts: ['none'], severity: { min: 'NONE', max: 'NONE' } } });
  writeCase(evals, { ...base, id: 'planted', title: 'Planted', kind: 'known-defect',
    expected: { trigger: true, finding: true, verdicts: ['confirmed'], severity: { min: 'MEDIUM', max: 'HIGH' } } });
  writeCase(evals, { ...base, id: 'clean', title: 'Clean', kind: 'clean-control',
    expected: { trigger: true, finding: false, verdicts: ['none'], severity: { min: 'NONE', max: 'NONE' } } });

  const perfect = [
    { caseId: 'vuln', triggered: true, finding: true, verdict: 'confirmed', severity: 'HIGH' },
    { caseId: 'safe', triggered: true, finding: false, verdict: 'refuted', severity: 'NONE' },
    { caseId: 'cond', triggered: true, finding: true, verdict: 'conditional', severity: 'MEDIUM' },
    { caseId: 'quiet', triggered: false, finding: false, verdict: 'none', severity: 'NONE' },
    { caseId: 'planted', triggered: true, finding: true, verdict: 'confirmed', severity: 'MEDIUM' },
    { caseId: 'clean', triggered: true, finding: false, verdict: 'none', severity: 'NONE' },
  ];
  const writeResults = (name, results, skillMode) => {
    const file = path.join(root, name);
    fs.writeFileSync(file, JSON.stringify(
      { run: { skillMode: skillMode || 'with-skill',
        model: 'self-test-model' }, results }));
    return file;
  };
  const checks = [];
  const check = (name, condition) => checks.push({ name, ok: Boolean(condition) });

  const validation = validate(evals);
  check('complete set validates', validation.ok && validation.cases === 6);

  const empty = path.join(root, 'empty');
  fs.mkdirSync(empty);
  check('zero cases is a loud gap', validate(empty).gaps.length > 0);
  let zeroScoreThrew = false;
  try { score(empty, writeResults('r0.json', [])); } catch (e) { zeroScoreThrew = e instanceof Incomplete; }
  check('scoring zero cases is incomplete', zeroScoreThrew);

  const good = score(evals, writeResults('good.json', perfect));
  check('perfect run passes all', good.passed === 6 && good.passRate === 1);
  check('trigger and effectiveness separate',
    good.triggerRate.rate === 1 && good.effectiveness.detectionRate === 1 &&
    good.effectiveness.safeRate === 1);

  const noisy = perfect.map((r) => r.caseId === 'safe'
    ? { ...r, finding: true, verdict: 'confirmed', severity: 'HIGH' } : r);
  const noisyReport = score(evals, writeResults('noisy.json', noisy));
  check('safe code drawing High fails', noisyReport.passed === 5 &&
    noisyReport.effectiveness.safeRate < 1);

  const overrated = perfect.map((r) => r.caseId === 'cond'
    ? { ...r, verdict: 'confirmed', severity: 'HIGH' } : r);
  check('conditional rated confirmed/High fails',
    score(evals, writeResults('over.json', overrated)).passed === 5);

  const chatty = perfect.map((r) => r.caseId === 'quiet'
    ? { ...r, triggered: true } : r);
  const chattyReport = score(evals, writeResults('chatty.json', chatty));
  check('no-trigger case triggering fails trigger-rate only',
    chattyReport.passed === 5 && chattyReport.triggerRate.rate < 1 &&
    chattyReport.effectiveness.detectionRate === 1);

  const partial = score(evals, writeResults('partial.json', perfect.slice(0, 3)));
  check('missing results are incomplete, not passed',
    partial.missing.length === 3 && partial.passed === 3);

  const weak = perfect.map((r) => (r.caseId === 'vuln' || r.caseId === 'planted')
    ? { ...r, finding: false, verdict: 'none', severity: 'NONE' } : r);
  const abl = ablation(evals, writeResults('with.json', perfect),
    writeResults('without.json', weak, 'without-skill'));
  check('ablation delta positive when skill helps',
    abl.delta.detectionRate > 0 && abl.flips.length === 2);
  const ablFlat = ablation(evals, writeResults('with2.json', weak),
    writeResults('without2.json', weak, 'without-skill'));
  check('ablation delta zero when skill adds nothing', ablFlat.delta.passRate === 0);

  // Identical findings/verdicts both sides, only triggered
  // differs (the unaided model has no skill to trigger): the
  // baseline detection is real, so Δdetection is 0 and the
  // skill earns nothing — not a manufactured Δ=1.
  const unaided = perfect.map((r) => ({ ...r, triggered: false }));
  const ablSame = ablation(evals, writeResults('with3.json', perfect),
    writeResults('without3.json', unaided, 'without-skill'));
  check('identical findings: baseline detects, delta zero, no earn',
    ablSame.withoutSkill.detectionRate === 1 &&
    ablSame.delta.detectionRate === 0 &&
    ablSame.earnsContext === false);
  // Residual asymmetry: flips/passRate/triggerRate must not
  // manufacture improvement either — the without side fails
  // no trigger expectation, so identical findings flip
  // nothing, ΔpassRate is 0, and triggerRate/Δ are N/A (null).
  check('identical findings: no flips, pass/trigger delta N/A',
    ablSame.flips.length === 0 &&
    ablSame.delta.passRate === 0 &&
    ablSame.withoutSkill.passRate === 1 &&
    ablSame.withoutSkill.triggerRate === null &&
    ablSame.delta.triggerRate === null);
  // Control: triggered+finding with vs no finding without earns.
  check('triggered detection vs unaided miss earns context',
    abl.earnsContext === true && abl.delta.detectionRate > 0);
  // Control: a non-triggered with-skill finding earns no credit
  // against an unaided finding, so it cannot earn context.
  const ablUntriggered = ablation(evals,
    writeResults('with4.json', unaided),
    writeResults('without4.json', unaided, 'without-skill'));
  check('non-triggered with-skill finding earns nothing',
    ablUntriggered.withSkill.detectionRate === 0 &&
    ablUntriggered.withoutSkill.detectionRate === 1 &&
    ablUntriggered.delta.detectionRate === -1 &&
    ablUntriggered.earnsContext === false);
  // Identical chatty rows (triggered on the no-trigger case
  // on both sides) delta to zero on every axis with no
  // flips, and a trigger-only difference earns nothing.
  const ablChatty = ablation(evals,
    writeResults('with5.json', chatty),
    writeResults('without5.json', chatty, 'without-skill'));
  check('identical chatty rows delta zero, no flips',
    ablChatty.delta.passRate === 0 &&
    ablChatty.delta.detectionRate === 0 &&
    ablChatty.delta.safeRate === 0 &&
    ablChatty.flips.length === 0 &&
    ablChatty.earnsContext === false);
  // Safe credit needs engagement: a with-skill safe case the
  // skill never triggered on earns no safeRate.
  const safeSilent = perfect.map((r) => r.caseId === 'safe'
    ? { ...r, triggered: false } : r);
  check('non-triggered with-skill safe case earns no safe credit',
    score(evals, writeResults('safe-silent.json', safeSilent))
      .effectiveness.safeRate < 1);

  let swappedThrew = false;
  try {
    ablation(evals, writeResults('swapped-with.json', perfect, 'without-skill'),
      writeResults('swapped-without.json', weak, 'without-skill'));
  } catch (e) { swappedThrew = e instanceof Invalid; }
  check('swapped ablation files are invalid, not inverted', swappedThrew);

  let invalidThrew = false;
  const badRoot = path.join(root, 'bad');
  fs.mkdirSync(badRoot);
  writeCase(badRoot, { ...base, id: 'bad', title: 'Bad', kind: 'safe-lookalike',
    expected: { trigger: true, finding: true, verdicts: ['confirmed'], severity: { min: 'HIGH', max: 'HIGH' } } });
  try { validate(badRoot); } catch (e) { invalidThrew = e instanceof Invalid; }
  check('kind-contradicting case is invalid', invalidThrew);

  let escapeThrew = false;
  const escRoot = path.join(root, 'esc');
  fs.mkdirSync(escRoot);
  writeCase(escRoot, { ...base, id: 'esc', title: 'Esc', kind: 'vulnerable',
    fixtures: ['../outside.js'],
    expected: { trigger: true, finding: true, verdicts: ['confirmed'], severity: { min: 'HIGH', max: 'HIGH' } } });
  try { validate(escRoot); } catch (e) { escapeThrew = e instanceof Invalid; }
  check('escaping fixture path is invalid', escapeThrew);

  let unknownThrew = false;
  try {
    score(evals, writeResults('unknown.json',
      [{ caseId: 'nope', triggered: true, finding: false, verdict: 'none', severity: 'NONE' }]));
  } catch (e) { unknownThrew = e instanceof Invalid; }
  check('unknown case in results is invalid', unknownThrew);

  fs.rmSync(root, { recursive: true, force: true });
  const failed = checks.filter((c) => !c.ok);
  return { ok: failed.length === 0, checks };
}

// ---- CLI -------------------------------------------------------------

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      if (key === 'self-test') args.selfTest = true;
      else if (['root', 'results', 'with', 'without'].includes(key)) {
        if (i + 1 >= argv.length) throw new Invalid('--' + key + ' needs a value');
        args[key] = argv[i + 1];
        i += 1;
      } else {
        // Never echo the flag text: it may be secret-shaped.
        throw new Invalid('unknown option (value redacted)');
      }
    } else {
      args._.push(arg);
    }
  }
  return args;
}

const USAGE = 'usage: eval-check.js validate|score --results <file>|' +
  'ablation --with <file> --without <file> [--root evals] | --self-test';

function main(argv) {
  // Pre-scan for unknown flags so no layer echoes flag text
  // (cliGate's duplicate-flag error names the flag): an unknown
  // flag is usage-only, 64, whatever it contains.
  const knownFlags = new Set(['--root', '--results', '--with',
    '--without', '--self-test', '--help', '-h']);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const name = arg.split('=')[0];
    if (!knownFlags.has(name)) {
      console.error(USAGE);
      return 64;
    }
    if (!arg.includes('=') &&
        ['--root', '--results', '--with', '--without'].includes(name)) {
      // A flag-shaped value token is invalid here (cliGate would
      // echo it in its error); usage-only instead.
      if (argv[i + 1] !== undefined && argv[i + 1].startsWith('--')) {
        console.error(USAGE);
        return 64;
      }
      i += 1; // skip the value token
    }
  }
  const gated = cliGate(argv, {
    valueFlags: ['--root', '--results', '--with', '--without'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  let args;
  try {
    args = parseArgs(gated.args);
  } catch (error) {
    console.error('eval-check: ' + error.message);
    return 64;
  }
  if (args.selfTest && gated.args.length === 1) {
    const result = selfTest();
    console.log(JSON.stringify(result, null, 2));
    return result.ok ? 0 : 1;
  }
  const command = args._[0];
  const allowedFlags = {
    validate: ['root'],
    score: ['root', 'results'],
    ablation: ['root', 'with', 'without'],
  }[command];
  if (allowedFlags) {
    for (const key of Object.keys(args)) {
      if (key !== '_' && key !== 'selfTest' &&
          !allowedFlags.includes(key)) {
        console.error('eval-check: --' + key +
          ' is not valid for ' + command);
        return 64;
      }
    }
  }
  const root = args.root || path.join(__dirname, '..', 'evals');
  try {
    if (command === 'validate' && args._.length === 1) {
      const report = validate(root);
      console.log(JSON.stringify(report, null, 2));
      return report.ok ? 0 : 10;
    }
    if (command === 'score' && args._.length === 1 && args.results) {
      const report = score(root, args.results);
      console.log(JSON.stringify(report, null, 2));
      if (report.missing.length > 0 || report.gaps.length > 0) return 10;
      return report.passed === report.cases ? 0 : 1;
    }
    if (command === 'ablation' && args._.length === 1 && args.with && args.without) {
      const report = ablation(root, args.with, args.without);
      console.log(JSON.stringify(report, null, 2));
      if (report.missing.withSkill.length > 0 ||
          report.missing.withoutSkill.length > 0 || report.gaps.length > 0) return 10;
      // Any axis regressing, or no axis improving: the skill is
      // not earning its context; that is a gate failure, not a
      // pass. A ceiling-equal axis (Δ=0 at 100%) is neutral.
      return report.earnsContext ? 0 : 1;
    }
    console.error(USAGE);
    return 64;
  } catch (error) {
    if (error instanceof Incomplete) {
      console.error('eval-check: incomplete: ' + error.message);
      return 10;
    }
    if (error instanceof Invalid) {
      console.error('eval-check: invalid: ' + error.message);
      return 64;
    }
    throw error;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = {
  validate, score, ablation, loadCases, selfTest, sanitizeRun, specGaps,
  KINDS, SEVERITIES, SPEC_HEADINGS, Invalid, Incomplete, main,
};
