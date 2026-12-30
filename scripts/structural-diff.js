#!/usr/bin/env node
'use strict';

// Structural baseline diff: what changed about the shape of the
// system between two snapshots — new entry points, weakened auth
// classification, new boundary crossings, coupling trend. Each new
// entry point or crossing is an incremental-audit trigger: the
// surface grew, so the audit scope grows with it, instead of the
// change slipping in under a baseline taken before it existed.
//
//   node scripts/structural-diff.js snapshot --root <repo>
//        [--out .loupe/structural-baseline.json]
//   node scripts/structural-diff.js diff --old <before.json>
//        --new <after.json> [--json]
//   node scripts/structural-diff.js --self-test
//
// A snapshot composes the entry-point inventory
// (scripts/entry-points.js) and the boundary report
// (scripts/boundaries.js): entry points (label/kind/classification/
// file), confirmed boundary/cycle findings (ruleId/component/
// invariant identity, not wording), and per-module Ca/Ce/Instability.
// Snapshots list attack surface: keep them private like other
// .loupe/ baselines, never commit or share them.
//
// Exit codes: snapshot 0 written (10 when the underlying scans had
// gaps or zero inspected), diff 0 no triggers, 1 triggers present
// (new entry point, weakened classification, new crossing), 10
// incomplete (either snapshot has gaps / zero inspected), 64
// invalid usage/input. Zero dependencies.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { inventoryEntryPoints } = require('./entry-points');
const { checkBoundaries, couplingTrend } = require('./boundaries');
const {
  CONTROL_OR_BIDI, isPlainObject, isRepoRelativePath,
  unknownKeyErrors, writeGuarded, cliGate, symlinkedRoot,
} = require('./lib');
const { parseJsonStrict } = require('./findings');

const MAX_BYTES = 16 * 1024 * 1024;
// Stronger classification = higher rank; a drop is a weakening
// trigger. review-required ranks with unauthenticated: unknown auth
// is not stronger than none.
const CLASS_RANK = {
  unauthenticated: 0, 'review-required': 0, authenticated: 1,
  'owner-scoped': 2, internal: 2, admin: 3,
};

class Invalid extends Error {}

function cleanText(value) {
  return String(value).replace(new RegExp(CONTROL_OR_BIDI.source, 'gu'), '?')
    .slice(0, 500);
}

// Identity text is never truncated at the display bound: two
// crossings differing only after char 500 used to snapshot to the
// same identity and diff clean. Long values keep a readable
// prefix plus a hash of the full untruncated value, so identity
// stays exact and bounded.
function identityText(value) {
  const cleaned = String(value)
    .replace(new RegExp(CONTROL_OR_BIDI.source, 'gu'), '?');
  if (cleaned.length <= 500) return cleaned;
  const hash = crypto.createHash('sha256').update(cleaned)
    .digest('hex').slice(0, 32);
  return cleaned.slice(0, 460) + '#sha256:' + hash;
}

function snapshotStructural(root, options = {}) {
  const inventory = inventoryEntryPoints(root);
  const boundaries = checkBoundaries(root, options.boundaries || {});
  const gaps = [
    ...inventory.gaps.map((gap) => ({ scope: 'entry-points',
      reason: identityText(gap.reason || gap.scope || 'gap') })),
    ...boundaries.gaps.map((gap) => ({ scope: 'boundaries',
      reason: identityText(gap.reason || gap.scope || 'gap') })),
  ];
  return {
    version: 1,
    kind: 'structural-baseline',
    generatedAt: (options.now || new Date()).toISOString(),
    filesInspected: {
      entryPoints: inventory.filesInspected,
      boundaries: boundaries.filesInspected,
    },
    entryPoints: inventory.entryPoints.map((entry) => ({
      label: identityText(entry.label),
      kind: identityText(entry.kind),
      classification: identityText(entry.classification),
      file: identityText(entry.file),
    })).sort((a, b) => a.label.localeCompare(b.label) ||
      a.file.localeCompare(b.file)),
    boundaryFindings: boundaries.findings
      .filter((finding) => finding.verdict === 'confirmed')
      .map((finding) => ({
        ruleId: identityText(finding.ruleId),
        component: identityText(finding.component),
        invariant: identityText(finding.invariant),
      })).sort((a, b) => a.ruleId.localeCompare(b.ruleId) ||
        a.component.localeCompare(b.component)),
    modules: boundaries.metrics.modules.map((mod) => ({
      module: identityText(mod.module), ca: mod.ca, ce: mod.ce,
      instability: mod.instability,
    })),
    gaps,
  };
}

function validateSnapshot(doc, label) {
  const errors = [];
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return [label + ': snapshot must be a JSON object'];
  }
  errors.push(...unknownKeyErrors(doc,
    ['version', 'kind', 'generatedAt', 'filesInspected',
      'entryPoints', 'boundaryFindings', 'modules', 'gaps'],
    label + ' snapshot'));
  if (doc.version !== 1) errors.push(label + ': version must be 1');
  if (doc.kind !== 'structural-baseline') {
    errors.push(label + ': kind must be "structural-baseline"');
  }
  // generatedAt is part of the snapshot contract: a missing,
  // non-string, or impossible date (2026-02-30) is invalid
  // input, not a snapshot of unknown provenance diffed clean.
  const generated = typeof doc.generatedAt === 'string' &&
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})$/
      .exec(doc.generatedAt);
  const generatedValid = generated &&
    !Number.isNaN(Date.parse(doc.generatedAt)) &&
    new Date(Date.UTC(+generated[1], +generated[2] - 1,
      +generated[3])).toISOString().slice(0, 10) ===
      doc.generatedAt.slice(0, 10) &&
    +generated[4] <= 23 && +generated[5] <= 59 &&
    +generated[6] <= 60;
  if (!generatedValid) {
    errors.push(label + ': generatedAt must be a valid ISO ' +
      'timestamp');
  } else if (Date.parse(doc.generatedAt) >
      Date.now() + 5 * 60 * 1000) {
    errors.push(label + ': generatedAt is in the future; a ' +
      'snapshot cannot be generated after it is read');
  }
  // filesInspected must name positive inspection counts: {} (or a
  // missing/non-integer count) used to defeat the zero-inspected
  // check and read as a clean diff of nothing.
  if (!isPlainObject(doc.filesInspected) ||
      unknownKeyErrors(doc.filesInspected,
        ['entryPoints', 'boundaries'], label + ' filesInspected').length ||
      !['entryPoints', 'boundaries'].every((field) =>
        Number.isInteger(doc.filesInspected[field]) &&
        doc.filesInspected[field] >= 0)) {
    errors.push(label + ': filesInspected must be ' +
      '{entryPoints: <count>, boundaries: <count>} with ' +
      'non-negative integer counts, no unknown fields');
  }
  for (const field of ['entryPoints', 'boundaryFindings', 'modules',
    'gaps']) {
    if (!Array.isArray(doc[field])) {
      errors.push(label + ': ' + field + ' must be an array');
    } else if (doc[field].length > 50000) {
      errors.push(label + ': ' + field + ' is unreasonably large');
    }
  }
  for (const field of ['boundaryFindings', 'modules', 'gaps']) {
    if (Array.isArray(doc[field]) && doc[field].some((entry) =>
      !entry || typeof entry !== 'object' || Array.isArray(entry))) {
      errors.push(label + ': ' + field + ' entries must be objects');
    }
  }
  if (Array.isArray(doc.boundaryFindings) &&
      doc.boundaryFindings.some((f) => f &&
        (typeof f.ruleId !== 'string' || !f.ruleId.trim() ||
         typeof f.component !== 'string' || !f.component.trim() ||
         typeof f.invariant !== 'string' ||
         !f.invariant.trim()))) {
    errors.push(label + ': boundaryFindings need non-empty ' +
      'ruleId/component/invariant strings');
  }
  if (Array.isArray(doc.entryPoints)) {
    for (const entry of doc.entryPoints) {
      if (!isPlainObject(entry) ||
          unknownKeyErrors(entry,
            ['label', 'kind', 'classification', 'file'],
            label + ' entryPoint').length ||
          typeof entry.label !== 'string' || !entry.label ||
          typeof entry.kind !== 'string' || !entry.kind ||
          typeof entry.file !== 'string' ||
          !isRepoRelativePath(entry.file) ||
          typeof entry.classification !== 'string' ||
          !Object.hasOwn(CLASS_RANK, entry.classification)) {
        errors.push(label + ': entryPoints need label + kind + ' +
          'repo-relative file + a known classification, no ' +
          'unknown fields');
        break;
      }
    }
  }
  if (Array.isArray(doc.gaps) && doc.gaps.some((gap) =>
    !isPlainObject(gap) ||
    unknownKeyErrors(gap, ['scope', 'reason'], label + ' gap').length ||
    typeof gap.scope !== 'string' || typeof gap.reason !== 'string')) {
    errors.push(label + ': gaps need scope/reason strings, no ' +
      'unknown fields');
  }
  if (Array.isArray(doc.modules) && doc.modules.some((mod) =>
    !isPlainObject(mod) ||
    unknownKeyErrors(mod, ['module', 'ca', 'ce', 'instability'],
      label + ' module').length ||
    typeof mod.module !== 'string' || !mod.module.trim() ||
    !Number.isInteger(mod.ca) || mod.ca < 0 ||
    !Number.isInteger(mod.ce) || mod.ce < 0 ||
    typeof mod.instability !== 'number' ||
    !Number.isFinite(mod.instability) ||
    mod.instability < 0 || mod.instability > 1)) {
    errors.push(label + ': modules need a non-empty module name, ' +
      'non-negative integer ca/ce, and instability in [0,1], ' +
      'no unknown fields');
  }
  if (Array.isArray(doc.modules) && doc.modules.some((mod) =>
    isPlainObject(mod) && Number.isInteger(mod.ca) && mod.ca >= 0 &&
    Number.isInteger(mod.ce) && mod.ce >= 0 &&
    typeof mod.instability === 'number' &&
    // Provably impossible extremes only: ce=0 forces I=0,
    // ca=0<ce forces I=1, ca=ce=0 forces I=0. Interior values
    // may come from a weighted producer and stay trend data.
    ((mod.ce === 0 && mod.instability > 0.001) ||
     (mod.ca === 0 && mod.ce > 0 && mod.instability < 0.999)))) {
    errors.push(label + ': module instability is inconsistent ' +
      'with ca/ce (instability must equal ce/(ca+ce))');
  }
  if (Array.isArray(doc.boundaryFindings) &&
      doc.boundaryFindings.some((f) => isPlainObject(f) &&
        unknownKeyErrors(f, ['ruleId', 'component', 'invariant'],
          label + ' boundaryFinding').length)) {
    errors.push(label + ': boundaryFindings carry unknown fields');
  }
  return errors;
}

function entryKey(entry) {
  // Identity includes the file: the same route label in two files is
  // two entry points; keying on kind+label alone collapsed them and
  // hid the second one's auth classification. JSON-tuple encoding is
  // collision-proof: a '|' delimiter key let components containing
  // '|' collide and hide a new entry point/crossing.
  return JSON.stringify([entry.file, entry.kind, entry.label]);
}
function crossingKey(finding) {
  return JSON.stringify([finding.ruleId, finding.component,
    finding.invariant]);
}

function diffStructural(oldDoc, newDoc) {
  const errors = [...validateSnapshot(oldDoc, 'old'),
    ...validateSnapshot(newDoc, 'new')];
  if (errors.length) throw new Invalid(errors.join('; '));
  // Duplicate identities within one snapshot must not collapse
  // silently: the weakest classification wins (an unauthenticated
  // duplicate beside an authenticated one is the surface an
  // attacker reaches), and the duplication itself is a gap.
  const duplicateGaps = [];
  const collapseEntries = (entries, which) => {
    const map = new Map();
    for (const entry of entries) {
      const key = entryKey(entry);
      const prior = map.get(key);
      if (!prior) { map.set(key, entry); continue; }
      duplicateGaps.push({ scope: 'structural-snapshot',
        reason: which + ' snapshot lists entry point ' +
          cleanText(entry.label) + ' in ' + cleanText(entry.file) +
          ' more than once; weakest ' +
          'classification kept, duplicate not silently dropped',
        snapshot: which });
      if (CLASS_RANK[entry.classification] <
          CLASS_RANK[prior.classification]) map.set(key, entry);
    }
    return map;
  };
  const oldEntries = collapseEntries(oldDoc.entryPoints, 'old');
  const newEntries = collapseEntries(newDoc.entryPoints, 'new');
  const pickEntry = (e) => ({
    label: cleanText(e.label), kind: cleanText(e.kind),
    classification: cleanText(e.classification),
    file: cleanText(e.file) });
  const newEntryPoints = [...newEntries.entries()]
    .filter(([key]) => !oldEntries.has(key)).map(([, e]) => pickEntry(e));
  const removedEntryPoints = [...oldEntries.entries()]
    .filter(([key]) => !newEntries.has(key)).map(([, e]) => pickEntry(e));
  const weakened = [];
  const strengthened = [];
  for (const [key, entry] of newEntries) {
    const before = oldEntries.get(key);
    if (!before) continue;
    const delta = CLASS_RANK[entry.classification] -
      CLASS_RANK[before.classification];
    // owner-scoped -> internal drops the per-owner gate even
    // though both rank alike: a weakening, not a lateral move.
    const ownerToInternal = before.classification ===
      'owner-scoped' && entry.classification === 'internal';
    const internalToOwner = before.classification ===
      'internal' && entry.classification === 'owner-scoped';
    if (delta < 0 || ownerToInternal) {
      weakened.push({ label: cleanText(entry.label), kind: cleanText(entry.kind),
        from: before.classification, to: entry.classification,
        file: cleanText(entry.file) });
    } else if (delta > 0 || internalToOwner) {
      strengthened.push({ label: cleanText(entry.label), kind: cleanText(entry.kind),
        from: before.classification, to: entry.classification,
        file: cleanText(entry.file) });
    }
  }
  // Duplicate crossings/modules collapse with a named gap, aligned
  // with duplicate entry points: a Map last-wins silently dropped
  // the duplicate (and, for modules, whichever metrics came first).
  const collapseCrossings = (findings, which) => {
    const map = new Map();
    for (const finding of findings) {
      const key = crossingKey(finding);
      if (!map.has(key)) { map.set(key, finding); continue; }
      duplicateGaps.push({ scope: 'structural-snapshot',
        reason: which + ' snapshot lists boundary crossing ' +
          cleanText(finding.ruleId) + ' at ' +
          cleanText(finding.component) +
          ' more than once; duplicate not silently dropped',
        snapshot: which });
    }
    return map;
  };
  const oldCrossings = collapseCrossings(oldDoc.boundaryFindings, 'old');
  const newCrossings = collapseCrossings(newDoc.boundaryFindings, 'new');
  const collapseModules = (modules, which) => {
    const map = new Map();
    for (const mod of modules) {
      if (!map.has(mod.module)) { map.set(mod.module, mod); continue; }
      duplicateGaps.push({ scope: 'structural-snapshot',
        reason: which + ' snapshot lists module ' +
          cleanText(mod.module) +
          ' more than once; first metrics kept, duplicate not ' +
          'silently dropped (last-wins hid the earlier metrics)',
        snapshot: which });
    }
    return [...map.values()];
  };
  const oldModules = collapseModules(oldDoc.modules, 'old');
  const newModules = collapseModules(newDoc.modules, 'new');
  const pickCrossing = (f) => ({
    ruleId: cleanText(f.ruleId), component: cleanText(f.component),
    invariant: cleanText(f.invariant) });
  const addedCrossings = [...newCrossings.entries()]
    .filter(([key]) => !oldCrossings.has(key))
    .map(([, f]) => pickCrossing(f));
  const resolvedCrossings = [...oldCrossings.entries()]
    .filter(([key]) => !newCrossings.has(key))
    .map(([, f]) => pickCrossing(f));
  const trend = couplingTrend(oldModules, newModules);
  const triggers = [
    ...newEntryPoints.map((entry) => ({ kind: 'new-entry-point',
      detail: entry.label + ' (' + entry.classification + ') in ' +
        entry.file,
      action: 'incremental audit: classify auth, name invariants, ' +
        'add coverage unit before this surface is baselined' })),
    ...weakened.map((entry) => ({ kind: 'weakened-classification',
      detail: entry.label + ': ' + entry.from + ' -> ' + entry.to,
      action: 'incremental audit: prove the weaker gate is ' +
        'intended, or restore the stronger one' })),
    ...addedCrossings.map((finding) => ({ kind: 'new-boundary-crossing',
      detail: finding.ruleId + ' at ' + finding.component,
      action: 'incremental design review: the crossing is a ' +
        'confirmed design finding until fixed or accepted via ADR' })),
  ];
  // Snapshot consistency: a producer snapshot that inspected
  // files but found no entry points records that as a gap, and
  // one that inspected boundaries lists modules. A crafted
  // snapshot claiming filesInspected > 0 with no entries/modules
  // and no gaps is not a clean empty surface; it is incomplete.
  const consistencyGaps = [];
  for (const [doc, which] of [[oldDoc, 'old'], [newDoc, 'new']]) {
    const gapScopes = new Set(doc.gaps.map((gap) => gap.scope));
    if (doc.filesInspected.entryPoints > 0 &&
        doc.entryPoints.length === 0 &&
        !gapScopes.has('entry-points')) {
      consistencyGaps.push({ scope: 'structural-snapshot',
        reason: which + ' snapshot claims ' +
          doc.filesInspected.entryPoints +
          ' entry-point file(s) inspected but lists no entry ' +
          'points and no entry-points gap; inconsistent snapshot, ' +
          'not a clean empty surface',
        snapshot: which });
    }
    if (doc.filesInspected.boundaries > 0 &&
        doc.modules.length === 0 &&
        !gapScopes.has('boundaries')) {
      consistencyGaps.push({ scope: 'structural-snapshot',
        reason: which + ' snapshot claims ' +
          doc.filesInspected.boundaries +
          ' boundary file(s) inspected but lists no modules and ' +
          'no boundaries gap; inconsistent snapshot',
        snapshot: which });
    }
    if (doc.filesInspected.entryPoints === 0 &&
        doc.entryPoints.length > 0) {
      consistencyGaps.push({ scope: 'structural-snapshot',
        reason: which + ' snapshot lists entry points but claims ' +
          'zero entry-point files inspected; inconsistent snapshot',
        snapshot: which });
    }
    if (doc.filesInspected.boundaries === 0 &&
        (doc.modules.length > 0 || doc.boundaryFindings.length > 0)) {
      consistencyGaps.push({ scope: 'structural-snapshot',
        reason: which + ' snapshot lists modules/crossings but ' +
          'claims zero boundary files inspected; inconsistent ' +
          'snapshot',
        snapshot: which });
    }
  }
  if (Date.parse(newDoc.generatedAt) <
      Date.parse(oldDoc.generatedAt)) {
    consistencyGaps.push({ scope: 'structural-snapshot',
      reason: 'new snapshot generatedAt (' + newDoc.generatedAt +
        ') is older than old snapshot generatedAt (' +
        oldDoc.generatedAt + '); diff direction is not ' +
        'trustworthy',
      snapshot: 'new' });
  }
  // A large instability jump is a coupling regime change, not
  // trend noise: named gap (incomplete), never a clean diff.
  const instabilityGaps = trend.modules
    .filter((mod) => mod.instability.delta !== null &&
      Math.abs(mod.instability.delta) >= 0.5)
    .map((mod) => ({ scope: 'structural-snapshot',
      reason: 'module ' + cleanText(mod.module) +
        ' instability jumped ' + mod.instability.before +
        ' -> ' + mod.instability.after +
        ' (delta ' + mod.instability.delta +
        '); coupling regime changed, re-audit before ' +
        'baselining',
      snapshot: 'new' }));
  const gaps = [
    ...duplicateGaps,
    ...consistencyGaps,
    ...instabilityGaps,
    ...oldDoc.gaps.map((g) => ({ scope: cleanText(g.scope),
      reason: cleanText(g.reason), snapshot: 'old' })),
    ...newDoc.gaps.map((g) => ({ scope: cleanText(g.scope),
      reason: cleanText(g.reason), snapshot: 'new' }))];
  const zeroInspected = [oldDoc, newDoc].some((doc) =>
    !isPlainObject(doc.filesInspected) ||
    !(doc.filesInspected.entryPoints > 0) ||
    !(doc.filesInspected.boundaries > 0));
  const exitCode = triggers.length ? 1
    : (gaps.length || zeroInspected) ? 10 : 0;
  return {
    version: 1,
    kind: 'structural-diff',
    triggers,
    newEntryPoints,
    removedEntryPoints,
    weakened,
    strengthened,
    addedCrossings,
    resolvedCrossings,
    couplingTrend: trend,
    gaps,
    zeroInspected,
    exitCode,
    limits: [
      'Entry-point identity is file+kind+label from a heuristic ' +
        'inventory; a renamed or moved route reads as removed+new, ' +
        'which errs toward re-audit, never toward silence.',
      'Coupling trend is evidence, not a gate; only new surface, ' +
        'weakened classification, and new crossings trigger.',
    ],
  };
}

function readSnapshot(file, label) {
  let stat;
  try { stat = fs.lstatSync(file); } catch (_) {
    throw new Invalid(label + ' snapshot does not exist: ' + file);
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Invalid(label + ' snapshot must be a regular file');
  }
  if (stat.size > MAX_BYTES) {
    throw new Invalid(label + ' snapshot exceeds size cap');
  }
  try {
    return parseJsonStrict(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    throw new Invalid(label + ' snapshot is not valid JSON');
  }
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-structural-'));
  try {
    fs.mkdirSync(path.join(root, 'src', 'domain'), { recursive: true });
    fs.mkdirSync(path.join(root, 'src', 'infra'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src', 'routes.js'),
      "router.post('/transfer', requireAuth, handler);\n");
    fs.writeFileSync(path.join(root, 'src', 'domain', 'order.js'),
      "import { helper } from './helper.js';\nexport const o = helper;\n");
    fs.writeFileSync(path.join(root, 'src', 'domain', 'helper.js'),
      'export const helper = 1;\n');
    fs.writeFileSync(path.join(root, 'src', 'infra', 'db.js'),
      'export const db = {};\n');
    const config = { version: 1, rules: [
      { id: 'domain-no-infra', from: 'src/domain/**',
        to: 'src/infra/**' }] };
    const before = snapshotStructural(root,
      { boundaries: { config } });
    // Grow the surface: new route + a boundary crossing.
    fs.writeFileSync(path.join(root, 'src', 'routes.js'),
      "router.post('/transfer', requireAuth, handler);\n" +
      "router.post('/admin/export', handler);\n");
    fs.writeFileSync(path.join(root, 'src', 'domain', 'order.js'),
      "import { db } from '../infra/db.js';\nexport const o = db;\n");
    const after = snapshotStructural(root, { boundaries: { config } });
    const diff = diffStructural(before, after);
    const same = diffStructural(before, before);
    const weakenedDoc = JSON.parse(JSON.stringify(before));
    weakenedDoc.entryPoints[0].classification = 'unauthenticated';
    const weakened = diffStructural(before, weakenedDoc);
    const checks = [
      ['snapshot captures entry points + modules',
        before.entryPoints.length >= 1 && before.modules.length >= 1],
      ['new entry point is a trigger',
        diff.triggers.some((t) => t.kind === 'new-entry-point')],
      ['new boundary crossing is a trigger',
        diff.triggers.some((t) => t.kind === 'new-boundary-crossing')],
      ['triggers exit 1', diff.exitCode === 1],
      ['identical snapshots: no triggers',
        same.triggers.length === 0],
      ['weakened classification triggers',
        weakened.triggers.some((t) =>
          t.kind === 'weakened-classification')],
      ['coupling trend present',
        diff.couplingTrend.modules.length >= 1],
    ];
    const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
    if (failed.length) {
      console.error('structural-diff self-test FAILED: ' +
        failed.join('; '));
      return 1;
    }
    console.log('structural-diff self-test: ok (' + checks.length +
      ' checks)');
    return 0;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const USAGE = 'usage: structural-diff.js snapshot --root <repo> ' +
  '[--out <file>] | diff --old <before.json> --new <after.json> ' +
  '[--json] | --self-test';

function main(argv) {
  const gated = cliGate(argv, {
    valueFlags: ['--root', '--out', '--old', '--new'],
    boolFlags: ['--json'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  const args = gated.args;
  const command = args[0];
  if (command === '--self-test' && args.length === 1) return selfTest();
  if (!['snapshot', 'diff'].includes(command)) {
    console.error(USAGE);
    return 64;
  }
  const options = {};
  for (let i = 1; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--json') { options.json = true; continue; }
    const key = { '--root': 'root', '--out': 'out', '--old': 'old',
      '--new': 'new' }[arg];
    if (!key) {
      console.error('structural-diff: unknown or valueless flag ' + arg);
      return 64;
    }
    options[key] = args[i + 1];
    i += 1;
  }
  const allowedFlags = command === 'snapshot'
    ? ['root', 'out'] : ['old', 'new', 'json'];
  for (const key of Object.keys(options)) {
    if (!allowedFlags.includes(key)) {
      // Never echo the flag name: it may be secret-shaped.
      console.error('structural-diff: a flag (name redacted) ' +
        'is not valid for ' + command);
      return 64;
    }
  }
  try {
    if (command === 'snapshot') {
      const root = path.resolve(options.root || '.');
      let rootStat;
      try { rootStat = fs.lstatSync(root); } catch (_) {
        throw new Invalid('--root does not exist: ' + root);
      }
      if (symlinkedRoot(options.root || '.')) {
        throw new Invalid('--root is a symlink (or ' +
          'traverses one); refusing to follow it (pass ' +
          'the real directory): ' + (options.root || '.'));
      }
      if (!rootStat.isDirectory()) {
        throw new Invalid('--root is not a directory: ' + root);
      }
      const snapshot = snapshotStructural(root);
      const text = JSON.stringify(snapshot, null, 2) + '\n';
      if (options.out) {
        const target = path.resolve(root, options.out);
        const relOut = path.relative(root, target);
        if (relOut.startsWith('..' + path.sep) || relOut === '..' ||
            path.isAbsolute(relOut)) {
          throw new Invalid('--out must stay inside --root');
        }
        writeGuarded(target, text, { force: true, root });
        console.error('structural-diff: snapshot ' +
          snapshot.entryPoints.length + ' entry point(s), ' +
          snapshot.boundaryFindings.length + ' crossing(s), ' +
          snapshot.gaps.length + ' gap(s) -> ' + options.out +
          ' (private: lists attack surface, do not commit)');
      } else {
        process.stdout.write(text);
      }
      return snapshot.gaps.length ? 10 : 0;
    }
    if (!options.old || !options.new) {
      console.error('structural-diff diff needs --old and --new');
      return 64;
    }
    const diff = diffStructural(
      readSnapshot(path.resolve(options.old), 'old'),
      readSnapshot(path.resolve(options.new), 'new'));
    if (options.json) {
      console.log(JSON.stringify(diff, null, 2));
    } else {
      console.log('structural-diff: ' + diff.triggers.length +
        ' trigger(s), ' + diff.resolvedCrossings.length +
        ' resolved crossing(s), ' + diff.gaps.length + ' gap(s)');
      for (const trigger of diff.triggers) {
        console.log('trigger [' + trigger.kind + '] ' +
          trigger.detail + ' — ' + trigger.action);
      }
      for (const mod of diff.couplingTrend.modules) {
        if (mod.ca.delta || mod.ce.delta) {
          console.log('trend ' + cleanText(mod.module) + ': Ca ' +
            mod.ca.before + '->' + mod.ca.after + ', Ce ' +
            mod.ce.before + '->' + mod.ce.after + ', I ' +
            mod.instability.before + '->' + mod.instability.after);
        }
      }
    }
    return diff.exitCode;
  } catch (error) {
    if (error instanceof Invalid ||
        /symlink|refusing/.test(error.message)) {
      console.error('structural-diff: invalid: ' + error.message);
      return 64;
    }
    throw error;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = {
  snapshotStructural, diffStructural, validateSnapshot, entryKey,
  selfTest, Invalid, main,
};
