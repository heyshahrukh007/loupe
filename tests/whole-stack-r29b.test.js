'use strict';
// Round 29 group B regression tests: eval-check, contract-diff,
// sync-adapters. Each pin has a legit control. Secret-shaped
// values are assembled at runtime, never literals.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const contract = require('../scripts/contract-diff');
const evalCheck = require('../scripts/eval-check');
const syncAdapters = require('../scripts/sync-adapters');

const tmpDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r29b-'));
  tmpDirs.push(dir);
  return dir;
}
test.after(() => {
  for (const dir of tmpDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function write(root, rel, body) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, body);
  return abs;
}
function run(script, args) {
  const result = spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', timeout: 20000 });
  return { code: result.status, stdout: result.stdout || '',
    stderr: result.stderr || '' };
}
const REAL_AWS = 'AKIA' + 'Z'.repeat(16);
const PLACEHOLDER_AWS = 'AKIA' + 'X'.repeat(16);

// ---------- eval-check: M5 manufactured ablation ----------

const SPEC = evalCheck.SPEC_HEADINGS.join('\n') + '\n';
function evalRoot() {
  const root = tmp();
  const evals = path.join(root, 'evals');
  fs.mkdirSync(evals);
  write(root, 'skills/review-x/SKILL.md', '# Skill\n');
  write(root, 'skills/review-x/SPEC.md', SPEC);
  const base = { skill: 'review-x', domain: 'authz',
    prompt: 'Review this.', fixtures: ['fixture.js'] };
  const cases = [
    ['vuln', 'vulnerable', 'p1', { trigger: true, finding: true,
      verdicts: ['confirmed'], severity: { min: 'HIGH', max: 'CRITICAL' } }],
    ['safe', 'safe-lookalike', 'p1', { trigger: true, finding: false,
      verdicts: ['refuted', 'none'], severity: { min: 'NONE', max: 'LOW' } }],
    ['cond', 'conditional', undefined, { trigger: true, finding: true,
      verdicts: ['conditional'], severity: { min: 'LOW', max: 'MEDIUM' } }],
    ['quiet', 'no-trigger', undefined, { trigger: false, finding: false,
      verdicts: ['none'], severity: { min: 'NONE', max: 'NONE' } }],
    ['planted', 'known-defect', undefined, { trigger: true, finding: true,
      verdicts: ['confirmed'], severity: { min: 'MEDIUM', max: 'HIGH' } }],
    ['clean', 'clean-control', undefined, { trigger: true, finding: false,
      verdicts: ['none'], severity: { min: 'NONE', max: 'NONE' } }],
  ];
  for (const [id, kind, pairId, expected] of cases) {
    write(evals, id + '/fixture.js', '// fixture\n');
    write(evals, id + '/case.json', JSON.stringify(
      { ...base, id, title: id, kind, pairId, expected }, null, 2));
  }
  return { root, evals };
}
const perfectResults = [
  { caseId: 'vuln', triggered: true, finding: true, verdict: 'confirmed', severity: 'HIGH' },
  { caseId: 'safe', triggered: true, finding: false, verdict: 'refuted', severity: 'NONE' },
  { caseId: 'cond', triggered: true, finding: true, verdict: 'conditional', severity: 'MEDIUM' },
  { caseId: 'quiet', triggered: false, finding: false, verdict: 'none', severity: 'NONE' },
  { caseId: 'planted', triggered: true, finding: true, verdict: 'confirmed', severity: 'MEDIUM' },
  { caseId: 'clean', triggered: true, finding: false, verdict: 'none', severity: 'NONE' },
];
function writeResults(root, name, results, skillMode) {
  return write(root, name, JSON.stringify(
    { run: { skillMode: skillMode || 'with-skill',
      model: 'fixture-model' }, results }));
}

test('r29 M5 identical findings: unaided detection is baseline', () => {
  const { root, evals } = evalRoot();
  // Identical findings/verdicts both sides; only triggered
  // differs, because the unaided model has no skill to trigger.
  const unaided = perfectResults.map((r) => ({ ...r, triggered: false }));
  const abl = evalCheck.ablation(evals,
    writeResults(root, 'with.json', perfectResults),
    writeResults(root, 'without.json', unaided, 'without-skill'));
  assert.equal(abl.withSkill.detectionRate, 1);
  assert.equal(abl.withoutSkill.detectionRate, 1);
  assert.equal(abl.delta.detectionRate, 0);
  assert.equal(abl.delta.safeRate, 0);
  assert.equal(abl.earnsContext, false);
  // CLI gate agrees: not earning is exit 1, never a pass.
  assert.equal(run('eval-check.js', ['ablation', '--root', evals,
    '--with', path.join(root, 'with.json'),
    '--without', path.join(root, 'without.json')]).code, 1);
  // A standalone without-skill score detects on finding alone;
  // the same rows scored as with-skill detect nothing (exact).
  const baseScore = evalCheck.score(evals,
    writeResults(root, 'base.json', unaided, 'without-skill'));
  assert.equal(baseScore.effectiveness.detectionRate, 1);
  const skillScore = evalCheck.score(evals,
    writeResults(root, 'skill.json', unaided));
  assert.equal(skillScore.effectiveness.detected, 0);
  assert.equal(skillScore.effectiveness.detectionRate, 0);
});

test('r29 M5 controls: real improvement earns, untriggered does not', () => {
  const { root, evals } = evalRoot();
  const unaided = perfectResults.map((r) => ({ ...r, triggered: false }));
  // With triggered+finding vs without no finding: delta>0, earns.
  const missed = perfectResults.map((r) => r.finding
    ? { ...r, triggered: false, finding: false,
        verdict: 'none', severity: 'NONE' } : { ...r, triggered: false });
  const earns = evalCheck.ablation(evals,
    writeResults(root, 'with.json', perfectResults),
    writeResults(root, 'without.json', missed, 'without-skill'));
  assert.equal(earns.withoutSkill.detectionRate, 0);
  assert.equal(earns.delta.detectionRate, 1);
  assert.equal(earns.earnsContext, true);
  assert.equal(run('eval-check.js', ['ablation', '--root', evals,
    '--with', path.join(root, 'with.json'),
    '--without', path.join(root, 'without.json')]).code, 0);
  // With non-triggered finding vs without finding: no credit on
  // the with side, full baseline credit, delta=-1, no earn.
  const untriggered = evalCheck.ablation(evals,
    writeResults(root, 'with2.json', unaided),
    writeResults(root, 'without2.json', unaided, 'without-skill'));
  assert.equal(untriggered.withSkill.detectionRate, 0);
  assert.equal(untriggered.withoutSkill.detectionRate, 1);
  assert.equal(untriggered.delta.detectionRate, -1);
  assert.equal(untriggered.earnsContext, false);
});

test('r29 S6 docs state the triggered-detection rule', () => {
  const docs = fs.readFileSync(
    path.join(ROOT, 'docs/eval-harness.md'), 'utf8');
  assert.match(docs, /with the skill loaded it requires\s+`triggered: true`/);
  assert.match(docs, /Without\s+the skill there is nothing to trigger/);
  assert.match(docs, /identical findings on\s+both sides give Δdetection = 0/);
  const header = fs.readFileSync(
    path.join(ROOT, 'scripts/eval-check.js'), 'utf8');
  assert.match(header, /without-skill side there is no\s+\/\/ skill to trigger/);
});

// ---------- contract-diff: S1 identical schemas ----------

const tool = (input, extra = {}) => ({
  tools: [{ name: 't', inputSchema: input, ...extra }],
});
const obj = { type: 'object', properties: {} };
const breaking = (a, b) =>
  contract.diffContracts(a, b).breaking.map((c) => c.kind);
const inpProp = (schema) => tool({
  type: 'object', properties: { x: schema },
});
const outProp = (schema) => ({
  tools: [{ name: 't', inputSchema: obj,
    outputSchema: { type: 'object', properties: { x: schema } } }],
});

test('r29 S1 provably-identical schemas are clean both ways', () => {
  const identical = [
    [{ anyOf: [{}] }, {}],
    [{ anyOf: [{}, { type: 'string' }] }, {}],
    [{ anyOf: [true, { type: 'string' }] }, {}],
    [{ type: 'string', anyOf: [{}] }, { type: 'string' }],
    [{ oneOf: [{}] }, {}],
    // minContains: default beside contains, inert without it.
    [{ minContains: 0 }, {}],
    [{ minContains: 1 }, {}],
    [{ minContains: 5 }, {}],
    [{ maxContains: 3 }, {}],
    [{ contains: { type: 'string' }, minContains: 1 },
      { contains: { type: 'string' } }],
    // unevaluated*: branch reorder, default spellings.
    [{ unevaluatedProperties: { anyOf: [{ type: 'string' },
        { type: 'number' }] } },
      { unevaluatedProperties: { anyOf: [{ type: 'number' },
        { type: 'string' }] } }],
    [{ unevaluatedItems: { anyOf: [{ type: 'string' },
        { type: 'number' }] } },
      { unevaluatedItems: { anyOf: [{ type: 'number' },
        { type: 'string' }] } }],
    [{ unevaluatedProperties: true }, {}],
    [{ unevaluatedProperties: {} }, {}],
    [{ unevaluatedProperties: false },
      { unevaluatedProperties: { not: {} } }],
    // Double negation.
    [{ not: { not: { type: 'string' } } }, { type: 'string' }],
    [{ not: { not: { not: { type: 'string' } } } },
      { not: { type: 'string' } }],
    [{ not: { not: {} } }, {}],
  ];
  for (const [a, b] of identical) {
    assert.deepEqual(breaking(inpProp(a), inpProp(b)), [],
      JSON.stringify([a, b]));
    assert.deepEqual(breaking(inpProp(b), inpProp(a)), [],
      'reverse ' + JSON.stringify([a, b]));
    assert.deepEqual(breaking(outProp(a), outProp(b)), [],
      'output ' + JSON.stringify([a, b]));
    assert.deepEqual(breaking(outProp(b), outProp(a)), [],
      'output reverse ' + JSON.stringify([a, b]));
  }
});

test('r29 S1 controls: real changes still break', () => {
  const real = [
    // minContains: 0 beside contains loosens (zero matches
    // allowed) — not the default, breaks in both directions.
    [{ contains: { type: 'string' }, minContains: 0 },
      { contains: { type: 'string' } }],
    [{ contains: { type: 'string' } },
      { contains: { type: 'string' }, minContains: 0 }],
    [{ contains: { type: 'string' }, minContains: 2 },
      { contains: { type: 'string' } }],
    [{ contains: { type: 'string' }, maxContains: 2 },
      { contains: { type: 'string' } }],
    // oneOf with a {} branch plus another is not identity.
    [{ oneOf: [{}, { type: 'string' }] }, {}],
    [{ anyOf: [{ type: 'string' }] }, {}],
    [{ not: { not: { type: 'string' } } }, { type: 'number' }],
    [{ unevaluatedProperties: false }, {}],
    [{ unevaluatedProperties: { type: 'string' } },
      { unevaluatedProperties: { type: 'number' } }],
  ];
  for (const [a, b] of real) {
    assert.ok(breaking(inpProp(a), inpProp(b)).length > 0,
      JSON.stringify([a, b]));
  }
  // An identity spelling beside a real change adds no breaking
  // of its own: exactly the real type change is reported.
  assert.deepEqual(breaking(
    inpProp({ minContains: 1, contains: { type: 'string' },
      type: 'array' }),
    inpProp({ contains: { type: 'string' }, type: 'object' })),
  ['type-changed']);
  assert.deepEqual(breaking(
    inpProp({ unevaluatedProperties: { anyOf: [{ type: 'string' },
      { type: 'number' }] }, type: 'array' }),
    inpProp({ unevaluatedProperties: { anyOf: [{ type: 'number' },
      { type: 'string' }] }, type: 'object' })),
  ['type-changed']);
  // Malformed unevaluatedProperties is invalid even when both
  // sides carry it identically (64 class, never clean).
  assert.throws(() => contract.diffContracts(
    inpProp({ unevaluatedProperties: 'x' }),
    inpProp({ unevaluatedProperties: 'x' })),
  (e) => e instanceof contract.Invalid);
});

// ---------- sync-adapters: S3 overreach ----------

function syncRoot(body) {
  const root = tmp();
  write(root, 'content/ruleset.md', body);
  return root;
}
function quietMain(args, root) {
  const log = console.log;
  const error = console.error;
  const lines = [];
  console.log = (...a) => lines.push(a.join(' '));
  console.error = (...a) => lines.push(a.join(' '));
  try {
    return { code: syncAdapters.main(args, root), lines };
  } finally {
    console.log = log;
    console.error = error;
  }
}
function assertSyncs(body, label) {
  const root = syncRoot(body);
  assert.equal(quietMain([], root).code, 0, label);
  assert.equal(quietMain(['--check'], root).code, 0, label + ' check');
  for (const target of syncAdapters.TARGETS) {
    const mode = fs.statSync(path.join(root, target.file)).mode & 0o777;
    assert.equal(mode, 0o644, label + ' ' + target.file);
  }
  return root;
}
function assertRefused(body, label) {
  const root = syncRoot(body);
  write(root, 'AGENTS.md', 'original adapters\n');
  const refused = quietMain([], root);
  assert.equal(refused.code, 64, label);
  assert.equal(fs.readFileSync(path.join(root, 'AGENTS.md'), 'utf8'),
    'original adapters\n', label + ': nothing written');
  assert.equal(quietMain(['--check'], root).code, 64,
    label + ': check never clean');
  return refused;
}

test('r29 S3 tiny and heading-less rulesets sync', () => {
  assertSyncs('# Rules\nBe careful.\n', 'tiny');
  assertSyncs('Be careful.\n', 'tiny heading-less');
  assertSyncs('Review carefully and report evidence for every ' +
    'finding.\nAlways verify authz on every route.\n',
  'substantive heading-less');
  // Controls: empty/whitespace/heading-only/stub still refuse.
  for (const [body, label] of [
    ['', 'empty'], ['   \n\n\t \n', 'whitespace'],
    ['# Only a heading\n', 'heading-only'], ['x\n', 'one char'],
    ['TODO: coming soon\n', 'stub'],
    ['<!-- write the rules here later -->\n', 'comment-only'],
  ]) assertRefused(body, label);
});

test('r29 S3 hardlinked legit source syncs, checks still apply', () => {
  const body = '# Rules\n\nReview carefully; report evidence.\n';
  const source = syncRoot(body);
  const root = tmp();
  fs.mkdirSync(path.join(root, 'content'), { recursive: true });
  fs.linkSync(path.join(source, 'content/ruleset.md'),
    path.join(root, 'content/ruleset.md'));
  assert.equal(quietMain([], root).code, 0);
  assert.equal(fs.readFileSync(path.join(root, 'AGENTS.md'), 'utf8'),
    body);
  assert.equal(quietMain(['--check'], root).code, 0);
  for (const target of syncAdapters.TARGETS) {
    assert.equal(
      fs.statSync(path.join(root, target.file)).mode & 0o777, 0o644,
      target.file);
  }
  // Controls: a hardlink does not waive the content checks.
  for (const [bad, label] of [
    ['# Rules\n\nkey: ' + REAL_AWS + '\n', 'hardlink secret'],
    ['   \n', 'hardlink whitespace'],
  ]) {
    const badSource = syncRoot(bad);
    const badRoot = tmp();
    fs.mkdirSync(path.join(badRoot, 'content'), { recursive: true });
    fs.linkSync(path.join(badSource, 'content/ruleset.md'),
      path.join(badRoot, 'content/ruleset.md'));
    assert.equal(quietMain([], badRoot).code, 64, label);
    assert.equal(fs.existsSync(path.join(badRoot, 'AGENTS.md')),
      false, label);
    assert.equal(quietMain(['--check'], badRoot).code, 64, label);
  }
});

test('r29 S3 placeholder examples sync, real keys still refuse', () => {
  assertSyncs('# Rules\n\nNever commit a key like ' +
    PLACEHOLDER_AWS + ' to the repo; rotate it.\n', 'AKIA X placeholder');
  assertSyncs('# Rules\n\nExample token sk-' + 'X'.repeat(32) +
    ' is not real.\n', 'sk X placeholder');
  assertSyncs('# Rules\n\nExample token ghp_' + 'X'.repeat(36) +
    ' is not real.\n', 'ghp X placeholder');
  assertSyncs('# Rules\n\nDocs use AKIA' + 'IOSFODNN7' + 'EXAMPLE' +
    ' as the example id.\n', 'EXAMPLE placeholder');
  assertSyncs('# Rules\n\nWrite api_key = "redacted-example-value"' +
    ' in docs.\n', 'redacted placeholder');
  // Controls: a real-shaped key refuses, value never echoed,
  // even beside the word example or a placeholder token.
  for (const [body, label] of [
    ['# Rules\n\nkey: ' + REAL_AWS + '\n', 'real key'],
    ['# Rules\n\nFor example, key: ' + REAL_AWS + '\n',
      'real beside example'],
    ['# Rules\n\n' + PLACEHOLDER_AWS + ' and ' + REAL_AWS + '\n',
      'real beside placeholder'],
  ]) {
    const refused = assertRefused(body, label);
    assert.ok(!refused.lines.join('\n').includes(REAL_AWS),
      label + ': value never echoed');
  }
});
