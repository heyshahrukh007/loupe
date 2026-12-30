'use strict';
// Round 28 group B regression tests: contract-diff, eval-check,
// sync-adapters, supply-chain. Each pin has a legit control.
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
const supply = require('../scripts/supply-chain');

const tmpDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r28b-'));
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
// Secret-shaped values assembled at runtime, never literals.
const FAKE_AWS = 'AKIA' + 'Z'.repeat(16);
const FAKE_GH = 'ghp_' + 'A1'.repeat(20);

// ---------- contract-diff ----------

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

test('r28 M2 annotation defaults: destructive/openWorld default true', () => {
  // Absent (effective true/true) -> explicit false/false flips.
  assert.deepEqual(breaking(tool(obj),
    tool(obj, { annotations: { destructiveHint: false } })),
    ['tool-effect-changed']);
  assert.deepEqual(breaking(tool(obj),
    tool(obj, { annotations: { openWorldHint: false } })),
    ['tool-effect-changed']);
  // Controls: spelling the MCP default is no change, either way.
  assert.deepEqual(breaking(tool(obj),
    tool(obj, { annotations: { openWorldHint: true,
      destructiveHint: true, readOnlyHint: false,
      idempotentHint: false } })), []);
  assert.deepEqual(breaking(
    tool(obj, { annotations: { destructiveHint: true } }),
    tool(obj)), []);
  // readOnly/idempotent default false: absent -> true flips.
  assert.deepEqual(breaking(tool(obj),
    tool(obj, { annotations: { readOnlyHint: true } })),
    ['tool-effect-changed']);
  assert.deepEqual(breaking(tool(obj),
    tool(obj, { annotations: { idempotentHint: true } })),
    ['tool-effect-changed']);
});

test('r28 M3 const beside enum is compared (input and output)', () => {
  const a = { enum: ['a', 'b'], const: 'a' };
  const b = { enum: ['a', 'b'], const: 'b' };
  assert.deepEqual(breaking(inpProp(a), inpProp(b)), ['const-changed']);
  assert.deepEqual(breaking(outProp(a), outProp(b)), ['const-changed']);
  // Const dropped beside the same enum widens the effective set.
  assert.ok(breaking(outProp(a),
    outProp({ enum: ['a', 'b'] })).length > 0);
  // Controls: identical const+enum clean; enum-only change judged.
  assert.deepEqual(breaking(inpProp(a), inpProp({ ...a })), []);
  assert.deepEqual(breaking(inpProp({ enum: ['a', 'b'] }),
    inpProp({ enum: ['a', 'b', 'c'] })), []);
});

test('r28 M4 catastrophic patternProperties/pattern refused, no hang', () => {
  const evil = {
    type: 'object',
    patternProperties: { '(a+)+$': { type: 'string' } },
    properties: { ['a'.repeat(40)]: { type: 'string' } },
  };
  const started = Date.now();
  assert.throws(() => contract.diffContracts(tool(evil), tool(evil)),
    (e) => e instanceof contract.Invalid &&
      /catastrophic/.test(e.message));
  assert.ok(Date.now() - started < 2000, 'must not hang');
  // Same guard on the pattern keyword.
  assert.throws(() => contract.diffContracts(
    inpProp({ type: 'string', pattern: '(a+)+$' }),
    inpProp({ type: 'string', pattern: '(a+)+$' })),
    /catastrophic/);
  // Control: an ordinary pattern diffs normally.
  assert.deepEqual(breaking(
    inpProp({ type: 'string', pattern: '^[a-z]+$' }),
    inpProp({ type: 'string', pattern: '^[a-z]+$' })), []);
  assert.ok(breaking(
    inpProp({ type: 'string', pattern: '^[a-z]+$' }),
    inpProp({ type: 'string', pattern: '^[0-9]+$' })).length > 0);
});

test('r28 M5 identically malformed snapshots are invalid (64)', () => {
  const malformed = [
    { tools: [{ name: 't' }] },
    tool({ type: 'string' }),
    tool({ type: 'object', properties: {
      x: { type: 'string', pattern: '[' } } }),
    tool({ type: 'object', properties: {
      x: { type: 'string', minLength: -1 } } }),
    tool({ type: 'object', properties: {
      x: { type: 'number', multipleOf: 0 } } }),
    tool({ type: 'object', properties: {
      x: { type: 'array', minItems: 1.5 } } }),
    { schemas: { S: { type: 'string', maxLength: -2 } } },
  ];
  for (const doc of malformed) {
    assert.throws(() => contract.diffContracts(doc, doc),
      (e) => e instanceof contract.Invalid, JSON.stringify(doc));
  }
  // CLI surface: identical malformed files exit 64, not 0.
  const dir = tmp();
  const file = write(dir, 'snap.json',
    JSON.stringify({ tools: [{ name: 't' }] }));
  assert.equal(run('contract-diff.js', [file, file]).code, 64);
  // Control: valid identical snapshots exit 0 / no breaking.
  const good = write(dir, 'good.json', JSON.stringify(tool(obj)));
  assert.equal(run('contract-diff.js', [good, good]).code, 0);
  assert.deepEqual(breaking(tool(obj), tool(obj)), []);
});

test('r28 S3 provably-identical schemas are not breaking', () => {
  const identical = [
    // Composition reorder, all three kinds.
    [{ anyOf: [{ type: 'string' }, { type: 'number' }] },
      { anyOf: [{ type: 'number' }, { type: 'string' }] }],
    [{ allOf: [{ type: 'string' }, { minLength: 2 }] },
      { allOf: [{ minLength: 2 }, { type: 'string' }] }],
    [{ oneOf: [{ type: 'string' }, { type: 'number' }] },
      { oneOf: [{ type: 'number' }, { type: 'string' }] }],
    // Duplicate anyOf branch.
    [{ anyOf: [{ type: 'string' }] },
      { anyOf: [{ type: 'string' }, { type: 'string' }] }],
    // Identity branches / constraints added.
    [{ type: 'string' }, { type: 'string', allOf: [{}] }],
    [{ type: 'string' }, { type: 'string', not: false }],
    [{ type: 'string' }, { type: 'string', pattern: '' }],
    [{ type: 'string' }, { type: 'string', pattern: '.*' }],
    [{ type: 'string' }, { type: 'string', minLength: 0 }],
    [{ type: 'array' }, { type: 'array', minItems: 0 }],
    [{ type: 'object' }, { type: 'object', minProperties: 0 }],
    // Full type union ≡ absent type.
    [{}, { type: ['string', 'number', 'integer', 'boolean',
      'object', 'array', 'null'] }],
  ];
  for (const [a, b] of identical) {
    assert.deepEqual(breaking(inpProp(a), inpProp(b)), [],
      JSON.stringify([a, b]));
    assert.deepEqual(breaking(inpProp(b), inpProp(a)), [],
      'reverse ' + JSON.stringify([a, b]));
    // Output direction: identity is identity there too.
    assert.deepEqual(breaking(outProp(a), outProp(b)), [],
      'output ' + JSON.stringify([a, b]));
  }
  // Controls: real composition/constraint changes still break.
  assert.ok(breaking(
    inpProp({ anyOf: [{ type: 'string' }] }),
    inpProp({ anyOf: [{ type: 'number' }] })).length > 0);
  assert.ok(breaking(
    inpProp({ oneOf: [{ type: 'string' }] }),
    inpProp({ oneOf: [{ type: 'string' }, { type: 'string' }] }))
    .length > 0, 'duplicate oneOf branch is not identity');
  assert.ok(breaking(inpProp({ type: 'string' }),
    inpProp({ type: 'string', minLength: 1 })).length > 0);
  assert.ok(breaking(inpProp({}),
    inpProp({ type: 'string' })).length > 0);
  assert.ok(breaking(outProp({ type: 'string' }),
    outProp({ type: 'string', pattern: '^[a-z]+$' })).length === 0,
    'output pattern added is a stronger guarantee (compatible)');
});

// ---------- eval-check ----------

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
function editCase(evals, id, mutate) {
  const file = path.join(evals, id, 'case.json');
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  mutate(data);
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
  return data;
}
const perfectResults = [
  { caseId: 'vuln', triggered: true, finding: true, verdict: 'confirmed', severity: 'HIGH' },
  { caseId: 'safe', triggered: true, finding: false, verdict: 'refuted', severity: 'NONE' },
  { caseId: 'cond', triggered: true, finding: true, verdict: 'conditional', severity: 'MEDIUM' },
  { caseId: 'quiet', triggered: false, finding: false, verdict: 'none', severity: 'NONE' },
  { caseId: 'planted', triggered: true, finding: true, verdict: 'confirmed', severity: 'MEDIUM' },
  { caseId: 'clean', triggered: true, finding: false, verdict: 'none', severity: 'NONE' },
];
function writeResults(root, name, results, runMeta) {
  return write(root, name, JSON.stringify(
    { run: runMeta || { skillMode: 'with-skill' }, results }));
}

test('r28 M6 fixture may not be case.json itself', () => {
  for (const fixture of ['case.json', './case.json']) {
    const { evals } = evalRoot();
    editCase(evals, 'vuln', (data) => { data.fixtures = [fixture]; });
    assert.throws(() => evalCheck.validate(evals),
      (e) => e instanceof evalCheck.Invalid, fixture);
  }
  // Hardlink alias of the case file is the same leak.
  const { evals } = evalRoot();
  fs.linkSync(path.join(evals, 'vuln', 'case.json'),
    path.join(evals, 'vuln', 'alias.js'));
  editCase(evals, 'vuln', (data) => { data.fixtures = ['alias.js']; });
  assert.throws(() => evalCheck.validate(evals), /same inode/);
  // Control: the normal fixture set validates clean.
  const clean = evalRoot();
  assert.equal(evalCheck.validate(clean.evals).ok, true);
});

test('r28 S1 SKILL.md directory/symlink and unlisted files are gaps', () => {
  // SKILL.md as a directory.
  const a = evalRoot();
  fs.rmSync(path.join(a.root, 'skills/review-x/SKILL.md'));
  fs.mkdirSync(path.join(a.root, 'skills/review-x/SKILL.md'));
  const reportA = evalCheck.validate(a.evals);
  assert.equal(reportA.ok, false);
  assert.ok(reportA.gaps.some((g) => /SKILL\.md/.test(g)),
    JSON.stringify(reportA.gaps));
  // SKILL.md as a symlink to outside.
  const b = evalRoot();
  const outside = write(tmp(), 'outside.md', '# Outside\n');
  fs.rmSync(path.join(b.root, 'skills/review-x/SKILL.md'));
  fs.symlinkSync(outside, path.join(b.root, 'skills/review-x/SKILL.md'));
  assert.ok(evalCheck.validate(b.evals).gaps
    .some((g) => /SKILL\.md/.test(g)));
  // Unlisted extra file in a case directory: named gap, exit 10.
  const c = evalRoot();
  write(c.evals, 'vuln/extra-notes.txt', 'unlisted\n');
  const reportC = evalCheck.validate(c.evals);
  assert.equal(reportC.ok, false);
  assert.ok(reportC.gaps.some((g) => /extra-notes\.txt/.test(g)),
    JSON.stringify(reportC.gaps));
  assert.equal(run('eval-check.js',
    ['validate', '--root', c.evals]).code, 10);
  // Control: clean case dirs validate ok, exit 0.
  const d = evalRoot();
  assert.equal(evalCheck.validate(d.evals).ok, true);
  assert.equal(run('eval-check.js',
    ['validate', '--root', d.evals]).code, 0);
});

test('r28 S2 detection credit requires triggered (with-skill)', () => {
  const { root, evals } = evalRoot();
  const notTriggered = perfectResults.map((r) =>
    r.caseId === 'vuln' ? { ...r, triggered: false } : r);
  const report = evalCheck.score(evals,
    writeResults(root, 'r.json', notTriggered));
  // Exact: 2 of 3 finding cases detected; the non-triggered
  // vuln finding earns no with-skill detection credit.
  assert.equal(report.effectiveness.detected, 2);
  assert.equal(report.effectiveness.findingCases, 3);
  assert.equal(report.effectiveness.detectionRate, 0.667);
  // Control: triggered perfect run detects everything.
  const good = evalCheck.score(evals,
    writeResults(root, 'good.json', perfectResults));
  assert.equal(good.effectiveness.detectionRate, 1);
  // Ablation (r29 M5 semantics): the without-skill side has no
  // skill to trigger, so its identical findings are baseline
  // detection in full — Δdetection is exactly 0 and nothing is
  // earned, not a manufactured positive delta.
  const abl = evalCheck.ablation(evals,
    writeResults(root, 'with.json', perfectResults),
    writeResults(root, 'without.json', notTriggered,
      { skillMode: 'without-skill' }));
  assert.equal(abl.withSkill.detectionRate, 1);
  assert.equal(abl.withoutSkill.detectionRate, 1);
  assert.equal(abl.delta.detectionRate, 0);
  assert.equal(abl.earnsContext, false);
});

test('r28 S6 field hygiene: notes bound, control/bidi, run fields', () => {
  const bad = [
    (data) => { data.notes = 'x'.repeat(2001); },
    (data) => { data.title = 'bad\u202etitle'; },
    (data) => { data.domain = 'bad\u0007domain'; },
    (data) => { data.prompt = 'bad\u2066prompt'; },
    (data) => { data.notes = 'bad\u200bnotes'; },
  ];
  for (const mutate of bad) {
    const { evals } = evalRoot();
    editCase(evals, 'vuln', mutate);
    assert.throws(() => evalCheck.validate(evals),
      (e) => e instanceof evalCheck.Invalid);
  }
  // Control: multiline prompt/notes and bounded notes are fine.
  const ok = evalRoot();
  editCase(ok.evals, 'vuln', (data) => {
    data.prompt = 'Review this.\n\tSecond line.';
    data.notes = 'line one\nline two';
  });
  assert.equal(evalCheck.validate(ok.evals).ok, true);
  // Unknown nested run field is invalid, like top-level.
  const { root, evals } = evalRoot();
  assert.throws(() => evalCheck.score(evals, writeResults(
    root, 'run.json', perfectResults,
    { skillMode: 'with-skill', surprise: 'x' })),
    (e) => e instanceof evalCheck.Invalid &&
      /unknown field/.test(e.message));
  // Control: known run fields score normally.
  assert.equal(evalCheck.score(evals, writeResults(
    root, 'run-ok.json', perfectResults,
    { skillMode: 'with-skill', model: 'm-1', date: '2026-01-01' }))
    .passed, 6);
});

test('r28 M9 unknown names/flags never echo secret-shaped text', () => {
  const { root, evals } = evalRoot();
  editCase(evals, 'vuln', (data) => { data[FAKE_AWS] = 'x'; });
  const cli = run('eval-check.js', ['validate', '--root', evals]);
  assert.equal(cli.code, 64);
  assert.ok(!cli.stderr.includes(FAKE_AWS), cli.stderr);
  assert.ok(!cli.stdout.includes(FAKE_AWS), cli.stdout);
  // Unknown CLI flag: usage only, flag text never echoed (also
  // duplicated, where cliGate would name it).
  for (const args of [['--' + FAKE_GH],
      ['--' + FAKE_GH, '--' + FAKE_GH], ['validate', '--' + FAKE_GH],
      ['validate', '--root', '--' + FAKE_GH]]) {
    const flag = run('eval-check.js', args);
    assert.equal(flag.code, 64, args.join(' '));
    assert.ok(!flag.stderr.includes(FAKE_GH), flag.stderr);
    assert.ok(!flag.stdout.includes(FAKE_GH), flag.stdout);
  }
  // Unknown run field name is redacted too.
  const clean = evalRoot();
  assert.throws(() => evalCheck.score(clean.evals, writeResults(
    clean.root, 'r.json', perfectResults,
    { skillMode: 'with-skill', [FAKE_AWS]: 'x' })),
    (e) => !e.message.includes(FAKE_AWS));
  void root;
});

// ---------- sync-adapters ----------

const RULESET = '# Loupe rules\n\nReview carefully; report ' +
  'evidence for every finding.\n';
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

test('r28 M7 empty/whitespace ruleset never wipes or passes check', () => {
  for (const body of ['', '   \n\n\t \n', 'x\n', '# Only a heading\n']) {
    const root = syncRoot(body);
    write(root, 'AGENTS.md', 'original adapters\n');
    assert.equal(quietMain([], root).code, 64, JSON.stringify(body));
    assert.equal(fs.readFileSync(path.join(root, 'AGENTS.md'), 'utf8'),
      'original adapters\n', 'nothing written');
    assert.equal(quietMain(['--check'], root).code, 64,
      'check never clean on a stub source');
  }
  // Control: a normal ruleset syncs and checks clean.
  const root = syncRoot(RULESET);
  assert.equal(quietMain([], root).code, 0);
  assert.equal(fs.readFileSync(path.join(root, 'AGENTS.md'), 'utf8'),
    RULESET);
  assert.equal(quietMain(['--check'], root).code, 0);
});

test('r28 S4 sync: hardlink allowed, size cap, secret, mode', () => {
  // Hardlinked legit source syncs (r29 S3: content passes the
  // same size/substantive/secret checks; link count alone is
  // not a refusal) and checks clean afterwards.
  const hard = tmp();
  const outside = write(tmp(), 'outside.md', RULESET);
  fs.mkdirSync(path.join(hard, 'content'), { recursive: true });
  fs.linkSync(outside, path.join(hard, 'content/ruleset.md'));
  assert.equal(quietMain([], hard).code, 0);
  assert.equal(fs.readFileSync(path.join(hard, 'AGENTS.md'), 'utf8'),
    RULESET);
  assert.equal(quietMain(['--check'], hard).code, 0);
  // Oversized source refused.
  const big = syncRoot(RULESET + 'x'.repeat(1024 * 1024));
  assert.equal(quietMain([], big).code, 64);
  assert.equal(fs.existsSync(path.join(big, 'AGENTS.md')), false);
  // Secret-shaped line refused by count/kind, value never echoed.
  const secret = syncRoot(RULESET + '\nkey: ' + FAKE_AWS + '\n');
  const refused = quietMain([], secret);
  assert.equal(refused.code, 64);
  assert.ok(!refused.lines.join('\n').includes(FAKE_AWS),
    refused.lines.join('\n'));
  assert.equal(fs.existsSync(path.join(secret, 'AGENTS.md')), false);
  assert.equal(quietMain(['--check'], secret).code, 64);
  // Control: normal sync creates adapters at 0644.
  const root = syncRoot(RULESET);
  assert.equal(quietMain([], root).code, 0);
  for (const target of syncAdapters.TARGETS) {
    const mode = fs.statSync(path.join(root, target.file)).mode & 0o777;
    assert.equal(mode, 0o644, target.file);
  }
  assert.equal(quietMain(['--check'], root).code, 0);
});

// ---------- supply-chain ----------

test('r28 S7 semver core compares at full precision', () => {
  assert.equal(supply.semverCompare(
    '10000000000000000001.0.0', '10000000000000000002.0.0'), -1);
  assert.equal(supply.semverCompare(
    '10000000000000000002.0.0', '10000000000000000001.0.0'), 1);
  assert.equal(supply.semverCompare(
    '1.10000000000000000001.0', '1.9999999999999999999.0'), 1);
  // Controls: ordinary ordering unchanged.
  assert.equal(supply.semverCompare('2.0.0', '10.0.0'), -1);
  assert.equal(supply.semverCompare('1.0.0', '1.0.0'), 0);
  assert.equal(supply.semverCompare('v1.2', '1.2.0'), 0);
  assert.equal(supply.semverCompare('1.0.0-beta.1', '1.0.0'), -1);
  assert.equal(supply.semverCompare('not-a-version', '1.0.0'), null);
});
