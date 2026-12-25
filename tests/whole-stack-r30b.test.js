'use strict';
// Round 30 group B regression tests: contract-diff identity
// beside unevaluated*, identical-schema spellings, design
// ADR/debt laundering, symlinked roots, eval residual
// asymmetry, sync stub bar. Each pin has a legit control.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const contract = require('../scripts/contract-diff');
const design = require('../scripts/design');
const evalCheck = require('../scripts/eval-check');
const syncAdapters = require('../scripts/sync-adapters');

const tmpDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r30b-'));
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
const isoDays = (days) =>
  new Date(Date.now() + days * 864e5).toISOString().slice(0, 10);

// ---------- contract-diff: M7 unevaluated identity ----------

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

test('r30 M7 vacuous anyOf beside unevaluated is not identity', () => {
  const withBranch = {
    anyOf: [{ properties: { a: {} } }, {}],
    unevaluatedProperties: false,
  };
  const without = { unevaluatedProperties: false };
  // {a:1} is accepted before (branch marks a evaluated) and
  // rejected after: breaking in both directions, input and
  // output, also nested under an applicator ancestor.
  for (const wrap of [inpProp, outProp]) {
    assert.ok(breaking(wrap(withBranch), wrap(without)).length > 0);
    assert.ok(breaking(wrap(without), wrap(withBranch)).length > 0);
  }
  assert.ok(breaking(
    inpProp({ allOf: [{ anyOf: [{ properties: { a: {} } }, {}] }],
      unevaluatedProperties: false }),
    inpProp(without)).length > 0);
  assert.ok(breaking(
    inpProp({ anyOf: [{ prefixItems: [{}] }, {}],
      unevaluatedItems: false }),
    inpProp({ unevaluatedItems: false })).length > 0);
  // Vacuous additionalProperties/items evaluate everything,
  // so beside a collecting unevaluated* they are not absent:
  // removing them narrows input (breaking), adding widens
  // output (breaking).
  assert.deepEqual(breaking(
    inpProp({ additionalProperties: {},
      unevaluatedProperties: false }),
    inpProp(without)), ['evaluated-properties-changed']);
  assert.deepEqual(breaking(
    outProp(without),
    outProp({ additionalProperties: true,
      unevaluatedProperties: false })),
  ['evaluated-properties-changed']);
  assert.deepEqual(breaking(
    inpProp({ items: {}, unevaluatedItems: false }),
    inpProp({ unevaluatedItems: false })),
  ['evaluated-items-changed']);
});

test('r30 M7 controls: r29 identities clean, real changes break', () => {
  const identical = [
    [{ anyOf: [{}] }, {}],
    [{ anyOf: [{}, { type: 'string' }] }, {}],
    [{ oneOf: [{}] }, {}],
    [{ minContains: 5 }, {}],
    [{ unevaluatedProperties: true }, {}],
    [{ unevaluatedProperties: {} }, {}],
    [{ not: { not: { type: 'string' } } }, { type: 'string' }],
    // A lone {} anyOf/oneOf branch marks nothing evaluated,
    // so it stays identity even beside unevaluated*.
    [{ anyOf: [{}], unevaluatedProperties: false },
      { unevaluatedProperties: false }],
    [{ anyOf: [{}, {}], unevaluatedItems: false },
      { unevaluatedItems: false }],
    [{ oneOf: [{}], unevaluatedProperties: false },
      { unevaluatedProperties: false }],
    [{ additionalProperties: {} }, {}],
    [{ items: true }, {}],
  ];
  for (const [a, b] of identical) {
    assert.deepEqual(breaking(inpProp(a), inpProp(b)), [],
      JSON.stringify([a, b]));
    assert.deepEqual(breaking(inpProp(b), inpProp(a)), [],
      'reverse ' + JSON.stringify([a, b]));
  }
  for (const [a, b] of [
    [{ anyOf: [{ type: 'string' }] }, {}],
    [{ oneOf: [{}, { type: 'string' }] }, {}],
    [{ unevaluatedProperties: false }, {}],
    [{ contains: { type: 'string' }, minContains: 0 },
      { contains: { type: 'string' } }],
  ]) {
    assert.ok(breaking(inpProp(a), inpProp(b)).length > 0,
      JSON.stringify([a, b]));
  }
});

// ---------- contract-diff: B-S1 identical spellings ----------

test('r30 B-S1 identical schemas are clean both ways', () => {
  const identical = [
    [{ patternProperties: {} }, {}],
    [{ dependentRequired: {} }, {}],
    [{ dependentRequired: { a: [] } }, {}],
    [{ dependentRequired: { a: [], b: [] } }, {}],
    [{ dependentSchemas: {} }, {}],
    [{ properties: {} }, {}],
    [{ if: { type: 'string' } }, {}],
    [{ then: { type: 'string' } }, {}],
    [{ else: { type: 'string' } }, {}],
    [{ if: { properties: { a: {} } }, type: 'object' },
      { type: 'object' }],
    [{ anyOf: [false] }, false],
    [{ oneOf: [false] }, false],
    [{ allOf: [false] }, false],
    [{ anyOf: [false, false] }, false],
    [{ oneOf: [false, false] }, false],
    [{ allOf: [false, { type: 'string' }] }, false],
    [{ anyOf: [false], type: 'string' }, false],
    [{ anyOf: [false, { type: 'string' }] },
      { anyOf: [{ type: 'string' }] }],
    [{ oneOf: [false, { type: 'string' }] },
      { oneOf: [{ type: 'string' }] }],
    [{ not: { anyOf: [false] } }, {}],
  ];
  for (const [a, b] of identical) {
    for (const wrap of [inpProp, outProp]) {
      assert.deepEqual(breaking(wrap(a), wrap(b)), [],
        JSON.stringify([a, b]));
      assert.deepEqual(breaking(wrap(b), wrap(a)), [],
        'reverse ' + JSON.stringify([a, b]));
    }
  }
});

test('r30 B-S1 controls: real conditional/dependent changes break', () => {
  for (const [a, b] of [
    [{ dependentRequired: { a: ['b'] } }, {}],
    [{ patternProperties: { '^a': {} } }, {}],
    [{ if: { type: 'string' }, then: { type: 'number' } }, {}],
    [{ if: { type: 'string' }, else: { type: 'number' } }, {}],
    [{ anyOf: [false] }, {}],
    [{ allOf: [{ type: 'string' }] }, false],
    // Lone if beside unevaluated*: dropping is unprovable.
    [{ if: { properties: { a: {} } },
        unevaluatedProperties: false },
      { unevaluatedProperties: false }],
  ]) {
    assert.ok(breaking(inpProp(a), inpProp(b)).length > 0,
      JSON.stringify([a, b]));
  }
  // Malformed dependentRequired is invalid (64 class) even
  // when both sides carry it identically.
  assert.throws(() => contract.diffContracts(
    inpProp({ dependentRequired: { a: 'b' } }),
    inpProp({ dependentRequired: { a: 'b' } })),
  (e) => e instanceof contract.Invalid);
  assert.throws(() => contract.diffContracts(
    inpProp({ dependentSchemas: { a: 'b' } }),
    inpProp({ dependentSchemas: { a: 'b' } })),
  (e) => e instanceof contract.Invalid);
});

// ---------- design: B-M4 ADR/debt laundering ----------

function designFinding(overrides = {}) {
  return {
    kind: 'design', id: 'D-1',
    ruleId: 'dual-write-no-reconciliation',
    axis: 'data-consistency', severity: 'major',
    confidence: 'CONFIRMED', verdict: 'tradeoff-accepted',
    evidenceKind: { state: 'implemented', source: 'code',
      strength: 'observed' },
    title: 'Orders dual-written without reconciliation',
    flow: 'checkout', component: 'orders-api',
    invariant: 'one authoritative store per order',
    consequence: 'stores diverge silently',
    smallestFix: 'write once and derive the copy',
    reversibility: 'hard-to-reverse', blastRadius: 'system',
    status: 'accepted-tradeoff', decisionRef: 'ADR-0001',
    revisitWhen: 'second writer appears',
    expiresAt: isoDays(365),
    ...overrides,
  };
}
const adrText = (findingsLine, extra = '') =>
  '# ADR-0001: One authoritative store\nStatus: accepted\n' +
  'Date: 2026-12-24\nRevisit-when: a second writer appears\n' +
  findingsLine + extra +
  '\n## Context\nTwo stores diverge.\n\n' +
  '## Decision\nOne authoritative store.\n\n' +
  '## Consequences\nDerived copies may lag.\n\n' +
  '## Confirmation\nReconciliation reports zero divergence.\n';
const adr2Text =
  '# ADR-0002: Derived copies\nStatus: accepted\n' +
  'Date: 2026-12-24\nSupersedes: ADR-0001\n' +
  'Revisit-when: divergence alarm fires\nFindings: D-1\n\n' +
  '## Context\nc\n\n## Decision\nd\n\n## Consequences\nx\n\n' +
  '## Confirmation\nreconciliation job\n';
function designRepo(adrs = {}, debt) {
  const root = tmp();
  write(root, '.gitignore', '.loupe/\n');
  for (const [name, body] of Object.entries(adrs)) {
    write(root, '.loupe/decisions/' + name, body);
  }
  if (debt !== undefined) {
    write(root, '.loupe/decisions/debt.json',
      JSON.stringify(debt));
  }
  return root;
}
const legitDebt = (overrides = {}) => ({
  version: 1,
  debts: [{
    id: 'debt-1', title: 'Dual write',
    interest: 'weekly manual fix', principal: 'M',
    frequency: 'weekly', trigger: 'second writer',
    dueDate: isoDays(180), status: 'open',
    findingIds: ['D-1'], ...overrides,
  }],
});

test('r30 B-M4 accepted ADR must name the finding, not superseded', () => {
  const doc = { version: 1, findings: [designFinding()] };
  // ADR naming a different finding suppresses nothing.
  let root = designRepo({
    '0001-one-store.md': adrText('Findings: D-999\n') });
  assert.ok(design.decisionLinkErrors(root, doc)
    .some((e) => /does not name this finding/.test(e)));
  // No Findings line at all: same.
  root = designRepo({ '0001-one-store.md': adrText('') });
  assert.ok(design.decisionLinkErrors(root, doc)
    .some((e) => /does not name this finding/.test(e)));
  // Status accepted + reciprocal Superseded-by: superseded.
  root = designRepo({
    '0001-one-store.md': adrText('Findings: D-1\n',
      'Superseded-by: ADR-0002\n'),
    '0002-derived.md': adr2Text,
  });
  assert.ok(design.decisionLinkErrors(root, doc)
    .some((e) => /superseded/.test(e)));
  // Controls: legit ADR naming the finding backs it; the
  // superseding ADR itself backs it too.
  root = designRepo({
    '0001-one-store.md': adrText('Findings: D-1\n') });
  assert.deepEqual(design.decisionLinkErrors(root, doc), []);
  const doc2 = { version: 1, findings: [
    designFinding({ decisionRef: 'ADR-0002' })] };
  root = designRepo({
    '0001-one-store.md': adrText('Findings: D-1\n',
      'Superseded-by: ADR-0002\n'),
    '0002-derived.md': adr2Text,
  });
  assert.deepEqual(design.decisionLinkErrors(root, doc2), []);
});

test('r30 B-M4 deferred-debt baseline consults the debt register', () => {
  const deferred = designFinding({
    status: 'deferred-debt', verdict: 'debt-recorded',
    decisionRef: undefined,
  });
  const create = (root) => {
    const findings = write(root, 'findings.json',
      JSON.stringify({ version: 1, findings: [deferred] }));
    return run('design.js', ['baseline', 'create', '--root', root,
      '--findings', findings, '--allow-unignored']);
  };
  // No register at all: refusal, nothing baselined.
  let root = designRepo({});
  let result = create(root);
  assert.equal(result.code, 64, result.stderr);
  assert.match(result.stderr, /debt register|suppression/);
  assert.equal(fs.existsSync(
    path.join(root, '.loupe/baseline.design.json')), false);
  // Register naming a different finding: refusal.
  root = designRepo({}, legitDebt({ findingIds: ['D-999'] }));
  assert.equal(create(root).code, 64);
  // Paid / overdue backing debt: refusal.
  root = designRepo({}, legitDebt({ status: 'paid' }));
  assert.equal(create(root).code, 64);
  root = designRepo({}, legitDebt({ dueDate: isoDays(-30) }));
  assert.equal(create(root).code, 64);
  // Control: open, current, naming the finding baselines.
  root = designRepo({}, legitDebt());
  result = create(root);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(fs.existsSync(
    path.join(root, '.loupe/baseline.design.json')), true);
});

test('r30 B-M4 debt register substance, horizon, findingIds', () => {
  const bad = (overrides) => design.validateDebtRegister(
    legitDebt(overrides));
  assert.deepEqual(bad({}), []);
  for (const overrides of [
    { dueDate: '9999-12-31' },
    { trigger: 'someday' },
    { trigger: 'when needed' },
    { trigger: 'eventually' },
    { interest: 'x' },
    { title: 'x' },
    { title: 'TODO' },
    { findingIds: undefined },
    { findingIds: [] },
    { findingIds: ['D-1', 'D-1'] },
  ]) {
    assert.ok(bad(overrides).length > 0, JSON.stringify(overrides));
  }
  // Resolvable where a findings set is supplied.
  assert.ok(design.validateDebtRegister(legitDebt(),
    { findingIds: new Set(['D-999']) }).length > 0);
  assert.deepEqual(design.validateDebtRegister(legitDebt(),
    { findingIds: new Set(['D-1']) }), []);
  // r31: only open past-due debt is overdue; paid, accepted
  // and dropped are resolved decisions, not overdue forever.
  const overdue = design.overdueDebts({ debts: [
    { id: 'a', status: 'open', dueDate: isoDays(-1) },
    { id: 'b', status: 'accepted', dueDate: isoDays(-1) },
    { id: 'c', status: 'dropped', dueDate: isoDays(-1) },
    { id: 'd', status: 'paid', dueDate: isoDays(-1) },
    { id: 'e', status: 'open', dueDate: isoDays(30) },
  ] });
  assert.deepEqual(overdue.map((debt) => debt.id), ['a']);
  // Decisions validate: past-due open debt is incomplete
  // (10), never clean; accepted/dropped/paid validate clean.
  for (const [status, code] of [
    ['accepted', 0], ['dropped', 0], ['open', 10], ['paid', 0],
  ]) {
    const root = designRepo({}, legitDebt(
      { status, dueDate: isoDays(-30) }));
    assert.equal(run('design.js',
      ['decisions', 'validate', '--root', root]).code, code, status);
  }
  // Control: legit ADR + debt decisions validate clean.
  const root = designRepo(
    { '0001-one-store.md': adrText('Findings: D-1\n') },
    legitDebt());
  assert.equal(run('design.js',
    ['decisions', 'validate', '--root', root]).code, 0);
});

// ---------- symlinked roots: B-M2 ----------

test('r30 B-M2 final-component symlinked root refused 64', () => {
  const real = designRepo(
    { '0001-one-store.md': adrText('Findings: D-1\n') },
    legitDebt());
  const linkParent = tmp();
  const link = path.join(linkParent, 'link');
  fs.symlinkSync(real, link);
  assert.equal(run('design.js',
    ['decisions', 'validate', '--root', link]).code, 64);
  assert.equal(run('design.js',
    ['decisions', 'validate', '--root', link + '/']).code, 64);
  // Control: the real root validates clean.
  assert.equal(run('design.js',
    ['decisions', 'validate', '--root', real]).code, 0);
});

// ---------- eval: S4/B-S2 residual asymmetry ----------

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

test('r30 S4 identical findings manufacture no metric improvement', () => {
  const { root, evals } = evalRoot();
  const unaided = perfectResults.map((r) => ({ ...r, triggered: false }));
  const abl = evalCheck.ablation(evals,
    writeResults(root, 'with.json', perfectResults),
    writeResults(root, 'without.json', unaided, 'without-skill'));
  assert.equal(abl.delta.detectionRate, 0);
  assert.equal(abl.delta.passRate, 0);
  assert.equal(abl.delta.safeRate, 0);
  assert.deepEqual(abl.flips, []);
  assert.equal(abl.withSkill.triggerRate, 1);
  assert.equal(abl.withoutSkill.triggerRate, null);
  assert.equal(abl.delta.triggerRate, null);
  assert.match(abl.triggerRateNote, /N\/A/);
  assert.equal(abl.earnsContext, false);
  // Standalone without-skill score: pass ignores trigger,
  // triggerRate is N/A; the same rows as with-skill fail it.
  const baseScore = evalCheck.score(evals,
    writeResults(root, 'base.json', unaided, 'without-skill'));
  assert.equal(baseScore.passed, baseScore.cases);
  assert.equal(baseScore.triggerRate.rate, null);
  assert.equal(baseScore.triggerRate.applicable, false);
  const skillScore = evalCheck.score(evals,
    writeResults(root, 'skill.json', unaided));
  assert.ok(skillScore.passed < skillScore.cases);
  assert.equal(skillScore.triggerRate.applicable, true);
});

test('r30 S4 controls: real improvement earns, regression gates', () => {
  const { root, evals } = evalRoot();
  const missed = perfectResults.map((r) => r.finding
    ? { ...r, triggered: false, finding: false,
        verdict: 'none', severity: 'NONE' }
    : { ...r, triggered: false });
  const earns = evalCheck.ablation(evals,
    writeResults(root, 'with.json', perfectResults),
    writeResults(root, 'without.json', missed, 'without-skill'));
  assert.equal(earns.delta.detectionRate, 1);
  assert.ok(earns.flips.length > 0);
  assert.equal(earns.earnsContext, true);
  // Trigger regression (chatty on the no-trigger case)
  // gates despite a detection improvement.
  const chatty = perfectResults.map((r) => r.caseId === 'quiet'
    ? { ...r, triggered: true } : r);
  const missedOne = perfectResults.map((r) => r.caseId === 'vuln'
    ? { ...r, finding: false, verdict: 'none', severity: 'NONE' }
    : r);
  const regressed = evalCheck.ablation(evals,
    writeResults(root, 'with2.json', chatty),
    writeResults(root, 'without2.json', missedOne, 'without-skill'));
  assert.ok(regressed.delta.detectionRate > 0);
  assert.equal(regressed.delta.triggerRate, null);
  assert.equal(regressed.earnsContext, false);
});

test('r30 B-M2 eval symlinked root refused, real root validates', () => {
  const { root, evals } = evalRoot();
  const link = path.join(root, 'evals-link');
  fs.symlinkSync(evals, link);
  assert.equal(run('eval-check.js',
    ['validate', '--root', link]).code, 64);
  assert.equal(run('eval-check.js',
    ['validate', '--root', link + '/']).code, 64);
  assert.throws(() => evalCheck.validate(link),
    (e) => e instanceof evalCheck.Invalid);
  // Control: the real root validates clean.
  assert.equal(run('eval-check.js',
    ['validate', '--root', evals]).code, 0);
});

// ---------- sync-adapters: S5/B-S4 stub bar ----------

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
  return root;
}
function assertRefused(body, label) {
  const root = syncRoot(body);
  write(root, 'AGENTS.md', 'original adapters\n');
  assert.equal(quietMain([], root).code, 64, label);
  assert.equal(fs.readFileSync(path.join(root, 'AGENTS.md'), 'utf8'),
    'original adapters\n', label + ': nothing written');
  assert.equal(quietMain(['--check'], root).code, 64,
    label + ': check never clean');
}

test('r30 S5 CJK ruleset syncs, stub laundering refused', () => {
  assertSyncs('仔细审查每个路由的授权并报告证据。\n', 'CJK');
  assertSyncs('すべてのルートの認可を確認し証拠を報告する。\n',
    'Japanese');
  for (const [body, label] of [
    ['TODO fix later please\n', 'todo fix later'],
    ['Coming soon folks\n', 'coming soon folks'],
    ['Lorem ipsum dolor\n', 'lorem ipsum dolor'],
    ['Lorem ipsum dolor sit amet\n', 'lorem full'],
    ['TODO placeholder xxxxxx\n', 'todo placeholder x'],
    ['```\n```\n', 'bare code fence'],
    ['```\nTODO later\n```\n', 'stub fenced words only'],
    ['Work in progress\n', 'work in progress'],
    ['Placeholder text here\n', 'placeholder text'],
    ['', 'empty'],
    ['   \n\n\t \n', 'whitespace'],
  ]) assertRefused(body, label);
});

test('r30 S5 controls: tiny, heading-less, hardlink, examples sync', () => {
  assertSyncs('# Rules\nBe careful.\n', 'tiny');
  assertSyncs('Be careful.\n', 'tiny heading-less');
  assertSyncs('Review carefully and report evidence for every ' +
    'finding.\n', 'heading-less substantive');
  assertSyncs('Never leave TODO comments; report evidence ' +
    'for every finding.\n', 'TODO mentioned substantively');
  assertSyncs('Review carefully and report evidence.\n\n' +
    '```js\nconst x = 1;\n```\n', 'prose plus fence');
  assertSyncs('# Rules\n\nExample token sk-' + 'X'.repeat(32) +
    ' is not real.\n', 'placeholder-example key');
  // Hardlinked legit source syncs.
  const body = '# Rules\n\nReview carefully; report evidence.\n';
  const source = syncRoot(body);
  const root = tmp();
  fs.mkdirSync(path.join(root, 'content'), { recursive: true });
  fs.linkSync(path.join(source, 'content/ruleset.md'),
    path.join(root, 'content/ruleset.md'));
  assert.equal(quietMain([], root).code, 0);
  assert.equal(quietMain(['--check'], root).code, 0);
});
