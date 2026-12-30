'use strict';
// Round 31 group B regression tests: contract unevaluated
// identities and typed-applicator direction, design partial
// audit / ADR Findings forms / debt substance-horizon-
// overdue, eval identical chatty rows and safe credit, sync
// tiny legit rules vs stub/non-body sources. Each pin has a
// legit/real-change control; exit codes stay 0/1/10/64.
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r31b-'));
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

// ---------- contract: unevaluated identities ----------

const obj = { type: 'object', properties: {} };
const inpProp = (schema) => ({ tools: [{ name: 't',
  inputSchema: { type: 'object', properties: { x: schema } } }] });
const outProp = (schema) => ({ tools: [{ name: 't',
  inputSchema: obj,
  outputSchema: { type: 'object', properties: { x: schema } } }] });
const breaking = (a, b) =>
  contract.diffContracts(a, b).breaking.map((c) => c.kind);
const compatible = (a, b) =>
  contract.diffContracts(a, b).compatible.map((c) => c.kind);
const U = { unevaluatedProperties: false };
const UI = { unevaluatedItems: false };

test('r31 contract inert applicators beside unevaluated are clean', () => {
  const identical = [
    [{ anyOf: [{ properties: { a: false } }, {}], ...U }, U],
    [{ anyOf: [{ properties: { a: {} }, type: 'string' }, {}],
      ...U }, U],
    [{ additionalProperties: {}, maxProperties: 0, ...U },
      { maxProperties: 0, ...U }],
    [{ items: {}, maxItems: 0, ...UI },
      { maxItems: 0, ...UI }],
    [{ type: 'string', additionalProperties: {}, ...U },
      { type: 'string', ...U }],
    [{ type: 'string', properties: { a: {} }, ...U },
      { type: 'string', ...U }],
    [{ type: 'string', items: {}, ...UI },
      { type: 'string', ...UI }],
    [{ type: 'string', ...U }, { type: 'string' }],
    [{ type: 'string',
       anyOf: [{ properties: { a: {} } }, {}], ...U },
      { type: 'string', ...U }],
    [{ additionalProperties: false, ...U }, U],
    [{ items: false, ...UI }, UI],
  ];
  for (const [a, b] of identical) {
    for (const wrap of [inpProp, outProp]) {
      assert.deepEqual(breaking(wrap(a), wrap(b)), [],
        JSON.stringify([a, b]));
      assert.deepEqual(breaking(wrap(b), wrap(a)), [],
        'reverse ' + JSON.stringify([a, b]));
      assert.deepEqual(compatible(wrap(a), wrap(b)), [],
        'no compatible noise ' + JSON.stringify([a, b]));
    }
  }
  for (const [a, b] of [
    [{ anyOf: [{ properties: { a: {} } }, {}], ...U }, U],
    [{ additionalProperties: {}, ...U }, U],
    [{ items: {}, ...UI }, UI],
    [{}, { additionalProperties: false }],
  ]) {
    assert.ok(breaking(inpProp(a), inpProp(b)).length > 0,
      JSON.stringify([a, b]));
  }
});

test('r31 contract typed applicator direction beside unevaluated', () => {
  const typedProps = { additionalProperties: { type: 'string' },
    ...U };
  const typedItems = { items: { type: 'string' }, ...UI };
  assert.ok(breaking(inpProp(typedProps), inpProp(U)).length > 0);
  assert.deepEqual(breaking(inpProp(U), inpProp(typedProps)), []);
  assert.ok(compatible(inpProp(U), inpProp(typedProps)).length > 0);
  assert.deepEqual(breaking(outProp(typedProps), outProp(U)), []);
  assert.ok(breaking(outProp(U), outProp(typedProps)).length > 0);
  assert.ok(breaking(inpProp(typedItems), inpProp(UI)).length > 0);
  assert.deepEqual(breaking(inpProp(UI), inpProp(typedItems)), []);
  assert.deepEqual(breaking(outProp(typedItems), outProp(UI)), []);
  assert.ok(breaking(outProp(UI), outProp(typedItems)).length > 0);
  const declared = { properties: { a: {} }, ...U };
  assert.ok(breaking(outProp(U), outProp(declared)).length > 0);
  assert.deepEqual(breaking(inpProp(U), inpProp(declared)), []);
  assert.deepEqual(breaking(outProp(declared), outProp(U)), []);
  assert.ok(breaking(inpProp(declared), inpProp(U)).length > 0);
  assert.ok(breaking(outProp({}), outProp(declared)).length > 0);
});

// ---------- design: partial audit, ADR forms, debt ----------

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
const adrText = (findingsLine, decision = 'One authoritative store.') =>
  '# ADR-0001: One authoritative store\nStatus: accepted\n' +
  'Date: 2026-12-24\nRevisit-when: a second writer appears\n' +
  findingsLine +
  '\n## Context\nTwo stores diverge.\n\n' +
  '## Decision\n' + decision + '\n\n' +
  '## Consequences\nDerived copies may lag.\n\n' +
  '## Confirmation\nReconciliation reports zero divergence.\n';
function designRepo(adrs = {}, debt) {
  const root = tmp();
  write(root, '.gitignore', '.loupe/\n');
  for (const [name, body] of Object.entries(adrs)) {
    write(root, '.loupe/decisions/' + name, body);
  }
  if (debt !== undefined) {
    write(root, '.loupe/decisions/debt.json', JSON.stringify(debt));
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

test('r31 design shared debt backs a partial audit', () => {
  const deferred = designFinding({
    status: 'deferred-debt', verdict: 'debt-recorded',
    decisionRef: undefined,
  });
  const doc = { version: 1, findings: [deferred] };
  let root = designRepo({}, legitDebt({ findingIds: ['D-1', 'D-2'] }));
  assert.deepEqual(design.decisionLinkErrors(root, doc), []);
  const findings = write(root, 'findings.json', JSON.stringify(doc));
  const created = run('design.js', ['baseline', 'create',
    '--root', root, '--findings', findings, '--allow-unignored']);
  assert.equal(created.code, 0, created.stderr);
  for (const findingIds of [['D-2'], ['D-999']]) {
    root = designRepo({}, legitDebt({ findingIds }));
    assert.ok(design.decisionLinkErrors(root, doc).length > 0,
      findingIds.join(','));
    const file = write(root, 'findings.json', JSON.stringify(doc));
    assert.equal(run('design.js', ['baseline', 'create',
      '--root', root, '--findings', file,
      '--allow-unignored']).code, 64, findingIds.join(','));
  }
});

test('r31 design ADR Findings spellings and prose acceptance', () => {
  const doc = { version: 1, findings: [designFinding()] };
  const acceptedForms = [
    adrText('', 'This accepts finding D-1.'),
    adrText('Findings: `D-1`\n'),
    adrText('Findings: [D-1]\n'),
    adrText('Findings: D-1 (dual-write)\n'),
    adrText('- Findings: D-1\n'),
    adrText('**Findings:** D-1\n'),
    adrText('Findings: D-1\n'),
  ];
  for (const body of acceptedForms) {
    const root = designRepo({ '0001-one-store.md': body });
    assert.deepEqual(design.decisionLinkErrors(root, doc), [],
      body.split('\n').slice(0, 8).join(' | '));
  }
  const rejectedForms = [
    adrText('Findings: D-999\n'),
    adrText('', 'This accepts finding D-999.'),
    adrText(''),
    adrText('', 'Finding D-1 is discussed in the review.'),
    adrText('', 'This does not accept finding D-1.'),
  ];
  for (const body of rejectedForms) {
    const root = designRepo({ '0001-one-store.md': body });
    assert.ok(design.decisionLinkErrors(root, doc)
      .some((e) => /does not name this finding/.test(e)),
    body.split('\n').slice(0, 8).join(' | '));
  }
});

test('r31 design debt short substance, horizon, overdue', () => {
  const bad = (overrides) => design.validateDebtRegister(
    legitDebt(overrides));
  assert.deepEqual(bad({ title: 'API', trigger: 'Q3' }), []);
  assert.deepEqual(bad({ interest: '5h' }), []);
  for (const overrides of [
    { title: 'x' }, { title: 'TODO' }, { trigger: 'someday' },
    { trigger: 'when needed' }, { interest: 'x' },
  ]) {
    assert.ok(bad(overrides).length > 0, JSON.stringify(overrides));
  }
  assert.deepEqual(bad({ dueDate: isoDays(3 * 365) }), []);
  assert.ok(bad({ dueDate: isoDays(3 * 365),
    trigger: 'someday' }).length > 0);
  assert.ok(bad({ dueDate: '9999-12-31' }).length > 0);
  assert.ok(bad({ dueDate: isoDays(6 * 365) }).length > 0);
  const overdue = design.overdueDebts({ debts: [
    { id: 'a', status: 'open', dueDate: isoDays(-1) },
    { id: 'b', status: 'accepted', dueDate: isoDays(-1) },
    { id: 'c', status: 'dropped', dueDate: isoDays(-1) },
    { id: 'd', status: 'paid', dueDate: isoDays(-1) },
  ] });
  assert.deepEqual(overdue.map((debt) => debt.id), ['a']);
  for (const [status, code] of [
    ['accepted', 0], ['dropped', 0], ['paid', 0], ['open', 10],
  ]) {
    const root = designRepo({}, legitDebt(
      { status, dueDate: isoDays(-30) }));
    assert.equal(run('design.js',
      ['decisions', 'validate', '--root', root]).code, code, status);
  }
  const docs = fs.readFileSync(
    path.join(ROOT, 'docs/design-findings.md'), 'utf8');
  assert.match(docs, /accepts finding D-1/);
  assert.match(docs, /5 years/);
  assert.match(docs, /partial audit/);
  assert.match(docs, /Only an \*\*open\*\* debt/);
});

// ---------- eval: identical chatty rows, safe credit ----------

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

test('r31 eval identical chatty rows delta zero, no flips', () => {
  const { root, evals } = evalRoot();
  const chatty = perfectResults.map((r) => r.caseId === 'quiet'
    ? { ...r, triggered: true } : r);
  const abl = evalCheck.ablation(evals,
    writeResults(root, 'with.json', chatty),
    writeResults(root, 'without.json', chatty, 'without-skill'));
  assert.equal(abl.delta.passRate, 0);
  assert.equal(abl.delta.detectionRate, 0);
  assert.equal(abl.delta.safeRate, 0);
  assert.equal(abl.delta.triggerRate, null);
  assert.deepEqual(abl.flips, []);
  assert.equal(abl.earnsContext, false);
  assert.equal(run('eval-check.js', ['ablation', '--root', evals,
    '--with', path.join(root, 'with.json'),
    '--without', path.join(root, 'without.json')]).code, 1);
  const missed = perfectResults.map((r) => r.finding
    ? { ...r, triggered: false, finding: false,
        verdict: 'none', severity: 'NONE' }
    : { ...r, triggered: false });
  const earns = evalCheck.ablation(evals,
    writeResults(root, 'with2.json', perfectResults),
    writeResults(root, 'without2.json', missed, 'without-skill'));
  assert.ok(earns.delta.detectionRate > 0);
  assert.equal(earns.earnsContext, true);
  // Trigger-only difference (quiet correct with, chatty
  // without) manufactures no delta and earns nothing.
  const triggerOnly = evalCheck.ablation(evals,
    writeResults(root, 'with3.json', perfectResults),
    writeResults(root, 'without3.json', chatty, 'without-skill'));
  assert.equal(triggerOnly.delta.passRate, 0);
  assert.equal(triggerOnly.delta.safeRate, 0);
  assert.deepEqual(triggerOnly.flips, []);
  assert.equal(triggerOnly.earnsContext, false);
});

test('r31 eval safe credit requires engagement with-skill', () => {
  const { root, evals } = evalRoot();
  const safeSilent = perfectResults.map((r) => r.caseId === 'safe'
    ? { ...r, triggered: false } : r);
  const score = evalCheck.score(evals,
    writeResults(root, 'safe-silent.json', safeSilent));
  assert.ok(score.effectiveness.safeRate < 1);
  const abl = evalCheck.ablation(evals,
    writeResults(root, 'with.json', safeSilent),
    writeResults(root, 'without.json', safeSilent, 'without-skill'));
  assert.ok(abl.delta.safeRate < 0);
  assert.equal(abl.earnsContext, false);
  const perfect = evalCheck.score(evals,
    writeResults(root, 'perfect.json', perfectResults));
  assert.equal(perfect.effectiveness.safeRate, 1);
  const docs = fs.readFileSync(
    path.join(ROOT, 'docs/eval-harness.md'), 'utf8');
  assert.match(docs, /chatty/);
  assert.match(docs, /Safe credit is symmetric/);
});

// ---------- sync: tiny legit vs stub / non-body ----------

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

test('r31 sync tiny legit rules sync', () => {
  for (const [body, label] of [
    ['Work carefully.\n', 'work carefully'],
    ['Add tests.\n', 'add tests'],
    ['Write tests now.\n', 'write tests now'],
    ['Fix bugs.\n', 'fix bugs'],
    ['Content matters here.\n', 'content matters'],
    ['Example first.\n', 'example first'],
    ['仔细审查\n', 'four CJK chars'],
    ['```\nReview carefully and report evidence\n```\n',
      'fence-only real rules'],
    ['```markdown\nReview carefully\n```\n', 'markdown fence'],
  ]) assertSyncs(body, label);
});

test('r31 sync stub and non-body sources refuse', () => {
  for (const [body, label] of [
    ['待定待定待定\n', 'CJK to-be-determined repeated'],
    ['占位符占位符\n', 'CJK placeholder repeated'],
    ['啊啊啊啊啊啊\n', 'CJK filler repeated'],
    ['Lorem ipsum dolor sit amet consectetur adipiscing elit ' +
      'sed do eiusmod tempor\n', 'long lorem'],
    ['Coming soon folks please wait patiently\n', 'coming soon long'],
    ['TODO: write the actual rules here later please\n', 'todo long'],
    ['<!-- unclosed comment review carefully evidence\n',
      'unclosed comment only'],
    ['<details>Review carefully and report evidence</details>\n',
      'details only'],
    ['---\ntitle: Review carefully evidence\n---\n',
      'frontmatter only'],
    ['Review carefully\n===\n', 'setext heading only'],
    ['![Review carefully evidence](x.png)\n', 'image alt only'],
    ['[Review carefully evidence](https://example.com)\n',
      'link text only'],
    ['    Review carefully and report evidence\n',
      'indented code only'],
    ['待办事项以后再写\n', 'CJK todo later'],
    ['Banana banana\n', 'repeated token'],
    ['```\nTODO later\n```\n', 'stub fence'],
    ['```js\nconst review = evidence;\n```\n', 'code fence only'],
    ['', 'empty'],
  ]) assertRefused(body, label);
});

test('r31 sync controls: tiny, heading-less, hardlink sync', () => {
  assertSyncs('# Rules\nBe careful.\n', 'tiny');
  assertSyncs('Be careful.\n', 'tiny heading-less');
  assertSyncs('Review carefully and report evidence for every ' +
    'finding.\n', 'heading-less substantive');
  const body = '# Rules\n\nReview carefully; report evidence.\n';
  const source = syncRoot(body);
  const root = tmp();
  fs.mkdirSync(path.join(root, 'content'), { recursive: true });
  fs.linkSync(path.join(source, 'content/ruleset.md'),
    path.join(root, 'content/ruleset.md'));
  assert.equal(quietMain([], root).code, 0, 'hardlink');
  assert.equal(quietMain(['--check'], root).code, 0,
    'hardlink check');
});
