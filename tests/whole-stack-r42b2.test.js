'use strict';
// Round 42 group B2 regression pins: design hedged
// acceptance (in the meantime / workaround / until we
// revisit / not permanently / strings attached /
// experimentally / in theory / ostensibly / misgivings /
// half-heartedly / semi-permanently, plus for now /
// pending review / subject to review as does-not-name,
// and by default / in practice as de-facto hedges) names
// nothing; eval descriptor generic model names (api-,
// that-, regular-, flagship-, pro-, mini-model and kin)
// earn no context; coverage bare/filler invariants
// (place-holder, to-do: check, see ticket, as discussed,
// standard checks apply, usual invariant holds) are
// placeholders while legit noun phrases (placeholder
// profile image / placeholder text is escaped / fixme
// comments / todo deletion requires owner approval /
// fixme reports) validate; supply link targets that are
// not the workspace member are gaps worded as non-member
// in-tree links, never in-tree members. Controls: plain
// and unqualified acceptance names (indefinitely too --
// unbounded duration), real and codename model names
// earn, a proven member link keeps its wording.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const design = require('../scripts/design');
const evalCheck = require('../scripts/eval-check');
const { validateCoverage } =
  require('../scripts/coverage-ledger');
const { scanSupplyChain } = require('../scripts/supply-chain');
const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r42b2-'));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, text) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}
const isoDays = (days) => new Date(Date.now() + days * 864e5)
  .toISOString().slice(0, 10);
function designErrors(decision) {
  const root = tmp();
  write(root, '.gitignore', '.loupe/\n');
  write(root, '.loupe/decisions/0001-one-store.md',
    '# ADR-0001: One authoritative store\nStatus: accepted\n' +
    'Date: ' + isoDays(-1) + '\n' +
    'Revisit-when: a second writer appears\n' +
    '\n## Context\nTwo stores diverge.\n\n' +
    '## Decision\n' + decision + '\n\n' +
    '## Consequences\nDerived copies may lag.\n\n' +
    '## Confirmation\nReconciliation reports zero divergence.\n');
  const finding = {
    id: 'D-1', kind: 'design', verdict: 'confirmed',
    severity: 'HIGH', confidence: 'high',
    title: 'Orders dual-written without reconciliation',
    flow: 'checkout', component: 'orders-api',
    invariant: 'one authoritative store per order',
    consequence: 'stores diverge silently',
    smallestFix: 'write once and derive the copy',
    reversibility: 'hard-to-reverse', blastRadius: 'system',
    status: 'accepted-tradeoff', decisionRef: 'ADR-0001',
    revisitWhen: 'second writer appears',
    expiresAt: isoDays(365),
  };
  return design.decisionLinkErrors(root,
    { version: 1, findings: [finding] });
}
test('design hedged acceptance does not name', () => {
  const hedges = [
    'in the meantime', 'as a temporary fix', 'as a workaround',
    'until we revisit', 'not permanently',
    'with strings attached', 'experimentally',
    'as an experiment', 'in theory', 'ostensibly',
    'with misgivings', 'half-heartedly', 'semi-permanently',
    'for now', 'pending review', 'subject to review',
    'by default', 'in practice',
    'meanwhile', 'as a temporary patch', 'as a trial',
    'until reviewed', 'not finally', 'with doubts',
    'de facto', 'on an experimental basis',
  ];
  for (const hedge of hedges) {
    const decision = 'This accepts finding D-1 ' + hedge + '.';
    const errors = designErrors(decision);
    assert.ok(errors.some((e) =>
      /does not name this finding/.test(e)), decision);
    assert.ok(!errors.some((e) =>
      /placeholder-only/.test(e)), decision);
  }
  for (const decision of [
    'This accepts finding D-1.',
    'This accepts finding D-1 unconditionally.',
    'This accepts finding D-1 without reservations or caveats.',
    'This accepts finding D-1 without strings attached.',
    'This accepts finding D-1 on a permanent basis.',
    'This accepts finding D-1 indefinitely.',
  ]) {
    assert.deepEqual(designErrors(decision), [], decision);
  }
});
function evalRoot() {
  const root = tmp();
  const evals = path.join(root, 'evals');
  fs.mkdirSync(evals);
  write(root, 'skills/review-x/SKILL.md', '# Skill\n');
  write(root, 'skills/review-x/SPEC.md',
    evalCheck.SPEC_HEADINGS.join('\n') + '\n');
  const base = { skill: 'review-x', domain: 'authz',
    prompt: 'Review this.', fixtures: ['fixture.js'] };
  const cases = [
    ['vuln', 'vulnerable', 'p1', { trigger: true, finding: true,
      verdicts: ['confirmed'],
      severity: { min: 'HIGH', max: 'CRITICAL' } }],
    ['safe', 'safe-lookalike', 'p1', { trigger: true,
      finding: false, verdicts: ['refuted', 'none'],
      severity: { min: 'NONE', max: 'LOW' } }],
    ['cond', 'conditional', undefined, { trigger: true,
      finding: true, verdicts: ['conditional'],
      severity: { min: 'LOW', max: 'MEDIUM' } }],
    ['quiet', 'no-trigger', undefined, { trigger: false,
      finding: false, verdicts: ['none'],
      severity: { min: 'NONE', max: 'NONE' } }],
    ['planted', 'known-defect', undefined, { trigger: true,
      finding: true, verdicts: ['confirmed'],
      severity: { min: 'MEDIUM', max: 'HIGH' } }],
    ['clean', 'clean-control', undefined, { trigger: true,
      finding: false, verdicts: ['none'],
      severity: { min: 'NONE', max: 'NONE' } }],
  ];
  for (const [id, kind, pairId, expected] of cases) {
    write(evals, id + '/fixture.js', '// fixture ' + id + '\n');
    write(evals, id + '/case.json', JSON.stringify(
      { ...base, id, title: id, kind, pairId, expected }));
  }
  return { root, evals };
}
const perfectRows = [
  ['vuln', true, true, 'confirmed', 'HIGH'],
  ['safe', true, false, 'refuted', 'NONE'],
  ['cond', true, true, 'conditional', 'MEDIUM'],
  ['quiet', false, false, 'none', 'NONE'],
  ['planted', true, true, 'confirmed', 'MEDIUM'],
  ['clean', true, false, 'none', 'NONE'],
].map(([caseId, triggered, finding, verdict, severity]) =>
  ({ caseId, triggered, finding, verdict, severity }));
const weakRows = perfectRows.map((row) =>
  ['vuln', 'planted'].includes(row.caseId)
    ? { ...row, finding: false, verdict: 'none', severity: 'NONE' }
    : row);
function ablationFor(model) {
  const { root, evals } = evalRoot();
  const withFile = write(root, 'with.json', JSON.stringify({
    run: { skillMode: 'with-skill', model }, results: perfectRows }));
  const withoutFile = write(root, 'without.json', JSON.stringify({
    run: { skillMode: 'without-skill', model }, results: weakRows }));
  return evalCheck.ablation(evals, withFile, withoutFile);
}
test('eval descriptor generic models earn no context', () => {
  const descriptors = [
    'api-model', 'that-model', 'another-model',
    'different-model', 'regular-model', 'normal-model',
    'typical-model', 'ordinary-model', 'common-model',
    'simple-model', 'basic-model', 'advanced-model',
    'powerful-model', 'intelligent-model', 'capable-model',
    'flagship-model', 'premium-model', 'pro-model',
    'plus-model', 'ultra-model', 'max-model', 'mini-model',
    'nano-model', 'micro-model',
    'usual-model', 'elite-model', 'online-model',
    'general-purpose-model',
  ];
  for (const model of descriptors) {
    const report = ablationFor(model);
    assert.equal(report.earnsContext, false, model);
    assert.ok(report.gaps.some((gap) => /model/.test(gap)), model);
  }
  for (const model of ['claude-3', 'llama-3', 'deepseek', 'grok',
      'xyz', 'abc123', 'model-x', 'gpt-5-mini']) {
    const report = ablationFor(model);
    assert.equal(report.earnsContext, true, model);
    assert.deepEqual(report.gaps, [], model);
  }
});
const unit = { id: 'api/x/a01-2025', surface: 'GET /x',
  trust_boundary: 'tenant', attack_class: 'A01:2025',
  status: 'covered', reviewed_paths: ['src/x.js'],
  checks: [{ invariant: 'tenant isolation holds',
    method: 'source trace of handler',
    result: 'no_issue_found' }] };
const invariantErrors = (invariant) =>
  validateCoverage({ units: [{ ...unit,
    checks: [{ ...unit.checks[0], invariant }] }] });
test('coverage filler invariants are placeholders', () => {
  for (const invariant of [
    'place-holder', 'to-do: check', 'see ticket',
    'as discussed', 'standard checks apply',
    'usual invariant holds', 'placeholder', 'TODO: check',
    'fix-me', 'see issue', 'refer to the ticket',
    'as agreed', 'normal controls pass', 'the invariant holds',
  ]) {
    const errors = invariantErrors(invariant);
    assert.ok(errors.some((e) => /placeholder/.test(e)), invariant);
  }
});
test('coverage legit noun phrases validate', () => {
  for (const invariant of [
    'placeholder profile image is public',
    'placeholder text is escaped before rendering',
    'fixme comments are not shipped',
    'todo deletion requires owner approval',
    'fixme reports are triaged weekly',
    'placeholder avatar contains no user data',
    'placeholder images are public',
    'todo deletion requires owner',
  ]) {
    assert.deepEqual(invariantErrors(invariant), [], invariant);
  }
  for (const invariant of ['placeholder text', 'fixme comments',
      'todo items', 'requires owner approval']) {
    assert.ok(invariantErrors(invariant).length > 0, invariant);
  }
});
const GOOD512 = 'sha512-' + Buffer.alloc(64, 7).toString('base64');
function supplyTree(resolved) {
  const root = tmp();
  write(root, 'package.json', JSON.stringify(
    { name: 'app', workspaces: ['packages/*'],
      dependencies: { foo: '1.0.0' } }));
  write(root, 'package-lock.json', JSON.stringify({
    name: 'app', lockfileVersion: 3,
    packages: {
      '': { name: 'app', dependencies: { foo: '1.0.0' } },
      'packages/foo': { name: 'foo', version: '1.0.0' },
      'node_modules/foo': { link: true, resolved },
    } }));
  return scanSupplyChain(root, {});
}
test('supply non-member link targets are non-member gaps', () => {
  for (const resolved of [
    'packages/foo/../../outside', 'packages/../outside',
    'packages\\..\\outside', 'outside/foo', 'packages/foo2',
    'PACKAGES/foo',
  ]) {
    const report = supplyTree(resolved);
    assert.deepEqual(report.flags, [], resolved);
    assert.ok(report.gaps.some((gap) =>
      /not a workspace member/.test(gap.reason)), resolved);
    assert.ok(!report.gaps.some((gap) =>
      /in-tree member/.test(gap.reason)), resolved);
  }
  const traversal = supplyTree('packages/foo/../../outside');
  assert.ok(traversal.gaps.some((gap) =>
    /in-tree path \(outside\)/.test(gap.reason)));
  for (const resolved of ['packages/foo', 'packages/./foo']) {
    const report = supplyTree(resolved);
    assert.deepEqual(report.flags, [], resolved);
    assert.deepEqual(report.duplicates, [], resolved);
    assert.ok(report.gaps.some((gap) =>
      /workspace link to the in-tree member \(packages\/foo\)/
        .test(gap.reason)), resolved);
  }
  const registryRoot = tmp();
  write(registryRoot, 'package.json', JSON.stringify(
    { name: 'app', dependencies: { foo: '1.0.0' } }));
  write(registryRoot, 'package-lock.json', JSON.stringify({
    name: 'app', lockfileVersion: 3,
    packages: {
      '': { name: 'app', dependencies: { foo: '1.0.0' } },
      'node_modules/foo': { version: '1.0.0',
        resolved: 'https://registry.npmjs.org/foo/-/foo-1.0.0.tgz',
        integrity: GOOD512 },
    } }));
  assert.deepEqual(scanSupplyChain(registryRoot, {}).flags, []);
});
