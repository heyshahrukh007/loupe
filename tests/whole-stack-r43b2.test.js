'use strict';
// Round 43 group B2 regression pins: design de-facto /
// frequency / qualified-duration hedges (in effect, for
// practical purposes, as things stand, in reality,
// de-facto/defacto/by-default/in-practice, generally
// speaking, in general, as a rule, typically/normally/
// ordinarily/usually, indefinitely-ish, semi indefinitely,
// permanently-ish) name nothing, while plain/unconditional/
// permanent/indefinitely/forever/in-perpetuity and once-
// and-for-all acceptance names, and by-default/in-practice
// plus indefinitely-beside-pending still do not; eval
// descriptor models (size/strength/class/role/price/
// deployment/quantifier/age words, bare or beside model)
// earn no context, while real/codename names earn;
// coverage bare/filler invariants (verified, looks fine,
// works as intended, clean/secure/safe, in place, best
// practices followed, trust me, ditto, unchanged, existing
// invariant and kin) are placeholders while legit noun
// phrases validate; coverage status words are domain nouns
// in surface/scope/invariant (pending-orders, unknown-
// devices, unverified-users, in-progress-orders, wip-items,
// coming-soon surfaces and their invariant claims validate
// like todo-items/draft-posts) while bare pending/unknown,
// pending review meta, and deferral reasons stay
// placeholders; supply scheme-prefixed workspace links
// (file:/link:/workspace:/portal:packages/foo) canonicalise
// to the bare in-tree-member gap with no flag or duplicate,
// while non-member targets keep the non-member gap and
// traversal/absolute targets still flag.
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r43b2-'));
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
test('design de-facto/frequency/qualified hedges do not name', () => {
  const hedges = [
    'in effect', 'for practical purposes', 'as things stand',
    'as it stands', 'in reality',
    'de-facto', 'defacto', 'by-default', 'in-practice',
    'generally speaking', 'in general', 'as a rule',
    'typically', 'normally', 'ordinarily', 'usually',
    'indefinitely-ish', 'semi indefinitely',
    'permanently-ish',
    // Sibling spellings/family members.
    'for all practical purposes', 'as matters stand',
    'in-effect', 'in-reality', 'generally',
    'as a general rule', 'commonly', 'often',
    'in most cases', 'for the most part',
    'most of the time', 'in the main',
    'in practical terms',
    'semi-indefinitely', 'partly permanently',
    'forever-ish', 'indefinitelyish',
    'by default', 'in practice',
    'indefinitely pending', 'pending indefinitely',
    'indefinitely pending review',
    'pending review indefinitely',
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
    'This accepts finding D-1 without reservations.',
    'This accepts finding D-1 without reservations or caveats.',
    'This accepts finding D-1 on a permanent basis.',
    'This accepts finding D-1 indefinitely.',
    'This accepts finding D-1 forever.',
    'This accepts finding D-1 in perpetuity.',
    'This accepts finding D-1 once and for all.',
    'This once and for all accepts finding D-1.',
    'Once and for all, this accepts finding D-1.',
  ]) {
    assert.deepEqual(designErrors(decision), [], decision);
  }
  // Once-and-for-all does not launder a real condition.
  for (const decision of [
    'This accepts finding D-1 once approved.',
    'This accepts finding D-1 once and for all pending review.',
  ]) {
    assert.ok(designErrors(decision).some((e) =>
      /does not name this finding/.test(e)), decision);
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
test('eval descriptor models earn no context', () => {
  const descriptors = [
    'big', 'huge', 'tiny', 'medium', 'mid', 'lite',
    'light', 'heavy', 'strong', 'weak', 'smartest',
    'cutting-edge', 'sota', 'frontier-class',
    'reasoning-class', 'generalist', 'specialist',
    'coder', 'coding', 'fastest', 'cheapest', 'free',
    'paid', 'edge', 'on-device', 'every', 'first',
    'second', 'old-model',
    // Sibling family members and spellings.
    'big-model', 'medium-model', 'strongest', 'top-tier',
    'generalist-model', 'free-tier', 'on-prem', 'third',
    'previous-model', 'bigmodel', 'frontierclass',
    'ondevice', 'budget-model', 'mobile-model',
    'lightweight', 'modern-model', 'client-side',
  ];
  for (const model of descriptors) {
    const report = ablationFor(model);
    assert.equal(report.earnsContext, false, model);
    assert.ok(report.gaps.some((gap) => /model/.test(gap)), model);
  }
  for (const model of ['claude', 'gpt-5-mini', 'gemini-pro',
      'model-x', 'xyz', 'claude-3', 'llama-3']) {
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
const surfaceErrors = (surface) =>
  validateCoverage({ units: [{ ...unit, surface }] });
test('coverage filler invariants are placeholders', () => {
  for (const invariant of [
    'verified', 'looks fine', 'works as intended',
    'passed', 'reviewed', 'checked', 'tested',
    'everything is fine', 'nothing to report', 'clean',
    'secure', 'safe', 'properly handled',
    'handled correctly', 'in place', 'controls in place',
    'security controls apply', 'best practices followed',
    'industry standard', 'common sense', 'obvious',
    'trust me', 'ditto', 'same as before', 'unchanged',
    'existing invariant',
    // Sibling family members.
    'confirmed', 'all clear', 'no issues found',
    'controls are in place', 'safeguards in place',
    'follows best practices', 'trust us',
    'same as last time', 'no change', 'current invariant',
    'it is secure', 'everything looks fine',
    'works as expected', 'nothing wrong', 'in order',
    'addressed', 'resolved',
  ]) {
    const errors = invariantErrors(invariant);
    assert.ok(errors.some((e) => /placeholder/.test(e)), invariant);
  }
});
test('coverage legit noun phrases validate', () => {
  for (const invariant of [
    'verified email is required before posting',
    'clean shutdown drains in-flight requests',
    'secure cookie flag is set on session cookies',
    'safe redirect targets are allowlisted',
    'checked items are owner-scoped',
    'tested endpoints require authentication',
    'reviewed reports are triaged weekly',
    'passed checks are recorded with actor',
    'unchanged records retain their owner',
    'existing invariant: tenant isolation holds',
    'controls in place for tenant isolation',
    'industry standard encryption is used for stored tokens',
  ]) {
    assert.deepEqual(invariantErrors(invariant), [], invariant);
  }
});
test('coverage status words are domain nouns', () => {
  for (const surface of [
    'GET /api/pending-orders', 'GET /api/unknown-devices',
    'GET /api/unverified-users',
    'GET /api/in-progress-orders', 'GET /api/wip-items',
    'GET /api/coming-soon',
    'GET /api/todo-items', 'GET /api/draft-posts',
    // Sibling surfaces.
    'GET /api/pending-payments', 'GET /api/unknown-sessions',
    'GET /api/unverified-accounts', 'GET /api/wip-features',
    'GET /api/in-progress-jobs',
    'GET /api/coming-soon-features', 'GET /coming-soon',
  ]) {
    assert.deepEqual(surfaceErrors(surface), [], surface);
  }
  for (const invariant of [
    'pending orders are owner-scoped',
    'pending payments are not marked paid',
    'unknown devices require step-up authentication',
    'unverified users cannot post',
    // Sibling claims.
    'pending comments are not public',
    'unknown callers are rejected',
    'unverified accounts cannot withdraw',
    'in-progress uploads expire after one hour',
    'wip features are not reachable',
    'coming-soon features are not reachable',
    'pending reviews are owner-scoped',
  ]) {
    assert.deepEqual(invariantErrors(invariant), [], invariant);
  }
  // A not_inspected scope is a surface name too.
  assert.deepEqual(validateCoverage({ units: [unit],
    not_inspected: [{ scope: 'GET /api/pending-orders',
      reason: 'business-flow abuse pass scheduled next run' }] }),
    []);
  for (const surface of ['pending', 'unknown',
      'pending review']) {
    assert.ok(surfaceErrors(surface).some((e) =>
      /placeholder/.test(e)), surface);
  }
  for (const invariant of ['pending', 'unknown',
      'unverified', 'wip', 'pending review',
      'pending approval', 'pending orders',
      'pending review is required']) {
    assert.ok(invariantErrors(invariant).some((e) =>
      /placeholder/.test(e)), invariant);
  }
  // Reason fields never rescue: a deferral reason stays a
  // placeholder however domain-shaped its words read.
  for (const reason of ['pending review',
      'pending orders are owner-scoped',
      'unknown devices require step-up authentication']) {
    const errors = validateCoverage({ units: [{ ...unit,
      status: 'deferred', reason,
      reviewed_paths: undefined, checks: undefined }] });
    assert.ok(errors.some((e) =>
      /reason is a placeholder/.test(e)), reason);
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
test('supply scheme-prefixed member links canonicalise', () => {
  for (const resolved of [
    'packages/foo', 'file:packages/foo',
    'link:packages/foo', 'workspace:packages/foo',
    'portal:packages/foo', 'file:./packages/foo',
    'FILE:packages/foo', 'file:packages\\foo',
    'link:packages/foo/',
  ]) {
    const report = supplyTree(resolved);
    assert.deepEqual(report.flags, [], resolved);
    assert.deepEqual(report.duplicates, [], resolved);
    assert.ok(report.gaps.some((gap) =>
      /workspace link to the in-tree member \(packages\/foo\)/
        .test(gap.reason)), resolved);
  }
  // Non-member scheme-prefixed targets keep the non-member
  // gap wording, never the member claim or a flag.
  for (const resolved of [
    'file:outside/foo', 'link:packages/foo2',
    'workspace:PACKAGES/foo',
    'file:packages/foo/../../outside',
  ]) {
    const report = supplyTree(resolved);
    assert.deepEqual(report.flags, [], resolved);
    assert.ok(report.gaps.some((gap) =>
      /not a workspace member/.test(gap.reason)), resolved);
    assert.ok(!report.gaps.some((gap) =>
      /in-tree member/.test(gap.reason)), resolved);
  }
  // Traversal/absolute/URL/range scheme targets still flag.
  for (const resolved of [
    'file:../outside', 'workspace:../outside',
    'link:/abs/path', 'file:https://evil.example/foo.tgz',
    'workspace:*', 'file:%2e%2e/outside',
  ]) {
    const report = supplyTree(resolved);
    assert.ok(report.flags.some((flag) =>
      flag.kind === 'non-registry-source'), resolved);
    assert.ok(!report.gaps.some((gap) =>
      /in-tree member/.test(gap.reason)), resolved);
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
