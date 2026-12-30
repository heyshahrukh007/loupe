'use strict';
// Round 44 group B2 regression pins: design approximator /
// present-time / qualified-permanence hedges (more or
// less, pretty much, all things considered, currently,
// presently, as of now, pseudo-permanently, once and for
// all-ish, for good-ish, forevermore-ish, permanently
// pending) name nothing, while plain/permanent/for good/
// once and for all acceptance names -- hyphenated
// once-and-for-all included, at either end of the
// sentence; eval bare descriptor models (size xl/xxl,
// consumer/open-source, modality audio/text, training
// tuned/fine-tuned/distilled/quantized, architecture
// dense/sparse/moe/transformer, maturity alpha/preview/
// experimental, provenance third-party/in-house/homebrew,
// with no -model suffix needed) earn no context, while
// real/codename names earn; coverage attestation filler
// (nothing suspicious, meets requirements, signed off,
// double-checked, manually verified, carefully checked,
// properly secured, adequately/appropriately handled,
// defenses in place, safeguards exist, security/auth is
// handled, access control/permissions/validation works,
// we checked/reviewed/verified, audit passed, scan
// clean, tests pass, no vulns, issue-free, risk-free,
// bulletproof, rock solid, good to go, lgtm, see
// previous, identical, example/sample invariant) is a
// placeholder while legit subject claims validate and
// the pending/unknown domain-noun rescue stays intact,
// money nouns included (pending balance cannot be
// spent, pending withdrawal requires owner approval);
// supply query/fragment/version suffixes on a member
// path (file:packages/foo?x=1, #frag,
// workspace:packages/foo@1.0.0) canonicalise to the
// in-tree-member gap consistently, never a flag or a
// duplicate, non-member suffix targets keep the
// non-member gap, and traversal still flags.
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r44b2-'));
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
test('design approximator/present/qualified hedges do not name', () => {
  const hedges = [
    'more or less', 'pretty much', 'all things considered',
    'currently', 'presently', 'as of now',
    'pseudo-permanently', 'once and for all-ish',
    'for good-ish', 'forevermore-ish', 'permanently pending',
    // Sibling spellings/family members.
    'more-or-less', 'pretty-much', 'all-things-considered',
    'everything considered', 'all considered',
    'roughly', 'approximately', 'near enough',
    'as of today', 'right now', 'at the moment',
    'at this time', 'for the present',
    'pseudo permanently', 'quasi-permanently',
    'once-and-for-all-ish', 'for-good-ish',
    'pending permanently', 'permanently pending review',
    'pending review permanently',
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
    'All things considered, this accepts finding D-1.',
    'Currently, this accepts finding D-1.',
    'More or less, this accepts finding D-1.',
  ]) {
    assert.ok(designErrors(decision).some((e) =>
      /does not name this finding/.test(e)), decision);
  }
  for (const decision of [
    'This accepts finding D-1.',
    'This accepts finding D-1 permanently.',
    'This accepts finding D-1 on a permanent basis.',
    'This accepts finding D-1 for good.',
    'This accepts finding D-1 once and for all.',
    'This once and for all accepts finding D-1.',
    'Once and for all, this accepts finding D-1.',
    // Hyphenated once-and-for-all names the same way.
    'This accepts finding D-1 once-and-for-all.',
    'This once-and-for-all accepts finding D-1.',
    'Once-and-for-all, this accepts finding D-1.',
    'This accepts finding D-1 forevermore.',
  ]) {
    assert.deepEqual(designErrors(decision), [], decision);
  }
  // A permanent phrase does not launder a real condition.
  for (const decision of [
    'This accepts finding D-1 once-and-for-all pending review.',
    'This accepts finding D-1 for good pending review.',
    'This accepts finding D-1 once approved.',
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
test('eval bare descriptor models earn no context', () => {
  const descriptors = [
    'xl', 'xxl', 'consumer', 'open-source', 'audio',
    'text', 'tuned', 'fine-tuned', 'distilled',
    'quantized', 'dense', 'sparse', 'moe', 'transformer',
    'alpha', 'preview', 'experimental', 'third-party',
    'in-house', 'homebrew',
    // Sibling family members and spellings.
    'xs', 'xxxl', 'extra-large', 'consumer-model',
    'prosumer', 'opensource', 'open-source-model',
    'speech', 'voice', 'video', 'image', 'text-model',
    'audio-model', 'finetuned', 'fine-tuned-model',
    'instruction-tuned', 'distilled-model',
    'quantized-model', 'quantised', 'dense-model',
    'sparse-model', 'moe-model', 'mixture-of-experts',
    'transformer-model', 'alpha-model', 'preview-model',
    'experimental-model', 'canary', 'nightly',
    'prerelease', 'early-access', 'thirdparty',
    'first-party', 'inhouse', 'homegrown', 'homemade',
    'diy', 'int8', 'fp16',
  ];
  for (const model of descriptors) {
    const report = ablationFor(model);
    assert.equal(report.earnsContext, false, model);
    assert.ok(report.gaps.some((gap) => /model/.test(gap)), model);
  }
  for (const model of ['claude', 'gpt-5-mini', 'gemini-pro',
      'model-x', 'xyz', 'claude-3', 'llama-3',
      // A descriptor beside a codename still earns:
      // matching is all-token, never substring.
      'xyz-alpha', 'audio-xyz']) {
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
test('coverage attestation filler is a placeholder', () => {
  for (const invariant of [
    'nothing suspicious', 'meets requirements',
    'signed off', 'double-checked', 'manually verified',
    'carefully checked', 'properly secured',
    'adequately handled', 'appropriately handled',
    'defenses in place', 'safeguards exist',
    'security is handled', 'auth is handled',
    'access control works', 'permissions work',
    'validation works', 'we checked', 'we reviewed',
    'we verified', 'audit passed', 'scan clean',
    'tests pass', 'no vulns', 'issue-free', 'risk-free',
    'bulletproof', 'rock solid', 'good to go', 'lgtm',
    'see previous', 'identical', 'example invariant',
    'sample invariant',
    // Sibling family members.
    'nothing concerning', 'nothing amiss',
    'no vulns found', 'no flaws',
    'meets the requirements', 'meets standards',
    'satisfies requirements', 'signed-off',
    'double checked', 'manually reviewed',
    'carefully verified', 'adequately protected',
    'appropriately configured', 'defenses exist',
    'security is enforced', 'auth works',
    'authentication is handled',
    'access control is enforced', 'permissions are handled',
    'validation is in place', 'we tested', 'we audited it',
    'audit clean', 'scan passed', 'tests passed',
    'checks pass', 'issue free', 'bug-free', 'risk free',
    'flawless', 'bullet-proof', 'rock-solid', 'good-to-go',
    'ready to go', 'looks good to me', 'see previous check',
    'see prior', 'identical to before', 'example check',
    'sample control', 'demo invariant',
  ]) {
    const errors = invariantErrors(invariant);
    assert.ok(errors.some((e) => /placeholder/.test(e)), invariant);
  }
});
test('coverage legit subject claims validate', () => {
  for (const invariant of [
    'verified email is required before posting',
    'security headers are set on every response',
    'auth tokens expire after one hour',
    'access control denies cross-tenant reads',
    'permissions are owner-scoped',
    'validation rejects oversized payloads',
    'defenses against csrf require a token',
    'safeguards limit login attempts per account',
    'audit log records every permission change',
    'scan results are stored with the build',
    'tests cover cross-tenant reads',
    'example uploads are scanned before sharing',
    'sample records are tenant-scoped',
    'identical requests return the same receipt',
    'password policy meets requirements for length and rotation',
    'existing invariant: tenant isolation holds',
  ]) {
    assert.deepEqual(invariantErrors(invariant), [], invariant);
  }
});
test('coverage pending/unknown rescue, money nouns included', () => {
  for (const invariant of [
    'pending balance cannot be spent',
    'pending withdrawal requires owner approval',
    // Sibling money claims.
    'pending deposits are not available for spending',
    'pending payout requires owner approval',
    'pending funds cannot be withdrawn',
    'pending settlement is not marked complete',
    // Rescue intact for the earlier families.
    'pending orders are owner-scoped',
    'pending payments are not marked paid',
    'unknown devices require step-up authentication',
    'unverified users cannot post',
  ]) {
    assert.deepEqual(invariantErrors(invariant), [], invariant);
  }
  for (const surface of [
    'GET /api/pending-balances',
    'GET /api/pending-withdrawals',
    'GET /api/pending-orders',
    'GET /api/unknown-devices',
  ]) {
    assert.deepEqual(surfaceErrors(surface), [], surface);
  }
  // Bare noun phrases and meta heads stay placeholders.
  for (const invariant of ['pending', 'unknown',
      'pending balance', 'pending withdrawal',
      'pending review', 'pending approval']) {
    assert.ok(invariantErrors(invariant).some((e) =>
      /placeholder/.test(e)), invariant);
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
test('supply suffix spellings canonicalise consistently', () => {
  // Query/fragment/version suffix on the member path is
  // the same workspace link however spelled: member gap,
  // never a flag or a duplicate.
  for (const resolved of [
    'file:packages/foo?x=1', 'file:packages/foo#frag',
    'file:packages/foo?x=1#frag',
    'link:packages/foo?version=1',
    'workspace:packages/foo@1.0.0',
    'workspace:packages/foo@^1.0.0',
    'workspace:packages/foo@*',
    'portal:packages/foo@latest',
    'packages/foo?x=1', 'packages/foo#frag',
    'packages/foo@1.0.0',
    'file:./packages/foo?x=EXAMPLEVALUE123',
    'file:packages/foo?next=../outside',
  ]) {
    const report = supplyTree(resolved);
    assert.deepEqual(report.flags, [], resolved);
    assert.deepEqual(report.duplicates, [], resolved);
    assert.ok(report.gaps.some((gap) =>
      /workspace link to the in-tree member \(packages\/foo\)/
        .test(gap.reason)), resolved);
  }
  // The same suffixes on a non-member path keep the
  // non-member gap wording, never the member claim or a
  // flag; a non-version @ suffix is part of the path.
  for (const resolved of [
    'file:outside/foo?x=1', 'file:packages/foo2#frag',
    'workspace:outside/foo@1.0.0',
    'file:packages/foo@bar',
  ]) {
    const report = supplyTree(resolved);
    assert.deepEqual(report.flags, [], resolved);
    assert.ok(report.gaps.some((gap) =>
      /not a workspace member/.test(gap.reason)), resolved);
    assert.ok(!report.gaps.some((gap) =>
      /in-tree member/.test(gap.reason)), resolved);
  }
  // Traversal/absolute/URL/range targets still flag,
  // suffix or not.
  for (const resolved of [
    'file:../outside?x=1',
    'file:packages/../../outside#frag',
    'file:packages/foo/../../../outside?x=1',
    'workspace:../outside@1.0.0',
    'link:/abs/path?x=1',
    'file:https://evil.example/foo.tgz?x=1',
    'workspace:*', 'workspace:^1.0.0',
    'file:%2e%2e/outside?x=1',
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
