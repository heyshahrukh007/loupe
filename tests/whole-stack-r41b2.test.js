'use strict';
// Round 41 group B2 regression pins: design qualified/
// temporary acceptance (temporary basis, with reservations
// and kin) does not name; pr-ledger analyzeLedger judges
// invalid scope (doubled/spaced negation, lone "!", dupes)
// and non-canonical changedFiles (src/../etc) itself, never
// converging; supply workspace-link siblings (no resolved
// target gap, encoded-traversal flag, canonical member
// dedupe); eval placeholder-model siblings (generic class/
// platform/vendor-only, descriptor-model, numbered and
// attached-number placeholders) earn no context. Bad cases
// paired with controls: plain prose acceptance names, a
// real model earns, an in-tree workspace link is a gap.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const design = require('../scripts/design');
const prLedger = require('../scripts/pr-ledger');
const { scanSupplyChain } = require('../scripts/supply-chain');
const evalCheck = require('../scripts/eval-check');
const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r41b2-'));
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
const designFinding = () => ({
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
});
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
  return design.decisionLinkErrors(root,
    { version: 1, findings: [designFinding()] });
}
test('design temporary-basis/with-reservations does not name', () => {
  const rejected = [
    'This accepts finding D-1 on a temporary basis.',
    'This accepts finding D-1 on temporary basis.',
    'On a temporary basis, this accepts finding D-1.',
    'This accepts finding D-1 on a provisional basis.',
    'This accepts finding D-1 on an interim basis.',
    'This accepts finding D-1 with reservations.',
    'With reservations, this accepts finding D-1.',
    'This accepts finding D-1 with some reservations.',
    'This accepts finding D-1 with serious reservations.',
    'This accepts finding D-1, with reservations noted.',
    'This accepts finding D-1 with caveats.',
    'This accepts finding D-1 with conditions.',
    'This accepts finding D-1 subject to reservations.',
    'This accepts finding D-1 as a stopgap.',
    'This accepts finding D-1 as an interim measure.',
    'This accepts finding D-1 for the moment.',
    'This accepts finding D-1 at present.',
    'This accepts finding D-1 reluctantly.',
    'This accepts finding D-1 under protest.',
  ];
  for (const decision of rejected) {
    assert.ok(designErrors(decision)
      .some((e) => /does not name this finding/.test(e)), decision);
  }
  for (const decision of [
    'This accepts finding D-1.',
    'We accept finding D-1.',
    'We accept finding D-1 without reservations.',
    'This accepts finding D-1 on a permanent basis.',
    'This accepts finding D-1 without caveats.',
  ]) {
    assert.deepEqual(designErrors(decision), [], decision);
  }
});
test('pr-ledger invalid scope never converges in analyze', () => {
  const ledger = (globs) => ({
    version: 1,
    pr: { number: 1, baseRef: 'main', headRef: 'fix/x' },
    scope: { globs },
    rounds: [{ round: 1, blocking: 0, headSha: '0123abc' }],
    entries: [],
  });
  for (const [globs, files] of [
    [['src/**', '!!src/secret.js'], ['src/secret.js']],
    [['src/**', '! src/secret.js'], ['src/secret.js']],
    [['src/**', '!src/secret.js '], ['src/secret.js']],
    [['!!src/**'], []],
    [['! src/**'], []],
    [['!'], []],
    [['src/**', '!'], ['src/a.js']],
    [['src/**', 'src/**'], ['src/a.js']],
    [['../**'], []],
    [['/src/**'], []],
    [['!src/secret.js'], []],
    [[], []],
  ]) {
    const result = prLedger.analyzeLedger(ledger(globs),
      { changedFiles: files });
    assert.equal(result.converged, false, JSON.stringify(globs));
    assert.notEqual(result.exitCode, 0, JSON.stringify(globs));
    assert.ok(result.gaps.some((gap) =>
      /scope globs are invalid/.test(gap)), JSON.stringify(globs));
  }
  const clean = prLedger.analyzeLedger(
    ledger(['src/**', '!src/secret.js']),
    { changedFiles: ['src/a.js'] });
  assert.equal(clean.converged, true);
  assert.equal(clean.exitCode, 0);
});
test('pr-ledger non-canonical changedFiles are violations', () => {
  const ledger = {
    version: 1,
    pr: { number: 1, baseRef: 'main', headRef: 'fix/x' },
    scope: { globs: ['src/**'] },
    rounds: [{ round: 1, blocking: 0, headSha: '0123abc' }],
    entries: [],
  };
  for (const file of [
    'src/../etc/passwd', 'src/./a.js', './src/a.js',
    'src//a.js', '/etc/passwd', '../etc/passwd',
    'src\\..\\etc\\passwd', 'src/%2e%2e/etc/passwd',
    'src%2f..%2fetc/passwd', '', 'src/a.js/',
  ]) {
    const result = prLedger.analyzeLedger(ledger,
      { changedFiles: [file] });
    assert.equal(result.converged, false, file);
    assert.equal(result.exitCode, 1, file);
    assert.ok(result.scopeViolations.length >= 1, file);
  }
  for (const file of ['src/a.js', 'src/my file.js',
      'src/nested/b.js']) {
    const result = prLedger.analyzeLedger(ledger,
      { changedFiles: [file] });
    assert.deepEqual(result.scopeViolations, [], file);
    assert.equal(result.converged, true, file);
  }
});
const GOOD512 = 'sha512-' + Buffer.alloc(64, 7).toString('base64');
function supplyTree(lockPackages, pkg) {
  const root = tmp();
  write(root, 'package.json', JSON.stringify(pkg));
  write(root, 'package-lock.json', JSON.stringify({
    name: 'app', lockfileVersion: 3, packages: lockPackages }));
  return scanSupplyChain(root, {});
}
test('supply workspace-link siblings', () => {
  const rootEntry = { '': { name: 'app',
    dependencies: { foo: '1.0.0' } } };
  const pkg = { name: 'app', workspaces: ['packages/*'],
    dependencies: { foo: '1.0.0' } };
  // Link with no resolved target: a named gap, no flag.
  for (const entry of [{ link: true },
      { link: true, resolved: '' }]) {
    const report = supplyTree({ ...rootEntry,
      'node_modules/foo': entry }, pkg);
    assert.ok(report.gaps.some((gap) =>
      /link entry with no resolved target/.test(gap.reason)),
      JSON.stringify(entry));
    assert.ok(!report.flags.some((flag) =>
      flag.kind === 'non-registry-source'), JSON.stringify(entry));
  }
  // Encoded traversal is outside-tree: flag, not a gap.
  for (const resolved of ['%2e%2e/outside/foo',
      'packages%2f..%2foutside']) {
    const report = supplyTree({ ...rootEntry,
      'node_modules/foo': { link: true, resolved } }, pkg);
    assert.ok(report.flags.some((flag) =>
      flag.kind === 'non-registry-source'), resolved);
    assert.ok(!report.gaps.some((gap) =>
      /workspace link/.test(gap.reason)), resolved);
  }
  // Canonical spellings dedupe against the member entry.
  for (const resolved of ['packages/foo', './packages/foo',
      'packages/foo/', 'packages//foo', 'packages/./foo']) {
    const report = supplyTree({ ...rootEntry,
      'packages/foo': { name: 'foo', version: '1.0.0' },
      'node_modules/foo': { link: true, resolved } }, pkg);
    assert.deepEqual(report.flags, [], resolved);
    assert.deepEqual(report.duplicates, [], resolved);
    assert.ok(report.gaps.some((gap) =>
      /workspace link/.test(gap.reason)), resolved);
  }
  const registry = supplyTree({ ...rootEntry,
    'node_modules/foo': { version: '1.0.0',
      resolved: 'https://registry.npmjs.org/foo/-/foo-1.0.0.tgz',
      integrity: GOOD512 } },
    { name: 'app', dependencies: { foo: '1.0.0' } });
  assert.deepEqual(registry.flags, []);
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
test('eval placeholder siblings gap, real models earn', () => {
  const placeholders = [
    'agent', 'bot', 'system', 'service', 'platform',
    'endpoint', 'deployment', 'harness', 'runner',
    'evaluator', 'judge', 'large-model', 'small-model',
    'fast-model', 'best-model', 'frontier-model',
    'reasoning-model', 'language-model', 'foundation-model',
    'large-language-model', 'small-language-model',
    'base-model', 'chat-model', 'hosted-model',
    'primary-model', 'fallback-model', 'temporary-model',
    'newest-model', 'stable-model', 'live-model',
    'ai-1', 'ai-model-1', 'ai2', 'auto2', 'openai2',
    'unnamed2', 'version-1', 'model-version-1', 'release-1',
    'to-be-determined', 'to-be-announced', 'not-available',
    'not-applicable', 'fill-in-model', 'model-goes-here',
    'replace-me', 'replace-with-model', 'withheld',
    'undisclosed', 'unrecorded', 'unidentified', 'nameless',
    'anthropic', 'google', 'meta', 'microsoft', 'amazon',
    'azure', 'bedrock', 'vertex', 'ollama', 'openrouter',
    'state-of-the-art-model',
  ];
  for (const model of placeholders) {
    const report = ablationFor(model);
    assert.equal(report.earnsContext, false, model);
    assert.ok(report.gaps.some((gap) => /model/.test(gap)), model);
  }
  for (const model of ['gpt-5', 'gpt2', 'claude', 'llama',
      'qwen', 'model-a', 'mistral', 'gemini', 'phi-4',
      'meta-llama', 'google-gemini']) {
    const report = ablationFor(model);
    assert.equal(report.earnsContext, true, model);
    assert.deepEqual(report.gaps, [], model);
  }
});
