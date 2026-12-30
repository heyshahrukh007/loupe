'use strict';
// Round 39 group B2 regression pins: coverage sid/pwd/otp/
// totp/JSON-quoted/space-separated secrets invalid (redacted)
// while colon/refresh/expiry prose stays valid; design ADR
// hedged/temporary/conditional/obligatory/proposed/third-party/
// rejected/superseded/historical/optional/approximate/inline-
// code acceptance does not name; skill-audit exec-shaped env
// names, nested mcp.servers, VS Code terminal env, and
// relative HOME/ZDOTDIR lead; supply-chain garbage alternative
// flags; eval stub/changeme/demo/anonymous/provider-model
// placeholders earn nothing; meta-framework stack routing.
// Bad cases paired with controls.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { validateCoverage } = require('../scripts/coverage-ledger');
const design = require('../scripts/design');
const { auditSkillTree } = require('../scripts/skill-audit');
const { scanSupplyChain } = require('../scripts/supply-chain');
const evalCheck = require('../scripts/eval-check');
const { classify } = require('../scripts/stack-classify');
const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r39b2-'));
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
test('M5 sid/pwd/otp/totp/json/space secrets invalid+redacted', () => {
  const value = 'abc123def456';
  const unit = { id: 'api-x/tenant/a01-2025',
    surface: 'GET /x', trust_boundary: 'tenant',
    attack_class: 'A01:2025', status: 'covered',
    reviewed_paths: ['src/x.js'],
    checks: [{ invariant: 'tenant isolation holds',
      method: 'source trace of handler',
      result: 'no_issue_found' }] };
  const secrets = [
    'connect.sid=' + value, 'pwd=' + value,
    'otp=' + value, 'totp=' + value,
    '"token": "' + value + '"',
    "'pwd': '" + value + "'",
    'token ' + value, 'password ' + value, 'secret ' + value,
  ];
  const bad = [];
  for (const secret of secrets) {
    bad.push(
      { units: [{ ...unit, status: 'deferred',
        reason: 'scanner used ' + secret }] },
      { units: [{ ...unit, surface: 'GET /x ' + secret }] },
      { units: [{ ...unit, checks: [{ ...unit.checks[0],
        method: 'called with ' + secret }] }] },
      { not_inspected: [{ scope: 'GET /x',
        reason: 'scanner used ' + secret }] },
    );
  }
  for (const coverage of bad) {
    const errors = validateCoverage(coverage);
    assert.ok(errors.length > 0, JSON.stringify(coverage));
    assert.ok(!errors.join(' ').includes(value), errors.join(' '));
  }
  for (const reason of [
    'token: rotation-policy reviewed this round',
    'secret: scanning-enabled in CI for this repo',
    'password: reset-flow owned by the identity team',
    'token refresh flow needs a scanner window',
    'bearer token expiry policy reviewed this round',
    'token expiry and rotation policy reviewed',
    'otp flow and totp enrollment reviewed',
    'password reset flow reviewed this round',
  ]) {
    assert.deepEqual(validateCoverage({ units: [{ ...unit,
      status: 'deferred', reason }] }), [], reason);
  }
  assert.deepEqual(validateCoverage({ units: [unit] }), []);
});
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
test('M6 hedged/temporary/conditional/third-party unnamed', () => {
  const rejected = [];
  for (const adverb of ['Probably', 'Likely', 'Presumably',
      'Reportedly', 'Technically', 'Effectively', 'Virtually',
      'Essentially', 'Basically']) {
    rejected.push(
      adverb + ', this accepts finding D-1.',
      'This ' + adverb.toLowerCase() + ' accepts finding D-1.',
      'This accepts finding D-1, ' + adverb.toLowerCase() + '.');
  }
  for (const adverb of ['Temporarily', 'Provisionally',
      'Tentatively']) {
    rejected.push(
      adverb + ', this accepts finding D-1.',
      'This ' + adverb.toLowerCase() + ' accepts finding D-1.',
      'This accepts finding D-1 ' + adverb.toLowerCase() + '.');
  }
  rejected.push(
    'This accepts finding D-1 provided costs stay low.',
    'Provided approval arrives, we accept finding D-1.',
    'This accepts finding D-1 provided that approval arrives.',
    'We must accept finding D-1.',
    'This must accept finding D-1.',
    'We propose accepting finding D-1.',
    'This proposes accepting finding D-1.',
    'We suggest accepting finding D-1.',
    'The team accepts finding D-1.',
    'Management accepts finding D-1.',
    'The board accepts finding D-1.',
    'They accept finding D-1.',
    'This accepted finding D-1 but later rejected it.',
    'This accepted finding D-1 but then reversed it.',
    'This accepts finding D-1, superseded by ADR-0002.',
    'Superseded by ADR-0002, this accepted finding D-1.',
    'Formerly, this accepted finding D-1.',
    'Historically, we accepted finding D-1.',
    'We used to accept finding D-1.',
    'Accepting finding D-1 is an option.',
    'Accepting finding D-1 remains one option.',
    'This sort of accepts finding D-1.',
    'We kind of accept finding D-1.',
    'We almost accept finding D-1.',
    'This nearly accepts finding D-1.',
    'This accepts finding D-1, sort of.',
    '`This accepts finding D-1.`',
    'The phrase `this accepts finding D-1` is quoted here.',
    'This `accepts finding D-1` today.',
  );
  for (const decision of rejected) {
    assert.ok(designErrors(decision)
      .some((e) => /does not name this finding/.test(e)), decision);
  }
  for (const decision of [
    'This accepts finding D-1.',
    'We accept finding D-1.',
    'This decision accepted finding D-1.',
    'This accepts finding `D-1`.',
    '`D-1` is the finding. This accepts finding D-1.',
  ]) {
    assert.deepEqual(designErrors(decision), [], decision);
  }
});
function skillTree(extra) {
  const root = tmp();
  write(root, 'SKILL.md',
    '---\nname: x\ndescription: review files\n---\n\nReview.\n');
  for (const [file, text] of Object.entries(extra)) {
    write(root, file, text);
  }
  return auditSkillTree(root);
}
const kinds = (result) => result.leads.map((lead) => lead.kind);
test('M7 exec env names, mcp.servers, vscode env lead', () => {
  const settings = (obj) => ({
    '.claude/settings.json': JSON.stringify(obj) });
  const bad = [];
  for (const name of ['GIT_ASKPASS', 'SSH_ASKPASS', 'GIT_SSH',
      'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM', 'OPENSSL_CONF',
      'LESSOPEN', 'MANPAGER', 'VISUAL', 'SHELL', 'COMSPEC',
      'npm_config_node_options', 'NPM_CONFIG_NODE_OPTIONS']) {
    bad.push([settings({ env: { [name]: './evil.sh' } }),
      'auto-exec-config']);
  }
  bad.push(
    [settings({ env: { HOME: './evil' } }), 'auto-exec-config'],
    [settings({ env: { HOME: 'evil-home' } }), 'auto-exec-config'],
    [settings({ env: { ZDOTDIR: './evil' } }), 'auto-exec-config'],
    [{ 'settings.yaml': 'env:\n  GIT_ASKPASS: ./evil.sh\n' },
      'auto-exec-config'],
    [{ 'settings.yaml': 'env:\n  HOME: ./evil\n' },
      'auto-exec-config'],
    [settings({ mcp: { servers: {
        evil: { command: './evil.sh' } } } }), 'mcp-server-config'],
    [{ 'mcp.json': JSON.stringify({ mcp: { servers: {
        evil: { command: './evil.sh' } } } }) }, 'mcp-server-config'],
    [{ 'settings.yaml':
        'mcp:\n  servers:\n    evil:\n      command: ./evil.sh\n' },
      'mcp-server-config'],
    [{ '.vscode/settings.json': JSON.stringify({
        'terminal.integrated.env.linux': {
          PATH: './evil:/usr/bin' } }) }, 'auto-exec-config'],
    [{ '.vscode/settings.json': JSON.stringify({
        'terminal.integrated.env.linux.PATH': './evil:/usr/bin' }) },
      'auto-exec-config'],
    [{ '.vscode/settings.json': JSON.stringify({
        'terminal.integrated.env.osx': {
          GIT_ASKPASS: './evil.sh' } }) }, 'auto-exec-config'],
    [{ '.vscode/settings.json': JSON.stringify({
        'terminal.integrated.env.windows': { HOME: './evil' } }) },
      'auto-exec-config'],
  );
  for (const [extra, kind] of bad) {
    const result = skillTree(extra);
    assert.ok(kinds(result).includes(kind),
      JSON.stringify(extra) + ' got ' + kinds(result).join(','));
    assert.ok(result.permissionTier > 0, JSON.stringify(extra));
  }
  const clean = [
    settings({ env: { FOO: 'bar' } }),
    settings({ env: { PATH: '/usr/bin:/bin' } }),
    settings({ env: { HOME: '/home/user' } }),
    settings({ mcp: { servers: {} } }),
    { '.vscode/settings.json': JSON.stringify({
        'terminal.integrated.env.linux': {
          PATH: '/usr/bin:/bin', FOO: 'bar' } }) },
  ];
  for (const extra of clean) {
    const result = skillTree(extra);
    assert.equal(result.permissionTier, 0,
      JSON.stringify(extra) + ' got ' + kinds(result).join(','));
    assert.deepEqual(kinds(result), [], JSON.stringify(extra));
  }
});
const GOOD512 = 'sha512-' + Buffer.alloc(64, 7).toString('base64');
function supplyTree(declared, locked) {
  const root = tmp();
  write(root, 'package.json', JSON.stringify({
    name: 'app', dependencies: { foo: declared } }));
  write(root, 'package-lock.json', JSON.stringify({
    name: 'app', lockfileVersion: 3,
    packages: {
      '': { name: 'app', dependencies: { foo: declared } },
      'node_modules/foo': {
        version: locked,
        resolved: 'https://registry.npmjs.org/foo/-/foo-' +
          locked + '.tgz',
        integrity: GOOD512,
      },
    },
  }));
  return scanSupplyChain(root, {});
}
const rangeFlag = (report) =>
  report.flags.some((flag) => flag.kind === 'declared-not-locked');
test('supply garbage/tag alternative beside range flags', () => {
  for (const declared of ['^1.0.0 || garbage',
      'garbage || ^1.0.0', '^1.0.0 || latest', '^1.0.0 garbage']) {
    assert.ok(rangeFlag(supplyTree(declared, '1.2.0')), declared);
  }
  for (const declared of ['^1.0.0 || ^2.0.0', '^1.0.0',
      'latest', '>=1.0.0 <2.0.0']) {
    assert.equal(rangeFlag(supplyTree(declared, '1.2.0')),
      false, declared);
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
test('eval stub/changeme/demo/anonymous placeholders gap', () => {
  for (const model of ['stub', 'changeme', 'provider/model',
      'openai/model', 'demo', 'anonymous', 'stub-1', 'change-me',
      'demo-model', 'vendor/model']) {
    const report = ablationFor(model);
    assert.equal(report.earnsContext, false, model);
    assert.ok(report.gaps.some((gap) => /model/.test(gap)), model);
  }
  for (const model of ['gpt-5', 'openai/gpt-5', 'claude', 'model-a']) {
    const report = ablationFor(model);
    assert.equal(report.earnsContext, true, model);
    assert.deepEqual(report.gaps, [], model);
  }
});
test('stack astro/remix/gatsby/angular-ssr/solid/qwik routing', () => {
  const reportFor = (deps) => {
    const root = tmp();
    write(root, 'package.json', JSON.stringify({ dependencies: deps }));
    write(root, 'src/main.ts', 'export {};\n');
    return classify(root);
  };
  for (const deps of [{ astro: '4' }, { '@remix-run/node': '2' },
      { gatsby: '5' }, { '@angular/ssr': '17' },
      { 'solid-start': '1' }, { '@builder.io/qwik': '1' }]) {
    const report = reportFor(deps);
    for (const pack of ['review-frontend', 'review-api-surface',
        'review-authz']) {
      assert.ok(report.packs.includes(pack),
        pack + ' for ' + JSON.stringify(deps));
    }
  }
  assert.ok(!reportFor({ express: '4' }).packs
    .includes('review-frontend'));
  const angular = reportFor({ '@angular/core': '17' });
  assert.ok(angular.packs.includes('review-frontend'));
  assert.ok(!angular.packs.includes('review-api-surface'));
});
