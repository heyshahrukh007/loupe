'use strict';
// Round 37 group B2 regression pins: design ADR
// nobody/no-one/hardly/if/hypothetically/in-theory/
// suppose/imagine/example/proposal/draft/proposed/false/
// premature/plan-eventually/report-says/quoted acceptance
// does not name; stack-classify Go gin/echo and Spring
// Boot pom/gradle route the web packs, Angular/Vue/Svelte
// deps route frontend; skill-audit settings
// bypassPermissions mode, command helper/statusLine/
// fileSuggestion keys, enableAllProjectMcpServers, and
// exec-shaped env assignments lead at tier > 0;
// supply-chain prerelease semver satisfaction and
// trailing/leading/doubled || invalid ranges flag.
// Bad cases paired with controls.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const ROOT = path.join(__dirname, '..');
const design = require('../scripts/design');
const { classify } = require('../scripts/stack-classify');
const { auditSkillTree } = require('../scripts/skill-audit');
const { scanSupplyChain } = require('../scripts/supply-chain');
const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r37b2-'));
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

// ---- B3: ADR non-accepting moods do not name ----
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

test('B3 nobody/hypothetical/proposal/quoted accept does not name', () => {
  const rejected = [
    'Nobody accepts finding D-1.',
    'No one accepts finding D-1.',
    'We hardly accept finding D-1.',
    'This hardly accepts finding D-1.',
    'If we accept finding D-1, costs follow.',
    'If this accepts finding D-1, we ship.',
    'Hypothetically, this accepts finding D-1.',
    'In theory, this accepts finding D-1.',
    'Suppose this accepts finding D-1.',
    'Imagine this accepts finding D-1.',
    'For example, this accepts finding D-1.',
    'Example: this accepts finding D-1.',
    'This proposal accepts finding D-1.',
    'The proposal accepts finding D-1.',
    'This draft accepts finding D-1.',
    'The proposed decision accepts finding D-1.',
    'False: this accepts finding D-1.',
    'It is false: this accepts finding D-1.',
    'This accepts finding D-1 is false.',
    'Accepting finding D-1 is premature.',
    'It is premature to accept finding D-1.',
    'This accepts finding D-1 prematurely.',
    'We plan eventually to accept finding D-1.',
    'The plan eventually accepts finding D-1.',
    'Eventually this accepts finding D-1.',
    'The report says this accepts finding D-1.',
    'A report says we accept finding D-1.',
    '"This accepts finding D-1."',
    '> This accepts finding D-1.',
    "The text 'accepts finding D-1' appears in the template.",
  ];
  for (const decision of rejected) {
    assert.ok(designErrors(decision)
      .some((e) => /does not name this finding/.test(e)),
      decision);
  }
  const accepted = [
    'This accepts finding D-1.',
    'We accept finding D-1.',
    'If costs rise, we revisit. This accepts finding D-1.',
    'The report is long. This accepts finding D-1.',
    'No one objected. This accepts finding D-1.',
    'This draft was reviewed. This accepts finding D-1.',
    'Not only does this accept finding D-1, it records cost.',
  ];
  for (const decision of accepted) {
    assert.deepEqual(designErrors(decision), [], decision);
  }
});

// ---- B8: stack routing for gin/echo, Spring, frontend deps ----
function stackReport(files) {
  const root = tmp();
  for (const [file, text] of Object.entries(files)) {
    write(root, file, text);
  }
  return classify(root);
}

test('B8 go gin/echo and spring-boot pom/gradle route web packs', () => {
  const web = [
    { 'go.mod': 'module x\nrequire github.com/gin-gonic/gin v1.9.1\n',
      'main.go': 'package main\n' },
    { 'go.mod': 'module x\nrequire (\n' +
        '\tgithub.com/labstack/echo/v4 v4.11.0\n)\n',
      'main.go': 'package main\n' },
    { 'pom.xml': '<project><parent><groupId>' +
        'org.springframework.boot</groupId><artifactId>' +
        'spring-boot-starter-parent</artifactId></parent>' +
        '<dependencies><dependency><groupId>' +
        'org.springframework.boot</groupId><artifactId>' +
        'spring-boot-starter-web</artifactId></dependency>' +
        '</dependencies></project>',
      'src/Main.java': 'class Main {}\n' },
    { 'build.gradle': 'dependencies {\n' +
        "  implementation 'org.springframework.boot:" +
        "spring-boot-starter-web'\n}\n",
      'src/Main.java': 'class Main {}\n' },
    { 'build.gradle.kts': 'dependencies {\n' +
        '  implementation("org.springframework.boot:' +
        'spring-boot-starter-webflux")\n}\n',
      'src/Main.kt': 'fun main() {}\n' },
  ];
  for (const files of web) {
    const report = stackReport(files);
    for (const pack of ['review-api-surface', 'review-authz',
        'review-injection']) {
      assert.ok(report.packs.includes(pack),
        pack + ' for ' + Object.keys(files).join(',') +
        ' got ' + report.packs.join(','));
    }
  }
  // A hyphenated look-alike is a different package: no web
  // routing from django-rest-framework alone.
  const lookalike = stackReport({
    'requirements.txt': 'django-rest-framework==3.14\n',
    'app.py': 'x = 1\n',
  });
  assert.ok(!lookalike.signals
    .some((signal) => signal.id === 'python-web'),
    JSON.stringify(lookalike.signals));
});

test('B8 angular/vue/svelte deps route frontend', () => {
  for (const deps of [
    { '@angular/core': '17', '@angular/common': '17' },
    { vue: '3' },
    { nuxt: '3' },
    { svelte: '4' },
    { '@sveltejs/kit': '2' },
  ]) {
    const report = stackReport({
      'package.json': JSON.stringify({ dependencies: deps }),
      'src/main.ts': 'export {};\n',
    });
    assert.ok(report.packs.includes('review-frontend'),
      JSON.stringify(deps) + ' got ' + report.packs.join(','));
  }
  const backendOnly = stackReport({
    'package.json': JSON.stringify({
      dependencies: { express: '4' } }),
    'src/main.ts': 'export {};\n',
  });
  assert.ok(!backendOnly.packs.includes('review-frontend'),
    backendOnly.packs.join(','));
});

// ---- B9: settings shapes lead at tier > 0 ----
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

test('B9 settings bypass/helpers/mcp-approval/exec-env lead', () => {
  const bad = [
    [{ '.claude/settings.json': JSON.stringify({
        permissions: { defaultMode: 'bypassPermissions' } }) },
      'broad-tool-allowlist'],
    [{ '.claude/settings.json': JSON.stringify({
        defaultMode: 'bypassPermissions' }) },
      'broad-tool-allowlist'],
    [{ 'settings.yaml':
        'permissions:\n  defaultMode: bypassPermissions\n' },
      'broad-tool-allowlist'],
    [{ '.claude/settings.json': JSON.stringify({
        apiKeyHelper: './helper.sh' }) }, 'auto-exec-config'],
    [{ '.claude/settings.json': JSON.stringify({
        awsCredentialExport: './export.sh' }) },
      'auto-exec-config'],
    [{ '.claude/settings.json': JSON.stringify({
        statusLine: { type: 'command',
          command: './status.sh' } }) }, 'auto-exec-config'],
    [{ '.claude/settings.json': JSON.stringify({
        fileSuggestion: { type: 'command',
          command: './suggest.sh' } }) }, 'auto-exec-config'],
    [{ 'settings.yaml':
        'statusLine:\n  type: command\n' +
        '  command: ./status.sh\n' }, 'auto-exec-config'],
    [{ '.claude/settings.json': JSON.stringify({
        enableAllProjectMcpServers: true }) },
      'mcp-server-config'],
    [{ '.claude/settings.json': JSON.stringify({
        enabledMcpjsonServers: ['project-server'] }) },
      'mcp-server-config'],
    [{ '.claude/settings.json': JSON.stringify({
        env: { NODE_OPTIONS: '--require ./evil.js' } }) },
      'auto-exec-config'],
    [{ '.claude/settings.json': JSON.stringify({
        env: { LD_PRELOAD: './evil.so' } }) },
      'auto-exec-config'],
    [{ 'settings.yaml':
        'env:\n  NODE_OPTIONS: --require ./evil.js\n' },
      'auto-exec-config'],
  ];
  for (const [extra, kind] of bad) {
    const result = skillTree(extra);
    assert.ok(kinds(result).includes(kind),
      JSON.stringify(extra) + ' got ' + kinds(result).join(','));
    assert.ok(result.permissionTier > 0,
      JSON.stringify(extra) + ' tier ' + result.permissionTier);
  }
  const clean = [
    { '.claude/settings.json': JSON.stringify({
        permissions: { defaultMode: 'default',
          allow: ['Bash(git status)'] } }) },
    { '.claude/settings.json': JSON.stringify({
        defaultMode: 'full' }) },
    { '.claude/settings.json': JSON.stringify({
        env: { FOO: 'bar' } }) },
    { '.claude/settings.json': JSON.stringify({
        enableAllProjectMcpServers: false,
        enabledMcpjsonServers: [] }) },
  ];
  for (const extra of clean) {
    const result = skillTree(extra);
    assert.equal(result.permissionTier, 0,
      JSON.stringify(extra) + ' got ' + kinds(result).join(','));
    assert.deepEqual(kinds(result), [], JSON.stringify(extra));
  }
});

// ---- B10: prerelease satisfaction, empty || alternative ----
const GOOD512 = 'sha512-' + Buffer.alloc(64, 7).toString('base64');
function supplyTree({ declared, locked }) {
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

test('B10 prerelease satisfaction follows npm tuple rule', () => {
  const bad = [
    ['^1.0.0', '1.2.0-beta.1'], ['*', '1.0.0-alpha'],
    ['>=1.0.0', '2.0.0-alpha'], ['<2.0.0', '1.2.3-beta'],
    ['^1.2.3-beta.1', '1.2.4-beta.1'],
    ['>=1.2.3-alpha <2.0.0', '1.5.0-beta'],
    ['1.0.0 - 2.0.0', '1.5.0-beta'],
    ['1.x', '1.2.0-beta'],
  ];
  for (const [declared, locked] of bad) {
    assert.ok(rangeFlag(supplyTree({ declared, locked })),
      declared + ' vs ' + locked);
  }
  const good = [
    ['^1.0.0', '1.2.0'], ['^1.2.3-beta.1', '1.2.3-beta.2'],
    ['^1.2.3-beta.1', '1.2.4'], ['1.2.3-beta.1', '1.2.3-beta.1'],
    ['>=1.2.3-alpha <2.0.0', '1.2.3-beta'],
    ['1.2.3-alpha - 2.0.0', '1.2.3-beta'],
    ['*', '1.0.0'], ['latest', '1.0.0-alpha'],
  ];
  for (const [declared, locked] of good) {
    assert.ok(!rangeFlag(supplyTree({ declared, locked })),
      declared + ' vs ' + locked);
  }
});

test('B10 trailing/leading/doubled || is invalid and flags', () => {
  const bad = [
    ['^2.0.0 ||', '1.2.0'], ['|| ^2.0.0', '1.2.0'],
    ['^2.0.0 || || ^3.0.0', '1.2.0'],
    ['^1.0.0 ||', '1.2.0'], ['||', '1.2.0'],
  ];
  for (const [declared, locked] of bad) {
    assert.ok(rangeFlag(supplyTree({ declared, locked })),
      declared + ' vs ' + locked);
  }
  for (const [declared, locked] of [
    ['^2.0.0 || ^1.0.0', '1.2.0'], ['^1.0.0', '1.2.0'],
  ]) {
    assert.ok(!rangeFlag(supplyTree({ declared, locked })),
      declared + ' vs ' + locked);
  }
});
