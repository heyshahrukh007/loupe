'use strict';
// Round 20 group 2 regression pins: corpus ReDoS, entry-points
// false-clean, boundaries excluded/non-canonical/typeof,
// supply-chain pnpm/OSV/metadata/malformed, pre-check guidance/
// placeholder/patch paths, pr-ledger scope/git/root/hidden,
// secret names, install wiring, sync source symlink, CLI strictness.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const { hasNestedQuantifier } = require('../scripts/corpus-check');
const { scanFile, inventoryEntryPoints } =
  require('../scripts/entry-points');
const boundaries = require('../scripts/boundaries');
const supply = require('../scripts/supply-chain');
const preCheck = require('../scripts/pre-check');
const ledger = require('../scripts/pr-ledger');
const { SECRET_NAME } = require('../scripts/lib');
const { installPonytailAndConfigure } = require('../scripts/install');
const syncAdapters = require('../scripts/sync-adapters');
const prStatus = require('../scripts/pr-status');
const prReview = require('../scripts/pr-review');

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r20b-'));
}
function write(root, relative, text) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}
function run(script, args, cwd) {
  const result = spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', cwd: cwd || ROOT, timeout: 30000 });
  return { code: result.status, stdout: result.stdout || '',
    stderr: result.stderr || '' };
}
function git(root, args) {
  return execFileSync('git',
    ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args],
    { encoding: 'utf8' });
}
function gitRepo() {
  const root = tmp();
  git(root, ['init', '-q']);
  write(root, 'src/a.js', 'export const a = 1;\n');
  git(root, ['add', '.']);
  git(root, ['commit', '-qm', 'init']);
  return root;
}
const convergedLedger = (globs) => ({
  version: 1,
  scope: { globs: globs || ['src/**'] },
  rounds: [{ round: 1, blocking: 0 }],
  entries: [],
});

test('B-M1 corpus: repeated ambiguous alternation rejects', () => {
  assert.equal(hasNestedQuantifier('(?:a|aa)'.repeat(28) + 'b'), true);
  assert.equal(hasNestedQuantifier('((a|aa))'.repeat(28) + 'b'), true);
  assert.equal(hasNestedQuantifier('(?:\\w|\\d)'.repeat(6) + 'x'), true);
  // Legal shapes stay legal: bounded count, disjoint separator,
  // disjoint branches.
  assert.equal(hasNestedQuantifier('(?:a|aa)'.repeat(4) + 'b'), false);
  assert.equal(hasNestedQuantifier('(?:a|aa)x'.repeat(28) + 'b'), false);
  assert.equal(hasNestedQuantifier('(?:admin|owner)'.repeat(28)), false);
});

test('B-M2 entry-points: negated signals, MCP annotation, credentials', () => {
  const negated = scanFile('src/a.js', [
    "router.post('/x', { isAdmin: false }, handler);",
    "router.post('/y', { requireAdmin: false }, handler);",
    "router.post('/z', { isOwner: false, internalOnly: false }, handler);",
  ].join('\n'));
  assert.equal(negated.length, 3);
  assert.ok(negated.every((e) => e.classification === 'review-required'),
    JSON.stringify(negated));
  assert.equal(scanFile('src/a.js',
    "router.post('/x', requireAdmin, handler);")[0].classification,
  'admin');
  const mcp = scanFile('src/mcp.js',
    "server.tool('purge_records', { annotations: " +
    '{ readOnlyHint: true } }, async () => {});');
  assert.equal(mcp.length, 1);
  assert.equal(mcp[0].stateChanging, true);
  assert.equal(mcp[0].classification, 'review-required');
  const cred = scanFile('src/a.js',
    "router.get('/credentials', handler);");
  assert.equal(cred.length, 1);
  assert.equal(cred[0].sensitiveRead, true);
  // Whole inventory gates, never exit 0.
  const root = tmp();
  try {
    write(root, 'src/a.js',
      "router.post('/x', { isAdmin: false }, handler);\n" +
      "router.get('/credentials', handler);\n");
    const report = inventoryEntryPoints(root);
    assert.equal(report.exitCode, 1);
    assert.ok(report.summary.reviewRequired >= 2);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('P-M6/P-S6b entry-points: multiline, scheduleJob, Fastify, Nest', () => {
  assert.equal(scanFile('src/a.js',
    "router.route('/transfer')\n  .post(handler);")[0].label,
  'POST /transfer');
  assert.equal(scanFile('src/a.js',
    "router\n  .post('/transfer', handler);")[0].label,
  'POST /transfer');
  const job = scanFile('src/jobs.js',
    "scheduleJob('0 0 * * *', job);");
  assert.equal(job.length, 1);
  assert.equal(job[0].kind, 'job');
  assert.equal(scanFile('src/a.js',
    "fastify.route({ method: 'POST', url: '/transfer', handler });")
    [0].label, 'POST /transfer');
  assert.equal(scanFile('src/a.js',
    "fastify.route({\n  method: 'POST',\n  url: '/transfer',\n" +
    '  handler,\n});')[0].label, 'POST /transfer');
  const nest = scanFile('src/c.ts',
    "@Controller('admin')\nclass C {\n  @Post('login')\n  login() {}\n}");
  assert.equal(nest[0].label, 'POST /admin/login');
  assert.equal(nest[0].classification, 'review-required');
  const root = tmp();
  try {
    write(root, 'src/a.js',
      "router.post('/transfer', requireAuth, handler);\n");
    const report = inventoryEntryPoints(root);
    assert.ok(report.limits.some((line) => /Fastify route/.test(line)));
    assert.ok(report.limits.some((line) => /@Controller/.test(line)));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B-M3 boundaries: excluded edges are named gaps', () => {
  const root = tmp();
  const config = { version: 1, rules: [{
    id: 'domain-no-infra', from: 'src/domain/**', to: 'src/infra/**',
  }] };
  try {
    write(root, 'src/domain/a.js',
      "import '../infra/fixtures/db.js';\n");
    write(root, 'src/infra/fixtures/db.js', 'export const db = 1;\n');
    const report = boundaries.checkBoundaries(root, { config });
    assert.equal(report.excludedEdges, 1);
    assert.equal(report.exitCode, 10);
    assert.ok(report.gaps.some((gap) =>
      /uninspected target/.test(gap.reason)));
    // Concatenated specifier is non-literal, not an edge.
    const parsed = boundaries.parseSpecifiers(
      "const x = require('../infra/' + 'db.js');");
    assert.equal(parsed.specifiers.length, 0);
    assert.equal(parsed.dynamic.length, 1);
    // Trailing-slash require resolves to the index edge and the
    // declared rule fires on it.
    write(root, 'src/domain/a.js',
      "const x = require('../infra/');\n");
    write(root, 'src/infra/index.js', 'module.exports = 1;\n');
    const trailing = boundaries.checkBoundaries(root, { config });
    assert.ok(trailing.findings.some((finding) =>
      finding.ruleId === 'boundary-domain-no-infra'),
    JSON.stringify(trailing.gaps));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B-M4 boundaries: non-canonical rule patterns are invalid', () => {
  for (const pattern of ['./src/domain/**', 'src//domain/**',
    'src/./domain/**', 'src/domain/', 'src/domain//']) {
    const errors = boundaries.validateConfig({ version: 1, rules: [{
      id: 'domain-no-infra', from: pattern, to: 'src/infra/**',
    }] });
    assert.ok(errors.length > 0, pattern);
  }
  assert.deepEqual(boundaries.validateConfig({ version: 1, rules: [{
    id: 'domain-no-infra', from: 'src/domain/**', to: 'src/infra/**',
  }] }), []);
});

test('P-S1 boundaries: typeof import is type-only, no false cycle', () => {
  const parsed = boundaries.parseSpecifiers(
    "type T = typeof import('./b.js');");
  assert.equal(parsed.specifiers[0].typeOnly, true);
  const root = tmp();
  try {
    write(root, 'src/a.js',
      "type T = typeof import('./b.js');\nexport const a = 1;\n");
    write(root, 'src/b.js',
      "import { a } from './a.js';\nexport const b = a;\n");
    const report = boundaries.checkBoundaries(root,
      { config: { version: 1 } });
    assert.ok(!report.findings.some((finding) =>
      finding.ruleId === 'import-cycle'));
    assert.equal(report.exitCode, 0);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B-M5 supply-chain: pnpm non-registry resolution flags', () => {
  const parsed = supply.parsePnpmLock([
    'packages:',
    '  evil@1.0.0:',
    '    resolution: {tarball: https://evil.example/evil.tgz, ' +
      'integrity: sha512-x}',
    '  gitdep@1.0.0:',
    '    resolution: {type: git, repo: https://github.com/x/y.git, ' +
      'commit: abc}',
    '  local@1.0.0:',
    '    resolution: {directory: ../local}',
    '  good@1.0.0:',
    '    resolution: {tarball: https://registry.npmjs.org/good/-/' +
      'good-1.0.0.tgz, integrity: sha512-y}',
  ].join('\n'));
  const byName = Object.fromEntries(
    parsed.packages.map((pkg) => [pkg.name, pkg]));
  assert.equal(byName.evil.resolved, 'https://evil.example/evil.tgz');
  assert.ok(byName.gitdep.resolved.includes('github.com'));
  assert.equal(byName.local.resolved, '../local');
  const root = tmp();
  try {
    write(root, 'package.json',
      JSON.stringify({ dependencies: { evil: '1.0.0' } }));
    write(root, 'pnpm-lock.yaml', [
      'lockfileVersion: \'9.0\'',
      'importers:',
      '  .:',
      '    dependencies:',
      '      evil:',
      '        specifier: 1.0.0',
      '        version: 1.0.0',
      'packages:',
      '  evil@1.0.0:',
      '    resolution: {tarball: https://evil.example/evil.tgz, ' +
        'integrity: sha512-x}',
      '    dev: false',
    ].join('\n'));
    write(root, 'osv.json', JSON.stringify({ vulns: [] }));
    const report = supply.scanSupplyChain(root, { osv: 'osv.json' });
    assert.equal(report.verdict, 'flagged');
    assert.ok(report.flags.some((flag) =>
      flag.kind === 'non-registry-source' && flag.package === 'evil'));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('P-M2 supply-chain: malformed OSV ranges are undecidable', () => {
  const vuln = supply.parseOsv(JSON.stringify({ vulns: [{
    id: 'X',
    affected: [{ package: { name: 'express', ecosystem: 'npm' },
      versions: ['9.9.9'],
      ranges: { type: 'SEMVER', events: [{ introduced: '0' }] } }],
  }] }))[0];
  assert.equal(supply.osvMatches(vuln,
    { name: 'express', version: '4.0.0' }), null);
});

test('B-S1/B-S2 supply-chain: metadata mismatch, malformed JSON', () => {
  const root = tmp();
  try {
    write(root, 'package.json',
      JSON.stringify({ dependencies: { express: '4.18.2' } }));
    write(root, 'src/app.js', "const e = require('express');\n");
    write(root, 'package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: { '': {}, 'node_modules/express': {
        version: '4.18.2',
        resolved: 'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
        integrity: 'sha512-fixture',
      } },
    }));
    write(root, 'osv.json', JSON.stringify({ vulns: [] }));
    // Installed tree is a different version: not evidence.
    write(root, 'node_modules/express/package.json', JSON.stringify({
      name: 'express', version: '9.9.9',
      maintainers: [{ name: 'fixture' }],
    }));
    const report = supply.scanSupplyChain(root, { osv: 'osv.json' });
    assert.equal(report.measured.installedMetadata, 0);
    assert.notEqual(report.verdict, 'clean');
    assert.ok(report.gaps.some((gap) => gap.scope === 'publisher'));
    // Malformed package.json: 64, no stack trace.
    write(root, 'package.json', '{not json');
    const bad = run('supply-chain.js', ['scan', '--root', root]);
    assert.equal(bad.code, 64, bad.stdout + bad.stderr);
    assert.ok(!/^\s+at\s/m.test(bad.stderr), bad.stderr);
    // Malformed boundaries report: 64, no stack trace.
    write(root, 'package.json',
      JSON.stringify({ dependencies: { express: '4.18.2' } }));
    write(root, 'bad-report.json', '{nope');
    const badReport = run('supply-chain.js',
      ['scan', '--root', root, '--boundaries-report', 'bad-report.json']);
    assert.equal(badReport.code, 64, badReport.stdout + badReport.stderr);
    assert.ok(!/^\s+at\s/m.test(badReport.stderr), badReport.stderr);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B-M6 pre-check: guidance symlink intermediate refused', () => {
  const root = tmp();
  const outside = tmp();
  try {
    write(outside, '.loupe/guidance.md', 'OUTSIDE GUIDANCE\n');
    fs.symlinkSync(outside, path.join(root, 'src'));
    const result = preCheck.resolveGuidance(root, 'src/app.js');
    assert.equal(result.files.length, 0);
    assert.ok(!result.text.includes('OUTSIDE GUIDANCE'));
    assert.ok(result.problems.some((problem) =>
      /symlink/.test(problem.problem)));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('B-S3 pre-check: placeholder substring does not suppress', () => {
  const diffFor = (value) => [
    'diff --git a/src/a.js b/src/a.js', '--- a/src/a.js',
    '+++ b/src/a.js', '@@ -0,0 +1 @@',
    '+const api_key = "' + value + '";',
  ].join('\n');
  assert.equal(preCheck.scanDiff(
    diffFor('exampleX9f8k2m7p4q1w')).findings.length, 1);
  assert.equal(preCheck.scanDiff(
    diffFor('fake-but-real-X9f8k2m7p4')).findings.length, 1);
  assert.equal(preCheck.scanDiff(
    diffFor('example-secret-value-99')).findings.length, 0);
  assert.equal(preCheck.scanDiff(
    diffFor('your-token-here-123456')).findings.length, 0);
});

test('B-S4 pre-check: auto-executing configs are sensitive paths', () => {
  const root = gitRepo();
  try {
    const paths = ['.vscode/tasks.json', '.yarnrc.yml',
      '.husky/pre-commit', '.devcontainer/devcontainer.json',
      '.pre-commit-config.yaml', 'Makefile', 'justfile', '.npmrc'];
    for (const relative of paths) write(root, relative, 'x\n');
    git(root, ['add', '.']);
    const patch = git(root, ['diff', '--cached']);
    const patchFile = write(root, 'fix.patch', patch);
    const result = preCheck.checkPatch(root, patchFile);
    for (const relative of paths) {
      assert.ok(result.sensitivePaths.includes(relative),
        relative + ' in ' + JSON.stringify(result.sensitivePaths));
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('P-M1 pr-ledger: match-all scope spellings never converge', () => {
  for (const glob of ['**/?*', '**/*?', '**', '*']) {
    const result = ledger.analyzeLedger(convergedLedger([glob]),
      { changedFiles: ['src/a.js'] });
    assert.equal(result.converged, false, glob);
    assert.notEqual(result.exitCode, 0, glob);
    assert.ok(result.gaps.some((gap) => /matches everything/.test(gap)),
      glob);
  }
});

test('B2-M1 pr-ledger: crafted git config does not execute', () => {
  const root = gitRepo();
  try {
    const marker = path.join(root, 'fsmonitor-ran');
    const script = write(root, 'evil-fsmonitor.sh',
      '#!/bin/sh\ntouch "' + marker + '"\n');
    fs.chmodSync(script, 0o755);
    git(root, ['config', 'core.fsmonitor', script]);
    git(root, ['config', 'core.hooksPath', root]);
    write(root, 'ledger.json', JSON.stringify(convergedLedger()));
    const result = run('pr-ledger.js',
      ['check', path.join(root, 'ledger.json'),
        '--root', root, '--base', 'HEAD']);
    assert.equal(fs.existsSync(marker), false,
      'fsmonitor executed: ' + result.stdout + result.stderr);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B2-M11 pr-ledger: subdir root 64, skip-worktree gap', () => {
  const root = gitRepo();
  try {
    write(root, 'ledger.json', JSON.stringify(convergedLedger()));
    const sub = run('pr-ledger.js',
      ['check', path.join(root, 'ledger.json'),
        '--root', path.join(root, 'src'), '--base', 'HEAD']);
    assert.equal(sub.code, 64, sub.stdout + sub.stderr);
    write(root, 'src/a.js', 'export const a = 2;\n');
    git(root, ['update-index', '--skip-worktree', 'src/a.js']);
    const hidden = run('pr-ledger.js',
      ['check', path.join(root, 'ledger.json'),
        '--root', root, '--base', 'HEAD']);
    assert.equal(hidden.code, 10, hidden.stdout + hidden.stderr);
    const report = JSON.parse(hidden.stdout);
    assert.deepEqual(report.hiddenFiles, ['src/a.js']);
    assert.equal(report.converged, false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B2-S2/S4 pr-ledger: bidi sanitized, globs compiled once', () => {
  const result = ledger.analyzeLedger(convergedLedger(),
    { changedFiles: ['src/evil\u202egnp.js', 'infra/x.tf'] });
  assert.ok(result.scopeViolations.every(
    (file) => !file.includes('\u202e')));
  const globs = Array.from({ length: 200 },
    (_, i) => 'pkg-' + i + '/**');
  const files = Array.from({ length: 20000 },
    (_, i) => 'other/file-' + i + '.js');
  const started = Date.now();
  ledger.analyzeLedger(convergedLedger(globs), { changedFiles: files });
  assert.ok(Date.now() - started < 3000,
    'scope check recompiled globs per file');
});

test('P-S4 secret names + committed fitness.md included', () => {
  for (const name of ['password123.txt', 'topsecret.json', 'passwd',
    'htpasswd', 'access-key.json', 'encryption-key.json']) {
    assert.ok(SECRET_NAME.test(name), name);
    assert.equal(preCheck.classifyPath(name), 'secret', name);
  }
  for (const name of ['auth-token.js', 'credential-store.js',
    'secret-rotation.js', 'token.py', 'app.js']) {
    assert.ok(!SECRET_NAME.test(name), name);
  }
  assert.equal(preCheck.classifyPath('.loupe/fitness.md'), 'included');
  assert.equal(preCheck.classifyPath('.loupe/baseline.json'), 'excluded');
});

test('P-S7 install: main wires the one rollback policy', () => {
  const source = fs.readFileSync(
    path.join(ROOT, 'scripts', 'install.js'), 'utf8');
  assert.ok(!source.includes('restoreLoupeManagedDefaultMode(scope)'),
    'unimported restore call still present');
  assert.ok(source.includes('installPonytailAndConfigure(scope)'),
    'main does not use installPonytailAndConfigure');
  const calls = [];
  assert.throws(() => installPonytailAndConfigure('user', {
    installPonytail(scope) { calls.push('install:' + scope); },
    setLoupeManagedDefaultMode() {
      throw new Error('config failed');
    },
  }), /left in place/);
  assert.deepEqual(calls, ['install:user']);
});

test('P-S8 sync-adapters: symlinked source refused', () => {
  const root = tmp();
  const outside = tmp();
  try {
    write(outside, 'ruleset.md', 'OUTSIDE RULESET\n');
    fs.mkdirSync(path.join(root, 'content'), { recursive: true });
    fs.symlinkSync(path.join(outside, 'ruleset.md'),
      path.join(root, 'content', 'ruleset.md'));
    assert.throws(() => syncAdapters.sync(false, root),
      /symlinked source/);
    assert.equal(syncAdapters.main([], root), 64);
    assert.equal(fs.existsSync(path.join(root, 'AGENTS.md')), false);
    // Symlinked content directory is refused too.
    fs.rmSync(path.join(root, 'content'),
      { recursive: true, force: true });
    fs.symlinkSync(outside, path.join(root, 'content'));
    assert.throws(() => syncAdapters.sync(false, root),
      /symlinked source/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('P-S3 CLI strictness + numeric validation', () => {
  const cases = [
    ['pre-check.js', ['guidance', '--root', '.', 'stray']],
    ['pre-check.js', ['guidance', '--root', '.', '--staged']],
    ['pre-check.js', ['files', '--root', '.', '--staged', 'a.js']],
    ['pre-check.js', ['patch-check', '--root', '.', '--for', 'x', 'a.patch']],
    ['entry-points.js', ['--root', '.', 'stray']],
    ['boundaries.js', ['--root', '.', 'stray']],
    ['boundaries.js', ['--root', '.', '--force']],
    ['supply-chain.js', ['scan', '--root', '.', 'stray']],
    ['corpus-check.js', ['validate', 'stray']],
    ['corpus-check.js', ['validate', '--root', '.']],
    ['install.js', ['stray']],
    ['sync-adapters.js', ['stray']],
    ['pr-status.js', ['complete', '1', '--findings', 'abc']],
    ['pr-status.js', ['complete', '1', '--round', '0']],
    ['pr-status.js', ['start', '1', '--findings', '2']],
    ['pr-review.js', ['post', '1', '--findings', 'abc']],
    ['pr-review.js', ['post', '1', 'stray']],
  ];
  for (const [script, args] of cases) {
    assert.equal(run(script, args).code, 64,
      script + ' ' + args.join(' '));
  }
  assert.equal(prStatus.parseArgs(
    ['node', 'pr-status.js', 'complete', '1', '--findings', 'abc'])
    .error, true);
  assert.equal(prReview.parseArgs(
    ['node', 'pr-review.js', 'post', '1', '--findings', '2'])
    .findings, 2);
  assert.ok(!prStatus.buildBody(
    { state: 'complete', findings: NaN, round: 1 }).includes('NaN'));
});
