'use strict';
// Round 22 group 2 regression pins for the verified round-21
// findings (B1-B14, P-M3/P-S1/P-S2/P-S5, B-S4/B-S5/B-S7).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const entryPoints = require('../scripts/entry-points');
const boundaries = require('../scripts/boundaries');
const corpus = require('../scripts/corpus-check');
const supply = require('../scripts/supply-chain');
const preCheck = require('../scripts/pre-check');
const prStatus = require('../scripts/pr-status');
const prReview = require('../scripts/pr-review');
const cursorHooks = require('../scripts/cursor-hooks');
const install = require('../scripts/install');
const lib = require('../scripts/lib');

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r21b-'));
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
    { encoding: 'utf8', cwd: cwd || ROOT });
  return { code: result.status, stdout: result.stdout || '',
    stderr: result.stderr || '' };
}
const scan = (src, file = 'src/a.js') =>
  entryPoints.scanFile(file, src);
const labels = (src, file) => scan(src, file).map((e) => e.label);
const onlyClass = (src, file) => {
  const entries = scan(src, file);
  assert.equal(entries.length, 1, JSON.stringify(entries));
  return entries[0].classification;
};

test('B1 pr-status/pr-review reject gh flag injection in PR arg', () => {
  for (const bad of ['-Rvictim/repo', '--repo=victim/repo', '-1',
    'abc', '1;evil', 'https://evil.example/o/r/pull/1']) {
    assert.equal(prStatus.parseArgs(
      ['node', 'x', 'start', bad]).exitCode, 64, bad);
    assert.equal(prReview.parseArgs(
      ['node', 'x', 'post', bad, '--findings', '1']).exitCode, 64, bad);
  }
  assert.equal(prStatus.parseArgs(
    ['node', 'x', 'start', '42']).pr, '42');
  assert.ok(prStatus.isValidPrArg(
    'https://github.com/owner/repo/pull/42'));
});

test('B-S7 pr-status pagination, author/signature, numeric caps', () => {
  const pages = prStatus.collectCommentPages(
    (page) => page < 3 ? Array(100).fill({}) : [{ id: 201 }]);
  assert.equal(pages.length, 201);
  assert.throws(() => prStatus.collectCommentPages(
    () => Array(100).fill({}), 2), /not searched completely/);
  const marker = prStatus.MARKER;
  const comments = [
    { id: 1, body: 'quoted ' + marker + ' **Loupe**',
      user: { login: 'me' } },
    { id: 2, body: marker + '\n**Loupe** forged',
      user: { login: 'evil' } },
    { id: 3, body: marker + '\n**Loupe** real',
      user: { login: 'me' } },
  ];
  assert.equal(prStatus.findStatusComment(comments, 'me').id, 3);
  assert.equal(prStatus.parseArgs(['node', 'x', 'complete', '42',
    '--findings', '9'.repeat(400)]).exitCode, 64);
  assert.equal(prReview.parseArgs(['node', 'x', 'post', '42',
    '--round', '9'.repeat(400)]).exitCode, 64);
});

test('P-M3 entry-points: renamed receivers, array paths, Flask, addTool', () => {
  assert.deepEqual(labels("r.delete('/admin/x', h)"),
    ['DELETE /admin/x']);
  assert.deepEqual(labels(
    "expressApp.post('/a', h); v1.post('/b', h); myApp.post('/c', h)"),
    ['POST /a', 'POST /b', 'POST /c']);
  assert.deepEqual(labels("app.post(['/a', '/admin'], h)"),
    ['POST /a', 'POST /admin']);
  assert.deepEqual(labels(
    "@app.route('/admin', methods=['POST'])\ndef admin(): pass",
    'src/app.py'), ['POST /admin']);
  assert.deepEqual(labels(
    "server.addTool({ name: 'delete_user', parameters: {}, " +
    'execute: async () => {} })'), ['delete_user']);
  assert.deepEqual(labels(
    "app.post('/a', requireAdmin, h); app.post('/b', h)"),
    ['POST /a', 'POST /b']);
  assert.equal(scan(
    "app.post('/a', requireAdmin, h); app.post('/b', h)")[1]
    .classification, 'review-required');
  assert.deepEqual(labels(
    "router.route('/admin/x').get(h).post(h)"),
    ['GET /admin/x', 'POST /admin/x']);
  assert.deepEqual(labels("app.use('/transfer', h)"),
    ['ALL /transfer']);
  assert.deepEqual(labels("app.post\n('/transfer', h)"),
    ['POST /transfer']);
  // Obvious clients/caches are not routes.
  assert.deepEqual(labels(
    "axios.post('/transfer', data); cache.get('/admin')"), []);
});

test('B2 entry-points: negated/dead/conditional/wrong-receiver gates', () => {
  for (const src of [
    "app.post('/x', { requireLogin: false }, h)",
    "app.post('/x', { withAuth: false }, h)",
    "app.post('/x', { requireAdmin: null }, h)",
    "app.post('/x', { requireAdmin: 'false' }, h)",
    'app.post(\'/x\', (req, res) => { if (false) { requireAdmin(); } })',
    "otherRouter.use(requireAuth); app.post('/transfer', h)",
    "app.use(['/admin'], requireAdmin); app.post('/transfer', h)",
    "app.use(adminPath, requireAdmin); app.post('/transfer', h)",
    'if (process.env.AUTH) app.use(requireAuth); ' +
      "app.post('/transfer', h)",
    'if (process.env.AUTH) {\n  app.use(requireAuth);\n}\n' +
      "app.post('/transfer', h)",
    'app.post(\'/x\', (req, res) => { if (req.user) {} ' +
      'else { requireAdmin(); } })',
  ]) {
    assert.equal(onlyClass(src), 'review-required', src);
  }
  assert.equal(onlyClass(
    "app.use(requireAuth); app.post('/transfer', h)"),
    'authenticated');
  assert.equal(onlyClass(
    "app.use(['/admin', '/internal'], requireAdmin); " +
    "app.post('/admin/purge', h)"), 'admin');
  // MCP write verbs save/destroy/withdraw are inventoried.
  assert.deepEqual(labels(
    "server.tool('save_record', {}, h); " +
    "server.tool('destroy_record', {}, h); " +
    "server.tool('withdraw_funds', {}, h)"),
    ['save_record', 'destroy_record', 'withdraw_funds']);
});

test('B2/P-S5 entry-points: symlinked source gap, Nest array prefix', () => {
  const root = tmp();
  try {
    write(root, 'src/real.js', "app.post('/x', requireAuth, h);\n");
    write(root, 'elsewhere/secret-routes.js',
      "app.post('/y', h);\n");
    fs.symlinkSync(path.join(root, 'elsewhere/secret-routes.js'),
      path.join(root, 'src/linked.js'));
    const report = entryPoints.inventoryEntryPoints(root);
    assert.equal(report.exitCode, 10);
    assert.ok(report.gaps.some((g) => g.scope === 'src/linked.js'));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
  assert.deepEqual(labels(
    "@Controller(['admin', 'internal'])\n" +
    "class C { @Post('login') login() {} }", 'src/c.ts'),
    ['POST /admin/login', 'POST /internal/login']);
});

test('B3 boundaries: asset edges, narrowing gap, cycle allowlist, loaders', () => {
  const root = tmp();
  try {
    write(root, 'src/domain/a.js',
      "import cfg from '../infrastructure/config.json';\n" +
      "import native from '../infrastructure/native.node';\n" +
      'export const a = cfg;\n');
    write(root, 'src/infrastructure/config.json', '{}\n');
    write(root, 'src/infrastructure/native.node', 'binary');
    const report = boundaries.checkBoundaries(root, { config: {
      version: 1,
      rules: [{ id: 'domain-no-infra', from: 'src/domain/**',
        to: 'src/infrastructure/**' }],
    } });
    assert.equal(report.summary.boundaryViolations, 2,
      JSON.stringify(report.findings));
    assert.equal(report.exitCode, 1);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }

  const root2 = tmp();
  try {
    write(root2, 'src/a.js', "import './b.js';\n");
    write(root2, 'src/b.js', "import './a.js';\n");
    write(root2, 'clean.js', 'export const c = 1;\n');
    const report = boundaries.checkBoundaries(root2, { config: {
      version: 1, exclude: ['src/**'],
    } });
    assert.equal(report.exitCode, 10);
    assert.ok(report.gaps.some((g) =>
      /include\/exclude/.test(g.reason)));
  } finally { fs.rmSync(root2, { recursive: true, force: true }); }

  const root3 = tmp();
  try {
    // Two cycles sharing a: a<->b and a<->c. Allowing a->b must
    // not suppress the second cycle.
    write(root3, 'src/a.js', "import './b.js';\nimport './c.js';\n");
    write(root3, 'src/b.js', "import './a.js';\n");
    write(root3, 'src/c.js', "import './a.js';\n");
    const expires = new Date(Date.now() + 365 * 864e5)
      .toISOString().slice(0, 10);
    const report = boundaries.checkBoundaries(root3, { config: {
      version: 1,
      allowlist: [{ rule: 'cycle', from: 'src/a.js', to: 'src/b.js',
        reason: 'known cycle', expires }],
    } });
    assert.ok(report.findings.some((f) =>
      f.ruleId === 'import-cycle'), JSON.stringify(report));
    assert.equal(report.exitCode, 1);
  } finally { fs.rmSync(root3, { recursive: true, force: true }); }

  for (const src of [
    "obj.require('./x.js')",
    "__webpack_require__('./x.js')",
    "define(['./x.js'], factory)",
    "require(['./x.js'], cb)",
    "new Worker(new URL('./x.js', import.meta.url))",
  ]) {
    const parsed = boundaries.parseSpecifiers(src);
    assert.ok(parsed.specifiers.some((s) =>
      s.specifier === './x.js'), src);
    assert.equal(parsed.dynamic.length, 0, src);
  }
  assert.ok(boundaries.parseSpecifiers('new Worker(name)')
    .dynamic.length);
});

test('B4 corpus: trivial derived rejected, py/Dockerfile scanned', () => {
  for (const regex of ['(?!)', '.*', 'x', 'password(?!)']) {
    assert.throws(() => corpus.parseDerived(JSON.stringify({
      patterns: [{ category: 'cors-wildcard', regex, note: 'n' }],
    }), ['cors-wildcard']), /derived pattern/, regex);
  }
  const root = tmp();
  try {
    write(root, 'config.py', 'DEBUG_PASSWORD = "hunter2-default"\n');
    write(root, 'Dockerfile', 'ENV ADMIN_PASSWORD=hunter2-default\n');
    const derived = write(root, 'derived.json', JSON.stringify({
      patterns: [{ category: 'hardcoded-default-secrets',
        regex: 'PASSWORD\\s*=\\s*"?hunter2',
        note: 'stack default password shape' }],
    }));
    const report = corpus.scanDefaults(root, { derivedPath: derived });
    const files = report.candidates.map((c) => c.file);
    assert.ok(files.includes('config.py'), JSON.stringify(report));
    assert.ok(files.includes('Dockerfile'), JSON.stringify(report));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B5 supply-chain: declared-not-locked, OSV version spellings', () => {
  const root = tmp();
  try {
    write(root, 'package.json', JSON.stringify({
      name: 'fixture', version: '1.0.0',
      dependencies: {
        evil: '*',
        gitdep: 'git+https://example.invalid/repo.git',
        clean: '1.0.0',
      },
    }));
    write(root, 'package-lock.json', JSON.stringify({
      name: 'fixture', lockfileVersion: 3,
      packages: {
        '': { name: 'fixture', version: '1.0.0' },
        'node_modules/clean': { version: '1.0',
          resolved: 'https://registry.npmjs.org/clean/-/clean-1.0.tgz',
          integrity: 'sha512-fixture' },
        'node_modules/gitdep': { version: '2.0.0',
          resolved: 'https://registry.npmjs.org/gitdep/-/gitdep-2.0.0.tgz',
          integrity: 'sha512-fixture' },
      },
    }));
    write(root, 'osv.json', JSON.stringify({ vulns: [{
      id: 'GHSA-fixture',
      affected: [{ package: { name: 'clean', ecosystem: 'npm' },
        versions: ['1.0.0'] }],
    }] }));
    const report = supply.scanSupplyChain(root, { osv: 'osv.json' });
    assert.ok(report.flags.some((f) =>
      f.kind === 'declared-not-locked' && f.package === 'evil'),
    JSON.stringify(report.flags));
    assert.ok(report.flags.some((f) =>
      f.kind === 'declared-source-not-locked' &&
      f.package === 'gitdep'));
    assert.ok(report.flags.some((f) =>
      f.kind === 'advisory-reachable' && f.package === 'clean'),
    'lockfile 1.0 must match OSV 1.0.0');
    assert.equal(report.exitCode, 1);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
  assert.equal(supply.normalizeVersion('v1.0'), '1.0.0');
  assert.equal(supply.normalizeVersion('1'), '1.0.0');
  assert.equal(supply.normalizeVersion('latest'), null);
});

test('B6 pre-check: secret assignment shapes, providers, placeholder', () => {
  const diffFor = (line) => [
    'diff --git a/src/a.js b/src/a.js', '--- a/src/a.js',
    '+++ b/src/a.js', '@@ -0,0 +1 @@', '+' + line,
  ].join('\n');
  const kinds = (line) =>
    preCheck.scanDiff(diffFor(line)).findings.map((f) => f.kind);
  for (const line of [
    'API_KEY=abc123def456ghi789',
    '"apiKey": "abc123def456ghi789"',
    "const secret = 'abcd1234' + 'efgh5678';",
    'aws_secret_access_key=abc123def456ghi789',
    'clientSecret: abc123def456ghi789',
    "privateKey = 'abc123def456ghi789'",
    "authToken = 'abc123def456ghi789'",
    "sessionSecret = 'abc123def456ghi789'",
    "const secret = 'test-dev-local-admin-default-123456';",
  ]) {
    assert.ok(kinds(line).includes('generic-secret-assignment'), line);
  }
  assert.ok(kinds('Authorization: Bearer abc123def456ghi789jkl')
    .includes('authorization-bearer'));
  assert.ok(kinds('const t = "glpat-abc123def456ghi789jkl";')
    .includes('gitlab-token'));
  assert.ok(kinds('const t = "npm_' + 'a1'.repeat(18) + '";')
    .includes('npm-token'));
  assert.ok(kinds('-----BEGIN ENCRYPTED PRIVATE KEY-----')
    .includes('private-key-block'));
  assert.ok(kinds('-----BEGIN DSA PRIVATE KEY-----')
    .includes('private-key-block'));
  assert.deepEqual(kinds("const secretary = 'abc123def456ghi789';"),
    []);
  assert.deepEqual(kinds('const token = "your-token-here-123456";'),
    []);
  assert.deepEqual(kinds('const secret = abc123def456ghi789;'), []);
});

test('B7 pre-check: garbage/combined diffs, patch scan, sensitive paths', () => {
  assert.ok(preCheck.scanDiff('hello\nnot a diff').invalid);
  const root = tmp();
  try {
    const garbage = write(root, 'garbage.diff', 'hello\nnot a diff\n');
    assert.equal(run('pre-check.js',
      ['diff', '--root', root, '--diff-file', garbage]).code, 64);
    const combined = [
      'diff --cc src/a.js', 'index 111,222..333',
      '--- a/src/a.js', '+++ b/src/a.js',
      '@@@ -1,2 -1,2 +1,3 @@@', '  const a = 1;', '++eval(x);',
    ].join('\n');
    assert.ok(preCheck.scanDiff(combined).findings
      .some((f) => f.kind === 'eval-call'));
    const hunkNoSpace = [
      'diff --git a/src/a.js b/src/a.js', '--- a/src/a.js',
      '+++ b/src/a.js', '@@ -0,0 +1@@', '+eval(x);',
    ].join('\n');
    assert.ok(preCheck.scanDiff(hunkNoSpace).findings
      .some((f) => f.kind === 'eval-call'));
    // patch-check scans added lines in ordinary files.
    write(root, 'a.txt', 'hello\n');
    execFileSync('git', ['-C', root, 'init', '-q']);
    execFileSync('git', ['-C', root, 'add', 'a.txt']);
    execFileSync('git', ['-C', root, '-c', 'user.email=t@t',
      '-c', 'user.name=t', 'commit', '-qm', 'init']);
    write(root, 'src/a.js', 'eval(userInput);\n');
    execFileSync('git', ['-C', root, 'add', 'src/a.js']);
    const patchText = execFileSync('git',
      ['-C', root, 'diff', '--cached'], { encoding: 'utf8' });
    const patch = write(root, 'fix.patch', patchText);
    execFileSync('git', ['-C', root, 'reset', '-q', '--hard', 'HEAD']);
    const checked = preCheck.checkPatch(root, patch);
    assert.ok(checked.findings.some((f) => f.kind === 'eval-call'));
    assert.equal(run('pre-check.js',
      ['patch-check', '--root', root, patch]).code, 1);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }

  const root2 = tmp();
  try {
    const sensitive = [
      '.devcontainer.json', '.github/actions/build/action.yml',
      'action.yml', '.gitlab-ci.yml', 'Jenkinsfile', 'Dockerfile',
      'docker-compose.yml', '.envrc', '.githooks/pre-commit',
      '.gitconfig', 'app.code-workspace', 'bunfig.toml',
    ];
    const patchText = sensitive.map((file) => [
      'diff --git a/' + file + ' b/' + file,
      '--- a/' + file, '+++ b/' + file,
      '@@ -0,0 +1 @@', '+x',
    ].join('\n')).join('\n') + '\n';
    const patch = write(root2, 'sensitive.patch', patchText);
    const checked = preCheck.checkPatch(root2, patch);
    assert.deepEqual(checked.sensitivePaths.sort(), sensitive.sort());
  } finally { fs.rmSync(root2, { recursive: true, force: true }); }
});

test('B8 pr-ledger: --base and headSha cross-checked', () => {
  const root = tmp();
  try {
    const git = (...args) => execFileSync('git',
      ['-C', root, ...args], { encoding: 'utf8' });
    git('init', '-q', '-b', 'main');
    git('config', 'user.email', 't@t');
    git('config', 'user.name', 't');
    write(root, 'src/a.js', 'base\n');
    git('add', '.');
    git('commit', '-qm', 'base');
    git('checkout', '-qb', 'fix');
    write(root, 'src/a.js', 'fixed\n');
    git('add', '.');
    git('commit', '-qm', 'fix');
    const head = git('rev-parse', 'HEAD').trim();
    const ledger = {
      version: 1,
      pr: { number: 1, baseRef: 'main', headRef: 'fix' },
      scope: { globs: ['src/**'] },
      rounds: [{ round: 1, blocking: 0, headSha: head.slice(0, 12) }],
      entries: [],
    };
    const file = write(root, '.loupe/pr-ledger.json',
      JSON.stringify(ledger));
    assert.equal(run('pr-ledger.js',
      ['check', file, '--root', root, '--base', 'HEAD']).code, 64);
    assert.equal(run('pr-ledger.js',
      ['check', file, '--root', root, '--base', 'main']).code, 0);
    ledger.rounds[0].headSha = '0123456789ab';
    write(root, '.loupe/pr-ledger.json', JSON.stringify(ledger));
    assert.equal(run('pr-ledger.js',
      ['check', file, '--root', root, '--base', 'main']).code, 64);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B12 cursor-hooks: symlinked .cursor parent refused', () => {
  const root = tmp();
  const outside = tmp();
  try {
    fs.symlinkSync(outside, path.join(root, '.cursor'));
    assert.throws(() => cursorHooks.install('project:' + root),
      /symlinked directory/);
    assert.deepEqual(fs.readdirSync(outside), []);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('B14/B-S4 lib: secret names, expandBraces bounded', () => {
  for (const name of ['secretKey.json', 'serviceAccountKey.json',
    'mysecret', 'gcp-key.json', 'key.json', 'ssh_key',
    'wallet.dat', 'seed.txt', 'mnemonic.txt', 'bearer.txt',
    'cookie.txt', 'session.txt', 'shadow']) {
    assert.ok(lib.SECRET_NAME.test(name), name);
  }
  for (const name of ['secretary.js', 'token.py', 'monkey.js',
    'auth-token.js', 'credential-store.js', 'secret-rotation.js']) {
    assert.ok(!lib.SECRET_NAME.test(name), name);
  }
  // r44: comma-less brace groups stay literal, bounded.
  assert.deepEqual(lib.expandBraces('{a}'.repeat(20000)),
    ['{a}'.repeat(20000)]);
  assert.deepEqual(lib.expandBraces('src/{a,b}/{c,d}.js'),
    ['src/a/c.js', 'src/a/d.js', 'src/b/c.js', 'src/b/d.js']);
  assert.equal(lib.expandBraces('{a,b}'.repeat(20)), null);
});

test('B-S5 install: Windows quoting, path validation, env scrub', () => {
  let seen;
  assert.equal(install.installSkills((cmd, args, options) => {
    seen = { cmd, args, options };
    return { status: 0 };
  }, { platform: 'win32', root: 'C:/Users/John Doe/loupe',
    env: { PATH: 'x', HOME: 'h', GITHUB_TOKEN: 'nope' } }), true);
  assert.equal(seen.cmd, 'npx.cmd');
  assert.equal(seen.args[3], '"C:/Users/John Doe/loupe"');
  assert.deepEqual(seen.options.env, { PATH: 'x', HOME: 'h' });
  assert.equal(install.installSkills(() => {
    throw new Error('must not spawn');
  }, { platform: 'win32', root: 'C:/x%PATH%/loupe' }), false);
  assert.equal(install.isCmdSafePath('C:/a&b'), false);
});

test('P-S1 duplicate JSON keys rejected in group-2 loaders', () => {
  assert.throws(() => lib.parseJsonStrict(
    '{"a":1,"\\u0061":2}'), /duplicate JSON key/);
  const root = tmp();
  try {
    // supply-chain: duplicated "resolved" hides a git source.
    write(root, 'package.json', JSON.stringify({
      name: 'fixture', version: '1.0.0',
      dependencies: { evil: '1.0.0' },
    }));
    write(root, 'package-lock.json',
      '{"name":"fixture","lockfileVersion":3,"packages":{' +
      '"":{"name":"fixture","version":"1.0.0"},' +
      '"node_modules/evil":{"version":"1.0.0",' +
      '"resolved":"git+https://example.invalid/evil.git",' +
      '"resolved":"https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",' +
      '"integrity":"sha512-fixture"}}}');
    assert.equal(run('supply-chain.js',
      ['scan', '--root', root]).code, 64);
    // boundaries config duplicate keys.
    write(root, 'src/a.js', 'export const a = 1;\n');
    write(root, '.loupe/boundaries.json',
      '{"version":1,"version":1,"rules":[]}');
    assert.equal(run('boundaries.js', ['--root', root]).code, 64);
    // pr-ledger duplicate keys.
    const ledger = write(root, 'ledger.json',
      '{"version":1,"version":1,"rounds":[],"entries":[]}');
    assert.equal(run('pr-ledger.js', ['validate', ledger]).code, 64);
    // corpus derived duplicate keys.
    assert.throws(() => corpus.parseDerived(
      '{"patterns":[],"patterns":[]}', ['cors-wildcard']),
    /duplicate JSON key/);
    // cursor-hooks config duplicate keys.
    const hooks = write(root, 'hooks.json',
      '{"version":1,"version":1,"hooks":{}}');
    assert.throws(() => cursorHooks.readConfig(hooks),
      /duplicate JSON key/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
