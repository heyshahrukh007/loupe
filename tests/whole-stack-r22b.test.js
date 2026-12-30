'use strict';
// Round 23 group 2 regression pins for the verified round-22
// findings (P-M3, B-M3, B-S2, P-S2, B-S6, B-M5, B-S3, P-M4,
// B-M1, B-S1, P-S4, B-M4, B-S8).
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
const prLedger = require('../scripts/pr-ledger');
const prReview = require('../scripts/pr-review');

const tempDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r22b-'));
  tempDirs.push(dir);
  return dir;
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
const onlyClass = (src, file = 'src/a.js') => {
  const entries = entryPoints.scanFile(file, src);
  assert.equal(entries.length, 1, JSON.stringify(entries));
  return entries[0].classification;
};
process.on('exit', () => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('P-M3 optional auth gates do not authenticate', () => {
  assert.equal(onlyClass(
    "app.post('/x', authMiddleware({ required: false }), handler);"),
    'review-required');
  assert.equal(onlyClass(
    "app.post('/x', requireAuth({ optional: true }), handler);"),
    'review-required');
  assert.equal(onlyClass(
    "app.use(authMiddleware({ required: false }));\n" +
    "app.post('/x', handler);"), 'review-required');
  // A real gate beside the optional one still counts.
  assert.equal(onlyClass(
    "app.post('/x', authMiddleware({ required: false }), " +
    'requireAdmin, handler);'), 'admin');
  assert.equal(onlyClass(
    "app.post('/x', authMiddleware(), handler);"), 'authenticated');
});

test('B-M3 gate presence is not gate execution (JS)', () => {
  const review = [
    "app.post('/x', { requireAuth: true }, handler);",
    "app.post('/x', requireAuth || handler);",
    "app.post('/x', async (req, res) => { return res.json({}); " +
      'requireAuth(req); });',
    "app.post('/x', async (req, res) => { " +
      'const check = () => { requireAuth(req); }; transfer(); });',
    "app.post('/x', async (req, res) => { " +
      'const gate = requireAuth; transfer(); });',
    "app.post('/x', handler); // requireAuth TODO",
  ];
  for (const src of review) {
    assert.equal(onlyClass(src), 'review-required', src);
  }
  const gated = [
    "app.post('/x', requireAuth, handler);",
    "app.post('/x', async (req, res) => { requireAuth(req); });",
    "app.post('/x', async (req, res) => { " +
      'const check = () => { requireAuth(req); }; check(); });',
    "app.post('/x', { preHandler: requireAuth }, handler);",
    "app.post('/x', async (req, res) => { " +
      'if (!req.user) return res.sendStatus(401); ' +
      'requireAuth(req); });',
  ];
  for (const src of gated) {
    assert.equal(onlyClass(src), 'authenticated', src);
  }
});

test('B-M3 Python comment masking, execution, single inventory', () => {
  const py = (body) => "@app.post('/x')\n" + body;
  assert.equal(onlyClass(py(
    'def x():\n    # requireAuth\n    transfer()\n'), 'src/a.py'),
    'review-required');
  assert.equal(onlyClass(py(
    'def x():\n    return {}\n    requireAuth()\n'), 'src/a.py'),
    'review-required');
  assert.equal(onlyClass(py(
    'def x():\n    def check():\n        requireAuth()\n' +
    '    transfer()\n'), 'src/a.py'), 'review-required');
  assert.equal(onlyClass(py(
    'def x():\n    gate = requireAuth\n    transfer()\n'),
    'src/a.py'), 'review-required');
  assert.equal(onlyClass(py(
    '@login_required\ndef x():\n    transfer()\n'), 'src/a.py'),
    'authenticated');
  assert.equal(onlyClass(py(
    'def x():\n    requireAuth()\n    transfer()\n'), 'src/a.py'),
    'authenticated');
  assert.equal(onlyClass(
    "@app.post('/x', dependencies=[Depends(requireAuth)])\n" +
    'def x():\n    transfer()\n', 'src/a.py'), 'authenticated');
  // @app.post is inventoried once, not once per language parser.
  assert.equal(entryPoints.scanFile('src/a.py', py(
    'def x():\n    transfer()\n')).length, 1);
});

test('B-S2 uninspected server languages are named gaps; Nuxt seen', () => {
  const root = tmp();
  write(root, 'src/a.js', "app.post('/x', requireAuth, handler);\n");
  write(root, 'main.go',
    'package main\nfunc main() { http.HandleFunc("/t", t) }\n');
  write(root, 'app.rb', "post '/t' do transfer end\n");
  const report = entryPoints.inventoryEntryPoints(root);
  assert.equal(report.exitCode, 10);
  assert.ok(report.gaps.some((gap) => gap.scope === 'main.go' &&
    /uninspected server-language/.test(gap.reason)));
  assert.ok(report.gaps.some((gap) => gap.scope === 'app.rb'));
  assert.ok(report.limits.some((limit) =>
    /other languages/.test(limit)));
  assert.equal(onlyClass(
    'export default defineEventHandler(async (event) => ' +
    '{ transfer(); });', 'server/api/transfer.post.ts'),
    'review-required');
  assert.equal(onlyClass(
    'export default defineEventHandler(async (event) => ' +
    '{ await requireUserSession(event); transfer(); });',
    'server/api/transfer.post.ts'), 'authenticated');
});

test('P-S2 importScripts is an edge; non-literal is a gap', () => {
  const root = tmp();
  write(root, 'src/domain/w.js',
    "importScripts('../infra/x.js', '../infra/y.js');\n");
  write(root, 'src/domain/dynamic.js',
    'importScripts(name);\n');
  write(root, 'src/infra/x.js', 'export const x = 1;\n');
  write(root, 'src/infra/y.js', 'export const y = 1;\n');
  const report = boundaries.checkBoundaries(root, {
    config: { version: 1, rules: [{ id: 'domain-no-infra',
      from: 'src/domain/**', to: 'src/infra/**' }] },
  });
  assert.equal(report.exitCode, 1);
  assert.ok(report.findings.some((finding) =>
    finding.location && finding.location.file === 'src/domain/w.js'));
  assert.ok(report.gaps.some((gap) =>
    /non-literal import-scripts/.test(gap.reason)));
});

test('B-S6 Vue SFC script imports are scanned', () => {
  const root = tmp();
  write(root, 'src/domain/Comp.vue', [
    '<template><div>import x from \'../infra/x.js\'</div></template>',
    '<script setup>',
    "import { x } from '../infra/x.js';",
    '</script>',
    '',
  ].join('\n'));
  write(root, 'src/domain/Plain.vue',
    '<template><div>hi</div></template>\n' +
    '<script>export default {};</script>\n');
  write(root, 'src/infra/x.js', 'export const x = 1;\n');
  const report = boundaries.checkBoundaries(root, {
    config: { version: 1, rules: [{ id: 'domain-no-infra',
      from: 'src/domain/**', to: 'src/infra/**' }] },
  });
  assert.equal(report.exitCode, 1);
  assert.ok(report.findings.some((finding) =>
    finding.location &&
    finding.location.file === 'src/domain/Comp.vue'));
  assert.equal(report.filesInspected, 3);
});

test('B-M5 multiline derived patterns are rejected', () => {
  const category = 'auth-open-by-default';
  for (const entry of [
    { category, regex: 'foo\\nbarbaz', note: 'n',
      example: 'foo\nbarbaz' },
    { category, regex: 'foo\nbarbaz', note: 'n',
      example: 'foo\nbarbaz' },
    { category, regex: 'allowGuest\\s*:\\s*true', note: 'n',
      example: 'allowGuest: true\nextra line here' },
  ]) {
    assert.throws(
      () => corpus.parseDerived(JSON.stringify({ patterns: [entry] }),
        [category]),
      /matches across lines|single-line/);
  }
  const ok = corpus.parseDerived(JSON.stringify({ patterns: [
    { category, regex: 'allowGuest\\s*:\\s*true', note: 'n',
      example: 'allowGuest: true' }] }), [category]);
  assert.equal(ok.length, 1);
});

function supplyRepo(extra) {
  const root = tmp();
  write(root, 'package.json', JSON.stringify({
    name: 'fixture', version: '1.0.0',
    dependencies: { express: '^4.18.0' }, ...extra,
  }));
  write(root, 'package-lock.json', JSON.stringify({
    name: 'fixture', lockfileVersion: 3,
    packages: {
      '': { name: 'fixture', version: '1.0.0' },
      'node_modules/express': { version: '4.18.2',
        resolved: 'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
        integrity: 'sha512-fixture' },
    },
  }));
  write(root, 'osv.json', JSON.stringify({ vulns: [] }));
  return supply.scanSupplyChain(root, { osv: 'osv.json' });
}

test('B-S3 query secrets redacted; overrides/peer/bundled examined', () => {
  const redacted = supply.redactUrl(
    'https://x.test/p.tgz?token=SECRETONE&_authToken=SECRETTWO' +
    '&api_key=SECRETTHREE&v=1#access_token=SECRETFOUR');
  for (const secret of ['SECRETONE', 'SECRETTWO', 'SECRETTHREE',
    'SECRETFOUR']) {
    assert.ok(!redacted.includes(secret), redacted);
  }
  assert.match(redacted, /token=/);
  const git = 'git+https://x.test/evil.git?token=SECRETONE';
  for (const extra of [
    { overrides: { evil: git } },
    { overrides: { express: { evil: git } } },
    { peerDependencies: { evil: git } },
    { bundledDependencies: ['evil'] },
    { bundleDependencies: { evil: git } },
  ]) {
    const report = supplyRepo(extra);
    assert.equal(report.exitCode, 1, JSON.stringify(extra));
    assert.ok(report.flags.some((flag) => flag.package === 'evil'),
      JSON.stringify(report.flags));
    assert.ok(!JSON.stringify(report).includes('SECRETONE'));
  }
  // A registry-range peer is not installed for the root package:
  // absence alone is not a flag.
  const peer = supplyRepo({ peerDependencies: { react: '^18.0.0' } });
  assert.ok(!peer.flags.some((flag) => flag.package === 'react'));
});

test('P-M4 env-fallback literal and PGP private key block', () => {
  const literal = ['x9K2', 'mQ7z', 'R4wT', '8vN3', 'pL6s'].join('');
  const kinds = (line) => preCheck.scanLines('src/a.js',
    [{ line: 1, text: line }]).map((finding) => finding.kind);
  assert.ok(kinds('const apiKey = process.env.API_KEY || "' +
    literal + '";').includes('env-fallback-secret'));
  assert.ok(kinds("const apiKey = process.env.API_KEY ?? '" +
    literal + "';").includes('env-fallback-secret'));
  assert.deepEqual(kinds('const apiKey = process.env.API_KEY;'), []);
  assert.deepEqual(kinds(
    'const apiKey = process.env.API_KEY || "your-api-key-here-123456";'),
    []);
  assert.ok(kinds('-----BEGIN PGP PRIVATE KEY BLOCK-----')
    .includes('private-key-block'));
  assert.deepEqual(kinds('-----BEGIN PGP PUBLIC KEY BLOCK-----'), []);
});

function gitRepo() {
  const root = tmp();
  execFileSync('git', ['-C', root, 'init', '-q', '-b', 'main']);
  write(root, 'x.txt', 'hello\n');
  execFileSync('git', ['-C', root, 'add', 'x.txt']);
  execFileSync('git', ['-C', root, '-c', 'user.email=t@t',
    '-c', 'user.name=t', 'commit', '-qm', 'init']);
  return root;
}

test('B-M1 patch header mismatch judged on actual destination', () => {
  const root = gitRepo();
  const patch = write(root, 'evil.patch', [
    'diff --git a/x.txt b/x.txt',
    '--- a/x.txt',
    '+++ b/.github/workflows/ci.yml',
    '@@ -1 +1 @@',
    '-hello',
    '+pwned',
    '',
  ].join('\n'));
  const checked = preCheck.checkPatch(root, patch);
  assert.equal(checked.applies, false);
  assert.ok(checked.problems.some((problem) =>
    /header mismatch/.test(problem)), JSON.stringify(checked));
  assert.ok(checked.sensitivePaths.includes(
    '.github/workflows/ci.yml'));
  assert.ok(checked.files.includes('.github/workflows/ci.yml'));
  const rename = preCheck.parsePatchSections([
    'diff --git a/old.js b/new.js',
    'similarity index 90%',
    'rename from old.js',
    'rename to .github/workflows/ci.yml',
    '--- a/old.js',
    '+++ b/new.js',
    '@@ -1 +1 @@',
    '-a',
    '+b',
  ].join('\n'));
  assert.equal(rename[0].destination, '.github/workflows/ci.yml');
  assert.ok(rename[0].mismatches.length > 0);
});

test('B-S1 files mode refuses a symlinked parent directory', () => {
  const root = tmp();
  const outside = tmp();
  write(outside, 'a.js', 'eval(userInput);\n');
  fs.symlinkSync(outside, path.join(root, 'src'));
  const result = preCheck.scanFiles(root, ['src/a.js']);
  assert.equal(result.findings.length, 0);
  assert.ok(result.skipped.some((entry) =>
    /symlink \(src\)/.test(entry.reason)), JSON.stringify(result));
});

test('P-S4 patch-check sensitive auto-executing configs', () => {
  const root = gitRepo();
  for (const file of ['.claude/settings.json', '.cursor/hooks.json',
    'composer.json', 'deno.json', '.mise.toml', '.gitmodules',
    'taskfile.yml']) {
    const patch = write(root, 'add.patch', [
      'diff --git a/' + file + ' b/' + file,
      'new file mode 100644',
      '--- /dev/null',
      '+++ b/' + file,
      '@@ -0,0 +1 @@',
      '+{}',
      '',
    ].join('\n'));
    const checked = preCheck.checkPatch(root, patch);
    assert.ok(checked.sensitivePaths.includes(file),
      file + ': ' + JSON.stringify(checked.sensitivePaths));
  }
});

test('B-M4 missing baseRef/headSha never converges', () => {
  const ledger = (overrides = {}) => ({
    version: 1, scope: { globs: ['src/**'] },
    rounds: [{ round: 1, blocking: 0 }], entries: [],
    ...overrides,
  });
  const missing = prLedger.analyzeLedger(ledger(),
    { changedFiles: [] });
  assert.equal(missing.converged, false);
  assert.equal(missing.exitCode, 10);
  assert.ok(missing.gaps.some((gap) => gap.includes('pr.baseRef')));
  assert.ok(missing.gaps.some((gap) => gap.includes('headSha')));
  const root = gitRepo();
  const ledgerFile = write(root, '.loupe/pr-ledger.json',
    JSON.stringify(ledger()));
  const checked = run('pr-ledger.js',
    ['check', ledgerFile, '--root', root, '--base', 'HEAD']);
  assert.equal(checked.code, 10, checked.stdout + checked.stderr);
  assert.equal(JSON.parse(checked.stdout).converged, false);
  const head = execFileSync('git', ['-C', root, 'rev-parse',
    '--short', 'HEAD'], { encoding: 'utf8' }).trim();
  write(root, '.loupe/pr-ledger.json', JSON.stringify(ledger({
    pr: { number: 1, baseRef: 'main', headRef: 'fix' },
    rounds: [{ round: 1, blocking: 0, headSha: head }],
  })));
  const converged = run('pr-ledger.js',
    ['check', ledgerFile, '--root', root, '--base', 'main']);
  assert.equal(converged.code, 0, converged.stdout + converged.stderr);
  assert.equal(JSON.parse(converged.stdout).converged, true);
});

test('B-S8 pr-review --findings required; comments validated', () => {
  assert.equal(prReview.parseArgs(
    ['node', 'x', 'post', '42']).exitCode, 64);
  assert.equal(prReview.parseArgs(
    ['node', 'x', 'post', '42', '--findings', '0']).findings, 0);
  const root = tmp();
  const invalid = (text, pattern) => {
    const file = write(root, 'comments.json', text);
    assert.throws(() => prReview.loadComments(file),
      (error) => error.exitCode === 64 && pattern.test(error.message));
  };
  invalid('[null]', /must be an object/);
  invalid('[{"path":"a.js","line":0,"body":"x"}]', /line/);
  invalid('[{"path":"a.js","line":1,"body":""}]', /body/);
  invalid('[{"path":"../a.js","line":1,"body":"x"}]', /path/);
  invalid('[{"path":"a.js","line":1,"body":"x","side":"UP"}]',
    /side/);
  invalid('[{"path":"a.js","line":1,"body":"x","start_line":1}]',
    /unknown field/);
  invalid('{"path":"a.js"}', /JSON array/);
  const good = write(root, 'good.json',
    '[{"path":"a.js","line":3,"body":"**Loupe:** fix"}]');
  assert.deepEqual(prReview.loadComments(good),
    [{ path: 'a.js', line: 3, side: 'RIGHT',
      body: '**Loupe:** fix' }]);
  const link = path.join(root, 'link.json');
  fs.symlinkSync(good, link);
  assert.throws(() => prReview.loadComments(link),
    (error) => error.exitCode === 64);
  const big = write(root, 'big.json',
    '[' + ' '.repeat(prReview.MAX_COMMENTS_BYTES) + ']');
  assert.throws(() => prReview.loadComments(big),
    (error) => error.exitCode === 64 && /exceeds/.test(error.message));
  const cli = run('pr-review.js', ['post', '42']);
  assert.equal(cli.code, 64);
});
