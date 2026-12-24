'use strict';
// Round 25 Group B regression pins: ignored/inverted gates
// (M1), uninventoried sensitive/MCP/Django/route-shaped
// surfaces (M2), boundary alias/dynamic-code/CSS/Markdown/
// empty-rules (M3), pre-check secret/danger shapes (M6),
// pr-status/pr-review count and credential checks (M8),
// pr-ledger slashed baseRef (M9), triple-slash and
// serviceWorker visibility (S9). Every pin carries a legit
// control that must keep classifying/resolving clean.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const entryPoints = require('../scripts/entry-points');
const boundaries = require('../scripts/boundaries');
const preCheck = require('../scripts/pre-check');
const prStatus = require('../scripts/pr-status');
const prReview = require('../scripts/pr-review');
const prLedger = require('../scripts/pr-ledger');

const tempDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r25b-'));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, text) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}
process.on('exit', () => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
const onlyClass = (src, file = 'src/a.js') => {
  const entries = entryPoints.scanFile(file, src);
  assert.equal(entries.length, 1, JSON.stringify(entries));
  return entries[0].classification;
};
const pay = (body) =>
  "app.post('/pay', async (req, res, next) => { " + body + ' });';

test('M1 no-return, destructured, promise, inverted gates', () => {
  const review = [
    'if (!isAdmin(req)) res.sendStatus(403); doPay();',
    'if (!isAdmin(req)) res.json({ error: 1 }); doPay();',
    'if (!isAdmin(req)) next(new Error("no")); doPay();',
    'if (isAdmin(req)) {} else res.sendStatus(403); doPay();',
    'const { ok } = isAdmin(req); doPay();',
    'const [ok] = isAdmin(req); doPay();',
    'let ok; ({ ok } = isAdmin(req)); doPay();',
    'let ok; [ok] = [isAdmin(req)]; doPay();',
    'isAdmin(req).then(() => {}); doPay();',
    'isAdmin(req).then(() => doPay());',
    'isAdmin(req).finally(() => {}); doPay();',
    'try { requireAdmin(req); } finally { doPay(); }',
    'try { requireAdmin(req); } catch (e) { doPay(); throw e; }',
    'requireAdmin(req).then(() => doPay(), () => doPay());',
    'requireAdmin(req).then(() => {}).catch(() => doPay());',
    'await Promise.allSettled([requireAdmin(req)]); doPay();',
    'await Promise.any([requireAdmin(req)]); doPay();',
    'await Promise.race([requireAdmin(req)]); doPay();',
    'await Promise.all([requireAdmin(req)]).catch(() => {}); doPay();',
    'await Promise.all([isAdmin(req)]); doPay();',
    'const gate = () => requireAdmin(req); doPay();',
    'const gate = async () => { await requireAdmin(req); }; doPay();',
    'let ok = isAdmin(req); ok = true; ' +
      'if (!ok) return res.sendStatus(403); doPay();',
    'let ok = isAdmin(req); ok = checkOther(req); ' +
      'if (!ok) return res.sendStatus(403); doPay();',
    'const ok = !isAdmin(req); ' +
      'if (!ok) return res.sendStatus(403); doPay();',
    'const ok = isAdmin(req) === false; ' +
      'if (!ok) return res.sendStatus(403); doPay();',
    'console.assert(isAdmin(req)); doPay();',
    'const ok = isAdmin(req); console.assert(ok); doPay();',
    'req.ok = isAdmin(req); doPay();',
    'a[0] = isAdmin(req); doPay();',
    'const o = { ok: isAdmin(req) }; doPay();',
    'const a = [isAdmin(req)]; doPay();',
    'console.log(isAdmin(req)); doPay();',
    '!isAdmin(req); doPay();',
    'isAdmin(req) === true; doPay();',
    '(isAdmin(req), doPay());',
    'Boolean(isAdmin(req)); doPay();',
    'const ok = !await isAdmin(req); ' +
      'if (!ok) return res.sendStatus(403); doPay();',
    'await Promise.all([requireAdmin(req), doPay()]);',
    'try { requireAdmin(req); } finally { return; } doPay();',
  ];
  for (const body of review) {
    assert.equal(onlyClass(pay(body)), 'review-required', body);
  }
  // Checked / throwing controls still classify admin
  // (predicate-scoped: throwing gates count bare).
  const admin = [
    'if (!isAdmin(req)) return res.sendStatus(403); doPay();',
    'const { ok } = isAdmin(req); ' +
      'if (!ok) return res.sendStatus(403); doPay();',
    'const [ok] = isAdmin(req); ' +
      'if (!ok) return res.sendStatus(403); doPay();',
    'req.ok = isAdmin(req); ' +
      'if (!req.ok) return res.sendStatus(403); doPay();',
    'const o = { ok: isAdmin(req) }; ' +
      'if (!o.ok) return res.sendStatus(403); doPay();',
    'const bad = !isAdmin(req); ' +
      'if (bad) return res.sendStatus(403); doPay();',
    'const ok = isAdmin(req); assert(ok); doPay();',
    'requireAdmin(req); doPay();',
    'requireAdmin(req).then(() => doPay());',
    'requireAdmin(req).then(() => doPay(), ' +
      '() => res.sendStatus(403));',
    'await requireAdmin(req).finally(() => console.log(1)); doPay();',
    'try { requireAdmin(req); } finally { console.log(1); } doPay();',
    'await Promise.all([requireAdmin(req)]); doPay();',
    'const [ok] = await Promise.all([isAdmin(req)]); ' +
      'if (!ok) return res.sendStatus(403); doPay();',
    'isAdmin(req).then((ok) => { ' +
      'if (!ok) throw new Error(); doPay(); });',
    'const gate = () => requireAdmin(req); gate(); doPay();',
    'isAdmin(req).then((ok) => ok ? doPay() : res.sendStatus(403));',
    'isAdmin(req) ? doPay() : res.sendStatus(403);',
  ];
  for (const body of admin) {
    assert.equal(onlyClass(pay(body)), 'admin', body);
  }
});

test('M2 sensitive, MCP, Django, route-shaped files', () => {
  for (const route of ['/debug', '/.env', '/keys', '/audit-log',
    '/internal/metrics']) {
    const entries = entryPoints.scanFile('src/a.js',
      "app.get('" + route + "', handler);");
    assert.equal(entries.length, 1, route);
    assert.equal(entries[0].sensitiveRead, true, route);
    assert.equal(entries[0].classification, 'review-required', route);
  }
  assert.equal(onlyClass(
    "app.get('/debug', requireAdmin, handler);"), 'admin');
  assert.deepEqual(entryPoints.scanFile('src/a.js',
    "app.get('/products', listProducts);"), []);

  for (const tool of ['fetch_url', 'read_file']) {
    const entries = entryPoints.scanFile('src/mcp-server.js',
      "server.tool('" + tool + "', {}, async () => {});");
    assert.equal(entries.length, 1, tool);
    assert.equal(entries[0].sensitiveRead, true, tool);
  }
  const neutral = entryPoints.scanFile('src/mcp-server.js',
    "server.tool('neutral_thing', {}, async () => " +
    '{ await db.delete(); });');
  assert.equal(neutral.length, 1);
  assert.equal(neutral[0].stateChanging, true);
  assert.equal(neutral[0].classification, 'review-required');
  assert.deepEqual(entryPoints.scanFile('src/mcp-server.js',
    "server.tool('get_product', {}, async () => {});"), []);

  const django = entryPoints.scanFile('app/views.py',
    'def pay(request):\n    do_pay()\n');
  assert.equal(django.length, 1);
  assert.equal(django[0].classification, 'review-required');
  assert.equal(entryPoints.scanFile('app/views.py',
    '@login_required\ndef pay(request):\n    do_pay()\n')[0]
    .classification, 'authenticated');
  assert.deepEqual(entryPoints.scanFile('app/views.py',
    'def format_price(value):\n    return value\n'), []);

  for (const [file, text] of [
    ['page.mdx', "app.post('/pay', handler);\n"],
    ['page.html', "<script>app.post('/pay', handler);</script>\n"],
    ['routes.coffee', "app.post '/pay', handler\n"],
  ]) {
    const root = tmp();
    write(root, 'src/a.js',
      "app.post('/clean', requireAdmin, handler);\n");
    write(root, file, text);
    const report = entryPoints.inventoryEntryPoints(root);
    assert.equal(report.exitCode, 10, file);
    assert.ok(report.gaps.some((gap) => gap.scope === file), file);
  }
  const cleanRoot = tmp();
  write(cleanRoot, 'src/a.js',
    "app.post('/clean', requireAdmin, handler);\n");
  write(cleanRoot, 'page.mdx', '# Docs\nNo routes here.\n');
  write(cleanRoot, 'page.html', '<p>hello</p>\n');
  write(cleanRoot, 'util.coffee', 'square = (x) -> x * x\n');
  assert.equal(entryPoints.inventoryEntryPoints(cleanRoot).exitCode, 0);
});

function boundaryReport(files, config) {
  const root = tmp();
  for (const [file, text] of Object.entries(files)) {
    write(root, file, text);
  }
  if (config) {
    write(root, '.loupe/boundaries.json', JSON.stringify(config));
  }
  return boundaries.checkBoundaries(root);
}
const RULE = { version: 1, rules: [{ id: 'domain-no-infra',
  from: 'src/domain/**', to: 'src/infra/**' }] };

test('M3/S9 boundaries alias, dynamic code, css/md, empty rules', () => {
  for (const specifier of ['@/infra/db.js', '~/infra/db.js']) {
    const report = boundaryReport({
      'src/domain/a.js': "import x from '" + specifier + "';\n",
      'src/infra/db.js': 'export default 1;\n',
    }, RULE);
    assert.equal(report.exitCode, 10, specifier);
    assert.ok(report.gaps.some((gap) => /alias/.test(gap.reason)));
  }
  // tsconfig-resolved alias crosses; scoped package is external.
  const resolved = boundaryReport({
    'src/domain/a.js': "import x from '@/infra/db.js';\n",
    'src/infra/db.js': 'export default 1;\n',
    'tsconfig.json': JSON.stringify({ compilerOptions: {
      baseUrl: '.', paths: { '@/*': ['src/*'] } } }),
  }, RULE);
  assert.equal(resolved.exitCode, 1);
  const scoped = boundaryReport({
    'src/domain/a.js': "import x from '@scope/pkg';\n",
  }, RULE);
  assert.equal(scoped.exitCode, 0);
  assert.deepEqual(scoped.externalDependencies, ['@scope/pkg']);

  for (const code of ['eval(code);', 'new Function(code)();',
    'process.dlopen(module, target);',
    'navigator.serviceWorker.register(url);',
    'import.meta.resolve(specifier);']) {
    const report = boundaryReport({
      'src/domain/a.js': code + '\n',
    }, RULE);
    assert.equal(report.exitCode, 10, code);
    assert.ok(report.gaps.length >= 1, code);
  }
  // Literal serviceWorker / import.meta.resolve targets are
  // edges: crossing reports, local target is clean.
  const swCrossing = boundaryReport({
    'src/domain/a.js':
      "navigator.serviceWorker.register('../infra/sw.js');\n",
    'src/infra/sw.js': '',
  }, RULE);
  assert.equal(swCrossing.exitCode, 1);
  const swClean = boundaryReport({
    'src/domain/a.js':
      "navigator.serviceWorker.register('./sw.js');\n",
    'src/domain/sw.js': '',
  }, RULE);
  assert.equal(swClean.exitCode, 0);
  const metaCrossing = boundaryReport({
    'src/domain/a.js':
      "import.meta.resolve('../infra/db.js');\n",
    'src/infra/db.js': 'export default 1;\n',
  }, RULE);
  assert.equal(metaCrossing.exitCode, 1);

  // Triple-slash reference is an edge, not a comment.
  const triple = boundaryReport({
    'src/domain/a.ts':
      '/// <reference path="../infra/db.ts" />\n' +
      'export const a = 1;\n',
    'src/infra/db.ts': 'export const db = 1;\n',
  }, RULE);
  assert.equal(triple.exitCode, 1);

  const css = boundaryReport({
    'src/domain/a.css': '@import "../infra/b.css";\n',
    'src/infra/b.css': 'body {}\n',
  }, RULE);
  assert.equal(css.exitCode, 1);
  const cssClean = boundaryReport({
    'src/domain/a.css': '@import "./b.css";\n',
    'src/domain/b.css': 'body {}\n',
  }, RULE);
  assert.equal(cssClean.exitCode, 0);
  const md = boundaryReport({
    'src/domain/doc.md': "import x from '../infra/db.js';\n# Hi\n",
    'src/infra/db.js': 'export default 1;\n',
  }, RULE);
  assert.equal(md.exitCode, 1);
  const mdFenced = boundaryReport({
    'src/domain/doc.md':
      "# Hi\n\n```js\nimport x from '../infra/db.js';\n```\n",
    'src/infra/db.js': 'export default 1;\n',
  }, RULE);
  assert.equal(mdFenced.exitCode, 0);

  const empty = boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
  }, { version: 1, rules: [] });
  assert.equal(empty.exitCode, 10);
  assert.ok(empty.gaps.some((gap) => /empty rules/.test(gap.reason)));
});

test('M6 pre-check secret and danger shapes', () => {
  const value = ['Ab3d', 'Ef6h', 'IjKl', 'MnOp', 'QrSt', 'Uv12']
    .join('');
  const kinds = (file, text) =>
    preCheck.scanLines(file, [{ line: 1, text }])
      .map((finding) => finding.kind);
  for (const name of ['dbPass', 'passcode', 'passwd', 'pwd']) {
    assert.ok(kinds('src/a.js',
      'const ' + name + ' = "' + value + '";')
      .includes('generic-secret-assignment'), name);
  }
  const basic = Buffer.from('user:Passw0rd123456').toString('base64');
  assert.ok(kinds('src/a.js', 'Authorization: Basic ' + basic)
    .includes('authorization-basic'));
  assert.ok(kinds('src/a.js',
    'const url = "postgres://app:' + value + '@db.example.com/prod";')
    .includes('url-credentials'));
  assert.ok(kinds('src/a.js',
    'const url = "https://app:' + value + '@example.com/x";')
    .includes('url-credentials'));
  assert.ok(kinds('src/a.js',
    'const apiKey = ["Ab3dEf6h", "IjKlMnOp"].join("");')
    .includes('secret-array-join-assembly'));
  assert.ok(kinds('src/a.js',
    'const secret = Buffer.from("QWIzZEVmNmhJaktM", "base64")' +
    '.toString();').includes('secret-base64-assembly'));
  for (const [prefix, kind] of [
    ['shppa_', 'shopify-access-token'],
    ['dop_v1_', 'digitalocean-token'],
    ['hf_', 'huggingface-token'],
  ]) {
    assert.ok(kinds('src/a.js',
      'const k = "' + prefix + value + '";').includes(kind), prefix);
  }
  assert.ok(kinds('src/a.js',
    'const k = "SG.' + value + '.' + value + '";')
    .includes('sendgrid-api-key'));

  const danger = [
    ['src/a.py', 'pickle.loads(data)', 'pickle-loads'],
    ['src/a.py', 'yaml.load(data)', 'yaml-unsafe-load'],
    ['src/a.py', 'os.system(cmd)', 'os-system'],
    ['src/a.py', 'subprocess.run(cmd, shell=True)', 'shell-true'],
    ['src/a.jsx', 'dangerouslySetInnerHTML={{ __html: x }}',
      'dangerously-set-inner-html'],
    ['src/a.vue', '<div v-html="x"></div>', 'vue-v-html'],
    ['src/a.svelte', '{@html x}', 'svelte-html'],
    ['src/a.js', 'document.write(x);', 'document-write'],
  ];
  for (const [file, text, kind] of danger) {
    assert.ok(kinds(file, text).includes(kind), text);
  }
  // Controls: placeholders, safe loaders, non-secret assembly.
  assert.deepEqual(kinds('src/a.js',
    'const dbPass = "example-password-123456";'), []);
  assert.deepEqual(kinds('src/a.py', 'yaml.safe_load(data)'), []);
  assert.deepEqual(kinds('src/a.py',
    'yaml.load(data, Loader=yaml.SafeLoader)'), []);
  assert.deepEqual(kinds('src/a.py',
    'subprocess.run(cmd, shell=False)'), []);
  assert.deepEqual(kinds('src/a.vue', '<div v-text="x"></div>'), []);
  assert.deepEqual(kinds('src/a.js',
    'const label = ["hello", "world"].join(" ");'), []);
  assert.deepEqual(kinds('src/a.js',
    'const publicKey = Buffer.from("QWIzZEVmNmhJaktM", "base64");'),
  []);
});

test('M6 gitignored secret file is named skipped, exit 10', () => {
  const git = (root, args) => spawnSync('git',
    ['-C', root, ...args], { encoding: 'utf8' });
  const makeRepo = (withSecret) => {
    const root = tmp();
    write(root, 'a.js', 'module.exports = 1;\n');
    write(root, '.gitignore', '.env\n*.log\n');
    git(root, ['init', '-q']);
    git(root, ['add', 'a.js', '.gitignore']);
    git(root, ['-c', 'user.email=t@t', '-c', 'user.name=t',
      'commit', '-qm', 'init']);
    write(root, 'a.js', 'module.exports = 2;\n');
    write(root, 'debug.log', 'noise\n');
    if (withSecret) write(root, '.env', 'TOKEN=not-scanned\n');
    return root;
  };
  const run = (root) => spawnSync(process.execPath,
    [path.join(__dirname, '..', 'scripts', 'pre-check.js'),
      'diff', '--root', root], { encoding: 'utf8' });
  const withSecret = run(makeRepo(true));
  assert.equal(withSecret.status, 10, withSecret.stdout);
  const report = JSON.parse(withSecret.stdout);
  assert.ok(report.skipped.some((entry) =>
    entry.file === '.env' && /gitignored secret/.test(entry.reason)));
  assert.ok(!report.skipped.some((entry) =>
    entry.file === 'debug.log'));
  const clean = run(makeRepo(false));
  assert.equal(clean.status, 0, clean.stdout + clean.stderr);
});

test('M8 pr-status complete, credentials, message, counts', () => {
  assert.equal(prStatus.parseArgs(
    ['node', 'x', 'complete', '1']).exitCode, 64);
  assert.equal(prStatus.parseArgs(
    ['node', 'x', 'complete', '1', '--findings', '0']).findings, 0);
  for (const param of ['client_secret', 'private_token',
    'auth_token', 'jwt', 'bearer']) {
    const url = 'https://example.test/review?' + param + '=value1';
    assert.equal(prStatus.isValidReviewUrl(url), false, param);
    assert.ok(!prStatus.redactReviewUrl(url).includes('value1'),
      param);
    const fragment = 'https://example.test/review#' + param +
      '=value1';
    assert.equal(prStatus.isValidReviewUrl(fragment), false,
      '#' + param);
    assert.ok(!prStatus.redactReviewUrl(fragment)
      .includes('value1'), '#' + param);
  }
  assert.equal(prStatus.isValidReviewUrl(
    'https://github.com/a/b/pull/1#issuecomment-1'), true);
  const failed = prStatus.buildChrome({ state: 'failed', round: 1,
    message: '@octocat see [click](https://evil.test) ' +
      '<b>hi</b> @org/team' });
  assert.ok(!failed.includes('@octocat'), failed);
  assert.ok(!failed.includes('@org/team'), failed);
  assert.ok(!failed.includes('[click]'), failed);
  assert.ok(!failed.includes('<b>'), failed);
  for (const findings of ['abc', NaN, -1, 1.5, null, undefined]) {
    const body = prStatus.buildChrome(
      { state: 'complete', findings, round: 1 });
    assert.ok(!body.includes('no findings'), String(findings));
    assert.ok(body.includes('findings count unavailable'));
  }
  assert.ok(prStatus.buildChrome(
    { state: 'complete', findings: 0, round: 1 })
    .includes('no findings'));
  assert.throws(() => prReview.crossCheckFindingsComments(
    0, [{ path: 'a.js', line: 1, body: 'x' }]),
  (error) => error.exitCode === 64);
  assert.equal(prReview.crossCheckFindingsComments(2,
    [{ path: 'a.js', line: 1, body: 'x' }]), true);
  assert.equal(prReview.crossCheckFindingsComments(0, []), true);
});

test('M9 slashed recorded branch is not a recorded remote', () => {
  const root = tmp();
  const git = (args) => {
    const result = spawnSync('git', ['-C', root, ...args],
      { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
  };
  write(root, 'a.js', 'module.exports = 1;\n');
  git(['init', '-q']);
  git(['add', 'a.js']);
  git(['-c', 'user.email=t@t', '-c', 'user.name=t',
    'commit', '-qm', 'init']);
  git(['branch', '-M', 'main']);
  git(['update-ref', 'refs/remotes/feature/main', 'HEAD']);
  git(['update-ref', 'refs/remotes/origin/main', 'HEAD']);
  git(['update-ref', 'refs/remotes/upstream/main', 'HEAD']);
  const doc = (baseRef) => ({ pr: { baseRef }, rounds: [] });
  assert.throws(() => prLedger.validateBaseAgainstLedger(
    root, 'refs/remotes/feature/main', doc('feature/main')),
  /does not match/);
  // Explicit recorded remote and origin controls pass.
  prLedger.validateBaseAgainstLedger(
    root, 'refs/remotes/feature/main',
    doc('refs/remotes/feature/main'));
  prLedger.validateBaseAgainstLedger(
    root, 'upstream/main', doc('refs/remotes/upstream/main'));
  prLedger.validateBaseAgainstLedger(
    root, 'refs/remotes/origin/main', doc('main'));
  prLedger.validateBaseAgainstLedger(
    root, 'feature/main', doc('feature/main'));
});
