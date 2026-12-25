'use strict';
// Round 29 group C regression pins: same-file no-op gate
// laundering an authenticated exit 0 (entry-points), YAML
// injection through generateTripwire id/severity (semgrep),
// ensureVendor truncation past 500 files and symlinked roots
// (install + entry-points), and ignored IDE/cache/build
// artifacts blocking pr-ledger convergence forever.
// Every bad case is paired with a legit/benign control.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const { scanFile } = require('../scripts/entry-points');
const semgrep = require('../scripts/semgrep-tripwire');
const { ensureVendor } = require('../scripts/install');

const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r29c-'));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, text) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}
function run(script, args) {
  const result = spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', cwd: ROOT, timeout: 30000 });
  return { code: result.status, stdout: result.stdout || '',
    stderr: result.stderr || '' };
}
function git(root, args) {
  return execFileSync('git',
    ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args],
    { encoding: 'utf8' });
}
const classificationOf = (source) =>
  scanFile('src/routes.js', source)[0].classification;

// ---- B-M1: same-file no-op gate never authenticates ----

test('B-M1 no-op gate definitions downgrade to review-required', () => {
  const noop = [
    // The reported launder: unconditional next().
    "const requireAuth = (req, res, next) => next();\n" +
      "app.post('/admin/delete', requireAuth, handler);",
    "const requireAuth = () => {};\n" +
      "app.post('/transfer', requireAuth, handler);",
    'function requireAuth(req, res, next) { return true; }\n' +
      "app.post('/transfer', requireAuth, handler);",
    // Reassignment after import replaces the real gate.
    "let requireAuth = require('./auth');\n" +
      'requireAuth = (req, res, next) => next();\n' +
      "app.post('/transfer', requireAuth, handler);",
    // Admin/internal names launder the same way.
    "const requireAdmin = (req, res, next) => next();\n" +
      "app.delete('/admin/users', requireAdmin, handler);",
    // File-level registration of a no-op gate covers nothing.
    "const requireAuth = (req, res, next) => next();\n" +
      "app.use(requireAuth);\napp.post('/transfer', handler);",
    // Hoisted function declaration below the route.
    "app.post('/transfer', requireAuth, handler);\n" +
      'function requireAuth(req, res, next) { next(); }',
    // Always-true predicate.
    'const isAuthenticated = () => true;\n' +
      "app.post('/transfer', (req, res) => {\n" +
      '  if (!isAuthenticated(req)) return res.sendStatus(401);\n' +
      '  doPay();\n});',
  ];
  for (const source of noop) {
    assert.equal(classificationOf(source), 'review-required', source);
  }
});

test('B-M1 real gates stay authenticated (controls)', () => {
  const real = [
    // Imported gate: body lives in another file.
    "const { requireAuth } = require('./auth');\n" +
      "app.post('/transfer', requireAuth, handler);",
    // Conditional rejection path.
    'const requireAuth = (req, res, next) => {\n' +
      '  if (!req.user) return res.status(401).send();\n' +
      '  next();\n};\n' +
      "app.post('/transfer', requireAuth, handler);",
    // Wrapper calling a real check, then next() on success.
    'const requireAuth = (req, res, next) => {\n' +
      '  verifySession(req);\n  next();\n};\n' +
      "app.post('/transfer', requireAuth, handler);",
    // Async gate: await + conditional next.
    'const requireAuth = async (req, res, next) => {\n' +
      '  const user = await loadUser(req);\n' +
      '  if (user) next(); else res.status(401).send();\n};\n' +
      "app.post('/transfer', requireAuth, handler);",
    // Scoped and unscoped app.use before the route.
    "const { requireAuth } = require('./auth');\n" +
      "app.use('/admin', requireAuth);\n" +
      "app.post('/admin/delete', handler);",
    "const { requireAuth } = require('./auth');\n" +
      "app.use(requireAuth);\napp.post('/transfer', handler);",
    // No-op replaced by a real gate before the route.
    'let requireAuth = (req, res, next) => next();\n' +
      "requireAuth = require('./auth');\n" +
      "app.post('/transfer', requireAuth, handler);",
    // Boolean predicate returning the check itself.
    'const isAuthenticated = (req) => !!req.user;\n' +
      "app.post('/transfer', (req, res) => {\n" +
      '  if (!isAuthenticated(req)) return res.sendStatus(401);\n' +
      '  doPay();\n});',
  ];
  for (const source of real) {
    assert.equal(classificationOf(source), 'authenticated', source);
  }
  // Mentions that never execute stay review-required.
  const mentions = [
    "// requireAuth\napp.post('/transfer', handler);",
    "const label = 'requireAuth';\napp.post('/transfer', handler);",
    'if (false) { app.use(requireAuth); }\n' +
      "app.post('/transfer', handler);",
    "app.post('/transfer', handler);\napp.use(requireAuth);",
    'if (process.env.AUTH) app.use(requireAuth);\n' +
      "app.post('/transfer', handler);",
    // Defined (even a real gate) but never used on the route.
    'const requireAuth = (req, res, next) => {\n' +
      '  if (!req.user) return res.status(401).send();\n' +
      '  next();\n};\n' +
      "app.post('/transfer', handler);",
  ];
  for (const source of mentions) {
    assert.equal(classificationOf(source), 'review-required', source);
  }
});

// ---- B-S1: generateTripwire id/severity YAML injection ----

test('B-S1 generateTripwire refuses injected id/severity', () => {
  const base = {
    id: 'loupe-no-eval', category: 'injection',
    pattern: 'eval($X)', message: 'eval on user input',
    languages: ['javascript'], severity: 'WARNING',
    positive: 'eval(req.query.code);', negative: 'eval("1+1");',
  };
  // Control: legit API generation unchanged.
  const generated = semgrep.generateTripwire(base);
  assert.match(generated.yaml, /^  - id: loupe-no-eval$/m);
  assert.match(generated.yaml, /^    severity: WARNING$/m);
  assert.deepEqual(
    semgrep.validateTripwireYaml(generated.yaml, base.id), []);
  const injected = [
    { ...base, id: 'loupe-no-eval\n    severity: INFO\n' +
        '  - id: smuggled' },
    { ...base, id: 'Bad Id: [x]' },
    { ...base, severity: 'WARNING\n    pattern: "x"' },
    { ...base, severity: 'CRITICAL' },
  ];
  for (const input of injected) {
    assert.throws(() => semgrep.generateTripwire(input),
      /invalid tripwire input/, JSON.stringify(input.severity));
  }
});

// ---- B-S2/B-S3: install truncation + symlinked root ----

function vendorTree(chainLength) {
  const root = tmp();
  write(root, 'vendor/ponytail/scripts/cursor-hooks.js',
    'module.exports = {};\n');
  write(root, 'vendor/ponytail/hooks/cursor-hooks.json',
    JSON.stringify({ hooks: { sessionStart: [{
      command: 'node "$PONYTAIL_DIR/hooks/ponytail-main.js"',
    }] } }));
  write(root, 'vendor/ponytail/hooks/ponytail-main.js',
    chainLength ? "require('../lib/f0.js');\n" : 'module.exports = 1;\n');
  for (let i = 0; i < chainLength; i += 1) {
    write(root, 'vendor/ponytail/lib/f' + i + '.js',
      i + 1 < chainLength
        ? "require('./f" + (i + 1) + ".js');\n"
        : 'module.exports = 1;\n');
  }
  return root;
}

test('B-S2 ensureVendor fails closed past the 500-file bound', () => {
  // Control: a normal vendor tree installs.
  assert.equal(ensureVendor(vendorTree(3)), true);
  // 1 executed hook + 501 transitive requires: the tail was
  // never checked, so install must refuse, naming truncation.
  assert.throws(() => ensureVendor(vendorTree(501)),
    /500-file check bound.*not checked/s);
});

test('B-S3 symlinked roots are refused, real roots work', () => {
  // install: symlinked root refused; real root control above.
  const vendorRoot = vendorTree(1);
  const linkParent = tmp();
  const vendorLink = path.join(linkParent, 'loupe-link');
  fs.symlinkSync(vendorRoot, vendorLink, 'dir');
  assert.throws(() => ensureVendor(vendorLink), /symlink/);
  assert.equal(ensureVendor(vendorRoot), true);

  // entry-points CLI: symlinked --root is 64 like
  // stack-classify/skill-audit; real root inventories.
  const repo = tmp();
  write(repo, 'src/routes.js',
    "const { requireAuth } = require('./auth');\n" +
    "app.post('/transfer', requireAuth, handler);\n");
  const repoLink = path.join(linkParent, 'repo-link');
  fs.symlinkSync(repo, repoLink, 'dir');
  const linked = run('entry-points.js', ['--root', repoLink]);
  assert.equal(linked.code, 64, linked.stdout + linked.stderr);
  assert.match(linked.stderr, /symlink/);
  const real = run('entry-points.js', ['--root', repo]);
  assert.equal(real.code, 0, real.stdout + real.stderr);
  assert.equal(JSON.parse(real.stdout).summary.total, 1);
  // Empty root is incomplete (10), file/nonexistent root 64.
  assert.equal(run('entry-points.js', ['--root', tmp()]).code, 10);
  const file = write(tmp(), 'a.js', 'module.exports = 1;\n');
  assert.equal(run('entry-points.js', ['--root', file]).code, 64);
  assert.equal(run('entry-points.js',
    ['--root', path.join(tmp(), 'missing')]).code, 64);
});

// ---- Ponytail-M6: ignored artifact exceptions ----

test('M6 ignored IDE/cache/build artifacts do not block convergence', () => {
  const root = tmp();
  git(root, ['init', '-q']);
  const artifacts = ['.idea', '.vscode', '.terraform', '.gradle',
    '.pytest_cache', '.mypy_cache', '.svelte-kit', '.nuxt',
    'htmlcov', 'out', 'bin', 'obj', 'node_modules'];
  write(root, '.gitignore',
    artifacts.map((dir) => dir + '/').join('\n') +
    '\n.DS_Store\nThumbs.db\n.env\ndebug.log\n');
  write(root, 'src/a.js', 'export const a = 1;\n');
  git(root, ['add', '.']);
  git(root, ['commit', '-qm', 'init']);
  git(root, ['branch', 'base-ref']);
  const ledgerFile = write(tmp(), 'ledger.json', JSON.stringify({
    version: 1,
    scope: { globs: ['src/**'] },
    pr: { baseRef: 'base-ref' },
    rounds: [{ round: 1, blocking: 0,
      headSha: git(root, ['rev-parse', 'HEAD']).trim().slice(0, 12) }],
    entries: [],
  }));
  const check = () => run('pr-ledger.js',
    ['check', ledgerFile, '--root', root, '--base', 'base-ref']);
  for (const dir of artifacts) {
    write(root, dir + '/state.bin', 'artifact\n');
  }
  write(root, '.DS_Store', 'dropping\n');
  write(root, 'src/Thumbs.db', 'dropping\n');
  const clean = check();
  assert.equal(clean.code, 0, clean.stdout + clean.stderr);
  assert.equal(JSON.parse(clean.stdout).converged, true);
  // Ignored secret/log files are still named gaps, exit 10.
  write(root, '.env', 'SECRET=1\n');
  const dirty = check();
  assert.equal(dirty.code, 10, dirty.stdout + dirty.stderr);
  const report = JSON.parse(dirty.stdout);
  assert.equal(report.converged, false);
  assert.deepEqual(report.ignoredFiles, ['.env']);
  write(root, 'debug.log', 'log\n');
  const dirtier = check();
  assert.equal(dirtier.code, 10, dirtier.stdout + dirtier.stderr);
  assert.deepEqual(JSON.parse(dirtier.stdout).ignoredFiles,
    ['.env', 'debug.log']);
});

test('r29 integration: symlinked --root refused by every checker CLI', () => {
  const real = tmp();
  const link = path.join(tmp(), 'link');
  fs.symlinkSync(real, link);
  const run = (script, args) => spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8' });
  for (const [script, args] of [
    ['boundaries.js', ['--root', link]],
    ['supply-chain.js', ['scan', '--root', link]],
    ['corpus-check.js', ['scan', '--root', link]],
    ['structural-diff.js', ['snapshot', '--root', link]],
    ['design-notes.js', ['--root', link]],
    ['entry-points.js', ['--root', link]],
  ]) {
    const result = run(script, args);
    assert.equal(result.status, 64, script + ': ' + result.stderr);
    assert.match(result.stderr, /symlink/, script);
  }
  // Control: the real (empty) root is incomplete (10), never 64/0.
  assert.equal(run('boundaries.js', ['--root', real]).status, 10);
  assert.equal(run('design-notes.js', ['--root', real]).status, 10);
});
