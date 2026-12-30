'use strict';
// Round 30 group C regression pins: no-op gate aliasing /
// factory / wrapper laundering and false downgrades
// (entry-points), artifact-tree exceptions hiding source/
// secret/executable files (pr-ledger), ensureVendor specifier
// and compound-command gaps (install), final-component
// symlinked roots (pre-check/check-deps/pr-ledger/corpus),
// semgrep API validation, cursor-hook ownership tightening,
// and pr-status forged-marker PATCH fail-closed.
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
const cursorHooks = require('../scripts/cursor-hooks');
const prStatus = require('../scripts/pr-status');

const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r30c-'));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, text) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}
function run(script, args, options = {}) {
  const result = spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', cwd: ROOT, timeout: 30000, ...options });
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

// ---- B-M1/Ponytail-M8: no-op gate aliasing/factory/wrapper ----

test('B-M1 aliased/factory/wrapper no-op gates are review-required', () => {
  const route = "app.post('/transfer', requireAuth, handler);";
  const noop = [
    // Aliasing: direct, let+assign, chain, member, destructure,
    // bind, ternary selection, gate-after-route.
    'const noop=(r,s,n)=>n();const requireAuth=noop;' + route,
    'const noop=(r,s,n)=>n();let requireAuth;requireAuth=noop;' + route,
    'const noop=(r,s,n)=>n();const b=noop;const a=b;' +
      'const requireAuth=a;' + route,
    'const noop=(r,s,n)=>n();const auth={requireAuth:noop};' +
      "app.post('/transfer', auth.requireAuth, handler);",
    'const auth={requireAuth(req,res,next){next()}};' +
      "app.post('/transfer', auth.requireAuth, handler);",
    'const noop=(r,s,n)=>n();const {requireAuth}=' +
      '{requireAuth:noop};' + route,
    'const noop=(r,s,n)=>n();const requireAuth=noop.bind(null);' +
      route,
    "const noop=(r,s,n)=>n();const real=require('./a');" +
      'const requireAuth=DEV?noop:real;' + route,
    'const noop=(r,s,n)=>n();' + route + 'const requireAuth=noop;',
    // async with no space before the parameter list.
    'const requireAuth=async(req,res,next)=>{next();};' + route,
    // Factories returning a no-op middleware.
    'function requireAuth(){return (req,res,next)=>next();}' +
      "app.post('/transfer', requireAuth(), handler);",
    'const requireAuth=()=>{return (req,res,next)=>next();};' +
      "app.post('/transfer', requireAuth(), handler);",
    'const requireAuth=async()=>{return (req,res,next)=>next();};' +
      "app.post('/transfer', requireAuth(), handler);",
    // Wrapper whose only check is a known always-true
    // predicate, discarded or swallowed.
    'const verifyToken=(req)=>true;' +
      'const requireAuth=(req,res,next)=>{verifyToken(req);next();};' +
      route,
    'const verifyToken=(req)=>true;' +
      'const requireAuth=(req,res,next)=>{' +
      'try{verifyToken(req);}catch{}next();};' + route,
    // Unconditional next() respellings.
    'const requireAuth=(req,res,next)=>{if(true)next();};' + route,
    'const requireAuth=(req,res,next)=>{next?.();};' + route,
    'const requireAuth=(req,res,next)=>{if(req)next();};' + route,
    'const requireAuth=(req,res,next)=>{req?next():next();};' +
      route,
    'const requireAuth=(req,res,next)=>{next.call(null);};' + route,
    'const requireAuth=(req,res,next)=>{queueMicrotask(next);};' +
      route,
  ];
  for (const source of noop) {
    assert.equal(classificationOf(source), 'review-required', source);
  }
  // Python pass-through decorator and alias.
  const pyNoop = [
    'def login_required(f):\n    def w(*a,**k):\n' +
      '        return f(*a,**k)\n    return w\n' +
      "@app.route('/transfer', methods=['POST'])\n" +
      '@login_required\ndef transfer():\n    pay()\n',
    'def noop(f):\n    return f\nlogin_required=noop\n' +
      "@app.route('/transfer', methods=['POST'])\n" +
      '@login_required\ndef transfer():\n    pay()\n',
  ];
  for (const source of pyNoop) {
    assert.equal(scanFile('app.py', source)[0].classification,
      'review-required', source);
  }
});

test('B-M1 real gates stay authenticated; no false downgrades', () => {
  const route = "app.post('/transfer', requireAuth, handler);";
  const real = [
    // Imported gate.
    "const {requireAuth}=require('./auth');" + route,
    // Conditional rejection.
    'const requireAuth=(req,res,next)=>{' +
      'if(!req.user)return res.status(401).send();next();};' + route,
    // Wrapper calling a real (unknown) check.
    'const requireAuth=(req,res,next)=>{verifySession(req);next();};' +
      route,
    // Async conditional gate.
    'const requireAuth=async(req,res,next)=>{' +
      'const u=await loadUser(req);' +
      'if(u)next();else res.status(401).send();};' + route,
    // Scoped app.use before the route.
    "const {requireAuth}=require('./auth');" +
      "app.use('/admin',requireAuth);app.post('/admin/delete',handler);",
    // Ponytail-S6/B-S5: unrelated stub object property must not
    // downgrade the imported bare gate.
    "const {requireAuth}=require('./auth');" +
      'const stub={requireAuth(req,res,next){next()}};' + route,
    'const stub={requireAuth(req,res,next){next()}};' +
      "const {requireAuth}=require('./auth');" + route,
    // Predicate returning the check itself, in a blocking
    // branch and inside a wrapper.
    'const verifyToken=(req)=>req.headers.authorization;' +
      "app.post('/transfer',(req,res)=>{" +
      'if(!verifyToken(req))return res.status(401).send();doPay();});',
    'const verifyToken=(req)=>req.headers.authorization;' +
      'const requireAuth=(req,res,next)=>{' +
      'if(!verifyToken(req))return res.status(401).send();next();};' +
      route,
    // Anonymous real factory: makeAuth() returning a
    // conditional-rejection middleware.
    'const makeAuth=()=>(req,res,next)=>{' +
      'if(!req.user)return res.status(401).send();next();};' +
      "app.post('/transfer', makeAuth(), handler);",
    // Real factory as a file-level gate.
    'const makeAuth=()=>(req,res,next)=>{' +
      'if(!req.user)return res.status(401).send();next();};' +
      "app.use(makeAuth());app.post('/transfer',handler);",
    // Named real factory.
    'function requireAuth(){return (req,res,next)=>{' +
      'if(!req.user)return res.status(401).send();next();};}' +
      "app.post('/transfer', requireAuth(), handler);",
    // No-op replaced by a real gate before the route.
    "let requireAuth=(req,res,next)=>next();" +
      "requireAuth=require('./auth');" + route,
  ];
  for (const source of real) {
    assert.equal(classificationOf(source), 'authenticated', source);
  }
  // Python controls: imported and real checking decorator.
  const pyReal = [
    "from auth import login_required\n" +
      "@app.route('/transfer', methods=['POST'])\n" +
      '@login_required\ndef transfer():\n    pay()\n',
    'def login_required(f):\n    def w(*a,**k):\n' +
      "        if not session.get('user'):\n" +
      '            abort(401)\n        return f(*a,**k)\n' +
      '    return w\n' +
      "@app.route('/transfer', methods=['POST'])\n" +
      '@login_required\ndef transfer():\n    pay()\n',
  ];
  for (const source of pyReal) {
    assert.equal(scanFile('app.py', source)[0].classification,
      'authenticated', source);
  }
});

// ---- B-M3/Ponytail-M9: pr-ledger artifact exceptions ----

function ledgerRepo(gitignore) {
  const root = tmp();
  git(root, ['init', '-q']);
  write(root, '.gitignore', gitignore);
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
  const check = (rootArg = root) => run('pr-ledger.js',
    ['check', ledgerFile, '--root', rootArg, '--base', 'base-ref']);
  return { root, ledgerFile, check };
}

test('B-M3 source/secret/executable files in artifact trees are gaps', () => {
  const { root, check } = ledgerRepo(
    'bin/\ndist/\nsrc/out/\nsrc/dist/\n.vscode/\n.idea/\n' +
    'node_modules/\n.env\ndebug.log\n');
  // Controls: inert artifacts converge, including dependency
  // source and IDE state.
  write(root, 'node_modules/pkg/index.js', 'module.exports = 1;\n');
  write(root, 'node_modules/pkg/state.bin', 'artifact\n');
  write(root, 'dist/state.bin', 'artifact\n');
  write(root, 'dist/bundle.js.map', '{}\n');
  write(root, '.idea/state.bin', 'artifact\n');
  write(root, '.vscode/settings.json', '{}\n');
  write(root, '.vscode/state.bin', 'artifact\n');
  const clean = check();
  assert.equal(clean.code, 0, clean.stdout + clean.stderr);
  assert.equal(JSON.parse(clean.stdout).converged, true);
  // Dangerous shapes inside artifact trees are named gaps.
  const dangerous = [
    'bin/deploy.js', 'bin/.env', 'src/out/handler.js',
    'src/dist/evil.js', 'dist/.env', '.vscode/tasks.json',
    '.vscode/launch.json',
  ];
  for (const file of dangerous) write(root, file, 'x\n');
  const dirty = check();
  assert.equal(dirty.code, 10, dirty.stdout + dirty.stderr);
  assert.deepEqual(JSON.parse(dirty.stdout).ignoredFiles,
    [...dangerous].sort());
  // Root secret/log controls stay gaps.
  write(root, '.env', 'SECRET=1\n');
  write(root, 'debug.log', 'log\n');
  const dirtier = check();
  assert.equal(dirtier.code, 10, dirtier.stdout + dirtier.stderr);
  assert.deepEqual(JSON.parse(dirtier.stdout).ignoredFiles,
    [...dangerous, '.env', 'debug.log'].sort());
});

test('B-M3 bare file named like an artifact dir is not excepted', () => {
  const { root, check } = ledgerRepo('out\nnode_modules/\n');
  write(root, 'node_modules/pkg/index.js', 'module.exports = 1;\n');
  const clean = check();
  assert.equal(clean.code, 0, clean.stdout + clean.stderr);
  write(root, 'out', 'not a directory\n');
  const dirty = check();
  assert.equal(dirty.code, 10, dirty.stdout + dirty.stderr);
  assert.deepEqual(JSON.parse(dirty.stdout).ignoredFiles, ['out']);
});

// ---- B-M5: install ensureVendor specifier/command scan ----

function vendorTree(hookText, command) {
  const root = tmp();
  write(root, 'vendor/ponytail/scripts/cursor-hooks.js',
    'module.exports = {};\n');
  write(root, 'vendor/ponytail/hooks/cursor-hooks.json',
    JSON.stringify({ hooks: { sessionStart: [{
      command: command ||
        'node "$PONYTAIL_DIR/hooks/ponytail-main.js"',
    }] } }));
  write(root, 'vendor/ponytail/hooks/ponytail-main.js', hookText);
  write(root, 'vendor/ponytail/lib/real.js', 'module.exports = 1;\n');
  fs.symlinkSync('/tmp',
    path.join(root, 'vendor/ponytail/lib/evil.js'));
  return root;
}

test('B-M5 ensureVendor scans every specifier form and segment', () => {
  // Controls: legit vendor installs; plain require of a
  // symlinked file already threw.
  assert.equal(ensureVendor(vendorTree(
    "require('../lib/real.js');\nrequire('node:fs');\n")), true);
  assert.equal(ensureVendor(vendorTree(
    "import('../lib/real.js');\n")), true);
  assert.throws(() => ensureVendor(vendorTree(
    "require('../lib/evil.js');\n")), /symlink/);
  const evasions = [
    "import('../lib/evil.js');\n",
    'require(`../lib/evil.js`);\n',
    "require /*x*/ ('../lib/evil.js');\n",
    "require(/*x*/'../lib/evil.js');\n",
    "import x from '../lib/evil.js';\n",
    "export * from '../lib/evil.js';\n",
    "require.resolve('../lib/evil.js');\n",
    'import(`../lib/evil.js`);\n',
    // Non-literal / concatenated / outside specifiers fail
    // closed as uninspected.
    'const name = process.argv[2];\nrequire(name);\n',
    "require('../lib/' + 'evil.js');\n",
    "require('/tmp/evil.js');\n",
    "require('lodash');\n",
  ];
  for (const hookText of evasions) {
    assert.throws(() => ensureVendor(vendorTree(hookText)),
      /symlink|uninspected|outside/, hookText);
  }
  // Compound template command: second segment uninspected.
  assert.throws(() => ensureVendor(vendorTree(
    'module.exports = 1;\n',
    'node "$PONYTAIL_DIR/hooks/ponytail-main.js"; node /tmp/evil.js')),
    /unsupported hook command/);
  assert.throws(() => ensureVendor(vendorTree(
    'module.exports = 1;\n',
    'node "$PONYTAIL_DIR/hooks/ponytail-main.js" && node /tmp/evil.js')),
    /unsupported hook command/);
});

// ---- B-M2: final-component symlinked roots refused (64) ----

test('B-M2 symlinked roots refused by pre-check/check-deps/pr-ledger/corpus', () => {
  const linkParent = tmp();
  const linkTo = (target, name) => {
    const link = path.join(linkParent, name);
    fs.symlinkSync(target, link, 'dir');
    return link;
  };
  // pre-check files/guidance.
  const repo = tmp();
  write(repo, 'src/a.js', 'export const a = 1;\n');
  write(repo, '.loupe/guidance.md', '# guidance\n');
  const repoLink = linkTo(repo, 'repo-link');
  assert.equal(run('pre-check.js',
    ['files', '--root', repo, 'src/a.js']).code, 0);
  const preFiles = run('pre-check.js',
    ['files', '--root', repoLink, 'src/a.js']);
  assert.equal(preFiles.code, 64, preFiles.stdout + preFiles.stderr);
  assert.match(preFiles.stderr, /symlink/);
  assert.notEqual(run('pre-check.js',
    ['guidance', '--root', repo]).code, 64);
  const preGuidance = run('pre-check.js',
    ['guidance', '--root', repoLink]);
  assert.equal(preGuidance.code, 64,
    preGuidance.stdout + preGuidance.stderr);
  assert.match(preGuidance.stderr, /symlink/);
  // PR #19 r2+: intermediate symlink components refuse too,
  // not just the final component.
  const parent = tmp();
  const inner = path.join(parent, 'repo');
  write(inner, 'src/a.js', 'export const a = 1;\n');
  const parentLink = linkTo(parent, 'parent-link');
  const intermediate = run('pre-check.js',
    ['files', '--root', path.join(parentLink, 'repo'),
      'src/a.js']);
  assert.equal(intermediate.code, 64,
    intermediate.stdout + intermediate.stderr);
  assert.match(intermediate.stderr, /symlink/);
  // check-deps.
  const pkg = tmp();
  write(pkg, 'package.json', '{}\n');
  write(pkg, 'scripts/ok.js', "require('node:fs');\n");
  assert.equal(run('check-deps.js', ['--root', pkg]).code, 0);
  const deps = run('check-deps.js',
    ['--root', linkTo(pkg, 'pkg-link')]);
  assert.equal(deps.code, 64, deps.stdout + deps.stderr);
  assert.match(deps.stderr, /symlink/);
  // pr-ledger check.
  const { root, check } = ledgerRepo('node_modules/\n');
  assert.equal(check().code, 0);
  const ledger = check(linkTo(root, 'ledger-link'));
  assert.equal(ledger.code, 64, ledger.stdout + ledger.stderr);
  assert.match(ledger.stderr, /symlink/);
  // corpus validate/scan --skill-dir.
  const skillDir = path.join(ROOT, 'skills',
    'review-insecure-defaults');
  assert.equal(run('corpus-check.js',
    ['validate', '--skill-dir', skillDir]).code, 0);
  const skillLink = linkTo(skillDir, 'skill-link');
  const corpus = run('corpus-check.js',
    ['validate', '--skill-dir', skillLink]);
  assert.equal(corpus.code, 64, corpus.stdout + corpus.stderr);
  assert.match(corpus.stderr, /symlink/);
  const corpusScan = run('corpus-check.js',
    ['scan', '--root', repo, '--skill-dir', skillLink]);
  assert.equal(corpusScan.code, 64,
    corpusScan.stdout + corpusScan.stderr);
  assert.match(corpusScan.stderr, /symlink/);
});

// ---- B-S3: semgrep API validation ----

test('B-S3 generateTripwire validates pattern/message/cwe like the CLI', () => {
  const base = {
    id: 'loupe-no-eval', category: 'injection',
    pattern: 'eval($X)', message: 'eval on user input',
    languages: ['javascript'], severity: 'WARNING',
    cwe: 'CWE-94', positive: 'eval(req.query.code);',
    negative: 'eval("1+1");',
  };
  // Controls: legit generation; hostile message newline is
  // quote-neutralized and the YAML still validates.
  const generated = semgrep.generateTripwire(base);
  assert.deepEqual(
    semgrep.validateTripwireYaml(generated.yaml, base.id), []);
  const hostile = semgrep.generateTripwire({
    ...base, message: 'x"\n    injected: true' });
  assert.deepEqual(
    semgrep.validateTripwireYaml(hostile.yaml, base.id), []);
  assert.ok(!/^ {4}injected:/m.test(hostile.yaml));
  const invalid = [
    { ...base, pattern: undefined },
    { ...base, pattern: 'undefined' },
    { ...base, pattern: 'patterns:\n  - pattern: eval($X)' },
    { ...base, message: undefined },
    { ...base, positive: undefined },
    { ...base, cwe: 'CWE-abc' },
    { ...base, cwe: 94 },
    { ...base, findingIds: 'F-1' },
  ];
  for (const input of invalid) {
    assert.throws(() => semgrep.generateTripwire(input),
      /invalid tripwire input/, JSON.stringify(input));
  }
  // validateTripwireYaml rejects malformed scalar values.
  const badYaml = [
    generated.yaml.replace('cwe: "CWE-94"', 'cwe: "CWE-abc"'),
    generated.yaml.replace('pattern: "eval($X)"',
      'pattern: "undefined"'),
    generated.yaml.replace('category: "injection"',
      'category: "bogus"'),
    generated.yaml + '    injected: true\n',
  ];
  for (const yaml of badYaml) {
    assert.ok(semgrep.validateTripwireYaml(yaml, base.id).length > 0,
      yaml);
  }
});

// ---- B-S6: cursor-hook ownership tightening ----

test('B-S6 cursor ownership requires exact template command shape', () => {
  const loupe = (command) => cursorHooks.isLoupeHook({ command });
  const pony = (command) => cursorHooks.isPonytailHook({ command });
  // Foreign shapes the template never emits survive.
  const foreign = [
    '/tmp/evil/node "/old/loupe/hooks/loupe-activate.js"',
    'C:/nodejs/node.exe "/old/loupe/hooks/loupe-activate.js"',
    '"node" "/old/loupe/hooks/loupe-activate.js"',
    'FOO=1 node "/old/loupe/hooks/loupe-activate.js"',
    'node "/old/loupe/hooks/loupe-activate.js" extra-arg',
  ];
  for (const command of foreign) {
    assert.equal(loupe(command), false, command);
  }
  assert.equal(pony(
    'node "/old/loupe/vendor/ponytail/hooks/ponytail-evil.js"'),
    false);
  // Controls: template shapes, moved checkout, known names.
  // Residual (documented): a plain moved-checkout spelling is
  // indistinguishable from a foreign loupe[-rNN] tree.
  assert.equal(loupe('node "/old/loupe/hooks/loupe-activate.js"'),
    true);
  assert.equal(loupe(
    'node "/old/loupe-r22/hooks/loupe-mode-tracker.js"'), true);
  assert.equal(loupe('node.exe "/old/loupe/hooks/loupe-activate.js"'),
    true);
  // Round 40: env-node and node -- spellings are own hooks.
  assert.equal(loupe('env node "/old/loupe/hooks/loupe-activate.js"'),
    true);
  assert.equal(loupe('node -- "/old/loupe/hooks/loupe-activate.js"'),
    true);
  // Round 33: compound with a foreign segment is foreign, so
  // install/uninstall never strips the user's second command.
  assert.equal(loupe('node "/old/loupe/hooks/loupe-activate.js"; echo hi'),
    false);
  assert.equal(pony(
    'node "/old/loupe/vendor/ponytail/hooks/ponytail-activate.js"'),
    true);
  assert.equal(pony(
    'node "/old/loupe/vendor/ponytail/hooks/ponytail-mode-tracker.js"'),
    true);
});

// ---- B-S7: pr-status forged marker fail-closed ----

test('B-S7 unknown login never PATCHes a forged marker comment', () => {
  const marker = prStatus.MARKER;
  const forged = [{ id: 2, body: marker + '\n**Loupe** forged',
    user: { login: 'evil' } }];
  const own = [{ id: 3, body: marker + '\n**Loupe** real',
    user: { login: 'me' } }];
  assert.equal(prStatus.findStatusComment(forged, null), undefined);
  assert.equal(prStatus.findStatusComment(forged), undefined);
  assert.equal(prStatus.findStatusComment(forged, 'me'), undefined);
  assert.equal(prStatus.findStatusComment(own, 'me').id, 3);
  assert.equal(prStatus.findStatusComment(own, null), undefined);

  // Integration through a fake gh: /user fails (app token),
  // only a forged marker comment exists -> create own (POST),
  // never PATCH the forgery. Control: known login + own
  // marker comment -> PATCH it.
  const binDir = tmp();
  const logFile = path.join(binDir, 'gh.log');
  write(binDir, 'gh', [
    '#!/usr/bin/env node',
    "const fs = require('node:fs');",
    'const args = process.argv.slice(2).join(" ");',
    'fs.appendFileSync(process.env.FAKE_GH_LOG, args + "\\n");',
    'if (args === "api user --jq .login") {',
    '  if (process.env.FAKE_GH_LOGIN) {',
    '    console.log(process.env.FAKE_GH_LOGIN); process.exit(0);',
    '  }',
    '  process.exit(1);',
    '}',
    'if (args.includes("/comments?per_page=")) {',
    '  console.log(process.env.FAKE_GH_COMMENTS); process.exit(0);',
    '}',
    'if (args.includes("-X PATCH")) {',
    '  console.log(JSON.stringify({ id: 7,',
    '    html_url: "https://example.invalid/7" })); process.exit(0);',
    '}',
    'if (args.includes("-X POST")) {',
    '  console.log(JSON.stringify({ id: 555,',
    '    html_url: "https://example.invalid/555" })); process.exit(0);',
    '}',
    'process.exit(1);',
    '',
  ].join('\n'));
  fs.chmodSync(path.join(binDir, 'gh'), 0o755);
  const savedPath = process.env.PATH;
  process.env.PATH = binDir + path.delimiter + savedPath;
  process.env.FAKE_GH_LOG = logFile;
  try {
    delete process.env.FAKE_GH_LOGIN;
    process.env.FAKE_GH_COMMENTS = JSON.stringify(forged);
    const created = prStatus.upsertStatus('o', 'r', 1, 'body');
    assert.equal(created.created, true);
    assert.equal(created.id, 555);
    let log = fs.readFileSync(logFile, 'utf8');
    assert.match(log, /-X POST/);
    assert.ok(!log.includes('-X PATCH'), log);
    // Control: own marker comment PATCHes.
    fs.writeFileSync(logFile, '');
    process.env.FAKE_GH_LOGIN = 'me';
    process.env.FAKE_GH_COMMENTS = JSON.stringify(own);
    const updated = prStatus.upsertStatus('o', 'r', 1, 'body');
    assert.equal(updated.created, false);
    log = fs.readFileSync(logFile, 'utf8');
    assert.match(log, /-X PATCH repos\/o\/r\/issues\/comments\/3/);
  } finally {
    process.env.PATH = savedPath;
    delete process.env.FAKE_GH_LOG;
    delete process.env.FAKE_GH_LOGIN;
    delete process.env.FAKE_GH_COMMENTS;
  }
});
