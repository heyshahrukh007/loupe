'use strict';
// Round 32 group C regression pins: missing-return 401
// fallthrough, binding laundering (optional bind, Proxy,
// Reflect.get, defineProperty, computed member, freeze/
// create, [next].forEach, self-comparison), Python lambda
// factory / partial / alias / pass-branch / assert True /
// discarded bool / rebinding forms, pr-ledger canonical
// name grammar, cursor pathed-node anchoring, pr-status
// best-effort duplicate cleanup, and the local symlinkedRoot
// copies (scripts/lib.js exports no shared helper).
// Every bad case is paired with a legit/benign control.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const { scanFile } = require('../scripts/entry-points');
const cursorHooks = require('../scripts/cursor-hooks');
const prStatus = require('../scripts/pr-status');
const coverage = require('../scripts/coverage');
const stackClassify = require('../scripts/stack-classify');
const lib = require('../scripts/lib');
const { checkBoundaries } = require('../scripts/boundaries');

const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r32c-'));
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
const pyClassificationOf = (source) =>
  scanFile('app.py', source)[0].classification;

// ---- B-M1: missing-return 401 fallthrough ----

test('B-M1 401 without return/else + next() is review-required', () => {
  const route = "app.post('/transfer', requireAuth, handler);";
  const bad = [
    'const requireAuth=(req,res,next)=>' +
      '{if(!req.user){res.status(401).send();}next();};' + route,
    'const requireAuth=(req,res,next)=>' +
      '{if(!req.user)res.sendStatus(401);next();};' + route,
    'const requireAuth=(req,res,next)=>' +
      '{if(!req.user){res.status(401).json({});} next();};' + route,
    'const requireAuth=(req,res,next)=>' +
      '{res.sendStatus(401);next();};' + route,
  ];
  for (const source of bad) {
    assert.equal(classificationOf(source), 'review-required', source);
  }
  const real = [
    // Return exits before next().
    'const requireAuth=(req,res,next)=>' +
      '{if(!req.user){return res.status(401).send();}next();};' + route,
    'const requireAuth=(req,res,next)=>' +
      '{if(!req.user)return res.sendStatus(401);next();};' + route,
    // Else puts next() on the authenticated branch only.
    'const requireAuth=(req,res,next)=>' +
      '{if(!req.user){res.status(401).send();}else{next();}};' + route,
    'const requireAuth=(req,res,next)=>' +
      '{if(req.user){next();}else{res.sendStatus(401);}};' + route,
    // Always-401 with no next() blocks the request.
    'const requireAuth=(req,res,next)=>' +
      '{res.status(401).send();};' + route,
  ];
  for (const source of real) {
    assert.equal(classificationOf(source), 'authenticated', source);
  }
});

// ---- B-M2: binding laundering ----

test('B-M2 binding respellings are review-required', () => {
  const route = "app.post('/transfer', requireAuth, handler);";
  const member = "app.post('/transfer', auth.requireAuth, handler);";
  const noop = 'const noop=(r,s,n)=>n();';
  const bad = [
    noop + 'const requireAuth=noop?.bind?.(null);' + route,
    noop + 'const requireAuth=noop?.bind(null);' + route,
    noop + 'const auth=new Proxy({},{get:()=>noop});' + member,
    noop + 'const auth=new Proxy({requireAuth:noop},{});' + member,
    noop + 'const auth={requireAuth:noop};' +
      'const requireAuth=Reflect.get(auth,"requireAuth");' + route,
    noop + 'const auth={requireAuth:noop};' +
      'const requireAuth=Reflect.get(auth,"require"+"Auth");' + route,
    noop + 'const auth={};' +
      'Object.defineProperty(auth,"requireAuth",{value:noop});' +
      member,
    noop + 'const auth={};auth["require"+"Auth"]=noop;' + member,
    noop + 'const auth={requireAuth:noop};' +
      'const requireAuth=auth["require"+"Auth"];' + route,
    noop + 'const auth=Object.freeze({requireAuth:noop});' + member,
    noop + 'const auth=Object.create({requireAuth:noop});' + member,
    'const requireAuth=(req,res,next)=>' +
      '{[next].forEach(f=>f());};' + route,
    'const requireAuth=(req,res,next)=>' +
      '{if(req.user!==req.user)return res.status(401).send();' +
      'next();};' + route,
  ];
  for (const source of bad) {
    assert.equal(classificationOf(source), 'review-required', source);
  }
  const real = [
    "const realAuth=require('./a');" +
      'const requireAuth=realAuth?.bind?.(null);' + route,
    "const auth=new Proxy({},{get:()=>require('./a')});" + member,
    "const auth={requireAuth:require('./a')};" +
      'const requireAuth=Reflect.get(auth,"requireAuth");' + route,
    "const auth={};" +
      "Object.defineProperty(auth,\"requireAuth\"," +
      "{value:require('./a')});" + member,
    "const auth={};auth[\"require\"+\"Auth\"]=require('./a');" + member,
    "const auth=Object.freeze({requireAuth:require('./a')});" + member,
    "const auth=Object.create({requireAuth:require('./a')});" + member,
    'const requireAuth=(req,res,next)=>' +
      '{if(!req.user)return res.status(401).send();' +
      '[next].forEach(f=>f());};' + route,
    'const requireAuth=(req,res,next)=>' +
      '{if(!req.user)return res.status(401).send();next();};' + route,
  ];
  for (const source of real) {
    assert.equal(classificationOf(source), 'authenticated', source);
  }
});

// ---- B-M3: Python forms ----

test('B-M3 Python laundering is review-required', () => {
  const routePy = "@app.route('/transfer', methods=['POST'])\n";
  const wrap = (body) =>
    'def login_required(f):\n    def w(*a,**k):\n' + body +
    '    return w\n' + routePy +
    '@login_required\ndef transfer():\n    pay()\n';
  const bad = [
    // Lambda factory identity, both spellings.
    'def login_required():\n    return lambda f: f\n' + routePy +
      '@login_required()\ndef transfer():\n    pay()\n',
    'login_required=lambda: lambda f: f\n' + routePy +
      '@login_required()\ndef transfer():\n    pay()\n',
    // partial(deco).
    'from functools import partial\ndef deco(f):\n' +
      '    return f\nlogin_required=partial(deco)\n' + routePy +
      '@login_required\ndef transfer():\n    pay()\n',
    'import functools\ndef deco(f):\n    return f\n' +
      'login_required=functools.partial(deco)\n' + routePy +
      '@login_required\ndef transfer():\n    pay()\n',
    // g = f; return g.
    'def login_required(f):\n    g=f\n    return g\n' + routePy +
      '@login_required\ndef transfer():\n    pay()\n',
    // if not session: pass, then return the handler.
    wrap("        if not session.get('user'):\n" +
      '            pass\n        return f(*a,**k)\n'),
    // assert True.
    wrap('        assert True\n        return f(*a,**k)\n'),
    // Discarded bool(session).
    wrap("        bool(session.get('user'))\n" +
      '        return f(*a,**k)\n'),
    // Rebinding: ternary-True, star-unpack, for, with.
    'from auth import login_required\ndef noop(f):\n' +
      '    return f\n' +
      'login_required=noop if True else login_required\n' +
      routePy + '@login_required\ndef transfer():\n    pay()\n',
    'from auth import login_required\ndef noop(f):\n' +
      '    return f\nlogin_required,*rest=[noop,1]\n' +
      routePy + '@login_required\ndef transfer():\n    pay()\n',
    'from auth import login_required\ndef noop(f):\n' +
      '    return f\n*rest,login_required=[1,noop]\n' +
      routePy + '@login_required\ndef transfer():\n    pay()\n',
    'from auth import login_required\ndef noop(f):\n' +
      '    return f\nfor login_required in [noop]:\n' +
      '    pass\n' + routePy +
      '@login_required\ndef transfer():\n    pay()\n',
    'from auth import login_required\ndef noop(f):\n' +
      '    return f\nwith noop as login_required:\n' +
      '    pass\n' + routePy +
      '@login_required\ndef transfer():\n    pay()\n',
  ];
  for (const source of bad) {
    assert.equal(pyClassificationOf(source),
      'review-required', source);
  }
  const real = [
    // Import rebinding restores the real gate.
    'def noop(f): return f\nlogin_required=noop\n' +
      'from auth import login_required\n' + routePy +
      '@login_required\ndef transfer():\n    pay()\n',
    'from auth import login_required\n' + routePy +
      '@login_required\ndef transfer():\n    pay()\n',
    // Real checks in the same shapes.
    wrap("        if not session.get('user'):\n" +
      '            abort(401)\n        return f(*a,**k)\n'),
    wrap("        assert session.get('user')\n" +
      '        return f(*a,**k)\n'),
    wrap("        if not bool(session.get('user')):\n" +
      '            abort(401)\n        return f(*a,**k)\n'),
  ];
  for (const source of real) {
    assert.equal(pyClassificationOf(source),
      'authenticated', source);
  }
});

// ---- P-M1: pr-ledger canonical grammar ----

function ledgerRepo() {
  const root = tmp();
  git(root, ['init', '-q']);
  write(root, '.gitignore', [
    'dist/', 'build/', 'out/', 'bin/', 'src/dist/', '',
  ].join('\n'));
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
  return { root, check };
}

test('P-M1 canonical build output converges (exit 0)', () => {
  const { root, check } = ledgerRepo();
  const legit = [
    'dist/worker.js', 'dist/service-worker.js', 'dist/sw.js',
    'dist/404.html', 'dist/about.html', 'out/about.html',
    'out/404.html', 'dist/runtime~main.js',
    'dist/_astro/hoisted.abc123.js', 'dist/favicon.svg',
    'dist/logo.svg', 'dist/bundle.js', 'dist/index.html',
    // Earlier-round controls stay converged.
    'dist/manifest.json', 'dist/state.bin', 'build/anything.js',
    'bin/app',
  ];
  for (const file of legit) write(root, file, 'x\n');
  fs.chmodSync(path.join(root, 'bin/app'), 0o755);
  const clean = check();
  assert.equal(clean.code, 0, clean.stdout + clean.stderr);
  assert.equal(JSON.parse(clean.stdout).converged, true);
});

test('P-M1 non-canonical names are gaps (exit 10)', () => {
  const { root, check } = ledgerRepo();
  const named = [
    'dist/index-evil.js', 'dist/app-backdoor.js',
    'dist/bundle-malicious.js', 'dist/vendor-evil.js',
    'dist/chunk-evil.js', 'dist/evil.deadbeef.js',
    'build/evil.js', 'build/backdoor.html',
    'src/dist/index.js', 'src/dist/bundle.js',
    'bin/index', 'bin/main',
    'dist/anything.json', 'dist/anything.bin',
  ];
  for (const file of named) write(root, file, 'x\n');
  fs.chmodSync(path.join(root, 'bin/index'), 0o755);
  fs.chmodSync(path.join(root, 'bin/main'), 0o755);
  const dirty = check();
  assert.equal(dirty.code, 10, dirty.stdout + dirty.stderr);
  assert.deepEqual(JSON.parse(dirty.stdout).ignoredFiles,
    [...named].sort());
});

// ---- P-M2: cursor pathed-node anchor ----

test('P-M2 pathed node anchored to install layouts', () => {
  const script = '/old/loupe/hooks/loupe-activate.js';
  const loupe = (command) => cursorHooks.isLoupeHook({ command });
  const foreign = [
    '/tmp/evil/.volta/bin/node "' + script + '"',
    '/tmp/evil/.nvm/versions/node/v22.1.0/bin/node "' + script + '"',
    '"/tmp/evil/.volta/bin/node" "' + script + '"',
    "'/tmp/evil/.nvm/versions/node/v22.1.0/bin/node' \"" +
      script + '"',
    'D:/evil/AppData/Roaming/nvm/v22.1.0/node.exe "' + script + '"',
    'C:/evil/AppData/Roaming/nvm/v22.1.0/node.exe "' + script + '"',
    // Bare NODE.EXE stays foreign (round-31 pin).
    'NODE.EXE "' + script + '"',
  ];
  for (const command of foreign) {
    assert.equal(loupe(command), false, command);
  }
  const owned = [
    '/opt/node/bin/node "' + script + '"',
    '/usr/local/opt/node@22/bin/node "' + script + '"',
    '/opt/homebrew/opt/node@22/bin/node "' + script + '"',
    'C:\\Users\\me\\scoop\\apps\\nodejs\\current\\node.exe "' +
      script + '"',
    // NODE.EXE inside an owned Windows layout is the same
    // interpreter (case-insensitive filesystem).
    'C:\\Users\\me\\scoop\\apps\\nodejs\\current\\NODE.EXE "' +
      script + '"',
    '"C:\\Users\\me\\scoop\\apps\\nodejs\\current\\node.exe" "' +
      script + '"',
    '/home/me/.volta/bin/node "' + script + '"',
    '/home/me/.nvm/versions/node/v22.1.0/bin/node "' + script + '"',
    'C:\\Users\\me\\AppData\\Roaming\\nvm\\v22.1.0\\node.exe "' +
      script + '"',
  ];
  for (const command of owned) {
    assert.equal(loupe(command), true, command);
  }
});

// ---- P-M3: pr-status best-effort duplicate cleanup ----

function fakeGh(comments, deleteFails) {
  const binDir = tmp();
  const logFile = path.join(binDir, 'gh.log');
  write(binDir, 'gh', [
    '#!/usr/bin/env node',
    "const fs = require('node:fs');",
    "const args = process.argv.slice(2).join(' ');",
    "fs.appendFileSync(process.env.FAKE_GH_LOG, args + '\\n');",
    "if (args === 'api user --jq .login') {" +
      " console.log('me'); process.exit(0); }",
    "if (args.includes('/comments?per_page=')) {" +
      ' console.log(process.env.FAKE_GH_COMMENTS); process.exit(0); }',
    "if (args.includes('-X PATCH')) { console.log(JSON.stringify({" +
      " id: 7, html_url: 'https://example.invalid/7' }));" +
      ' process.exit(0); }',
    "if (args.includes('-X DELETE')) {" +
      (deleteFails
        ? " console.error('delete denied'); process.exit(1); }"
        : " console.log('{}'); process.exit(0); }"),
    'process.exit(1);',
    '',
  ].join('\n'));
  fs.chmodSync(path.join(binDir, 'gh'), 0o755);
  const savedPath = process.env.PATH;
  process.env.PATH = binDir + path.delimiter + savedPath;
  process.env.FAKE_GH_LOG = logFile;
  process.env.FAKE_GH_COMMENTS = JSON.stringify(comments);
  const errors = [];
  const savedError = console.error;
  console.error = (...args) => errors.push(args.join(' '));
  return {
    logFile, errors,
    restore() {
      console.error = savedError;
      process.env.PATH = savedPath;
      delete process.env.FAKE_GH_LOG;
      delete process.env.FAKE_GH_COMMENTS;
    },
  };
}

test('P-M3 DELETE failure / malformed duplicate never throw', () => {
  const own = (id) => ({
    id, body: prStatus.MARKER + '\n**Loupe** real',
    user: { login: 'me' } });
  // DELETE failure after a successful PATCH: reported, logged.
  let fake = fakeGh([own(7), own(8)], true);
  try {
    const result = prStatus.upsertStatus('o', 'r', 1, 'body');
    assert.equal(result.created, false);
    assert.equal(result.id, 7);
    assert.deepEqual(result.cleanup.deleted, []);
    assert.equal(result.cleanup.failed.length, 1);
    assert.equal(result.cleanup.failed[0].id, 8);
    assert.match(result.cleanup.failed[0].error, /delete denied/);
    assert.ok(fake.errors.some((line) =>
      /cleanup failed/.test(line) && /8/.test(line)),
      fake.errors.join('\n'));
    assert.match(fs.readFileSync(fake.logFile, 'utf8'),
      /-X PATCH repos\/o\/r\/issues\/comments\/7/);
  } finally { fake.restore(); }
  // Malformed duplicate id does not block the PATCH.
  fake = fakeGh([own(7), own('8/../evil')], false);
  try {
    const result = prStatus.upsertStatus('o', 'r', 1, 'body');
    assert.equal(result.id, 7);
    assert.equal(result.cleanup.failed.length, 1);
    assert.equal(result.cleanup.failed[0].id, null);
    assert.ok(fake.errors.some((line) =>
      /malformed duplicate id/.test(line)), fake.errors.join('\n'));
    const log = fs.readFileSync(fake.logFile, 'utf8');
    assert.match(log, /-X PATCH repos\/o\/r\/issues\/comments\/7/);
    assert.ok(!log.includes('-X DELETE'), log);
  } finally { fake.restore(); }
  // Control: successful cleanup is reported as deleted.
  fake = fakeGh([own(7), own(8)], false);
  try {
    const result = prStatus.upsertStatus('o', 'r', 1, 'body');
    assert.deepEqual(result.cleanup,
      { deleted: [8], failed: [] });
    assert.deepEqual(fake.errors, []);
  } finally { fake.restore(); }
  // Usage contract pin: invalid args are 64, never a write.
  assert.equal(prStatus.parseArgs(
    ['node', 'pr-status.js', 'bogus', '1']).exitCode, 64);
});

// ---- S4: symlinkedRoot local copies stay consistent ----

test('S4 shared lib symlinkedRoot; coverage/stack adopt it (64)', () => {
  assert.equal(typeof lib.symlinkedRoot, 'function');
  assert.equal(coverage.symlinkedRoot, lib.symlinkedRoot);
  assert.equal(stackClassify.symlinkedRoot, lib.symlinkedRoot);
  const real = tmp();
  write(real, 'src/a.js', 'export const a = 1;\n');
  const link = path.join(tmp(), 'link');
  fs.symlinkSync(real, link, 'dir');
  for (const spelling of [link, link + '/', link + '//',
    link + '/.', path.join(link, 'src', '..')]) {
    assert.equal(coverage.symlinkedRoot(spelling), true, spelling);
    assert.equal(stackClassify.symlinkedRoot(spelling), true,
      spelling);
  }
  for (const spelling of [real, real + '/.']) {
    assert.equal(coverage.symlinkedRoot(spelling), false, spelling);
    assert.equal(stackClassify.symlinkedRoot(spelling), false,
      spelling);
  }
  const findings = write(tmp(), 'findings.json', JSON.stringify({
    version: 1, findings: [],
    coverage: { units: [{
      id: 'api/x/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: ['src/a.js'],
      checks: [{ invariant: 'owner', method: 'trace',
        result: 'no_issue_found' }],
    }] },
  }));
  assert.equal(run('coverage.js',
    ['validate', findings, '--root', link]).code, 64);
  assert.equal(run('coverage.js',
    ['validate', findings, '--root', real]).code, 0);
  assert.equal(run('stack-classify.js', ['--root', link]).code, 64);
  // Exit contract: findings gate is 1, clean is 0.
  const bounded = tmp();
  write(bounded, 'src/domain/order.js',
    "require('../infrastructure/db.js');\n");
  write(bounded, 'src/infrastructure/db.js',
    'export const db = 1;\n');
  write(bounded, '.loupe/boundaries.json', JSON.stringify({
    version: 1, rules: [{ id: 'domain-no-infra',
      from: 'src/domain/**', to: 'src/infrastructure/**' }] }));
  assert.equal(checkBoundaries(bounded,
    { now: new Date() }).exitCode, 1);
});
