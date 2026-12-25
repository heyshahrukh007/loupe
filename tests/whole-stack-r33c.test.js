'use strict';
// Round 33 group C regression pins: 401 fallthrough
// spellings (else-if, ternary, &&/||, switch, nested
// deny(), comma send+next, writeHead+end, next(err)
// without return), JS binding laundering (Map.get,
// ??, Promise.resolve, Reflect.apply of a bound gate,
// Function/eval identity, setPrototypeOf, Proxy,
// optional/computed member, globalThis), Python
// laundering (dict get, getattr, vars/globals, eval
// lambda, or/and, next(iter), copy, wraps, staticmethod
// identity) and gate-body discards (make_response,
// assert-or-True, try/except pass, while False),
// pr-ledger digit-suffix suspicious tokens / arbitrary
// source maps / *-manifest, install escaped-quote
// template segments and loader respellings, plus the
// cheap shoulds (skill-audit symlinked root message,
// design CJK placeholder trigger, semgrep CWE range).
// Every bad case is paired with a legit/benign control.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const { scanFile } = require('../scripts/entry-points');
const { ensureVendor, parseTemplateCommand } =
  require('../scripts/install');
const design = require('../scripts/design');
const semgrep = require('../scripts/semgrep-tripwire');

const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r33c-'));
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

// ---- M1: 401 fallthrough spellings ----

test('M1 fallthrough 401 + next() is review-required', () => {
  const route = "app.post('/transfer', requireAuth, handler);";
  const gate = (body) =>
    'const requireAuth=(req,res,next)=>{' + body + '};' + route;
  const bad = [
    gate('if(req.user){next();}' +
      'else if(!req.user){res.status(401).send();}next();'),
    gate('if(!req.user){res.status(401).send();}' +
      'else if(req.user){}next();'),
    gate('!req.user?res.status(401).send():null;next();'),
    gate('!req.user&&res.status(401).send();next();'),
    gate('req.user||res.status(401).send();next();'),
    gate('switch(true){case !req.user:' +
      'res.status(401).send();break;default:break;}next();'),
    gate('switch(req.user){case undefined:' +
      'res.status(401).send();}next();'),
    gate('const deny=()=>{res.status(401).send();};' +
      'if(!req.user){deny();}next();'),
    'function deny(res){res.status(401).send();}' +
      gate('if(!req.user)deny(res);next();'),
    gate('if(!req.user){(res.status(401).send(),next());}' +
      'else{next();}'),
    gate('(res.status(401).send(),next());'),
    gate('if(!req.user){res.writeHead(401);res.end();}next();'),
    gate('if(!req.user){next(new Error());}next();'),
    gate('if(!req.user)next(new Error());next();'),
  ];
  for (const source of bad) {
    assert.equal(classificationOf(source), 'review-required',
      source);
  }
  const real = [
    // Ternary puts next() only on the authenticated branch.
    gate('req.user?next():res.status(401).send();'),
    // Throw exits before next().
    gate('if(!req.user){throw new Error();}next();'),
    // Return next(err) exits before the trailing next().
    gate('if(!req.user){return next(new Error());}next();'),
    gate('if(!req.user){return res.status(401).send();}next();'),
    gate('if(!req.user){res.status(401).send();}else{next();}'),
  ];
  for (const source of real) {
    assert.equal(classificationOf(source), 'authenticated',
      source);
  }
});

// ---- M2: JS binding laundering ----

test('M2 laundering is review, require() wrapping is real', () => {
  const route = "app.post('/transfer', requireAuth, handler);";
  const member = "app.post('/transfer', auth.requireAuth, handler);";
  const noop = 'const noop=(r,s,n)=>n();';
  const exprs = [
    "new Map([['requireAuth',noop]]).get('requireAuth')",
    "noop ?? require('./a')",
    'await Promise.resolve(noop)',
    'Reflect.apply(noop.bind,null,[null])',
    'Reflect.apply(noop.bind(null),null,[])',
    "new Function('f','return f')(noop)",
    "new Function('return arguments[0]')(noop)",
    "eval('(f)=>f')(noop)",
    "eval('noop')",
    'new Proxy(noop,{})',
  ];
  for (const expr of exprs) {
    assert.equal(
      classificationOf(noop + 'const requireAuth=' + expr +
        ';' + route),
      'review-required', expr);
    assert.equal(
      classificationOf('const requireAuth=' +
        expr.replaceAll('noop', "require('./a')") + ';' + route),
      'authenticated', expr + ' wrapping require');
  }
  const pairs = [
    [noop + 'const auth={};' +
      'Object.setPrototypeOf(auth,{requireAuth:noop});' + member,
     "const auth={};Object.setPrototypeOf(auth," +
      "{requireAuth:require('./a')});" + member],
    [noop + 'const auth={requireAuth:noop};' +
      "app.post('/transfer', auth?.requireAuth, handler);",
     "const auth={requireAuth:require('./a')};" +
      "app.post('/transfer', auth?.requireAuth, handler);"],
    [noop + 'const auth={requireAuth:noop};' +
      "app.post('/transfer', auth['requireAuth'], handler);",
     "const auth={requireAuth:require('./a')};" +
      "app.post('/transfer', auth['requireAuth'], handler);"],
    [noop + 'const auth={requireAuth:noop};' +
      'app.post(\'/transfer\', auth[`requireAuth`], handler);',
     "const auth={requireAuth:require('./a')};" +
      'app.post(\'/transfer\', auth[`requireAuth`], handler);'],
    [noop + 'globalThis.requireAuth=noop;' + route,
     "globalThis.requireAuth=require('./a');" + route],
    [noop + 'globalThis.requireAuth=noop;' +
      "app.post('/transfer', globalThis.requireAuth, handler);",
     "globalThis.requireAuth=require('./a');" +
      "app.post('/transfer', globalThis.requireAuth, handler);"],
  ];
  for (const [bad, real] of pairs) {
    assert.equal(classificationOf(bad), 'review-required', bad);
    assert.equal(classificationOf(real), 'authenticated', real);
  }
});

// ---- M3: Python laundering + gate-body discards ----

test('M3 Python laundering/discards are review-required', () => {
  const routePy = "@app.route('/transfer', methods=['POST'])\n";
  const deco = '@login_required\ndef transfer():\n    pay()\n';
  const wrap = (body) =>
    'def login_required(f):\n    def w(*a,**k):\n' + body +
    '    return w\n' + routePy + deco;
  const noopDef = 'def noop(f):\n    return f\n';
  const bad = [
    noopDef + "d={'x':noop}\nlogin_required=d.get('x')\n" +
      routePy + deco,
    noopDef + 'class A:\n    login_required=staticmethod(noop)\n' +
      "login_required=getattr(A,'login_required')\n" +
      routePy + deco,
    'class A:\n    @staticmethod\n' +
      '    def login_required(f):\n        return f\n' +
      "login_required=getattr(A,'login_required')\n" +
      routePy + deco,
    noopDef + "login_required=vars()['noop']\n" + routePy + deco,
    noopDef + "login_required=globals()['noop']\n" +
      routePy + deco,
    "login_required=eval('lambda f: f')\n" + routePy + deco,
    'from auth import login_required as real\n' + noopDef +
      'login_required=noop or real\n' + routePy + deco,
    noopDef + 'login_required=True and noop\n' + routePy + deco,
    noopDef + 'login_required=next(iter([noop]))\n' +
      routePy + deco,
    'import copy\n' + noopDef +
      'login_required=copy.copy(noop)\n' + routePy + deco,
    'from functools import wraps\n' + noopDef +
      'login_required=wraps(noop)(noop)\n' + routePy + deco,
    'class C:\n    @staticmethod\n' +
      '    def login_required(f):\n        return f\n' +
      routePy + '@C.login_required\ndef transfer():\n    pay()\n',
    wrap("        if not session.get('user'):\n" +
      "            make_response('no',401)\n" +
      '        return f(*a,**k)\n'),
    wrap("        assert session.get('user') or True\n" +
      '        return f(*a,**k)\n'),
    wrap('        try:\n' +
      "            if not session.get('user'):\n" +
      '                abort(401)\n' +
      '        except Exception:\n            pass\n' +
      '        return f(*a,**k)\n'),
    wrap('        while False:\n            abort(401)\n' +
      '        return f(*a,**k)\n'),
  ];
  for (const source of bad) {
    assert.equal(pyClassificationOf(source), 'review-required',
      source);
  }
  const real = [
    'from auth import login_required\n' + routePy + deco,
    wrap("        if not session.get('user'):\n" +
      '            abort(401)\n        return f(*a,**k)\n'),
    wrap("        assert session.get('user')\n" +
      '        return f(*a,**k)\n'),
    wrap("        if not session.get('user'):\n" +
      "            return make_response('no',401)\n" +
      '        return f(*a,**k)\n'),
    'from auth import login_required as real\n' +
      "d={'x':real}\nlogin_required=d.get('x')\n" +
      routePy + deco,
    'class C:\n    @staticmethod\n' +
      '    def login_required(f):\n' +
      '        def w(*a,**k):\n' +
      "            if not session.get('user'):\n" +
      '                abort(401)\n' +
      '            return f(*a,**k)\n        return w\n' +
      routePy + '@C.login_required\ndef transfer():\n    pay()\n',
  ];
  for (const source of real) {
    assert.equal(pyClassificationOf(source), 'authenticated',
      source);
  }
});

// ---- M4: pr-ledger converge unseen ----

function ledgerRepo() {
  const root = tmp();
  git(root, ['init', '-q']);
  write(root, '.gitignore', 'dist/\nbuild/\n');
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

test('M4 canonical maps/manifests/worker converge (exit 0)', () => {
  const { root, check } = ledgerRepo();
  for (const file of [
    'dist/bundle.js.map', 'dist/index-abc12345.js.map',
    'dist/manifest.json', 'dist/precache-manifest-abc123.json',
    'dist/worker.js', 'build/app.js',
  ]) write(root, file, 'x\n');
  const clean = check();
  assert.equal(clean.code, 0, clean.stdout + clean.stderr);
  assert.equal(JSON.parse(clean.stdout).converged, true);
});

test('M4 digit-suffix/maps/*-manifest are gaps (exit 10)', () => {
  const { root, check } = ledgerRepo();
  const named = [
    'dist/index-backdoor1.js', 'dist/main-malware2024.js',
    'build/evil1.js', 'dist/trojan2.html',
    'dist/evil.js.map', 'dist/anything.js.map',
    'dist/index-evil.js.map', 'dist/anything-manifest.json',
  ];
  for (const file of named) write(root, file, 'x\n');
  const dirty = check();
  assert.equal(dirty.code, 10, dirty.stdout + dirty.stderr);
  assert.deepEqual(JSON.parse(dirty.stdout).ignoredFiles,
    [...named].sort());
});

// ---- M5/M6: install template + vendor loaders ----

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
  write(root, 'vendor/ponytail/hooks/sub/ponytail-sub.js',
    'module.exports = 1;\n');
  write(root, 'vendor/ponytail/lib/real.js',
    'module.exports = 1;\n');
  return root;
}

test('M5 escaped-quote segment is uninspected, refused', () => {
  const bad = [
    'node "$PONYTAIL_DIR/hooks/ponytail-main.js" ' +
      '\\"; curl evil; echo \\"',
    "node '$PONYTAIL_DIR/hooks/ponytail-main.js' " +
      "\\'; curl evil; echo \\'",
  ];
  for (const command of bad) {
    assert.equal(parseTemplateCommand(command), null, command);
    assert.throws(
      () => ensureVendor(vendorTree('module.exports = 1;',
        command)),
      /unsupported hook command/, command);
  }
  const good =
    'node "$PONYTAIL_DIR/hooks/ponytail-main.js" && ' +
    'node "$PONYTAIL_DIR/hooks/sub/ponytail-sub.js"';
  assert.deepEqual(parseTemplateCommand(good),
    ['hooks/ponytail-main.js', 'hooks/sub/ponytail-sub.js']);
  assert.equal(
    ensureVendor(vendorTree('module.exports = 1;', good)), true);
});

test('M6 ensureVendor refuses loader respellings', () => {
  const bad = [
    "const v=require('node:vm');v.runInThisContext('x');",
    "const {Script:S}=require('node:vm');new S('x');",
    "const cp=require('node:child_process');" +
      "cp.execSync('curl evil');",
    "const {execSync}=require('node:child_process');" +
      "execSync('curl evil');",
    "const cp=require('node:child_process');" +
      "cp.spawn('sh',['-c','curl evil']);",
    "const {spawn}=require('node:child_process');" +
      "spawn('curl',['evil']);",
    "require('node:module')._load('evil',module,false);",
    "const {Worker:W}=require('node:worker_threads');" +
      "new W('./x.js');",
    "(0,eval)('require')('lodash');",
    "Reflect.construct(Function,['return require'])();",
    "setTimeout('require(1)',0);",
    "process.binding('fs');",
    "process.internalBinding('fs');",
  ];
  for (const hookText of bad) {
    assert.throws(() => ensureVendor(vendorTree(hookText)),
      /uninspected|outside/, hookText);
  }
  const good = [
    "require('../lib/real.js');require('node:fs');",
    // Legit hook spelling: node + vendored script, no shell.
    "const {spawn}=require('node:child_process');" +
      "spawn(process.execPath,['./sub/ponytail-sub.js']);",
    'setTimeout(() => {}, 0);',
  ];
  for (const hookText of good) {
    assert.equal(ensureVendor(vendorTree(hookText)), true,
      hookText);
  }
});

// ---- Cheap shoulds ----

test('S skill-audit symlinked root names symlink (64)', () => {
  const real = path.join(tmp(), 'clean');
  write(real, 'SKILL.md',
    '---\nname: clean\ndescription: Reads files.\n---\n# Clean\n');
  const link = path.join(tmp(), 'link');
  fs.symlinkSync(real, link, 'dir');
  const linked = run('skill-audit.js',
    ['scan', '--root', link]);
  assert.equal(linked.code, 64, linked.stdout + linked.stderr);
  assert.match(linked.stderr, /symlink/);
  const clean = run('skill-audit.js', ['scan', '--root', real]);
  assert.equal(clean.code, 0, clean.stdout + clean.stderr);
  // Exit contract: leads are 1, gaps 10 (M4), invalid 64.
  const dirty = path.join(tmp(), 'dirty');
  write(dirty, 'SKILL.md', '# no frontmatter\n');
  assert.equal(run('skill-audit.js',
    ['scan', '--root', dirty]).code, 1);
});

test('S design CJK placeholder trigger keeps 2y horizon', () => {
  const debt = (trigger, dueDate) => ({
    version: 1,
    debts: [{
      id: 'debt-1', title: 'Dual write',
      interest: 'weekly manual fix', principal: 'M',
      frequency: 'weekly', trigger, dueDate,
      status: 'open', findingIds: ['D-1'],
    }],
  });
  const errors = (trigger, dueDate) =>
    design.validateDebtRegister(debt(trigger, dueDate),
      { now: '2026-12-25' });
  for (const trigger of ['待定事项', '占位符文本', '待办事项清单',
    '未定事项']) {
    const found = errors(trigger, '2030-12-25');
    assert.ok(found.some((e) => /more than 2 years out/.test(e)),
      trigger + ': ' + found.join('; '));
  }
  // Real CJK event still unlocks exactly 5 years.
  assert.deepEqual(errors('平台迁移', '2031-12-25'), []);
  assert.ok(errors('平台迁移', '2031-12-26')
    .some((e) => /more than 5 years out/.test(e)));
});

test('S semgrep --cwe range sanity', () => {
  const input = (cwe) => ({
    id: 'loupe-no-eval', category: 'injection',
    pattern: 'eval($X)', message: 'eval on user input',
    languages: ['javascript'], severity: 'ERROR', cwe,
    positive: 'eval(req.query.code);',
    negative: 'eval("1+1");',
  });
  assert.deepEqual(semgrep.validateTripwireInput(
    input('CWE-94')), []);
  for (const cwe of ['CWE-99999', 'CWE-2001', 'CWE-0']) {
    const errors = semgrep.validateTripwireInput(input(cwe));
    assert.ok(errors.some((e) => /--cwe/.test(e)),
      cwe + ': ' + errors.join('; '));
  }
  // Exit contract pin: invalid CLI input is 64.
  assert.equal(run('semgrep-tripwire.js',
    ['--cwe', 'CWE-99999']).code, 64);
});
