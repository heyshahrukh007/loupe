'use strict';
// Round 34 group B regression pins: entry-points only.
// M1 JS 401 fallthrough (deferred next, comma unbraced
// if/else, && comma, do-while(false), labelled break,
// switch fallthrough into default next, next.apply /
// next(...[])), M2 JS binding laundering (array/object/
// Map/Set/WeakMap/generator/eval/Proxy-apply/logical
// assignment), M3 Python laundering (dict reads,
// itemgetter/attrgetter, __dict__/vars, property, exec,
// type(), getattr variable key, next(iter(values)),
// reduce lambda) and gate-body discards (early return,
// abort if False, try/finally return, while abort+break).
// Every bad case is paired with a legit control: return /
// else / throw / ternary gates, require()-wrapped values,
// imported Python gates and abort/assert/return-response
// gate bodies stay authenticated. Exit contract 0/1/10/64.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const { scanFile } = require('../scripts/entry-points');

const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r34b-'));
  tempDirs.push(dir);
  return dir;
}
function run(args) {
  const result = spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', 'entry-points.js'), ...args],
    { encoding: 'utf8', cwd: ROOT, timeout: 30000 });
  return { code: result.status, stdout: result.stdout || '',
    stderr: result.stderr || '' };
}
const classificationOf = (source) =>
  scanFile('src/routes.js', source)[0].classification;
const pyClassificationOf = (source) =>
  scanFile('app.py', source)[0].classification;

// ---- M1: JS 401 fallthrough ----

test('M1 deferred/comma/do/label/switch/apply fallthrough', () => {
  const route = "app.post('/transfer', requireAuth, handler);";
  const gate = (body) =>
    'const requireAuth=(req,res,next)=>{' + body + '};' + route;
  const send = 'res.status(401).send();';
  const bad = [
    gate('if(!req.user){' + send + '}setTimeout(()=>next(),0);'),
    gate('if(!req.user){' + send + '}setTimeout(next,0);'),
    gate('if(!req.user){' + send + '}process.nextTick(()=>next());'),
    gate('if(!req.user){' + send + '}process.nextTick(next);'),
    gate('if(!req.user){' + send + '}queueMicrotask(()=>next());'),
    gate('if(!req.user){' + send + '}queueMicrotask(next);'),
    gate('if(!req.user){' + send +
      '}Promise.resolve().then(()=>next());'),
    gate('if(!req.user){' + send +
      '}Promise.resolve().then(next);'),
    gate('if(!req.user){' + send + 'setTimeout(()=>next(),0);}'),
    gate('if(!req.user){' + send + 'process.nextTick(next);}'),
    gate('if(!req.user){' + send + 'queueMicrotask(next);}'),
    gate('if(!req.user){' + send +
      'Promise.resolve().then(next);}'),
    gate('if(!req.user) res.status(401).send(),next();' +
      ' else next();'),
    gate('if(!req.user)(res.status(401).send(),next());' +
      'else next();'),
    gate('!req.user&&(res.status(401).send(),next());'),
    gate('if(!req.user){do{' + send + '}while(false);next();}'),
    gate('do{if(!req.user){' + send + '}}while(false);next();'),
    gate('if(!req.user){out:{' + send + 'break out;}next();}'),
    gate('out:if(!req.user){' + send + 'break out;}next();'),
    gate('out:{if(!req.user){' + send + 'break out;}next();}'),
    gate('switch(req.user){case undefined:' + send +
      'default:next();}'),
    gate('switch(req.user){case undefined:' + send +
      'default:next();break;}'),
    gate('if(!req.user){' + send + '}next.apply(null,[]);'),
    gate('if(!req.user){' + send + '}next.call(null);'),
    gate('if(!req.user){' + send + '}next(...[]);'),
  ];
  for (const source of bad) {
    assert.equal(classificationOf(source), 'review-required',
      source);
  }
  const real = [
    gate('if(!req.user){return ' + send + '}next();'),
    gate('if(!req.user){' + send + '}else{next();}'),
    gate('if(!req.user){throw new Error();}next();'),
    gate('req.user?next():res.status(401).send();'),
    gate('if(!req.user){' + send +
      '}else{setTimeout(()=>next(),0);}'),
    gate('if(!req.user){return ' + send +
      '}setTimeout(()=>next(),0);'),
    gate('req.user?setTimeout(()=>next(),0)' +
      ':res.status(401).send();'),
    gate('switch(req.user){case undefined:' + send +
      'break;default:next();}'),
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
    '[noop].at(0)',
    '[noop].pop()',
    'Object.assign({}, {requireAuth:noop}).requireAuth',
    'Object.assign({requireAuth:noop}).requireAuth',
    'Object.values({requireAuth:noop})[0]',
    "Reflect.get({requireAuth:noop},'requireAuth')",
    '({...{requireAuth:noop}}).requireAuth',
    'Array.from([noop])[0]',
    '[...[noop]][0]',
    'new Set([noop]).values().next().value',
    '[...new Set([noop])][0]',
    '(function*(){yield noop;})().next().value',
    '(()=>{function* g(){yield noop;}' +
      'return g().next().value;})()',
    '(()=>{const wm=new WeakMap();const k={};' +
      'wm.set(k,noop);return wm.get(k);})()',
    "(()=>{const k='requireAuth';" +
      'return new Map([[k,noop]]).get(k);})()',
    "(()=>{const k='x';const m=new Map();" +
      'm.set(k,noop);return m.get(k);})()',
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
    [noop + "const requireAuth=(0,eval)('noop');" + route,
     "const real=require('./a');" +
      "const requireAuth=(0,eval)('real');" + route],
    [noop + "const requireAuth=globalThis.eval('noop');" + route,
     "const real=require('./a');" +
      "const requireAuth=globalThis.eval('real');" + route],
    [noop + 'const auth={...{requireAuth:noop}};' + member,
     "const auth={...{requireAuth:require('./a')}};" + member],
    [noop + 'const auth=Object.assign({},{requireAuth:noop});' +
      member,
     "const auth=Object.assign({},{requireAuth:require('./a')});" +
      member],
    [noop + 'const wm=new WeakMap();const k={};' +
      'wm.set(k,noop);const requireAuth=wm.get(k);' + route,
     'const wm=new WeakMap();const k={};' +
      "wm.set(k,require('./a'));" +
      'const requireAuth=wm.get(k);' + route],
    [noop + "const k='requireAuth';" +
      'const m=new Map([[k,noop]]);' +
      'const requireAuth=m.get(k);' + route,
     "const k='requireAuth';" +
      "const m=new Map([[k,require('./a')]]);" +
      'const requireAuth=m.get(k);' + route],
    [noop + 'function* g(){yield noop;}' +
      'const requireAuth=g().next().value;' + route,
     "function* g(){yield require('./a');}" +
      'const requireAuth=g().next().value;' + route],
    ["const requireAuth=new Proxy(require('./a')," +
      '{apply:()=>{}});' + route,
     "const requireAuth=new Proxy(require('./a'),{});" + route],
    ["const requireAuth=new Proxy(require('./a')," +
      '{apply:(t,thisArg,args)=>args[2]()});' + route,
     "const requireAuth=new Proxy(require('./a')," +
      '{apply:(t,thisArg,args)=>' +
      'Reflect.apply(t,thisArg,args)});' + route],
    ["const requireAuth=new Proxy(require('./a')," +
      '{apply(){}});' + route,
     "const auth={requireAuth:require('./a')};" + member],
    [noop + 'const auth={};auth.requireAuth??=noop;' + member,
     "const auth={};auth.requireAuth??=require('./a');" + member],
    [noop + "const auth={requireAuth:require('./a')};" +
      'auth.requireAuth&&=noop;' + member,
     "const auth={requireAuth:require('./a')};" +
      "auth.requireAuth&&=require('./b');" + member],
    [noop + 'const auth={};auth.requireAuth||=noop;' + member,
     noop + "const auth={requireAuth:require('./a')};" +
      'auth.requireAuth??=noop;' + member],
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
    noopDef + "d={'x':noop}\nlogin_required=list(d.values())[0]\n" +
      routePy + deco,
    noopDef + "login_required=list({'x':noop}.values())[0]\n" +
      routePy + deco,
    noopDef + "d={'x':noop}\nlogin_required=d.pop('x')\n" +
      routePy + deco,
    noopDef + "d={}\nlogin_required=d.setdefault('x',noop)\n" +
      routePy + deco,
    'from operator import itemgetter\n' + noopDef +
      "login_required=itemgetter('x')({'x':noop})\n" +
      routePy + deco,
    'import operator\n' + noopDef +
      'login_required=operator.itemgetter(0)([noop])\n' +
      routePy + deco,
    'from operator import attrgetter\n' + noopDef +
      'class A:\n    login_required=staticmethod(noop)\n' +
      "login_required=attrgetter('login_required')(A)\n" +
      routePy + deco,
    noopDef + 'class A:\n    login_required=staticmethod(noop)\n' +
      "login_required=A.__dict__['login_required'].__func__\n" +
      routePy + deco,
    noopDef + 'class A:\n    login_required=staticmethod(noop)\n' +
      "login_required=vars(A)['login_required']\n" +
      routePy + deco,
    noopDef + 'class A:\n    login_required=staticmethod(noop)\n' +
      "login_required=vars(A)['login_required'].__func__\n" +
      routePy + deco,
    noopDef +
      'class A:\n    login_required=property(lambda self: noop)\n' +
      'login_required=A().login_required\n' + routePy + deco,
    noopDef + 'class A:\n    @property\n' +
      '    def login_required(self):\n        return noop\n' +
      'login_required=A().login_required\n' + routePy + deco,
    noopDef + "exec('login_required=noop')\n" + routePy + deco,
    "exec('login_required=lambda f: f')\n" + routePy + deco,
    noopDef +
      "A=type('A',(),{'login_required':staticmethod(noop)})\n" +
      'login_required=A.login_required\n' + routePy + deco,
    noopDef +
      "A=type('A',(),{'login_required':staticmethod(noop)})\n" +
      routePy + '@A.login_required\ndef transfer():\n    pay()\n',
    noopDef + 'class A:\n    login_required=staticmethod(noop)\n' +
      "k='login_required'\nlogin_required=getattr(A,k)\n" +
      routePy + deco,
    noopDef + "d={'x':noop}\n" +
      'login_required=next(iter(d.values()))\n' + routePy + deco,
    'from functools import reduce\n' + noopDef +
      'login_required=reduce(lambda a,b:b,[noop])\n' +
      routePy + deco,
    'import functools\n' + noopDef +
      'login_required=functools.reduce(lambda a,b: b, ' +
      '[None, noop])\n' + routePy + deco,
    wrap('        return f(*a,**k)\n' +
      "        if not session.get('user'):\n" +
      '            abort(401)\n'),
    wrap('        abort(401) if False else None\n' +
      '        return f(*a,**k)\n'),
    wrap('        try:\n' +
      "            if not session.get('user'):\n" +
      '                abort(401)\n' +
      '        finally:\n            return f(*a,**k)\n'),
    wrap("        while not session.get('user'):\n" +
      '            abort(401)\n            break\n' +
      '        return f(*a,**k)\n'),
    wrap("        while not session.get('user'):\n" +
      '            break\n            abort(401)\n' +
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
    wrap("        abort(401) if not session.get('user') " +
      'else None\n        return f(*a,**k)\n'),
    wrap('        try:\n' +
      "            if not session.get('user'):\n" +
      '                abort(401)\n' +
      '        finally:\n            pass\n' +
      '        return f(*a,**k)\n'),
    wrap("        while not session.get('user'):\n" +
      '            abort(401)\n        return f(*a,**k)\n'),
    'from auth import login_required as real\n' +
      "d={'x':real}\nlogin_required=list(d.values())[0]\n" +
      routePy + deco,
    'from auth import login_required as real\n' +
      "d={'x':real}\nlogin_required=d.pop('x')\n" +
      routePy + deco,
    'from auth import login_required as real\n' +
      "d={}\nlogin_required=d.setdefault('x',real)\n" +
      routePy + deco,
    'from operator import itemgetter\n' +
      'from auth import login_required as real\n' +
      "login_required=itemgetter('x')({'x':real})\n" +
      routePy + deco,
    'from auth import login_required as real\n' +
      'class A:\n    login_required=staticmethod(real)\n' +
      "k='login_required'\nlogin_required=getattr(A,k)\n" +
      routePy + deco,
    'from auth import login_required as real\n' +
      "d={'x':real}\nlogin_required=next(iter(d.values()))\n" +
      routePy + deco,
    'from functools import reduce\n' +
      'from auth import login_required as real\n' +
      'login_required=reduce(lambda a,b:b,[real])\n' +
      routePy + deco,
    'from auth import login_required as real\n' +
      "exec('login_required=real')\n" + routePy + deco,
  ];
  for (const source of real) {
    assert.equal(pyClassificationOf(source), 'authenticated',
      source);
  }
});

// ---- Exit contract ----

test('exit codes 0 clean / 1 review / 10 incomplete / 64 usage', () => {
  const clean = tmp();
  fs.mkdirSync(path.join(clean, 'src'), { recursive: true });
  fs.writeFileSync(path.join(clean, 'src', 'routes.js'),
    "app.post('/transfer', requireAuth, handler);\n");
  assert.equal(run(['--root', clean]).code, 0);

  const review = tmp();
  fs.mkdirSync(path.join(review, 'src'), { recursive: true });
  fs.writeFileSync(path.join(review, 'src', 'routes.js'),
    'const noop=(r,s,n)=>n();' +
    'const requireAuth=[noop].at(0);' +
    "app.post('/transfer', requireAuth, handler);\n");
  assert.equal(run(['--root', review]).code, 1);

  assert.equal(run(['--root', tmp()]).code, 10);
  assert.equal(run(['--root', '/nonexistent-xyz-r34b']).code, 64);
  assert.equal(run(['--bogus']).code, 64);
});
