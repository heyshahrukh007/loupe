'use strict';
// Round 42 group B1 regression pins: entry-points and
// boundaries only. M1 literal/template/regex/object/
// array expression statements and other effect-free
// statements beside next() are review-required, as
// are M2 assignment-expression calls, M3 class-method
// invocations, M4 computed/optional auth-alias denied
// paths, M5 Proxy apply-trap/revocable forwarding,
// M6 copying-array container reads, and M7
// Function/eval aliases; checked mirrors stay
// authenticated. M8 tsx tsImport cross-domain exit 1,
// same-domain exit 0, dynamic exit 10. Quality M2:
// plain Next/SvelteKit file-route GET reads are out
// of scope (the export declaration keyword is not a
// data export) while /export and exportData stay
// sensitive. Budget: nested-paren-2000 and
// concat-5000 fail closed with a named budget gap.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const ROOT = path.join(__dirname, '..');
const { scanFile, inventoryEntryPoints } =
  require('../scripts/entry-points');
const { checkBoundaries } = require('../scripts/boundaries');
const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(
    path.join(os.tmpdir(), 'loupe-r42b-'));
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
  return { code: result.status,
    stdout: result.stdout || '',
    stderr: result.stderr || '' };
}
const ROUTE = "app.post('/transfer', requireAuth, handler);";
const gate = (body) =>
  'const requireAuth=(req,res,next)=>{if(!req.user){' +
  'res.status(401).send();}' + body + '};' + ROUTE;
function classify(body) {
  return scanFile('src/routes.js', gate(body))[0]
    .classification;
}
test('M1 effect-free statements beside next review', () => {
  const bad = [
    '"hello";next();',
    '`hello`;next();',
    '`${1}`;next();',
    '`${1}${2}${3}${4}${5}`;next();',
    'tag`hello`;next();',
    '/re/;next();',
    '({});next();',
    '[];next();',
    '123;next();',
    'true;next();',
    'null;next();',
    'void 0;next();',
    '!0;next();',
    '-1;next();',
    'typeof x;next();',
    'x;next();',
    'x.y;next();',
    'x?.y;next();',
    'a+b;next();',
    'a===b;next();',
    '`${x}`;next();',
    '[1,2];next();',
    '({a:1});next();',
    'verify;next();',
    'req.user;next();',
    'class A{};next();',
    'const x=1;next();',
  ];
  for (const body of bad) {
    assert.equal(classify(body), 'review-required', body);
  }
});
test('M1 checked mirrors stay authenticated', () => {
  const real = [
    'if(req.user)next();',
    'verify();next();',
    '"hello";if(req.user)next();',
    '`hi`;verify();next();',
    '({});if(req.user)next();',
    '({a:verify()});next();',
    '[verify()];next();',
    '`${verify()}`;next();',
    'x++;next();',
    'delete x.y;next();',
    'new Foo();next();',
    'x=verify();next();',
    'let x=verify();next();',
  ];
  for (const body of real) {
    assert.equal(classify(body), 'authenticated', body);
  }
});
test('M2 assignment-expression calls review', () => {
  for (const body of [
    '(x=next)();',
    'let x;(x=next)();',
    '[x=next][0]();',
    'x=next;x();',
    '(o.f=next)();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  assert.equal(classify('(x=verify)();'), 'authenticated');
  assert.equal(classify('[x=verify][0]();'),
    'authenticated');
});
test('M3 class-method invocations review', () => {
  for (const body of [
    'class A{m(){next()}} new A().m();',
    'class A{static m(){next()}} A.m();',
    'class A{get m(){return next}} new A().m();',
    'class A{m=()=>next()} new A().m();',
    'const A=class{m(){next()}};new A().m();',
    'class A{m(){next()}} const a=new A();a.m();',
    'new (class{m(){next()}})().m();',
    '(class{static m(){next()}}).m();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    'class A{m(){verify()}} new A().m();',
    'class A{static m(){verify()}} A.m();',
    'class A{m(){if(req.user)next()}} new A().m();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});
test('M4 computed/optional auth-alias denied review', () => {
  for (const body of [
    'if(!req["user"])next();',
    "if(!req['user'])next();",
    'const u=req["user"];if(!u)next();',
    'const u=req?.user;if(!u)next();',
    'const u=req?.["user"];if(!u)next();',
    'const {user:u}=req;if(!u)next();',
    'if(!req?.user)next();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    'if(req["user"])next();',
    'const u=req["user"];if(u)next();',
    'const u=req?.user;if(u)next();',
    'const {user:u}=req;if(u)next();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});
test('M5 Proxy apply-trap/revocable review', () => {
  for (const body of [
    'new Proxy(next,{apply(t){return t()}})();',
    'new Proxy(next,{apply:(t)=>t()})();',
    'const r=Proxy.revocable(next,{});r.proxy();',
    'Proxy.revocable(next,{}).proxy();',
    'const {proxy:p}=Proxy.revocable(next,{});p();',
    'new Proxy(next,{})();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    'new Proxy(verify,{apply(t){return t()}})();',
    'const r=Proxy.revocable(verify,{});r.proxy();',
    'Proxy.revocable(verify,{}).proxy();',
    'new Proxy(verify,{})();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});
test('M6 copying-array containers review', () => {
  for (const body of [
    '[next].toReversed()[0]();',
    '[next].toSorted()[0]();',
    '[next].with(0,next)[0]();',
    '[next].toSpliced(0)[0]();',
    '[next].toSpliced(0,0)[0]();',
    '[next].reverse()[0]();',
    '[next].sort()[0]();',
    '[verify].fill(next)[0]();',
    '[next].toReversed().at(0)();',
    '[verify,next].toReversed()[0]();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    '[verify].toReversed()[0]();',
    '[verify].toSorted()[0]();',
    '[verify].with(0,verify)[0]();',
    '[verify].toSpliced(0)[0]();',
    '[next,verify].toReversed()[0]();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});
test('M7 Function/eval aliases review', () => {
  for (const body of [
    'const F=Function;F("next()")();',
    'const E=eval;E("next()");',
    'globalThis.Function("next()")();',
    'globalThis["Function"]("next()")();',
    'const {Function:F}=globalThis;F("next()")();',
    'const {eval:E}=globalThis;E("next()");',
    'window.eval("next()");',
    'Function("next()")();',
    'eval("next()");',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    'const F=Function;F("verify()")();',
    'const E=eval;E("verify()");',
    'globalThis.Function("verify()")();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
  assert.equal(run('entry-points.js', ['--bogus']).code, 64);
});
test('quality M2 plain file-route GET reads out of scope',
  () => {
    const plain = [
      ['src/app/api/catalog/route.ts',
        'export async function GET(){' +
        'return Response.json([])}'],
      ['src/routes/api/ping/+server.js',
        "export function GET(){return new Response('ok')}"],
      ['src/app/api/health/route.ts',
        'export const GET=async()=>Response.json({ok:true})'],
      ['src/app/api/todos/route.ts',
        'export async function GET(){' +
        'return Response.json(todos)}'],
      ['src/routes.js', "app.get('/health',handler);"],
      ['src/routes.js', "app.get('/catalog',handler);"],
    ];
    for (const [file, source] of plain) {
      assert.deepEqual(scanFile(file, source), [], source);
    }
    const sensitive = [
      ['src/app/api/export/route.ts',
        'export async function GET(){' +
        'return Response.json([])}'],
      ['src/routes/api/export/+server.js',
        "export function GET(){return new Response('x')}"],
      ['src/app/api/catalog/route.ts',
        'export const GET=exportData;'],
      ['src/routes.js', "app.get('/export',handler);"],
      ['src/routes.js', "app.get('/catalog',exportData);"],
      ['src/app/api/balance/route.ts',
        'export async function GET(){' +
        'return Response.json([])}'],
    ];
    for (const [file, source] of sensitive) {
      const entries = scanFile(file, source);
      assert.equal(entries.length, 1, source);
      assert.equal(entries[0].sensitiveRead, true, source);
      assert.equal(entries[0].classification,
        'review-required', source);
    }
  });
test('budget paren/concat fail closed with named gap',
  () => {
    const forms = [
      '('.repeat(2000) + 'next()' + ')'.repeat(2000) + ';',
      '('.repeat(2000) + 'verify()' + ')'.repeat(2000) +
        ';next();',
      Array(5000).fill('x').join('+') + ';next();',
      Array(5000).fill("'x'").join('+') + ';next();',
    ];
    for (const body of forms) {
      const started = Date.now();
      const entries = scanFile('src/routes.js', gate(body));
      const elapsed = Date.now() - started;
      assert.equal(entries[0].classification,
        'review-required', body.slice(0, 40));
      assert.ok(elapsed < 2000,
        body.slice(0, 40) + ': ' + elapsed + 'ms');
      assert.ok(entries.gaps.some((gap) =>
        /analysis budget/.test(gap.reason)),
        body.slice(0, 40));
    }
  });
test('own-repo entry scan under 30s', () => {
  const started = Date.now();
  const report = inventoryEntryPoints(ROOT);
  const elapsed = Date.now() - started;
  assert.ok(report.filesInspected > 0);
  assert.ok(elapsed < 30000, 'own repo: ' + elapsed + 'ms');
});
function boundaryRepo(source) {
  const root = tmp();
  write(root, 'src/domain/order.js', source);
  write(root, 'src/domain/helper.js',
    'export const h = 1;\n');
  write(root, 'src/infrastructure/db.js',
    'export const db = 1;\n');
  write(root, '.loupe/boundaries.json', JSON.stringify({
    version: 1,
    rules: [{ id: 'domain-no-infra',
      from: 'src/domain/**',
      to: 'src/infrastructure/**' }],
  }));
  return root;
}
const tsxForms = (specifier) => [
  "import {tsImport} from 'tsx/esm/api';" +
    `await tsImport(${specifier}, import.meta.url);\n`,
  "const {tsImport}=require('tsx/cjs/api');" +
    `tsImport(${specifier}, __filename);\n`,
  "import {tsImport as load} from 'tsx/esm/api';" +
    `await load(${specifier}, import.meta.url);\n`,
  "const {tsImport: load}=require('tsx/cjs/api');" +
    `load(${specifier}, __filename);\n`,
  "import * as tsx from 'tsx/esm/api';" +
    `await tsx.tsImport(${specifier}, import.meta.url);\n`,
  "const tsx=require('tsx/cjs/api');" +
    `tsx.tsImport(${specifier}, __filename);\n`,
  `require('tsx/cjs/api').tsImport(${specifier},` +
    ' __filename);\n',
  "const load=require('tsx/cjs/api').tsImport;" +
    `load(${specifier}, __filename);\n`,
  "import api from 'tsx/esm/api';" +
    `await api.tsImport(${specifier}, import.meta.url);\n`,
  "const {tsImport}=require('tsx/cjs/api');" +
    `const load=tsImport;load(${specifier}, __filename);\n`,
];
test('M8 tsx tsImport cross-domain exit 1', () => {
  for (const source of tsxForms(
      '"../infrastructure/db.js"')) {
    const report = checkBoundaries(boundaryRepo(source),
      { now: new Date() });
    assert.equal(report.exitCode, 1, source);
    assert.ok(report.findings.length >= 1, source);
  }
  assert.equal(run('boundaries.js', ['--bogus']).code, 64);
});
test('M8 tsx tsImport same-domain 0 dynamic 10', () => {
  for (const source of tsxForms('"./helper.js"')) {
    const report = checkBoundaries(boundaryRepo(source),
      { now: new Date() });
    assert.equal(report.exitCode, 0, source);
    assert.equal(report.findings.length, 0, source);
  }
  for (const source of tsxForms('name')) {
    const report = checkBoundaries(boundaryRepo(source),
      { now: new Date() });
    assert.equal(report.exitCode, 10, source);
  }
});
