'use strict';
// Round 43 group B1 regression pins: entry-points and
// boundaries only. M1 assignment/destructuring/selection
// next calls, M2 class inheritance/private/prototype,
// M3 denied-path aliases, M4 copying containers, M5
// indirect eval/Function/vm, M6 budget caps on long
// literals/member chains, M7 effect-free in/instanceof
// are review-required; checked mirrors stay
// authenticated. M8 loader .bind/container forms cross
// domains (exit 1, same-domain 0), M9 dynamic specifier
// through require aliases is a named gap (exit 10).
// Shoulds: /search sensitive in Express/Next/SvelteKit,
// Next GET text/csv and export-list handlers inventory,
// loader gap wording names the loader, and
// (verify(), next)() is a checked mirror.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const ROOT = path.join(__dirname, '..');
const { scanFile } = require('../scripts/entry-points');
const { checkBoundaries } = require('../scripts/boundaries');
const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
const ROUTE = "app.post('/transfer', requireAuth, handler);";
const gate = (body) =>
  'const requireAuth=(req,res,next)=>{if(!req.user){' +
  'res.status(401).send();}' + body + '};' + ROUTE;
const classify = (body) =>
  scanFile('src/routes.js', gate(body))[0].classification;

test('M1 assignment/destructuring/selection next calls', () => {
  for (const body of [
    '(x??=next)();', '(x||=next)();', '(x&&=next)();',
    'let x;[x]=[next];x();',
    'let x;({x}={x:next});x();',
    'let a,b;[a,b]=[next,verify];a();',
    '(a?next:verify)();', '(a||next)();',
    '(a&&next)();', '(a??next)();',
    'x??=next;x();',
    'const n=a?next:verify;n();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    'else next();', 'if(req.user)next();',
    '(req.user?next:verify)();',
    'verify();next();', '(verify(),next)();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
  assert.equal(classify('(res.status(401).send(),next)();'),
    'review-required');
  assert.equal(classify('(next(),verify)();'),
    'review-required');
});

test('M2 class inheritance/private/prototype', () => {
  for (const body of [
    'class A{m(){next();}}class B extends A{}new B().m();',
    'class A{#m(){next();}go(){this.#m();}}new A().go();',
    'class A{}A.prototype.m=()=>next();new A().m();',
    'class A{static m(){next();}}class B extends A{}B.m();',
    'class A{}Object.assign(A.prototype,{m:()=>next()});' +
      'new A().m();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    'class A{m(){verify();}}class B extends A{}new B().m();',
    'class A{#m(){verify();}go(){this.#m();}}new A().go();',
    'class A{m(){next();}}class B extends A{m(){verify();}}' +
      'new B().m();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});

test('M3 denied-path aliases', () => {
  for (const body of [
    'if(!req.user?.id)next();',
    'if(!req["us"+"er"])next();',
    'const u=Reflect.get(req,"user");if(!u)next();',
    'if(!req.session?.user?.id)next();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  assert.equal(classify('if(req.user?.id)next();'),
    'authenticated');
});

test('M4 copying containers', () => {
  for (const body of [
    '[[next]].flat()[0]();',
    '[next].filter(()=>true)[0]();',
    '[next].map(x=>x)[0]();',
    '[next].splice(0)[0]();',
    '[verify,next].splice(1)[0]();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    '[verify].filter(()=>true)[0]();',
    '[verify].map(x=>x)[0]();',
    '[[verify]].flat()[0]();',
    '[next].filter(()=>false)[0]();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});

test('M5 indirect eval/Function/vm', () => {
  for (const body of [
    '(0,eval)("next()");', 'eval?.("next()");',
    'Function?.("next()")();',
    'Reflect.construct(Function,["next()"])();',
    'Function.call(null,"next()")();',
    'eval.call(null,"next()");',
    '(()=>{}).constructor("next()")();',
    'next.constructor("next()")();',
    '(async()=>{}).constructor("next()")();',
    '(function*(){}).constructor("next()")();',
    'require("vm").runInThisContext("next()");',
    'const vm=require("vm");vm.runInThisContext("next()");',
    'Reflect.apply(eval,null,["next()"]);',
    'eval.apply(null,["next()"]);',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    'eval("verify()");', 'Function("verify()")();',
    '({}).constructor("next()")();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});

test('M6 budget caps long literals and member chains', () => {
  const forms = [
    "'" + 'a'.repeat(10000) + "';next();",
    "'" + 'a'.repeat(50000) + "';next();",
    '`' + 'a'.repeat(50000) + '`;next();',
    '/' + 'a'.repeat(10000) + '/;next();',
    'x' + '.y'.repeat(5000) + ';next();',
  ];
  for (const body of forms) {
    const started = Date.now();
    const entries = scanFile('src/routes.js', gate(body));
    const elapsed = Date.now() - started;
    assert.equal(entries[0].classification,
      'review-required', body.slice(0, 30));
    assert.ok(elapsed < 2000,
      body.slice(0, 30) + ': ' + elapsed + 'ms');
    assert.ok(entries.gaps.some((gap) =>
      /analysis budget/.test(gap.reason)),
      body.slice(0, 30));
  }
});

test('M7 effect-free in/instanceof beside next', () => {
  assert.equal(classify('"x" in y;next();'),
    'review-required');
  assert.equal(classify('x instanceof y;next();'),
    'review-required');
  assert.equal(classify('verify() in y;next();'),
    'authenticated');
});

test('shoulds: search, csv, export-list handlers', () => {
  assert.equal(
    scanFile('src/routes.js', "app.get('/search',handler);")
      .length, 1);
  assert.equal(scanFile('app/api/search/route.ts',
    'export async function GET(){return Response.json([])}')
    .length, 1);
  assert.equal(scanFile('src/routes/api/search/+server.js',
    'export function GET(){return new Response("x")}')
    .length, 1);
  const csv = scanFile('app/api/catalog/route.ts',
    'export async function GET(){return new Response(x,' +
    "{headers:{'Content-Type':'text/csv'}})}");
  assert.equal(csv.length, 1);
  assert.equal(csv[0].sensitiveRead, true);
  assert.equal(csv[0].classification, 'review-required');
  assert.equal(scanFile('app/api/transfer/route.ts',
    'async function handler(req){} export {handler as GET};')
    .length, 1);
  assert.equal(scanFile('app/api/transfer/route.ts',
    'const GET=handler;export {GET};').length, 1);
  assert.equal(scanFile('app/api/catalog/route.ts',
    "export {GET} from './handler';").length, 1);
  assert.equal(scanFile('app/api/catalog/route.ts',
    'async function GET(){return Response.json([])}' +
    ' export {GET};').length, 0,
    'plain defined catalog read stays out of scope');
  assert.equal(scanFile('app/api/transfer/route.ts',
    'async function handler(req){await requireAuth(req);}' +
    ' export {handler as GET};')[0].classification,
    'authenticated');
});

function boundaryRepo(source) {
  const root = fs.mkdtempSync(
    path.join(os.tmpdir(), 'loupe-r43b-'));
  tempDirs.push(root);
  fs.mkdirSync(path.join(root, 'src/domain'),
    { recursive: true });
  fs.mkdirSync(path.join(root, 'src/infrastructure'),
    { recursive: true });
  fs.mkdirSync(path.join(root, '.loupe'),
    { recursive: true });
  fs.writeFileSync(path.join(root, 'src/domain/order.js'),
    source);
  fs.writeFileSync(path.join(root, 'src/domain/helper.js'),
    'export const h = 1;\n');
  fs.writeFileSync(
    path.join(root, 'src/infrastructure/db.js'),
    'export const db = 1;\n');
  fs.writeFileSync(path.join(root, '.loupe/boundaries.json'),
    JSON.stringify({ version: 1, rules: [{
      id: 'domain-no-infra', from: 'src/domain/**',
      to: 'src/infrastructure/**' }] }));
  return root;
}
const CROSS = '"../infrastructure/db.js"';
const SAME = '"./helper.js"';
const loaderForms = (specifier) => [
  `require.bind(null,${specifier})();`,
  `import jiti from 'jiti';jiti.bind(null,${specifier})();`,
  `import {importx} from 'importx';` +
    `importx.bind(null,${specifier},import.meta.url)();`,
  'const {createRequire}=require("node:module");' +
    `const r=createRequire(__filename);r.bind(null,${specifier})();`,
  `import {tsImport} from 'tsx/esm/api';` +
    `tsImport.bind(null,${specifier},import.meta.url)();`,
  `[require][0](${specifier});`,
  `const o={r:require};o.r(${specifier});`,
  `const load=require.bind(null,${specifier});load();`,
];

test('M8 loader bind/container cross-domain exit 1', () => {
  for (const source of loaderForms(CROSS)) {
    const report = checkBoundaries(
      boundaryRepo(source + '\n'), { now: new Date() });
    assert.equal(report.exitCode, 1, source);
    assert.ok(report.findings.length >= 1, source);
  }
});

test('M8 loader bind/container same-domain exit 0', () => {
  for (const source of loaderForms(SAME)) {
    const report = checkBoundaries(
      boundaryRepo(source + '\n'), { now: new Date() });
    assert.equal(report.exitCode, 0, source);
    assert.equal(report.findings.length, 0, source);
  }
});

test('M9 dynamic specifier via require aliases exit 10', () => {
  for (const source of [
    'const {createRequire}=require("node:module");' +
      'const r=createRequire(__filename);r(name);',
    'const r=require;r(name);',
    'require.call(null,name);',
    'require.apply(null,[name]);',
    'Reflect.apply(require,null,[name]);',
    'require.bind(null,name)();',
    '[require][0](name);',
  ]) {
    const report = checkBoundaries(
      boundaryRepo(source + '\n'), { now: new Date() });
    assert.equal(report.exitCode, 10, source);
    assert.ok(report.gaps.some((gap) =>
      /non-literal require specifier/.test(gap.reason)),
      source + ' ' + JSON.stringify(report.gaps));
  }
});

test('should: loader gap wording names the loader', () => {
  for (const [source, label] of [
    ["import {importx} from 'importx';" +
      'importx(name,import.meta.url);', 'importx'],
    ["import {tsImport} from 'tsx/esm/api';" +
      'tsImport(name,import.meta.url);', 'tsImport'],
    ["import jiti from 'jiti';jiti(name);", 'jiti'],
  ]) {
    const report = checkBoundaries(
      boundaryRepo(source + '\n'), { now: new Date() });
    assert.equal(report.exitCode, 10, source);
    assert.ok(report.gaps.some((gap) =>
      gap.reason.includes('non-literal ' + label +
        ' specifier')), source + ' ' +
      JSON.stringify(report.gaps));
    assert.ok(!report.gaps.some((gap) =>
      /test-mock/.test(gap.reason)), source);
  }
});
