'use strict';
// Round 41 group B1 regression pins: entry-points and
// boundaries only. M1 evaluated/respelled next,
// decided conditions, and denied-path aliases after a
// fallthrough 401 are review-required; checked mirrors
// stay authenticated. M2 analysis budget: nested
// if/try depth 20, logical chains 1000/5000, and a
// 500-deep ternary chain finish under 2s each, fail
// closed to review-required with a named budget gap,
// and never crash; own-repo inventory under 30s.
// M3 createJiti/jiti-default/importx cross-domain
// exit 1, same-domain exit 0, dynamic exit 10.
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
    path.join(os.tmpdir(), 'loupe-r41b-'));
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
test('M1 evaluated/respelled next forms review', () => {
  const bad = [
    '[next()].length;',
    '({x:next()});',
    'Array.from([next],f=>f());',
    "next['call'](null);",
    'next?.["call"]?.(null);',
    'new Proxy(next,{})();',
    'Object.freeze(next)();',
    'Object.seal(next)();',
    '[next].slice()[0]();',
    '[next].concat()[0]();',
    'new Set([next]).values().next().value();',
    '({["f"]:next}).f();',
    'class A{static{next()}}',
    'Reflect.construct(next,[]);',
    'const fn=next;Reflect.construct(fn,[]);',
    'new Function("next","next()")(next);',
    'eval("next")();',
    'Function.prototype.call.call(next);',
    'await Promise.resolve(next());',
    'JSON.parse("{}")&&next();',
    'if(1===1)next();',
    'if("a"==="a")next();',
    'const ok=req.user;if(!ok)next();',
    'if(typeof req.user==="undefined")next();',
  ];
  for (const body of bad) {
    assert.equal(classify(body), 'review-required', body);
  }
  assert.equal(run('entry-points.js', ['--bogus']).code, 64);
});
test('M1 checked mirrors stay authenticated', () => {
  const real = [
    'if(req.user)next();',
    'req.user&&next();',
    '!req.user||next();',
    'verify();',
    '[verify()].length;',
    '({x:verify()});',
    'Array.from([verify],f=>f());',
    'Array.from([next],f=>{if(req.user)f();});',
    "verify['call'](null);",
    'new Proxy(verify,{})();',
    'Object.freeze(verify)();',
    '[verify].slice()[0]();',
    '[verify].concat()[0]();',
    'new Set([verify]).values().next().value();',
    '({["f"]:verify}).f();',
    'class A{static{verify()}}',
    'class A{static{if(req.user)next()}}',
    'Reflect.construct(verify,[]);',
    'new Function("verify","verify()")(verify);',
    'eval("verify")();',
    'Function.prototype.call.call(verify);',
    'await Promise.resolve(verify());',
    'JSON.parse("{}")&&verify();',
    'JSON.parse("null")&&next();',
    'if(1!==1)next();',
    'if("a"!=="a")next();',
    'if("a"==="b")next();',
    'const ok=req.user;if(ok)next();',
    'const ok=!req.user;if(!ok)next();',
    'if(typeof req.user!=="undefined")next();',
    'if(typeof req.user==="object")next();',
    'if(req.user){[next()].length;}',
    'req.user&&[next()].length;',
  ];
  for (const body of real) {
    assert.equal(classify(body), 'authenticated', body);
  }
  assert.equal(classify('next();'), 'review-required');
});
function timedClassify(body) {
  const started = Date.now();
  const entries = scanFile('src/routes.js', gate(body));
  return { entries, elapsed: Date.now() - started };
}
test('M2 nested if/try depth 20 under 2s fail-closed', () => {
  let nestedIf = 'next();';
  for (let i = 0; i < 20; i += 1) {
    nestedIf = 'if(req.user){' + nestedIf +
      '}else{verify();}';
  }
  let result = timedClassify(nestedIf);
  assert.equal(result.entries[0].classification,
    'review-required');
  assert.ok(result.elapsed < 2000,
    'nested if 20: ' + result.elapsed + 'ms');
  assert.ok(result.entries.gaps.some((gap) =>
    /analysis budget/.test(gap.reason)));
  let nestedTry = 'next();';
  for (let i = 0; i < 20; i += 1) {
    nestedTry = 'try{' + nestedTry + '}catch(e){verify();}';
  }
  result = timedClassify(nestedTry);
  assert.equal(result.entries[0].classification,
    'review-required');
  assert.ok(result.elapsed < 2000,
    'nested try 20: ' + result.elapsed + 'ms');
});
test('M2 long logical/ternary chains under 2s', () => {
  for (const count of [1000, 5000]) {
    const chain = Array(count).fill('a').join('&&') +
      '&&next();';
    const result = timedClassify(chain);
    assert.equal(result.entries[0].classification,
      'review-required', 'a&& x' + count);
    assert.ok(result.elapsed < 2000,
      'a&& x' + count + ': ' + result.elapsed + 'ms');
    assert.ok(result.entries.gaps.some((gap) =>
      /analysis budget/.test(gap.reason)));
  }
  const ternary = Array(500).fill('a?verify():').join('') +
    'next();';
  const result = timedClassify(ternary);
  assert.equal(result.entries[0].classification,
    'review-required');
  assert.ok(result.elapsed < 2000,
    'ternary x500: ' + result.elapsed + 'ms');
  assert.equal(classify('req.user&&a&&b&&next();'),
    'authenticated');
  assert.equal(classify('a?verify():next();'),
    'authenticated');
});
test('M2 own-repo entry scan under 30s', () => {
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
const loaderForms = (specifier) => [
  'const {createJiti}=require("jiti");' +
    'const jiti=createJiti(__filename);' +
    `jiti(${specifier});\n`,
  'import {createJiti} from "jiti";' +
    'const jiti=createJiti(import.meta.url);' +
    `await jiti.import(${specifier});\n`,
  `import jiti from "jiti";jiti(${specifier});\n`,
  'import jiti from "jiti";' +
    'const load=jiti(__filename);' +
    `load(${specifier});\n`,
  `const jiti=require("jiti");jiti(${specifier});\n`,
  `require("jiti").createJiti(__filename)(${specifier});\n`,
  `createJiti(__filename)(${specifier});\n`,
  'const {importx}=require("importx");' +
    `importx(${specifier});\n`,
  'import {importx} from "importx";' +
    `await importx(${specifier},import.meta.url);\n`,
  `import importx from "importx";importx(${specifier});\n`,
  `require("importx").importx(${specifier});\n`,
  'import * as jitiModule from "jiti";' +
    `jitiModule.createJiti(__filename)(${specifier});\n`,
  'import * as x from "importx";' +
    `x.importx(${specifier});\n`,
  'const make=require("jiti").createJiti;' +
    'const load=make(__filename);' +
    `load(${specifier});\n`,
];
test('M3 createJiti/importx/jiti cross exit 1', () => {
  for (const source of loaderForms(
      '"../infrastructure/db.js"')) {
    const report = checkBoundaries(boundaryRepo(source),
      { now: new Date() });
    assert.equal(report.exitCode, 1, source);
    assert.ok(report.findings.length >= 1, source);
  }
  assert.equal(run('boundaries.js', ['--bogus']).code, 64);
});
test('M3 createJiti/importx/jiti same/dynamic', () => {
  for (const source of loaderForms('"./helper.js"')) {
    const report = checkBoundaries(boundaryRepo(source),
      { now: new Date() });
    assert.equal(report.exitCode, 0, source);
    assert.equal(report.findings.length, 0, source);
  }
  for (const source of loaderForms('name')) {
    const report = checkBoundaries(boundaryRepo(source),
      { now: new Date() });
    assert.equal(report.exitCode, 10, source);
  }
});
