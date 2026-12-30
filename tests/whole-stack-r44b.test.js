'use strict';
// Round 44 group B1 regression pins. Entry-points:
// member/default/nested/rest assignment (E1), class
// constructor/prototype definition (E2), denied-path
// presence probes (E3), copying/search containers
// (E4), indirect code execution (E5), effect-free
// predicates selecting next (E6), and budget fail-open
// on long array/object literals (E7) are
// review-required; checked mirrors stay authenticated.
// Boundaries (B1): logical-assignment aliases, identity
// IIFE, find/flatMap container reads, and AMD define
// bind/container forms cross domains (exit 1,
// same-domain 0); dynamic forms are named gaps
// (exit 10). PR-ledger (P1): submodule-internal
// ignored/assume-unchanged/skip-worktree content is a
// convergence gap like superproject hidden/ignored
// content. Shoulds: Next GET download content-type
// variants inventory sensitive; indirect exported
// handlers on a transfer route inventory.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');
const ROOT = path.join(__dirname, '..');
const { scanFile } = require('../scripts/entry-points');
const { checkBoundaries } = require('../scripts/boundaries');
const ledger = require('../scripts/pr-ledger');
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

test('E1 member/default/nested/rest assignment', () => {
  for (const body of [
    'o.f??=next;o.f();',
    'o.f||=next;o.f();',
    'const o={f:1};o.f&&=next;o.f();',
    'function f(cb=next){cb()} f();',
    'for(let cb=next;;){cb();break}',
    'let [a=next]=[];a();',
    'let {f=next}={};f();',
    'let [[a]]=[[next]];a();',
    'let {x:{y}}={x:{y:next}};y();',
    'const [...r]=[next];r[0]();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    'function f(cb=verify){cb()} f();next();',
    'let [a=verify]=[];a();next();',
    'o.f??=verify;o.f();next();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});

test('E2 class constructor/prototype definition', () => {
  for (const body of [
    'class A{constructor(){next()}} new A();',
    'class A{} Object.defineProperty(A.prototype,"m",' +
      '{value:()=>next()});new A().m();',
    'class A{} Reflect.set(A.prototype,"m",' +
      '()=>next());new A().m();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  assert.equal(
    classify('class A{constructor(){verify()}} ' +
      'new A();next();'),
    'authenticated');
});

test('E3 denied-path presence probes', () => {
  for (const body of [
    'if(!req.user.id)next();',
    'if(!req.headers.authorization)next();',
    'if(!("user" in req))next();',
    'if(!Object.hasOwn(req,"user"))next();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    'if(req.user.id)next();',
    'if(req.headers.authorization)next();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});

test('E4 copying/search containers', () => {
  for (const body of [
    '[next].flatMap(x=>[x])[0]();',
    '[next].find(()=>true)();',
    '[next].findLast(()=>true)();',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    '[verify].find(()=>true)();next();',
    '[next].find(()=>false)();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});

test('E5 indirect code execution', () => {
  for (const body of [
    'Function.bind(null,"next()")()();',
    'eval.bind(null,"next()")();',
    'const {runInThisContext}=require("vm");' +
      'runInThisContext("next()");',
    'setTimeout("next()",0);',
    'setInterval("next()",0);',
    'Reflect.getPrototypeOf(()=>{}).constructor' +
      '("next()")();',
    'Object.getPrototypeOf(async()=>{}).constructor' +
      '("next()")();',
    'import("vm").then(m=>m.runInThisContext("next()"));',
  ]) {
    assert.equal(classify(body), 'review-required', body);
  }
  for (const body of [
    'eval("verify()");',
    'Function.bind(null,"verify()")()();',
    'setTimeout("verify()",0);',
    'const {runInThisContext}=require("vm");' +
      'runInThisContext("verify()");',
    '({}).constructor("next()")();',
  ]) {
    assert.equal(classify(body), 'authenticated', body);
  }
});

test('E6 effect-free predicate selecting next', () => {
  assert.equal(classify('("x" in y)||next();'),
    'review-required');
  assert.equal(classify('!("x" in y)&&next();'),
    'review-required');
  assert.equal(classify('verify(),next(),verify();'),
    'authenticated');
});

test('E7 budget fail-closed on long array/object literals',
  () => {
    const forms = [
      '[' + '1,'.repeat(5000) + '];next();',
      '({' + Array.from({ length: 10000 },
        (_, i) => 'a' + i + ':1').join(',') + '});next();',
    ];
    for (const body of forms) {
      const started = Date.now();
      const entries = scanFile('src/routes.js', gate(body));
      const elapsed = Date.now() - started;
      assert.equal(entries[0].classification,
        'review-required', body.slice(0, 20));
      assert.ok(elapsed < 2000,
        body.slice(0, 20) + ': ' + elapsed + 'ms');
      assert.ok(entries.gaps.some((gap) =>
        /analysis budget/.test(gap.reason)),
        body.slice(0, 20) + ' ' +
          JSON.stringify(entries.gaps));
    }
  });

test('shoulds: download content types, indirect exports',
  () => {
    for (const contentType of [
      'text/csv; charset=utf-8',
      'application/csv',
      'text/x-csv',
    ]) {
      const entries = scanFile('app/api/catalog/route.ts',
        'export async function GET(){return new ' +
        "Response(x,{headers:{'Content-Type':'" +
        contentType + "'}})}");
      assert.equal(entries.length, 1, contentType);
      assert.equal(entries[0].sensitiveRead, true,
        contentType);
      assert.equal(entries[0].classification,
        'review-required', contentType);
    }
    const excel = scanFile('app/api/catalog/route.ts',
      "const ct='application/vnd.ms-excel';" +
      'export async function GET(){return new ' +
      "Response(x,{headers:{'Content-Type':ct}})}");
    assert.equal(excel.length, 1);
    assert.equal(excel[0].sensitiveRead, true);
    assert.equal(excel[0].classification,
      'review-required');
    // Plain defined catalog read stays out of scope.
    assert.equal(scanFile('app/api/catalog/route.ts',
      'export async function GET(){return ' +
      'Response.json([])}').length, 0);
    for (const source of [
      'export const {GET}=handlers;',
      'export const GET=handlers.GET;',
    ]) {
      const entries = scanFile(
        'app/api/transfer/route.ts', source);
      assert.equal(entries.length, 1, source);
      assert.equal(entries[0].classification,
        'review-required', source);
    }
    // Defined plain indirect handlers on a catalog route
    // stay out of scope like the direct spelling.
    assert.equal(scanFile('app/api/catalog/route.ts',
      'const handlers={GET:async()=>Response.json([])};' +
      'export const {GET}=handlers;').length, 0);
    assert.equal(scanFile('app/api/catalog/route.ts',
      'async function handler(){return Response.json([])}' +
      ' export const GET=handler;').length, 0);
  });

function boundaryRepo(source) {
  const root = fs.mkdtempSync(
    path.join(os.tmpdir(), 'loupe-r44b-'));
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
  `let r;r??=require;r(${specifier});`,
  `const o={};o.r??=require;o.r(${specifier});`,
  `const r=(x=>x)(require);r(${specifier});`,
  `[require].find(()=>true)(${specifier});`,
  `[require].flatMap(x=>[x])[0](${specifier});`,
  `import {define} from 'amd';` +
    `define.bind(null,[${specifier}],f)();`,
  `import {define} from 'amd';` +
    `[define][0]([${specifier}],f);`,
];

test('B1 loader alias siblings cross-domain exit 1', () => {
  for (const source of loaderForms(CROSS)) {
    const report = checkBoundaries(
      boundaryRepo(source + '\n'), { now: new Date() });
    assert.equal(report.exitCode, 1, source);
    assert.ok(report.findings.length >= 1, source);
  }
});

test('B1 loader alias siblings same-domain exit 0', () => {
  for (const source of loaderForms(SAME)) {
    const report = checkBoundaries(
      boundaryRepo(source + '\n'), { now: new Date() });
    assert.equal(report.exitCode, 0, source);
    assert.equal(report.findings.length, 0, source);
    assert.equal(report.gaps.length, 0, source);
  }
});

test('B1 dynamic loader forms exit 10 with named gap', () => {
  for (const [source, label] of [
    ['const o={r:require};o.r(name);', 'require'],
    ['let r;r??=require;r(name);', 'require'],
    ["import {define} from 'amd';" +
      'define.bind(null,[name],f)();', 'amd'],
  ]) {
    const report = checkBoundaries(
      boundaryRepo(source + '\n'), { now: new Date() });
    assert.equal(report.exitCode, 10, source);
    assert.ok(report.gaps.some((gap) =>
      gap.reason.includes('non-literal ' + label +
        ' specifier')), source + ' ' +
      JSON.stringify(report.gaps));
  }
});

function git(root, args) {
  return execFileSync('git',
    ['-c', 'user.email=t@t', '-c', 'user.name=t',
      '-C', root, ...args],
    { encoding: 'utf8' });
}
function write(root, relative, text) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}

test('P1 submodule-internal hidden/ignored content gaps',
  () => {
    const base = fs.mkdtempSync(
      path.join(os.tmpdir(), 'loupe-r44b-ledger-'));
    tempDirs.push(base);
    const sub = path.join(base, 'sub-src');
    const root = path.join(base, 'super');
    fs.mkdirSync(sub);
    fs.mkdirSync(root);
    git(sub, ['init', '-q']);
    write(sub, 's.js', 'export const s = 1;\n');
    write(sub, '.gitignore', 'ignored.js\n');
    git(sub, ['add', '.']);
    git(sub, ['commit', '-qm', 'init']);
    git(root, ['init', '-q']);
    write(root, 'src/a.js', 'export const a = 1;\n');
    git(root, ['add', '.']);
    git(root, ['commit', '-qm', 'init']);
    execFileSync('git', ['-c', 'protocol.file.allow=always',
      '-c', 'user.email=t@t', '-c', 'user.name=t',
      '-C', root, 'submodule', 'add', '-q', sub, 'sub'],
      { encoding: 'utf8' });
    git(root, ['commit', '-qm', 'add submodule']);
    git(root, ['branch', 'base-ref']);
    const doc = {
      version: 1,
      scope: { globs: ['src/**', 'sub'] },
      pr: { baseRef: 'base-ref' },
      rounds: [{ round: 1, blocking: 0,
        headSha: git(root, ['rev-parse', 'HEAD'])
          .trim().slice(0, 12) }],
      entries: [],
    };
    const ledgerDir = fs.mkdtempSync(
      path.join(os.tmpdir(), 'loupe-r44b-ledger-file-'));
    tempDirs.push(ledgerDir);
    const ledgerFile = write(ledgerDir, 'ledger.json',
      JSON.stringify(doc));
    const check = () => {
      const result = spawnSync(process.execPath,
        [path.join(ROOT, 'scripts', 'pr-ledger.js'),
          'check', ledgerFile, '--root', root,
          '--base', 'base-ref'],
        { encoding: 'utf8', cwd: ROOT, timeout: 30000 });
      return { code: result.status,
        stdout: result.stdout || '',
        stderr: result.stderr || '' };
    };
    // Clean control converges.
    assert.deepEqual(ledger.dirtySubmodules(root), []);
    const clean = check();
    assert.equal(clean.code, 0, clean.stdout + clean.stderr);
    assert.equal(JSON.parse(clean.stdout).converged, true);
    const expectGap = (label) => {
      assert.deepEqual(ledger.dirtySubmodules(root),
        ['sub'], label);
      const dirty = check();
      assert.equal(dirty.code, 10,
        label + ' ' + dirty.stdout + dirty.stderr);
      const report = JSON.parse(dirty.stdout);
      assert.equal(report.converged, false, label);
      assert.deepEqual(report.dirtySubmodules, ['sub'],
        label);
      assert.ok(report.gaps.some((gap) =>
        gap.includes('sub')), label);
    };
    // Gitignored content inside the submodule is
    // invisible to its status: named, never converged.
    write(root, 'sub/ignored.js',
      'export const ignored = 1;\n');
    expectGap('ignored');
    fs.rmSync(path.join(root, 'sub/ignored.js'));
    assert.deepEqual(ledger.dirtySubmodules(root), []);
    // Assume-unchanged tracked content modified inside
    // the submodule is hidden from its status too.
    git(path.join(root, 'sub'),
      ['update-index', '--assume-unchanged', 's.js']);
    write(root, 'sub/s.js', 'export const s = 2;\n');
    expectGap('assume-unchanged');
    git(path.join(root, 'sub'),
      ['update-index', '--no-assume-unchanged', 's.js']);
    write(root, 'sub/s.js', 'export const s = 1;\n');
    assert.deepEqual(ledger.dirtySubmodules(root), []);
    // Skip-worktree is the same hidden-index shape.
    git(path.join(root, 'sub'),
      ['update-index', '--skip-worktree', 's.js']);
    write(root, 'sub/s.js', 'export const s = 3;\n');
    expectGap('skip-worktree');
  });
