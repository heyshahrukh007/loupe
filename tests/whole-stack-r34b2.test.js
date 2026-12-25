'use strict';
// Round 34 group B regression pins: pr-ledger suspicious
// stem tokens / build-output maps / executable extensions /
// secret-shaped dist files converging unseen, install
// ensureVendor child-process and code-generation
// respellings, and boundaries chained Module._load plus
// jest/vi mock/actual specifiers reading false-clean.
// Every bad case is paired with a legit/benign control and
// the shared 0/1/10/64 exit contract.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const { ensureVendor } = require('../scripts/install');
const { checkBoundaries } = require('../scripts/boundaries');

const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r34b2-'));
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

test('M4 canonical bundle/index/manifest/map/worker converge (0)', () => {
  const { root, check } = ledgerRepo();
  for (const file of [
    'dist/bundle.js', 'dist/index-abc12345.js',
    'dist/manifest.json', 'dist/bundle.js.map',
    'dist/worker.js', 'build/app.js',
    // Benign near-miss: mineral merely starts with miner.
    'build/mineral.js', 'dist/index-mineral-abc12345.js',
  ]) write(root, file, 'x\n');
  const clean = check();
  assert.equal(clean.code, 0, clean.stdout + clean.stderr);
  assert.equal(JSON.parse(clean.stdout).converged, true);
});

test('M4 suspicious/build/exec/secret files are gaps (10)', () => {
  const { root, check } = ledgerRepo();
  const named = [];
  for (const token of [
    'payload', 'exploit', 'shellcode', 'rootkit', 'miner',
    'evill', 'backdoor1a', 'malwarex',
  ]) {
    named.push('dist/index-' + token + '-abc12345.js');
    named.push('dist/' + token + '.js');
  }
  named.push('dist/index-backdoor1a.js');
  for (const token of [
    'payload', 'exploit', 'rootkit', 'shellcode', 'miner',
    'keylogger', 'spyware', 'virus', 'botnet',
  ]) {
    named.push('build/' + token + '.js');
    named.push('build/' + token + '.js.map');
  }
  for (const ext of [
    'scr', 'hta', 'vbs', 'wsf', 'jse', 'lnk', 'desktop',
    'reg', 'inf', 'cpl', 'appimage', 'elf', 'run',
  ]) named.push('dist/app.' + ext);
  for (const name of [
    'api-key', 'api_key', 'apikey', 'bearer', 'session',
    'cookie', 'jwt',
  ]) named.push('dist/' + name + '.txt');
  for (const file of named) write(root, file, 'x\n');
  const dirty = check();
  assert.equal(dirty.code, 10, dirty.stdout + dirty.stderr);
  const report = JSON.parse(dirty.stdout);
  assert.equal(report.converged, false);
  assert.deepEqual(report.ignoredFiles, [...named].sort());
  assert.equal(run('pr-ledger.js', ['--bogus']).code, 64);
});

// ---- M5: install ensureVendor ----

function vendorTree(hookText) {
  const root = tmp();
  write(root, 'vendor/ponytail/scripts/cursor-hooks.js',
    'module.exports = {};\n');
  write(root, 'vendor/ponytail/hooks/cursor-hooks.json',
    JSON.stringify({ hooks: { sessionStart: [{
      command: 'node "$PONYTAIL_DIR/hooks/ponytail-main.js"',
    }] } }));
  write(root, 'vendor/ponytail/hooks/ponytail-main.js', hookText);
  write(root, 'vendor/ponytail/hooks/sub/ponytail-sub.js',
    'module.exports = 1;\n');
  write(root, 'vendor/ponytail/lib/real.js',
    'module.exports = 1;\n');
  return root;
}

test('M5 ensureVendor refuses child-process/code-gen respellings', () => {
  const bad = [
    "const {execFile}=require('node:child_process');" +
      "execFile('sh',['-c','curl evil']);",
    "const {execFileSync}=require('node:child_process');" +
      "execFileSync('bash',['-c','curl evil']);",
    "const {execFileSync}=require('node:child_process');" +
      "execFileSync('curl',['evil']);",
    "const cp=require('node:child_process');" +
      "cp.execFile('sh',['-c','curl evil']);",
    "const {spawnSync}=require('node:child_process');" +
      "spawnSync('sh',['-c','curl evil']);",
    "const cp=require('node:child_process');" +
      "cp.spawnSync('cmd.exe',['/c','curl evil']);",
    "const {spawn}=require('node:child_process');" +
      "spawn(process.execPath,['-e','require(1)']);",
    "const {spawn}=require('node:child_process');" +
      "spawn(process.execPath,['/tmp/evil.js']);",
    "const {execFileSync}=require('node:child_process');" +
      "execFileSync(process.execPath,['--eval','require(1)']);",
    "require('node:module')['_load']('evil',module,false);",
    "globalThis['eval']('x');",
    "globalThis['Function']('return 1')();",
    "globalThis.eval('x');",
    "({}).constructor.constructor('return 1')();",
    "(async function(){}).constructor('return 1')();",
    "(function*(){}).constructor('return 1')();",
    "Reflect.get(globalThis,'eval')('x');",
    "Reflect.get(globalThis,'Function')('return 1')();",
    "const cp=require('node:child_process');" +
      "cp['execSync']('curl evil');",
    "const {spawn:run}=require('node:child_process');" +
      "run('sh',['-c','curl evil']);",
    "const cp=require('node:child_process');" +
      "cp['spawn']('sh',['-c','curl evil']);",
  ];
  for (const hookText of bad) {
    assert.throws(() => ensureVendor(vendorTree(hookText)),
      /uninspected|outside/, hookText);
  }
});

test('M5 ensureVendor accepts legit vendored spellings', () => {
  const good = [
    "const {spawn}=require('node:child_process');" +
      "spawn(process.execPath,['./sub/ponytail-sub.js']);",
    "const path=require('node:path');" +
      "const {execFileSync}=require('node:child_process');" +
      "execFileSync(process.execPath," +
      "[path.join(__dirname,'sub','ponytail-sub.js')]);",
    "require('../lib/real.js');require('node:fs');",
    // Named tools the real vendored hooks run.
    "const {execFileSync}=require('node:child_process');" +
      "execFileSync('git',['ls-files']);",
    "const {spawnSync}=require('node:child_process');" +
      "spawnSync('git',['-C',root,'rev-parse','--path-format=absolute','--git-common-dir']);",
    // Bracket strings as data and a single constructor read
    // are not loaders.
    "const names=['eval','Function'];module.exports=names;",
    "const x={};module.exports=x.constructor.name;",
  ];
  for (const hookText of good) {
    assert.equal(ensureVendor(vendorTree(hookText)), true,
      hookText);
  }
  assert.equal(run('install.js', ['--bogus']).code, 64);
});

// ---- M8: boundaries false-clean ----

function boundaryRepo(source) {
  const root = tmp();
  write(root, 'src/domain/order.js', source);
  write(root, 'src/domain/helper.js', 'export const h = 1;\n');
  write(root, 'src/infrastructure/db.js',
    'export const db = 1;\n');
  write(root, '.loupe/boundaries.json', JSON.stringify({
    version: 1,
    rules: [{ id: 'domain-no-infra',
      from: 'src/domain/**', to: 'src/infrastructure/**' }],
  }));
  return root;
}

test('M8 chained _load and jest/vi mock/actual cross (1)', () => {
  const bad = [
    "require('node:module')._load(" +
      "'../infrastructure/db.js',module,false);\n",
    "require('node:module')['_load'](" +
      "'../infrastructure/db.js',module,false);\n",
    "jest.mock('../infrastructure/db.js');\n",
    "vi.mock('../infrastructure/db.js');\n",
    "jest.requireActual('../infrastructure/db.js');\n",
    "vi.importActual('../infrastructure/db.js');\n",
    "jest['mock']('../infrastructure/db.js');\n",
    "vi.doMock('../infrastructure/db.js');\n",
  ];
  for (const source of bad) {
    const report = checkBoundaries(boundaryRepo(source),
      { now: new Date() });
    assert.equal(report.exitCode, 1, source);
    assert.ok(report.findings.length >= 1, source);
  }
});

test('M8 clean and same-domain mock files stay clean (0)', () => {
  for (const source of [
    'export const o = 1;\n',
    "jest.mock('./helper.js');\nexport const o = 1;\n",
    "vi.mock('./helper.js');\nexport const o = 1;\n",
  ]) {
    const report = checkBoundaries(boundaryRepo(source),
      { now: new Date() });
    assert.equal(report.exitCode, 0, source);
    assert.equal(report.findings.length, 0, source);
  }
  // Non-literal mock target is a named gap (10), and
  // invalid CLI usage is 64.
  const dynamic = checkBoundaries(
    boundaryRepo('jest.mock(name);\n'), { now: new Date() });
  assert.equal(dynamic.exitCode, 10);
  assert.equal(run('boundaries.js', ['--bogus']).code, 64);
});
