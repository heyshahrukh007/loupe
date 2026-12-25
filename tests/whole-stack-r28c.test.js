'use strict';
// Round 28 group C regression pins: git clean-filter RCE via
// repo config (pr-ledger + pre-check), unanchored PR-URL parse
// + unvalidated headRefOid (pr-review/pr-status), secret-shaped
// unknown names echoed (comment fields, CLI flags, unknown
// object fields), pr-ledger scope guard blind to gitignored /
// submodule-internal changes, and born-fixed/rejected ledger
// entries + zero-round validate reading clean.
// Every bad case is paired with a legit/benign control.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const ledger = require('../scripts/pr-ledger');
const preCheck = require('../scripts/pre-check');
const prStatus = require('../scripts/pr-status');
const prReview = require('../scripts/pr-review');
const corpus = require('../scripts/corpus-check');
const design = require('../scripts/design');
const semgrep = require('../scripts/semgrep-tripwire');
const vsdr = require('../scripts/validate-system-design-report');

const SECRET = 'ghp_' + 'A'.repeat(36);
const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r28c-'));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, text) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}
function run(script, args, env) {
  const result = spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', cwd: ROOT, timeout: 30000,
      env: { ...process.env, ...(env || {}) } });
  return { code: result.status, stdout: result.stdout || '',
    stderr: result.stderr || '' };
}
function git(root, args) {
  return execFileSync('git',
    ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args],
    { encoding: 'utf8' });
}
function gitRepo() {
  const root = tmp();
  git(root, ['init', '-q']);
  write(root, 'src/a.js', 'export const a = 1;\n');
  git(root, ['add', '.']);
  git(root, ['commit', '-qm', 'init']);
  return root;
}
const convergedLedger = (root, globs) => ({
  version: 1,
  scope: { globs: globs || ['src/**'] },
  pr: { baseRef: 'base-ref' },
  rounds: [{ round: 1, blocking: 0,
    headSha: git(root, ['rev-parse', 'HEAD']).trim().slice(0, 12) }],
  entries: [],
});

// ---- M1: clean-filter execution via repo config ----

test('M1 filter driver enumeration + override args (unit)', () => {
  const configOut = 'filter.evil.clean\ntouch /tmp/x; cat\0' +
    'filter.lfs.smudge\ngit-lfs smudge -- %f\0' +
    'filter.evil.required\ntrue\0core.bare\nfalse\0';
  for (const mod of [ledger, preCheck]) {
    assert.deepEqual(mod.parseFilterDrivers(configOut),
      ['evil', 'lfs']);
    const args = mod.filterOverrideArgs(['evil']);
    assert.ok(args.includes('filter.evil.clean=cat'));
    assert.ok(args.includes('filter.evil.smudge=cat'));
    assert.ok(args.includes('filter.evil.process=cat'));
    // A driver name that cannot be spelled in a -c key, and an
    // unbounded driver count, fail closed instead of running
    // git with a live filter.
    assert.throws(() => mod.filterOverrideArgs(['bad name']));
    assert.throws(() => mod.filterOverrideArgs(
      Array.from({ length: 257 }, (_, i) => 'd' + i)));
    // Benign control: the everyday lfs driver overrides cleanly.
    assert.ok(mod.filterOverrideArgs(['lfs'])
      .includes('filter.lfs.clean=cat'));
  }
});

test('M1 pr-ledger: crafted filter config does not execute', () => {
  const root = gitRepo();
  const marker = path.join(root, 'filter-ran');
  write(root, '.gitattributes', '*.js filter=evil\n');
  // Direct config-file write, as a crafted clone would carry
  // it (some sandboxes strip repo config; the assertion is
  // marker-absent + correct changed list either way).
  fs.appendFileSync(path.join(root, '.git', 'config'),
    '[filter "evil"]\n\tclean = touch ' + marker + '; cat\n');
  write(root, 'src/a.js', 'export const a = 2;\n');
  const changed = ledger.changedFilesSince(root, 'HEAD');
  assert.ok(changed.includes('src/a.js'), JSON.stringify(changed));
  assert.equal(fs.existsSync(marker), false, 'clean filter executed');
  // Env-injected filter config is scrubbed before git runs.
  const marker2 = path.join(root, 'filter-ran-env');
  const envRun = spawnSync(process.execPath, ['-e',
    'console.log(JSON.stringify(require(process.argv[1])' +
    '.changedFilesSince(process.argv[2], "HEAD")))',
    path.join(ROOT, 'scripts', 'pr-ledger.js'), root],
    { encoding: 'utf8', env: { ...process.env,
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: 'filter.evil.clean',
      GIT_CONFIG_VALUE_0: 'touch ' + marker2 + '; cat' } });
  assert.equal(envRun.status, 0, envRun.stderr);
  assert.ok(JSON.parse(envRun.stdout).includes('src/a.js'));
  assert.equal(fs.existsSync(marker2), false,
    'env-injected clean filter executed');
});

test('M1 pr-ledger control: normal repo diff still works', () => {
  const root = gitRepo();
  write(root, 'src/a.js', 'export const a = 2;\n');
  write(root, 'src/b.js', 'export const b = 1;\n');
  assert.deepEqual(ledger.changedFilesSince(root, 'HEAD'),
    ['src/a.js', 'src/b.js']);
});

test('M1 pre-check: filter config does not execute on diff', () => {
  const root = gitRepo();
  const marker = path.join(root, 'filter-ran');
  write(root, '.gitattributes', '*.js filter=evil\n');
  fs.appendFileSync(path.join(root, '.git', 'config'),
    '[filter "evil"]\n\tclean = touch ' + marker + '; cat\n');
  write(root, 'src/a.js', 'export const a = 2;\n');
  // GIT_CONFIG_* injection is the sandbox-proof spelling of
  // the same attack (repo config may be stripped by wrappers).
  const env = {
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'filter.evil.clean',
    GIT_CONFIG_VALUE_0: 'touch ' + marker + '; cat',
  };
  const diff = run('pre-check.js', ['diff', '--root', root], env);
  assert.equal(fs.existsSync(marker), false,
    'clean filter executed: ' + diff.stdout + diff.stderr);
  assert.equal(JSON.parse(diff.stdout).filesScanned, 1, diff.stdout);
  // Opposite half: --staged hashes the unstaged worktree.
  const staged = run('pre-check.js',
    ['diff', '--root', root, '--staged'], env);
  assert.equal(fs.existsSync(marker), false,
    'clean filter executed (staged): ' + staged.stdout + staged.stderr);
  assert.ok(staged.stdout.includes('src/a.js'), staged.stdout);
});

test('M1 pre-check control: normal diff scans clean', () => {
  const root = gitRepo();
  write(root, 'src/a.js', 'export const a = 2;\n');
  const diff = run('pre-check.js', ['diff', '--root', root]);
  assert.equal(diff.code, 0, diff.stdout + diff.stderr);
  assert.equal(JSON.parse(diff.stdout).filesScanned, 1);
});

// ---- M8: PR URL parse + headRefOid ----

test('M8 parsePrView anchors host and cross-checks number', () => {
  const oid = 'a'.repeat(40);
  const legit = { number: 9,
    url: 'https://github.com/octo/repo/pull/9', headRefOid: oid };
  assert.deepEqual(prStatus.parsePrView(legit, '9'),
    { owner: 'octo', repo: 'repo', number: 9, url: legit.url });
  assert.equal(prStatus.parsePrView(legit, legit.url).number, 9);
  for (const [view, requested] of [
    // Unanchored-host spellings that used to match.
    [{ ...legit, url: 'https://evilgithub.com/victim/repo/pull/9' }, '9'],
    [{ ...legit, url: 'https://github.com.evil.example/o/r/pull/9' }, '9'],
    [{ ...legit, url: 'http://github.com/octo/repo/pull/9' }, '9'],
    [{ ...legit, url: 'https://github.com/octo/repo/pull/9/files' }, '9'],
    // view.number ignored before: URL and payload disagree.
    [{ ...legit, number: 8 }, '9'],
    // Resolved a different PR than requested.
    [legit, '10'],
    [legit, 'https://github.com/other/repo/pull/9'],
    // Malformed payloads fail closed, never crash.
    [null, '9'],
    [{ number: '9', url: legit.url }, '9'],
    [{ number: 9 }, '9'],
  ]) {
    assert.throws(() => prStatus.parsePrView(view, requested),
      (error) => error.exitCode === 64, JSON.stringify(view));
  }
});

test('M8 validatedHeadRefOid requires a full commit id', () => {
  assert.equal(prStatus.validatedHeadRefOid(
    { headRefOid: 'a'.repeat(40) }), 'a'.repeat(40));
  assert.equal(prStatus.validatedHeadRefOid(
    { headRefOid: 'b'.repeat(64) }), 'b'.repeat(64));
  for (const view of [{}, { headRefOid: '' },
    { headRefOid: 'abc1234' }, { headRefOid: 'z'.repeat(40) },
    { headRefOid: 42 }, null]) {
    assert.throws(() => prStatus.validatedHeadRefOid(view),
      (error) => error.exitCode === 64, JSON.stringify(view));
  }
});

function ghStub(view) {
  const dir = tmp();
  const log = path.join(dir, 'gh.log');
  const stub = write(dir, 'gh', [
    '#!/usr/bin/env node',
    "const fs = require('node:fs');",
    'const args = process.argv.slice(2);',
    'fs.appendFileSync(process.env.GH_STUB_LOG,',
    "  JSON.stringify(args) + '\\n');",
    "let input = '';",
    'try { input = fs.readFileSync(0, "utf8"); } catch (_) {}',
    'if (input) fs.appendFileSync(process.env.GH_STUB_LOG,',
    "  'STDIN ' + input + '\\n');",
    "if (args[0] === 'pr' && args[1] === 'view') {",
    '  console.log(process.env.GH_STUB_VIEW); process.exit(0); }',
    "if (args[0] === 'api' && args[1] === 'user') {",
    "  console.log('loupe-bot'); process.exit(0); }",
    "if (args[0] === 'api' && args.includes('-X')) {",
    '  console.log(JSON.stringify({ id: 77,',
    "    html_url: 'https://github.com/octo/repo/pull/9#r77' }));",
    '  process.exit(0); }',
    "if (args[0] === 'api') { console.log('[]'); process.exit(0); }",
    'process.exit(1);',
    '',
  ].join('\n'));
  fs.chmodSync(stub, 0o755);
  return { log, env: {
    PATH: dir + path.delimiter + process.env.PATH,
    GH_STUB_LOG: log,
    GH_STUB_VIEW: JSON.stringify(view),
  } };
}
const legitView = { number: 9,
  url: 'https://github.com/octo/repo/pull/9',
  headRefOid: 'a'.repeat(40) };

test('M8 pr-review: evil/mismatched/headless views never post', () => {
  for (const view of [
    { ...legitView, url: 'https://evilgithub.com/victim/repo/pull/9' },
    { ...legitView, number: 8 },
    { number: 9, url: legitView.url },
    { ...legitView, headRefOid: 'short' },
  ]) {
    const { log, env } = ghStub(view);
    const result = run('pr-review.js',
      ['post', '9', '--findings', '0'], env);
    assert.equal(result.code, 64,
      JSON.stringify(view) + ' -> ' + result.stdout + result.stderr);
    const calls = fs.existsSync(log) ? fs.readFileSync(log, 'utf8') : '';
    assert.ok(!calls.includes('/reviews'),
      'review POST happened: ' + calls);
  }
  // Control: legit payload posts with the validated commit_id.
  const { log, env } = ghStub(legitView);
  const ok = run('pr-review.js', ['post', '9', '--findings', '0'], env);
  assert.equal(ok.code, 0, ok.stdout + ok.stderr);
  const calls = fs.readFileSync(log, 'utf8');
  assert.ok(calls.includes('repos/octo/repo/pulls/9/reviews'), calls);
  assert.ok(calls.includes('"commit_id":"' + 'a'.repeat(40) + '"'),
    calls);
});

test('M8 pr-status: evil view never posts, legit view does', () => {
  const evil = ghStub({ ...legitView,
    url: 'https://evilgithub.com/victim/repo/pull/9' });
  const bad = run('pr-status.js', ['start', '9'], evil.env);
  assert.equal(bad.code, 64, bad.stdout + bad.stderr);
  const badCalls = fs.existsSync(evil.log)
    ? fs.readFileSync(evil.log, 'utf8') : '';
  assert.ok(!badCalls.includes('/comments'),
    'comment POST happened: ' + badCalls);
  const good = ghStub(legitView);
  const ok = run('pr-status.js', ['start', '9'], good.env);
  assert.equal(ok.code, 0, ok.stdout + ok.stderr);
  assert.ok(fs.readFileSync(good.log, 'utf8')
    .includes('repos/octo/repo/issues/9/comments'));
});

// ---- M9: secret-shaped unknown names never echoed ----

test('M9 unknown CLI flag is usage-only in every owned CLI', () => {
  const cases = [
    ['pr-ledger.js', ['validate', 'x.json', '--' + SECRET]],
    ['pr-review.js', ['post', '9', '--findings', '0', '--' + SECRET]],
    ['pr-status.js', ['start', '9', '--' + SECRET]],
    ['pre-check.js', ['diff', '--' + SECRET]],
    ['corpus-check.js', ['validate', '--' + SECRET]],
    ['corpus-check.js', ['validate', '--' + SECRET, '--' + SECRET]],
    ['corpus-check.js', ['validate', '--root', '--' + SECRET]],
    ['design.js', ['baseline', 'create', '--' + SECRET]],
    ['semgrep-tripwire.js', ['--' + SECRET]],
    ['validate-system-design-report.js', ['--' + SECRET]],
  ];
  for (const [script, args] of cases) {
    const result = run(script, args);
    assert.equal(result.code, 64,
      script + ' -> ' + result.code + ' ' + result.stderr);
    assert.ok(!(result.stdout + result.stderr).includes(SECRET),
      script + ' echoed the secret-shaped flag');
    assert.match(result.stdout + result.stderr, /usage/i, script);
  }
  // Controls: --help still works and exits 0.
  for (const script of ['corpus-check.js', 'design.js',
    'semgrep-tripwire.js', 'validate-system-design-report.js',
    'pre-check.js', 'pr-ledger.js']) {
    assert.equal(run(script, ['--help']).code, 0, script);
  }
});

test('M9 unknown comment field reported by count, not name', () => {
  const dir = tmp();
  const bad = write(dir, 'comments.json', JSON.stringify([
    { path: 'src/a.js', line: 1, body: 'x', [SECRET]: 1 }]));
  assert.throws(() => prReview.loadComments(bad), (error) =>
    error.exitCode === 64 &&
    !error.message.includes(SECRET) &&
    /1 unknown field/.test(error.message));
  const good = write(dir, 'good.json', JSON.stringify([
    { path: 'src/a.js', line: 1, body: 'x' }]));
  assert.equal(prReview.loadComments(good).length, 1);
});

test('M9 unknown object fields redacted across validators', () => {
  const entry = {
    id: 'a-1', title: 't', blocking: true, status: 'fixed',
    firstSeenRound: 1, lastSeenRound: 1,
    history: [{ round: 1, status: 'open' },
      { round: 1, status: 'fixed' }],
    fixPin: { test: 'tests/a.test.js', failsOnPreFix: true },
  };
  const doc = { version: 1, scope: { globs: ['src/**'] },
    pr: { baseRef: 'main' },
    rounds: [{ round: 1, blocking: 0, headSha: 'abc1234' }],
    entries: [entry] };
  assert.deepEqual(ledger.validateLedger(doc), []);
  const ledgerErrors = ledger.validateLedger({ ...doc, [SECRET]: 1 });
  assert.ok(ledgerErrors.length > 0);
  assert.ok(!ledgerErrors.join('\n').includes(SECRET));
  assert.match(ledgerErrors.join('\n'), /unknown field/);

  const debtErrors = design.validateDebtRegister(
    { version: 1, debts: [], [SECRET]: 1 });
  assert.ok(debtErrors.length > 0);
  assert.ok(!debtErrors.join('\n').includes(SECRET));
  assert.deepEqual(design.validateDebtRegister(
    { version: 1, debts: [] }), []);

  const derived = (extra) => corpus.parseDerived(JSON.stringify({
    patterns: [{ category: 'env-fallback-secrets',
      regex: 'requiredEnv', note: 'probe', ...extra }],
  }), ['env-fallback-secrets']);
  assert.throws(() => derived({ [SECRET]: 1 }), (error) =>
    !error.message.includes(SECRET) &&
    /unknown field/.test(error.message));
  assert.equal(derived({}).length, 1);

  const reportErrors = vsdr.validateReport(
    { mode: 'existing', depth: 'standard', [SECRET]: 1 });
  assert.ok(reportErrors.length > 0);
  assert.ok(!reportErrors.join('\n').includes(SECRET));
  assert.match(reportErrors.join('\n'), /unknown field/);

  const tripwire = {
    id: 'authz-owner-check', category: 'authz',
    pattern: 'findById($ID)', message: 'check owner',
    languages: ['javascript'],
    positive: 'const x = findById(id);',
    negative: 'const x = findOwned(id, user);',
  };
  assert.deepEqual(semgrep.validateTripwireInput(tripwire), []);
  const tripwireErrors = semgrep.validateTripwireInput(
    { ...tripwire, [SECRET]: 1 });
  assert.ok(tripwireErrors.length > 0);
  assert.ok(!tripwireErrors.join('\n').includes(SECRET));
});

// ---- S3: ignored files + dirty submodules are named gaps ----

test('S3 analyze: ignored/dirty named, convergence blocked', () => {
  const root = gitRepo();
  git(root, ['branch', 'base-ref']);
  const doc = convergedLedger(root);
  const clean = ledger.analyzeLedger(doc, { changedFiles: [] });
  assert.equal(clean.converged, true);
  assert.equal(clean.exitCode, 0);
  const result = ledger.analyzeLedger(doc, {
    changedFiles: [], ignoredFiles: ['src/gen.js'],
    dirtySubmodules: ['sub'] });
  assert.equal(result.converged, false);
  assert.equal(result.exitCode, 10);
  assert.deepEqual(result.ignoredFiles, ['src/gen.js']);
  assert.deepEqual(result.dirtySubmodules, ['sub']);
  assert.ok(result.gaps.some((gap) => gap.includes('src/gen.js')));
  assert.ok(result.gaps.some((gap) => gap.includes('sub')));
});

test('S3 CLI: ignored file gaps, node_modules does not', () => {
  const root = tmp();
  git(root, ['init', '-q']);
  write(root, '.gitignore', 'node_modules/\nsrc/gen.js\n');
  write(root, 'src/a.js', 'export const a = 1;\n');
  git(root, ['add', '.']);
  git(root, ['commit', '-qm', 'init']);
  git(root, ['branch', 'base-ref']);
  const ledgerFile = write(tmp(), 'ledger.json',
    JSON.stringify(convergedLedger(root)));
  const check = () => run('pr-ledger.js',
    ['check', ledgerFile, '--root', root, '--base', 'base-ref']);
  // Control: only dependency artifacts ignored -> converged.
  write(root, 'node_modules/pkg/index.js', 'module.exports = 1;\n');
  const clean = check();
  assert.equal(clean.code, 0, clean.stdout + clean.stderr);
  assert.equal(JSON.parse(clean.stdout).converged, true);
  // A modified gitignored file in scope is invisible to diff:
  // named as a gap, exit 10, never converged.
  write(root, 'src/gen.js', 'export const gen = 2;\n');
  const dirty = check();
  assert.equal(dirty.code, 10, dirty.stdout + dirty.stderr);
  const report = JSON.parse(dirty.stdout);
  assert.equal(report.converged, false);
  assert.deepEqual(report.ignoredFiles, ['src/gen.js']);
  assert.ok(report.gaps.some((gap) => gap.includes('src/gen.js')));
  assert.ok(!JSON.stringify(report).includes('node_modules'));
});

test('S3 CLI: dirty submodule internals are a named gap', () => {
  const base = tmp();
  const sub = path.join(base, 'sub-src');
  const root = path.join(base, 'super');
  fs.mkdirSync(sub); fs.mkdirSync(root);
  git(sub, ['init', '-q']);
  write(sub, 's.js', 'export const s = 1;\n');
  git(sub, ['add', '.']);
  git(sub, ['commit', '-qm', 'init']);
  git(root, ['init', '-q']);
  write(root, 'src/a.js', 'export const a = 1;\n');
  git(root, ['add', '.']);
  git(root, ['commit', '-qm', 'init']);
  execFileSync('git', ['-c', 'protocol.file.allow=always',
    '-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root,
    'submodule', 'add', '-q', sub, 'sub'], { encoding: 'utf8' });
  git(root, ['commit', '-qm', 'add submodule']);
  git(root, ['branch', 'base-ref']);
  const ledgerFile = write(tmp(), 'ledger.json',
    JSON.stringify(convergedLedger(root, ['src/**', 'sub'])));
  const check = () => run('pr-ledger.js',
    ['check', ledgerFile, '--root', root, '--base', 'base-ref']);
  const clean = check();
  assert.equal(clean.code, 0, clean.stdout + clean.stderr);
  write(root, 'sub/s.js', 'export const s = 2;\n');
  const dirty = check();
  assert.equal(dirty.code, 10, dirty.stdout + dirty.stderr);
  const report = JSON.parse(dirty.stdout);
  assert.equal(report.converged, false);
  assert.deepEqual(report.dirtySubmodules, ['sub']);
});

// ---- S5: lifecycle must start open; zero-round validate ----

test('S5 born fixed/rejected/deferred entries are invalid', () => {
  const base = {
    id: 'a-1', title: 't', blocking: true,
    firstSeenRound: 1, lastSeenRound: 1,
  };
  const doc = (entry) => ({ version: 1,
    scope: { globs: ['src/**'] }, pr: { baseRef: 'main' },
    rounds: [{ round: 1, blocking: 0, headSha: 'abc1234' }],
    entries: [entry] });
  for (const entry of [
    { ...base, status: 'fixed',
      history: [{ round: 1, status: 'fixed' }],
      fixPin: { test: 'tests/a.test.js', failsOnPreFix: true } },
    { ...base, status: 'rejected', reason: 'no',
      history: [{ round: 1, status: 'rejected' }] },
    { ...base, status: 'deferred', reason: 'later',
      revisitWhen: 'next quarter',
      history: [{ round: 1, status: 'deferred' }] },
  ]) {
    const errors = ledger.validateLedger(doc(entry));
    assert.match(errors.join('\n'), /history must start open/,
      entry.status);
  }
  // Control: open first, then disposition, validates clean.
  assert.deepEqual(ledger.validateLedger(doc({
    ...base, status: 'fixed',
    history: [{ round: 1, status: 'open' },
      { round: 1, status: 'fixed' }],
    fixPin: { test: 'tests/a.test.js', failsOnPreFix: true },
  })), []);
  assert.deepEqual(ledger.validateLedger(doc({
    ...base, status: 'rejected', reason: 'control exists',
    history: [{ round: 1, status: 'open' },
      { round: 1, status: 'rejected' }],
  })), []);
});

test('S5 validate: zero rounds is incomplete, never clean', () => {
  const dir = tmp();
  const empty = write(dir, 'empty.json', JSON.stringify(
    { version: 1, rounds: [], entries: [] }));
  const result = run('pr-ledger.js', ['validate', empty]);
  assert.equal(result.code, 10, result.stdout + result.stderr);
  assert.ok(!(result.stdout + result.stderr).includes('ledger valid'));
  // Control: a recorded clean round with zero entries is a
  // legit inspected ledger and validates clean.
  const clean = write(dir, 'clean.json', JSON.stringify({
    version: 1, scope: { globs: ['src/**'] },
    pr: { baseRef: 'main' },
    rounds: [{ round: 1, blocking: 0, headSha: 'abc1234' }],
    entries: [],
  }));
  const ok = run('pr-ledger.js', ['validate', clean]);
  assert.equal(ok.code, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /ledger valid/);
  // Born-fixed via the CLI is invalid (64), not converged.
  const born = write(dir, 'born.json', JSON.stringify({
    version: 1, scope: { globs: ['src/**'] },
    pr: { baseRef: 'main' },
    rounds: [{ round: 1, blocking: 0, headSha: 'abc1234' }],
    entries: [{ id: 'a-1', title: 't', blocking: true,
      status: 'fixed', firstSeenRound: 1, lastSeenRound: 1,
      history: [{ round: 1, status: 'fixed' }],
      fixPin: { test: 'tests/a.test.js', failsOnPreFix: true } }],
  }));
  assert.equal(run('pr-ledger.js', ['validate', born]).code, 64);
  assert.equal(run('pr-ledger.js', ['check', born]).code, 64);
});
