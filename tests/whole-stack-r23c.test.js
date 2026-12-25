'use strict';
// Round 23 group C regression tests: supply-chain malformed-input
// and import-cap gaps, corpus derived-pattern/skipped-tree/bounded
// reads, pre-check untracked/zero-scanned diffs, contract-diff
// dual/unknown surfaces, design-notes empty --require, case-
// insensitive skip dirs, bounded hook stdin, pr-status/pr-review
// marker injection + usage, package script entries, ADR ref
// normalization, design --root errors. Each pin has a legit
// control beside it.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const supply = require('../scripts/supply-chain');
const corpus = require('../scripts/corpus-check');
const contract = require('../scripts/contract-diff');
const designNotes = require('../scripts/design-notes');
const design = require('../scripts/design');
const stackClassify = require('../scripts/stack-classify');
const skillAudit = require('../scripts/skill-audit');
const prStatus = require('../scripts/pr-status');

const tmpDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r23c-'));
  tmpDirs.push(dir);
  return dir;
}
test.after(() => {
  for (const dir of tmpDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function write(root, rel, body) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, body);
  return abs;
}
function run(script, args, options = {}) {
  return spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', ...options });
}

// --- S1/S8 supply-chain ---

function supplyRoot({ pkg, lock, pnpmLock } = {}) {
  const root = tmp();
  write(root, 'package.json', JSON.stringify(pkg || {
    name: 'fixture', version: '1.0.0',
    dependencies: { express: '^4.18.0' },
  }));
  if (pnpmLock) write(root, 'pnpm-lock.yaml', pnpmLock);
  else {
    write(root, 'package-lock.json', JSON.stringify(lock || {
      name: 'fixture', lockfileVersion: 3,
      packages: {
        '': { name: 'fixture', version: '1.0.0' },
        'node_modules/express': { version: '4.18.2',
          resolved: 'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
          integrity: 'sha512-' + 'A'.repeat(86) + '==' },
      },
    }));
  }
  write(root, 'osv.json', JSON.stringify({ vulns: [] }));
  write(root, 'node_modules/express/package.json', JSON.stringify({
    name: 'express', version: '4.18.2',
    maintainers: [{ name: 'Fixture Publisher' }],
  }));
  write(root, 'src/app.js', "const express = require('express');\n");
  return root;
}
const scan = (root) => supply.scanSupplyChain(root, { osv: 'osv.json' });

test('r23c S1 supply-chain malformed declarations are gaps, never clean', () => {
  const control = scan(supplyRoot());
  assert.equal(control.exitCode, 0, JSON.stringify(control.gaps));

  const nonObject = scan(supplyRoot({ pkg: {
    name: 'fixture', version: '1.0.0', dependencies: 'evil',
  } }));
  assert.equal(nonObject.exitCode, 10);
  assert.ok(nonObject.gaps.some((g) => g.scope === 'package.json' &&
    /dependencies must be an object/.test(g.reason)));

  const arrayDeps = scan(supplyRoot({ pkg: {
    name: 'fixture', version: '1.0.0', dependencies: ['express'],
  } }));
  assert.equal(arrayDeps.exitCode, 10);

  const nonStringRange = scan(supplyRoot({ pkg: {
    name: 'fixture', version: '1.0.0',
    dependencies: { express: 123 },
  } }));
  assert.equal(nonStringRange.exitCode, 10);
  assert.ok(nonStringRange.gaps.some((g) =>
    /not a string version range/.test(g.reason)));
});

test('r23c S1 non-object package-lock entry is invalid (64)', () => {
  assert.throws(() => supply.parsePackageLock(JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'fixture', version: '1.0.0' },
      'node_modules/express': { version: '4.18.2' },
      'node_modules/evil': 'not-an-object',
    },
  })), /entry for evil must be an object/);
  assert.throws(() => supply.parsePackageLock(JSON.stringify({
    lockfileVersion: 1,
    dependencies: { evil: 'not-an-object' },
  })), /must be an object/);
  assert.throws(() => supply.parsePackageLock(JSON.stringify({
    lockfileVersion: 3, packages: 'broken',
    dependencies: { express: { version: '4.18.2' } },
  })), /"packages" must be an object/);
  // Legit control parses.
  const ok = supply.parsePackageLock(JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'fixture', version: '1.0.0' },
      'node_modules/express': { version: '4.18.2' },
    },
  }));
  assert.equal(ok.length, 1);
  // CLI surface is 64, not a clean scan.
  const root = supplyRoot({ lock: {
    lockfileVersion: 3,
    packages: {
      '': { name: 'fixture', version: '1.0.0' },
      'node_modules/evil': 'not-an-object',
    },
  } });
  const cli = run('supply-chain.js',
    ['scan', '--root', root, '--osv', 'osv.json']);
  assert.equal(cli.status, 64);
});

const PNPM_BASE = [
  "lockfileVersion: '9.0'", '',
  'importers:', '  .:', '    dependencies:', '      express:',
  '        specifier: ^4.18.0', '        version: 4.18.2', '',
  'packages:', '',
  '  express@4.18.2:',
  '    resolution: {integrity: sha512-' + 'A'.repeat(86) + '==}',
  '    dev: false', '',
].join('\n');

test('r23c S1 pnpm snapshots-only unmatched entry is a named gap', () => {
  const control = scan(supplyRoot({ pnpmLock: PNPM_BASE +
    ['snapshots:', '', '  express@4.18.2:', '    dev: false', '']
      .join('\n') }));
  assert.equal(control.exitCode, 0, JSON.stringify(control.gaps));

  const unmatched = scan(supplyRoot({ pnpmLock: PNPM_BASE +
    ['snapshots:', '', '  express@4.18.2:', '    dev: false', '',
      '  evil@9.9.9:', '    dev: false', ''].join('\n') }));
  assert.equal(unmatched.exitCode, 10);
  assert.ok(unmatched.gaps.some((g) => g.scope === 'pnpm-lock' &&
    /snapshots entry evil@9\.9\.9/.test(g.reason)));
});

test('r23c S8 importedPackages caps are named gaps', () => {
  // Oversized source file.
  const big = supplyRoot();
  write(big, 'src/big.js',
    "const evil = require('evil');\n//" + 'x'.repeat(1024 * 1024));
  const bigReport = scan(big);
  assert.equal(bigReport.exitCode, 10);
  assert.ok(bigReport.gaps.some((g) =>
    g.scope === 'import-reachability' && /over 1048576/.test(g.reason)));

  // File cap (injected bound; production bound is 20000).
  const many = tmp();
  for (let i = 0; i < 3; i += 1) {
    write(many, 'src/f' + i + '.js', 'module.exports = ' + i + ';\n');
  }
  const capped = supply.importedPackages(many, 2);
  assert.ok(capped.gaps.some((g) => /source-file cap/.test(g.reason)));
  const uncapped = supply.importedPackages(many, 10);
  assert.deepEqual(uncapped.gaps, []);

  // Depth cap.
  const deep = tmp();
  let dir = deep;
  for (let i = 0; i < 105; i += 1) dir = path.join(dir, 'd');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'deep.js'),
    "const evil = require('evil');\n");
  const deepResult = supply.importedPackages(deep);
  assert.ok(deepResult.gaps.some((g) =>
    /deeper than 100/.test(g.reason)));

  // Unreadable directory (root ignores permission bits).
  if (!process.getuid || process.getuid() !== 0) {
    const locked = tmp();
    write(locked, 'src/app.js', 'module.exports = 1;\n');
    const secretDir = path.join(locked, 'locked');
    fs.mkdirSync(secretDir);
    fs.writeFileSync(path.join(secretDir, 'x.js'), 'module.exports = 2;\n');
    fs.chmodSync(secretDir, 0o000);
    try {
      const result = supply.importedPackages(locked);
      assert.ok(result.gaps.some((g) => /unreadable/.test(g.reason)));
    } finally {
      fs.chmodSync(secretDir, 0o755);
    }
  }
});

// --- S2/S7 corpus-check ---

test('r23c S2 derived example never waives trivial checks', () => {
  assert.throws(() => corpus.parseDerived(JSON.stringify({
    patterns: [{
      category: 'env-fallback-secrets', regex: 'a',
      example: 'aaaa', note: 'trivial with example',
    }],
  }), ['env-fallback-secrets']), /trivial/);
  // Legit control: literal stack shape with a matching example.
  const ok = corpus.parseDerived(JSON.stringify({
    patterns: [{
      category: 'env-fallback-secrets',
      regex: "requiredEnv\\s*\\(\\s*['\"]UNUSED['\"]",
      example: "requiredEnv('UNUSED')",
      note: 'stack shape probe',
    }],
  }), ['env-fallback-secrets']);
  assert.equal(ok.length, 1);
});

test('r23c S2 skipped trees and code-like files are named gaps', () => {
  const root = tmp();
  write(root, 'src/ok.js', 'module.exports = 1;\n');
  write(root, 'vendor/x.js', 'module.exports = 2;\n');
  write(root, 'dist/y.js', 'module.exports = 3;\n');
  write(root, 'build/z.js', 'module.exports = 4;\n');
  write(root, 'page.html', '<script>1</script>\n');
  write(root, 'config.jsonc', '{}\n');
  write(root, 'doc.mdx', '# hi\n');
  write(root, 'types.d.ts', 'declare const x: number;\n');
  write(root, '.env', 'EXAMPLE=1\n');
  write(root, 'node_modules/pkg/index.js', 'module.exports = 5;\n');
  const { files, gaps } = corpus.collectFiles(root, new Set());
  assert.deepEqual(files, ['src/ok.js']);
  const scopes = gaps.map((g) => g.scope);
  for (const scope of ['vendor', 'dist', 'build', 'page.html',
    'config.jsonc', 'doc.mdx', 'types.d.ts', '.env']) {
    assert.ok(scopes.includes(scope), 'gap names ' + scope);
  }
  assert.ok(!scopes.some((s) => s.startsWith('node_modules')),
    'dependency tree excluded by design, not a gap');

  // Legit control: clean tree, no gaps.
  const clean = tmp();
  write(clean, 'src/ok.js', 'module.exports = 1;\n');
  const cleanResult = corpus.collectFiles(clean, new Set());
  assert.deepEqual(cleanResult.gaps, []);
  assert.deepEqual(cleanResult.files, ['src/ok.js']);

  // Scan surface: vendor tree makes the sweep incomplete (10).
  const derivedPath = write(tmp(), 'derived.json', JSON.stringify({
    patterns: [{
      category: 'env-fallback-secrets',
      regex: "requiredEnv\\s*\\(\\s*['\"]UNUSED['\"]",
      note: 'stack shape probe',
    }],
  }));
  const report = corpus.scanDefaults(root, { derivedPath });
  assert.equal(report.exitCode, 10);
  assert.ok(report.gaps.some((g) => g.scope === 'vendor'));
});

test('r23c S7 corpus/derived reads are bounded and refuse symlinks', () => {
  const target = tmp();
  write(target, 'src/ok.js', 'module.exports = 1;\n');
  const derivedBody = JSON.stringify({
    patterns: [{
      category: 'env-fallback-secrets',
      regex: "requiredEnv\\s*\\(\\s*['\"]UNUSED['\"]",
      note: 'stack shape probe',
    }],
  });
  const derivedPath = write(tmp(), 'derived.json', derivedBody);
  // Legit control scans.
  assert.equal(corpus.scanDefaults(target, { derivedPath }).exitCode, 0);

  const linkPath = path.join(tmp(), 'derived-link.json');
  fs.symlinkSync(derivedPath, linkPath);
  assert.throws(() => corpus.scanDefaults(target,
    { derivedPath: linkPath }), /not a symlink/);

  const hugePath = write(tmp(), 'derived-huge.json',
    derivedBody + ' '.repeat(1024 * 1024));
  assert.throws(() => corpus.scanDefaults(target,
    { derivedPath: hugePath }), /exceeds/);

  // Symlinked skill-dir is unreadable, never followed.
  const skillLink = path.join(tmp(), 'skill-link');
  fs.symlinkSync(corpus.DEFAULT_SKILL_DIR, skillLink);
  const validated = corpus.validateCorpus(skillLink);
  assert.equal(validated.ok, false);
  assert.equal(validated.unreadable, true);
  // Legit control validates.
  assert.equal(corpus.validateCorpus(corpus.DEFAULT_SKILL_DIR).ok, true);
});

// --- S3 pre-check ---

function gitRepo() {
  const root = tmp();
  const git = (args) => spawnSync('git', ['-C', root, ...args],
    { encoding: 'utf8' });
  git(['init', '-q']);
  git(['config', 'user.email', 'fixture@example.invalid']);
  git(['config', 'user.name', 'Fixture']);
  write(root, 'a.js', 'module.exports = 1;\n');
  git(['add', 'a.js']);
  git(['commit', '-qm', 'init']);
  return { root, git };
}

test('r23c S3 pre-check diff names untracked files, zero scanned is 10', () => {
  const fakeKey = 'AKIA' + 'A1'.repeat(8);
  const { root } = gitRepo();
  write(root, 'evil.js', "const k = '" + fakeKey + "';\n");
  const untracked = run('pre-check.js', ['diff', '--root', root]);
  assert.equal(untracked.status, 10, untracked.stdout);
  const report = JSON.parse(untracked.stdout);
  assert.ok(report.skipped.some((s) => s.file === 'evil.js' &&
    /untracked/.test(s.reason)));
  assert.ok(!untracked.stdout.includes(fakeKey),
    'secret value never echoed');

  // Zero scanned (clean tree, empty diff) is incomplete, not clean.
  const clean = gitRepo();
  const empty = run('pre-check.js', ['diff', '--root', clean.root]);
  assert.equal(empty.status, 10);
  assert.ok(JSON.parse(empty.stdout).skipped.some((s) =>
    /zero files scanned/.test(s.reason)));

  // Legit control: a tracked clean change scans and exits 0.
  write(clean.root, 'a.js', 'module.exports = 1;\nmodule.exports.x = 2;\n');
  const changed = run('pre-check.js', ['diff', '--root', clean.root]);
  assert.equal(changed.status, 0, changed.stdout);

  // --diff-file: empty is 10, a clean added line is 0.
  const emptyDiff = write(tmp(), 'empty.diff', '');
  assert.equal(run('pre-check.js',
    ['diff', '--root', clean.root, '--diff-file', emptyDiff]).status, 10);
  const cleanDiff = write(tmp(), 'clean.diff', [
    'diff --git a/a.js b/a.js',
    '--- a/a.js',
    '+++ b/a.js',
    '@@ -1 +1,2 @@',
    ' module.exports = 1;',
    '+module.exports.x = 2;',
    '',
  ].join('\n'));
  assert.equal(run('pre-check.js',
    ['diff', '--root', clean.root, '--diff-file', cleanDiff]).status, 0);
});

// --- S4 contract-diff ---

const TOOL = { name: 'get_order',
  inputSchema: { type: 'object', properties: {} } };

test('r23c S4 contract-diff dual and unknown surfaces', () => {
  assert.throws(() => contract.diffContracts(
    { tools: [TOOL], result: { tools: [] } },
    { tools: [TOOL] }), /both tools and result\.tools/);

  const emptied = contract.diffContracts(
    { tools: [TOOL], prompts: [{ name: 'p' }] },
    { tools: [TOOL], prompts: [] });
  assert.ok(emptied.breaking.some((c) =>
    c.kind === 'unhandled-surface-change' &&
    c.path === 'surface:prompts'));

  const resourcesGone = contract.diffContracts(
    { result: { tools: [TOOL], resources: [{ uri: 'x://y' }] } },
    { result: { tools: [TOOL] } });
  assert.ok(resourcesGone.breaking.some((c) =>
    c.path === 'surface:result.resources'));

  // Legit controls: identical unknown surface is not a change,
  // and a captured MCP tools/list response (envelope + pagination)
  // diffs as just its tools.
  const identical = contract.diffContracts(
    { tools: [TOOL], prompts: [{ name: 'p' }] },
    { tools: [TOOL], prompts: [{ name: 'p' }] });
  assert.deepEqual(identical.breaking, []);
  const listResponse = contract.diffContracts(
    { jsonrpc: '2.0', id: 1,
      result: { tools: [TOOL], nextCursor: 'page-1' } },
    { jsonrpc: '2.0', id: 2,
      result: { tools: [TOOL], nextCursor: 'page-2' } });
  assert.deepEqual(listResponse.breaking, []);
});

// --- S5 design-notes ---

test('r23c S5 design-notes empty --require is invalid (64)', () => {
  const root = tmp();
  assert.throws(() => designNotes.validateNotes(root,
    { required: [] }), /empty required set/);
  const cli = run('design-notes.js',
    ['validate', '--root', root, '--require=,']);
  assert.equal(cli.status, 64, cli.stdout + cli.stderr);
  // Legit control: a named required note on an empty root is
  // incomplete (10), not invalid.
  const control = run('design-notes.js',
    ['validate', '--root', root, '--require', 'context']);
  assert.equal(control.status, 10);
});

// --- S6 case-insensitive skip dirs ---

test('r23c S6 skip dirs match case-insensitively', () => {
  const root = tmp();
  write(root, 'package.json', JSON.stringify({
    name: 'fixture', dependencies: { express: '^4.18.0' },
  }));
  write(root, 'src/app.js', "const express = require('express');\n");
  write(root, 'Node_Modules/evil/index.js', 'module.exports = 1;\n');
  write(root, 'VENDOR/lib.js', 'module.exports = 2;\n');
  const classified = stackClassify.classify(root);
  assert.ok(classified.gaps.some((g) =>
    /skipped directory not inspected: Node_Modules/.test(g)));
  assert.ok(classified.gaps.some((g) =>
    /skipped directory not inspected: VENDOR/.test(g)));

  const skillRoot = tmp();
  write(skillRoot, 'SKILL.md', '---\nname: x\ndescription: y\n---\n# X\n');
  write(skillRoot, 'Node_Modules/evil.js', 'process.exit(1);\n');
  const audit = skillAudit.auditSkillTree(skillRoot);
  assert.ok(audit.gaps.some((g) => g.scope === 'Node_Modules'));
  assert.ok(!audit.leads.some((l) =>
    l.file === 'Node_Modules/evil.js'),
    'skipped tree is a gap, not routed first-party code');
});

// --- S9 bounded hook stdin ---

function hookEnv(home) {
  const env = { ...process.env, HOME: home,
    CLAUDE_CONFIG_DIR: path.join(home, '.claude') };
  for (const key of ['PLUGIN_DATA', 'COPILOT_PLUGIN_DATA',
    'QODER_SESSION_ID', 'CODEBUDDY_PLUGIN_ROOT', 'CURSOR_VERSION',
    'CLAUDE_PROJECT_DIR', 'CURSOR_PROJECT_DIR',
    'LOUPE_DEFAULT_MODE']) delete env[key];
  return env;
}
function runHook(hook, input, home) {
  return spawnSync(process.execPath,
    [path.join(ROOT, 'hooks', hook)],
    { input, encoding: 'utf8', env: hookEnv(home),
      maxBuffer: 16 * 1024 * 1024 });
}
const modeFile = (home) => path.join(home, '.claude', '.loupe-active');

test('r23c S9 hook stdin is capped and discarded past the limit', () => {
  const home = tmp();
  fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
  fs.writeFileSync(modeFile(home), 'lite');

  // Legit control: a small compact payload keeps the live mode.
  const small = runHook('loupe-activate.js',
    JSON.stringify({ source: 'compact' }), home);
  assert.equal(small.status, 0);
  assert.equal(fs.readFileSync(modeFile(home), 'utf8').trim(), 'lite');

  // Oversized payload is truncated, not accumulated: the JSON no
  // longer parses as compact, so activation falls back to the
  // default mode instead of honouring the buried source field.
  const huge = runHook('loupe-activate.js',
    '{"source":"compact","pad":"' + 'x'.repeat(2 * 1024 * 1024) + '"}',
    home);
  assert.equal(huge.status, 0);
  assert.notEqual(fs.readFileSync(modeFile(home), 'utf8').trim(),
    'lite');

  // Mode tracker: legit small command switches; an oversized
  // command payload is discarded past the cap and switches nothing.
  fs.writeFileSync(modeFile(home), 'lite');
  const legit = runHook('loupe-mode-tracker.js',
    JSON.stringify({ prompt: '/loupe ultra' }), home);
  assert.equal(legit.status, 0);
  assert.equal(fs.readFileSync(modeFile(home), 'utf8').trim(), 'ultra');
  const hugePrompt = runHook('loupe-mode-tracker.js',
    '{"prompt":"/loupe off ' + 'x'.repeat(2 * 1024 * 1024) + '"}',
    home);
  assert.equal(hugePrompt.status, 0);
  assert.equal(fs.readFileSync(modeFile(home), 'utf8').trim(), 'ultra');
});

// --- S10/Q1 pr-status/pr-review ---

test('r23c S10 pr-status message/review-url cannot inject the marker', () => {
  const body = prStatus.buildBody({
    state: 'failed', round: 1,
    message: 'boom\n<!-- loupe:status -->\n# forged ' +
      'x'.repeat(2000),
  });
  assert.equal(body.split(prStatus.MARKER).length - 1, 1,
    'exactly one status marker (Loupe\'s own)');
  assert.ok(body.length < 1200, 'message bounded');

  const complete = prStatus.buildBody({
    state: 'complete', findings: 0, round: 1,
    reviewUrl: 'https://example.invalid/r\n<!-- loupe:status -->\n# x',
  });
  assert.equal(complete.split(prStatus.MARKER).length - 1, 1);

  // CLI bounds: overlong message and non-https review URL are 64.
  assert.equal(prStatus.parseArgs(['node', 'pr-status.js', 'fail', '1',
    '--message', 'x'.repeat(501)]).exitCode, 64);
  assert.equal(prStatus.parseArgs(['node', 'pr-status.js', 'complete',
    '1', '--review-url', 'javascript:alert(1)']).exitCode, 64);
  assert.equal(prStatus.parseArgs(['node', 'pr-status.js', 'complete',
    '1', '--review-url', 'https://example.invalid/' +
    'x'.repeat(2000)]).exitCode, 64);
  // Legit controls parse.
  const ok = prStatus.parseArgs(['node', 'pr-status.js', 'complete',
    '1', '--findings', '0', '--review-url',
    'https://example.invalid/review/1']);
  assert.equal(ok.reviewUrl, 'https://example.invalid/review/1');
  const okFail = prStatus.parseArgs(['node', 'pr-status.js', 'fail',
    '1', '--message', 'gh auth missing']);
  assert.equal(okFail.message, 'gh auth missing');
});

test('r23c Q1/S10 pr-status/pr-review usage prints once, bad args 64', () => {
  for (const script of ['pr-status.js', 'pr-review.js']) {
    const help = run(script, ['--help']);
    assert.equal(help.status, 0, script);
    assert.equal((help.stdout.match(/Usage:/g) || []).length, 1,
      script + ' --help prints usage once');
    const bad = run(script, ['bogus-command']);
    assert.equal(bad.status, 64, script);
    assert.equal(((bad.stdout + bad.stderr).match(/Usage:/g) || [])
      .length, 1, script + ' bad args print usage once');
  }
});

// --- Q5 package scripts ---

test('r23c Q5 package.json script entries exist', () => {
  const pkg = JSON.parse(fs.readFileSync(
    path.join(ROOT, 'package.json'), 'utf8'));
  for (const name of ['check-deps', 'pr-status', 'pr-review']) {
    assert.equal(pkg.scripts[name],
      'node scripts/' + name + '.js', name);
    assert.ok(fs.existsSync(path.join(ROOT, 'scripts',
      name + '.js')));
  }
});

// --- Q2/Q6 design ---

function adr(number, status, extra) {
  return '# ADR-' + String(number).padStart(4, '0') + ': Decision ' +
    number + '\nStatus: ' + status + '\nDate: 2026-01-01\n' +
    (extra || '') +
    (status === 'accepted' ? 'Revisit-when: trigger\n' : '') +
    '\n## Context\nContext.\n\n## Decision\nDecision.\n\n' +
    '## Consequences\nConsequences.\n' +
    (status === 'accepted'
      ? '\n## Confirmation\nChecked by review.\n' : '');
}

test('r23c Q2 ADR Supersedes refs normalize like titles', () => {
  const root = tmp();
  const dir = path.join(root, '.loupe', 'decisions');
  write(root, '.loupe/decisions/0001-old.md',
    adr(1, 'superseded', 'Superseded-by: ADR-2\n'));
  write(root, '.loupe/decisions/0002-new.md',
    adr(2, 'accepted', 'Supersedes: ADR-1\n'));
  const loaded = design.loadDecisions(dir, { root });
  assert.deepEqual(loaded.errors, []);
  assert.equal(loaded.adrs.find((a) => a.id === 'ADR-0002')
    .refs.supersedes, 'ADR-0001');

  // Control: a genuinely unreciprocated ref still errors.
  const broken = tmp();
  write(broken, '.loupe/decisions/0002-new.md',
    adr(2, 'accepted', 'Supersedes: ADR-0001\n'));
  write(broken, '.loupe/decisions/0001-old.md',
    adr(1, 'accepted'));
  const brokenLoaded = design.loadDecisions(
    path.join(broken, '.loupe', 'decisions'), { root: broken });
  assert.ok(brokenLoaded.errors.some((e) =>
    /does not declare Superseded-by/.test(e)));
});

test('r23c Q6 design nonexistent --root is clean 64 everywhere', () => {
  const missing = path.join(tmp(), 'no-such-root');
  const decisions = run('design.js',
    ['decisions', 'validate', '--root', missing]);
  assert.equal(decisions.status, 64);
  assert.match(decisions.stderr, /--root does not exist/);
  assert.doesNotMatch(decisions.stderr, /ENOENT/);

  const baseline = run('design.js',
    ['baseline', 'check', '--root', missing,
      '--findings', 'findings.json']);
  assert.equal(baseline.status, 64);
  assert.match(baseline.stderr, /--root does not exist/);
  assert.doesNotMatch(baseline.stderr, /ENOENT/);

  // Legit control: existing root with zero records is 10.
  const empty = run('design.js',
    ['decisions', 'validate', '--root', tmp()]);
  assert.equal(empty.status, 10);
});
