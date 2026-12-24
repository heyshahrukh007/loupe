'use strict';
// Round 24 group C regression tests. Each pin has a legit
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
const prStatus = require('../scripts/pr-status');
const stackClassify = require('../scripts/stack-classify');
const checkDeps = require('../scripts/check-deps');
const structural = require('../scripts/structural-diff');
const evalCheck = require('../scripts/eval-check');
const cursorHooks = require('../scripts/cursor-hooks');

const tmpDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r24c-'));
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

// --- Ponytail M5: prerelease leading zeros ---
test('r24c M5 prerelease leading zeros normalize symmetrically', () => {
  assert.equal(supply.normalizeVersion('1.0.0-alpha.01'),
    '1.0.0-alpha.1');
  assert.equal(supply.semverCompare('1.0.0-alpha.01',
    '1.0.0-alpha.1'), 0);
  assert.equal(supply.semverCompare('1.0.0-alpha.1',
    '1.0.0-alpha.01'), 0);
  // Antisymmetry on unequal numerics, both spellings.
  assert.equal(supply.semverCompare('1.0.0-alpha.02',
    '1.0.0-alpha.1'), 1);
  assert.equal(supply.semverCompare('1.0.0-alpha.1',
    '1.0.0-alpha.02'), -1);
  // OSV matching both directions.
  const osv = (versions) => supply.parseOsv(JSON.stringify({
    vulns: [{ id: 'X', affected: [{ package: {
      name: 'evil-pkg', ecosystem: 'npm' }, versions }] }],
  }))[0];
  assert.equal(supply.osvMatches(osv(['1.0.0-alpha.1']),
    { name: 'evil-pkg', version: '1.0.0-alpha.01' }), true);
  assert.equal(supply.osvMatches(osv(['1.0.0-alpha.01']),
    { name: 'evil-pkg', version: '1.0.0-alpha.1' }), true);
  // Legit control: a different prerelease does not match.
  assert.equal(supply.osvMatches(osv(['1.0.0-alpha.2']),
    { name: 'evil-pkg', version: '1.0.0-alpha.01' }), false);
});

// --- Ponytail M6: inconsistent install state ---
test('r24c M6 inconsistent install state rejected, no data loss', () => {
  const home = tmp();
  const env = { ...process.env, XDG_CONFIG_HOME: home };
  const script = `
    const pc = require(${JSON.stringify(
      path.join(ROOT, 'scripts', 'ponytail-config.js'))});
    try {
      const r = pc.restoreLoupeManagedDefaultMode('user');
      console.log(JSON.stringify(r));
    } catch (e) { console.log('THREW: ' + e.message); }`;
  const configDir = path.join(home, 'ponytail');
  write(home, 'ponytail/config.json',
    JSON.stringify({ defaultMode: 'full' }));
  const state = {
    schemaVersion: 2, managedDefaultMode: 'full',
    previousConfigExisted: true,
    previousDefaultModePresent: true, scopes: ['user'],
    restoreOnFinalUninstall: true,
  };
  write(home, 'ponytail/loupe-install-state.json',
    JSON.stringify(state));
  const run = spawnSync(process.execPath, ['-e', script],
    { encoding: 'utf8', env });
  assert.match(run.stdout, /THREW: .*inconsistent/);
  // Nothing restored, nothing deleted.
  assert.deepEqual(JSON.parse(fs.readFileSync(
    path.join(configDir, 'config.json'), 'utf8')),
    { defaultMode: 'full' });
  assert.ok(fs.existsSync(
    path.join(configDir, 'loupe-install-state.json')));
  // Legit control: consistent state restores the original.
  write(home, 'ponytail/loupe-install-state.json', JSON.stringify(
    { ...state, previousDefaultMode: 'lite' }));
  const ok = spawnSync(process.execPath, ['-e', script],
    { encoding: 'utf8', env });
  assert.match(ok.stdout, /"restored":true/);
  assert.deepEqual(JSON.parse(fs.readFileSync(
    path.join(configDir, 'config.json'), 'utf8')),
    { defaultMode: 'lite' });
});

// --- S1: bare imports, svelte/vue/mdx, symlinks ---
test('r24c S1 bare/svelte/vue/mdx imports count; symlinks gap', () => {
  const root = tmp();
  write(root, 'src/a.js', "import 'evil-pkg';\n");
  write(root, 'src/B.svelte',
    "<script>import x from 'svelte-pkg';</script>\n");
  write(root, 'src/C.vue',
    "<script>import y from 'vue-pkg';</script>\n");
  write(root, 'src/d.mdx', "import z from 'mdx-pkg';\n");
  write(root, 'src/e.js', "const ok = require('legit-pkg');\n");
  const result = supply.importedPackages(root);
  for (const name of ['evil-pkg', 'svelte-pkg', 'vue-pkg',
    'mdx-pkg', 'legit-pkg']) {
    assert.ok(result.imported.has(name), name);
  }
  assert.equal(result.gaps.length, 0);
  // Symlinked source file + dir are named gaps, not followed.
  const outside = tmp();
  write(outside, 'hidden.js', "import 'hidden-pkg';\n");
  fs.symlinkSync(path.join(outside, 'hidden.js'),
    path.join(root, 'src', 'link.js'));
  fs.symlinkSync(outside, path.join(root, 'src', 'linkdir'));
  const linked = supply.importedPackages(root);
  assert.ok(!linked.imported.has('hidden-pkg'));
  assert.ok(linked.gaps.some((g) =>
    /symlinked source/.test(g.reason) &&
    g.reason.includes('link.js')), JSON.stringify(linked.gaps));
});

// --- S2/S3: corpus gaps + derived shape ---
function corpusTarget() {
  const root = tmp();
  write(root, 'src/app.js', 'const x = 1;\n');
  const derived = write(root, 'derived.json', JSON.stringify({
    patterns: [{ category: 'cors-wildcard',
      regex: 'allowAnyOrigin\\s*:\\s*true', note: 'stack shape' }],
  }));
  return { root, derived };
}
test('r24c S2 corpus skipped trees/files are named gaps', () => {
  const { root, derived } = corpusTarget();
  for (const dir of ['out', 'coverage', '.next', '.turbo',
    '.cache']) {
    write(root, dir + '/config.js', 'const secret = 1;\n');
  }
  for (const file of ['main.hcl', 'cfg.json5', 'Info.plist',
    'web.config', 'app.yaml.bak', 'bundle.js.map']) {
    write(root, file, 'x\n');
  }
  const report = corpus.scanDefaults(root,
    { derivedPath: derived });
  const scopes = report.gaps.map((g) => g.scope);
  for (const dir of ['out', 'coverage', '.next', '.turbo',
    '.cache']) {
    assert.ok(scopes.includes(dir), dir + ' in ' + scopes);
  }
  for (const file of ['main.hcl', 'cfg.json5', 'Info.plist',
    'web.config', 'app.yaml.bak', 'bundle.js.map']) {
    assert.ok(scopes.includes(file), file + ' in ' + scopes);
  }
  // Legit control: plain tree scans clean, no gaps.
  const clean = corpusTarget();
  const cleanReport = corpus.scanDefaults(clean.root,
    { derivedPath: clean.derived });
  assert.equal(cleanReport.gaps.length, 0,
    JSON.stringify(cleanReport.gaps));
  assert.equal(cleanReport.exitCode, 0);
});

test('r24c S3 generic derived patterns cannot satisfy coverage', () => {
  for (const regex of ['abcd', 'test', 'password', 'a+b+c+d+',
    '[a][b][c][d]']) {
    assert.throws(() => corpus.parseDerived(JSON.stringify({
      patterns: [{ category: 'cors-wildcard', regex, note: 'n' }],
    }), ['cors-wildcard']), /not stack-shaped/, regex);
  }
  // Legit controls: stack shapes pass.
  for (const regex of ['allowAnyOrigin\\s*:\\s*true',
    'PASSWORD\\s*=\\s*"?hunter2', 'JWT_SECRET\\s*=',
    'requiredEnv\\s*\\(\\s*[\'"]UNUSED', 'jwtSecret']) {
    const parsed = corpus.parseDerived(JSON.stringify({
      patterns: [{ category: 'cors-wildcard', regex, note: 'n' }],
    }), ['cors-wildcard']);
    assert.equal(parsed.length, 1, regex);
  }
});

// --- S4: pr-status review URL credentials ---
test('r24c S4 review URL credentials rejected/redacted', () => {
  for (const url of [
    'https://user:pass@example.invalid/review',
    'https://token@example.invalid/review',
    'https://example.invalid/review?token=abc123',
    'https://example.invalid/review?api_key=abc123',
    'https://example.invalid/review#access_token=abc123',
  ]) {
    assert.equal(prStatus.isValidReviewUrl(url), false, url);
    const body = prStatus.buildBody({ state: 'complete',
      findings: 0, round: 1, reviewUrl: url });
    assert.ok(!body.includes('abc123'), url);
    assert.ok(!body.includes('pass@'), url);
  }
  assert.equal(prStatus.parseArgs(['node', 'pr-status.js',
    'complete', '1', '--review-url',
    'https://example.invalid/r?token=abc']).exitCode, 64);
  // Legit control: plain + benign query URLs pass and echo.
  assert.equal(prStatus.isValidReviewUrl(
    'https://example.invalid/review?page=2'), true);
  const body = prStatus.buildBody({ state: 'complete',
    findings: 0, round: 1,
    reviewUrl: 'https://example.invalid/review?page=2' });
  assert.ok(body.includes('https://example.invalid/review?page=2'));
});

// --- S5: stack-classify MCP content signal ---
test('r24c S5 MCP content routes integrations+authz packs', () => {
  const root = tmp();
  write(root, 'package.json', JSON.stringify({ name: 'x' }));
  write(root, 'src/index.ts',
    'const server = new McpServer({ name: "x" });\n' +
    'server.tool("run", async () => {});\n');
  const report = stackClassify.classify(root);
  assert.ok(report.packs.includes('review-integrations'),
    JSON.stringify(report.packs));
  assert.ok(report.packs.includes('review-authz'));
  assert.ok(report.signals.some((s) => s.id === 'mcp-content'));
  // Legit control: plain source does not route MCP packs.
  const plain = tmp();
  write(plain, 'package.json', JSON.stringify({ name: 'x' }));
  write(plain, 'src/index.ts', 'export const x = 1;\n');
  const plainReport = stackClassify.classify(plain);
  assert.ok(!plainReport.signals.some(
    (s) => s.id === 'mcp-content'));
});

// --- S7: check-deps loader reaches ---
test('r24c S7 Worker/importScripts/global.require/meta.resolve', () => {
  const specs = (src) => checkDeps.scanSpecifiers(src);
  assert.deepEqual(specs("new Worker('evil-pkg')"), ['evil-pkg']);
  assert.deepEqual(specs("importScripts('evil-pkg', './b.js')"),
    ['evil-pkg', './b.js']);
  assert.deepEqual(specs("globalThis.require('evil-pkg')"),
    ['evil-pkg']);
  assert.deepEqual(specs("global.require('evil-pkg')"),
    ['evil-pkg']);
  assert.deepEqual(specs("import.meta.resolve('evil-pkg')"),
    ['evil-pkg']);
  assert.ok(specs('new Worker(new URL("./w.js", import.meta.url))')
    .includes(checkDeps.NON_LITERAL_SPECIFIER));
  assert.ok(specs('importScripts(name)')
    .includes(checkDeps.NON_LITERAL_SPECIFIER));
  // Legit controls: relative worker, meta.url, builtin require.
  assert.deepEqual(specs("new Worker('./worker.js')"),
    ['./worker.js']);
  assert.deepEqual(specs('const u = import.meta.url;'), []);
  assert.deepEqual(specs("globalThis.require('node:fs')"),
    ['node:fs']);
});

// --- S8: hooks truncation surfaced, bounded config read ---
test('r24c S8 oversized hook payload surfaces truncation', () => {
  const home = tmp();
  fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
  const modeFile = path.join(home, '.claude', '.loupe-active');
  fs.writeFileSync(modeFile, 'ultra');
  const env = { ...process.env, HOME: home,
    XDG_CONFIG_HOME: path.join(home, '.config') };
  delete env.CURSOR_VERSION; delete env.PLUGIN_DATA;
  delete env.QODER_SESSION_ID; delete env.CLAUDE_PLUGIN_ROOT;
  delete env.COPILOT_PLUGIN_DATA; delete env.CODEBUDDY_PLUGIN_ROOT;
  const runHook = (hook, input) => spawnSync(process.execPath,
    [path.join(ROOT, 'hooks', hook)],
    { input, encoding: 'utf8', env,
      maxBuffer: 16 * 1024 * 1024 });
  const huge = runHook('loupe-mode-tracker.js',
    '{"prompt":"/loupe off ' + 'x'.repeat(2 * 1024 * 1024) + '"}');
  assert.equal(huge.status, 0);
  assert.match(huge.stderr, /truncated.*not processed/);
  // Legit control: small command still works, no stderr note.
  const small = runHook('loupe-mode-tracker.js',
    JSON.stringify({ prompt: '/loupe off' }));
  assert.equal(small.status, 0);
  assert.ok(!/truncated/.test(small.stderr));
  // Bounded cursor-hooks config read.
  const big = write(tmp(), 'hooks.json',
    '{"hooks":{},"pad":"' + 'x'.repeat(1024 * 1024) + '"}');
  assert.throws(() => cursorHooks.readConfig(big),
    /exceeds 1048576 bytes/);
});

// --- Ponytail S1: structural snapshot validation ---
test('r24c structural generatedAt/boundary/modules validated', () => {
  const snap = (overrides = {}) => ({
    version: 1, kind: 'structural-baseline',
    generatedAt: '2026-01-01T00:00:00.000Z',
    filesInspected: { entryPoints: 1, boundaries: 1 },
    entryPoints: [], boundaryFindings: [],
    modules: [{ module: 'src', ca: 1, ce: 1, instability: 0.5 }],
    gaps: [], ...overrides,
  });
  assert.deepEqual(structural.validateSnapshot(snap(), 'old'), []);
  for (const bad of [
    snap({ generatedAt: undefined }),
    snap({ generatedAt: 'not-a-date' }),
    snap({ generatedAt: '2026-02-30T00:00:00Z' }),
    snap({ boundaryFindings: [{ ruleId: '', component: 'c',
      invariant: 'i' }] }),
    snap({ boundaryFindings: [{ ruleId: 'r', component: ' ',
      invariant: 'i' }] }),
    snap({ modules: [{ module: '', ca: 1, ce: 1,
      instability: 0.5 }] }),
    snap({ modules: [{ module: 'src', ca: -1, ce: 1,
      instability: 0.5 }] }),
    snap({ modules: [{ module: 'src', ca: 1.5, ce: 1,
      instability: 0.5 }] }),
    snap({ modules: [{ module: 'src', ca: 1, ce: 1,
      instability: 1.5 }] }),
  ]) {
    assert.ok(structural.validateSnapshot(bad, 'old').length > 0,
      JSON.stringify(bad));
  }
});

// --- Ponytail S3: eval ablation missing results ---
test('r24c eval ablation missing results cannot earn context', () => {
  const root = tmp();
  const evals = path.join(root, 'evals');
  const writeCase = (id, kind, expected) => {
    write(evals, id + '/fixture.js', '// fixture\n');
    write(evals, id + '/case.json', JSON.stringify({
      id, title: id, skill: 'review-authz', domain: 'authz',
      kind, prompt: 'Review.', fixtures: ['fixture.js'],
      expected }));
  };
  writeCase('vuln', 'vulnerable', { trigger: true, finding: true,
    verdicts: ['confirmed'],
    severity: { min: 'HIGH', max: 'CRITICAL' } });
  writeCase('safe', 'safe-lookalike', { trigger: true,
    finding: false, verdicts: ['refuted', 'none'],
    severity: { min: 'NONE', max: 'LOW' } });
  const perfect = [
    { caseId: 'vuln', triggered: true, finding: true,
      verdict: 'confirmed', severity: 'HIGH' },
    { caseId: 'safe', triggered: true, finding: false,
      verdict: 'refuted', severity: 'NONE' },
  ];
  const weak = [
    { caseId: 'vuln', triggered: true, finding: false,
      verdict: 'none', severity: 'NONE' },
    { caseId: 'safe', triggered: true, finding: false,
      verdict: 'refuted', severity: 'NONE' },
  ];
  const results = (name, rows, mode) => write(root, name,
    JSON.stringify({ run: { skillMode: mode, model: 'fixture-model' }, results: rows }));
  // Legit control: complete both sides, skill helps -> earns.
  const full = evalCheck.ablation(evals,
    results('with.json', perfect, 'with-skill'),
    results('without.json', weak, 'without-skill'));
  assert.equal(full.earnsContext, true);
  // Missing on either side forces false.
  const missingWith = evalCheck.ablation(evals,
    results('with-missing.json', perfect.slice(0, 1),
      'with-skill'),
    results('without2.json', weak, 'without-skill'));
  assert.equal(missingWith.earnsContext, false);
  const missingWithout = evalCheck.ablation(evals,
    results('with2.json', perfect, 'with-skill'),
    results('without-missing.json', weak.slice(0, 1),
      'without-skill'));
  assert.equal(missingWithout.earnsContext, false);
});

// --- Ponytail S5: cursor-hooks isLoupeHook scoped ---
test('r24c isLoupeHook scoped to own root/stable suffix', () => {
  const is = (command) => cursorHooks.isLoupeHook({ command });
  assert.equal(is('node "/x/hooks/loupe-activate.js"'), false);
  assert.equal(is('node "/evil-notloupe/hooks/loupe-activate.js"'),
    false);
  assert.equal(is('node "/old/loupe/hooks/loupe-evil.js"'), false);
  // Legit controls: own root and moved-checkout suffix.
  assert.equal(is('node "' + ROOT +
    '/hooks/loupe-activate.js"'), true);
  assert.equal(is('node "/old/loupe/hooks/loupe-activate.js"'),
    true);
  assert.equal(is(
    'node "/old/loupe-r22/hooks/loupe-mode-tracker.js"'), true);
  assert.equal(is('node "/x/hooks/ponytail-activate.js"'), false);
});
