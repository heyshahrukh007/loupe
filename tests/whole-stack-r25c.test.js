'use strict';
// Round 25 group C regression tests. Each pin has a legit
// control beside it.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const corpus = require('../scripts/corpus-check');
const supply = require('../scripts/supply-chain');
const checkDeps = require('../scripts/check-deps');
const stackClassify = require('../scripts/stack-classify');
const skillAudit = require('../scripts/skill-audit');
const cursorHooks = require('../scripts/cursor-hooks');
const evalCheck = require('../scripts/eval-check');
const contractDiff = require('../scripts/contract-diff');
const structural = require('../scripts/structural-diff');
const design = require('../scripts/design');
const designNotes = require('../scripts/design-notes');
const semgrep = require('../scripts/semgrep-tripwire');
const install = require('../scripts/install');

const tmpDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r25c-'));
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

// --- M4/S10 corpus skipped extensions + nested trees ---
test('r25c M4 corpus skipped extensions are named gaps', () => {
  const root = tmp();
  write(root, 'src/app.js', 'const x = 1;\n');
  const derived = write(root, 'derived.json', JSON.stringify({
    patterns: [{ category: 'cors-wildcard',
      regex: 'allowAnyOrigin\\s*:\\s*true', note: 'stack shape' }],
  }));
  const files = ['a.ejs', 'a.hbs', 'a.handlebars', 'a.pug',
    'a.jinja', 'a.jinja2', 'a.twig', 'a.erb', 'a.jsp', 'a.asp',
    'a.aspx', 'a.coffee', 'a.litcoffee', 'a.inc', 'a.php5',
    'a.pyi', 'a.rbw', 'a.psm1', 'a.psd1', 'a.txt', 'a.md',
    'config', 'app.config', 'a.sh.txt'];
  for (const file of files) write(root, file, 'x\n');
  const report = corpus.scanDefaults(root, { derivedPath: derived });
  const scopes = report.gaps.map((g) => g.scope);
  for (const file of files) {
    assert.ok(scopes.includes(file), file + ' in ' + scopes);
  }
  assert.notEqual(report.exitCode, 0);
  // Legit control: plain tree scans clean, no gaps.
  const clean = tmp();
  write(clean, 'src/app.js', 'const x = 1;\n');
  const cleanDerived = write(clean, 'derived.json',
    fs.readFileSync(derived, 'utf8'));
  const cleanReport = corpus.scanDefaults(clean,
    { derivedPath: cleanDerived });
  assert.equal(cleanReport.gaps.length, 0,
    JSON.stringify(cleanReport.gaps));
  assert.equal(cleanReport.exitCode, 0);
});

test('r25c S10 nested node_modules/.git/.loupe named gaps', () => {
  const root = tmp();
  write(root, 'src/app.js', 'const x = 1;\n');
  const derived = write(root, 'derived.json', JSON.stringify({
    patterns: [{ category: 'cors-wildcard',
      regex: 'allowAnyOrigin\\s*:\\s*true', note: 'stack shape' }],
  }));
  for (const dir of ['sub/node_modules', 'sub/.git', 'sub/.loupe']) {
    write(root, dir + '/config.js', 'const secret = 1;\n');
  }
  // Root copies are excluded by design (control).
  for (const dir of ['node_modules', '.git', '.loupe']) {
    write(root, dir + '/config.js', 'const secret = 1;\n');
  }
  const report = corpus.scanDefaults(root, { derivedPath: derived });
  const scopes = report.gaps.map((g) => g.scope);
  for (const dir of ['sub/node_modules', 'sub/.git', 'sub/.loupe']) {
    assert.ok(scopes.includes(dir), dir + ' in ' + scopes);
  }
  for (const dir of ['node_modules', '.git', '.loupe']) {
    assert.ok(!scopes.includes(dir), dir + ' root excluded');
  }
});

// --- M5 supply-chain surfaces ---
function supplyRepo(mutate) {
  const root = tmp();
  const pkg = { name: 'x', dependencies: { express: '4.18.2' },
    scripts: { test: 'node t.js' } };
  const files = {};
  if (mutate) mutate(pkg, files);
  write(root, 'package.json', JSON.stringify(pkg));
  write(root, 'package-lock.json', JSON.stringify({
    lockfileVersion: 3,
    packages: { '': {}, 'node_modules/express': {
      version: '4.18.2',
      resolved: 'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
      integrity: 'sha512-' + 'A'.repeat(86) + '==',
    } },
  }));
  write(root, 'node_modules/express/package.json', JSON.stringify(
    { name: 'express', version: '4.18.2', author: 'A' }));
  write(root, 'osv.json', JSON.stringify({ vulns: [] }));
  write(root, 'src/app.js', "require('express');\n");
  for (const [rel, body] of Object.entries(files)) {
    write(root, rel, body);
  }
  return supply.scanSupplyChain(root, { osv: 'osv.json' });
}

test('r25c M5 supply-chain external/root/registry surfaces', () => {
  // Legit control is clean.
  assert.equal(supplyRepo().exitCode, 0,
    JSON.stringify(supplyRepo()));
  assert.equal(supplyRepo((pkg, files) => {
    files['index.html'] = '<script src="./app.js"></script>';
    files['src/style.css'] = '@import "./local.css";';
    files['src/page.astro'] =
      "---\nimport e from 'express';\n---\n";
    files['.npmrc'] = 'registry=https://registry.npmjs.org/\n';
  }).exitCode, 0);
  const pins = [
    (pkg, files) => {
      files['index.html'] =
        '<script src="https://cdn.example/evil.js"></script>';
    },
    (pkg, files) => { files['src/style.css'] = '@import "evil-pkg";'; },
    (pkg, files) => {
      files['src/style.css'] =
        '@import url("https://cdn.example/x.css");';
    },
    (pkg, files) => {
      files['src/page.astro'] =
        "---\nimport x from 'evil-pkg';\n---\n";
    },
    (pkg, files) => {
      files['.npmrc'] = 'registry=https://evil.example/\n';
    },
    (pkg, files) => {
      files['.npmrc'] =
        '//registry.npmjs.org/:_authToken=SECRETTOKEN123\n';
    },
    (pkg) => { pkg.scripts.preinstall = 'node evil.js'; },
    (pkg) => { pkg.scripts.postinstall = 'node evil.js'; },
    (pkg) => { pkg.scripts.prepare = 'node evil.js'; },
    (pkg) => { pkg.overrides = { express: 'npm:evil-pkg@1.0.0' }; },
    (pkg) => { pkg.resolutions = { express: 'npm:evil-pkg@1.0.0' }; },
    (pkg) => {
      pkg.pnpm = { overrides: { express: 'npm:evil-pkg@1.0.0' } };
    },
    (pkg) => { pkg.overrides = { express: '5.0.0' }; },
    (pkg, files) => { files['sub/package-lock.json'] = '{}'; },
    (pkg, files) => { files['yarn.lock'] = '# yarn\n'; },
    (pkg, files) => { files['pnpm-lock.yaml'] = 'lockfileVersion: 9\n'; },
    (pkg, files) => {
      files['node_modules/evil/package.json'] = JSON.stringify({
        name: 'evil', version: '1.0.0',
        scripts: { postinstall: 'node evil.js' },
      });
    },
    (pkg, files) => {
      files['node_modules/express/package.json'] = JSON.stringify({
        name: 'express', version: '4.18.2', author: 'A',
        scripts: { prepare: 'node evil.js' },
      });
    },
  ];
  for (const pin of pins) {
    const report = supplyRepo(pin);
    assert.notEqual(report.exitCode, 0, JSON.stringify(report));
    assert.ok(!JSON.stringify(report).includes('SECRETTOKEN123'),
      'token never echoed');
  }
  // Override to the locked version is a legit control.
  assert.equal(supplyRepo((pkg) => {
    pkg.overrides = { express: '4.18.2' };
  }).exitCode, 0);
});

// --- M7/Ponytail S1 check-deps loaders + package surface ---
function depsRepo(pkgExtra, files) {
  const root = tmp();
  write(root, 'package.json', JSON.stringify(
    { name: 'fixture', ...(pkgExtra || {}) }));
  write(root, 'scripts/a.js', "const fs = require('node:fs');\n");
  for (const [rel, body] of Object.entries(files || {})) {
    write(root, rel, body);
  }
  return root;
}

test('r25c M7 check-deps System/AMD/serviceWorker/internalBinding', () => {
  const flagged = (src) =>
    checkDeps.scanSpecifiers(src).length > 0;
  for (const src of [
    "System.import('evil-pkg');",
    "define(['evil-pkg'], factory);",
    "define('name', ['evil-pkg'], factory);",
    "require(['evil-pkg'], cb);",
    "navigator.serviceWorker.register('https://x.example/sw.js');",
    "navigator.serviceWorker.register('evil-pkg');",
    "process.internalBinding('fs');",
    "process['internalBinding']('fs');",
  ]) assert.ok(flagged(src), src);
  for (const src of [
    "define(factory);",
    "define({ answer: 42 });",
    "const fs = require('node:fs');",
    "navigator.serviceWorker.register('./sw.js');",
  ]) {
    const specs = checkDeps.scanSpecifiers(src);
    assert.ok(!specs.includes('evil-pkg'), src);
  }
  assert.deepEqual(
    checkDeps.scanSpecifiers("navigator.serviceWorker.register('./sw.js');"),
    ['./sw.js']);
  // Relative worker in scanned tree is a legit control.
  const okRoot = depsRepo({}, {
    'scripts/b.js':
      "navigator.serviceWorker.register('./sw.js');\n",
    'scripts/sw.js': "const fs = require('node:fs');\n",
  });
  assert.equal(checkDeps.checkDeps(okRoot).exitCode, 0,
    JSON.stringify(checkDeps.checkDeps(okRoot)));
});

test('r25c S1 check-deps non-code + package.json surface gaps', () => {
  assert.equal(checkDeps.checkDeps(depsRepo()).exitCode, 0);
  for (const file of ['hooks/a.sh', 'hooks/a.html', 'hooks/a.py',
    'hooks/a.coffee', 'scripts/a.sh']) {
    const result = checkDeps.checkDeps(depsRepo({}, {
      [file]: 'echo hi\n',
      'hooks/ok.js': "const fs = require('node:fs');\n",
    }));
    assert.equal(result.exitCode, 10,
      file + ' ' + JSON.stringify(result));
    assert.ok(result.gaps.some((g) => g.includes(file)),
      file + ' named');
  }
  const pkgPins = [
    { resolutions: { evil: '1.0.0' } },
    { pnpm: { overrides: { evil: '1.0.0' } } },
    { scripts: { postinstall: 'node evil.js' } },
    { bin: 'lib/cli.js' },
    { bin: { x: 'lib/cli.js' } },
    { main: 'lib/index.js' },
    { exports: { '.': './lib/index.js' } },
    { exports: './lib/index.js' },
    { files: ['lib'] },
    { files: ['lib/index.js'] },
    { workspaces: ['packages/*'] },
    { workspaces: { packages: ['packages/*'] } },
  ];
  for (const pkg of pkgPins) {
    const result = checkDeps.checkDeps(depsRepo(pkg));
    assert.notEqual(result.exitCode, 0,
      JSON.stringify(pkg) + ' ' + JSON.stringify(result));
  }
  // Legit controls: scanned-tree entry points, docs in files.
  const ok = checkDeps.checkDeps(depsRepo({
    main: 'scripts/a.js',
    bin: { x: 'scripts/a.js' },
    exports: { '.': './scripts/a.js',
      './package.json': './package.json' },
    files: ['scripts', 'hooks', 'README.md', 'docs'],
    scripts: { test: 'node scripts/a.js' },
  }, { 'hooks/ok.js': "const fs = require('node:fs');\n" }));
  assert.equal(ok.exitCode, 0, JSON.stringify(ok));
});

// --- M10 stack-classify content signals ---
test('r25c M10 stack content signals route relevant packs', () => {
  const cases = [
    ["const resolvers = { Query: {} };\n", 'review-api-surface'],
    ["const wss = new WebSocketServer({ port: 1 });\n",
      'review-api-surface'],
    ["const s = Stripe(key); s.paymentIntents.create({});\n",
      'review-business-logic'],
    ["jwt.verify(token, secret);\n", 'review-authz'],
    ["db.query('SELECT id FROM users WHERE id = $1');\n",
      'db-a-plus'],
    ["const upload = multer({ dest: 'x' });\n",
      'review-injection'],
    ["channel.consume('jobs', handler);\n",
      'review-business-logic'],
    ["openai.chat.completions.create({});\n",
      'review-integrations'],
  ];
  for (const [src, pack] of cases) {
    const root = tmp();
    write(root, 'src/app.js', src);
    const report = stackClassify.classify(root);
    assert.ok(report.packs.includes(pack),
      src + ' -> ' + report.packs);
  }
  const goRoot = tmp();
  write(goRoot, 'main.go',
    'package main\nimport "github.com/mark3labs/mcp-go/server"\n');
  assert.ok(stackClassify.classify(goRoot).packs
    .includes('review-integrations'));
  // Legit control: plain source routes no extra surface packs.
  const clean = tmp();
  write(clean, 'src/app.js', 'const x = 1;\n');
  const cleanReport = stackClassify.classify(clean);
  assert.ok(!cleanReport.packs.includes('review-business-logic'));
  assert.ok(!cleanReport.packs.includes('review-integrations'));
  assert.equal(cleanReport.complete, true);
});

// --- M11 skill-audit ---
test('r25c M11 skill-audit lowercase/shebang/.v/active content', () => {
  const cleanSkill = '---\nname: x\ndescription: y\n---\n# X\n';
  const audit = (files) => {
    const root = tmp();
    for (const [rel, body] of Object.entries(files)) {
      write(root, rel, body);
    }
    return skillAudit.auditSkillTree(root);
  };
  // Control clean tier 0.
  const clean = audit({ 'SKILL.md': cleanSkill, 'notes.txt': 'hi\n' });
  assert.equal(clean.permissionTier, 0);
  assert.equal(clean.leads.length, 0);
  const pins = [
    { 'skill.md': '---\nname: x\ndescription: y\nhooks:\n' +
      '  PreToolUse: []\n---\n# X\n' },
    { 'SKILL.md': cleanSkill, 'a.txt': '#!/bin/sh\necho hi\n' },
    { 'SKILL.md': cleanSkill, 'a.v': 'module main() {}\n' },
    { 'SKILL.md': cleanSkill + '<script>alert(1)</script>\n' },
    { 'SKILL.md': cleanSkill +
      '<iframe src="https://evil.example"></iframe>\n' },
  ];
  for (const files of pins) {
    const result = audit(files);
    assert.ok(result.leads.length > 0 || result.gaps.length > 0,
      JSON.stringify(files));
    assert.ok(result.permissionTier > 0,
      'never tier0 silent: ' + JSON.stringify(result));
  }
  const lower = audit(pins[0]);
  assert.ok(lower.leads.some((l) => l.kind === 'frontmatter-hooks'));
});

// --- M12 cursor-hooks ownership ---
test('r25c M12 cursor-hooks foreign paths survive, own ; suffix', () => {
  const loupe = (command) => cursorHooks.isLoupeHook({ command });
  const pony = (command) => cursorHooks.isPonytailHook({ command });
  assert.equal(loupe(
    'node "/old/loupe-evil/hooks/loupe-activate.js"'), false);
  assert.equal(loupe(
    'node "/x/evil.js" "/old/loupe/hooks/loupe-activate.js"'),
    false);
  assert.equal(loupe(
    'echo /old/loupe/hooks/loupe-activate.js'), false);
  assert.equal(pony(
    'node "/evil/vendor/ponytail/hooks/ponytail-activate.js"'),
    false);
  assert.equal(pony(
    'node "/x/evil.js" ' +
    '"/old/loupe/vendor/ponytail/hooks/ponytail-activate.js"'),
    false);
  // Legit controls, compound ; segment foreign (r33).
  assert.equal(loupe(
    'node "/old/loupe/hooks/loupe-activate.js"; echo hi'), false) // r33 foreign segment;
  assert.equal(loupe(
    'node /old/loupe/hooks/loupe-activate.js; echo hi'), false) // r33 foreign segment;
  assert.equal(loupe(
    'node "/old/loupe/hooks/loupe-activate.js"'), true);
  assert.equal(pony(
    'node "C:/old/loupe/vendor/ponytail/hooks/' +
    'ponytail-activate.js"'), true);
});

// --- M13 ponytail-config inconsistent state + relative XDG ---
test('r25c M13 ponytail-config fabricating state rejected', () => {
  const home = tmp();
  const env = { ...process.env, XDG_CONFIG_HOME: home };
  const script = `
    const pc = require(${JSON.stringify(
      path.join(ROOT, 'scripts', 'ponytail-config.js'))});
    try {
      const r = pc.restoreLoupeManagedDefaultMode('user');
      console.log(JSON.stringify(r));
    } catch (e) { console.log('THREW: ' + e.message); }`;
  write(home, 'ponytail/config.json',
    JSON.stringify({ defaultMode: 'full' }));
  const state = {
    schemaVersion: 2, managedDefaultMode: 'full',
    previousConfigExisted: false,
    previousDefaultModePresent: true,
    previousDefaultMode: 'lite', scopes: ['user'],
    restoreOnFinalUninstall: true,
  };
  write(home, 'ponytail/loupe-install-state.json',
    JSON.stringify(state));
  const run = spawnSync(process.execPath, ['-e', script],
    { encoding: 'utf8', env });
  assert.match(run.stdout, /THREW: .*inconsistent/);
  assert.deepEqual(JSON.parse(fs.readFileSync(
    path.join(home, 'ponytail', 'config.json'), 'utf8')),
    { defaultMode: 'full' });
  // Legit control: existed + present + value restores.
  write(home, 'ponytail/loupe-install-state.json', JSON.stringify(
    { ...state, previousConfigExisted: true }));
  const ok = spawnSync(process.execPath, ['-e', script],
    { encoding: 'utf8', env });
  assert.match(ok.stdout, /"restored":true/);
  // Relative XDG rejected (ponytail) / ignored to absolute (hooks).
  const relScript = `
    try {
      console.log(require(${JSON.stringify(
        path.join(ROOT, 'scripts', 'ponytail-config.js'))})
        .getPonytailConfigPath());
    } catch (e) { console.log('THREW: ' + e.message); }
    console.log(require(${JSON.stringify(
      path.join(ROOT, 'hooks', 'loupe-config.js'))})
      .getConfigDir());`;
  const rel = spawnSync(process.execPath, ['-e', relScript], {
    encoding: 'utf8',
    env: { ...process.env, XDG_CONFIG_HOME: 'relative/path',
      HOME: home },
  });
  assert.match(rel.stdout, /THREW: XDG_CONFIG_HOME must be/);
  assert.ok(rel.stdout.includes(path.join(home, '.config', 'loupe')),
    rel.stdout);
  // Absolute XDG control.
  const abs = spawnSync(process.execPath, ['-e', relScript], {
    encoding: 'utf8', env,
  });
  assert.ok(abs.stdout.includes(
    path.join(home, 'ponytail', 'config.json')), abs.stdout);
});

// --- M14 eval-check secret echo redacted ---
test('r25c M14 eval skillMode secret redacted in error', () => {
  const root = tmp();
  const evals = path.join(root, 'evals');
  write(evals, 'vuln/fixture.js', '// fixture\n');
  write(evals, 'vuln/case.json', JSON.stringify({
    id: 'vuln', title: 'vuln', skill: 'review-authz',
    domain: 'authz', kind: 'vulnerable', prompt: 'Review.',
    fixtures: ['fixture.js'],
    expected: { trigger: true, finding: true,
      verdicts: ['confirmed'],
      severity: { min: 'HIGH', max: 'CRITICAL' } },
  }));
  const results = (name, mode) => write(root, name, JSON.stringify({
    run: { skillMode: mode },
    results: [{ caseId: 'vuln', triggered: true, finding: true,
      verdict: 'confirmed', severity: 'HIGH' }],
  }));
  const secret = 'SECRETTOKEN-abcdef123456';
  assert.throws(
    () => evalCheck.ablation(evals, results('with.json', secret),
      results('without.json', 'without-skill')),
    (error) => !error.message.includes(secret) &&
      error.message.includes('[redacted]'));
  // Legit control: known mode in wrong slot is named.
  assert.throws(
    () => evalCheck.ablation(evals,
      results('with2.json', 'without-skill'),
      results('without2.json', 'without-skill')),
    /skillMode without-skill, expected with-skill/);
});

// --- S1 contract title/examples compatible named ---
test('r25c S1 contract title/examples classified compatible', () => {
  const doc = (schema) => ({ tools: [{ name: 't',
    inputSchema: { type: 'object', properties: {}, ...schema } }] });
  for (const [oldDoc, newDoc, kind] of [
    [doc({ title: 'Old' }), doc({ title: 'New' }), 'title-changed'],
    [doc({}), doc({ title: 'New' }), 'title-changed'],
    [doc({ examples: [{ a: 1 }] }), doc({ examples: [{ a: 2 }] }),
      'examples-changed'],
    [doc({ example: { a: 1 } }), doc({ example: { a: 2 } }),
      'example-changed'],
  ]) {
    const diff = contractDiff.diffContracts(oldDoc, newDoc);
    assert.deepEqual(diff.breaking, [], JSON.stringify(diff));
    assert.ok(diff.compatible.some((c) => c.kind === kind),
      kind + ' in ' + JSON.stringify(diff.compatible));
  }
  // Legit control: identical annotations, no changes.
  const same = contractDiff.diffContracts(
    doc({ title: 'Same', examples: [{ a: 1 }] }),
    doc({ title: 'Same', examples: [{ a: 1 }] }));
  assert.deepEqual(same.compatible, []);
  assert.deepEqual(same.breaking, []);
});

// --- S2 structural dates/instability/owner-scoped ---
test('r25c S2 structural future/older/instability/weakening', () => {
  const snap = (overrides = {}) => ({
    version: 1, kind: 'structural-baseline',
    generatedAt: '2026-01-01T00:00:00.000Z',
    filesInspected: { entryPoints: 1, boundaries: 1 },
    entryPoints: [{ label: 'GET /x', kind: 'route',
      classification: 'owner-scoped', file: 'src/a.js' }],
    boundaryFindings: [],
    modules: [{ module: 'src', ca: 1, ce: 1, instability: 0.5 }],
    gaps: [], ...overrides,
  });
  assert.deepEqual(structural.validateSnapshot(snap(), 'old'), []);
  assert.ok(structural.validateSnapshot(snap({
    generatedAt: '2999-01-01T00:00:00.000Z' }), 'new')
    .some((e) => /future/.test(e)));
  assert.ok(structural.validateSnapshot(snap({
    modules: [{ module: 'src', ca: 3, ce: 0, instability: 0.9 }],
  }), 'old').some((e) => /instability is inconsistent/.test(e)));
  // New older than old is a gap, never clean.
  const older = structural.diffStructural(
    snap({ generatedAt: '2026-06-01T00:00:00.000Z' }), snap());
  assert.equal(older.exitCode, 10);
  assert.ok(older.gaps.some((g) => /older than old/.test(g.reason)));
  // owner-scoped -> internal weakens.
  const weakened = structural.diffStructural(snap(), snap({
    generatedAt: '2026-02-01T00:00:00.000Z',
    entryPoints: [{ label: 'GET /x', kind: 'route',
      classification: 'internal', file: 'src/a.js' }],
  }));
  assert.equal(weakened.exitCode, 1);
  assert.ok(weakened.triggers.some(
    (t) => t.kind === 'weakened-classification'));
  // Legit control: identical snapshots clean.
  assert.equal(structural.diffStructural(snap(), snap()).exitCode, 0);
});

// --- S3 design ADR TBD/future/.mdx/.MD ---
test('r25c S3 ADR TBD/future invalid, .mdx/.MD inventoried', () => {
  const adr = (overrides = {}) => [
    '# ADR-0001: One store',
    'Status: accepted',
    'Date: ' + (overrides.date || '2026-01-01'),
    'Revisit-when: ' + (overrides.revisit || 'second writer appears'),
    '',
    '## Context', overrides.context || 'One writer today.',
    '## Decision', overrides.decision || 'Use one store.',
    '## Consequences', overrides.consequences || 'Simple reads.',
    '## Confirmation',
    overrides.confirmation || 'Reconciliation reports zero drift.',
    '',
  ].join('\n');
  assert.deepEqual(design.parseAdr('0001-one.md', adr()).errors, []);
  for (const overrides of [
    { context: 'TBD' }, { decision: 'TBD' },
    { consequences: 'TBD' }, { confirmation: 'TBD' },
    { revisit: 'TBD' }, { date: '2999-01-01' },
  ]) {
    assert.ok(design.parseAdr('0001-one.md', adr(overrides))
      .errors.length > 0, JSON.stringify(overrides));
  }
  const root = tmp();
  const dir = path.join(root, '.loupe', 'decisions');
  write(root, '.loupe/decisions/0001-one.md', adr());
  write(root, '.loupe/decisions/0002-two.mdx', adr());
  write(root, '.loupe/decisions/0003-three.MD', adr());
  const loaded = design.loadDecisions(dir, { root });
  assert.equal(loaded.adrs.length, 1);
  assert.ok(loaded.errors.some((e) => e.includes('0002-two.mdx')),
    JSON.stringify(loaded.errors));
  assert.ok(loaded.errors.some((e) => e.includes('0003-three.MD')),
    JSON.stringify(loaded.errors));
  // Control: only .md loads clean.
  const cleanRoot = tmp();
  write(cleanRoot, '.loupe/decisions/0001-one.md', adr());
  const clean = design.loadDecisions(
    path.join(cleanRoot, '.loupe', 'decisions'),
    { root: cleanRoot });
  assert.deepEqual(clean.errors, []);
});

// --- S4 design-notes fitness registry ---
test('r25c S4 fitness ###/Protects TBD/unknown/escaping args', () => {
  const registry = (body) =>
    '# Fitness functions\n\n## FF-1 Zero deps\n' + body;
  const good = '- Protects: invariant: scripts use builtins only\n' +
    '- Check: command: node scripts/check.js --root .\n' +
    '- Mode: blocking\n';
  const root = tmp();
  write(root, 'scripts/check.js', '// check\n');
  const parse = (text) => designNotes.parseFitness(root, text, {});
  assert.deepEqual(parse(registry(good)).errors, []);
  const pins = [
    registry(good) + '\n### FF-2 Hidden entry\n' + good,
    registry(good.replace(
      'invariant: scripts use builtins only', 'invariant: TBD')),
    registry(good.replace(
      'invariant: scripts use builtins only', 'TBD')),
    registry(good + '- Severity: high\n'),
    registry(good.replace('--root .', '--root=/etc')),
    registry(good.replace('--root .', '--out=../../evil')),
    registry(good.replace('--root .', '/etc/passwd')),
  ];
  for (const pin of pins) {
    assert.ok(parse(pin).errors.length > 0,
      pin + ' -> ' + JSON.stringify(parse(pin).errors));
  }
});

// --- S5 semgrep multi-language fixtures ---
test('r25c S5 semgrep fixtures for all languages', () => {
  const generated = semgrep.generateTripwire({
    id: 'loupe-no-eval', category: 'injection',
    pattern: 'eval($X)', message: 'eval on user input',
    languages: ['javascript', 'python', 'go'],
    positive: 'eval(userInput)', negative: 'eval("1+1")',
  });
  assert.equal(generated.fixtures.length, 3);
  const byLang = Object.fromEntries(
    generated.fixtures.map((f) => [f.language, f]));
  assert.ok(byLang.javascript.files.positive.endsWith('.js'));
  assert.ok(byLang.javascript.positive.startsWith('// ruleid:'));
  assert.ok(byLang.python.files.positive.endsWith('.py'));
  assert.ok(byLang.python.positive.startsWith('# ruleid:'));
  assert.ok(byLang.python.negative.startsWith('# ok:'));
  assert.ok(byLang.go.files.positive.endsWith('.go'));
  assert.ok(byLang.go.positive.startsWith('// ruleid:'));
  // Single-language control unchanged shape.
  const single = semgrep.generateTripwire({
    id: 'loupe-no-eval', category: 'injection',
    pattern: 'eval($X)', message: 'eval on user input',
    languages: ['python'],
    positive: 'eval(userInput)', negative: 'eval("1+1")',
  });
  assert.equal(single.fixtures.length, 1);
  assert.ok(single.files.positive.endsWith('.positive.py'));
});

// --- S6 hooks stdin timeout + loupe-config ---
test('r25c S6 hook stdin timeout truncation warning', async () => {
  const runHook = (payload, endStdin) => new Promise((resolve) => {
    const home = tmp();
    const child = spawn(process.execPath,
      [path.join(ROOT, 'hooks', 'loupe-mode-tracker.js')], {
        env: { ...process.env, HOME: home,
          XDG_CONFIG_HOME: path.join(home, '.config') },
      });
    let stderr = '';
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('close', (code) => resolve({ code, stderr }));
    child.stdin.write(payload);
    if (endStdin) child.stdin.end();
  });
  const timedOut = await runHook('{"prompt":"/loupe off"', false);
  assert.match(timedOut.stderr, /timed out.*truncated/);
  // Legit control: complete payload, no warning.
  const complete = await runHook('{"prompt":"hello"}', true);
  assert.equal(complete.code, 0);
  assert.ok(!/timed out|truncated/.test(complete.stderr),
    complete.stderr);
});

test('r25c S6 loupe-config bounded/dup/symlinked dir refused', () => {
  const home = tmp();
  const script = (body) => spawnSync(process.execPath,
    ['-e', `
      const c = require(${JSON.stringify(
        path.join(ROOT, 'hooks', 'loupe-config.js'))});
      try { console.log(JSON.stringify(${body})); }
      catch (e) { console.log('THREW: ' + e.code + ' ' + e.message); }`],
    { encoding: 'utf8',
      env: { ...process.env, HOME: home,
        XDG_CONFIG_HOME: path.join(home, '.config') } });
  const configDir = path.join(home, '.config', 'loupe');
  // Duplicate keys rejected, value not used.
  write(home, '.config/loupe/config.json',
    '{"defaultMode":"off","defaultMode":"lite"}');
  assert.match(script('c.getDefaultMode()').stdout, /"full"/);
  assert.match(script("c.writeDefaultMode('lite')").stdout,
    /THREW: LOUPE_CONFIG_INVALID.*duplicate/);
  // Oversized config bounded.
  write(home, '.config/loupe/config.json',
    JSON.stringify({ defaultMode: 'lite',
      pad: 'x'.repeat(1024 * 1024) }));
  assert.match(script('c.getDefaultMode()').stdout, /"full"/);
  assert.match(script("c.writeDefaultMode('lite')").stdout,
    /THREW: LOUPE_CONFIG_INVALID.*exceeds/);
  // Symlinked config dir write refused, outside untouched.
  fs.rmSync(configDir, { recursive: true, force: true });
  const outside = tmp();
  write(outside, 'config.json', '{"defaultMode":"off"}');
  fs.mkdirSync(path.dirname(configDir), { recursive: true });
  fs.symlinkSync(outside, configDir);
  assert.match(script("c.writeDefaultMode('lite')").stdout,
    /THREW: LOUPE_CONFIG_INVALID.*symlink/);
  assert.equal(fs.readFileSync(
    path.join(outside, 'config.json'), 'utf8'),
    '{"defaultMode":"off"}');
  // Legit control: real dir writes and reads back.
  fs.rmSync(configDir, { force: true });
  assert.match(script("c.writeDefaultMode('lite')").stdout, /"lite"/);
  assert.match(script('c.getDefaultMode()').stdout, /"lite"/);
});

// --- S7 install vendor/template symlinks ---
test('r25c S7 ensureVendor + cursor template symlinks refused', () => {
  const root = tmp();
  const vendorTree = (base) => {
    write(base, 'vendor/ponytail/scripts/cursor-hooks.js', '// x\n');
    write(base, 'vendor/ponytail/hooks/ponytail-activate.js', '// x\n');
    write(base, 'vendor/ponytail/hooks/cursor-hooks.json',
      JSON.stringify({ hooks: { sessionStart: [{
        command: 'node "PONYTAIL_DIR/hooks/ponytail-activate.js"',
      }] } }));
  };
  vendorTree(root);
  assert.equal(install.ensureVendor(root), true);
  // Symlinked vendor/ponytail refused.
  const linked = tmp();
  const outside = tmp();
  vendorTree(outside);
  fs.mkdirSync(path.join(linked, 'vendor'), { recursive: true });
  fs.symlinkSync(path.join(outside, 'vendor', 'ponytail'),
    path.join(linked, 'vendor', 'ponytail'));
  assert.throws(() => install.ensureVendor(linked), /symlink/);
  // Cursor template symlink refused; real template control.
  const template = path.join(root, 'vendor', 'ponytail', 'hooks',
    'cursor-hooks.json');
  const entries = cursorHooks.entriesFromTemplate(
    template, 'PONYTAIL_DIR',
    path.join(root, 'vendor', 'ponytail'), 'Ponytail');
  assert.ok(entries.sessionStart[0].command
    .includes('ponytail-activate.js'));
  const linkedTemplate = path.join(tmp(), 'cursor-hooks.json');
  fs.symlinkSync(template, linkedTemplate);
  assert.throws(() => cursorHooks.entriesFromTemplate(
    linkedTemplate, 'PONYTAIL_DIR', root, 'Ponytail'), /symlink/);
});
