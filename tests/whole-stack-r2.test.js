'use strict';

// Regression tests for whole-stack review round 2 fixes. Each test
// names the finding class it pins; most fail on the pre-fix code
// (asserted shapes are the reviewer's repro shapes, never executed
// where execution is the hazard — ReDoS patterns are only checked
// for rejection).

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const lib = require('../scripts/lib');
const { hasNestedQuantifier } = require('../scripts/corpus-check');
const { validateLedger, analyzeLedger, isScopeGlob } =
  require('../scripts/pr-ledger');
const { validateConfig, checkBoundaries } =
  require('../scripts/boundaries');
const securityModel = require('../scripts/security-model');
const { scanFile, maskCommentsAndStrings } =
  require('../scripts/entry-points');
const { diffSectionSkips, scanDiff } = require('../scripts/pre-check');
const { isBroadPattern, sanitizeText } =
  require('../scripts/scanner-leads');
const { osvMatches, parseOsv, redactUrl } =
  require('../scripts/supply-chain');
const { scopeCovers, hashTree } = require('../scripts/baseline');
const { diffStructural, validateSnapshot } =
  require('../scripts/structural-diff');
const { checkDeps, scanSpecifiers } = require('../scripts/check-deps');
const designNotes = require('../scripts/design-notes');

const tempDirs = [];
function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r2-'));
  tempDirs.push(dir);
  return dir;
}
after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function run(script, args, options = {}) {
  return spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', cwd: options.cwd || ROOT, timeout: 30000 });
}
const inDays = (days) =>
  new Date(Date.now() + days * 864e5).toISOString().slice(0, 10);

describe('r2 M4a: corpus nested-quantifier bypasses rejected', () => {
  it('quantified group with inner quantifier/alternation at any depth', () => {
    for (const pattern of ['((a+))+$', '(a|aa)+$', '(a|a)+$', '(a?)+$',
      '((a|aa))+$', '(a+)+$', '(\\w+\\s?)*$', '([a-z]+)+$']) {
      assert.equal(hasNestedQuantifier(pattern), true, pattern);
    }
    for (const pattern of ['(abc)+', '(?:abc)+', 'a+?b', '[(+)]+',
      'x{2,3}', '(?=x)a+']) {
      assert.equal(hasNestedQuantifier(pattern), false, pattern);
    }
  });
});

describe('r2 M4b: glob single-star ReDoS bounds', () => {
  it('pr-ledger scope glob with 30 single stars rejected', () => {
    assert.equal(isScopeGlob('*a'.repeat(30) + 'b'), false);
    assert.equal(isScopeGlob('src/**/*.js'), true);
    const doc = {
      version: 1, pr: { id: '1' },
      scope: { globs: ['*a'.repeat(30) + 'b'] },
      rounds: [{ round: 1, blocking: 0 }], entries: [],
    };
    assert.ok(validateLedger(doc).length > 0);
  });
  it('boundaries pattern with many single stars rejected', () => {
    const config = { version: 1, rules: [{
      id: 'no-lib', from: '*a'.repeat(30), to: 'lib/**',
    }] };
    assert.ok(validateConfig(config).length > 0);
    assert.deepEqual(validateConfig({ version: 1, rules: [{
      id: 'no-lib', from: 'src/**', to: 'lib/**',
    }] }), []);
  });
});

describe('r2 M7: security-model negation + placeholder owners', () => {
  it('negated confirmation never reads confirmed', () => {
    for (const text of ['not yet confirmed', 'confirmed: no',
      "isn't confirmed", 'never been confirmed', 'not confirmed',
      'confirmed: false', "hasn't been confirmed"]) {
      assert.equal(securityModel.isConfirmedText(text), false, text);
    }
    assert.equal(securityModel.isConfirmedText(
      'confirmed by owner'), true);
    assert.equal(securityModel.isConfirmedText('confirmed: yes'), true);
  });
  it('placeholder owners with qualifiers are not owners', () => {
    for (const owner of ['none yet', 'n/a - pending', 'none', 'TBD',
      'pending assignment']) {
      assert.equal(securityModel.validOwner(owner), false, owner);
    }
    assert.equal(securityModel.validOwner('alice'), true);
  });
  it('unconfirmed + unowned exclusion suppresses nothing', () => {
    const entry = {
      text: 'EXC-1 `src/a.js` not yet confirmed; owner: none yet; ' +
        'review-by: ' + inDays(90),
      owner: 'none yet',
      reviewBy: inDays(90),
    };
    assert.equal(securityModel.exclusionSuppresses(
      entry, { file: 'src/a.js', category: 'authz' },
      new Date().toISOString().slice(0, 10)), false);
  });
});

describe('r2 M8: entry-points block comment + regex literal masking', () => {
  it('block-commented global gate does not authenticate', () => {
    const entries = scanFile('src/routes.js', [
      '/*',
      'app.use(requireAuth);',
      '*/',
      "router.post('/transfer', handler);",
    ].join('\n'));
    assert.equal(entries.length, 1);
    assert.notEqual(entries[0].classification, 'authenticated');
  });
  it('regex literal in handler args is not an auth signal', () => {
    const entries = scanFile('src/routes.js',
      "router.post('/transfer', /requireAuth/, handler);\n");
    assert.equal(entries.length, 1);
    assert.notEqual(entries[0].classification, 'authenticated');
    const masked = maskCommentsAndStrings(
      'const x = /requireAdmin/g; const y = a / b;');
    assert.ok(!masked.includes('requireAdmin'));
    assert.ok(masked.includes('a / b'));
  });
  it('real global gate still authenticates', () => {
    const entries = scanFile('src/routes.js', [
      'app.use(requireAuth);',
      "router.post('/transfer', handler);",
    ].join('\n'));
    assert.equal(entries[0].classification, 'authenticated');
  });
});

describe('r2 M11: pre-check quoted/copy/mode diff sections', () => {
  it('C-quoted non-ASCII binary section is skipped, not clean', () => {
    const diff = 'diff --git "a/caf\\303\\251.bin" ' +
      '"b/caf\\303\\251.bin"\n' +
      'Binary files "a/caf\\303\\251.bin" and ' +
      '"b/caf\\303\\251.bin" differ\n';
    const skips = diffSectionSkips(diff);
    assert.equal(skips.length, 1);
    assert.equal(skips[0].file, 'café.bin');
    assert.ok(scanDiff(diff).skipped.length > 0);
  });
  it('copy-only section is skipped', () => {
    const diff = 'diff --git a/x.js b/y.js\nsimilarity index 100%\n' +
      'copy from x.js\ncopy to y.js\n';
    assert.ok(diffSectionSkips(diff)
      .some((s) => /copy-only/.test(s.reason)));
  });
  it('mode change alongside content is still named', () => {
    const diff = 'diff --git a/x.sh b/x.sh\nold mode 100644\n' +
      'new mode 100755\n--- a/x.sh\n+++ b/x.sh\n' +
      '@@ -1 +1 @@\n-a\n+b\n';
    assert.ok(diffSectionSkips(diff)
      .some((s) => /mode change alongside/.test(s.reason)));
  });
});

describe('r2 S1: scanner broad patterns + config-audit exit', () => {
  it('broad spellings detected', () => {
    for (const pattern of ['(?s:.*)', '.+.*', './**', '**/src/**',
      'src/*', '(?s).*', '**/**']) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    for (const pattern of ['src/generated/**', 'src/*.js',
      'fixtures/example.json']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
    }
  });
  it('config-audit with not-inspected gap exits 10, broad exits 1', () => {
    const dir = tempDir();
    assert.equal(run('scanner-leads.js',
      ['config-audit', '--root', dir]).status, 10);
    fs.writeFileSync(path.join(dir, '.gitleaks.toml'),
      '[allowlist]\npaths = ["(?s:.*)"]\n');
    assert.equal(run('scanner-leads.js',
      ['config-audit', '--root', dir]).status, 1);
  });
});

describe('r2 S2: OSV range/ecosystem/prerelease honesty', () => {
  const vuln = (affected) => parseOsv(JSON.stringify({
    vulns: [{ id: 'X', affected }],
  }))[0];
  const pkg = (version) => ({ name: 'foo', version });
  const ranged = (events, ecosystem = 'npm') => vuln([{
    package: { name: 'foo', ecosystem },
    ranges: [{ type: 'SEMVER', events }],
  }]);
  it('fixed-only and last_affected-only ranges affect earlier', () => {
    assert.equal(osvMatches(ranged([{ fixed: '2.0.0' }]),
      pkg('1.0.0')), true);
    assert.equal(osvMatches(ranged([{ last_affected: '2.0.0' }]),
      pkg('1.0.0')), true);
    assert.equal(osvMatches(ranged([{ fixed: '2.0.0' }]),
      pkg('2.0.0')), false);
  });
  it('prerelease orders below its release', () => {
    assert.equal(osvMatches(
      ranged([{ introduced: '0' }, { fixed: '2.0.0' }]),
      pkg('2.0.0-beta.1')), true);
  });
  it('ecosystem trims/cases; unknown is undecidable', () => {
    assert.equal(osvMatches(
      ranged([{ introduced: '0' }, { fixed: '2.0.0' }], 'npm '),
      pkg('1.0.0')), true);
    assert.equal(osvMatches(vuln([{
      package: { name: 'foo', ecosystem: 'npmm' },
      versions: ['1.0.0'],
    }]), pkg('1.0.0')), null);
    assert.equal(osvMatches(vuln([{
      package: { name: 'foo', ecosystem: 'PyPI' },
      versions: ['1.0.0'],
    }]), pkg('1.0.0')), false);
  });
});

describe('r2 S3/S7: baseline scope, symlink class, counter', () => {
  it('negated and suffixed scopes do not cover', () => {
    assert.equal(scopeCovers('does NOT cover src/a.js', 'src/a.js'),
      false);
    assert.equal(scopeCovers('src/a.js.bak', 'src/a.js'), false);
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
    assert.equal(scopeCovers('src/', 'src/a.js'), true);
    assert.equal(scopeCovers('only `src/a.js` routes', 'src/a.js'),
      true);
  });
  it('symlink retarget across classes changes marker only', () => {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, 'src'));
    fs.writeFileSync(path.join(dir, 'src/a.js'), 'x');
    fs.writeFileSync(path.join(dir, 'src/b.js'), 'y');
    fs.symlinkSync('src/a.js', path.join(dir, 'link'));
    const before = hashTree(dir).link;
    assert.match(before, /^link:[0-9a-f]{64}$/);
    fs.unlinkSync(path.join(dir, 'link'));
    fs.symlinkSync('src/b.js', path.join(dir, 'link'));
    assert.equal(hashTree(dir).link, before,
      'same-class retarget is the documented residual');
    fs.unlinkSync(path.join(dir, 'link'));
    fs.symlinkSync('/etc/passwd', path.join(dir, 'link'));
    assert.notEqual(hashTree(dir).link, before);
  });
});

describe('r2 S4/S5: broad allowlist/include/scope gaps', () => {
  function boundaryRepo() {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, 'src/domain'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src/infra'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src/domain/a.js'),
      "import { db } from '../infra/db.js';\nexport const a = db;\n");
    fs.writeFileSync(path.join(dir, 'src/infra/db.js'),
      'export const db = {};\n');
    return dir;
  }
  const rule = { id: 'domain-no-infra', from: 'src/domain/**',
    to: 'src/infra/**' };
  it('specific-rule **/** allowlist is a broad gap', () => {
    const report = checkBoundaries(boundaryRepo(), { config: {
      version: 1, rules: [rule],
      allowlist: [{ rule: 'domain-no-infra', from: '**/**',
        to: '**/**', reason: 'because', expires: inDays(30) }],
    } });
    assert.ok(report.gaps.some((g) => /broad allowlist/.test(g.reason)));
    assert.notEqual(report.exitCode, 0);
  });
  it('allowlist to ** with specific from is a broad gap', () => {
    const report = checkBoundaries(boundaryRepo(), { config: {
      version: 1, rules: [rule],
      allowlist: [{ rule: 'domain-no-infra',
        from: 'src/domain/a.js', to: '**',
        reason: 'because', expires: inDays(30) }],
    } });
    assert.ok(report.gaps.some((g) => /broad allowlist/.test(g.reason)));
  });
  it('include narrowing away rule targets is a gap', () => {
    const report = checkBoundaries(boundaryRepo(), { config: {
      version: 1, include: ['src/domain/**'], rules: [rule],
    } });
    assert.ok(report.gaps.some((g) => /include patterns/.test(g.reason)),
      JSON.stringify(report.gaps));
    assert.notEqual(report.exitCode, 0);
  });
  it('pr-ledger **/** scope does not converge', () => {
    const doc = {
      version: 1, pr: { id: '1' }, scope: { globs: ['**/**'] },
      rounds: [{ round: 1, blocking: 0 }], entries: [],
    };
    const result = analyzeLedger(doc, { changedFiles: [] });
    assert.equal(result.converged, false);
    assert.ok(result.gaps.some((g) =>
      /matches everything/.test(g.reason || g)));
    for (const glob of ['**/*', '*/**', '*']) {
      const variant = JSON.parse(JSON.stringify(doc));
      variant.scope.globs = [glob];
      assert.equal(analyzeLedger(variant,
        { changedFiles: [] }).converged, false, glob);
    }
  });
});

describe('r2 S6: structural duplicates + filesInspected', () => {
  const snap = (entryPoints, filesInspected) => ({
    version: 1, kind: 'structural-baseline',
    generatedAt: '2026-12-24T00:00:00.000Z',
    filesInspected: filesInspected ||
      { entryPoints: 1, boundaries: 1 },
    entryPoints, boundaryFindings: [], modules: [], gaps: [],
  });
  const entry = (classification) => ({
    label: 'POST /x', kind: 'route', classification,
    file: 'src/a.js',
  });
  it('duplicate weakest classification wins and gaps', () => {
    const diff = diffStructural(
      snap([entry('authenticated')]),
      snap([entry('unauthenticated'), entry('authenticated')]));
    assert.ok(diff.triggers.some((t) =>
      t.kind === 'weakened-classification'));
    assert.ok(diff.gaps.some((g) => /more than once/.test(g.reason)));
    assert.equal(diff.exitCode, 1);
  });
  it('filesInspected {} is invalid, zero is incomplete', () => {
    assert.ok(validateSnapshot(snap([], {}), 'old').length > 0);
    const diff = diffStructural(
      snap([], { entryPoints: 0, boundaries: 1 }),
      snap([], { entryPoints: 1, boundaries: 1 }));
    assert.equal(diff.zeroInspected, true);
    assert.equal(diff.exitCode, 10);
  });
});

describe('r2 S8: redaction breadth', () => {
  it('Basic auth, token@host, glpat, npm tokens redacted', () => {
    const samples = [
      'Authorization: Basic dXNlcjpwYXNzd29yZA==',
      'https://tokvalue123@example.com/x',
      'glpat-' + 'a'.repeat(20),
      'npm_' + 'b'.repeat(36),
    ];
    for (const sample of samples) {
      const cleaned = sanitizeText('leak ' + sample);
      assert.ok(!cleaned.includes('dXNlcjpwYXNzd29yZA'), cleaned);
      assert.ok(!cleaned.includes('tokvalue123'), cleaned);
      assert.ok(!cleaned.includes('glpat-'), cleaned);
      assert.ok(!cleaned.includes('npm_' + 'b'.repeat(10)), cleaned);
    }
    assert.ok(!redactUrl('https://tokvalue123@example.com/x.tgz')
      .includes('tokvalue123'));
  });
});

describe('r2 S9: guarded writer root + sync-adapters', () => {
  it('writeGuarded refuses a symlinked bound root', () => {
    const real = tempDir();
    const linkParent = tempDir();
    const link = path.join(linkParent, 'rootlink');
    fs.symlinkSync(real, link);
    assert.throws(() => lib.writeGuarded(
      path.join(link, 'out.txt'), 'y', { root: link }),
    /symlinked root/);
    assert.ok(!fs.existsSync(path.join(real, 'out.txt')));
  });
});

describe('r2 S10/Q5: eval ceiling axis neutral', () => {
  it('improvement with ceiling-equal safe axis earns context', () => {
    const { ablation, loadCases } = require('../scripts/eval-check');
    const dir = tempDir();
    const cases = loadCases(path.join(ROOT, 'evals'));
    const perfect = cases.map((c) => ({
      caseId: c.id,
      triggered: c.expected.trigger,
      finding: c.expected.finding,
      verdict: c.expected.verdicts[0],
      severity: c.expected.finding
        ? (c.expected.severity.min === 'NONE'
          ? 'LOW' : c.expected.severity.min)
        : 'NONE',
    }));
    const weak = perfect.map((r, i) => cases[i].expected.finding
      ? { ...r, finding: false, verdict: 'none', severity: 'NONE' }
      : r);
    const write = (name, skillMode, results) => {
      const file = path.join(dir, name);
      fs.writeFileSync(file, JSON.stringify(
        { run: { skillMode, model: 'fixture-model' }, results }));
      return file;
    };
    const report = ablation(path.join(ROOT, 'evals'),
      write('with.json', 'with-skill', perfect),
      write('without.json', 'without-skill', weak));
    assert.equal(report.delta.safeRate, 0, 'ceiling axis');
    assert.ok(report.delta.detectionRate > 0);
    assert.equal(report.earnsContext, true);
    // Regression on any axis still fails even with improvement.
    const regressed = perfect.map((r, i) =>
      !cases[i].expected.finding && cases[i].kind === 'safe-lookalike'
        ? { ...r, finding: true, verdict: 'confirmed',
          severity: 'HIGH' }
        : r);
    const bad = ablation(path.join(ROOT, 'evals'),
      write('with2.json', 'with-skill', regressed),
      write('without2.json', 'without-skill', weak));
    assert.ok(bad.delta.safeRate < 0);
    assert.equal(bad.earnsContext, false);
  });
});

describe('r2 Q1: check-deps exit + specifier scan', () => {
  it('missing root exits 64', () => {
    assert.equal(run('check-deps.js',
      ['--root', '/nonexistent-xyz']).status, 64);
  });
  it('template require, dynamic import, apostrophe comment scanned', () => {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, 'scripts'));
    fs.writeFileSync(path.join(dir, 'package.json'),
      JSON.stringify({ name: 'fixture' }));
    fs.writeFileSync(path.join(dir, 'scripts/a.js'),
      'const x = require(`left-pad`);\n');
    assert.equal(checkDeps(dir).ok, false);
    fs.writeFileSync(path.join(dir, 'scripts/a.js'),
      "const y = import('left-pad');\n");
    assert.equal(checkDeps(dir).ok, false);
    fs.writeFileSync(path.join(dir, 'scripts/a.js'),
      "// don't break parity\nconst z = require('left-pad');\n");
    assert.equal(checkDeps(dir).ok, false);
    fs.writeFileSync(path.join(dir, 'scripts/a.js'),
      "const s = \"require('left-pad')\";\n" +
      "const fs = require('node:fs');\n");
    assert.equal(checkDeps(dir).ok, true);
    assert.deepEqual(scanSpecifiers("import 'side-effect-pkg';"),
      ['side-effect-pkg']);
  });
});

describe('r2 Q2: --flag=--value consumed by four CLIs', () => {
  it('baseline/design/scanner-leads/security-model accept =-values', () => {
    const dir = tempDir();
    const dashRoot = path.join(dir, '--dashroot');
    fs.mkdirSync(dashRoot);
    fs.writeFileSync(path.join(dashRoot, 'SECURITY_MODEL.md'), [
      '# Security model', '', '## Invariants', '',
      '- **INV-1** Only owners read records. Enforced by ' +
        '`src/a.js`.', '',
    ].join('\n'));
    fs.mkdirSync(path.join(dashRoot, 'src'));
    fs.writeFileSync(path.join(dashRoot, 'src/a.js'), 'export {};\n');
    const options = { cwd: dir };
    const sm = run('security-model.js',
      ['check', '--root=--dashroot'], options);
    assert.notEqual(sm.status, 64, sm.stderr);
    assert.ok(!/needs a value/.test(sm.stderr));
    const sl = run('scanner-leads.js',
      ['config-audit', '--root=--dashroot'], options);
    assert.equal(sl.status, 10, sl.stderr);
    const bl = run('baseline.js',
      ['check', '--root=--dashroot'], options);
    assert.ok(!/needs a value/.test(bl.stderr), bl.stderr);
    const de = run('design.js',
      ['decisions', 'validate', '--root=--dashroot'], options);
    assert.ok(!/needs a value/.test(de.stderr), de.stderr);
  });
});

describe('r2 Q3: fitness npm checks not-executed exit 10', () => {
  it('npm registry entry under --run-fitness is incomplete', () => {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(
      { name: 'x', scripts: { 'sync:check': 'node -e ""' } }));
    fs.writeFileSync(path.join(dir, '.loupe/fitness.md'), [
      '# Fitness functions', '',
      '## FF-1 Sync check',
      '- Protects: invariant: copies stay in sync',
      '- Check: command: npm run sync:check',
      '- Mode: tracked', '',
    ].join('\n'));
    const report = designNotes.validateNotes(dir,
      { required: ['fitness'], runFitness: true });
    assert.equal(report.fitness.entries[0].status, 'not-executed');
    assert.equal(report.exitCode, 10);
    const referenced = designNotes.validateNotes(dir,
      { required: ['fitness'] });
    assert.equal(referenced.exitCode, 0);
  });
  it('own FF-4 is an executable node command', () => {
    const registry = fs.readFileSync(
      path.join(ROOT, '.loupe/fitness.md'), 'utf8');
    assert.match(registry,
      /FF-4[\s\S]*?- Check: command: node scripts\/sync-adapters\.js --check/);
  });
});
