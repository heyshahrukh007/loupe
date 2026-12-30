'use strict';

// Regression tests for whole-stack review round 1 fixes. Each test
// names the finding class it pins; most fail on the pre-fix code.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const lib = require('../scripts/lib');
const { validateFindings } = require('../scripts/findings');
const { toSarif } = require('../scripts/findings-to-sarif');
const { hasNestedQuantifier } = require('../scripts/corpus-check');
const { validateLedger, analyzeLedger } = require('../scripts/pr-ledger');
const { maskCommentsAndStrings } = require('../scripts/entry-points');
const { osvMatches, parseOsv, redactUrl, parsePnpmLock } =
  require('../scripts/supply-chain');
const { sanitizeText, isBroadPattern, auditScannerConfigs,
  validateControls, checkControls } = require('../scripts/scanner-leads');
const { diffSectionSkips, scanDiff } = require('../scripts/pre-check');
const { scopeCovers, hashTree } = require('../scripts/baseline');
const { diffStructural, validateSnapshot } =
  require('../scripts/structural-diff');
const { summarizeCoverage } = require('../scripts/coverage');
const { checkBoundaries } = require('../scripts/boundaries');
const { checkDeps } = require('../scripts/check-deps');

const tempDirs = [];
function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r1-'));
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

function securityFinding(overrides = {}) {
  return {
    id: 'F-1', severity: 'MEDIUM', confidence: 'LIKELY',
    verdict: 'conditional', condition: 'if deployed',
    category: 'authz', title: 'Thing', file: 'src/a.js',
    lineStart: 1, attackPath: 'x', impact: 'y', fix: 'z',
    trace: { source: 'req', sink: 'db', precondition: 'account' },
    ...overrides,
  };
}

describe('whole-stack r1: findings strictness + expiry + SARIF (M1/M2/M6)', () => {
  it('unknown top-level and nested fields are rejected', () => {
    const doc = { version: 1, gapz: [], findings: [securityFinding()] };
    // Round 28: unknown names are reported redacted (a name may
    // itself be secret-shaped), never echoed.
    assert.ok(validateFindings(doc).some(
      (e) => e.includes('unknown field') && !e.includes('gapz')));
    const nested = { version: 1, findings: [securityFinding({
      control: { file: 'src/a.js', lineStart: 1, evil: 'x' },
    })] };
    assert.ok(validateFindings(nested).some(
      (e) => e.includes('unknown field') && !e.includes('evil')));
  });

  it('expiry beyond 2 years is invalid; within horizon is fine', () => {
    const far = { version: 1, findings: [securityFinding({
      verdict: 'refuted', verdictReason: 'no', outcome: 'false-positive',
      outcomeReason: 'guard', outcomeExpiresAt: '2999-01-01',
      control: { file: 'src/a.js', lineStart: 1 },
    })] };
    assert.ok(validateFindings(far)
      .some((e) => e.includes('more than 2 years')));
    const near = JSON.parse(JSON.stringify(far));
    near.findings[0].outcomeExpiresAt = inDays(365);
    assert.deepEqual(validateFindings(near), []);
  });

  it('expired outcome exports to SARIF unsuppressed', () => {
    const finding = securityFinding({
      verdict: 'refuted', verdictReason: 'no', outcome: 'false-positive',
      outcomeReason: 'guard', outcomeExpiresAt: inDays(-1),
      control: { file: 'src/a.js', lineStart: 1 },
    });
    const sarif = toSarif({ version: 1, findings: [finding] });
    const result = sarif.runs[0].results[0];
    assert.ok(result, 'expired outcome still exported');
    assert.equal(result.suppressions, undefined);
    const live = toSarif({ version: 1, findings: [
      { ...finding, outcomeExpiresAt: inDays(30) }] });
    assert.equal(live.runs[0].results[0].suppressions[0].kind,
      'external');
  });

  it('exporter does not leak unknown nested fields', () => {
    const finding = securityFinding({
      verdict: 'refuted', verdictReason: 'no', outcome: 'false-positive',
      outcomeReason: 'guard', outcomeExpiresAt: inDays(30),
      control: { file: 'src/a.js', lineStart: 1, evil: 'LEAKME' },
    });
    const text = JSON.stringify(toSarif({ version: 1,
      findings: [finding] }));
    assert.ok(!text.includes('LEAKME'));
  });

  it('docs findings example validates (DM1)', () => {
    const doc = fs.readFileSync(
      path.join(ROOT, 'docs/findings-baseline-sarif.md'), 'utf8');
    const match = /```json\n(\{[\s\S]*?\n\})\n```/.exec(doc);
    assert.ok(match, 'example json present');
    assert.deepEqual(validateFindings(JSON.parse(match[1])), []);
  });
});

describe('whole-stack r1: guarded writer + CLI convention (M3/QS1/QM1)', () => {
  it('writeGuarded refuses symlinked file and symlinked parent dir', () => {
    const dir = tempDir();
    const outside = tempDir();
    fs.writeFileSync(path.join(outside, 'target.txt'), 'x');
    fs.symlinkSync(path.join(outside, 'target.txt'),
      path.join(dir, 'link.txt'));
    assert.throws(() => lib.writeGuarded(
      path.join(dir, 'link.txt'), 'y', { force: true, root: dir }),
    /symbolic-link/);
    fs.symlinkSync(outside, path.join(dir, 'linkdir'));
    assert.throws(() => lib.writeGuarded(
      path.join(dir, 'linkdir', 'new.txt'), 'y',
      { force: true, root: dir }), /symbolic-link|symlink/);
    lib.writeGuarded(path.join(dir, 'ok.txt'), 'y', { root: dir });
    assert.equal(fs.readFileSync(path.join(dir, 'ok.txt'), 'utf8'), 'y');
  });

  it('entry-points --out through symlinked dir is refused (exit 64)', () => {
    const dir = tempDir();
    const outside = tempDir();
    fs.writeFileSync(path.join(dir, 'routes.js'),
      "router.post('/x', handler);\n");
    fs.symlinkSync(outside, path.join(dir, 'out'));
    const result = run('entry-points.js',
      ['--root', dir, '--out', path.join(dir, 'out', 'inv.json')]);
    assert.equal(result.status, 64);
    assert.ok(!fs.existsSync(path.join(outside, 'inv.json')));
  });

  const CHECKERS = [
    ['boundaries.js', ['--root', '/nonexistent-xyz']],
    ['supply-chain.js', ['scan', '--root', '/nonexistent-xyz']],
    ['structural-diff.js', ['snapshot', '--root', '/nonexistent-xyz']],
    ['security-model.js', ['check', '--root', '/nonexistent-xyz']],
    ['design-notes.js', ['validate', '--root', '/nonexistent-xyz']],
    ['stack-classify.js', ['--root', '/nonexistent-xyz']],
    ['entry-points.js', ['--root', '/nonexistent-xyz']],
    ['validate-system-design-report.js',
      ['--repo', '/nonexistent-xyz', '--report', '/nonexistent.json']],
    ['check-deps.js', ['--root', '/nonexistent-xyz']],
    ['cursor-hooks.js', ['bogus-command']],
    ['pr-review.js', ['post']],
    ['pr-status.js', ['start']],
  ];
  it('missing root exits 64 without a stack trace (QM1 table)', () => {
    for (const [script, args] of CHECKERS) {
      const result = run(script, args);
      assert.equal(result.status, 64, script + ': ' + result.stderr);
      assert.ok(!/^\s+at\s/m.test(result.stderr),
        script + ' leaked a stack trace');
    }
  });

  it('CLI convention: help 0, self-test extra 64, duplicates 64, ' +
    'flag=value, value swallowing rejected (QS1 table)', () => {
    for (const script of ['boundaries.js', 'supply-chain.js',
      'structural-diff.js', 'design-notes.js', 'contract-diff.js',
      'eval-check.js', 'stack-classify.js', 'corpus-check.js',
      'pr-ledger.js', 'pre-check.js', 'scanner-leads.js',
      'semgrep-tripwire.js', 'skill-audit.js', 'coverage.js',
      'validate-findings.js', 'findings-to-sarif.js', 'baseline.js',
      'design.js', 'security-model.js', 'entry-points.js',
      'install.js', 'uninstall.js', 'sync-adapters.js',
      'validate-system-design-report.js', 'check-deps.js',
      'cursor-hooks.js', 'pr-review.js', 'pr-status.js']) {
      assert.equal(run(script, ['--help']).status, 0, script + ' --help');
    }
    assert.equal(run('supply-chain.js',
      ['--self-test', 'extra']).status, 64);
    assert.equal(run('boundaries.js',
      ['--root', '.', '--root', '.']).status, 64);
    assert.equal(run('stack-classify.js',
      ['--root=' + ROOT]).status === 64, false);
    assert.equal(run('boundaries.js', ['--root', '--json']).status, 64);
    assert.equal(run('install.js', ['--bogus']).status, 64);
  });

  it('backdated --now/--today refused (SS2)', () => {
    assert.equal(run('boundaries.js',
      ['--root', '.', '--now', '2020-01-01']).status, 64);
    assert.equal(run('security-model.js',
      ['check', '--root', '.', '--today', '2020-01-01']).status, 64);
    const dir = tempDir();
    const findingsFile = path.join(dir, 'findings.json');
    fs.writeFileSync(findingsFile,
      JSON.stringify({ version: 1, findings: [] }));
    const backdated = run('design.js',
      ['baseline', 'check', '--root', dir, '--findings', findingsFile,
        '--now', '2020-01-01']);
    assert.equal(backdated.status, 64);
    assert.match(backdated.stderr, /past|backdat/i,
      'the backdating guard itself must be what fails');
  });
});

describe('whole-stack r1: regex/glob bounds (M4)', () => {
  it('nested quantifiers and backreferences rejected', () => {
    assert.equal(hasNestedQuantifier('(a+)+$'), true);
    // Conservative: alternation inside a quantified group is
    // rejected even when branches look disjoint (r2 M4a).
    assert.equal(hasNestedQuantifier('(a|b)*c'), true);
    assert.equal(hasNestedQuantifier('(a)\\1'), true);
    assert.equal(hasNestedQuantifier('[(+)]+'), false);
  });

  it('pr-ledger scope glob with many ** rejected; broad scope is a gap', () => {
    const base = {
      version: 1, pr: { id: '1' }, scope: { globs: ['src/**'] },
      rounds: [{ round: 1, blocking: 0 }], entries: [],
    };
    const many = JSON.parse(JSON.stringify(base));
    many.scope.globs = ['**/**/**/**/**'];
    assert.ok(validateLedger(many).length > 0);
    const broad = JSON.parse(JSON.stringify(base));
    broad.scope.globs = ['**'];
    const result = analyzeLedger(broad, { changedFiles: [] });
    assert.equal(result.converged, false);
    assert.ok(result.gaps.some((g) =>
      /matches everything/.test(g.reason || g)));
  });

  it('HIGH entry cannot be blocking:false (SS10)', () => {
    const doc = {
      version: 1, pr: { id: '1' }, scope: { globs: ['src/**'] },
      rounds: [{ round: 1, blocking: 0 }],
      entries: [{ id: 'a', title: 't', severity: 'HIGH',
        blocking: false, status: 'deferred', reason: 'later',
        revisitWhen: 'x', history: [{ round: 1, status: 'deferred' }] }],
    };
    assert.ok(validateLedger(doc)
      .some((e) => e.includes('blocking')));
  });
});

describe('whole-stack r1: entry-points auth masking (M8)', () => {
  it('comment/string auth signals are masked, role literal kept', () => {
    const masked = maskCommentsAndStrings(
      "router.post('/x', handler); // requireAuth TODO\n" +
      "const s = 'requireAdmin'; hasRole('admin');");
    assert.ok(!masked.includes('requireAuth'));
    assert.ok(!masked.includes('requireAdmin'));
    assert.ok(masked.includes("'admin'"));
    assert.equal(masked.length,
      ("router.post('/x', handler); // requireAuth TODO\n" +
       "const s = 'requireAdmin'; hasRole('admin');").length);
  });
});

describe('whole-stack r1: supply chain (M9/SS4)', () => {
  const vuln = (affected) => parseOsv(JSON.stringify({
    vulns: [{ id: 'X', affected }],
  }))[0];
  const pkg = (version) => ({ name: 'foo', version });

  it('reintroduced range affects later version (event order)', () => {
    const v = vuln([{ package: { name: 'foo', ecosystem: 'npm' },
      ranges: [{ type: 'SEMVER', events: [
        { introduced: '0' }, { fixed: '1.0.0' },
        { introduced: '2.0.0' }] }] }]);
    assert.equal(osvMatches(v, pkg('2.5.0')), true);
    assert.equal(osvMatches(v, pkg('1.5.0')), false);
  });

  it('ecosystem mismatch does not match; missing is undecidable', () => {
    const py = vuln([{ package: { name: 'foo', ecosystem: 'PyPI' },
      versions: ['1.0.0'] }]);
    assert.equal(osvMatches(py, pkg('1.0.0')), false);
    const none = vuln([{ package: { name: 'foo' },
      versions: ['1.0.0'] }]);
    assert.equal(osvMatches(none, pkg('1.0.0')), null);
  });

  it('versions list does not short-circuit ranges', () => {
    const v = vuln([{ package: { name: 'foo', ecosystem: 'npm' },
      versions: ['9.9.9'],
      ranges: [{ type: 'SEMVER', events: [
        { introduced: '0' }, { fixed: '2.0.0' }] }] }]);
    assert.equal(osvMatches(v, pkg('1.0.0')), true);
  });

  it('GIT range is undecidable, never clean', () => {
    const v = vuln([{ package: { name: 'foo', ecosystem: 'npm' },
      ranges: [{ type: 'GIT', events: [{ introduced: 'abc' }] }] }]);
    assert.equal(osvMatches(v, pkg('1.0.0')), null);
  });

  it('resolved URL credentials redacted; pnpm snapshot requiresBuild merged', () => {
    assert.ok(!redactUrl('https://user:secretpw@example.com/x.tgz')
      .includes('secretpw'));
    const parsed = parsePnpmLock([
      'lockfileVersion: \'9.0\'', '', 'packages:', '',
      '  native@1.0.0:', '    resolution: {integrity: sha512-x}', '',
      'snapshots:', '', '  native@1.0.0:',
      '    requiresBuild: true', '',
    ].join('\n'));
    assert.equal(parsed.packages[0].hasInstallScript, true);
  });
});

describe('whole-stack r1: scanner leads (M10/SS5/QS3)', () => {
  it('broad patterns include .+ ^.*$ and whole-tree prefixes', () => {
    for (const p of ['.+', '^.*$', '.*', '**', 'src', 'src/',
      'src/**', './src/**']) {
      assert.equal(isBroadPattern(p), true, p);
    }
    assert.equal(isBroadPattern('src/generated/**'), false);
  });

  it('config audit covers .trivyignore and names not-inspected', () => {
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, '.trivyignore'), 'CVE-1\n.*\n');
    const audit = auditScannerConfigs(dir);
    assert.ok(audit.findings.length > 0);
    assert.ok(Array.isArray(audit.notInspected));
  });

  it('redaction covers sk_live, JWT, hex, base64, URL credentials', () => {
    const samples = [
      'sk_' + 'live_' + 'abcdefghijklmnopqrstuvwx',
      'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart',
      'a'.repeat(40),
      'https://user:hunter2pw@example.com/x',
    ];
    for (const sample of samples) {
      assert.ok(!sanitizeText('leak ' + sample).includes(
        sample.slice(0, 20)), sample);
    }
    // The same 40 hex as a /commit/<sha> URL segment is a
    // commit identifier and stays readable.
    const sha = '0123456789abcdef0123456789abcdef01234567';
    assert.ok(sanitizeText(
      'https://example.com/x/y/commit/' + sha).includes(sha));
  });

  it('controls validate: horizon + name-at-line verification', () => {
    const far = { version: 1, controls: [{ id: 'c1', name: 'guard',
      file: 'src/a.js', lineStart: 1, expiresAt: '2999-01-01' }] };
    assert.ok(validateControls(far).length > 0);
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, 'src'));
    fs.writeFileSync(path.join(dir, 'src/a.js'),
      'function other() {}\n'.repeat(30));
    const doc = { version: 1, controls: [{ id: 'c1', name: 'guardFn',
      file: 'src/a.js', lineStart: 1 }] };
    const stale = checkControls(dir, doc);
    assert.ok(stale.length > 0);
    assert.match(stale[0].reason, /does not name/);
  });
});

describe('whole-stack r1: pre-check, baseline, structural, coverage', () => {
  it('binary/mode/rename-only diff sections are skipped (M11)', () => {
    const binary = 'diff --git a/.env b/.env\nBinary files a/.env ' +
      'and b/.env differ\n';
    assert.ok(diffSectionSkips(binary).length > 0);
    const scanned = scanDiff(binary);
    assert.equal(scanned.findings.length, 0);
    assert.ok(scanned.skipped.length > 0);
    const mode = 'diff --git a/x.sh b/x.sh\nold mode 100644\n' +
      'new mode 100755\n';
    assert.ok(diffSectionSkips(mode).length > 0);
    const rename = 'diff --git a/old.js b/new.js\n' +
      'similarity index 100%\nrename from old.js\nrename to new.js\n';
    assert.ok(diffSectionSkips(rename)
      .some((s) => JSON.stringify(s).includes('old.js')));
  });

  it('baseline scopeCovers + symlink class marker (M12/SS14)', () => {
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
    assert.equal(scopeCovers('src/', 'src/a.js'), true);
    assert.equal(scopeCovers('src/b.js', 'src/a.js'), false);
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, 'real.txt'), 'x');
    fs.symlinkSync(path.join(dir, 'real.txt'),
      path.join(dir, 'link.txt'));
    const tree = hashTree(dir);
    // Class hash only (inside/outside+depth+extension): the marker
    // is link:<sha256 of class>, never the target path or a hash of
    // it a reader could guess offline (r2 S3).
    assert.match(tree['link.txt'], /^link:[0-9a-f]{64}$/);
    assert.ok(!tree['link.txt'].includes('real'));
    fs.unlinkSync(path.join(dir, 'link.txt'));
    fs.symlinkSync('/etc/passwd', path.join(dir, 'link.txt'));
    assert.notEqual(hashTree(dir)['link.txt'], tree['link.txt'],
      'retarget across classes changes the marker');
  });

  it('structural identity includes file; gaps validated (SS6)', () => {
    const snap = (file, classification) => ({
      version: 1, kind: 'structural-baseline',
      generatedAt: '2026-12-24T00:00:00.000Z',
      filesInspected: { entryPoints: 1, boundaries: 1 },
      entryPoints: [{ label: 'POST /x', kind: 'route',
        classification, file }],
      boundaryFindings: [], modules: [], gaps: [],
    });
    const diff = diffStructural(snap('src/a.js', 'authenticated'),
      snap('src/b.js', 'unauthenticated'));
    assert.equal(diff.newEntryPoints.length, 1);
    assert.ok(diff.triggers.some((t) => t.kind === 'new-entry-point'));
    const bad = snap('src/a.js', 'authenticated');
    bad.gaps = [{ scope: 'x', reason: 'y', evil: 1 }];
    assert.ok(validateSnapshot(bad, 'old').length > 0);
    const badKind = snap('src/a.js', 'authenticated');
    delete badKind.entryPoints[0].kind;
    assert.ok(validateSnapshot(badKind, 'old').length > 0);
  });

  it('zero covered units is partial unless opted out (SS7)', () => {
    const doc = { version: 1, findings: [], coverage: { units: [
      { id: 'a/b/a01-2025', surface: 'a', trust_boundary: 'b',
        attack_class: 'A01:2025', status: 'not_applicable',
        reason: 'no such surface in this service' },
    ] } };
    const summary = summarizeCoverage(doc);
    assert.equal(summary.partial, true);
    assert.ok(summary.reasons.includes('no_covered_units'));
    assert.equal(summarizeCoverage(doc,
      { allowNoCovered: true }).partial, false);
  });
});

describe('whole-stack r1: boundaries, eval, contract, fitness, lib', () => {
  it('cycles disabled and broad allowlist are gaps (SS9)', () => {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src/a.js'), 'export const a = 1;\n');
    const off = checkBoundaries(dir, { config: {
      version: 1, cycles: false, rules: [],
    } });
    assert.ok(off.gaps.length > 0);
    assert.notEqual(off.exitCode, 0);
    const broad = checkBoundaries(dir, { config: {
      version: 1, rules: [{ id: 'no-lib', from: 'src/**', to: 'lib/**' }],
      allowlist: [{ rule: '*', from: '**', to: '**',
        reason: 'because', expires: inDays(30) }],
    } });
    assert.ok(broad.gaps.some((g) => /broad/i.test(g.reason)));
  });

  it('eval ablation delta zero does not earn context (SS8)', () => {
    const { ablation, loadCases } = require('../scripts/eval-check');
    const dir = tempDir();
    const cases = loadCases(path.join(ROOT, 'evals'));
    const flat = cases.map((c) => ({
      caseId: c.id, triggered: true, finding: false,
      verdict: 'none', severity: 'NONE',
    }));
    const write = (name, skillMode) => {
      const file = path.join(dir, name);
      fs.writeFileSync(file, JSON.stringify(
        { run: { skillMode, model: 'fixture-model' }, results: flat }));
      return file;
    };
    const report = ablation(path.join(ROOT, 'evals'),
      write('with.json', 'with-skill'),
      write('without.json', 'without-skill'));
    // r31: identical rows — triggering on the no-trigger
    // case is recorded chatty engagement on both sides, so
    // it fails both equally: ΔpassRate is 0 with no flips,
    // never a manufactured improvement or regression.
    assert.equal(report.delta.passRate, 0);
    assert.deepEqual(report.flips, []);
    assert.equal(report.delta.triggerRate, null);
    assert.equal(report.earnsContext, false);
    const cli = run('eval-check.js', ['ablation',
      '--root', path.join(ROOT, 'evals'),
      '--with', path.join(dir, 'with.json'),
      '--without', path.join(dir, 'without.json')]);
    assert.equal(cli.status, 1, cli.stdout + cli.stderr);
  });

  it('contract-diff: additionalProperties opened on output breaks (SS12)', () => {
    const { diffContracts, normalize } = require('../scripts/contract-diff');
    const oldDoc = normalize({ tools: [{ name: 't',
      inputSchema: { type: 'object' },
      outputSchema: { type: 'object', additionalProperties: false } }] },
    'old');
    const newDoc = normalize({ tools: [{ name: 't',
      inputSchema: { type: 'object' },
      outputSchema: { type: 'object', additionalProperties: true } }] },
    'new');
    const report = diffContracts(oldDoc, newDoc);
    assert.ok(report.breaking.some((c) =>
      c.kind === 'additional-properties-opened'));
  });

  it('fitness execution requires trust acknowledgement (SS1)', () => {
    const refused = run('design-notes.js', ['validate', '--root', '.',
      '--require', 'fitness', '--run-fitness']);
    assert.equal(refused.status, 64);
    assert.match(refused.stderr, /i-trust-this-repo/);
    const trusted = run('design-notes.js', ['validate', '--root', '.',
      '--require', 'fitness', '--run-fitness', '--i-trust-this-repo']);
    assert.equal(trusted.status, 0, trusted.stderr);
  });

  it('fitness registry entries are real repo checks (QS4)', () => {
    const registry = fs.readFileSync(
      path.join(ROOT, '.loupe/fitness.md'), 'utf8');
    assert.ok(!registry.includes('--self-test'),
      'fitness entries must not be tool self-tests');
    const entries = [...registry.matchAll(
      /^## (FF-\d+) .*\n- Protects: .*\n- Check: command: node (\S+\.js)/gm)];
    assert.ok(entries.length >= 4,
      'every FF entry is an executable node command: ' +
      entries.map((e) => e[1]).join(','));
    for (const [, id, script] of entries) {
      assert.ok(fs.existsSync(path.join(ROOT, script)),
        id + ' script exists: ' + script);
    }
    assert.equal(checkDeps(ROOT).ok, true);
  });

  it('shared constants: secret names + tag chars (QS2)', () => {
    for (const name of ['credentials.json', 'secrets.json',
      'service-account-prod.json', '.env', 'id_rsa']) {
      assert.ok(lib.SECRET_NAME.test(name), name);
    }
    assert.ok(lib.CONTROL_OR_BIDI.test('\u{E0041}'));
    assert.equal(lib.expiryWithinHorizon(inDays(800)), false);
    assert.equal(lib.expiryWithinHorizon(inDays(365)), true);
  });

  it('committed .loupe registries validate', () => {
    assert.equal(run('boundaries.js', ['--root', '.']).status, 0);
    assert.equal(run('scanner-leads.js',
      ['controls', 'validate', '--root', '.']).status, 0);
    assert.equal(run('security-model.js',
      ['check', '--root', '.']).status, 0);
    assert.equal(run('design-notes.js', ['validate', '--root', '.',
      '--require', 'fitness']).status, 0);
  });
});

describe('whole-stack r1: design silent renewal (M5)', () => {
  const { createDesignBaseline, compareDesignBaseline } =
    require('../scripts/design');
  const finding = (overrides = {}) => ({
    kind: 'design', id: 'D-1', ruleId: 'dual-write',
    axis: 'data-consistency', severity: 'major',
    confidence: 'CONFIRMED', verdict: 'confirmed',
    evidenceKind: { state: 'implemented', source: 'code',
      strength: 'observed' },
    title: 'Dual write', flow: 'checkout', component: 'orders-api',
    invariant: 'one authoritative store', consequence: 'diverge',
    smallestFix: 'derive', reversibility: 'hard-to-reverse',
    blastRadius: 'system', status: 'open',
    location: { file: 'src/orders.js', lineStart: 1 },
    ...overrides,
  });
  const now = { now: new Date('2026-12-24T00:00:00Z') };

  it('deferred expiry extension un-knows', () => {
    const deferred = finding({ status: 'deferred-debt',
      verdict: 'debt-recorded', decisionRef: 'ADR-0001',
      revisitWhen: 'later', expiresAt: '2027-06-01' });
    const baseline = createDesignBaseline(
      { version: 1, findings: [deferred] }, now);
    const renewed = compareDesignBaseline(baseline,
      { version: 1, findings: [{ ...deferred,
        expiresAt: '2028-06-01' }] }, now);
    assert.equal(renewed.known.length, 0);
    assert.equal(renewed.worsened.length, 1);
  });

  it('accepted -> deferred flip un-knows', () => {
    const accepted = finding({ status: 'accepted-tradeoff',
      verdict: 'tradeoff-accepted', decisionRef: 'ADR-0001',
      revisitWhen: 'later', expiresAt: '2027-06-01' });
    const baseline = createDesignBaseline(
      { version: 1, findings: [accepted] }, now);
    const flipped = compareDesignBaseline(baseline,
      { version: 1, findings: [{ ...accepted,
        status: 'deferred-debt', verdict: 'debt-recorded' }] }, now);
    assert.equal(flipped.known.length, 0);
    assert.equal(flipped.worsened.length, 1);
  });
});
