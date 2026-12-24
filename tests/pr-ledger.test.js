'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const {
  validateLedger, analyzeLedger, matchGlob, isScopeGlob,
} = require('../scripts/pr-ledger');
const { validateFindings, fingerprint } = require('../scripts/findings');
const { toSarif } = require('../scripts/findings-to-sarif');
const { createBaseline, compareBaseline } = require('../scripts/baseline');

const tempDirs = [];
after(() => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
});
function runCli(argv) {
  return spawnSync(process.execPath,
    [path.join(__dirname, '..', 'scripts', 'pr-ledger.js'), ...argv],
    { encoding: 'utf8' });
}
function read(relative) {
  return fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');
}

const finding = (overrides = {}) => ({
  id: 'F-1', category: 'authz', title: 'Invoice read lacks owner check',
  severity: 'HIGH', confidence: 'CONFIRMED', verdict: 'confirmed',
  file: 'src/invoices/read.js', lineStart: 10,
  attackPath: 'GET /invoices/:id', impact: 'cross-tenant read',
  fix: 'scope the query by owner',
  poc: { artifact: '.loupe/poc/f-1.js', bounded: true,
    usesLiveCredentials: false, usesRealData: false,
    marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
  trace: { source: 'GET /invoices/:id id parameter',
    sink: 'invoice query without owner scope',
    precondition: 'attacker holds any valid account' },
  ...overrides,
});
const sweep = (overrides = {}) => ({
  patterns: ['findInvoiceById'], axes: ['route', 'entry-point'],
  filesScanned: 23, outcome: 'variants_found', ...overrides,
});

describe('variant sweep findings schema', () => {
  it('accepts variant_query and a family-linked variant', () => {
    const original = finding({ variant_query: sweep() });
    const variant = finding({
      id: 'F-2', file: 'src/invoices/export.js',
      title: 'Invoice export lacks owner check',
      variantOf: fingerprint(original), family: fingerprint(original),
    });
    assert.deepEqual(validateFindings(
      { version: 1, findings: [original, variant] }), []);
  });

  it('accepts a variant whose original is already fixed and absent', () => {
    const variant = finding({
      variantOf: 'loupe-0123456789abcdef', family: 'loupe-0123456789abcdef',
    });
    assert.deepEqual(validateFindings({ version: 1, findings: [variant] }), []);
  });

  it('rejects a sweep wider than 40 files', () => {
    const errors = validateFindings({ version: 1, findings: [
      finding({ variant_query: sweep({ filesScanned: 41 }) })] });
    assert.match(errors.join('\n'), /filesScanned.*1-40/);
  });

  it('rejects option-like, duplicate, and empty patterns', () => {
    for (const patterns of [['-e'], ['x', 'x'], [], ['']]) {
      const errors = validateFindings({ version: 1, findings: [
        finding({ variant_query: sweep({ patterns }) })] });
      assert.match(errors.join('\n'), /variant_query\.patterns/);
    }
  });

  it('rejects unknown axes and outcomes', () => {
    assert.match(validateFindings({ version: 1, findings: [
      finding({ variant_query: sweep({ axes: ['vibes'] }) })] }).join('\n'),
      /variant_query\.axes/);
    assert.match(validateFindings({ version: 1, findings: [
      finding({ variant_query: sweep({ outcome: 'looked' }) })] }).join('\n'),
      /variant_query\.outcome/);
  });

  it('requires family with variantOf and rejects self-reference', () => {
    assert.match(validateFindings({ version: 1, findings: [
      finding({ variantOf: 'loupe-0123456789abcdef' })] }).join('\n'),
      /family is required/);
    const self = finding();
    assert.match(validateFindings({ version: 1, findings: [
      finding({ variantOf: fingerprint(self), family: fingerprint(self) })] })
      .join('\n'), /must not be the finding itself|root original/);
  });

  it('rejects a family that disagrees with the in-document parent', () => {
    const original = finding();
    const variant = finding({
      id: 'F-2', file: 'src/invoices/export.js',
      title: 'Invoice export lacks owner check',
      variantOf: fingerprint(original), family: 'loupe-0123456789abcdef',
    });
    assert.match(validateFindings(
      { version: 1, findings: [original, variant] }).join('\n'),
      /family must match/);
  });

  it('rejects a variantOf cycle', () => {
    const a = finding();
    const b = finding({ id: 'F-2', file: 'src/b.js', title: 'Other defect' });
    const cyclic = [
      { ...a, variantOf: fingerprint(b), family: fingerprint(b) },
      { ...b, variantOf: fingerprint(a), family: fingerprint(a) },
    ];
    assert.match(validateFindings({ version: 1, findings: cyclic }).join('\n'),
      /cycles|family must match/);
  });

  it('carries variant links into SARIF properties', () => {
    const original = finding();
    const variant = finding({
      id: 'F-2', file: 'src/invoices/export.js',
      title: 'Invoice export lacks owner check',
      variantOf: fingerprint(original), family: fingerprint(original),
    });
    const sarif = toSarif({ version: 1, findings: [variant] }, '0.0.0');
    const properties = sarif.runs[0].results[0].properties;
    assert.equal(properties.variantOf, fingerprint(original));
    assert.equal(properties.family, fingerprint(original));
  });

  it('baselines variant links; changing the family un-knows', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-variant-'));
    tempDirs.push(root);
    fs.mkdirSync(path.join(root, 'src/invoices'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src/invoices/export.js'), 'x\n');
    fs.mkdirSync(path.join(root, '.loupe', 'poc'), { recursive: true });
    fs.writeFileSync(path.join(root, '.loupe', 'poc', 'f-1.js'),
      'console.log("LOUPE-POC-F1");\n');
    const variant = finding({
      file: 'src/invoices/export.js',
      title: 'Invoice export lacks owner check',
      variantOf: 'loupe-0123456789abcdef', family: 'loupe-0123456789abcdef',
    });
    const baseline = createBaseline(root, { version: 1, findings: [variant] });
    assert.equal(baseline.findings[0].family, 'loupe-0123456789abcdef');
    const same = compareBaseline(root, baseline,
      { version: 1, findings: [variant] });
    assert.deepEqual(same.known, [fingerprint(variant)]);
    const moved = compareBaseline(root, baseline, { version: 1, findings: [
      { ...variant, variantOf: 'loupe-fedcba9876543210',
        family: 'loupe-fedcba9876543210' }] });
    assert.equal(moved.known.length, 0);
    assert.equal(moved.new.length, 1);
  });
});

const entry = (overrides = {}) => ({
  id: 'authz-invoice-owner', title: 'Invoice read lacks owner check',
  blocking: true, severity: 'HIGH', status: 'fixed',
  firstSeenRound: 1, lastSeenRound: 1,
  history: [{ round: 1, status: 'open' }, { round: 1, status: 'fixed' }],
  fixPin: { test: 'tests/invoices/read.test.js', failsOnPreFix: true },
  ...overrides,
});
const ledger = (overrides = {}) => ({
  version: 1,
  scope: { globs: ['src/**', 'tests/**'] },
  pr: { baseRef: 'main' },
  rounds: [{ round: 1, blocking: 0, headSha: 'abc1234' }],
  entries: [entry()],
  ...overrides,
});
const openEntry = (overrides = {}) => entry({
  status: 'open', fixPin: undefined,
  history: [{ round: 1, status: 'open' }], ...overrides,
});

describe('pr-ledger validation', () => {
  it('accepts a converged ledger and analyzes it clean', () => {
    assert.deepEqual(validateLedger(ledger()), []);
    const result = analyzeLedger(ledger(), { changedFiles: ['src/a.js'] });
    assert.equal(result.converged, true);
    assert.equal(result.exitCode, 0);
  });

  it('requires reason for rejected/deferred and revisitWhen for deferred', () => {
    const rejected = entry({
      status: 'rejected', fixPin: undefined,
      history: [{ round: 1, status: 'open' }, { round: 1, status: 'rejected' }],
    });
    assert.match(validateLedger(ledger({ entries: [rejected] })).join('\n'),
      /reason/);
    const deferred = entry({
      status: 'deferred', reason: 'needs product call', fixPin: undefined,
      history: [{ round: 1, status: 'open' }, { round: 1, status: 'deferred' }],
    });
    assert.match(validateLedger(ledger({ entries: [deferred] })).join('\n'),
      /revisitWhen/);
  });

  it('rejected entries re-open only with new evidence', () => {
    const base = entry({
      status: 'rejected', reason: 'control at src/guard.js:12',
      fixPin: undefined,
      history: [{ round: 1, status: 'open' }, { round: 1, status: 'rejected' }],
    });
    const refiled = { ...base, status: 'open',
      history: [...base.history, { round: 1, status: 'open' }] };
    assert.match(validateLedger(ledger({ entries: [refiled] })).join('\n'),
      /newEvidence/);
    const withEvidence = { ...base, status: 'open',
      history: [...base.history,
        { round: 1, status: 'open', newEvidence: 'guard removed in abc123' }] };
    assert.deepEqual(validateLedger(ledger({ entries: [withEvidence] })), []);
  });

  it('fixed entries require a fix pin that fails on pre-fix code', () => {
    assert.match(validateLedger(ledger({
      entries: [entry({ fixPin: undefined })] })).join('\n'), /fixPin/);
    assert.match(validateLedger(ledger({
      entries: [entry({ fixPin: { test: 't.js', failsOnPreFix: false } })] }))
      .join('\n'), /failsOnPreFix must be true/);
    const waived = ledger({ entries: [entry({
      fixPin: undefined, fixPinWaiver: 'docs-only fix' })] });
    assert.deepEqual(validateLedger(waived), []);
    const result = analyzeLedger(waived, { changedFiles: [] });
    assert.equal(result.converged, true);
    assert.equal(result.exitCode, 10);
    assert.deepEqual(result.fixPinWaivers, ['authz-invoice-owner']);
  });

  it('rejects duplicate ids, non-sequential rounds, inconsistent history', () => {
    assert.match(validateLedger(ledger({
      entries: [entry(), entry()] })).join('\n'), /duplicate id/);
    assert.match(validateLedger(ledger({
      rounds: [{ round: 2, blocking: 0 }] })).join('\n'), /sequential/);
    assert.match(validateLedger(ledger({
      entries: [entry({ status: 'open' })] })).join('\n'),
      /status must equal the last history status/);
    assert.match(validateLedger(ledger({
      entries: [entry({ firstSeenRound: 1, lastSeenRound: 9 })] })).join('\n'),
      /lastSeenRound/);
  });

  it('rejects illegal transitions and unexplained regressions', () => {
    const direct = entry({
      status: 'rejected', reason: 'no', fixPin: undefined,
      history: [{ round: 1, status: 'fixed' }, { round: 1, status: 'rejected' }],
    });
    assert.match(validateLedger(ledger({ entries: [direct] })).join('\n'),
      /not allowed/);
    const regression = entry({
      status: 'open',
      history: [{ round: 1, status: 'open' }, { round: 1, status: 'fixed' },
        { round: 1, status: 'open' }],
    });
    assert.match(validateLedger(ledger({ entries: [regression] })).join('\n'),
      /regression/);
  });

  it('validates variant fields on ledger entries like findings', () => {
    assert.match(validateLedger(ledger({ entries: [entry({
      variant_query: sweep({ filesScanned: 99 }) })] })).join('\n'),
      /filesScanned/);
    assert.deepEqual(validateLedger(ledger({ entries: [entry({
      variant_query: sweep({ outcome: 'none_found' }),
      variantOf: 'loupe-0123456789abcdef',
      family: 'loupe-0123456789abcdef' })] })), []);
  });
});

describe('pr-ledger check: detectors, scope, convergence', () => {
  it('blocking non-decreasing across 3 rounds escalates', () => {
    const doc = ledger({
      rounds: [{ round: 1, blocking: 2 }, { round: 2, blocking: 2 },
        { round: 3, blocking: 3 }],
      entries: [openEntry({ lastSeenRound: 3 })],
    });
    assert.deepEqual(validateLedger(doc), []);
    const result = analyzeLedger(doc, { changedFiles: [] });
    assert.equal(result.exitCode, 1);
    assert.ok(result.escalations.some(
      (item) => item.detector === 'blocking-non-decreasing-3-rounds'));
  });

  it('decreasing blocking does not trip the detector', () => {
    const doc = ledger({
      rounds: [{ round: 1, blocking: 3 }, { round: 2, blocking: 2 },
        { round: 3, blocking: 1 }],
      entries: [openEntry({ lastSeenRound: 3 })],
    });
    const result = analyzeLedger(doc, { changedFiles: [] });
    assert.ok(!result.escalations.some(
      (item) => item.detector === 'blocking-non-decreasing-3-rounds'));
  });

  it('same entry open 3 rounds escalates', () => {
    const doc = ledger({
      rounds: [{ round: 1, blocking: 1 }, { round: 2, blocking: 1 },
        { round: 3, blocking: 0 }],
      entries: [openEntry({ blocking: false, lastSeenRound: 3 })],
    });
    const result = analyzeLedger(doc, { changedFiles: [] });
    assert.ok(result.escalations.some(
      (item) => item.detector === 'open-3-rounds'));
    assert.equal(result.exitCode, 1);
  });

  it('fixed twice escalates', () => {
    const doc = ledger({
      rounds: [{ round: 1, blocking: 0 }, { round: 2, blocking: 0 }],
      entries: [entry({ lastSeenRound: 2, history: [
        { round: 1, status: 'open' }, { round: 1, status: 'fixed' },
        { round: 2, status: 'open', note: 'regressed via export route' },
        { round: 2, status: 'fixed' }] })],
    });
    assert.deepEqual(validateLedger(doc), []);
    const result = analyzeLedger(doc, { changedFiles: [] });
    assert.ok(result.escalations.some(
      (item) => item.detector === 'fixed-twice'));
  });

  it('scope guard flags out-of-scope files; globs are exact', () => {
    assert.equal(matchGlob('src/**', 'src/a/b.js'), true);
    assert.equal(matchGlob('src/*.js', 'src/a/b.js'), false);
    assert.equal(matchGlob('**/*.md', 'docs/x.md'), true);
    assert.equal(matchGlob('*.md', 'docs/x.md'), false);
    assert.equal(matchGlob('README.md', 'README.md'), true);
    assert.equal(isScopeGlob('src/**'), true);
    assert.equal(isScopeGlob('src/**b'), false);
    assert.equal(isScopeGlob('../src/**'), false);
    assert.equal(isScopeGlob('/src/**'), false);
    const result = analyzeLedger(ledger(),
      { changedFiles: ['src/a.js', 'infra/main.tf', 'scratch.js'] });
    assert.deepEqual(result.scopeViolations, ['infra/main.tf', 'scratch.js']);
    assert.equal(result.exitCode, 1);
    assert.equal(result.converged, false);
  });

  it('capped is NOT converged and gates', () => {
    const doc = ledger({
      maxRounds: 2,
      rounds: [{ round: 1, blocking: 1 }, { round: 2, blocking: 1 }],
      entries: [openEntry({ lastSeenRound: 2 })],
    });
    const result = analyzeLedger(doc, { changedFiles: [] });
    assert.equal(result.capped, true);
    assert.match(result.header, /capped at 2 rounds, NOT converged/);
    assert.equal(result.exitCode, 1);
  });

  it('zero rounds and un-run scope guard are incomplete, never clean', () => {
    const empty = analyzeLedger(
      ledger({ rounds: [], entries: [] }), { changedFiles: [] });
    assert.equal(empty.exitCode, 10);
    assert.equal(empty.converged, false);
    const noScopeRun = analyzeLedger(ledger(), {});
    assert.equal(noScopeRun.exitCode, 10);
    assert.match(noScopeRun.gaps.join('\n'), /scope guard not run/);
  });

  it('deferrals make convergence partial', () => {
    const doc = ledger({ entries: [entry(), entry({
      id: 'nice-copy', title: 'Copy tweak', blocking: false,
      severity: 'LOW',
      status: 'deferred', reason: 'product call pending',
      revisitWhen: 'copy review lands', fixPin: undefined,
      history: [{ round: 1, status: 'open' },
        { round: 1, status: 'deferred' }] })] });
    assert.deepEqual(validateLedger(doc), []);
    const result = analyzeLedger(doc, { changedFiles: [] });
    assert.equal(result.converged, true);
    assert.equal(result.exitCode, 10);
    assert.match(result.header, /NOT fully converged/);
  });
});

describe('pr-ledger CLI with a real git repo', () => {
  function gitRepo() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-ledger-'));
    tempDirs.push(root);
    const git = (...args) => execFileSync('git', ['-C', root, ...args],
      { encoding: 'utf8' });
    git('init', '-q');
    git('config', 'user.email', 'loupe@example.invalid');
    git('config', 'user.name', 'Loupe Test');
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src/a.js'), 'base\n');
    git('add', '.');
    git('commit', '-qm', 'base');
    return { root, git };
  }
  function writeLedger(root, doc) {
    fs.mkdirSync(path.join(root, '.loupe'), { recursive: true });
    const file = path.join(root, '.loupe/pr-ledger.json');
    fs.writeFileSync(file, JSON.stringify(doc, null, 2));
    return file;
  }

  it('validate and check exit 0 on a converged in-scope drive', () => {
    const { root, git } = gitRepo();
    const base = git('rev-parse', 'HEAD').trim();
    fs.writeFileSync(path.join(root, 'src/a.js'), 'fixed\n');
    const file = writeLedger(root, ledger({ pr: { baseRef: base },
      rounds: [{ round: 1, blocking: 0, headSha: base }] }));
    assert.equal(runCli(['validate', file]).status, 0);
    const check = runCli(['check', file, '--root', root, '--base', base]);
    assert.equal(check.status, 0, check.stderr + check.stdout);
    assert.equal(JSON.parse(check.stdout).converged, true);
  });

  it('untracked residue outside scope fails the guard', () => {
    const { root, git } = gitRepo();
    const base = git('rev-parse', 'HEAD').trim();
    fs.writeFileSync(path.join(root, 'scratch-debug.js'), 'console.log(1)\n');
    const file = writeLedger(root, ledger({ pr: { baseRef: base },
      rounds: [{ round: 1, blocking: 0, headSha: base }] }));
    const check = runCli(['check', file, '--root', root, '--base', base]);
    assert.equal(check.status, 1);
    assert.deepEqual(JSON.parse(check.stdout).scopeViolations,
      ['scratch-debug.js']);
  });

  it('a tracked ledger escalates', () => {
    const { root, git } = gitRepo();
    const file = writeLedger(root, ledger());
    git('add', '-f', '.loupe/pr-ledger.json');
    git('commit', '-qm', 'oops');
    const base = git('rev-parse', 'HEAD').trim();
    writeLedger(root, ledger({ pr: { baseRef: base },
      rounds: [{ round: 1, blocking: 0, headSha: base }] }));
    const check = runCli(['check', file, '--root', root, '--base', base]);
    assert.equal(check.status, 1);
    assert.ok(JSON.parse(check.stdout).escalations.some(
      (item) => item.detector === 'ledger-tracked'));
  });

  it('invalid ledger and bad usage exit 64; self-test passes', () => {
    const { root } = gitRepo();
    const file = writeLedger(root, { version: 2 });
    assert.equal(runCli(['validate', file]).status, 64);
    assert.equal(runCli(['check']).status, 64);
    assert.equal(runCli(['check', file, '--base', 'main']).status, 64);
    assert.equal(runCli(['--self-test']).status, 0);
  });
});

describe('variant sweep + pr-drive wiring', () => {
  it('skills and ruleset carry sweep, ledger, detectors, capped rule', () => {
    const pr = read('skills/loupe-pr/SKILL.md');
    for (const pattern of [/pr-ledger\.json/, /variant sweep/i,
      /one axis at a\s+time/, /variant_query/, /fix pin/i,
      /fails? on the pre-fix|fail for the right reason/i,
      /oscillation/i, /scope guard/i, /capped, NOT converged/,
      /residue strip/i, /new evidence/i]) {
      assert.match(pr, pattern);
    }
    for (const file of ['skills/loupe-review/SKILL.md',
      'skills/loupe-audit/SKILL.md', 'content/ruleset.md']) {
      const text = read(file);
      assert.match(text, /variant_query/, file);
      assert.match(text, /variantOf/, file);
      assert.match(text, /one axis at a time/, file);
      assert.match(text, /40 files/, file);
    }
    assert.match(read('content/ruleset.md'), /capped, NOT converged/);
    assert.match(read('README.md'), /variant-sweep-pr-drive\.md/);
    assert.match(read('CHANGELOG.md'), /Variant sweep \+ PR-drive/);
    assert.match(read('NOTICE'), /Trail of Bits/);
    const pkg = JSON.parse(read('package.json'));
    assert.equal(pkg.scripts['pr-ledger'], 'node scripts/pr-ledger.js');
    assert.equal(pkg.dependencies, undefined);
  });
});
