'use strict';

// Round 21 group 1 regressions (fix round 22): scope negation
// punctuation/predicate binding, security-model exclusion scope /
// broad scope / markdown parsing / qualifiers, mitigated control
// hashing, severity/confidence downgrade, SARIF ingest
// completeness, DoS bounds, config-audit quoted/dotted/anchor keys,
// redaction shapes, broad-pattern spellings, accepted-risk owner,
// secret citation paths, coverage secret paths, controls registry
// symlink/malformed handling, SARIF export redaction, invariant id
// cap, and zizmor config discovery. Each test fails pre-fix.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { describe, it } = require('node:test');

const { validateFindings } = require('../scripts/findings');
const { toSarif } = require('../scripts/findings-to-sarif');
const { createBaseline, compareBaseline, scopeCovers } =
  require('../scripts/baseline');
const { sanitizeText, leadsFromSarif, dedupeLeads, gateFindings,
  auditScannerConfigs, isBroadPattern, checkControls, ingest } =
  require('../scripts/scanner-leads');
const { checkSecurityModel, parseModel, exclusionState,
  exclusionScope, exclusionSuppresses, isConfirmedText, validOwner } =
  require('../scripts/security-model');
const { validateCoverage } = require('../scripts/coverage-ledger');

const FUTURE = new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10);
const FUTURE_YEAR = String(new Date().getUTCFullYear() + 2);
const SCRIPTS = path.join(__dirname, '..', 'scripts');
const cli = (script, args, cwd) => spawnSync(process.execPath,
  [path.join(SCRIPTS, script), ...args],
  { encoding: 'utf8', cwd, timeout: 60000 });

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r21a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.mkdirSync(path.join(root, 'lib'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'a.js'), 'export const a = 1;\n');
  fs.writeFileSync(path.join(root, 'lib', 'guard.js'),
    'export function requireOwner() { return true; }\n');
  return root;
}
function finding(overrides = {}) {
  return {
    id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
    verdict: 'confirmed', category: 'authz', title: 'Record readable',
    file: 'src/a.js', lineStart: 1, attackPath: 'GET /records/:id',
    impact: 'disclosure', fix: 'check owner',
    pocWaiver: { reason: 'no harness for this fixture' },
    ...overrides,
  };
}
const doc = (findings, extra = {}) => ({ version: 1, findings, ...extra });
const fp = (scope) => finding({
  verdict: 'refuted', verdictReason: 'guard on path',
  outcome: 'false-positive', outcomeReason: 'guard kills it',
  outcomeExpiresAt: FUTURE, outcomeScope: scope,
  control: { file: 'lib/guard.js', lineStart: 1 },
});

describe('M1/P-M1 scopeCovers negation punctuation and binding', () => {
  it('markdown/punctuation/slash-joined negation covers nothing', () => {
    for (const scope of [
      'src/a.js excluded!', '**excluded** src/a.js',
      '_excluded_ src/a.js', 'excluded/omitted src/a.js',
      'src/a.js (excluded!)', 'covers src/ except src/a.js!',
      '"excluded" src/a.js', '~excluded~ src/a.js',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
    assert.equal(scopeCovers('covers src/', 'src/a.js'), true);
  });
  it('predicate negation binds to the preceding path', () => {
    for (const scope of [
      'src/a.js is excluded, src/b.js covered',
      'src/a.js is waived, src/b.js covered',
      'src/a.js is not covered, src/b.js covered',
      'src/a.js is exempt, src/b.js covered',
      'all files but src/a.js',
      'src/a.js to be reviewed',
      'src/a.js is untracked',
      'untracked: src/a.js',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
    // Forward-binding forms still scope the rest of the tree.
    assert.equal(scopeCovers('src/ excluding src/a.js', 'src/a.js'), false);
    assert.equal(scopeCovers('src/ excluding src/a.js', 'src/b.js'), true);
  });
  it('end to end: gate, SARIF, and rejected baseline do not suppress', () => {
    const accepted = finding({
      outcome: 'accepted-risk', outcomeReason: 'owner accepted',
      outcomeOwner: 'Alice Chen', outcomeExpiresAt: FUTURE,
      outcomeScope: '**excluded** src/a.js',
    });
    assert.equal(gateFindings(doc([accepted])).exitCode, 1);
    const result = toSarif(doc([fp('**excluded** src/a.js')]))
      .runs[0].results[0];
    assert.equal(result.suppressions, undefined);
    const root = tempRepo();
    const baseline = createBaseline(root, doc([fp('src/a.js excluded!')]));
    const compared = compareBaseline(root, baseline, doc([]));
    assert.equal(compared.rejectedSuppressed.length, 0);
    assert.equal(compared.rejectedReraise.length, 1);
  });
});

describe('M2/P-M2 security-model exclusion scope negation and breadth', () => {
  const entry = (text) => ({
    text, owner: 'Alice Chen', reviewBy: FUTURE,
  });
  it('negation verbs negate path and category mentions', () => {
    for (const verb of ['excludes', 'excluded', 'omit', 'skip',
      'ignore', 'waive', 'drop', 'remove']) {
      const scope = exclusionScope(entry(
        'Scope: ' + verb + ' `src/a.js` category: authz'));
      assert.deepEqual(scope.paths, [], verb);
    }
    for (const text of [
      'Scope: everything but `src/a.js` category: authz',
      'Scope: `src/a.js` omitted category: authz',
      'Scope: `src/a.js` is exempt category: authz',
      'Scope: `src/a.js` waived category: authz',
      'Scope: `src/a.js` **excluded** category: authz',
    ]) {
      assert.deepEqual(exclusionScope(entry(text)).paths, [], text);
    }
    for (const text of [
      'category: authz excluded. Scope: `src/a.js`',
      'excluded category: authz. Scope: `src/a.js`',
    ]) {
      assert.deepEqual(exclusionScope(entry(text)).categories, [], text);
    }
  });
  it('a full negated entry resolves nothing and suppresses nothing', () => {
    const e = entry('Scope: excludes `src/a.js` category: authz. ' +
      'Owner: Alice Chen. Review by: ' + FUTURE + '. Status: confirmed');
    assert.equal(exclusionState(e, '2026-12-24').resolved, false);
    assert.equal(exclusionSuppresses(e,
      { file: 'src/a.js', category: 'authz' }, '2026-12-24'), false);
  });
  it('broad root/wildcard scope and category:* do not resolve', () => {
    for (const text of [
      'Scope: `.` category: authz. Status: confirmed',
      'Scope: `*` category: authz. Status: confirmed',
      'Scope: `**` category: authz. Status: confirmed',
      'Scope: `src/a.js` category: *. Status: confirmed',
      'Scope: everything but `src/legacy/` category: authz. ' +
        'Status: confirmed',
    ]) {
      const state = exclusionState(entry(text), '2026-12-24');
      assert.equal(state.resolved, false, text);
      assert.ok(state.reasons.length, text);
    }
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'SECURITY_MODEL.md'), [
      '# Model', '## Invariants',
      '- **INV-1** Owner only. Enforced by `lib/guard.js`.',
      '## Exclusions',
      '- **EXC-1** Scope: `**` category: authz. Owner: Alice Chen. ' +
        'Review by: ' + FUTURE + '. Status: confirmed',
      '',
    ].join('\n'));
    const report = checkSecurityModel(root, { today: '2026-12-24' });
    assert.equal(report.unresolvedExclusions.length, 1);
    assert.ok(report.warnings.some((w) => w.kind === 'broad-exclusion'));
  });
});

describe('M3 security-model markdown parsing', () => {
  it('setext heading, + bullet, and numbered item are entries', () => {
    const parsed = parseModel('SECURITY_MODEL.md', [
      'Accepted risks', '--------------',
      '+ **AR-1** Old. Owner: Alice Chen. Review by: 2000-01-01.',
      '1. **AR-2** Older. Owner: Alice Chen. Review by: 2000-01-01.',
      '',
    ].join('\n'));
    assert.equal(parsed.acceptedRisks.length, 2);
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'SECURITY_MODEL.md'), [
      '# Model', '## Invariants',
      '- **INV-1** Owner only. Enforced by `lib/guard.js`.',
      'Accepted risks', '--------------',
      '+ **AR-1** Old. Owner: Alice Chen. Review by: 2000-01-01.',
      '',
    ].join('\n'));
    const report = checkSecurityModel(root, { today: '2026-12-24' });
    assert.ok(report.problems.some(
      (p) => p.kind === 'expired-accepted-risk'));
    assert.equal(report.exitCode, 1);
  });
  it('indented code block exclusion is not policy', () => {
    const parsed = parseModel('SECURITY_MODEL.md', [
      '## Exclusions', '',
      '    - **EXC-1** Scope: `src/a.js` category: authz. ' +
        'Owner: Alice Chen. Review by: ' + FUTURE +
        '. Status: confirmed',
      '',
    ].join('\n'));
    assert.equal(parsed.exclusions.length, 0);
  });
  it('duplicate Owner/Status fields are ambiguous', () => {
    const parsed = parseModel('SECURITY_MODEL.md', [
      '## Exclusions',
      '- **EXC-1** Scope: `src/a.js` category: authz. ' +
        'Owner: Alice Chen. Owner: nobody. Review by: ' + FUTURE +
        '. Status: confirmed. Status: pending',
      '',
    ].join('\n'));
    const state = exclusionState(parsed.exclusions[0], '2026-12-24');
    assert.equal(state.resolved, false);
    assert.ok(state.reasons.some((r) => /multiple/.test(r)));
  });
});

describe('M4 confirmation and owner qualifiers', () => {
  it('tentative/temporal/future confirmation is not confirmed', () => {
    const today = '2026-12-24';
    for (const text of [
      'Status: confirmed (tentative)',
      'Status: confirmed effective ' + FUTURE_YEAR,
      'Status: confirmed for ' + FUTURE_YEAR,
      'Status: confirmed during ' + FUTURE_YEAR,
      'Status: confirmed starting ' + FUTURE_YEAR,
      'Status: confirmed on ' + FUTURE_YEAR + '-01-01',
      'Status: confirmed without review',
    ]) {
      assert.equal(isConfirmedText(text, today), false, text);
    }
    assert.equal(isConfirmedText(
      'Status: confirmed on 2026-01-01', today), true);
    assert.equal(isConfirmedText('Status: confirmed', today), true);
  });
  it('qualified owners are no owner', () => {
    for (const owner of ['Alice (tentative)', 'Alice (probably)',
      'Alice (formerly)', 'Alice (terminated)', 'Alice (previous)']) {
      assert.equal(validOwner(owner), false, owner);
    }
    assert.equal(validOwner('Alice Chen'), true);
  });
});

describe('M5/M6 baseline mitigated control and downgrade', () => {
  const mitigated = (control) => finding({
    verdict: 'conditional', condition: 'guard covers reads only',
    outcome: 'mitigated', outcomeReason: 'guard reduces it',
    outcomeExpiresAt: FUTURE, control,
  });
  it('mitigated-conditional with nonexistent control fails create', () => {
    const root = tempRepo();
    assert.throws(() => createBaseline(root, doc([
      mitigated({ file: 'lib/nope.js', lineStart: 1 }),
    ])));
  });
  it('weakening the mitigated control un-knows the finding', () => {
    const root = tempRepo();
    const m = mitigated({ file: 'lib/guard.js', lineStart: 1 });
    const baseline = createBaseline(root, doc([m]));
    assert.equal(compareBaseline(root, baseline, doc([m])).known.length, 1);
    fs.writeFileSync(path.join(root, 'lib', 'guard.js'),
      'export function requireOwner() { return false; }\n');
    const compared = compareBaseline(root, baseline, doc([m]));
    assert.equal(compared.known.length, 0);
    assert.equal(compared.new.length, 1);
  });
  it('severity/confidence downgrade un-knows (no two-step closure)', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([finding()]));
    const downgraded = finding({ severity: 'MEDIUM' });
    const compared = compareBaseline(root, baseline, doc([downgraded]));
    assert.equal(compared.known.length, 0);
    assert.equal(compared.new.length, 1);
    const confidenceDown = finding({ confidence: 'POSSIBLE' });
    assert.equal(compareBaseline(root, baseline, doc([confidenceDown]))
      .new.length, 1);
    // Absence of the HIGH original still pends, never resolves.
    const absent = compareBaseline(root, baseline, doc([]));
    assert.equal(absent.resolved.length, 0);
    assert.equal(absent.closurePending.length, 1);
  });
});

describe('M7 SARIF ingest completeness', () => {
  it('failed invocation with zero results is incomplete', () => {
    const parsed = leadsFromSarif({
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'scanner', rules: [] } },
        invocations: [{ executionSuccessful: false }],
        results: [],
      }],
    }, { root: '/repo' });
    assert.ok(parsed.dropped.some((d) => d.incomplete &&
      /executionSuccessful/.test(d.reason)));
  });
  it('lead-cap truncation is a dropped/incomplete signal', () => {
    const leads = Array.from({ length: 10001 }, (_, i) => ({
      tool: 'scanner', ruleId: 'r', file: 'src/f' + i + '.js',
      lineStart: 1, level: 'warning', state: 'untriaged',
      sources: [{ tool: 'scanner', ruleId: 'r' }],
    }));
    const deduped = dedupeLeads(leads);
    assert.equal(deduped.length, 10000);
    assert.equal(deduped.truncated, 1);
    const root = tempRepo();
    const sarifFile = path.join(root, 'in.sarif');
    fs.writeFileSync(sarifFile, JSON.stringify({
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'scanner', rules: [{ id: 'r' }] } },
        results: Array.from({ length: 10001 }, (_, i) => ({
          ruleId: 'r', message: { text: 'm' },
          locations: [{ physicalLocation: {
            artifactLocation: { uri: 'src/f' + i + '.js' },
            region: { startLine: 1 },
          } }],
        })),
      }],
    }));
    const report = ingest(root, [sarifFile]);
    assert.ok(report.dropped.some((d) => d.incomplete &&
      /truncated/.test(d.reason)));
    assert.ok(report.coverage);
  });
});

describe('M8 DoS bounds', () => {
  it('sanitizeText on 100k chars is bounded', () => {
    const start = Date.now();
    sanitizeText('a'.repeat(100000));
    sanitizeText('https://' + 'a'.repeat(100000));
    sanitizeText('password ' + 'x'.repeat(100000));
    assert.ok(Date.now() - start < 2000, 'sanitize too slow');
  });
  it('config-audit on 30k entries is not quadratic', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, '.semgrep.yml'),
      Array.from({ length: 30000 },
        () => 'exclude: ["src/generated/**"]').join('\n') + '\n');
    const start = Date.now();
    const audit = auditScannerConfigs(root);
    // r36: findings are capped at 1000 and the overflow is a
    // named gap (cap flooding must not read as clean), while
    // the scan itself stays linear — not quadratic on 30k.
    assert.equal(audit.findings.length, 1000);
    assert.ok(audit.gaps.some((gap) => /cap.*1000/.test(gap)),
      JSON.stringify(audit.gaps));
    assert.ok(Date.now() - start < 8000, 'config-audit too slow');
  });
});

describe('M9 config-audit quoted/dotted keys and anchors', () => {
  it('quoted, dotted, and alias exclusions are broad findings', () => {
    for (const content of [
      '"exclude": ["**"]',
      "'exclude': [\"**\"]",
      '"paths-ignore": ["**"]',
      'paths.exclude: ["**"]',
      'x: &excl ["**"]\nexclude: *excl',
      'x: &excl\n  - "**"\nexclude: *excl',
      'exclude: &excl\n  - "**"',
    ]) {
      const root = tempRepo();
      fs.writeFileSync(path.join(root, '.semgrep.yml'), content + '\n');
      const audit = auditScannerConfigs(root);
      assert.ok(audit.findings.some((f) => f.broad), content);
    }
  });
});

describe('M10/P-M5 redaction shapes', () => {
  it('secret values do not survive sanitizeText', () => {
    const secret = 'hunter2secret';
    for (const text of [
      'password ' + secret,
      '{"password":"' + secret + '"}',
      "'password':'" + secret + "'",
      'Authorization Basic ' + secret,
      'Cookie session=' + secret,
      'AccountKey=' + secret,
      'key=' + secret,
      'auth=' + secret,
      'aws_secret_access_key=' + secret,
      'secret_access_key=' + secret,
      'credentials=' + secret,
      'encryption_key=' + secret,
      'signing_key=' + secret,
    ]) {
      assert.ok(!sanitizeText(text).includes(secret), text);
    }
    for (const token of [
      'pypi-AgEIcHlwaS5vcmcCJabc123secret',
      'dop_v1_abcdef0123456789abcdef0123456789',
      'hf_abcdefghijklmnopqrstuvwxyz0123456789',
    ]) {
      assert.ok(!sanitizeText('leaked ' + token).includes(token), token);
    }
  });
});

describe('P-M6/S4 broad pattern spellings', () => {
  it('extension-brace, case-insensitive, and quoted trees are broad', () => {
    for (const pattern of [
      '**.{js,ts}', 'src/**.{js,ts}', '**.{js}', '**/*.js',
      '(?i)SRC/.*', '(?i:SRC)/.*', '\\Qsrc\\E/.*',
    ]) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    assert.equal(isBroadPattern('src/*.js'), false);
    assert.equal(isBroadPattern('fixtures/.*'), false);
  });
});

describe('S1 accepted-risk requires outcomeOwner', () => {
  const accepted = (overrides = {}) => finding({
    outcome: 'accepted-risk', outcomeReason: 'owner accepted',
    outcomeExpiresAt: FUTURE, outcomeScope: 'src/a.js', ...overrides,
  });
  it('validator, gate, and SARIF refuse ownerless acceptance', () => {
    assert.ok(validateFindings(doc([accepted()])).length > 0);
    assert.ok(validateFindings(doc([
      accepted({ outcomeOwner: 'nobody' })])).length > 0);
    assert.deepEqual(validateFindings(doc([
      accepted({ outcomeOwner: 'Alice Chen' })])), []);
    assert.equal(gateFindings(doc([accepted()])).exitCode, 1);
    assert.equal(gateFindings(doc([
      accepted({ outcomeOwner: 'Alice Chen' })])).exitCode, 0);
    assert.equal(toSarif(doc([accepted()]))
      .runs[0].results[0].suppressions, undefined);
    assert.ok(toSarif(doc([accepted({ outcomeOwner: 'Alice Chen' })]))
      .runs[0].results[0].suppressions);
  });
});

describe('S2 secret citation paths', () => {
  it('poc.artifact and control.file secret paths are rejected', () => {
    for (const artifact of ['.loupe/poc/credentials.json', 'src/id_rsa',
      '.aws/credentials', 'secrets/poc.js', '.npmrc']) {
      const f = finding({
        pocWaiver: undefined,
        poc: { artifact, bounded: true, usesLiveCredentials: false,
          usesRealData: false, marker: 'M', reproducesOnBaseline: true },
      });
      assert.ok(validateFindings(doc([f])).length > 0, artifact);
    }
    for (const file of ['.env', 'credentials.json', 'src/id_rsa']) {
      const f = fp('src/a.js');
      f.control = { file, lineStart: 1 };
      assert.ok(validateFindings(doc([f])).length > 0, file);
    }
    const exported = toSarif(doc([Object.assign(fp('src/a.js'), {
      control: { file: 'credentials.json', lineStart: 1 },
    })]));
    assert.ok(!JSON.stringify(exported).includes('credentials.json'));
  });
});

describe('S3 coverage secret reviewed_paths', () => {
  it('.docker/.azure/accessTokens paths cannot mint coverage', () => {
    const unit = (reviewed) => ({
      units: [{
        id: 'api/tenant/a01-2025', surface: 'GET /x',
        trust_boundary: 'tenant', attack_class: 'A01:2025',
        status: 'covered', reviewed_paths: [reviewed],
        checks: [{ invariant: 'owner', method: 'trace',
          result: 'no_issue_found' }],
      }],
    });
    for (const reviewed of ['.docker/config.json',
      '.azure/accessTokens.json', 'src/accessTokens.json']) {
      assert.ok(validateCoverage(unit(reviewed)).length > 0, reviewed);
    }
    assert.deepEqual(validateCoverage(unit('src/a.js')), []);
  });
});

describe('S5/S7 controls registry and invariant cap', () => {
  it('symlinked parent directory makes the control stale', () => {
    const root = tempRepo();
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-out-'));
    fs.writeFileSync(path.join(outside, 'guard.js'),
      'export function requireOwner() { return true; }\n');
    fs.symlinkSync(outside, path.join(root, 'link'), 'dir');
    const stale = checkControls(root, { controls: [{
      id: 'require-owner', name: 'requireOwner', kind: 'authz-guard',
      file: 'link/guard.js', lineStart: 1, scope: 'records',
    }] });
    assert.equal(stale.length, 1);
    assert.match(stale[0].reason, /symlinked/);
  });
  it('malformed controls.json exits 64; missing exits 10', () => {
    const root = tempRepo();
    fs.mkdirSync(path.join(root, '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(root, '.loupe', 'controls.json'), '{nope');
    assert.equal(cli('scanner-leads.js',
      ['controls', 'validate', '--root', root], root).status, 64);
    fs.rmSync(path.join(root, '.loupe', 'controls.json'));
    assert.equal(cli('scanner-leads.js',
      ['controls', 'validate', '--root', root], root).status, 10);
  });
  it('invariant id length is capped', () => {
    const f = finding({ invariants: ['INV-' + '1'.repeat(100000)] });
    assert.ok(validateFindings(doc([f])).length > 0);
    const parsed = parseModel('SECURITY_MODEL.md',
      '## Invariants\n- **INV-' + '1'.repeat(1000) +
      '** x. Enforced by `src/a.js`.\n');
    assert.equal(parsed.invariants[0].id, null);
  });
});

describe('S6 SARIF export redacts finding text', () => {
  it('title/attackPath secrets do not ride verbatim', () => {
    const f = finding({
      title: 'leak password hunter2secret',
      attackPath: 'Authorization Bearer abcdefghijklmnop123456',
      impact: 'cookie session=hunter2secret',
    });
    const exported = JSON.stringify(toSarif(doc([f])));
    assert.ok(!exported.includes('hunter2secret'));
    assert.ok(!exported.includes('abcdefghijklmnop123456'));
  });
});

describe('P-S4 zizmor config discovery', () => {
  it('audited list includes zizmor spelling variants', () => {
    const root = tempRepo();
    fs.mkdirSync(path.join(root, '.github'), { recursive: true });
    for (const file of ['.zizmor.yml', 'zizmor.yaml',
      '.github/zizmor.yaml']) {
      fs.writeFileSync(path.join(root, file), 'exclude: ["**"]\n');
    }
    const audit = auditScannerConfigs(root);
    for (const file of ['.zizmor.yml', 'zizmor.yaml',
      '.github/zizmor.yaml']) {
      assert.ok(audit.inspected.includes(file), file);
      assert.ok(audit.findings.some(
        (f) => f.file === file && f.broad), file);
    }
  });
});
