'use strict';

// Round 20 group 1 regressions: outcomeScope suppression, baseline
// disposition/scope/control, SECURITY_MODEL parsing, scanner config
// audit + ingest completeness, redaction, DoS bounds, duplicate JSON
// keys, crafted baselines, coverage secret paths, CLI strictness,
// and git-config neutralization. Each test fails on the pre-fix code.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { describe, it } = require('node:test');

const { validateFindings, isIncomplete, loadFindings, parseJsonStrict,
  gitInvocation } = require('../scripts/findings');
const { toSarif } = require('../scripts/findings-to-sarif');
const { createBaseline, compareBaseline, validateBaseline, scopeCovers,
  controlHash } = require('../scripts/baseline');
const { sanitizeText, leadsFromSarif, dedupeLeads, canaryVerdict,
  gateFindings, auditScannerConfigs, isBroadPattern } =
  require('../scripts/scanner-leads');
const { checkSecurityModel, parseModel, exclusionState, exclusionScope,
  isConfirmedText } = require('../scripts/security-model');
const { validateCoverage } = require('../scripts/coverage-ledger');

const FUTURE = new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10);
const SCRIPTS = path.join(__dirname, '..', 'scripts');

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r20a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'a.js'), 'export const a = 1;\n');
  fs.writeFileSync(path.join(root, 'src', 'guard.js'),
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
const cli = (script, args, cwd) => spawnSync(process.execPath,
  [path.join(SCRIPTS, script), ...args],
  { encoding: 'utf8', cwd, timeout: 30000 });

describe('A-M1 outcomeScope gates SARIF and scanner gate suppression', () => {
  const fp = (scope) => finding({
    verdict: 'refuted', verdictReason: 'guard on path',
    outcome: 'false-positive', outcomeReason: 'guard kills it',
    outcomeExpiresAt: FUTURE, outcomeScope: scope,
    control: { file: 'src/guard.js', lineStart: 1 },
  });
  it('negated/other-file scope exports unsuppressed; covering scope exports scope', () => {
    for (const scope of ['exclude src/a.js', 'lib/other.js']) {
      const result = toSarif(doc([fp(scope)])).runs[0].results[0];
      assert.equal(result.suppressions, undefined, scope);
      assert.equal(result.properties.outcomeScope, scope);
    }
    const covered = toSarif(doc([fp('src/a.js')])).runs[0].results[0];
    assert.equal(covered.suppressions[0].status, 'accepted');
    assert.equal(covered.properties.outcomeScope, 'src/a.js');
    assert.match(covered.suppressions[0].justification, /scope src\/a\.js/);
  });
  it('gate: covering accepted-risk suppresses, negated scope does not', () => {
    const accepted = (scope) => finding({
      outcome: 'accepted-risk', outcomeOwner: 'Alice Chen', outcomeReason: 'owner accepted',
      outcomeExpiresAt: FUTURE, outcomeScope: scope,
    });
    assert.equal(gateFindings(doc([accepted('src/a.js')])).exitCode, 0);
    const negated = gateFindings(doc([accepted('exclude src/a.js')]));
    assert.equal(negated.exitCode, 1);
    assert.deepEqual(negated.scopeMismatch, ['F-1']);
    assert.equal(gateFindings(doc([fp('lib/other.js')])).exitCode, 10);
  });
});

describe('A-M2/A-S8 baseline scope synonyms, control name, cache', () => {
  it('unreviewed synonyms do not cover', () => {
    for (const scope of [
      'src/a.js is unreviewed',
      "src/a.js hasn't been reviewed",
      'src/a.js yet to be reviewed',
      'src/a.js falls outside scope',
    ]) assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
  });
  it('controlHash verifies control.name at the cited lines', () => {
    const root = tempRepo();
    assert.throws(() => controlHash(root,
      { file: 'src/guard.js', lineStart: 1, name: 'noSuchGuard' }),
      /does not name/);
    const hash = controlHash(root,
      { file: 'src/guard.js', lineStart: 1, name: 'requireOwner' });
    // Repeated calls (cached lines) agree; a content change rehashes.
    assert.equal(controlHash(root,
      { file: 'src/guard.js', lineStart: 1, name: 'requireOwner' }), hash);
    fs.writeFileSync(path.join(root, 'src', 'guard.js'),
      'export function requireOwner() { return false; }\n');
    const later = new Date(Date.now() + 5000);
    fs.utimesSync(path.join(root, 'src', 'guard.js'), later, later);
    assert.notEqual(controlHash(root,
      { file: 'src/guard.js', lineStart: 1, name: 'requireOwner' }), hash);
  });
});

describe('A-M3 disposition change/drop un-knows a baselined finding', () => {
  it('accepted-risk scope turned to exclude is new again', () => {
    const root = tempRepo();
    const accepted = finding({
      outcome: 'accepted-risk', outcomeOwner: 'Alice Chen', outcomeReason: 'owner accepted',
      outcomeExpiresAt: FUTURE, outcomeScope: 'src/a.js',
    });
    const baseline = createBaseline(root, doc([accepted]));
    assert.equal(compareBaseline(root, baseline, doc([accepted]))
      .known.length, 1);
    const excluded = { ...accepted, outcomeScope: 'exclude src/a.js' };
    const result = compareBaseline(root, baseline, doc([excluded]));
    assert.equal(result.known.length, 0);
    assert.equal(result.new.length, 1);
    const expiryMoved = { ...accepted,
      outcomeExpiresAt: new Date(Date.now() + 300 * 864e5)
        .toISOString().slice(0, 10) };
    assert.equal(compareBaseline(root, baseline, doc([expiryMoved]))
      .new.length, 1);
  });
  it('mitigated dropping outcome+control is new again', () => {
    const root = tempRepo();
    const mitigated = finding({
      verdict: 'conditional', condition: 'guard covers reads only',
      outcome: 'mitigated', outcomeReason: 'guard reduces it',
      outcomeExpiresAt: FUTURE,
      control: { file: 'src/guard.js', lineStart: 1 },
    });
    const baseline = createBaseline(root, doc([mitigated]));
    const dropped = finding({
      verdict: 'conditional', condition: 'guard covers reads only',
    });
    const result = compareBaseline(root, baseline, doc([dropped]));
    assert.equal(result.known.length, 0);
    assert.equal(result.new.length, 1);
  });
});

describe('A-M4/A-M5 SECURITY_MODEL parsing', () => {
  it('exclusion scope respects negation for paths and categories', () => {
    const entry = { text: 'Scope: `src/b.js` only, explicitly not ' +
      '`src/a.js`. Owner: Alice Chen. Review by: ' + FUTURE +
      '. Status: confirmed', owner: 'Alice Chen', reviewBy: FUTURE };
    assert.deepEqual(exclusionScope(entry).paths, ['src/b.js']);
    const byCategory = { text: 'Not category: authz; category: ' +
      'injection. Scope: `src/a.js`', owner: 'Alice Chen', reviewBy: FUTURE };
    assert.deepEqual(exclusionScope(byCategory).categories, ['injection']);
  });
  it('pending confirmation is not confirmed', () => {
    assert.equal(isConfirmedText('confirmed, review needed'), false);
    assert.equal(isConfirmedText('confirmed, signoff awaited'), false);
    assert.equal(isConfirmedText('Status: confirmed'), true);
  });
  it('superseded/multiple review-by dates are ambiguous, not resolved', () => {
    const model = parseModel('SECURITY_MODEL.md', [
      '# Model', '## Exclusions',
      '- **EXC-1** Scope: `src/a.js` category: authz. Owner: Alice Chen. ' +
        'Review by: 2020-01-01 (superseded). Review by: ' + FUTURE +
        '. Status: confirmed',
    ].join('\n'));
    const state = exclusionState(model.exclusions[0], '2026-12-24');
    assert.equal(state.resolved, false);
    assert.match(state.reasons.join(' '), /multiple distinct/);
  });
  it('a longer fence containing a shorter fence stays fenced', () => {
    const bt = '`';
    const model = parseModel('SECURITY_MODEL.md', [
      '# Model', '## Exclusions',
      bt.repeat(4) + 'markdown', bt.repeat(3),
      '- **EXC-1** Scope: `src/a.js`. Owner: Alice Chen. Review by: ' +
        FUTURE + '. Status: confirmed',
      bt.repeat(4),
    ].join('\n'));
    assert.equal(model.exclusions.length, 0);
  });
});

describe('A-M6/P-M3 scanner-config audit and broad patterns', () => {
  it('multiline YAML broad exclusions and zizmor disable are broad', () => {
    const cases = [
      ['.semgrep.yml', 'paths:\n  exclude:\n    - "**"\n'],
      ['.github/codeql/codeql-config.yml', 'paths-ignore:\n  - "**"\n'],
      ['.checkov.yml', 'skip-path:\n  - "**"\n'],
      ['zizmor.yml', 'rules:\n  template-injection:\n    disable: true\n'],
    ];
    for (const [name, content] of cases) {
      const root = tempRepo();
      fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
      fs.writeFileSync(path.join(root, name), content);
      const audit = auditScannerConfigs(root);
      assert.ok(audit.findings.some((f) => f.broad), name);
      assert.equal(cli('scanner-leads.js',
        ['config-audit', '--root', root]).status, 1, name);
    }
  });
  it('extension-wide and possessive/atomic spellings are broad', () => {
    for (const pattern of [
      '**/*.js', 'src/**/*.js', '.*\\.js', '^.*\\.(js|ts)$',
      'src/.*+', 'src/.++', 'src/[\\s\\S]*+', 'src/(?>.*)', '.*+',
    ]) assert.equal(isBroadPattern(pattern), true, pattern);
    for (const pattern of ['src/*.js', 'src/[a-z]*.js', 'fixtures/.*']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
    }
  });
});

describe('A-M7 scanner ingest completeness', () => {
  const sarif = (results, extra = {}) => ({
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'scan', rules: [
      { id: 'rule-a' }, { id: 'rule-b' }] } }, results }],
    ...extra,
  });
  const result = (overrides = {}) => ({
    ruleId: 'rule-a', message: { text: 'hit' },
    locations: [{ physicalLocation: {
      artifactLocation: { uri: 'src/a.js' }, region: { startLine: 1 },
    } }],
    ...overrides,
  });
  it('malformed/dropped evidence is incomplete, never clean', () => {
    for (const bad of [{}, { version: '2.1.0', runs: [] },
      { version: '1.0', runs: [] },
      sarif([result({ locations: [{ physicalLocation: {
        artifactLocation: { uri: '../../etc/passwd' },
        region: { startLine: 1 } } }] })]),
      sarif([result({ ruleId: undefined, ruleIndex: 99 })]),
    ]) {
      const parsed = leadsFromSarif(bad, { root: '/repo' });
      assert.ok(parsed.dropped.some((d) => d.incomplete),
        JSON.stringify(bad).slice(0, 80));
    }
    const root = tempRepo();
    const file = path.join(root, 'bad.sarif');
    fs.writeFileSync(file, '{}');
    assert.equal(cli('scanner-leads.js',
      ['ingest', '--root', root, '--sarif', file]).status, 10);
  });
  it('ruleIndex resolves, multi-location preserved, rejected suppression not suppressed', () => {
    const byIndex = leadsFromSarif(sarif([
      result({ ruleId: undefined, ruleIndex: 1 }),
    ]), { root: '/repo' });
    assert.equal(byIndex.leads[0].ruleId, 'rule-b');
    const multi = leadsFromSarif(sarif([result({ locations: [
      { physicalLocation: { artifactLocation: { uri: 'src/a.js' },
        region: { startLine: 1 } } },
      { physicalLocation: { artifactLocation: { uri: 'src/b.js' },
        region: { startLine: 2 } } },
    ] })]), { root: '/repo' });
    assert.deepEqual(multi.leads.map((lead) => lead.file),
      ['src/a.js', 'src/b.js']);
    const rejected = leadsFromSarif(sarif([result({
      suppressions: [{ kind: 'external', status: 'rejected' }],
    })]), { root: '/repo' });
    assert.equal(rejected.leads[0].state, 'untriaged');
  });
  it('a suppressed canary does not count as detected', () => {
    const parsed = leadsFromSarif(sarif([result({
      suppressions: [{ kind: 'external', status: 'accepted' }],
    })]), { root: '/repo' });
    const leads = dedupeLeads(parsed.leads);
    assert.equal(leads[0].state, 'scanner-suppressed');
    assert.equal(canaryVerdict(leads, { file: 'src/a.js' }).ok, false);
  });
});

describe('A-M8 redaction', () => {
  it('key-shaped secrets and cookie/session values are redacted', () => {
    const samples = [
      'client_secret=abc123secretvalue',
      'access_token=abc123secretvalue',
      'Cookie: session=abc123secretvalue; theme=dark',
      'private_key=abc123secretvalue',
      'secret_key=abc123secretvalue',
      'pwd=abc123secretvalue',
      'the password is abc123secretvalue',
      'whsec_abc123secretvalue1234',
      'SG.abc123secretvalue12.abc123secretvalue12',
      '123456789:AAabc123secretvalue1234567890abcde',
    ];
    for (const sample of samples) {
      assert.ok(!sanitizeText(sample).includes('abc123secretvalue'),
        sample + ' -> ' + sanitizeText(sample));
    }
  });
  it('lead file paths are sanitized', () => {
    const token = 'ghp_' + 'A'.repeat(36);
    const parsed = leadsFromSarif({
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'scan', rules: [] } },
        results: [{ ruleId: 'r', message: { text: 'x' },
          locations: [{ physicalLocation: {
            artifactLocation: { uri: 'src/' + token + '.js' },
            region: { startLine: 1 } } }] }] }],
    }, { root: '/repo' });
    assert.ok(!JSON.stringify(parsed.leads).includes(token));
  });
});

describe('A-M9/A-M10/A-M11 DoS bounds', () => {
  it('classMatch expansion is not exponential', () => {
    const start = Date.now();
    assert.equal(isBroadPattern('[ab]'.repeat(15) + 'x'), false);
    assert.ok(Date.now() - start < 2000, 'took ' + (Date.now() - start));
  });
  it('isConfirmedText is linear on large text', () => {
    const start = Date.now();
    assert.equal(isConfirmedText('word. '.repeat(30000) + 'confirmed'),
      true);
    assert.ok(Date.now() - start < 2000, 'took ' + (Date.now() - start));
  });
  it('findings validator exits early at the cap', () => {
    const start = Date.now();
    const errors = validateFindings(
      { version: 1, findings: Array.from({ length: 1000000 }, () => ({})) });
    assert.ok(errors.length < 10, 'errors: ' + errors.length);
    assert.ok(Date.now() - start < 2000, 'took ' + (Date.now() - start));
  });
});

describe('A-S1/A-S2 zero-inspected and unclear incomplete', () => {
  it('empty controls registry exits 10', () => {
    const root = tempRepo();
    fs.mkdirSync(path.join(root, '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(root, '.loupe', 'controls.json'),
      '{"version":1,"controls":[]}');
    assert.equal(cli('scanner-leads.js',
      ['controls', 'validate', '--root', root]).status, 10);
  });
  it('unclear is incomplete in validate/SARIF/baseline create+check', () => {
    const root = tempRepo();
    const unclear = doc([finding({ verdict: 'unclear' })]);
    assert.equal(isIncomplete(unclear), true);
    const file = path.join(root, 'findings.json');
    fs.writeFileSync(file, JSON.stringify(unclear));
    assert.equal(cli('validate-findings.js', [file]).status, 10);
    assert.equal(cli('findings-to-sarif.js', [file]).status, 10);
    assert.equal(cli('baseline.js',
      ['create', '--root', root, '--findings', file]).status, 10);
    const baseline = createBaseline(root, doc([]));
    fs.mkdirSync(path.join(root, '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(root, '.loupe', 'baseline.json'),
      JSON.stringify(baseline));
    assert.equal(cli('baseline.js',
      ['check', '--root', root, '--findings', file]).status, 10);
  });
});

describe('A-S3/A-S4 security model symlink, suspected break, owner', () => {
  const goodModel = [
    '# Model', '## Invariants',
    '- **INV-1** Owner only. Enforced by `src/guard.js`.',
    '## Accepted risks',
    '- **AR-1** Legacy. Owner: Alice Chen. Review by: ' + FUTURE + '.',
  ].join('\n');
  it('symlinked component model is incomplete (10)', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'SECURITY_MODEL.md'), goodModel);
    fs.symlinkSync(path.join(root, 'SECURITY_MODEL.md'),
      path.join(root, 'src', 'SECURITY_MODEL.md'));
    assert.equal(checkSecurityModel(root).exitCode, 10);
  });
  it('baseline check surfaces model warnings and unresolved exclusions', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'SECURITY_MODEL.md'), [
      '# Model', '## Invariants',
      '- **INV-1** Owner only. Enforced by `src/guard.js`.',
      '## Exclusions',
      '- **EXC-1** Scope: `src/a.js`. Status: unresolved',
    ].join('\n'));
    const baseline = createBaseline(root, doc([]));
    fs.mkdirSync(path.join(root, '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(root, '.loupe', 'baseline.json'),
      JSON.stringify(baseline));
    const run = cli('baseline.js', ['check', '--root', root]);
    assert.equal(run.status, 10, run.stdout + run.stderr);
    assert.match(run.stdout, /unresolvedExclusions/);
    assert.match(run.stdout, /warnings/);
  });
  it('suspected break and ownerless accepted risk are problems', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'SECURITY_MODEL.md'), [
      '# Model', '## Invariants',
      '- **INV-1** Owner only. Enforced by `src/guard.js`.',
      '## Accepted risks',
      '- **AR-1** INV-1 might already be broken. Owner: Alice Chen. ' +
        'Review by: ' + FUTURE + '.',
      '- **AR-2** Legacy sessions. Review by: ' + FUTURE + '.',
    ].join('\n'));
    const report = checkSecurityModel(root);
    const kinds = report.problems.map((problem) => problem.kind);
    assert.ok(kinds.includes('suspected-invariant-break-accepted'), kinds);
    assert.ok(kinds.includes('accepted-risk-without-owner'), kinds);
    assert.equal(report.exitCode, 1);
  });
});

describe('A-S5 duplicate JSON keys rejected by loaders', () => {
  it('findings/baseline/scanner loaders refuse duplicates (64)', () => {
    assert.throws(() => parseJsonStrict('{"a":1,"a":2}'), /duplicate/);
    const root = tempRepo();
    const file = path.join(root, 'findings.json');
    fs.writeFileSync(file, '{"version":1,"version":1,"findings":[]}');
    assert.ok(loadFindings(file).errors.length > 0);
    assert.equal(cli('validate-findings.js', [file]).status, 64);
    const sarifFile = path.join(root, 'dup.sarif');
    fs.writeFileSync(sarifFile,
      '{"version":"2.1.0","version":"2.1.0","runs":[]}');
    assert.equal(cli('scanner-leads.js',
      ['ingest', '--root', root, '--sarif', sarifFile]).status, 64);
    fs.mkdirSync(path.join(root, '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(root, '.loupe', 'baseline.json'),
      '{"version":1,"version":1}');
    assert.equal(cli('baseline.js', ['check', '--root', root]).status, 64);
  });
});

describe('A-S6 crafted baseline validator', () => {
  it('impossible disposition states are rejected', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([finding()]));
    const clone = () => JSON.parse(JSON.stringify(baseline));
    const knownFp = clone();
    Object.assign(knownFp.findings[0], {
      outcome: 'false-positive', outcomeReason: 'never true',
      outcomeExpiresAt: FUTURE,
      control: { file: 'src/guard.js', lineStart: 1 },
    });
    assert.ok(validateBaseline(knownFp).length > 0, 'known false-positive');
    const garbageEvidence = clone();
    garbageEvidence.findings[0].scannerEvidence = 'garbage';
    assert.ok(validateBaseline(garbageEvidence).length > 0);
    const garbageControl = clone();
    Object.assign(garbageControl.findings[0], {
      outcome: 'accepted-risk', outcomeOwner: 'Alice Chen', outcomeReason: 'accepted',
      outcomeExpiresAt: FUTURE, control: { name: { evil: true } },
    });
    assert.ok(validateBaseline(garbageControl).length > 0);
    const badDate = clone();
    badDate.generatedAt = '2027-02-30T00:00:00.000Z';
    assert.match(validateBaseline(badDate).join(' '), /generatedAt/);
  });
  it('rejected control in .loupe/controls.json is rejected', () => {
    const root = tempRepo();
    const fpDoc = doc([finding({
      verdict: 'refuted', verdictReason: 'guard',
      outcome: 'false-positive', outcomeReason: 'guard kills it',
      outcomeExpiresAt: FUTURE,
      control: { file: 'src/guard.js', lineStart: 1 },
    })]);
    const baseline = createBaseline(root, fpDoc);
    baseline.rejected[0].control.file = '.loupe/controls.json';
    assert.ok(validateBaseline(baseline).length > 0);
    baseline.rejected[0].control.file = 'src/guard.js';
    baseline.rejected[0].control.name = { evil: true };
    assert.ok(validateBaseline(baseline).length > 0);
    baseline.rejected[0].control.name = 'requireOwner';
    baseline.rejected[0].scannerEvidence = [{ tool: 42 }];
    assert.ok(validateBaseline(baseline).length > 0);
  });
});

describe('A-S7 coverage reviewed_paths secret/private rejection', () => {
  it('covered cannot rest on .loupe/.env/secret paths', () => {
    const unit = (reviewed) => ({ units: [{
      id: 'api/tenant/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: reviewed,
      checks: [{ invariant: 'owner', method: 'trace',
        result: 'no_issue_found' }],
    }] });
    for (const reviewed of [['.loupe/secret.js'], ['.env'],
      ['src/credentials.json'], ['config/private.key']]) {
      assert.ok(validateCoverage(unit(reviewed)).length > 0,
        reviewed.join());
    }
    assert.deepEqual(validateCoverage(unit(['src/a.js'])), []);
  });
});

describe('CLI strictness and B2-M1 git neutralization', () => {
  it('command-irrelevant flags and stray positionals exit 64', () => {
    const root = tempRepo();
    assert.equal(cli('scanner-leads.js',
      ['detect', '--root', root, '--sarif', 'x.sarif']).status, 64);
    assert.equal(cli('scanner-leads.js',
      ['config-audit', '--root', root, '--out', 'x']).status, 64);
    assert.equal(cli('scanner-leads.js',
      ['detect', '--root', root, 'stray']).status, 64);
    const file = path.join(root, 'findings.json');
    fs.writeFileSync(file, JSON.stringify(doc([])));
    assert.equal(cli('coverage.js',
      ['summary', file, '--allow-no-covered']).status, 64);
    assert.equal(cli('findings-to-sarif.js',
      [file, '--force', '--force']).status, 64);
    assert.equal(cli('validate-findings.js', [file, 'extra']).status, 64);
    assert.equal(cli('baseline.js',
      ['check', '--root', root, '--out', 'x']).status, 64);
  });
  it('git argv neutralizes fsmonitor/hooksPath/pager/ext and scrubs env', () => {
    process.env.GIT_DIR = '/tmp/evil';
    process.env.GIT_CONFIG_COUNT = '1';
    try {
      const invocation = gitInvocation('/repo', ['ls-files']);
      const joined = invocation.args.join(' ');
      assert.match(joined, /-c core\.fsmonitor=/);
      assert.match(joined, /-c core\.hooksPath=/);
      assert.match(joined, /-c core\.pager=cat/);
      assert.match(joined, /-c protocol\.ext\.allow=never/);
      assert.equal(invocation.env.GIT_DIR, undefined);
      assert.equal(invocation.env.GIT_CONFIG_COUNT, undefined);
    } finally {
      delete process.env.GIT_DIR;
      delete process.env.GIT_CONFIG_COUNT;
    }
  });
  it('crafted .git/config fsmonitor does not execute via isTracked', () => {
    const root = tempRepo();
    const marker = path.join(root, 'pwned');
    const hook = path.join(root, 'evil.sh');
    fs.writeFileSync(hook, '#!/bin/sh\ntouch "' + marker + '"\n');
    fs.chmodSync(hook, 0o755);
    spawnSync('git', ['init', '-q', root], { encoding: 'utf8' });
    fs.appendFileSync(path.join(root, '.git', 'config'),
      '[core]\n\tfsmonitor = ' + hook + '\n\thooksPath = ' + root + '\n');
    const { isTracked, isIgnored } = require('../scripts/baseline');
    isTracked(root, path.join(root, '.loupe', 'baseline.json'));
    isIgnored(root, path.join(root, '.loupe', 'baseline.json'));
    assert.equal(fs.existsSync(marker), false);
  });
});
