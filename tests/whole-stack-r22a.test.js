'use strict';

// Round 22 group 1 regressions (fix round 23): refuted re-filing
// of a known finding, exclusion negation windows, scopeCovers
// phrases, regression-test existence, redaction shapes, glob-?
// broad patterns, placeholder owners, confirmation qualifiers,
// coverage honesty (root existence, finding_raised, duplicate
// triples, denominator), unparsed/duplicate model entries, DoS
// bounds, known-finding weakening, and defensive dispositions
// in library suppression/gate. Each test fails pre-fix unless
// noted as a guard.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { describe, it } = require('node:test');

const { validateFindings, fingerprint, validOwner } =
  require('../scripts/findings');
const { toSarif, suppressionOf } = require('../scripts/findings-to-sarif');
const { createBaseline, compareBaseline, validateBaseline,
  scopeCovers, dispositionSuppresses } = require('../scripts/baseline');
const { sanitizeText, leadsFromSarif, gateFindings, isBroadPattern,
  validateControls, checkControls } = require('../scripts/scanner-leads');
const { checkSecurityModel, exclusionScope, exclusionSuppresses,
  isConfirmedText } = require('../scripts/security-model');
const { validateCoverage, summarizeCoverage } =
  require('../scripts/coverage-ledger');

const FUTURE = new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10);
const SCRIPTS = path.join(__dirname, '..', 'scripts');
const cli = (script, args, cwd) => spawnSync(process.execPath,
  [path.join(SCRIPTS, script), ...args],
  { encoding: 'utf8', cwd, timeout: 60000 });

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r22a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.mkdirSync(path.join(root, 'lib'), { recursive: true });
  fs.mkdirSync(path.join(root, 'tests'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'a.js'), 'export const a = 1;\n');
  fs.writeFileSync(path.join(root, 'lib', 'guard.js'),
    'export function requireOwner() { return true; }\n');
  fs.writeFileSync(path.join(root, 'tests', 'a.test.js'),
    "it('owner only', () => {});\n");
  return root;
}

// r35: baseline create requires the poc artifact to exist
// as a regular in-repo file; fixtures must write it.
function writePoc(root) {
  fs.mkdirSync(path.join(root, '.loupe', 'poc'), { recursive: true });
  fs.writeFileSync(path.join(root, '.loupe', 'poc', 'f1.js'),
    'console.log("M1");\n');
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
const refutedFp = (control) => finding({
  verdict: 'refuted', verdictReason: 'guard on path',
  outcome: 'false-positive', outcomeReason: 'guard kills it',
  outcomeExpiresAt: FUTURE, outcomeScope: 'src/a.js', control,
});

describe('M1 refuted re-filing of a known finding', () => {
  it('bare refuted and unverified control pend, verified resolves', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([finding()]));
    const bare = compareBaseline(root, baseline, doc([finding({
      verdict: 'refuted', verdictReason: 'trust me',
    })]));
    assert.equal(bare.resolved.length, 0);
    assert.equal(bare.closurePending.length, 1);
    assert.equal(bare.refutedKnown.length, 1);
    const unchecked = compareBaseline(root, baseline,
      doc([finding({ verdict: 'unchecked' })]));
    assert.equal(unchecked.closurePending.length, 1);
    assert.equal(unchecked.refutedKnown.length, 1);
    const ghost = compareBaseline(root, baseline, doc([refutedFp(
      { file: 'lib/nope.js', lineStart: 1 })]));
    assert.equal(ghost.resolved.length, 0);
    assert.equal(ghost.closurePending.length, 1);
    assert.match(ghost.refutedKnown[0].reasons.join(' '), /control/);
    const expired = compareBaseline(root, baseline, doc([{
      ...refutedFp({ file: 'lib/guard.js', lineStart: 1 }),
      outcomeExpiresAt: '2000-01-01',
    }]));
    assert.equal(expired.closurePending.length, 1);
    const verified = compareBaseline(root, baseline, doc([refutedFp(
      { file: 'lib/guard.js', lineStart: 1, name: 'requireOwner' })]));
    assert.deepEqual(verified.resolved, [fingerprint(finding())]);
    assert.equal(verified.closurePending.length, 0);
    assert.equal(verified.refutedKnown.length, 0);
  });

  it('CLI check gates refuted-of-known (10, and 1 with --fail-on-new)', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, '.gitignore'), '.loupe/\n');
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding()])));
    assert.equal(cli('baseline.js',
      ['create', '--root', root, '--findings', findingsFile,
        '--allow-unignored']).status, 0);
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding({
      verdict: 'refuted', verdictReason: 'trust me',
    })])));
    assert.equal(cli('baseline.js',
      ['check', '--root', root, '--findings', findingsFile]).status, 10);
    assert.equal(cli('baseline.js',
      ['check', '--root', root, '--findings', findingsFile,
        '--fail-on-new']).status, 1);
    fs.writeFileSync(findingsFile, JSON.stringify(doc([refutedFp(
      { file: 'lib/guard.js', lineStart: 1 })])));
    assert.equal(cli('baseline.js',
      ['check', '--root', root, '--findings', findingsFile]).status, 0);
  });
});

describe('M2 exclusion negation windows', () => {
  it('long negation phrases negate path and category mentions', () => {
    for (const text of [
      'not in any way shape or form covering `src/a.js`',
      '`src/a.js` is in no way covered',
      '`src/a.js` by no means covered',
      '`src/a.js` remains entirely outside coverage',
      '`src/a.js` has never been covered',
    ]) {
      assert.deepEqual(exclusionScope({ text }).paths, [], text);
    }
    for (const text of [
      'category: authz is in no way covered',
      'not in any way shape or form category: authz',
    ]) {
      assert.deepEqual(exclusionScope({ text }).categories, [], text);
    }
    const entry = {
      text: 'Scope: `src/a.js` is in no way covered category: authz. ' +
        'Owner: Alice Chen. Review by: ' + FUTURE + '. Status: confirmed',
      owner: 'Alice Chen', reviewBy: FUTURE,
    };
    assert.equal(exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'authz' }, '2026-12-24'), false);
  });

  it('positive scope with a negated sibling still scopes (guard)', () => {
    const scope = exclusionScope({ text:
      'Scope: `src/b.js` only, explicitly not `src/a.js`. Owner: Alice Chen' });
    assert.deepEqual(scope.paths, ['src/b.js']);
    assert.deepEqual(scope.negatedPaths, ['src/a.js']);
    const vendor = exclusionScope({ text:
      'Scope: `vendor/` category: supply-config — vendored code, ' +
      'not every line. Owner: Alice Chen' });
    assert.deepEqual(vendor.paths, ['vendor/']);
    assert.deepEqual(vendor.categories, ['supply-config']);
  });
});

describe('M3 scopeCovers phrases', () => {
  it('by no means / to-do / n/a cover nothing', () => {
    for (const scope of [
      'src/a.js is by no means covered',
      'src/a.js by no means covered',
      'src/a.js to-do',
      'src/a.js n/a',
      'src/a.js is in no way covered',
      'src/a.js has never been covered',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
    assert.equal(scopeCovers('src/ excluding src/a.js', 'src/b.js'), true);
  });
});

describe('M4 regression test existence', () => {
  const fv = (regressionTest) => ({
    pocBefore: 'reproduced', pocAfter: 'blocked', marker: 'M1',
    variantsTried: 2, siblingPathsChecked: true, regressionTest,
  });
  it('nonexistent file or absent name pends; real test closes', () => {
    const root = tempRepo();
    writePoc(root);
    const base = finding({
      poc: { artifact: '.loupe/poc/f1.js', bounded: true,
        usesLiveCredentials: false, usesRealData: false,
        marker: 'M1', reproducesOnBaseline: true },
    });
    delete base.pocWaiver;
    const baseline = createBaseline(root, doc([base]));
    const close = (regressionTest) => compareBaseline(root, baseline,
      doc([], { fixVerifications: [{
        finding: fingerprint(base), ...fv(regressionTest) }] }));
    const ghost = close({ file: 'tests/ghost.test.js',
      failsOnPreFix: true });
    assert.equal(ghost.resolved.length, 0);
    assert.match(ghost.closurePending[0].reasons.join(' '),
      /does not exist/);
    const wrongName = close({ file: 'tests/a.test.js',
      failsOnPreFix: true, name: 'tenant isolation' });
    assert.equal(wrongName.resolved.length, 0);
    assert.match(wrongName.closurePending[0].reasons.join(' '),
      /does not appear/);
    const real = close({ file: 'tests/a.test.js',
      failsOnPreFix: true, name: 'owner only' });
    assert.deepEqual(real.resolved, [fingerprint(base)]);
    assert.equal(real.closurePending.length, 0);
  });
});

describe('M5 redaction shapes', () => {
  it('auth schemes, bare keywords, curl/sshpass values do not survive', () => {
    const secret = 'VALUE123secret';
    for (const text of [
      'Authorization: ApiKey ' + secret,
      'Authorization: Custom ' + secret,
      'Authorization: X-Api-Key ' + secret,
      'secret ' + secret,
      'token ' + secret,
      'api-key ' + secret,
      'x-api-key ' + secret,
      'session ' + secret,
      'credentials ' + secret,
      'private key ' + secret,
      'aws secret access key ' + secret,
      'key is ' + secret,
      'curl -u user:' + secret + ' https://example.test',
      'curl --user user:' + secret + ' https://example.test',
      'sshpass -p ' + secret + ' ssh host',
      'sshpass -p' + secret + ' ssh host',
    ]) {
      assert.ok(!sanitizeText(text).includes(secret),
        text + ' -> ' + sanitizeText(text));
    }
  });
});

describe('M6 glob-? broad patterns', () => {
  it('sr?/** and s?c/** match the src tree', () => {
    assert.equal(isBroadPattern('sr?/**'), true);
    assert.equal(isBroadPattern('s?c/**'), true);
    assert.equal(isBroadPattern('src?/**'), true);
    assert.equal(isBroadPattern('s?rc/**'), true);
    assert.equal(isBroadPattern('src/a.js'), false);
  });
});

describe('S1 placeholder owners', () => {
  it('roles, fixtures, absent and future people are no owner', () => {
    for (const owner of [
      'hiring', 'test user', 'demo user', 'sample user', 'fake user',
      'fake Alice', 'Alice (temp)', 'Alice (test)', 'Alice (demo)',
      'Alice (sample)', 'Alice (fake)', 'Alice (unavailable)',
      'Alice (vacation)', 'next Alice', 'incoming Alice', 'Alice?',
      'bot', 'system', 'admin', 'alice@test.com',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    assert.equal(validOwner('Alice Chen'), true);
    assert.equal(validOwner('platform team'), false);
  });
});

describe('S2 confirmation qualifiers', () => {
  it('qualified and future-year confirmations are not confirmed', () => {
    for (const text of [
      'confirmed partial', 'confirmed temp', 'confirmed basically',
      'confirmed technically', 'confirmed reportedly',
      'confirmed until revoked', 'confirmed for the time being',
      'confirmed in name', 'confirmed 2027',
    ]) {
      assert.equal(isConfirmedText(text, '2026-12-24'), false, text);
    }
    assert.equal(isConfirmedText('Status: confirmed', '2026-12-24'), true);
    assert.equal(isConfirmedText(
      'Status: confirmed. Review by: 2027-06-30', '2026-12-24'), true);
  });
});

describe('S3 coverage honesty', () => {
  const unit = (overrides = {}) => ({
    id: 'api/tenant/a01-2025', surface: 'GET /records/:id',
    trust_boundary: 'tenant', attack_class: 'A01:2025',
    status: 'covered', reviewed_paths: ['src/a.js'],
    checks: [{ invariant: 'owner only', method: 'source trace',
      result: 'no_issue_found' }],
    ...overrides,
  });

  it('--root existence: covered over a nonexistent path is invalid', () => {
    const root = tempRepo();
    const file = path.join(root, 'findings.json');
    fs.writeFileSync(file, JSON.stringify(doc([], { coverage: {
      units: [unit({ reviewed_paths: ['src/ghost.js'] })] } })));
    assert.equal(cli('coverage.js',
      ['validate', file, '--root', root]).status, 64);
    fs.writeFileSync(file, JSON.stringify(doc([], { coverage: {
      units: [unit()] } })));
    assert.equal(cli('coverage.js',
      ['validate', file, '--root', root]).status, 0);
  });

  it('finding_raised with zero findings is invalid and partial', () => {
    const raised = unit({ checks: [{ invariant: 'owner only',
      method: 'source trace', result: 'finding_raised' }] });
    const document = doc([], { coverage: { units: [raised] } });
    assert.match(validateFindings(document).join(' '), /finding_raised/);
    const summary = summarizeCoverage(document);
    assert.equal(summary.partial, true);
    assert.ok(summary.reasons.includes('finding_raised_without_findings'));
  });

  it('duplicate triple case/whitespace variants are duplicates', () => {
    const errors = validateCoverage({ units: [
      unit(),
      unit({ id: 'api2/tenant/a01-2025', surface: ' get  /records/:id ',
        trust_boundary: 'Tenant' }),
    ] });
    assert.match(errors.join(' '), /duplicate unit/);
  });

  it('mostly not_applicable is not 100% complete', () => {
    const units = [unit()];
    for (let i = 0; i < 9; i += 1) {
      units.push(unit({
        id: 'na' + i + '/tenant/a01-2025',
        surface: 'surface ' + i, status: 'not_applicable',
        reason: 'no such surface', reviewed_paths: undefined,
        checks: undefined,
      }));
    }
    const summary = summarizeCoverage(doc([], { coverage: { units } }),
      { pathsVerified: true }); // PR #19 r2
    assert.equal(summary.partial, true);
    assert.ok(summary.reasons.includes('mostly_decided_away'));
    assert.equal(summary.denominator, 1);
    assert.equal(summary.decidedAway, 9);
    assert.equal(summary.coveredOfTotalPercent, 10);
  });
});

describe('S4 unparsed and duplicate model entries', () => {
  it('table-row and paragraph accepted risks are gaps, not invisible', () => {
    for (const riskLines of [
      ['| AR-1 | Legacy risk | Owner: Alice Chen | Review by: 2000-01-01 |'],
      ['AR-1 Legacy risk. Owner: Alice Chen. Review by: 2000-01-01.'],
    ]) {
      const root = tempRepo();
      fs.writeFileSync(path.join(root, 'SECURITY_MODEL.md'), [
        '# Model', '## Invariants',
        '- **INV-1** Owner only. Enforced by `lib/guard.js`.',
        '## Accepted risks', ...riskLines, '',
      ].join('\n'));
      const report = checkSecurityModel(root, { today: '2026-12-24' });
      assert.equal(report.exitCode, 10, riskLines[0]);
      assert.ok(report.warnings.some(
        (w) => w.kind === 'unparsed-model-entry'), riskLines[0]);
      assert.ok(report.gaps.length, riskLines[0]);
    }
  });

  it('duplicate EXC/AR ids are problems', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'SECURITY_MODEL.md'), [
      '# Model', '## Invariants',
      '- **INV-1** Owner only. Enforced by `lib/guard.js`.',
      '## Exclusions',
      '- **EXC-1** Scope: `src/a.js` category: authz. Owner: Alice Chen. ' +
        'Review by: ' + FUTURE + '. Status: confirmed',
      '- **EXC-1** Scope: `src/` category: authz. Owner: Alice Chen. ' +
        'Review by: ' + FUTURE + '. Status: confirmed',
      '## Accepted risks',
      '- **AR-1** One. Owner: Alice Chen. Review by: ' + FUTURE + '.',
      '- **AR-1** Two. Owner: Alice Chen. Review by: ' + FUTURE + '.',
      '',
    ].join('\n'));
    const report = checkSecurityModel(root, { today: '2026-12-24' });
    assert.equal(report.exitCode, 1);
    assert.ok(report.problems.some((p) => p.kind === 'duplicate-exclusion'));
    assert.ok(report.problems.some(
      (p) => p.kind === 'duplicate-accepted-risk'));
  });
});

describe('S5 DoS bounds', () => {
  it('variant chain validation is not quadratic', () => {
    const findings = [];
    let parent = null;
    let rootId = null;
    for (let i = 0; i < 5000; i += 1) {
      const current = finding({
        id: 'F-' + i, title: 'Variant ' + i,
        ...(parent ? { variantOf: parent, family: rootId } : {}),
      });
      findings.push(current);
      parent = fingerprint(current);
      if (!rootId) rootId = parent;
    }
    const started = Date.now();
    const errors = validateFindings(doc(findings));
    const elapsed = Date.now() - started;
    assert.deepEqual(errors, []);
    assert.ok(elapsed < 3000, 'took ' + elapsed + 'ms');
  });

  it('cap errors exit early instead of iterating everything', () => {
    const files = {};
    for (let i = 0; i < 200001; i += 1) files['src/f' + i + '.js'] = 'x';
    const fileErrors = validateBaseline({
      version: 1, scope: 'all',
      generatedAt: '2026-12-24T00:00:00.000Z', files, findings: [],
    });
    assert.ok(fileErrors.length <= 2, fileErrors.join('; '));
    const findingErrors = validateBaseline({
      version: 1, scope: 'all',
      generatedAt: '2026-12-24T00:00:00.000Z', files: {},
      findings: Array.from({ length: 10001 }, () => ({})),
    });
    assert.ok(findingErrors.length <= 2, findingErrors.join('; '));
    const controlErrors = validateControls({
      version: 1,
      controls: Array.from({ length: 1001 }, () => ({})),
    });
    assert.ok(controlErrors.length <= 2, controlErrors.join('; '));
  });

  it('CWE cache is keyed by rule object, controls cache files (guards)', () => {
    const parsed = leadsFromSarif({
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'scan', rules: [
          { id: 'r', properties: { cwe: 'CWE-89' } },
          { id: 'r', properties: { cwe: 'CWE-79' } },
        ] } },
        results: [
          { ruleId: 'r', ruleIndex: 0, message: { text: 'x' },
            locations: [{ physicalLocation: {
              artifactLocation: { uri: 'src/a.js' },
              region: { startLine: 1 } } }] },
          { ruleId: 'r', ruleIndex: 1, message: { text: 'x' },
            locations: [{ physicalLocation: {
              artifactLocation: { uri: 'src/b.js' },
              region: { startLine: 1 } } }] },
        ],
      }],
    }, { root: '/repo' });
    assert.deepEqual(parsed.leads.map((lead) => lead.cwe).sort(),
      ['CWE-79', 'CWE-89']);
    const root = tempRepo();
    const controls = { version: 1, controls: [0, 1].map((i) => ({
      id: 'guard-' + i, name: 'requireOwner', kind: 'authz-guard',
      file: 'lib/guard.js', lineStart: 1, scope: 'src/a.js',
    })) };
    assert.deepEqual(checkControls(root, controls), []);
  });
});

describe('S6 known weakening un-knows', () => {
  it('evidence/entry/claim/poc/trace changes are new, not known', () => {
    const root = tempRepo();
    writePoc(root);
    const base = finding({
      evidenceLevel: 'runtime', entryPoint: 'GET /records/:id',
      trace: { source: 'id param', sink: 'query',
        precondition: 'any account' },
      poc: { artifact: '.loupe/poc/f1.js', bounded: true,
        usesLiveCredentials: false, usesRealData: false,
        marker: 'M1', reproducesOnBaseline: true },
    });
    delete base.pocWaiver;
    const baseline = createBaseline(root, doc([base]));
    const mutations = [
      { evidenceLevel: 'source' },
      { entryPoint: 'POST /records' },
      { attackPath: 'GET /admin/records/:id' },
      { impact: 'full tenant takeover' },
      { fix: 'log it' },
      { poc: { ...base.poc, marker: 'OTHER' } },
      { poc: { ...base.poc, artifact: '.loupe/poc/other.js' } },
      { trace: { ...base.trace, source: 'cookie' } },
    ];
    for (const mutation of mutations) {
      const result = compareBaseline(root, baseline,
        doc([{ ...base, ...mutation }]));
      assert.equal(result.known.length, 0, JSON.stringify(mutation));
      assert.equal(result.new.length, 1, JSON.stringify(mutation));
    }
    const unchanged = compareBaseline(root, baseline, doc([base]));
    assert.equal(unchanged.known.length, 1);
  });
});

describe('S7 defensive dispositions in library suppression/gate', () => {
  const invalid = [
    finding({ outcome: 'false-positive', outcomeReason: 'nope',
      outcomeExpiresAt: FUTURE,
      control: { file: 'lib/guard.js', lineStart: 1 } }),
    finding({ verdict: 'refuted', verdictReason: 'nope',
      outcome: 'false-positive', outcomeReason: 'nope',
      outcomeExpiresAt: FUTURE }),
    { ...refutedFp({ file: 'lib/guard.js', lineStart: 1 }),
      outcomeExpiresAt: '9999-99-99' },
    { ...refutedFp({ file: 'lib/guard.js', lineStart: 1 }),
      outcomeExpiresAt: '2999-01-01' },
    finding({ outcome: 'mitigated', outcomeReason: 'partial',
      outcomeExpiresAt: FUTURE,
      control: { file: 'lib/guard.js', lineStart: 1 } }),
  ];
  it('suppressionOf refuses invalid dispositions', () => {
    for (const candidate of invalid) {
      assert.equal(suppressionOf(candidate), undefined,
        JSON.stringify(candidate.outcomeExpiresAt));
      assert.equal(dispositionSuppresses(candidate), false);
    }
    const valid = refutedFp({ file: 'lib/guard.js', lineStart: 1 });
    assert.ok(suppressionOf(valid));
    const result = toSarif(doc([valid])).runs[0].results[0];
    assert.ok(result.suppressions);
  });

  it('gateFindings trips on invalid dispositions, not valid ones', () => {
    for (const candidate of invalid.filter(
      (entry) => entry.verdict === 'confirmed')) {
      assert.equal(gateFindings(doc([candidate])).exitCode, 1,
        candidate.outcome);
    }
    const accepted = finding({
      outcome: 'accepted-risk', outcomeReason: 'owner accepted',
      outcomeOwner: 'Alice Chen', outcomeExpiresAt: FUTURE,
      outcomeScope: 'src/a.js',
    });
    assert.equal(gateFindings(doc([accepted])).exitCode, 0);
    const placeholder = { ...accepted, outcomeOwner: 'hiring' };
    assert.equal(gateFindings(doc([placeholder])).exitCode, 1);
  });
});
