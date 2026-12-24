'use strict';

// Round 23 Part A regressions: conditional-mitigated
// suppression, scope/exclusion negation bypasses, confirmation
// and owner qualifiers, compound-name redaction, coverage
// placeholders, refuted-known material changes, broad-pattern
// DoS bound, unvalidated SARIF export, scanner SARIF
// suppression status/URI shapes, suspected invariant breaks,
// config-audit disabling entries, keytab / .{0,63}. Each test
// fails pre-fix unless noted as a guard/control.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const { validateFindings, fingerprint, validOwner,
  isSecretCitationPath } = require('../scripts/findings');
const { toSarif, suppressionOf } =
  require('../scripts/findings-to-sarif');
const { createBaseline, compareBaseline, scopeCovers,
  dispositionSuppresses } = require('../scripts/baseline');
const { sanitizeText, leadsFromSarif, normalizeUri,
  gateFindings, isBroadPattern, auditScannerConfigs } =
  require('../scripts/scanner-leads');
const { checkSecurityModel, exclusionScope,
  exclusionSuppresses, isConfirmedText,
  isSuspectedInvariantBreak } = require('../scripts/security-model');
const { validateCoverage, summarizeCoverage } =
  require('../scripts/coverage-ledger');

const FUTURE = new Date(Date.now() + 365 * 864e5)
  .toISOString().slice(0, 10);
const SECRET = 'VALUE123secret';

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r23a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.mkdirSync(path.join(root, 'lib'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'a.js'),
    'export const a = 1;\n');
  fs.writeFileSync(path.join(root, 'lib', 'guard.js'),
    'export function requireOwner() { return true; }\n');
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
    verdict: 'confirmed', category: 'authz',
    title: 'Record readable', file: 'src/a.js', lineStart: 1,
    attackPath: 'GET /records/:id', impact: 'disclosure',
    fix: 'check owner',
    pocWaiver: { reason: 'no harness for this fixture' },
    ...overrides,
  };
}
const doc = (findings, extra = {}) =>
  ({ version: 1, findings, ...extra });
const refutedFp = (overrides = {}) => finding({
  verdict: 'refuted', verdictReason: 'guard on path',
  outcome: 'false-positive', outcomeReason: 'guard kills it',
  outcomeExpiresAt: FUTURE, outcomeScope: 'src/a.js',
  control: { file: 'lib/guard.js', lineStart: 1 },
  ...overrides,
});

describe('M1 conditional mitigated suppresses nothing', () => {
  const conditional = finding({
    verdict: 'conditional', condition: 'guard covers reads only',
    outcome: 'mitigated', outcomeReason: 'partial control',
    outcomeExpiresAt: FUTURE, outcomeScope: 'src/a.js',
    control: { file: 'lib/guard.js', lineStart: 1 },
  });
  it('gates and exports unsuppressed; refuted mitigated suppresses', () => {
    assert.equal(dispositionSuppresses(conditional), false);
    assert.equal(gateFindings(doc([conditional])).exitCode, 1);
    const result = toSarif(doc([conditional]))
      .runs[0].results[0];
    assert.equal(result.suppressions, undefined);
    assert.equal(suppressionOf(conditional), undefined);
    const refuted = { ...conditional, verdict: 'refuted',
      verdictReason: 'control fully kills it' };
    delete refuted.condition;
    assert.equal(dispositionSuppresses(refuted), true);
    assert.ok(suppressionOf(refuted));
    const accepted = finding({
      verdict: 'conditional', condition: 'reads only',
      outcome: 'accepted-risk', outcomeReason: 'owner accepts',
      outcomeOwner: 'Alice Chen', outcomeExpiresAt: FUTURE,
      outcomeScope: 'src/a.js',
    });
    assert.equal(gateFindings(doc([accepted])).exitCode, 0);
  });
});

describe('M2 scopeCovers negation bypasses', () => {
  it('conjunction/kind-of/disputed/next-sprint/zero-width cover nothing', () => {
    for (const scope of [
      'src/a.js and excluded',
      'src/a.js is covered and excluded',
      'src/a.js kind of covered',
      'src/a.js coverage expired',
      'src/a.js coverage disputed',
      'src/a.js coverage retracted',
      'src/a.js coverage invalid',
      'src/a.js is disputed',
      'src/a.js next sprint',
      'src/a.js ex\u200bcluded',
      'src/\u200ba.js excluded',
      'src/a.js\u200b excluded',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
      assert.equal(suppressionOf(refutedFp(
        { outcomeScope: scope })), undefined, scope);
    }
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
    assert.equal(scopeCovers('src/a.js covered', 'src/a.js'), true);
    assert.equal(scopeCovers(
      'src/a.js and src/b.js covered', 'src/a.js'), true);
    assert.ok(suppressionOf(refutedFp()));
  });
});

describe('M3 exclusionScope separator negation', () => {
  it('bare negation after dash/and/semicolon unresolved; rationale positive', () => {
    for (const text of [
      '`src/a.js` — excluded',
      '`src/a.js` -- excluded',
      '`src/a.js` — not covered',
      '`src/a.js` and excluded',
      '`src/a.js`; excluded',
      'not in any way shape or form at all whatsoever under ' +
        'any circumstances covering `src/a.js`',
    ]) {
      assert.deepEqual(exclusionScope({ text }).paths, [], text);
    }
    for (const text of [
      'category: authz — excluded',
      'category: authz and excluded',
    ]) {
      assert.deepEqual(
        exclusionScope({ text }).categories, [], text);
    }
    const entry = {
      text: 'Scope: `src/a.js` — excluded category: authz. ' +
        'Owner: Alice Chen. Review by: ' + FUTURE +
        '. Status: confirmed',
      owner: 'Alice Chen', reviewBy: FUTURE,
    };
    assert.equal(exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'authz' }, '2026-12-24'),
      false);
    assert.deepEqual(exclusionScope({ text:
      '`src/a.js` — reports hold no member data' }).paths,
      ['src/a.js']);
    assert.deepEqual(exclusionScope({ text:
      'category: authz — reports hold no member data' })
      .categories, ['authz']);
    assert.deepEqual(exclusionScope({ text:
      'Scope: `src/b.js` only, explicitly not `src/a.js`' })
      .paths, ['src/b.js']);
  });
});

describe('M4 confirmation and owner qualifiers', () => {
  it('qualified confirmations do not confirm', () => {
    for (const word of [
      'expired', 'disputed', 'contested', 'retracted',
      'withdrawn', 'superseded', 'invalid', 'void',
      'cancelled', 'uncertain', 'unclear', 'ambiguous',
      'questioned', 'challenged', 'doubtful',
    ]) {
      assert.equal(isConfirmedText(
        'Status: confirmed ' + word, '2026-12-24'), false, word);
    }
    for (const text of [
      'confirmed falsely', 'confirmed mistakenly',
      'confirmed in error', 'confirmed in dispute',
      'confirmed under dispute', 'confirmed for the moment',
      'un-confirmed', 'un confirmed', 'is it confirmed',
      'confirmed following review',
    ]) {
      assert.equal(
        isConfirmedText(text, '2026-12-24'), false, text);
    }
    assert.equal(isConfirmedText(
      'Status: confirmed', '2026-12-24'), true);
    assert.equal(isConfirmedText(
      'confirmed. Owner: May Chen', '2026-12-24'), true);
  });

  it('proposed/unable owners are no owner', () => {
    for (const owner of [
      'Alice (proposed)', 'Alice candidate', 'Alice nominee',
      'Alice suggested', 'Alice to confirm', 'Alice fired',
      'Alice deceased', 'Alice suspended', 'Alice disabled',
      'Alice unreachable', 'Alice revoked', 'Alice locked',
      'Alice banned',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    assert.equal(validOwner('Alice Chen'), true);
    assert.equal(validOwner('platform team'), false);
  });
});

describe('M5 compound-name redaction', () => {
  it('compound, bare, session, Basic, token-shape values do not survive', () => {
    for (const text of [
      'dbPassword=' + SECRET, 'myPassword: ' + SECRET,
      'userPassword=' + SECRET, 'ftpPassword=' + SECRET,
      'passwordValue=' + SECRET, 'tokenValue=' + SECRET,
      'secretValue=' + SECRET, 'secretAnswer=' + SECRET,
      'passwdHash=' + SECRET, 'pass: ' + SECRET,
      'creds: ' + SECRET, 'DB_PASS=' + SECRET,
      'MYSQL_PWD=' + SECRET, 'SMTP_PASS=' + SECRET,
      'client_secret ' + SECRET, 'clientSecret ' + SECRET,
      'private_key ' + SECRET, 'privateKey ' + SECRET,
      'secret_access_key ' + SECRET,
      'encryption_key ' + SECRET, 'signing_key ' + SECRET,
      'account_key ' + SECRET, 'encryptionKey ' + SECRET,
      'signingKey ' + SECRET, 'accountKey ' + SECRET,
      'masterKey ' + SECRET, 'jwtSecret ' + SECRET,
      'JSESSIONID=' + SECRET, 'PHPSESSID=' + SECRET,
      'connect.sid=' + SECRET, 'JSESSIONID ' + SECRET,
      'connect.sid ' + SECRET,
      'shpat_' + SECRET, 'xapp-1-' + SECRET,
    ]) {
      assert.ok(!sanitizeText(text).includes(SECRET),
        text + ' -> ' + sanitizeText(text));
    }
    assert.ok(!sanitizeText('Basic dXNlcjpwYXNz')
      .includes('dXNlcjpwYXNz'));
    const phrase = sanitizeText(
      'passphrase correct horse battery staple');
    for (const word of ['correct', 'horse', 'battery', 'staple']) {
      assert.ok(!phrase.includes(word), phrase);
    }
    assert.equal(sanitizeText('authz guard checks owner'),
      'authz guard checks owner');
    assert.equal(sanitizeText('Basic auth required'),
      'Basic auth required');
  });
});

describe('M6 coverage placeholders and finding_raised', () => {
  const unit = {
    id: 'get-x/tenant/a01-2025', surface: 'GET /x',
    trust_boundary: 'tenant', attack_class: 'A01:2025',
    status: 'covered', reviewed_paths: ['src/a.js'],
    checks: [{ invariant: 'owner-only read',
      method: 'source trace', result: 'no_issue_found' }],
  };
  it('TODO invariant/method and tbd decided-away are invalid/partial', () => {
    for (const check of [
      { invariant: 'TODO', method: 'source trace',
        result: 'no_issue_found' },
      { invariant: 'owner-only read', method: 'TODO',
        result: 'no_issue_found' },
    ]) {
      assert.ok(validateCoverage(
        { units: [{ ...unit, checks: [check] }] }).length > 0);
      assert.ok(summarizeCoverage(doc([], { coverage:
        { units: [{ ...unit, checks: [check] }] } }))
        .reasons.includes('placeholder_coverage_check'));
    }
    const decided = { ...unit, status: 'not_applicable',
      reason: 'tbd' };
    assert.ok(validateCoverage({ units: [decided] }).length > 0);
    assert.ok(summarizeCoverage(doc([], { coverage:
      { units: [unit, { ...decided, id: 'get-y/tenant/a01-2025',
        surface: 'GET /y' }] } }))
      .reasons.includes('placeholder_decided_away_reason'));
    assert.deepEqual(validateCoverage({ units: [unit] }), []);
    assert.deepEqual(validateCoverage({ units: [
      { ...unit, status: 'not_applicable',
        reason: 'no such surface in this service' }] }), []);
    // Terse but real reasons stay valid (existing ledgers).
    assert.deepEqual(validateCoverage({ units: [
      { ...unit, status: 'not_applicable', reason: 'n/a' }] }), []);
    assert.deepEqual(validateCoverage({ units: [
      { ...unit, status: 'deferred', reason: 'later' }] }), []);
  });

  it('finding_raised needs a non-refuted finding', () => {
    const raised = { ...unit, checks: [{
      invariant: 'owner-only read', method: 'source trace',
      result: 'finding_raised' }] };
    const refuted = refutedFp();
    assert.ok(validateFindings(doc([refuted],
      { coverage: { units: [raised] } })).some((error) =>
        error.includes('finding_raised')));
    assert.ok(summarizeCoverage(doc([refuted],
      { coverage: { units: [raised] } }))
      .reasons.includes('finding_raised_without_findings'));
    assert.ok(!validateFindings(doc([finding()],
      { coverage: { units: [raised] } })).some((error) =>
        error.includes('finding_raised')));
  });
});

describe('M7 refuted-known material changes pend closure', () => {
  it('confidence/classification/claim/PoC changes pend; unchanged resolves', () => {
    const root = tempRepo();
    writePoc(root);
    const base = finding({
      confidence: 'CONFIRMED',
      standards: { cwe: 'CWE-862', owaspTop10: 'A01:2025' },
      poc: { artifact: '.loupe/poc/f1.js', bounded: true,
        usesLiveCredentials: false, usesRealData: false,
        marker: 'M1', reproducesOnBaseline: true },
    });
    delete base.pocWaiver;
    const baseline = createBaseline(root, doc([base]));
    const refuted = (overrides = {}) => ({
      ...base, verdict: 'refuted',
      verdictReason: 'guard on path',
      outcome: 'false-positive',
      outcomeReason: 'guard kills it',
      outcomeExpiresAt: FUTURE, outcomeScope: 'src/a.js',
      control: { file: 'lib/guard.js', lineStart: 1 },
      ...overrides,
    });
    const mutations = [
      { confidence: 'LIKELY' },
      { standards: { cwe: 'CWE-89', owaspTop10: 'A01:2025' } },
      { standards: { cwe: 'CWE-862', owaspTop10: 'A02:2025' } },
      { attackPath: 'POST /records/:id/delete' },
      { impact: 'account takeover' },
      { fix: 'add rate limit' },
      { poc: undefined },
    ];
    for (const mutation of mutations) {
      const candidate = refuted(mutation);
      if (mutation.poc === undefined) delete candidate.poc;
      const result = compareBaseline(
        root, baseline, doc([candidate]));
      assert.equal(result.resolved.length, 0,
        JSON.stringify(mutation));
      assert.equal(result.closurePending.length, 1,
        JSON.stringify(mutation));
      assert.equal(result.refutedKnown.length, 1,
        JSON.stringify(mutation));
    }
    const verified = compareBaseline(
      root, baseline, doc([refuted()]));
    assert.deepEqual(verified.resolved, [fingerprint(base)]);
    assert.equal(verified.closurePending.length, 0);
  });
});

describe('S1 broad-pattern and scope DoS bounds', () => {
  it('nested parens and huge scopes are bounded fail-closed', () => {
    const start = Date.now();
    assert.equal(isBroadPattern(
      '('.repeat(2000) + '.*' + ')'.repeat(2000)), true);
    assert.ok(Date.now() - start < 2000, 'broad judging too slow');
    const scopeStart = Date.now();
    assert.equal(scopeCovers(
      'src/a.js '.repeat(100000), 'src/a.js'), false);
    assert.ok(Date.now() - scopeStart < 2000, 'scope too slow');
    assert.equal(isBroadPattern('src/*.js'), false);
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
  });
});

describe('S2 toSarif unvalidated document', () => {
  it('malformed shapes throw a controlled Error, not TypeError', () => {
    for (const bad of [
      null, {}, { version: 1 },
      { version: 1, findings: [null] },
      doc([finding({ severity: 'BOGUS' })]),
      doc([finding({ confidence: 'BOGUS' })]),
    ]) {
      assert.throws(() => toSarif(bad), (error) =>
        error instanceof Error &&
        !(error instanceof TypeError) &&
        /toSarif:/.test(error.message));
    }
  });

  it('identifier fields are allowlisted; legit tags survive', () => {
    const hostile = finding({
      invariants: ['INV-1', 'password ' + SECRET],
      variantOf: 'password ' + SECRET,
      family: 'loupe-0123456789abcdef',
      evidenceLevel: 'password ' + SECRET,
      standards: {
        cwe: 'CWE-862',
        cweSecondary: ['CWE-863', 'password ' + SECRET],
        owaspTop10: 'A01:2025',
        opencre: ['123-456', 'password ' + SECRET],
        asvs: [
          { version: '5.0', chapter: 'V1', requirement: '1.2.3' },
          { version: 'password ' + SECRET, chapter: 'V1',
            requirement: 'password ' + SECRET },
        ],
      },
    });
    const exported = JSON.stringify(toSarif(doc([hostile])));
    assert.ok(!exported.includes(SECRET), exported);
    const props = toSarif(doc([hostile]))
      .runs[0].results[0].properties;
    assert.deepEqual(props.invariants, ['INV-1']);
    assert.equal(props.variantOf, undefined);
    assert.equal(props.evidenceLevel, undefined);
    assert.deepEqual(props.standards.cweSecondary, ['CWE-863']);
    assert.deepEqual(props.standards.opencre, ['123-456']);
    assert.deepEqual(props.standards.asvs,
      [{ version: '5.0', chapter: 'V1', requirement: '1.2.3' }]);
    const design = {
      kind: 'design', id: 'D-1', ruleId: 'dual-write',
      axis: 'password ' + SECRET, severity: 'major',
      confidence: 'CONFIRMED', verdict: 'confirmed',
      evidenceKind: { state: 'implemented', source: 'code',
        strength: 'observed' },
      title: 't', flow: 'f', component: 'c', invariant: 'i',
      consequence: 'x', smallestFix: 'y',
      reversibility: 'hard-to-reverse', blastRadius: 'system',
      status: 'open', location: { file: 'src/a.js', lineStart: 1 },
    };
    assert.ok(!JSON.stringify(toSarif(doc([design])))
      .includes(SECRET));
  });
});

describe('S3 scanner SARIF suppression status and URI', () => {
  const sarif = (status) => ({
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'x' } }, results: [{
      ruleId: 'r', message: { text: 'm' },
      suppressions: [{ kind: 'external', status }],
      locations: [{ physicalLocation: {
        artifactLocation: { uri: 'src/a.js' },
        region: { startLine: 1 } } }],
    }] }],
  });
  it('only accepted/underReview suppress; bogus is untriaged+incomplete', () => {
    for (const status of ['accepted', 'underReview']) {
      const parsed = leadsFromSarif(sarif(status), { root: '/repo' });
      assert.equal(parsed.leads[0].state, 'scanner-suppressed');
      assert.deepEqual(parsed.dropped, []);
    }
    const rejected = leadsFromSarif(sarif('rejected'),
      { root: '/repo' });
    assert.equal(rejected.leads[0].state, 'untriaged');
    for (const status of ['bogus', undefined]) {
      const parsed = leadsFromSarif(sarif(status), { root: '/repo' });
      assert.equal(parsed.leads[0].state, 'untriaged', status);
      assert.ok(parsed.dropped.some((entry) => entry.incomplete),
        status);
    }
    assert.equal(normalizeUri('src/a.js?x=1', '/repo'), null);
    assert.equal(
      normalizeUri('file://host/repo/src/a.js', '/repo'), null);
    assert.equal(
      normalizeUri('file:///repo/src/a.js', '/repo'), 'src/a.js');
    assert.equal(normalizeUri('src/a.js', '/repo'), 'src/a.js');
  });
});

describe('S4 suspected invariant break spellings', () => {
  it('compromised/defeated/circumvented/ignored/failure/tenant-isolation', () => {
    for (const text of [
      'INV-1 compromised', 'INV-1 defeated',
      'invariant circumvented by the admin route',
      'owner check ignored on admin route',
      'guard skipped on the admin route',
      'failure observed in the authz check',
      'tenant isolation is broken',
    ]) {
      assert.equal(isSuspectedInvariantBreak({ text }), true, text);
    }
    assert.equal(isSuspectedInvariantBreak({ text:
      'Session tokens live 30 days; revocation is manual' }),
      false);
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'SECURITY_MODEL.md'), [
      '# Security model', '', '## Invariants', '',
      '- **INV-1** Owner-only reads. Enforced by `lib/guard.js`.',
      '', '## Accepted risks', '',
      '- **AR-1** Tenant isolation is broken. Owner: Alice Chen. ' +
        'Review by: ' + FUTURE + '.', '',
    ].join('\n'));
    const report = checkSecurityModel(
      root, { today: '2026-12-24' });
    assert.ok(report.problems.some((problem) =>
      problem.kind === 'suspected-invariant-break-accepted'));
  });
});

describe('S5 config-audit disabling and exclusion keys', () => {
  it('enabled/severity/mode/active off and broad lists flag at file:line', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, '.semgrep.yml'), [
      'rules:',
      '  - id: x',
      '    enabled: false',
      '    severity: off',
      '    mode: off',
      '    active: false',
      '    enabled: true',
      '    severity: high',
      'exclude_paths:',
      '  - "**"',
      'ignored_paths: ["**"]',
      'whitelist:',
      '  - "src/**"',
      'allow: ["**"]',
      'suppress:',
      '  - ".*"',
      '',
    ].join('\n'));
    const findings = auditScannerConfigs(root).findings;
    const at = (line) => findings.find(
      (entry) => entry.line === line);
    for (const line of [3, 4, 5, 6]) {
      assert.equal(at(line).kind, 'disabled-rule', 'line ' + line);
      assert.equal(at(line).broad, true, 'line ' + line);
      assert.equal(at(line).file, '.semgrep.yml');
    }
    assert.equal(at(7), undefined);
    assert.equal(at(8), undefined);
    for (const line of [10, 11, 13, 14, 16]) {
      assert.ok(at(line), 'line ' + line);
      assert.equal(at(line).broad, true, 'line ' + line);
    }
  });
});

describe('S6 keytab and bounded dot quantifier', () => {
  it('src/keytab is secret; .{0,63} narrow, .{0,64} broad', () => {
    assert.equal(isSecretCitationPath('src/keytab'), true);
    assert.equal(isSecretCitationPath('src/krb5.keytab'), true);
    assert.equal(isSecretCitationPath('src/keyboard.js'), false);
    assert.equal(isBroadPattern('.{0,63}'), false);
    assert.equal(isBroadPattern('.{0,64}'), true);
    assert.equal(isBroadPattern('.{64}'), false);
    assert.equal(isBroadPattern('.{0,63}.*'), true);
  });
});
