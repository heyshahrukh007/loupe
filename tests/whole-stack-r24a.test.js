'use strict';

// Round 24 Group A regressions: shared negation/qualifier
// vocabulary (scope/exclusion/confirmation/disposition),
// placeholder reasons and coverage evidence, SARIF deep-clean
// and secret-path locations, redaction names/shapes,
// refuted-known material changes, contradictory scanner
// suppressions, gate/summary malformed handling, suspected
// invariant breaks, config-audit disabling/broad entries,
// owner/secret-path spellings, uriBaseId/startLine, coverage
// identity placeholders, design region guard, coverage triple
// key and CJK unit ids. Each test fails pre-fix unless noted
// as a guard/control.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const { validateFindings, fingerprint, validOwner,
  isSecretCitationPath, SCOPE_NEGATIONS } =
  require('../scripts/findings');
const { QUALIFIER_NEGATIONS } = require('../scripts/lib');
const { toSarif, suppressionOf } =
  require('../scripts/findings-to-sarif');
const { createBaseline, compareBaseline, scopeCovers,
  dispositionSuppresses } = require('../scripts/baseline');
const { sanitizeText, leadsFromSarif, gateFindings,
  isBroadPattern, auditScannerConfigs } =
  require('../scripts/scanner-leads');
const { exclusionScope, exclusionSuppresses, isConfirmedText,
  isSuspectedInvariantBreak, CONFIRMATION_QUALIFIERS } =
  require('../scripts/security-model');
const { validateCoverage, summarizeCoverage, unitId } =
  require('../scripts/coverage-ledger');

const FUTURE = new Date(Date.now() + 365 * 864e5)
  .toISOString().slice(0, 10);
const SECRET = 'VALUE123secret';

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r24a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.mkdirSync(path.join(root, 'lib'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'a.js'),
    'export const a = 1;\n');
  fs.writeFileSync(path.join(root, 'lib', 'guard.js'),
    'export function requireOwner() { return true; }\n');
  return root;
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
const accepted = (overrides = {}) => finding({
  outcome: 'accepted-risk', outcomeReason: 'owner accepts it',
  outcomeOwner: 'Alice Chen', outcomeExpiresAt: FUTURE,
  outcomeScope: 'src/a.js', ...overrides,
});

describe('shared vocabulary is one set', () => {
  it('scope, confirmation, and lib share the identical set', () => {
    assert.equal(SCOPE_NEGATIONS, QUALIFIER_NEGATIONS);
    assert.equal(CONFIRMATION_QUALIFIERS, QUALIFIER_NEGATIONS);
    for (const token of ['revoked', 'lapsed', 'suspended',
      'denied', 'rejected', 'paused', 'proposed', 'formerly',
      'previously', 'was', 'sometimes', 'however']) {
      assert.ok(QUALIFIER_NEGATIONS.has(token), token);
    }
  });
});

describe('M1 scopeCovers revocation/qualifier clauses', () => {
  it('revoked/qualified scopes cover nothing; plain scopes cover', () => {
    for (const scope of [
      'src/a.js covered, excluded',
      'src/a.js covered then excluded',
      'src/a.js however excluded',
      'src/a.js covered and revoked',
      'src/a.js covered and void',
      'src/a.js covered and withdrawn',
      'src/a.js covered and contested',
      'src/a.js covered and uncertain',
      'src/a.js covered and lapsed',
      'src/a.js covered and suspended',
      'src/a.js coverage lapsed',
      'src/a.js coverage suspended',
      'src/a.js coverage paused',
      'src/a.js coverage denied',
      'src/a.js coverage rejected',
      'src/a.js coverage proposed',
      'src/a.js is lapsed',
      'src/a.js is suspended',
      'src/a.js is denied',
      'src/a.js is rejected',
      'src/a.js was covered',
      'src/a.js covered no longer',
      'src/a.js kind-of covered',
      'src/a.js sometimes covered',
      'src/a.js tomorrow',
      'src/a.js proposed',
      'src/a.js possibly',
      'src/a.js in a week',
      'src/a.js by tomorrow',
      'src/a.js covered unless disputed',
      'src/a.js covered until revoked',
      'src/a.js / excluded',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
      assert.equal(suppressionOf(refutedFp(
        { outcomeScope: scope })), undefined, scope);
    }
    assert.equal(scopeCovers('src/a.js covered', 'src/a.js'), true);
    assert.equal(scopeCovers(
      'src/a.js and src/b.js covered', 'src/a.js'), true);
    assert.equal(scopeCovers(
      'src/a.js covered, src/b.js excluded', 'src/a.js'), true);
    assert.equal(scopeCovers(
      'src/a.js covered and reviewed', 'src/a.js'), true);
    assert.ok(suppressionOf(refutedFp()));
  });
});

describe('M2 exclusionScope separator revocation', () => {
  it('revoked/was/formerly/covered?/proposed unresolved', () => {
    for (const text of [
      '`src/a.js` — revoked',
      '`src/a.js` and revoked',
      '`src/a.js`; revoked',
      '`src/a.js` — was covered',
      '`src/a.js` was covered',
      '`src/a.js` formerly covered',
      '`src/a.js` covered?',
      '`src/a.js` proposed',
      '`src/a.js` — proposed',
    ]) {
      assert.deepEqual(exclusionScope({ text }).paths, [], text);
    }
    for (const text of [
      'category: authz — revoked',
      'category: authz and revoked',
      'category: authz; revoked',
    ]) {
      assert.deepEqual(
        exclusionScope({ text }).categories, [], text);
    }
    const entry = {
      text: 'Scope: `src/a.js` — revoked category: authz. ' +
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
      'Scope: `src/b.js` only, explicitly not `src/a.js`' })
      .paths, ['src/b.js']);
  });
});

describe('M3 isConfirmedText revocation qualifiers', () => {
  it('lapsed/formerly/was/confirmed*/next-sentence disputed fail', () => {
    for (const text of [
      'confirmed lapsed', 'confirmed suspended',
      'confirmed denied', 'confirmed rejected',
      'formerly confirmed', 'previously confirmed',
      'was confirmed', 'confirmed*', 'confirmed. disputed',
      'confirmed. Revoked by the owner',
    ]) {
      assert.equal(isConfirmedText(text, '2026-12-24'), false, text);
    }
    assert.equal(isConfirmedText(
      'Status: confirmed', '2026-12-24'), true);
    assert.equal(isConfirmedText(
      'confirmed. Owner: May Chen', '2026-12-24'), true);
    assert.equal(isConfirmedText(
      'confirmed. Next review: June', '2026-12-24'), true);
    assert.equal(isConfirmedText(
      'Owner: Alice Chen. Review by: 2027-06-30. ' +
      'Status: confirmed', '2026-12-24'), true);
    assert.equal(isConfirmedText(
      'Status: **confirmed**', '2026-12-24'), true);
  });
});

describe('M4 placeholder disposition reasons suppress nothing', () => {
  it('TODO/tbd outcome and verdict reasons are invalid', () => {
    for (const reason of ['TODO', 'tbd', 'TODO: check it',
      'tbd later']) {
      assert.equal(dispositionSuppresses(
        refutedFp({ outcomeReason: reason })), false, reason);
      assert.equal(dispositionSuppresses(
        accepted({ outcomeReason: reason })), false, reason);
      assert.equal(suppressionOf(
        refutedFp({ outcomeReason: reason })), undefined, reason);
      assert.ok(validateFindings(doc(
        [refutedFp({ outcomeReason: reason })])).length > 0, reason);
      assert.ok(validateFindings(doc(
        [accepted({ outcomeReason: reason })])).length > 0, reason);
      assert.ok(validateFindings(doc(
        [refutedFp({ verdictReason: reason })])).length > 0, reason);
      assert.equal(gateFindings(doc(
        [accepted({ outcomeReason: reason })])).exitCode, 1, reason);
      assert.equal(gateFindings(doc(
        [refutedFp({ outcomeReason: reason })])).exitCode, 10, reason);
    }
    assert.equal(dispositionSuppresses(refutedFp()), true);
    assert.equal(dispositionSuppresses(accepted()), true);
    assert.deepEqual(validateFindings(doc([refutedFp()])), []);
    assert.equal(gateFindings(doc([accepted()])).exitCode, 0);
  });
});

describe('M5/S8 coverage placeholders and identity', () => {
  const unit = {
    id: 'get-x/tenant/a01-2025', surface: 'GET /x',
    trust_boundary: 'tenant', attack_class: 'A01:2025',
    status: 'covered', reviewed_paths: ['src/a.js'],
    checks: [{ invariant: 'owner-only read',
      method: 'source trace', result: 'no_issue_found' }],
  };
  it('placeholder check evidence never validates complete', () => {
    for (const value of [
      'pending review', 'unknown', 'not checked', 'will check',
      'unreviewed', 'unchecked', 'not reviewed', 'no check',
      'skip', 'skipped', 'deferred', 'wip', 'assumed', 'none',
      'xxx', 'n/a',
    ]) {
      for (const field of ['invariant', 'method']) {
        const check = { invariant: 'owner-only read',
          method: 'source trace', result: 'no_issue_found',
          [field]: value };
        const coverage = { units: [{ ...unit, checks: [check] }] };
        assert.ok(validateCoverage(coverage).length > 0,
          field + ' ' + value);
        assert.equal(summarizeCoverage(doc([], { coverage }))
          .partial, true, field + ' ' + value);
      }
    }
    assert.deepEqual(validateCoverage({ units: [unit] }), []);
    // PR #19 r2: complete only with verified reviewed_paths.
    assert.equal(summarizeCoverage(doc([], {
      coverage: { units: [unit] } })).partial, true);
    assert.equal(summarizeCoverage(doc([], {
      coverage: { units: [unit] } }),
      { pathsVerified: true }).partial, false);
  });

  it('placeholder decided-away reasons invalid; n/a/later reasons ok', () => {
    for (const reason of ['unknown', 'n/a - TBD', 'will decide',
      'not yet', 'none', 'xxx']) {
      const decided = { ...unit, status: 'not_applicable', reason };
      assert.ok(validateCoverage({ units: [decided] }).length > 0,
        reason);
      const summary = summarizeCoverage(doc([], { coverage: {
        units: [unit, { ...decided, id: 'get-y/tenant/a01-2025',
          surface: 'GET /y' }] } }));
      assert.equal(summary.partial, true, reason);
      assert.ok(summary.reasons
        .includes('placeholder_decided_away_reason'), reason);
    }
    for (const [status, reason] of [
      ['not_applicable', 'n/a'], ['deferred', 'later'],
      ['not_applicable', 'no such surface in this service'],
    ]) {
      assert.deepEqual(validateCoverage({ units: [
        { ...unit, status, reason }] }), [], status + ' ' + reason);
    }
  });

  it('placeholder surface/boundary/reviewed_paths invalid', () => {
    for (const patch of [
      { surface: 'TODO' }, { surface: 'tbd' },
      { trust_boundary: 'TODO' }, { trust_boundary: 'tbd' },
      { reviewed_paths: ['TODO'] },
      { reviewed_paths: ['tbd.js'] },
    ]) {
      assert.ok(validateCoverage(
        { units: [{ ...unit, ...patch }] }).length > 0,
        JSON.stringify(patch));
    }
    assert.deepEqual(validateCoverage({ units: [unit] }), []);
  });
});

describe('M6 SARIF deep-clean and secret-path locations', () => {
  it('non-string nested fields and secret paths do not export', () => {
    const hostile = finding({
      outcome: 'accepted-risk', outcomeReason: 'owner accepts',
      outcomeOwner: 'Alice Chen', outcomeExpiresAt: FUTURE,
      outcomeScope: 'src/a.js',
      control: { file: 'lib/guard.js',
        lineStart: { x: SECRET }, name: { x: SECRET } },
      scannerEvidence: [{ tool: { x: SECRET }, ruleId: 'r1',
        file: 'secrets/SECRET.key', lineStart: 1 }],
      trace: { source: { x: SECRET }, sink: 'db query',
        precondition: 'authenticated' },
      specVerdict: { verdict: { x: SECRET },
        requirement: 'owner-only', source: 'docs/spec.md' },
      standards: { cwe: 'CWE-862', cvss: {
        version: { x: SECRET }, vector: 'CVSS:4.0/AV:N',
        baseScore: 5.3, justification: 'network reachable' } },
      fixVerification: { pocBefore: 'reproduced',
        pocAfter: 'blocked', variantsTried: 2,
        siblingPathsChecked: true,
        regressionTest: { file: 'tests/a.test.js',
          failsOnPreFix: { x: SECRET }, name: 'owner check' } },
    });
    const unit = {
      id: 'get-x/tenant/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: ['src/a.js'],
      checks: [{ invariant: 'owner-only read',
        method: 'source trace', result: 'no_issue_found' }],
    };
    const exported = toSarif(doc([hostile], {
      gaps: [{ scope: 'scanner', reason: 'failed',
        id: { x: SECRET } }],
      coverage: { units: [unit], not_inspected: [{
        scope: 'password ' + SECRET, reason: 'scanner failed' }] },
    }));
    const text = JSON.stringify(exported);
    assert.ok(!text.includes(SECRET), text);
    assert.ok(!text.includes('SECRET.key'), text);
    const props = exported.runs[0].results[0].properties;
    assert.equal(props.scannerEvidence[0].tool, undefined);
    assert.equal(props.scannerEvidence[0].file, '[redacted-path]');
    assert.equal(props.trace.source, undefined);
    assert.equal(props.trace.sink, 'db query');
    assert.equal(props.specVerdict.verdict, undefined);
    assert.equal(props.standards.cvss.version, undefined);
    assert.equal(props.standards.cvss.vector, 'CVSS:4.0/AV:N');
    assert.equal(props.control.lineStart, undefined);
    assert.equal(props.control.name, undefined);
    assert.equal(
      props.fixVerification.regressionTest.failsOnPreFix, undefined);
    // Legit primitive fields survive.
    const legit = toSarif(doc([finding({
      scannerEvidence: [{ tool: 'semgrep', ruleId: 'r1',
        file: 'src/a.js', lineStart: 3 }],
      trace: { source: 'req.id', sink: 'db query',
        precondition: 'authenticated' },
    })])).runs[0].results[0].properties;
    assert.equal(legit.scannerEvidence[0].tool, 'semgrep');
    assert.equal(legit.trace.source, 'req.id');
  });

  it('secret finding/design locations redact; endLine guard', () => {
    const secretFinding = toSarif(doc([
      finding({ file: 'secrets/SECRET.key' })]));
    assert.ok(!JSON.stringify(secretFinding).includes('SECRET.key'));
    assert.equal(secretFinding.runs[0].results[0]
      .locations[0].physicalLocation.artifactLocation.uri,
      '[redacted-path]');
    const design = {
      kind: 'design', id: 'D-1', ruleId: 'dual-write',
      axis: 'data-consistency', severity: 'major',
      confidence: 'CONFIRMED', verdict: 'confirmed',
      evidenceKind: { state: 'implemented', source: 'code',
        strength: 'observed' },
      title: 't', flow: 'f', component: 'c', invariant: 'i',
      consequence: 'x', smallestFix: 'y',
      reversibility: 'hard-to-reverse', blastRadius: 'system',
      status: 'open',
      location: { file: 'secrets/SECRET.key',
        lineStart: 5, lineEnd: 2 },
    };
    const designSarif = toSarif(doc([design]));
    assert.ok(!JSON.stringify(designSarif).includes('SECRET.key'));
    const region = designSarif.runs[1].results[0]
      .locations[0].physicalLocation.region;
    assert.equal(region.startLine, 5);
    assert.equal(region.endLine, undefined);
    const legitDesign = { ...design,
      location: { file: 'src/orders.js', lineStart: 3, lineEnd: 9 } };
    const legitRegion = toSarif(doc([legitDesign])).runs[1]
      .results[0].locations[0].physicalLocation.region;
    assert.deepEqual(legitRegion, { startLine: 3, endLine: 9 });
  });
});

describe('M7 redaction names and token shapes', () => {
  it('credential names, bare cookies, longer tokens redact', () => {
    for (const text of [
      'dbPass=' + SECRET, 'passcode=' + SECRET,
      'sid=' + SECRET, 'otp=' + SECRET, 'pin=' + SECRET,
      'cvv=' + SECRET, 'clientId=' + SECRET,
      'client_id=' + SECRET, 'private=' + SECRET,
      'set-cookie: ' + SECRET, 'Cookie: ' + SECRET,
      'shppa_' + SECRET,
    ]) {
      assert.ok(!sanitizeText(text).includes(SECRET),
        text + ' -> ' + sanitizeText(text));
    }
    assert.ok(!sanitizeText('AKIA' + 'B'.repeat(40))
      .includes('BBBB'));
    assert.ok(!sanitizeText('AIza' + 'B'.repeat(40))
      .includes('BBBB'));
    assert.equal(sanitizeText('authz guard checks owner'),
      'authz guard checks owner');
    assert.equal(sanitizeText('Basic auth required'),
      'Basic auth required');
  });
});

describe('M8 refuted-known material changes pend closure', () => {
  it('entryPoint/invariants/evidence/spec/variant/trace changes pend', () => {
    const root = tempRepo();
    const base = finding({
      entryPoint: 'GET /records/:id',
      invariants: ['INV-1'],
      evidenceLevel: 'source',
      specVerdict: { verdict: 'contradicted',
        requirement: 'owner-only reads', source: 'docs/spec.md' },
      variantOf: 'loupe-0123456789abcdef',
      family: 'loupe-0123456789abcdef',
      trace: { source: 'req.params.id', sink: 'db.find',
        precondition: 'authenticated member' },
    });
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
      { entryPoint: 'POST /records/:id/delete' },
      { entryPoint: undefined },
      { invariants: ['INV-2'] },
      { invariants: undefined },
      { evidenceLevel: 'runtime' },
      { evidenceLevel: undefined },
      { specVerdict: { verdict: 'implemented',
        requirement: 'owner-only reads', source: 'docs/spec.md' } },
      { specVerdict: undefined },
      { variantOf: 'loupe-fedcba9876543210',
        family: 'loupe-fedcba9876543210' },
      { variantOf: undefined, family: undefined },
      { trace: { source: 'req.body.id', sink: 'db.find',
        precondition: 'authenticated member' } },
      { trace: undefined },
    ];
    for (const mutation of mutations) {
      const candidate = refuted(mutation);
      for (const key of Object.keys(mutation)) {
        if (mutation[key] === undefined) delete candidate[key];
      }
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

describe('M9/S7 scanner SARIF suppressions, uriBaseId, startLine', () => {
  const sarif = (suppressions, location = {}) => ({
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'x' } },
      ...(location.bases
        ? { originalUriBaseIds: location.bases } : {}),
      results: [{
        ruleId: 'r', message: { text: 'm' },
        suppressions,
        locations: [{ physicalLocation: {
          artifactLocation: { uri: 'src/a.js',
            ...(location.uriBaseId
              ? { uriBaseId: location.uriBaseId } : {}) },
          region: { startLine: 'startLine' in location
            ? location.startLine : 1 } } }],
      }] }],
  });
  it('contradictory suppressions are untriaged + incomplete', () => {
    for (const statuses of [
      ['accepted', 'rejected'], ['rejected', 'accepted'],
      ['accepted', 'bogus'], ['underReview', 'rejected'],
    ]) {
      const parsed = leadsFromSarif(sarif(statuses.map((status) =>
        ({ kind: 'external', status }))), { root: '/repo' });
      assert.equal(parsed.leads[0].state, 'untriaged',
        statuses.join(','));
      assert.ok(parsed.dropped.some((entry) => entry.incomplete),
        statuses.join(','));
    }
    const acceptedOnly = leadsFromSarif(sarif([
      { kind: 'external', status: 'accepted' }]), { root: '/repo' });
    assert.equal(acceptedOnly.leads[0].state, 'scanner-suppressed');
    assert.deepEqual(acceptedOnly.dropped, []);
    const rejectedOnly = leadsFromSarif(sarif([
      { kind: 'external', status: 'rejected' }]), { root: '/repo' });
    assert.equal(rejectedOnly.leads[0].state, 'untriaged');
    assert.deepEqual(rejectedOnly.dropped, []);
  });

  it('unresolvable uriBaseId and bogus startLine drop incomplete', () => {
    for (const location of [
      { uriBaseId: 'SRCROOT' },
      { uriBaseId: '%SRCROOT%' },
      { uriBaseId: 'SRCROOT',
        bases: { SRCROOT: { uri: 'file:///elsewhere/' } } },
      { startLine: 'bogus' }, { startLine: 0 },
      { startLine: -1 }, { startLine: 1.5 },
      { startLine: null },
    ]) {
      const parsed = leadsFromSarif(sarif([], location),
        { root: '/repo' });
      assert.equal(parsed.leads.length, 0, JSON.stringify(location));
      assert.ok(parsed.dropped.some((entry) => entry.incomplete),
        JSON.stringify(location));
    }
    const resolved = leadsFromSarif(sarif([], {
      uriBaseId: 'SRCROOT',
      bases: { SRCROOT: { uri: 'file:///repo/' } },
    }), { root: '/repo' });
    assert.equal(resolved.leads[0].file, 'src/a.js');
    const plain = leadsFromSarif(sarif([], { startLine: 7 }),
      { root: '/repo' });
    assert.equal(plain.leads[0].lineStart, 7);
  });
});

describe('S1 gateFindings malformed documents', () => {
  it('controlled Error, never exit 0 or TypeError', () => {
    for (const bad of [
      null, {}, { version: 1 },
      { version: 1, findings: [null] },
      { version: 1, findings: ['x'] },
      doc([finding({ verdict: 'bogus' })]),
      doc([finding({ severity: 'BOGUS' })]),
      doc([finding({ kind: 'bogus' })]),
    ]) {
      assert.throws(() => gateFindings(bad), (error) =>
        error instanceof Error &&
        !(error instanceof TypeError) &&
        /gateFindings:/.test(error.message));
    }
    assert.throws(() => gateFindings(doc([]),
      { minSeverity: 'BOGUS' }), /gateFindings:/);
    assert.equal(gateFindings(doc([finding()])).exitCode, 1);
    assert.equal(gateFindings(doc([])).exitCode, 0);
  });
});

describe('S2 summarizeCoverage empty/invalid ledger', () => {
  it('never complete; valid covered ledger completes', () => {
    for (const coverage of [
      { units: [], not_inspected: [] },
      {},
      { units: [{ id: 'x' }] },
      { units: 'bogus' },
      'bogus',
    ]) {
      const summary = summarizeCoverage(
        doc([], { coverage }));
      assert.equal(summary.partial, true, JSON.stringify(coverage));
      assert.ok(!summary.header.startsWith('complete'),
        JSON.stringify(coverage));
    }
    const unit = {
      id: 'get-x/tenant/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: ['src/a.js'],
      checks: [{ invariant: 'owner-only read',
        method: 'source trace', result: 'no_issue_found' }],
    };
    const summary = summarizeCoverage(doc([], {
      coverage: { units: [unit] } }), { pathsVerified: true });
    assert.equal(summary.partial, false);
    assert.ok(summary.header.startsWith('complete'));
  });
});

describe('S3 suspected invariant break spellings', () => {
  it('failing/leak/missing/guard/cross-tenant breaks flag', () => {
    for (const text of [
      'auth failing', 'auth failed', 'auth leak',
      'auth exposure', 'auth bypassed',
      'authz check missing', 'owner check missing',
      'permission check absent', 'guard missing',
      'guard ignored', 'guard skipped',
      'access control failing', 'authorization missing',
      'isolation leak', 'boundary leak', 'failure in authz',
      'cross-tenant possible', 'boundary broken',
      'owner-only broken', 'INV-1 failing',
      'invariant leak observed',
    ]) {
      assert.equal(isSuspectedInvariantBreak({ text }), true, text);
    }
    for (const text of [
      'Session tokens live 30 days; revocation is manual',
      'Owner-only reads are enforced by the guard',
      'Authorization checks run on every route',
    ]) {
      assert.equal(isSuspectedInvariantBreak({ text }), false, text);
    }
  });
});

describe('S4 config-audit disabling entries and broad lists', () => {
  it('disabling spellings and broad exclusion keys flag broad', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, '.semgrep.yml'), [
      'enabled: 0',
      'disabled: "true"',
      'skipped: true',
      'mode: disabled',
      'mode: none',
      'severity: none',
      'level: off',
      'status: disabled',
      'state: disabled',
      'excludes: ["**"]',
      'excluded_paths: ["**"]',
      'ignores: ["**"]',
      'allow_list: ["**"]',
      'skip_paths: ["**"]',
      'bypass: ["**"]',
      'exceptions: ["**"]',
      'overrides: ["**"]',
      'disabled_rules: ["**"]',
      'enabled: 1',
      'disabled: "false"',
      'mode: enabled',
      'severity: high',
      'level: error',
      'status: enabled',
      'excludes: ["src/generated/**"]',
      '',
    ].join('\n'));
    const findings = auditScannerConfigs(root).findings;
    const at = (line) => findings.find(
      (entry) => entry.line === line);
    for (let line = 1; line <= 9; line += 1) {
      assert.equal(at(line).kind, 'disabled-rule', 'line ' + line);
      assert.equal(at(line).broad, true, 'line ' + line);
    }
    for (let line = 10; line <= 18; line += 1) {
      assert.ok(at(line), 'line ' + line);
      assert.equal(at(line).broad, true, 'line ' + line);
    }
    for (let line = 19; line <= 24; line += 1) {
      assert.equal(at(line), undefined, 'line ' + line);
    }
    assert.ok(at(25));
    assert.equal(at(25).broad, false);
  });

  it('apps/src-brace/SRC/parent broad; narrow stays narrow', () => {
    for (const pattern of ['apps/**', 'src/{a,b}/**', 'SRC/**',
      '../**']) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    for (const pattern of ['src/generated/**', 'src/*.js',
      'fixtures/example.json']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
    }
  });
});

describe('S5/S6 owner and secret citation paths', () => {
  it('absent/contract-ended owners reject; real owners pass', () => {
    assert.equal(validOwner('Alice absent'), false);
    assert.equal(validOwner('Alice contract ended'), false);
    assert.equal(validOwner('Alice Chen'), true);
    assert.equal(validOwner('platform team'), false);
  });

  it('credential-store paths are secret; source names are not', () => {
    for (const file of [
      'src/truststore', 'src/keychain', 'src/login.keychain-db',
      'src/recovery-phrase.txt', 'src/otp.txt', 'src/totp.txt',
      'src/2fa.txt', 'src/vault.txt', 'src/dockercfg',
      'src/google-services.json', 'secrets/SECRET.key',
    ]) {
      assert.equal(isSecretCitationPath(file), true, file);
    }
    for (const file of ['src/keyboard.js', 'src/otp.js',
      'src/vault.ts', 'lib/guard.js']) {
      assert.equal(isSecretCitationPath(file), false, file);
    }
  });
});

describe('Ponytail S4 coverage triple key and unitId', () => {
  const unit = {
    id: 'a/tenant/a01-2025', surface: 'GET /x',
    trust_boundary: 'tenant', attack_class: 'A01:2025',
    status: 'covered', reviewed_paths: ['src/a.js'],
    checks: [{ invariant: 'owner-only read',
      method: 'source trace', result: 'no_issue_found' }],
  };
  it('delimiter in surface does not collide triples', () => {
    const first = { ...unit, id: 'a-b/c/a01-2025',
      surface: 'a|b', trust_boundary: 'c' };
    const second = { ...unit, id: 'a/b-c/a01-2025',
      surface: 'a', trust_boundary: 'b|c' };
    assert.ok(!validateCoverage({ units: [first, second] })
      .some((error) => error.includes('duplicate unit (')));
    const duplicate = { ...first, id: 'other/tenant/a01-2025' };
    assert.ok(validateCoverage({ units: [first, duplicate] })
      .some((error) => error.includes('duplicate unit (')));
  });

  it('CJK surfaces/boundaries get distinct slug-shaped ids', () => {
    const first = unitId('GET /用户', '租户', 'A01:2025');
    const second = unitId('GET /订单', '租户', 'A01:2025');
    assert.notEqual(first, second);
    assert.match(first, /^[a-z0-9][a-z0-9._/-]*$/);
    assert.equal(unitId('GET /invoices/:id', 'tenant', 'A01:2025'),
      'get-invoices-id/tenant/a01-2025');
  });
});
