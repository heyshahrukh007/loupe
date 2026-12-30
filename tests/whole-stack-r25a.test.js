'use strict';

// Round 25 Group A regressions: secret-definition unification
// (citation = baseline hash = control hash = security-model
// corpus, segment check, camelCase compounds), placeholder
// unification (qualifier-derived phrases, later/wip/unknown/
// tbd123, trace/waiver/condition/CVSS, coverage, accepted
// risk), revocation synonyms + Unicode confusable folding +
// clause/next-sentence full qualifier set, redaction shapes
// and names, FORWARD_NEGATIONS unification, whole-tree
// exclusion broad + unresolved/id-less exit 10, sanitizeText
// regex hoisting + confirmation phrase precompute, gate
// unchecked HIGH/MEDIUM, closure variants bound + regression
// test path. Each test fails pre-fix unless noted as control.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const { validateFindings, validOwner, fixVerificationGaps } =
  require('../scripts/findings');
const { isPlaceholderText, isSecretCitationPath,
  QUALIFIER_NEGATIONS, FORWARD_NEGATIONS, PLACEHOLDER_PHRASES,
  QUALIFIER_PHRASES } = require('../scripts/lib');
const { hashTree, controlHash, createBaseline, compareBaseline,
  scopeCovers, dispositionSuppresses } = require('../scripts/baseline');
const { sanitizeText, gateFindings } =
  require('../scripts/scanner-leads');
const { checkSecurityModel, exclusionScope, exclusionSuppresses,
  isConfirmedText } = require('../scripts/security-model');
const { validateCoverage, summarizeCoverage } =
  require('../scripts/coverage-ledger');
const { validateStandards } = require('../scripts/standards');
const { suppressionOf } = require('../scripts/findings-to-sarif');

const FUTURE = new Date(Date.now() + 365 * 864e5)
  .toISOString().slice(0, 10);
const SECRET_PATHS = [
  '.pgpass', '.authinfo', 'client.ovpn', 'recovery-codes.txt',
  'backup-codes.txt', 'passphrase.txt', 'login.keyring',
  'keystore.json', 'keystore', 'logins.json',
  '.password-store/entry.gpg', '.config/gh/hosts.yml',
  'config/.env/prod', 'a/id_rsa/b', 'a/secret/b',
  'seedPhrase.txt', 'recoveryPhrase.txt', 'passphrase',
  'sshKey.txt', 'deployKey.txt', 'keyPair.json',
  'sessionId.txt', 'cookieJar.txt',
];

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r25a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.mkdirSync(path.join(root, 'lib'), { recursive: true });
  fs.mkdirSync(path.join(root, 'tests'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'a.js'),
    'export const a = 1;\n');
  fs.writeFileSync(path.join(root, 'lib', 'guard.js'),
    'export function requireOwner() { return true; }\n');
  fs.writeFileSync(path.join(root, 'tests', 'a.test.js'),
    '// regression pin\n');
  return root;
}
function write(root, relative, content = 'x\n') {
  const absolute = path.join(root, relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content);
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
const accepted = (overrides = {}) => finding({
  outcome: 'accepted-risk', outcomeReason: 'owner accepts it',
  outcomeOwner: 'Alice Chen', outcomeExpiresAt: FUTURE,
  outcomeScope: 'src/a.js', ...overrides,
});

describe('M1 secret definitions unify', () => {
  it('citation-secret implies secret:present:<mode> hash, never content', () => {
    const root = tempRepo();
    for (const secretPath of SECRET_PATHS) {
      assert.equal(isSecretCitationPath(secretPath), true, secretPath);
      write(root, secretPath, 'credential material\n');
    }
    const files = hashTree(root);
    for (const secretPath of SECRET_PATHS) {
      assert.match(files[secretPath], /^secret:present:[0-7]{3,4}$/, secretPath);
    }
    // Controls: ordinary source hashes content, stays citable.
    for (const control of ['src/a.js', 'lib/guard.js',
      'src/secretary.js', 'src/otp.js', 'src/vault.ts',
      'src/monkey.js', 'src/token.py', 'src/auth-token.js',
      'src/credential-store.js']) {
      assert.equal(isSecretCitationPath(control), false, control);
    }
    assert.match(files['src/a.js'], /^[0-9a-f]{64}:/);
  });

  it('controlHash refuses secret controls, hashes real ones', () => {
    const root = tempRepo();
    for (const secretPath of SECRET_PATHS) {
      write(root, secretPath, 'credential material\n');
      assert.throws(() => controlHash(root,
        { file: secretPath, lineStart: 1 }), /secret/, secretPath);
    }
    assert.match(controlHash(root,
      { file: 'lib/guard.js', lineStart: 1 }), /^[0-9a-f]{64}$/);
  });

  it('security-model corpus never reads citation-secret files', () => {
    const root = tempRepo();
    write(root, '.pgpass', 'secretOnlySymbolXYZ\n');
    write(root, 'a/id_rsa/b', 'secretOnlySymbolXYZ\n');
    fs.writeFileSync(path.join(root, 'SECURITY_MODEL.md'), [
      '# Model', '## Invariants',
      '- **INV-1** Owner only. Enforced by `src/a.js` ' +
        '(`secretOnlySymbolXYZ`).',
      '',
    ].join('\n'));
    const report = checkSecurityModel(root, { today: '2026-12-24' });
    assert.ok(report.problems.some(
      (problem) => problem.kind === 'stale-symbol'),
      'symbol only in secret files is stale, corpus skipped them');
    // Control: the same symbol in real source resolves.
    fs.writeFileSync(path.join(root, 'src', 'a.js'),
      'function secretOnlySymbolXYZ() {}\n');
    const control = checkSecurityModel(root, { today: '2026-12-24' });
    assert.ok(!control.problems.some(
      (problem) => problem.kind === 'stale-symbol'));
  });
});

describe('M2 placeholder unify', () => {
  it('phrases derive from qualifier phrases; deferrals reject', () => {
    for (const phrase of ['under review', 'awaiting review',
      'awaiting signoff']) {
      assert.ok(QUALIFIER_PHRASES.some(
        (entry) => entry.join(' ') === phrase), phrase);
      assert.ok(PLACEHOLDER_PHRASES.some(
        (entry) => entry.join(' ') === phrase), phrase);
      assert.equal(isPlaceholderText(phrase), true, phrase);
      assert.equal(
        isPlaceholderText(phrase, { terseReason: true }), true, phrase);
    }
    for (const text of ['later', 'evidence later', 'wip - later',
      'unknown - check', 'tbd123', 'evidence awaiting review']) {
      assert.equal(isPlaceholderText(text), true, text);
    }
    // Terse decided-away "later" stays documented-valid there.
    assert.equal(
      isPlaceholderText('later', { terseReason: true }), false);
    for (const text of ['owner accepts the residual risk',
      'reviewed trace in src/a.js',
      'input not checked before the query',
      'no such surface in this service']) {
      assert.equal(isPlaceholderText(text), false, text);
    }
  });

  it('trace, pocWaiver, condition, CVSS placeholders invalid', () => {
    const medium = (overrides) => finding({
      severity: 'MEDIUM', pocWaiver: undefined,
      trace: { source: 'req.params.id', sink: 'db query',
        precondition: 'authenticated user' },
      ...overrides,
    });
    assert.deepEqual(validateFindings(doc([medium({})])), []);
    for (const field of ['source', 'sink', 'precondition']) {
      for (const value of ['awaiting review', 'later', 'tbd123']) {
        const bad = medium({ trace: {
          source: 'req.params.id', sink: 'db query',
          precondition: 'authenticated user', [field]: value } });
        assert.ok(validateFindings(doc([bad])).length > 0,
          field + ' ' + value);
      }
    }
    for (const reason of ['awaiting review', 'later',
      'unknown - check']) {
      assert.ok(validateFindings(doc([finding({
        pocWaiver: { reason } })])).length > 0, reason);
    }
    assert.deepEqual(validateFindings(doc([finding({})])), []);
    for (const condition of ['awaiting review', 'later', 'tbd123']) {
      assert.ok(validateFindings(doc([finding({
        verdict: 'conditional', condition })])).length > 0, condition);
    }
    assert.deepEqual(validateFindings(doc([finding({
      verdict: 'conditional',
      condition: 'when the tenant header is absent' })])), []);
    const cvss = (justification) => ({
      cwe: 'CWE-862', owaspTop10: 'A01:2025',
      cvss: { version: '4.0',
        vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/' +
          'VA:H/SC:N/SI:N/SA:N',
        baseScore: 8.0, justification },
    });
    for (const justification of ['awaiting review now',
      'evidence later please', 'tbd123 tbd123']) {
      assert.ok(validateStandards(cvss(justification), 'f', 'HIGH')
        .length > 0, justification);
    }
    assert.deepEqual(validateStandards(
      cvss('network reachable, no auth on the route'), 'f', 'HIGH'),
      []);
  });

  it('coverage awaiting-review evidence/reason is partial', () => {
    const unit = {
      id: 'get-x/tenant/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: ['src/a.js'],
      checks: [{ invariant: 'owner-only read',
        method: 'source trace', result: 'no_issue_found' }],
    };
    for (const field of ['invariant', 'method']) {
      const coverage = { units: [{ ...unit, checks: [{
        invariant: 'owner-only read', method: 'source trace',
        result: 'no_issue_found', [field]: 'awaiting review' }] }] };
      assert.ok(validateCoverage(coverage).length > 0, field);
      assert.equal(
        summarizeCoverage(doc([], { coverage })).partial, true, field);
    }
    const decided = { ...unit, status: 'not_applicable',
      reason: 'awaiting review' };
    assert.ok(validateCoverage({ units: [decided] }).length > 0);
    const summary = summarizeCoverage(doc([], { coverage: {
      units: [unit, { ...decided, id: 'get-y/tenant/a01-2025',
        surface: 'GET /y' }] } }));
    assert.equal(summary.partial, true);
    assert.ok(summary.reasons
      .includes('placeholder_decided_away_reason'));
    assert.deepEqual(validateCoverage({ units: [unit] }), []);
    // PR #19 r2: complete only with verified reviewed_paths.
    assert.equal(summarizeCoverage(doc([], {
      coverage: { units: [unit] } })).partial, true);
    assert.equal(summarizeCoverage(doc([], {
      coverage: { units: [unit] } }),
      { pathsVerified: true }).partial, false);
  });

  it('accepted-risk awaiting review/later never suppresses', () => {
    for (const reason of ['awaiting review', 'later',
      'under review', 'awaiting signoff']) {
      const entry = accepted({ outcomeReason: reason });
      assert.equal(dispositionSuppresses(entry), false, reason);
      assert.equal(suppressionOf(entry), undefined, reason);
      assert.ok(validateFindings(doc([entry])).length > 0, reason);
      assert.equal(gateFindings(doc([entry])).exitCode, 1, reason);
    }
    assert.equal(dispositionSuppresses(accepted()), true);
    assert.ok(suppressionOf(accepted()));
    assert.equal(gateFindings(doc([accepted()])).exitCode, 0);
  });
});

describe('M3 revocation synonyms and confusable folding', () => {
  const synonyms = ['rescinded', 'declined', 'refused', 'vetoed',
    'annulled', 'overturned', 'terminated', 'undecided',
    'undetermined', 'inconclusive'];
  it('synonyms negate confirmation, scope, and exclusion', () => {
    for (const word of [...synonyms, 'await', 'awaits']) {
      assert.ok(QUALIFIER_NEGATIONS.has(word), word);
      assert.equal(isConfirmedText(
        'confirmed ' + word, '2026-12-24'), false, word);
    }
    for (const word of synonyms) {
      assert.equal(scopeCovers(
        'src/a.js covered, ' + word, 'src/a.js'), false, word);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` — ' + word }).paths, [], word);
      assert.equal(isConfirmedText(
        'confirmed. ' + word, '2026-12-24'), false, word);
    }
    assert.equal(isConfirmedText('Status: confirmed',
      '2026-12-24'), true);
    assert.equal(scopeCovers('src/a.js covered', 'src/a.js'), true);
  });

  it('clause and next-sentence use the full qualifier set', () => {
    for (const word of ['invalidated', 'forbidden', 'removed',
      'deferred', 'barred', 'disallowed', 'deleted', 'dropped',
      'ignored', 'bypassed', 'blocked', 'postponed',
      'incomplete']) {
      assert.equal(scopeCovers(
        'src/a.js covered, ' + word, 'src/a.js'), false, word);
      assert.equal(scopeCovers(
        'src/a.js covered and ' + word, 'src/a.js'), false, word);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` — ' + word }).paths, [], word);
      assert.equal(isConfirmedText(
        'confirmed. ' + word + '.', '2026-12-24'), false, word);
    }
    // Controls: plain coverage/confirmation and field sentences.
    assert.equal(scopeCovers(
      'src/a.js covered and reviewed', 'src/a.js'), true);
    assert.equal(scopeCovers(
      'src/a.js covered, src/b.js excluded', 'src/a.js'), true);
    assert.equal(isConfirmedText(
      'confirmed. Owner: May Chen', '2026-12-24'), true);
    assert.equal(isConfirmedText(
      'confirmed. Next review: June', '2026-12-24'), true);
    // Forward-binding control preserved both sides.
    assert.equal(scopeCovers(
      'src/ excluding src/a.js', 'src/a.js'), false);
    assert.equal(scopeCovers(
      'src/b.js only, explicitly not src/a.js', 'src/b.js'), true);
    assert.deepEqual(exclusionScope({ text:
      '`src/b.js` only, explicitly not `src/a.js`' }).paths,
      ['src/b.js']);
  });

  it('confusables fold in confirmation, scope, and owner', () => {
    // Cyrillic e/o, Greek o, fullwidth, accented spellings.
    assert.equal(isConfirmedText(
      'confirmed pеnding', '2026-12-24'), false);
    assert.equal(isConfirmedText(
      'cоnfirmed pending', '2026-12-24'), false);
    assert.equal(isConfirmedText(
      'Status: ｃｏｎｆｉｒｍｅｄ', '2026-12-24'), true);
    assert.equal(isConfirmedText(
      'confirmed pénding', '2026-12-24'), false);
    assert.equal(scopeCovers('src/a.js еxcluded', 'src/a.js'),
      false);
    assert.deepEqual(exclusionScope(
      { text: '`src/a.js` еxcluded' }).paths, []);
    assert.equal(validOwner('tвd'), false);
    assert.equal(validOwner('ｔｂｄ'), false);
    assert.equal(validOwner('Alice pеnding'), false);
    // Controls: real Unicode names stay owners.
    assert.equal(validOwner('José García'), true);
    assert.equal(validOwner('田中太郎'), true);
    assert.equal(validOwner('Alice Chen'), true);
  });
});

describe('M4 redaction shapes and names', () => {
  it('PGP block, phrases, codes, answers, token prefixes go', () => {
    const cases = [
      ['-----BEGIN PGP PRIVATE KEY BLOCK----- VALUE123 ' +
        '-----END PGP PRIVATE KEY BLOCK-----', 'VALUE123'],
      ['mnemonic is alpha bravo charlie delta', 'bravo'],
      ['seed phrase: alpha bravo charlie', 'bravo'],
      ['recovery phrase alpha bravo charlie', 'bravo'],
      ['recovery code is 123456', '123456'],
      ['backup codes: 111111 222222', '222222'],
      ['auth code 998877', '998877'],
      ['verification code is 445566', '445566'],
      ['otp code 123456', '123456'],
      ['totp code: 123456', '123456'],
      ['2fa code 123456', '123456'],
      ['secret answer is fluffy123', 'fluffy123'],
      ['GOCSPX-VALUE123456789', 'VALUE123456789'],
      ['xai-VALUE123456789012345', 'VALUE123456789012345'],
      ['sbp_VALUE123456789', 'VALUE123456789'],
      ['cfat_VALUE123456789', 'VALUE123456789'],
    ];
    for (const [input, secret] of cases) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(secret), input + ' -> ' + out);
      assert.ok(out.includes('[redacted'), input + ' -> ' + out);
    }
  });

  it('cookie/totp/mnemonic/camelCase key names redact values', () => {
    for (const name of ['cookie', 'totp', 'mnemonic',
      'seedPhrase', 'sshKey', 'deployKey', 'licenseKey',
      'wallet', 'recoveryCode', 'backupCode', 'authCode',
      'verificationCode']) {
      const out = sanitizeText(name + '=VALUE123secret');
      assert.ok(!out.includes('VALUE123secret'), name + ' -> ' + out);
    }
    // Controls: prose stays readable.
    assert.equal(sanitizeText('Basic auth required'),
      'Basic auth required');
    assert.equal(sanitizeText('cookie policy page'),
      'cookie policy page');
  });
});

describe('S1 forward negations, broad tree, exit 10', () => {
  it('but and outside bind forward in both consumers', () => {
    assert.ok(FORWARD_NEGATIONS.has('but'));
    assert.ok(FORWARD_NEGATIONS.has('outside'));
    assert.equal(scopeCovers(
      'src/b.js but src/a.js excluded', 'src/b.js'), true);
    assert.equal(scopeCovers(
      'src/b.js only, outside src/a.js', 'src/b.js'), true);
    assert.equal(scopeCovers(
      'src/b.js only, outside src/a.js', 'src/a.js'), false);
    assert.deepEqual(exclusionScope({ text:
      '`src/b.js` but `src/a.js` excluded' }).paths, ['src/b.js']);
    assert.deepEqual(exclusionScope({ text:
      '`src/b.js` only, outside `src/a.js`' }).paths, ['src/b.js']);
  });

  it('whole-tree exclusion is broad and suppresses nothing', () => {
    for (const scope of ['`src/`', '`src/**`', '`lib/**`']) {
      const entry = {
        text: 'Scope: ' + scope + ' category: authz. ' +
          'Owner: Alice Chen. Review by: ' + FUTURE +
          '. Status: confirmed',
        owner: 'Alice Chen', reviewBy: FUTURE,
      };
      assert.equal(exclusionScope(entry).broad, true, scope);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'authz' }, '2026-12-24'),
        false, scope);
    }
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'SECURITY_MODEL.md'), [
      '# Model', '## Invariants',
      '- **INV-1** Owner only. Enforced by `src/a.js`.',
      '## Exclusions',
      '- **EXC-1** Scope: `src/` category: authz. ' +
        'Owner: Alice Chen. Review by: ' + FUTURE +
        '. Status: confirmed',
      '',
    ].join('\n'));
    const report = checkSecurityModel(root, { today: '2026-12-24' });
    assert.ok(report.warnings.some(
      (warning) => warning.kind === 'broad-exclusion'));
    assert.equal(report.unresolvedExclusions.length, 1);
    assert.equal(report.exitCode, 10);
    // Control: a named-file exclusion resolves and checks clean.
    const narrow = {
      text: 'Scope: `src/a.js` category: authz. ' +
        'Owner: Alice Chen. Review by: ' + FUTURE +
        '. Status: confirmed',
      owner: 'Alice Chen', reviewBy: FUTURE,
    };
    assert.equal(exclusionScope(narrow).broad, false);
    assert.equal(exclusionSuppresses(narrow,
      { file: 'src/a.js', category: 'authz' }, '2026-12-24'), true);
  });

  it('unresolved exclusion / id-less invariant exit 10', () => {
    const unresolved = tempRepo();
    fs.writeFileSync(path.join(unresolved, 'SECURITY_MODEL.md'), [
      '# Model', '## Invariants',
      '- **INV-1** Owner only. Enforced by `src/a.js`.',
      '## Exclusions',
      '- **EXC-1** Scope: `src/a.js`. Owner: Alice Chen. ' +
        'Review by: ' + FUTURE + '. Status: unresolved',
      '',
    ].join('\n'));
    assert.equal(checkSecurityModel(unresolved,
      { today: '2026-12-24' }).exitCode, 10);
    const idless = tempRepo();
    fs.writeFileSync(path.join(idless, 'SECURITY_MODEL.md'), [
      '# Model', '## Invariants',
      '- Owner only. Enforced by `src/a.js`.',
      '',
    ].join('\n'));
    const report = checkSecurityModel(idless,
      { today: '2026-12-24' });
    assert.ok(report.warnings.some(
      (warning) => warning.kind === 'invariant-without-id'));
    assert.equal(report.exitCode, 10);
    // Control: resolved model exits 0.
    const clean = tempRepo();
    fs.writeFileSync(path.join(clean, 'SECURITY_MODEL.md'), [
      '# Model', '## Invariants',
      '- **INV-1** Owner only. Enforced by `src/a.js`.',
      '## Exclusions',
      '- **EXC-1** Scope: `src/a.js` category: authz. ' +
        'Owner: Alice Chen. Review by: ' + FUTURE +
        '. Status: confirmed',
      '',
    ].join('\n'));
    assert.equal(checkSecurityModel(clean,
      { today: '2026-12-24' }).exitCode, 0);
  });
});

describe('S2 hoisted regexes and phrase precompute', () => {
  it('sanitizeText compiles no RegExp per call; 20k stay fast', () => {
    const source = fs.readFileSync(path.join(__dirname, '..',
      'scripts', 'scanner-leads.js'), 'utf8');
    const body = source.slice(source.indexOf('function sanitizeText'));
    assert.ok(!body.slice(0, body.indexOf('\n}\n'))
      .includes('new RegExp'),
      'KEYWORD regexes are module-scope, not per-call');
    assert.ok(source.includes('const KEYWORD_VALUE_RE'));
    const started = Date.now();
    for (let i = 0; i < 20000; i += 1) {
      sanitizeText('lead ' + i + ' token=VALUE123secret here');
    }
    assert.ok(Date.now() - started < 5000,
      '20k SARIF messages sanitize without recompiling');
  });

  it('confirmation phrase lookup is precomputed and correct', () => {
    const source = fs.readFileSync(path.join(__dirname, '..',
      'scripts', 'security-model.js'), 'utf8');
    assert.ok(source.includes('CONFIRMATION_PHRASE_SET'));
    for (const text of ['confirmed under review',
      'confirmed awaiting signoff', 'confirmed in progress',
      'confirmed subject to review']) {
      assert.equal(isConfirmedText(text, '2026-12-24'), false, text);
    }
    assert.equal(isConfirmedText('Status: confirmed',
      '2026-12-24'), true);
    const started = Date.now();
    const big = 'Status: confirmed. ' +
      'owner alice review june scope authz '.repeat(2000);
    assert.equal(isConfirmedText(big, '2026-12-24'), true);
    assert.ok(Date.now() - started < 5000);
  });
});

describe('S3 gate unchecked and closure bounds', () => {
  it('unchecked HIGH/MEDIUM is incomplete, never clean', () => {
    for (const entry of [
      { id: 'F-1', severity: 'HIGH', verdict: 'unchecked' },
      { id: 'F-1', severity: 'MEDIUM', verdict: 'unchecked' },
      { id: 'F-1', severity: 'HIGH' },
      { id: 'F-1', severity: 'MEDIUM' },
    ]) {
      const gate = gateFindings(doc([entry]));
      assert.equal(gate.exitCode, 10, JSON.stringify(entry));
      assert.equal(gate.incomplete, true);
      assert.deepEqual(gate.unchecked, ['F-1']);
    }
    // Controls: LOW unchecked and refuted stay clean.
    assert.equal(gateFindings(doc([
      { id: 'F-1', severity: 'LOW', verdict: 'unchecked' },
    ])).exitCode, 0);
    assert.equal(gateFindings(doc([
      { id: 'F-1', severity: 'HIGH', verdict: 'refuted' },
    ])).exitCode, 0);
  });

  it('closure enforces variants bound and regression test path', () => {
    const complete = {
      pocBefore: 'reproduced', pocAfter: 'blocked',
      marker: 'LOUPE-POC-F1', variantsTried: 2,
      siblingPathsChecked: true,
      regressionTest: { file: 'tests/a.test.js',
        failsOnPreFix: true },
    };
    assert.deepEqual(fixVerificationGaps(complete), []);
    assert.ok(fixVerificationGaps(
      { ...complete, variantsTried: 51 }).length > 0);
    assert.ok(fixVerificationGaps(
      { ...complete, variantsTried: 999 }).length > 0);
    for (const file of ['src/a.js', 'lib/guard.js', '.env',
      '.loupe/poc/x.js', 'config/.env/prod']) {
      assert.ok(fixVerificationGaps({ ...complete,
        regressionTest: { file, failsOnPreFix: true } })
        .length > 0, file);
    }
    // Baseline closure: over-bound / non-test records pend,
    // the complete record closes.
    const root = tempRepo();
    write(root, '.loupe/poc/f-1.js', 'console.log("LOUPE-POC-F1");\n');
    const baseline = createBaseline(root, doc([finding({
      pocWaiver: undefined,
      poc: { artifact: '.loupe/poc/f-1.js', bounded: true,
        usesLiveCredentials: false, usesRealData: false,
        marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
    })]));
    const closeWith = (fv) => compareBaseline(root, baseline,
      doc([], { fixVerifications: [{
        finding: baseline.findings[0].id, ...fv }] }));
    assert.equal(closeWith(complete).resolved.length, 1);
    for (const fv of [
      { ...complete, variantsTried: 51 },
      { ...complete, regressionTest: {
        file: 'src/a.js', failsOnPreFix: true } },
    ]) {
      const result = closeWith(fv);
      assert.equal(result.resolved.length, 0);
      assert.equal(result.closurePending.length, 1);
    }
  });
});
