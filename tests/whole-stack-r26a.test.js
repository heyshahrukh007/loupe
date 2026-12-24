'use strict';

// Round 26 Group A regressions: secret-name confusable /
// zero-width folding and camel-suffix + credential-store
// names, placeholder trailing forms, revocation morphology,
// exclusion revocation sentence position, redaction
// confusable keywords and name/prefix variants, foldConfusables
// IPA/small-caps/Komi/Cherokee, role/team owners,
// not_inspected placeholder reasons, truncated docs redaction
// line, and the controls-registry definition-line citation.
// Each test fails pre-fix unless noted as control.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const { validateFindings, validOwner } = require('../scripts/findings');
const { isPlaceholderText, isSecretCitationPath, foldConfusables,
  QUALIFIER_NEGATIONS, REVOKED_QUALIFIERS, SECRET_NAME } =
  require('../scripts/lib');
const { hashTree, controlHash, scopeCovers, dispositionSuppresses } =
  require('../scripts/baseline');
const { sanitizeText, gateFindings, checkControls, validateControls } =
  require('../scripts/scanner-leads');
const { exclusionScope, exclusionSuppresses, isConfirmedText } =
  require('../scripts/security-model');
const { validateCoverage, summarizeCoverage } =
  require('../scripts/coverage-ledger');
const { validateStandards } = require('../scripts/standards');
const { suppressionOf, toSarif } = require('../scripts/findings-to-sarif');

const FUTURE = new Date(Date.now() + 365 * 864e5)
  .toISOString().slice(0, 10);
const VALUE = 'VALUE123secret';

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r26a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.mkdirSync(path.join(root, 'lib'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'a.js'),
    'export const a = 1;\n');
  fs.writeFileSync(path.join(root, 'lib', 'guard.js'),
    'export function requireOwner() { return true; }\n');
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
const doc = (findings, extra = {}) => ({ version: 1, findings, ...extra });
const accepted = (overrides = {}) => finding({
  outcome: 'accepted-risk', outcomeReason: 'owner accepts it',
  outcomeOwner: 'Alice Chen', outcomeExpiresAt: FUTURE,
  outcomeScope: 'src/a.js', ...overrides,
});

describe('M1 secret citation confusable/zero-width fold', () => {
  it('lookalike secret names hash secret:present:<mode>, never citable', () => {
    const root = tempRepo();
    const secretPaths = [
      'cred\u0435ntials.json', // Cyrillic e
      '.\u0435nv', // Cyrillic e in .env
      '\uff43\uff52\uff45\uff44\uff45\uff4e\uff54\uff49\uff41\uff4c\uff53.json',
      'cred\u200bentials.json', // zero-width joiner
      '.\uff45\uff4e\uff56', // fullwidth .env
      'config/cred\u0435ntials.json/prod',
    ];
    for (const secretPath of secretPaths) {
      assert.equal(isSecretCitationPath(secretPath), true, secretPath);
      write(root, secretPath, 'credential material\n');
      assert.throws(() => controlHash(root,
        { file: secretPath, lineStart: 1 }), /secret/, secretPath);
    }
    const files = hashTree(root);
    for (const secretPath of secretPaths) {
      assert.match(files[secretPath], /^secret:present:[0-7]{3,4}$/, secretPath);
    }
    // Controls: ordinary source hashes content, stays citable.
    for (const control of ['src/a.js', 'lib/guard.js',
      'src/secretary.js', 'src/token.py', 'src/monkey.js']) {
      assert.equal(isSecretCitationPath(control), false, control);
    }
    assert.match(files['src/a.js'], /^[0-9a-f]{64}:/);
  });
});

describe('M2 camel-suffix secret names and credential stores', () => {
  it('value/hash/data/id/cookie suffix files are secret-named', () => {
    for (const name of [
      'accessKeyId.json', 'tokenValue.txt', 'passwordHash.txt',
      'sessionCookie.txt', 'cookieValue.txt', 'authTokenValue.txt',
      'seedPhraseValue.txt', 'recoveryCodeValue.txt',
      'apiKeyValue.txt', 'privateKeyData.txt', 'accessKeyId',
      'tokenValue', 'passwordHash',
    ]) {
      assert.equal(isSecretCitationPath(name), true, name);
      assert.equal(SECRET_NAME.test(name), true, name);
    }
    // Controls: source files discussing the concept stay citable.
    for (const control of ['tokenValue.js', 'passwordHash.py',
      'src/secretary.js', 'keyboard.txt', 'config.json']) {
      assert.equal(isSecretCitationPath(control), false, control);
    }
  });

  it('space, ADS, and store names are secret-named', () => {
    const root = tempRepo();
    const secretPaths = [
      '.env ', ' .env', 'credentials.json ', ' credentials.json',
      '.env:stream', 'credentials.json:stream',
      'prod.tfstate', 'state.tfstate.backup', 'pgpass',
      'my.pgpass', 'authinfo', '_netrc', '.my.cnf', '.curlrc',
      '.wgetrc', '.s3cfg', 'admin.kubeconfig', '.auth.json',
      'gshadow', 'etc/gshadow', '.pg_service.conf', 'wg0.conf',
      'wireguard.conf', '.terraformrc',
    ];
    for (const secretPath of secretPaths) {
      assert.equal(isSecretCitationPath(secretPath), true, secretPath);
    }
    for (const secretPath of ['prod.tfstate', 'pgpass', 'gshadow',
      'wg0.conf', 'admin.kubeconfig']) {
      write(root, secretPath, 'credential material\n');
    }
    const files = hashTree(root);
    for (const secretPath of ['prod.tfstate', 'pgpass', 'gshadow',
      'wg0.conf', 'admin.kubeconfig']) {
      assert.match(files[secretPath], /^secret:present:[0-7]{3,4}$/, secretPath);
    }
    for (const control of ['src/a.js', 'wireguard.js', 'state.json',
      'curlrc.js']) {
      assert.equal(isSecretCitationPath(control), false, control);
    }
  });
});

describe('M3 placeholder trailing forms', () => {
  const forms = [
    'review pending', 'approval pending', 'evidence pending',
    'decision pending', 'status pending', 'signoff pending',
    'still pending', 'still undecided', 'still unknown',
    'not verified', 'not confirmed', 'not decided',
    'unverified', 'unconfirmed', 'postponed', 'needs review',
    'waiting for review', 'await review', 'in review',
    'being reviewed', 'on hold', 'no evidence', 'example text',
    'xxxx', 'evidence: review pending',
  ];
  it('trailing forms are placeholder text, controls are not', () => {
    for (const text of forms) {
      assert.equal(isPlaceholderText(text), true, text);
      assert.equal(isPlaceholderText(text, { terseReason: true }),
        true, text);
    }
    for (const text of ['owner accepts the residual risk',
      'reviewed and verified', 'input not checked before the query',
      'no such surface in this service',
      'example input reaches the sink without an owner check']) {
      assert.equal(isPlaceholderText(text), false, text);
    }
  });

  it('disposition, coverage, and CVSS reject trailing forms', () => {
    for (const reason of forms) {
      const entry = accepted({ outcomeReason: reason });
      assert.equal(dispositionSuppresses(entry), false, reason);
      assert.equal(suppressionOf(entry), undefined, reason);
      assert.ok(validateFindings(doc([entry])).length > 0, reason);
      assert.equal(gateFindings(doc([entry])).exitCode, 1, reason);
    }
    assert.equal(dispositionSuppresses(accepted()), true);
    assert.equal(gateFindings(doc([accepted()])).exitCode, 0);

    const unit = {
      id: 'get-x/tenant/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: ['src/a.js'],
      checks: [{ invariant: 'owner-only read',
        method: 'source trace', result: 'no_issue_found' }],
    };
    for (const reason of ['review pending', 'not verified',
      'on hold', 'xxxx']) {
      const coverage = { units: [{ ...unit, checks: [{
        invariant: 'owner-only read', method: 'source trace',
        result: 'no_issue_found', invariant: reason }] }] };
      assert.ok(validateCoverage(coverage).length > 0, reason);
      assert.equal(summarizeCoverage(doc([], { coverage })).partial,
        true, reason);
      const decided = { ...unit, status: 'not_applicable', reason };
      assert.ok(validateCoverage({ units: [decided] }).length > 0,
        reason);
    }
    assert.deepEqual(validateCoverage({ units: [unit] }), []);

    const cvss = (justification) => ({
      cwe: 'CWE-862', owaspTop10: 'A01:2025',
      cvss: { version: '4.0',
        vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/' +
          'VA:H/SC:N/SI:N/SA:N',
        baseScore: 8.0, justification },
    });
    for (const justification of ['review pending', 'not verified',
      'no evidence', 'example text']) {
      assert.ok(validateStandards(cvss(justification), 'f', 'HIGH')
        .length > 0, justification);
    }
    assert.deepEqual(validateStandards(
      cvss('network reachable, no auth on the route'), 'f', 'HIGH'),
      []);
  });
});

describe('M4 revocation morphology', () => {
  const words = ('revocation cancellation veto rescinding declining ' +
    'refusing annulling overturning terminating expiry expiration ' +
    'suspension deferral postponement rejection denial refusal ' +
    'withdrawal retraction invalidation obsolete deprecated stale ' +
    'outdated archived repealed abrogated nullified negated ' +
    'disavowed repudiated renounced recalled quashed overruled ' +
    'abandoned rescinds declines refuses vetoes annuls overturns ' +
    'terminates invalidates withdraws defers postpones lapses ' +
    'voids').split(' ');
  it('every form negates confirmation, scope, and exclusion', () => {
    const docs = fs.readFileSync(path.join(__dirname, '..',
      'docs', 'security-model.md'), 'utf8');
    for (const word of words) {
      assert.ok(QUALIFIER_NEGATIONS.has(word), word);
      assert.ok(REVOKED_QUALIFIERS.has(word), word);
      assert.ok(docs.includes(word + '/') ||
        docs.includes('/' + word), 'docs token list: ' + word);
      assert.equal(isConfirmedText('confirmed ' + word,
        '2026-12-24'), false, word);
      assert.equal(isConfirmedText('confirmed. ' + word,
        '2026-12-24'), false, word);
      assert.equal(scopeCovers('src/a.js covered, ' + word,
        'src/a.js'), false, word);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` — ' + word }).paths, [], word);
    }
    // Controls: plain coverage/confirmation still hold.
    assert.equal(isConfirmedText('Status: confirmed',
      '2026-12-24'), true);
    assert.equal(scopeCovers('src/a.js covered', 'src/a.js'), true);
    assert.deepEqual(exclusionScope(
      { text: '`src/a.js` covered' }).paths, ['src/a.js']);
  });
});

describe('M5 exclusion revocation sentence position', () => {
  const entry = (text) =>
    ({ text, owner: 'Alice Chen', reviewBy: FUTURE });
  const base = 'Scope: `src/a.js` category: authz. ' +
    'Owner: Alice Chen. Review by: ' + FUTURE +
    '. Status: confirmed';
  const suppresses = (text, file = 'src/a.js') =>
    exclusionSuppresses(entry(text),
      { file, category: 'authz' }, '2026-12-24');

  it('revocation sentence anywhere revokes the exclusion', () => {
    for (const text of [
      // Between scope and status.
      'Scope: `src/a.js` category: authz. ' +
        'This exclusion was revoked. Owner: Alice Chen. ' +
        'Review by: ' + FUTURE + '. Status: confirmed',
      'Scope: `src/a.js` category: authz. Revoked by owner. ' +
        'Status: confirmed. Owner: Alice Chen. Review by: ' +
        FUTURE,
      // Third sentence, after field sentences.
      base + '. Owner: Alice Chen. Revoked by the owner.',
      // Note: / owner revocation sentences.
      base + '. Note: this exclusion is revoked.',
      base + '. Note: revoked.',
      base + '. The owner revoked this exclusion.',
      base + '. Owner revoked it.',
      // Pending more than ten tokens from confirmed.
      base + ' one two three four five six seven eight nine ' +
        'ten eleven pending',
    ]) {
      assert.equal(suppresses(text), false, text);
      assert.equal(isConfirmedText(text, '2026-12-24'), false, text);
    }
    assert.equal(isConfirmedText(
      'pending one two three four five six seven eight nine ' +
      'ten eleven confirmed', '2026-12-24'), false);
  });

  it('covered, and excluded scopes nothing; controls hold', () => {
    assert.deepEqual(exclusionScope(
      { text: '`src/a.js` covered, and excluded' }).paths, []);
    assert.equal(scopeCovers('src/a.js covered, and excluded',
      'src/a.js'), false);
    assert.equal(suppresses(
      'Scope: `src/a.js` covered, and excluded category: authz. ' +
      'Owner: Alice Chen. Review by: ' + FUTURE +
      '. Status: confirmed'), false);
    // Controls: plain confirmed suppresses; forward-binding
    // still governs the next mention only.
    assert.equal(suppresses(base), true);
    assert.equal(isConfirmedText('Status: confirmed',
      '2026-12-24'), true);
    assert.equal(isConfirmedText('confirmed. Owner: May Chen',
      '2026-12-24'), true);
    assert.equal(isConfirmedText('confirmed. Next review: June',
      '2026-12-24'), true);
    const forward = 'Scope: `src/b.js` only, explicitly not ' +
      '`src/a.js` category: authz. Owner: Alice Chen. ' +
      'Review by: ' + FUTURE + '. Status: confirmed';
    assert.equal(suppresses(forward, 'src/b.js'), true);
    assert.equal(suppresses(forward, 'src/a.js'), false);
    assert.deepEqual(exclusionScope({ text:
      '`src/b.js` only, explicitly not `src/a.js`' }).paths,
      ['src/b.js']);
  });
});

describe('M6 redaction confusable/zero-width keywords', () => {
  it('lookalike keywords redact; zero-width never space-breaks', () => {
    for (const input of [
      'passw\u043erd=' + VALUE,
      't\u043eken=' + VALUE,
      's\u0435cret=' + VALUE,
      '\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44=' + VALUE,
      'pass\u200bword=' + VALUE,
      'passw\u043erd is ' + VALUE,
      't\u043eken ' + VALUE,
      'pass\u200bword ' + VALUE,
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      assert.ok(out.includes('[redacted]'), input + ' -> ' + out);
    }
    // Controls: ordinary Unicode prose survives.
    assert.equal(sanitizeText('café guard checks owner'),
      'café guard checks owner');
    assert.equal(sanitizeText('Basic auth required'),
      'Basic auth required');
    assert.equal(sanitizeText('cookie policy page'),
      'cookie policy page');
  });

  it('SARIF export redacts confusable keyword values end to end', () => {
    const sarif = toSarif(doc([finding({
      title: 'leak passw\u043erd=' + VALUE,
      attackPath: 'GET /x t\u043eken=' + VALUE,
    })]), '1.1.0');
    assert.ok(!JSON.stringify(sarif).includes(VALUE));
    // Control: a plain finding still exports.
    const plain = toSarif(doc([finding()]), '1.1.0');
    assert.equal(plain.runs[0].results.length, 1);
  });
});

describe('M7 redaction variants', () => {
  it('code/phrase Value names redact bare, is, and assigned', () => {
    for (const name of ['authCodeValue', 'recoveryCodeValue',
      'verificationCodeValue', 'otpValue', 'seedPhraseValue',
      'recoveryPhraseValue']) {
      for (const input of [name + '=' + VALUE, name + ' ' + VALUE,
        name + ' is ' + VALUE]) {
        const out = sanitizeText(input);
        assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      }
    }
  });

  it('bare phrase names redact the whole phrase', () => {
    for (const name of ['seedPhrase', 'recoveryPhrase',
      'mnemonicPhrase', 'seed-phrase', 'seed_phrase']) {
      for (const input of [name + ' alpha bravo charlie',
        name + ': alpha bravo charlie',
        name + ' is alpha bravo charlie',
        name + '=alpha bravo charlie']) {
        const out = sanitizeText(input);
        assert.ok(!out.includes('bravo'), input + ' -> ' + out);
        assert.ok(!out.includes('charlie'), input + ' -> ' + out);
      }
    }
  });

  it('every backup/recovery code value redacts', () => {
    for (const input of [
      'backup codes: 111111 222222 333333',
      'recovery codes 111111, 222222, 333333',
      'backup codes are 111111 222222',
      'recovery code is 111111',
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes('111111'), input + ' -> ' + out);
      assert.ok(!out.includes('222222'), input + ' -> ' + out);
      assert.ok(!out.includes('333333'), input + ' -> ' + out);
    }
  });

  it('bare cookie/otp/pin/key/wallet/session-id values redact', () => {
    for (const name of ['cookie', 'otp', 'pin', 'ssh key',
      'deploy key', 'license key', 'api key', 'wallet',
      'session id']) {
      for (const input of [name + ' ' + VALUE,
        name + ' is ' + VALUE, name + ': ' + VALUE]) {
        const out = sanitizeText(input);
        assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      }
    }
    assert.ok(!sanitizeText('pin is 123456').includes('123456'));
    assert.ok(!sanitizeText('pin 123456').includes('123456'));
    assert.ok(!sanitizeText('cvv 123').includes('123'));
    assert.ok(!sanitizeText('cvv is 123').includes('123'));
    // Controls: prose after the same names stays readable.
    for (const prose of ['cookie policy page',
      'api key rotation policy', 'session id handling reviewed',
      'ssh key authentication required', 'license key required',
      'wallet address book', 'pin policy page',
      'otp verification flow']) {
      assert.equal(sanitizeText(prose), prose, prose);
    }
  });

  it('lowercase PEM, PGP MESSAGE, prefixes, and AGE keys redact', () => {
    for (const input of [
      '-----begin rsa private key----- ' + VALUE +
        ' -----end rsa private key-----',
      '-----BEGIN PGP MESSAGE----- ' + VALUE +
        ' -----END PGP MESSAGE-----',
      '-----begin pgp message----- ' + VALUE +
        ' -----end pgp message-----',
      'AGE-SECRET-KEY-1' + VALUE.toUpperCase() + 'ABCDEF',
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.toLowerCase().includes(VALUE.toLowerCase()),
        input + ' -> ' + out);
      assert.ok(out.includes('[redacted'), input + ' -> ' + out);
    }
    for (const prefix of ['ya29.', 'gsk_', 'r8_', 'lin_api_',
      'ntn_', 'rnd_', 'NRAK-', 'glsa_', 'sntrys_', 'pcsk_',
      'lsv2_pt_', 'sk-or-v1-', 'pplx-', 'sb_secret_', 'cfut_']) {
      const out = sanitizeText('leak ' + prefix + VALUE + 'abcdef end');
      assert.ok(!out.includes(VALUE), prefix + ' -> ' + out);
      assert.ok(out.includes('[redacted-token]'),
        prefix + ' -> ' + out);
    }
    // Control: ordinary words with similar shapes stay.
    assert.equal(sanitizeText('render rnd notes reviewed'),
      'render rnd notes reviewed');
  });
});

describe('S1 foldConfusables IPA/small-caps/Komi/Cherokee', () => {
  it('lookalikes fold to the word they read as', () => {
    assert.equal(foldConfusables('p\u025bnding'), 'pending');
    assert.equal(foldConfusables('pend\u0131ng'), 'pending');
    assert.equal(foldConfusables('pendin\u0261'), 'pending');
    assert.equal(foldConfusables(
      '\u1d18\u1d07\u0274\u1d05\u026a\u0274\u0262'), 'pending');
    assert.equal(foldConfusables('pen\u0501ing'), 'pending');
    assert.equal(foldConfusables('\u13e2\u13acnding')
      .toLowerCase(), 'pending');
    assert.equal(foldConfusables('\u13a2\u13f4\u13a0'), 'TBD');
    assert.equal(foldConfusables('\u1d1b\u0299\u1d05'), 'tbd');
    for (const word of ['p\u025bnding', 'pend\u0131ng',
      'pendin\u0261', 'pen\u0501ing',
      '\u1d18\u1d07\u0274\u1d05\u026a\u0274\u0262',
      '\u13e2\u13acnding']) {
      assert.equal(isConfirmedText('confirmed ' + word,
        '2026-12-24'), false, word);
    }
    assert.equal(validOwner('\u1d1b\u0299\u1d05'), false);
    assert.equal(validOwner('\u13a2\u13f4\u13a0'), false);
    assert.equal(scopeCovers('src/a.js \u025bxcluded', 'src/a.js'),
      false);
    // Controls: real Unicode names stay owners.
    assert.equal(validOwner('José García'), true);
    assert.equal(validOwner('田中太郎'), true);
    assert.equal(validOwner('Alice Chen'), true);
  });
});

describe('S2 role/team owners reject', () => {
  it('roles, rotations, and transitions are no owner', () => {
    for (const owner of [
      'Security team', 'AppSec team', 'On-call rotation',
      'Oncall', 'On-call', 'Duty officer', 'Engineering',
      'Management', 'Stakeholders', 'Team', 'Committee',
      'platform team', 'Alice acting', 'Alice sabbatical',
      'Alice on sabbatical', 'Alice notice period',
      'Alice handover', 'Alice unverified',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    for (const owner of ['Alice Chen', 'May Chen',
      'José García', '田中太郎']) {
      assert.equal(validOwner(owner), true, owner);
    }
  });
});

describe('S3 not_inspected reason placeholder-checked', () => {
  it('placeholder reason invalid; real reason partial only', () => {
    const unit = {
      id: 'get-x/tenant/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: ['src/a.js'],
      checks: [{ invariant: 'owner-only read',
        method: 'source trace', result: 'no_issue_found' }],
    };
    for (const reason of ['awaiting review', 'review pending',
      'tbd', 'not verified', 'on hold']) {
      const coverage = { units: [unit],
        not_inspected: [{ scope: 'GET /y', reason }] };
      assert.ok(validateCoverage(coverage).length > 0, reason);
      assert.equal(summarizeCoverage(doc([], { coverage })).partial,
        true, reason);
    }
    const real = { units: [unit], not_inspected: [{
      scope: 'GET /y', reason: 'scanner unavailable in CI' }] };
    assert.deepEqual(validateCoverage(real), []);
    const summary = summarizeCoverage(doc([], { coverage: real }));
    assert.equal(summary.partial, true);
    assert.ok(summary.reasons.includes('not_inspected'));
    assert.ok(!summary.reasons.includes('invalid_coverage_ledger'));
  });
});

describe('S4 docs redaction line not truncated', () => {
  it('wrapped code spans are joined in the redaction lists', () => {
    const docs = fs.readFileSync(path.join(__dirname, '..',
      'docs', 'scanner-leads-fp-loop.md'), 'utf8');
    assert.ok(docs.includes('`client_secret <v>`'));
    assert.ok(docs.includes('`credentials <v>`'));
    assert.ok(docs.includes('`key is <v>`'));
    assert.ok(!docs.includes('`client_secret\n<v>`'));
    assert.ok(!docs.includes('`credentials\n<v>`'));
  });
});

describe('Ponytail S1 controls registry definition line', () => {
  it('sanitizeText citation is the exact definition line', () => {
    const root = path.join(__dirname, '..');
    const registry = JSON.parse(fs.readFileSync(
      path.join(root, '.loupe', 'controls.json'), 'utf8'));
    assert.deepEqual(validateControls(registry), []);
    assert.deepEqual(checkControls(root, registry), []);
    const entry = registry.controls.find(
      (control) => control.name === 'sanitizeText');
    assert.ok(entry, 'sanitizeText control registered');
    const lines = fs.readFileSync(
      path.join(root, entry.file), 'utf8').split('\n');
    assert.match(lines[entry.lineStart - 1],
      /^function sanitizeText\(/);
  });

  it('comment-only citation is stale; definition passes', () => {
    const root = tempRepo();
    write(root, 'src/comment.js', [
      '// requireOwner runs on every route',
      'export const unrelated = 1;',
      '',
    ].join('\n'));
    const stale = checkControls(root, { controls: [{
      id: 'require-owner', name: 'requireOwner',
      kind: 'authz-guard', file: 'src/comment.js', lineStart: 1,
      scope: 'records',
    }] });
    assert.equal(stale.length, 1);
    assert.match(stale[0].reason, /does not name/);
    assert.throws(() => controlHash(root,
      { file: 'src/comment.js', lineStart: 1,
        name: 'requireOwner' }), /does not name/);
    // Control: the real definition citation passes both.
    assert.deepEqual(checkControls(root, { controls: [{
      id: 'require-owner', name: 'requireOwner',
      kind: 'authz-guard', file: 'lib/guard.js', lineStart: 1,
      scope: 'records',
    }] }), []);
    assert.match(controlHash(root,
      { file: 'lib/guard.js', lineStart: 1,
        name: 'requireOwner' }), /^[0-9a-f]{64}$/);
  });
});
