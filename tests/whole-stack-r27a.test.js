'use strict';

// Round 27 Group A regressions: secret stem + any camel
// suffix and code-stem files, placeholder sibling templates
// with a long-evidence length bound, revocation morphology
// with predicate-position benign trailing clauses, exclusion
// revocation in path/category/field-mention sentences,
// redaction operators/bearer/code names/signed URLs/bare
// names/prefixes/encoded spellings, bare role owners with
// named affiliations valid, zero-width (incl. U+180E) fold
// stripping, control definition-line citation, and
// not_inspected scope placeholder/secret checks. Each test
// fails pre-fix unless noted as control.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const { validateFindings, validOwner } = require('../scripts/findings');
const { isPlaceholderText, isSecretCitationPath,
  QUALIFIER_NEGATIONS, REVOKED_QUALIFIERS, SECRET_NAME } =
  require('../scripts/lib');
const { hashTree, controlHash, scopeCovers,
  dispositionSuppresses } = require('../scripts/baseline');
const { sanitizeText, gateFindings, checkControls } =
  require('../scripts/scanner-leads');
const { exclusionScope, exclusionSuppresses, isConfirmedText } =
  require('../scripts/security-model');
const { validateCoverage, summarizeCoverage } =
  require('../scripts/coverage-ledger');
const { validateStandards } = require('../scripts/standards');
const { suppressionOf } = require('../scripts/findings-to-sarif');

const FUTURE = new Date(Date.now() + 365 * 864e5)
  .toISOString().slice(0, 10);
const VALUE = 'VALUE123secret';

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r27a-'));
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

describe('M1 secret stem + any camel suffix, code stems', () => {
  it('any capitalized suffix on a non-source ext is secret', () => {
    for (const name of [
      'tokenText.txt', 'tokenString.txt', 'tokenContent.txt',
      'tokenRaw.txt', 'tokenEncoded.txt', 'tokenBackup.txt',
      'tokenFile.txt', 'tokenStore.txt', 'tokenInfo.txt',
      'tokenEnv.txt', 'tokenConfig.txt', 'tokenBlob.txt',
      'passwordText.txt', 'passwordString', 'secretContent.txt',
      'apiKeyText.txt', 'apiKeyRaw.txt', 'credentialsBackup.txt',
      'authTokenText.txt', 'sessionCookieText.txt',
    ]) {
      assert.equal(isSecretCitationPath(name), true, name);
      assert.equal(SECRET_NAME.test(name), true, name);
    }
    // Controls: lowercase run-ons and source files stay citable.
    for (const control of ['secretary.txt', 'keyboard.txt',
      'monkey.txt', 'tokenizer.txt', 'tokenValue.js',
      'tokenText.js', 'src/secretary.js', 'config.json',
      'shopping.txt', 'pineapple.txt']) {
      assert.equal(isSecretCitationPath(control), false, control);
    }
  });

  it('code stems, ~ backups, U+180E, docker/gh stores', () => {
    const root = tempRepo();
    const secretPaths = [
      'authCodeValue.txt', 'verificationCode.txt',
      'securityCode.txt', 'accessCode.txt', 'loginCode.txt',
      'oneTimeCode.txt', 'otpCode.txt', 'otpValue.txt',
      'pinValue.txt', 'cvvValue.txt', 'jwt.txt', 'pin.txt',
      'cvv.txt', 'psk.txt', 'preSharedKey.txt', 'hmacKey.txt',
      '.env~', 'credentials~', 'id_rsa~', 'tokenValue.txt~',
      'cred\u180eentials.json', '.env\u180e',
      'docker/config.json', '.docker/config.json',
      'gh/hosts.yaml', '.config/gh/hosts.yaml',
      'gh/hosts.yml',
    ];
    for (const secretPath of secretPaths) {
      assert.equal(isSecretCitationPath(secretPath), true,
        secretPath);
    }
    for (const secretPath of ['docker/config.json',
      'gh/hosts.yaml', '.env~', 'jwt.txt']) {
      write(root, secretPath, 'credential material\n');
      assert.throws(() => controlHash(root,
        { file: secretPath, lineStart: 1 }), /secret/,
        secretPath);
    }
    const files = hashTree(root);
    for (const secretPath of ['docker/config.json',
      'gh/hosts.yaml', '.env~', 'jwt.txt']) {
      assert.match(files[secretPath], /^secret:present:[0-7]{3,4}$/,
        secretPath);
    }
    for (const control of ['config.json', 'docker/readme.md',
      'hosts.yaml', 'src/a.js', 'pin.js', 'jwt.js']) {
      assert.equal(isSecretCitationPath(control), false, control);
    }
  });
});

describe('M2 placeholder sibling templates', () => {
  const forms = [
    'approval awaited', 'decision awaited', 'review awaited',
    'evidence awaited', 'needs verification',
    'needs confirmation', 'needs approval', 'needs decision',
    'needs evidence', 'needs checking',
    'requires verification', 'requires confirmation',
    'requires approval', 'requires decision',
    'requires evidence', 'requires checking',
    'waiting for approval', 'waiting for decision',
    'waiting on review', 'await approval', 'await decision',
    'await confirmation', 'being verified', 'being checked',
    'being considered', 'under consideration',
    'under investigation', 'held for review',
    'no verification', 'no confirmation', 'no decision',
    'no proof', 'no reason', 'none provided', 'none given',
    'example reason', 'sample reason', 'dummy reason',
    'sample text', 'lorem ipsum', 'reason here',
    'evidence here', 'insert reason', 'add reason',
    'fill this in', 'evidence needed', 'proof needed',
    'incomplete evidence', 'insufficient evidence',
    'missing evidence', 'evidence incomplete',
    'evidence missing', 'will review', 'will verify',
    'will confirm', 'shall review', 'shall verify',
    'shall confirm', 'yet to review', 'yet to verify',
    'yet to confirm', 'yet to check', 'to review',
    'to verify', 'to confirm', 'to check', 'unresolved',
    'still unresolved', 'untested', 'not tested',
    'not inspected', 'not examined', 'not audited',
    'not assessed', 'not evaluated', 'not proven',
    'uninspected', 'unexamined', 'unaudited', 'unassessed',
    'unevaluated', 'unproven', 'open question', 'blank',
    'empty', 'awaited', 'evidence: approval awaited',
    'status: needs verification',
  ];
  it('sibling forms are placeholder; long evidence is not', () => {
    for (const text of forms) {
      assert.equal(isPlaceholderText(text), true, text);
      assert.equal(isPlaceholderText(text, { terseReason: true }),
        true, text);
    }
    // Ponytail S1 controls: long real evidence that merely
    // opens with a deferral-shaped phrase stays valid.
    for (const text of [
      'owner accepts the residual risk',
      'reviewed and verified',
      'input not checked before the query',
      'no such surface in this service',
      'example input reaches the sink without an owner check',
      'under review of the owner guard, traced the handler ' +
        'in src/a.js and confirmed the cross-tenant read is ' +
        'blocked before the record is returned to the caller',
      'to review the guard, traced the handler and confirmed ' +
        'the owner check runs before the record is returned ' +
        'to any caller of the route',
      'not checked before the query, the record id flows ' +
        'from the route parameter into the lookup without an ' +
        'owner predicate anywhere in the handler chain',
    ]) {
      assert.equal(isPlaceholderText(text), false, text);
    }
  });

  it('disposition, coverage, and CVSS reject sibling forms', () => {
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
    for (const reason of ['approval awaited', 'not tested',
      'missing evidence', 'lorem ipsum']) {
      const coverage = { units: [{ ...unit, checks: [{
        invariant: reason, method: 'source trace',
        result: 'no_issue_found' }] }] };
      assert.ok(validateCoverage(coverage).length > 0, reason);
      assert.equal(summarizeCoverage(doc([], { coverage })).partial,
        true, reason);
    }
    assert.deepEqual(validateCoverage({ units: [unit] }), []);

    const cvss = (justification) => ({
      cwe: 'CWE-862', owaspTop10: 'A01:2025',
      cvss: { version: '4.0',
        vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/' +
          'VA:H/SC:N/SI:N/SA:N',
        baseScore: 8.0, justification },
    });
    for (const justification of ['needs verification',
      'evidence needed', 'open question']) {
      assert.ok(validateStandards(cvss(justification), 'f', 'HIGH')
        .length > 0, justification);
    }
    assert.deepEqual(validateStandards(
      cvss('network reachable, no auth on the route'), 'f', 'HIGH'),
      []);
  });
});

describe('M3 revocation morphology + benign trailing clauses', () => {
  const words = ('cancelling canceling voiding retracting ' +
    'ending deferring denying disputing invalidating pausing ' +
    'rejecting superseding suspending vetoing abrogating ' +
    'nullifying negating disavowing repudiating renouncing ' +
    'recalling quashing overruling abandoning challenging ' +
    'contesting withdrawing ceasing reverting undoing ' +
    'overriding countermanding repeal abrogate nullify ' +
    'negate disavow repudiate renounce recall quash overrule ' +
    'abandon decline defer end forbid invalidate overturn ' +
    'postpone refuse rescind retract revoke annul contest ' +
    'cease revert undo override countermand cancels ' +
    'challenges disputes denies pauses retracts revokes ' +
    'rejects supersedes suspends expires repeals abrogates ' +
    'nullifies negates disavows repudiates renounces recalls ' +
    'quashes overrules abandons contests ceases reverts ' +
    'undoes overrides countermands rescission revocations ' +
    'cancellations annulment abrogation nullification ' +
    'negation disavowal repudiation renunciation termination ' +
    'invalidations retractions declination cessation ' +
    'reversion expiries expirations denials deletions ' +
    'endings deferrals postponements rejections refusals ' +
    'withdrawals suspensions ceased reverted undone ' +
    'overridden countermanded rollback defunct inoperative ' +
    'frozen halted stopped killed scrapped shelved tabled ' +
    'parked retired sunset shutdown abeyance').split(' ');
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

  it('S5: REVOKED derives into QUALIFIER, never pasted twice', () => {
    for (const word of REVOKED_QUALIFIERS) {
      assert.ok(QUALIFIER_NEGATIONS.has(word), word);
    }
    const lib = fs.readFileSync(path.join(__dirname, '..',
      'scripts', 'lib.js'), 'utf8');
    assert.ok(lib.includes('...REVOKED_QUALIFIERS'));
  });

  it('benign trailing clauses do not revoke (predicate binding)', () => {
    const clauses = ['deprecated API removed',
      'stale cache checked', 'expiry handling verified',
      'denial paths tested', 'withdrawal paths tested'];
    for (const clause of clauses) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), true, clause);
      assert.equal(isConfirmedText('Status: confirmed. ' +
        clause + '.', '2026-12-24'), true, clause);
      assert.equal(isConfirmedText('confirmed, ' + clause,
        '2026-12-24'), true, clause);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` covered, ' + clause }).paths,
        ['src/a.js'], clause);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` — ' + clause }).paths,
        ['src/a.js'], clause);
      const entry = accepted({
        outcomeScope: 'src/a.js covered, ' + clause });
      assert.equal(dispositionSuppresses(entry), true, clause);
    }
    // The same words in predicate position still revoke.
    assert.equal(scopeCovers('src/a.js covered, deprecated',
      'src/a.js'), false);
    assert.equal(isConfirmedText('Status: confirmed. Deprecated.',
      '2026-12-24'), false);
    assert.equal(isConfirmedText(
      'Status: confirmed. The guard denies cross-tenant reads.',
      '2026-12-24'), true);
  });
});

describe('M4 exclusion revocation sentence forms', () => {
  const entry = (text) =>
    ({ text, owner: 'Alice Chen', reviewBy: FUTURE });
  const base = 'Scope: `src/a.js` category: authz. ' +
    'Owner: Alice Chen. Review by: ' + FUTURE +
    '. Status: confirmed';
  const suppresses = (text, file = 'src/a.js') =>
    exclusionSuppresses(entry(text),
      { file, category: 'authz' }, '2026-12-24');

  it('path/category/field-mention sentences revoke', () => {
    for (const sentence of [
      'Category exclusion revoked.',
      'Next review: revoked.',
      'Next review: cancelled.',
      'Next review: withdrawn.',
      'Path exclusion revoked.',
      'File exclusion revoked.',
      '`src/a.js` exclusion revoked.',
      'Covering src revoked.',
      'Do not rely on this exclusion.',
      'Do not use this exclusion.',
      'Entered in error.',
      'Owner: Alice revoked it.',
      'Owner Alice revoked this.',
      'This exclusion is a dead letter.',
      'The exclusion was struck down.',
    ]) {
      assert.equal(suppresses(base + '. ' + sentence), false,
        sentence);
      assert.equal(isConfirmedText(base + '. ' + sentence,
        '2026-12-24'), false, sentence);
    }
    // Controls: plain confirmed suppresses; field metadata
    // and forward-binding still govern only the next mention.
    assert.equal(suppresses(base), true);
    assert.equal(isConfirmedText('confirmed. Owner: May Chen',
      '2026-12-24'), true);
    assert.equal(isConfirmedText('confirmed. Next review: June',
      '2026-12-24'), true);
    const forward = 'Scope: `src/b.js` only, explicitly not ' +
      '`src/a.js` category: authz. Owner: Alice Chen. ' +
      'Review by: ' + FUTURE + '. Status: confirmed';
    assert.equal(suppresses(forward, 'src/b.js'), true);
    assert.equal(suppresses(forward, 'src/a.js'), false);
  });
});

describe('M5 redaction operators and variants', () => {
  it('operators and word operators redact', () => {
    for (const input of [
      'password := ' + VALUE, 'password => ' + VALUE,
      'password == ' + VALUE, 'password === ' + VALUE,
      'password != ' + VALUE, 'password -> ' + VALUE,
      'password <- ' + VALUE, 'password is: ' + VALUE,
      'password is = ' + VALUE, 'password equals ' + VALUE,
      'password set to ' + VALUE,
      'password is set to ' + VALUE,
      'password value is ' + VALUE,
      'password value: ' + VALUE, 'token := ' + VALUE,
      'secret => ' + VALUE, 'api_key == ' + VALUE,
      'key equals ' + VALUE, 'auth set to ' + VALUE,
      'bearer=' + VALUE, 'bearer: ' + VALUE,
      'bearer := ' + VALUE, 'bearer token ' + VALUE,
      'security-code=' + VALUE, 'access-code=' + VALUE,
      'login-code=' + VALUE, 'pin-code=' + VALUE,
      'pass-code=' + VALUE, 'key-code=' + VALUE,
      'access code ' + VALUE, 'login code ' + VALUE,
      'https://x.test/f?X-Amz-Signature=' + VALUE + '&a=1',
      'https://x.test/f?sig=' + VALUE + '&a=1',
      'https://x.test/f?a=1&Signature=' + VALUE,
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      assert.ok(out.includes('[redacted]'), input + ' -> ' + out);
    }
  });

  it('bare names, seed/recovery words, code lists redact', () => {
    for (const input of [
      'client id ' + VALUE, 'clientId ' + VALUE,
      'client-id ' + VALUE, 'sid ' + VALUE,
      'csrf ' + VALUE, 'csrf token ' + VALUE,
      'jwt ' + VALUE, 'ssh-key ' + VALUE, 'ssh_key ' + VALUE,
    ]) {
      assert.ok(!sanitizeText(input).includes(VALUE), input);
    }
    for (const input of [
      'seed words alpha bravo charlie',
      'recovery words: alpha bravo charlie',
      'seed alpha bravo charlie',
      'recovery alpha bravo charlie',
      'password correct horse battery staple',
      'password is correct horse battery',
      'secret answer correct horse battery',
      'secret-answer fluffy bunny hops',
      'secret answer is fluffy bunny',
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes('bravo'), input + ' -> ' + out);
      assert.ok(!out.includes('horse'), input + ' -> ' + out);
      assert.ok(!out.includes('bunny'), input + ' -> ' + out);
    }
    for (const input of [
      'backup-code 111111 222222 333333',
      'security code 111111 222222',
      'backupCode 111111 222222',
      'security codes: 111111, 222222',
      'access code 111111 222222',
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes('111111'), input + ' -> ' + out);
      assert.ok(!out.includes('222222'), input + ' -> ' + out);
      assert.ok(!out.includes('333333'), input + ' -> ' + out);
    }
    // Controls: prose after the same names stays readable.
    for (const prose of ['cookie policy page',
      'api key rotation policy', 'session id handling reviewed',
      'ssh key authentication required', 'license key required',
      'wallet address book', 'pin policy page',
      'otp verification flow', 'password policy page',
      'password rotation policy reviewed',
      'secret answer policy page', 'seed funding round announced',
      'recovery email sent to user',
      'client id handling reviewed', 'csrf protection enabled',
      'jwt validation reviewed', 'access code policy page',
      'key-value pair documented',
      'secret_rotation_policy reviewed']) {
      assert.equal(sanitizeText(prose), prose, prose);
    }
  });

  it('prefixes and encoded spellings redact', () => {
    for (const prefix of ['dckr_pat_', 're_', 'pscale_',
      'squ_', 'sqa_', 'hvs.', 'dp.st.', 'nfp_', 'bkua_',
      'phx_', 'glrt-', 'gldt-', 'secret_', 'pul-',
      'CCIPAT_', 'key-']) {
      const out = sanitizeText('leak ' + prefix + VALUE +
        'abcdef end');
      assert.ok(!out.includes(VALUE), prefix + ' -> ' + out);
      assert.ok(out.includes('[redacted-token]'),
        prefix + ' -> ' + out);
    }
    assert.ok(!sanitizeText('leak EAAA' + VALUE + 'abcdef end')
      .includes(VALUE));
    assert.ok(!sanitizeText(
      'leak patAbC123xYz9QwEr.' + VALUE + 'abcdef end')
      .includes(VALUE));
    for (const input of [
      'password&#61;' + VALUE,
      'password%3D' + VALUE,
      'pass%77ord=' + VALUE,
      'password=&quot;' + VALUE + '&quot;',
      '&quot;password&quot;=&quot;' + VALUE + '&quot;',
      'password\\u003d' + VALUE,
      '[password]=' + VALUE,
      'password|' + VALUE,
      'password&#x3d;' + VALUE,
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
    }
  });
});

describe('M6 bare role owners, named affiliations', () => {
  it('bare roles and transitions reject; named+affiliation valid', () => {
    for (const owner of [
      'Platform', 'InfoSec', 'SRE', 'Backend', 'Frontend',
      'QA', 'DevOps', 'IT', 'Ops', 'Operations', 'Support',
      'Helpdesk', 'Admins', 'Sysadmin', 'Owner', 'Maintainer',
      'Reviewer', 'Approver', 'Lead', 'Tech Lead', 'Manager',
      'Director', 'VP', 'CTO', 'CISO', 'CEO', 'Founder',
      'Staff', 'Personnel', 'Department', 'Division', 'Group',
      'Squad', 'Pod', 'Council', 'Board', 'Working Group',
      'Task Force', 'Incident commander', 'Security team',
      'AppSec team', 'On-call rotation', 'Duty officer',
      'Engineering', 'Management', 'Stakeholders', 'Team',
      'Committee', 'Alice transferred', 'Alice reassigned',
      'Alice handoff', 'Alice rotating', 'Alice acting',
      'Alice sabbatical', 'Alice handover', 'Alice unverified',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    // Ponytail S3 controls: a named person with an
    // affiliation is a real owner.
    for (const owner of ['Alice Chen', 'May Chen',
      'José García', '田中太郎', 'Alice (Engineering)',
      'Alice - Security team lead', 'Alice (Platform)',
      'Alice Chen (SRE)', 'Bob - Tech Lead']) {
      assert.equal(validOwner(owner), true, owner);
    }
  });
});

describe('M7 zero-width fold strip incl. U+180E', () => {
  it('qualifier, confirmation, owner, placeholder judge folded', () => {
    for (const zw of ['\u200b', '\u180e', '\u2060', '\ufeff']) {
      assert.equal(isConfirmedText('confirmed pend' + zw + 'ing',
        '2026-12-24'), false, JSON.stringify(zw));
      assert.equal(isConfirmedText('confirmed rev' + zw + 'oked',
        '2026-12-24'), false, JSON.stringify(zw));
      assert.equal(validOwner('t' + zw + 'bd'), false,
        JSON.stringify(zw));
      assert.equal(validOwner('Alice pend' + zw + 'ing'), false,
        JSON.stringify(zw));
      assert.equal(isPlaceholderText('rev' + zw + 'iew pending'),
        true, JSON.stringify(zw));
      assert.equal(isSecretCitationPath(
        'cred' + zw + 'entials.json'), true, JSON.stringify(zw));
    }
    // Controls: real names and plain confirmation still hold.
    assert.equal(validOwner('Alice Chen'), true);
    assert.equal(isConfirmedText('Status: confirmed',
      '2026-12-24'), true);
  });
});

describe('S2 control definition-line citation', () => {
  const registry = (file, lineStart) => ({ controls: [{
    id: 'require-owner', name: 'requireOwner',
    kind: 'authz-guard', file, lineStart, scope: 'records',
  }] });
  it('mentions reject; definitions accept; hash/check agree', () => {
    const root = tempRepo();
    const mentions = [
      '// requireOwner runs on every route\nexport const x = 1;\n',
      '/* requireOwner runs */\nexport const x = 1;\n',
      '/*\n * function requireOwner() {}\n */\nexport const x = 1;\n',
      '# requireOwner runs\nx = 1\n',
      'x = 1 # requireOwner\n',
      '<!-- requireOwner -->\n<p>hi</p>\n',
      'const label = "requireOwner";\n',
      "const label = 'requireOwner';\n",
      'const label = `requireOwner`;\n',
      'guard.requireOwner(req);\n',
      'requireOwner(req);\n',
      'import { requireOwner } from "./guard";\n',
      'const requireOwner = require("./guard");\n',
      'app.use(requireOwner);\n',
      'register(requireOwner);\n',
      'if (false) { function requireOwner() {} }\n',
      'if (false) {\n  function requireOwner() {}\n}\n',
      'export function requireOwnerExtra() {}\n',
      'export function myRequireOwner() {}\n',
    ];
    mentions.forEach((content, at) => {
      const file = 'src/mention-' + at + '.js';
      write(root, file, content);
      const lineStart = content.includes('\n  function') ? 2 : 1;
      assert.equal(checkControls(root,
        registry(file, lineStart)).length, 1, content);
      assert.throws(() => controlHash(root,
        { file, lineStart, name: 'requireOwner' }),
        /does not name/, content);
    });
    // Block-comment middle: hash and registry check agree.
    write(root, 'src/block.js',
      '/*\n * function requireOwner() {}\n */\n' +
      'export const x = 1;\n');
    assert.equal(checkControls(root,
      registry('src/block.js', 2)).length, 1);
    assert.throws(() => controlHash(root,
      { file: 'src/block.js', lineStart: 2,
        name: 'requireOwner' }), /does not name/);

    const definitions = [
      'export function requireOwner() { return true; }\n',
      'const requireOwner = (req) => true;\n',
      'const u = "https://x.test"; function requireOwner() {}\n',
      'const u = "https://x.test/requireOwner"; ' +
        'const requireOwner = () => true;\n',
      'def requireOwner(req):\n    return True\n',
      'exports.requireOwner = (req) => true;\n',
    ];
    definitions.forEach((content, at) => {
      const file = 'src/def-' + at + '.js';
      write(root, file, content);
      assert.deepEqual(checkControls(root, registry(file, 1)),
        [], content);
      assert.match(controlHash(root,
        { file, lineStart: 1, name: 'requireOwner' }),
        /^[0-9a-f]{64}$/, content);
    });
    // Control: the plain definition citation passes both.
    assert.deepEqual(checkControls(root,
      registry('lib/guard.js', 1)), []);
  });
});

describe('S3 not_inspected scope placeholder/secret', () => {
  it('placeholder and secret scopes invalid; surfaces valid', () => {
    const unit = {
      id: 'get-x/tenant/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: ['src/a.js'],
      checks: [{ invariant: 'owner-only read',
        method: 'source trace', result: 'no_issue_found' }],
    };
    for (const scope of ['tbd', 'awaiting review',
      'review pending', 'approval awaited', '.env',
      'src/credentials.json', 'gh/hosts.yaml',
      'docker/config.json', 'config/.env handling',
      'tokenValue.txt', 'credentials']) {
      const coverage = { units: [unit], not_inspected: [{
        scope, reason: 'scanner unavailable in CI' }] };
      assert.ok(validateCoverage(coverage).length > 0, scope);
      const summary = summarizeCoverage(doc([], { coverage }));
      assert.equal(summary.partial, true, scope);
      assert.ok(summary.reasons.includes(
        'invalid_coverage_ledger'), scope);
    }
    for (const scope of ['GET /y', 'token refresh flow',
      'src/a.js', 'password reset flow']) {
      const coverage = { units: [unit], not_inspected: [{
        scope, reason: 'scanner unavailable in CI' }] };
      assert.deepEqual(validateCoverage(coverage), [], scope);
      const summary = summarizeCoverage(doc([], { coverage }));
      assert.equal(summary.partial, true, scope);
      assert.ok(summary.reasons.includes('not_inspected'), scope);
      assert.ok(!summary.reasons.includes(
        'invalid_coverage_ledger'), scope);
    }
  });
});
