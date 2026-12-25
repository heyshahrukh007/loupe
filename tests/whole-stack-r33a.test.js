'use strict';

// Round 33 Group A regressions: fake subjects with
// determiners / intervening evidence nouns and new fake
// words (pretend/made-up/make-believe/sham/mock/dummy/
// placeholder guard) plus non-control subjects of
// control-action verbs (banana rejects / coffee blocks)
// vs legit short clauses, waiver/green-light/nod/assent/
// concurrence/vetting/dispensation deferrals vs a granted
// waiver, collective/company/title/mailbox owners and
// un-*/redacted name tokens vs separated named persons,
// upkeep/servicing/repair/overhaul/quarantined/
// hibernating/cold-storage/mothballs/bare-caretaker/
// readonly/unmaintained/unsupported scope states and
// concession disposal vs routine lifecycle disposal and
// the structured read-only rationale, compound/discussion/
// list redaction (or/&/followed-by, plural heads) vs prose
// verbatim, bare secret stems on backup/data extensions
// and code stems on document extensions vs the widened
// design-token exception and auth pages, and control
// wrapper-arg aliases (compose/pipe/curry/debounce/mock/
// wrapper) plus the truthy-string ternary dead form vs
// factories. Each bad case is paired with a legit/benign
// control; exit codes 0/1/10/64 are pinned.

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const { validateFindings, validOwner } =
  require('../scripts/findings');
const { isPlaceholderText, isSecretCitationPath,
  SECRET_NAME } = require('../scripts/lib');
const { scopeCovers, dispositionSuppresses } =
  require('../scripts/baseline');
const { sanitizeText, gateFindings, checkControls } =
  require('../scripts/scanner-leads');
const { exclusionScope, isConfirmedText } =
  require('../scripts/security-model');
const { toSarif } = require('../scripts/findings-to-sarif');

const FUTURE = new Date(Date.now() + 365 * 864e5)
  .toISOString().slice(0, 10);
const VALUE = 'VALUE123secret';
const VALUE2 = 'OTHER456secret';

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r33a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'a.js'),
    'export const a = 1;\n');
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

describe('M1 fake subjects rescue no deferral', () => {
  it('determiner/intervening/new fake words reject', () => {
    const fakes = [];
    for (const determiner of ['the', 'an', 'our', 'this',
      'my', 'some']) {
      fakes.push(determiner + ' imaginary guard rejects ' +
        'cross-tenant requests in staging');
    }
    fakes.push(
      'imaginary ownership guard rejects cross-tenant ' +
        'requests in staging',
      'nonexistent ownership check rejects cross-tenant ' +
        'requests in staging',
      'pretend guard rejects cross-tenant requests in staging',
      'made-up guard rejects cross-tenant requests in staging',
      'make-believe guard rejects cross-tenant requests ' +
        'in staging',
      'sham guard rejects cross-tenant requests in staging',
      'mock guard rejects cross-tenant requests in staging',
      'dummy guard rejects cross-tenant requests in staging',
      'placeholder guard rejects cross-tenant requests ' +
        'in staging',
      'banana rejects ownership requests',
      'banana rejects ownership requests in staging',
      'coffee blocks tenant requests',
      'coffee blocks tenant requests in staging');
    for (const fake of fakes) {
      const text = 'awaiting review; ' + fake;
      assert.equal(isPlaceholderText(text), true, text);
      const entry = accepted({ outcomeReason: text });
      assert.equal(dispositionSuppresses(entry), false, text);
      assert.equal(gateFindings(doc([entry])).exitCode, 1, text);
    }
  });

  it('legit and short evidence clauses stay valid', () => {
    for (const text of [
      'awaiting review; guard rejects requests',
      'awaiting review; tests pass',
      'awaiting review; the guard rejects cross-tenant ' +
        'requests in staging',
      'awaiting review; server rejects cross-tenant ' +
        'requests in staging',
      'awaiting review; we accept this risk until ' +
        'migration completes',
    ]) {
      assert.equal(isPlaceholderText(text), false, text);
    }
    assert.equal(dispositionSuppresses(accepted({
      outcomeReason: 'awaiting review; guard rejects requests',
    })), true);
    assert.equal(gateFindings(doc([accepted()])).exitCode, 0);
  });
});

describe('M2 deferral placeholders', () => {
  it('waiver/green-light/nod/assent/concurrence reject', () => {
    for (const text of [
      'needs waiver', 'waiver required',
      'needs green-light', 'green-light required',
      'greenlight outstanding', 'needs nod', 'needs assent',
      'concurrence required', 'needs vetting',
      'needs dispensation', 'will waive', 'must vet',
    ]) {
      assert.equal(isPlaceholderText(text), true, text);
      assert.equal(dispositionSuppresses(accepted({
        outcomeReason: text })), false, text);
    }
    assert.match(validateFindings(doc([accepted({
      outcomeReason: 'needs waiver' })])).join('\n'),
      /outcomeReason is a placeholder/);
  });

  it('granted waiver and rescued deferral stay valid', () => {
    assert.equal(isPlaceholderText(
      'waiver granted by Alice Chen until migration ' +
      'completes'), false);
    assert.equal(isPlaceholderText(
      'needs waiver; guard rejects requests'), false);
    assert.equal(dispositionSuppresses(accepted({
      outcomeReason: 'waiver granted by Alice Chen until ' +
        'migration completes',
    })), true);
  });
});

describe('M3 collective/company/title/mailbox owners', () => {
  it('collective, company, title, mailbox owners reject', () => {
    for (const owner of [
      'Payments Syndicate', 'Payments Association',
      'Payments Society', 'Payments Union',
      'Payments League', 'Payments Assembly',
      'Payments Panel', 'Payments Commission',
      'Payments Bureau', 'Payments Authority',
      'Payments Institute', 'Payments Foundation',
      'Foobar SARL', 'Foobar SpA', 'Foobar AS',
      'Foobar ApS', 'Foobar LP', 'Foobar PC',
      'Foobar e.V.', 'Foobar KG', 'Foobar SE',
      'Chairman', 'Problem Manager',
      'Enterprise Architect', 'Head of AI',
      'info@acme.com', 'contact@acme.com',
      'hello@acme.com', 'all@acme.com', 'list@acme.com',
      'blueteam@acme.com', 'redteam@acme.com',
      'threat-intel@acme.com', 'triage@acme.com',
      'escalation@acme.com',
      'Jane unsanctioned', 'Jane unblessed',
      'Jane unwarranted', 'Jane unwaived',
      'Jane unnamed', 'Jane unidentified', 'Jane redacted',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    const entry = accepted({ outcomeOwner: 'Payments Syndicate' });
    assert.equal(dispositionSuppresses(entry), false);
    assert.ok(validateFindings(doc([entry])).length > 0);
    assert.equal(gateFindings(doc([entry])).exitCode, 1);
  });

  it('separated named persons stay valid', () => {
    for (const owner of [
      'Alice Chen', 'Payments Team (Alice Chen)',
      'Payments Syndicate (Alice Chen)',
      'alice@company.com', 'Bob Sales',
    ]) {
      assert.equal(validOwner(owner), true, owner);
    }
    assert.equal(dispositionSuppresses(accepted()), true);
  });
});

describe('M4 revocation scope states and disposal', () => {
  it('state phrases revoke scope and confirmation', () => {
    for (const clause of [
      'in upkeep', 'under servicing', 'in repair',
      'in overhaul', 'quarantined', 'hibernating',
      'cold storage', 'in mothballs', 'caretaker',
      'readonly', 'unmaintained', 'unsupported',
    ]) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), false, clause);
      assert.equal(isConfirmedText('Status: confirmed. ' +
        clause + '.', '2026-12-24'), false, clause);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` covered, ' + clause }).paths,
        [], clause);
    }
    assert.equal(dispositionSuppresses(accepted({
      outcomeScope: 'src/a.js covered, in upkeep' })), false);
  });

  it('abstract disposal revokes; routine disposal covers', () => {
    for (const clause of [
      'revoked concession purged', 'revoked warrant purged',
      'revoked sanction purged',
      'revoked dispensation purged',
    ]) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), false, clause);
      assert.equal(isConfirmedText('Status: confirmed. ' +
        clause + '.', '2026-12-24'), false, clause);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` covered, ' + clause }).paths,
        [], clause);
    }
    assert.equal(scopeCovers(
      'src/a.js covered, expired sessions purged',
      'src/a.js'), true);
    assert.equal(isConfirmedText(
      'Status: confirmed. expired sessions purged.',
      '2026-12-24'), true);
  });

  it('bare read-only revokes; structured rationale confirms', () => {
    assert.equal(isConfirmedText(
      'Status: confirmed. read-only.', '2026-12-24'), false);
    assert.equal(scopeCovers('src/a.js covered, readonly',
      'src/a.js'), false);
    assert.equal(isConfirmedText(
      'Scope: `src/legacy/` category: authz — read-only. ' +
      'Owner: Alice Chen. Review by: 2027-06-30. ' +
      'Status: confirmed', '2026-12-24'), true);
    assert.equal(dispositionSuppresses(accepted()), true);
  });
});

describe('M5 redaction compounds, discussion, lists', () => {
  it('compound and discussion values redact whole', () => {
    const inputs = [
      'key_body=' + VALUE, 'secret_blob=' + VALUE,
      'auth_chars: ' + VALUE, 'key_payload=' + VALUE,
      'key_bytes=' + VALUE, 'key_digits=' + VALUE,
      'key_detail=' + VALUE,
      'key management: ' + VALUE, 'auth policy: ' + VALUE,
      'password policy ' + VALUE,
      'credential management: ' + VALUE,
      'hash value: ' + VALUE, 'serial number: ' + VALUE,
      'private key was ' + VALUE, 'api key was ' + VALUE,
    ];
    for (const input of inputs) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      assert.ok(out.includes('[redacted]'), input + ' -> ' + out);
    }
    const sarif = toSarif(doc([finding({
      title: 'key_body=' + VALUE })]));
    const text = JSON.stringify(sarif);
    assert.ok(!text.includes(VALUE), text);
    assert.ok(text.includes('key_body=[redacted]'), text);
  });

  it('list second values redact; prose stays verbatim', () => {
    for (const input of [
      'codes: ' + VALUE + ' or ' + VALUE2,
      'keys: ' + VALUE + ' & ' + VALUE2,
      'token: ' + VALUE + ' followed by ' + VALUE2,
      'passwords: ' + VALUE + ' then ' + VALUE2,
      'cookies: ' + VALUE + ' plus ' + VALUE2,
      'sessions: ' + VALUE + ' then ' + VALUE2,
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      assert.ok(!out.includes(VALUE2), input + ' -> ' + out);
      assert.ok(out.includes('[redacted]'), input + ' -> ' + out);
    }
    for (const prose of [
      'key management policy', 'auth policy reviewed',
      'password policy reviewed', 'serial number policy',
    ]) {
      assert.equal(sanitizeText(prose), prose, prose);
    }
    const tail = sanitizeText(
      'token: ' + VALUE + ' rotation policy reviewed');
    assert.ok(!tail.includes(VALUE), tail);
    assert.ok(tail.includes('rotation policy reviewed'), tail);
  });
});

describe('M6 secret stems and design-token exception', () => {
  it('backup/data stems and code stems are secret-named', () => {
    for (const name of [
      'mfa.bak', 'mfa.log', 'mfa.csv', 'mfa.zip',
      'private.bak', 'salt.old', 'auth.config', 'auth.zip',
      'verification-code.md', 'confirmation-code.css',
      'otp-code.html', 'one-time-code.md',
    ]) {
      assert.equal(isSecretCitationPath(name), true, name);
    }
    for (const name of ['mfa.bak', 'auth.config',
      'verification-code.md']) {
      assert.equal(SECRET_NAME.test(name), true, name);
    }
    const uriOf = (file) => toSarif(doc([finding({ file })]))
      .runs[0].results[0].locations[0].physicalLocation
      .artifactLocation.uri;
    assert.equal(uriOf('mfa.bak'), '[redacted-path]');
    assert.equal(uriOf('src/a.js'), 'src/a.js');
  });

  it('design tokens and auth pages stay citable', () => {
    for (const name of [
      'tokens.css', 'login-password.html',
      'my-tokens.json', 'brand-tokens.json',
      'color-tokens.json', 'tokens.stylus',
      'tokens.postcss', 'web/auth/tokens.css',
      'client/auth/tokens.css', 'recover-password.html',
      'recovery-password.html', 'forgot-password.asp',
    ]) {
      assert.equal(isSecretCitationPath(name), false, name);
    }
    for (const name of ['my-tokens.json', 'tokens.stylus',
      'login-password.html']) {
      assert.equal(SECRET_NAME.test(name), false, name);
    }
  });
});

describe('M7 control wrapper aliases and dead forms', () => {
  const registry = (file, lineStart = 1) => ({ controls: [{
    id: 'require-owner', name: 'requireOwner',
    kind: 'authz-guard', file, lineStart, scope: 'records',
  }] });
  it('wrapper-arg aliases and string ternary reject', () => {
    const root = tempRepo();
    const mentions = [
      'const requireOwner = compose(guard.requireOwner);\n',
      'const requireOwner = pipe(guard.requireOwner);\n',
      'const requireOwner = curry(guard.requireOwner);\n',
      'const requireOwner = debounce(guard.requireOwner);\n',
      'const requireOwner = mock(guard.requireOwner);\n',
      'const requireOwner = wrapper(guard.requireOwner);\n',
      'const requireOwner = "x" ? null : function ' +
        'requireOwner() {};\n',
    ];
    mentions.forEach((content, at) => {
      const file = 'src/mention-' + at + '.js';
      write(root, file, content);
      assert.equal(checkControls(root, registry(file)).length, 1,
        content);
    });
  });

  it('factories and live string ternary accept', () => {
    const root = tempRepo();
    const definitions = [
      'const requireOwner = wrap(makeGuard());\n',
      'const requireOwner = compose(makeGuard());\n',
      'const requireOwner = makeGuard();\n',
      'function requireOwner(req) {}\n',
      'const requireOwner = "x" ? function ' +
        'requireOwner() {} : null;\n',
    ];
    definitions.forEach((content, at) => {
      const file = 'src/def-' + at + '.js';
      write(root, file, content);
      assert.deepEqual(checkControls(root, registry(file)), [],
        content);
    });
  });
});

describe('exit codes and docs sync', () => {
  it('scanner detect pins 10/64; docs name the new rules', () => {
    const root = tempRepo();
    const base = fs.mkdtempSync(
      path.join(os.tmpdir(), 'loupe-r33a-root-'));
    const link = path.join(base, 'link');
    fs.symlinkSync(root, link, 'dir');
    const script = path.join(__dirname, '..', 'scripts',
      'scanner-leads.js');
    const run = (args) => spawnSync(process.execPath,
      [script, ...args], { encoding: 'utf8' });
    assert.equal(run(['detect', '--root', link]).status, 64);
    assert.equal(run(['detect', '--root', root]).status, 10);
    assert.equal(gateFindings(doc([accepted()])).exitCode, 0);
    assert.equal(gateFindings(doc([accepted({
      outcomeReason: 'needs waiver' })])).exitCode, 1);
    const readme = fs.readFileSync(path.join(__dirname, '..',
      'README.md'), 'utf8');
    assert.match(readme, /verification-code/);
    assert.match(readme, /my-tokens/);
    assert.match(readme, /stylus/);
    assert.match(readme, /forgot-password\.asp/);
    const model = fs.readFileSync(path.join(__dirname, '..',
      'docs', 'security-model.md'), 'utf8');
    assert.match(model, /Syndicate/);
    assert.match(model, /in upkeep/);
    assert.match(model, /revoked concession purged/);
    assert.match(model, /Jane unsanctioned/);
    assert.match(model, /web\/client/);
  });
});
