'use strict';

// Round 34 Group A regressions: fake subjects before any
// control subject (imaginary firewall/validator/policy,
// imaginary strong guard, each/every/no imaginary guard)
// and nonsense subjects of verification verbs (banana
// verifies/checks/validates ownership) vs middleware/
// guard rejects and Alice verified, article deferrals
// (needs the waiver/green light/approval/sign-off, needs
// a waiver already) and clemency deferrals (needs
// indulgence/pardon/amnesty/reprieve/stay/okay/thumbs-up)
// vs a granted waiver, Directorate/Desk/Hotline/
// Taskforce collectives, help@ mailbox, SRO/JSC/PLLC/
// BVBA/UG/KGaA/eG companies and unvetted/uncleared/
// withheld/undisclosed/confidential name tokens vs Bob
// Council, generated in/under scope-state permutations
// (under repair, in servicing, under upkeep, in
// mothball) and clemency disposal (revoked pardon/
// indulgence/amnesty/reprieve purged) vs expired
// sessions purged, compound/discussion/list redaction
// (key_hex/b64/encoded/cipher/keyHex/repr/literal,
// auth_header/auth-header/authHeader, session_value/
// sessionValue, management/policy colon heads,
// credentials policy value, ;then/,and/+/&&/or else/
// followed-by: lists, plural passphrases/bearers,
// credentials/keys/passwords were value, digest/
// checksum/fingerprint value) vs prose verbatim, *-code
// document stems (backup-code/auth-code/session-code.md)
// and data tails (auth.dist, auth.sqlite3) vs error-code
// documents and design tokens, and any-wrapper member-
// alias controls (xyz/throttle/once/memo/cache/lazy/
// promisify/partial/protect/secure/withGuard) plus dead
// []/({}) ternaries vs xyz(makeGuard()) factories. Each
// bad case is paired with a legit/benign control; exit
// codes 0/1/10/64 are pinned.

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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r34a-'));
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
  it('fake adj before any control subject rejects', () => {
    const fakes = [
      'imaginary firewall rejects cross-tenant requests ' +
        'in staging',
      'imaginary validator rejects cross-tenant requests ' +
        'in staging',
      'imaginary policy rejects cross-tenant requests ' +
        'in staging',
      'imaginary strong guard rejects cross-tenant ' +
        'requests in staging',
      'each imaginary guard rejects cross-tenant requests ' +
        'in staging',
      'every imaginary guard rejects cross-tenant requests ' +
        'in staging',
      'no imaginary guard rejects cross-tenant requests ' +
        'in staging',
      'banana verifies ownership requests in staging',
      'banana checks ownership requests in staging',
      'banana validates ownership requests in staging',
    ];
    for (const fake of fakes) {
      const text = 'awaiting review; ' + fake;
      assert.equal(isPlaceholderText(text), true, text);
      const entry = accepted({ outcomeReason: text });
      assert.equal(dispositionSuppresses(entry), false, text);
      assert.equal(gateFindings(doc([entry])).exitCode, 1, text);
    }
  });

  it('middleware/Alice/guard clauses stay valid', () => {
    for (const text of [
      'awaiting review; middleware rejects cross-tenant ' +
        'requests in staging',
      'awaiting review; Alice verified ownership records ' +
        'in staging',
      'awaiting review; guard rejects requests',
      'awaiting review; firewall rejects requests',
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
  it('article and clemency deferrals reject', () => {
    for (const text of [
      'needs the waiver', 'needs the green light',
      'needs the approval', 'needs the sign-off',
      'needs a waiver already',
      'needs indulgence', 'needs pardon', 'needs amnesty',
      'needs reprieve', 'needs stay', 'needs okay',
      'needs thumbs-up', 'needs the thumbs-up',
      'thumbs-up required',
    ]) {
      assert.equal(isPlaceholderText(text), true, text);
      assert.equal(dispositionSuppresses(accepted({
        outcomeReason: text })), false, text);
    }
    assert.match(validateFindings(doc([accepted({
      outcomeReason: 'needs the waiver' })])).join('\n'),
      /outcomeReason is a placeholder/);
  });

  it('granted waiver stays valid', () => {
    assert.equal(isPlaceholderText(
      'waiver granted by Alice Chen until migration ' +
      'completes'), false);
    assert.equal(isPlaceholderText(
      'needs the waiver; guard rejects requests'), false);
    assert.equal(dispositionSuppresses(accepted({
      outcomeReason: 'waiver granted by Alice Chen until ' +
        'migration completes',
    })), true);
  });
});

describe('M3 collective/company/mailbox owners', () => {
  it('collective, company, mailbox, withheld reject', () => {
    for (const owner of [
      'Payments Directorate', 'Payments Desk',
      'Payments Hotline', 'Payments Taskforce',
      'help@acme.com',
      'Foobar SRO', 'Foobar JSC', 'Foobar PLLC',
      'Foobar BVBA', 'Foobar UG', 'Foobar KGaA',
      'Foobar eG',
      'Jane unvetted', 'Jane uncleared', 'Jane withheld',
      'Jane undisclosed', 'Jane confidential',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    const entry = accepted({ outcomeOwner: 'Payments Desk' });
    assert.equal(dispositionSuppresses(entry), false);
    assert.ok(validateFindings(doc([entry])).length > 0);
    assert.equal(gateFindings(doc([entry])).exitCode, 1);
  });

  it('named persons and Bob Council stay valid', () => {
    for (const owner of [
      'Alice Chen', 'Bob Council',
      'Payments Desk (Alice Chen)', 'alice@company.com',
    ]) {
      assert.equal(validOwner(owner), true, owner);
    }
    assert.equal(dispositionSuppresses(accepted()), true);
  });
});

describe('M4 scope-state permutations and disposal', () => {
  it('in/under permutations revoke scope/confirmation', () => {
    for (const clause of [
      'under repair', 'in servicing', 'under upkeep',
      'in mothball', 'under mothballs', 'under overhaul',
      'in overhaul', 'in repair', 'under servicing',
      'in upkeep', 'in mothballs',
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
      outcomeScope: 'src/a.js covered, under repair' })),
      false);
  });

  it('clemency disposal revokes; routine disposal covers', () => {
    for (const clause of [
      'revoked pardon purged', 'revoked indulgence purged',
      'revoked amnesty purged', 'revoked reprieve purged',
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
    assert.equal(dispositionSuppresses(accepted()), true);
  });
});

describe('M5 redaction compounds, discussion, lists', () => {
  it('compound and discussion values redact whole', () => {
    const inputs = [
      'key_hex=' + VALUE, 'key_b64=' + VALUE,
      'key_encoded=' + VALUE, 'key_cipher=' + VALUE,
      'keyHex=' + VALUE, 'key_repr=' + VALUE,
      'key_literal=' + VALUE,
      'auth_header=' + VALUE, 'auth-header=' + VALUE,
      'authHeader=' + VALUE,
      'session_value=' + VALUE, 'sessionValue=' + VALUE,
      'token management: ' + VALUE,
      'credential management: ' + VALUE,
      'password management: ' + VALUE,
      'secret management: ' + VALUE,
      'session management: ' + VALUE,
      'cookie management: ' + VALUE,
      'token policy: ' + VALUE,
      'credential policy: ' + VALUE,
      'password policy: ' + VALUE,
      'secret policy: ' + VALUE,
      'session policy: ' + VALUE,
      'cookie policy: ' + VALUE,
      'credentials policy ' + VALUE,
      'digest value: ' + VALUE,
      'checksum value: ' + VALUE,
      'fingerprint value: ' + VALUE,
      'credentials were ' + VALUE,
      'keys were ' + VALUE,
      'passwords were ' + VALUE,
      'passphrases: ' + VALUE,
      'bearers: ' + VALUE,
    ];
    for (const input of inputs) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      assert.ok(out.includes('[redacted]'), input + ' -> ' + out);
    }
    const sarif = toSarif(doc([finding({
      title: 'key_hex=' + VALUE })]));
    const text = JSON.stringify(sarif);
    assert.ok(!text.includes(VALUE), text);
    assert.ok(text.includes('key_hex=[redacted]'), text);
  });

  it('list second values redact; prose stays verbatim', () => {
    for (const input of [
      'keys: ' + VALUE + ' ; then ' + VALUE2,
      'keys: ' + VALUE + ', and ' + VALUE2,
      'keys: ' + VALUE + ' + ' + VALUE2,
      'keys: ' + VALUE + ' && ' + VALUE2,
      'keys: ' + VALUE + ' or else ' + VALUE2,
      'keys: ' + VALUE + ' followed by: ' + VALUE2,
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      assert.ok(!out.includes(VALUE2), input + ' -> ' + out);
      assert.ok(out.includes('[redacted]'), input + ' -> ' + out);
    }
    for (const prose of [
      'key management policy', 'token policy reviewed',
      'credentials policy reviewed',
      'secret answer policy', 'token rotation policy',
      'cookie consent banner', 'password reset flow',
      'credential management policy',
      'passphrase policy reviewed',
      'secret scanning enabled',
      'credentials were rotated weekly',
      'keys were managed centrally',
      'passwords were rotated weekly',
      'digest value reviewed',
    ]) {
      assert.equal(sanitizeText(prose), prose, prose);
    }
    const tail = sanitizeText(
      'token: ' + VALUE + ' rotation policy reviewed');
    assert.ok(!tail.includes(VALUE), tail);
    assert.ok(tail.includes('rotation policy reviewed'), tail);
  });
});

describe('M6 secret *-code stems and data tails', () => {
  it('code stems and data tails are secret-named', () => {
    for (const name of [
      'backup-code.md', 'auth-code.md', 'session-code.md',
      'secret-code.md', 'auth.dist', 'auth.sqlite3',
    ]) {
      assert.equal(isSecretCitationPath(name), true, name);
      assert.equal(SECRET_NAME.test(name), true, name);
    }
    const uriOf = (file) => toSarif(doc([finding({ file })]))
      .runs[0].results[0].locations[0].physicalLocation
      .artifactLocation.uri;
    assert.equal(uriOf('backup-code.md'), '[redacted-path]');
    assert.equal(uriOf('src/a.js'), 'src/a.js');
  });

  it('benign code docs and design tokens stay citable', () => {
    for (const name of [
      'error-code.md', 'status-code.md', 'source-code.md',
      'tokens.css', 'my-tokens.json', 'login-password.html',
    ]) {
      assert.equal(isSecretCitationPath(name), false, name);
      assert.equal(SECRET_NAME.test(name), false, name);
    }
  });
});

describe('M7 any-wrapper aliases and dead ternaries', () => {
  const registry = (file, lineStart = 1) => ({ controls: [{
    id: 'require-owner', name: 'requireOwner',
    kind: 'authz-guard', file, lineStart, scope: 'records',
  }] });
  it('any wrapper with member-alias arg rejects', () => {
    const root = tempRepo();
    const mentions = [
      'xyz', 'throttle', 'once', 'memo', 'cache', 'lazy',
      'promisify', 'partial', 'protect', 'secure',
      'withGuard',
    ].map((name) =>
      'const requireOwner = ' + name +
      '(guard.requireOwner);\n');
    mentions.push(
      'const requireOwner = [] ? null : function ' +
        'requireOwner() {};\n',
      'const requireOwner = ({}) ? null : function ' +
        'requireOwner() {};\n');
    mentions.forEach((content, at) => {
      const file = 'src/mention-' + at + '.js';
      write(root, file, content);
      assert.equal(checkControls(root, registry(file)).length, 1,
        content);
    });
  });

  it('factories and live ternaries accept', () => {
    const root = tempRepo();
    const definitions = [
      'const requireOwner = xyz(makeGuard());\n',
      'const requireOwner = makeGuard();\n',
      'function requireOwner(req) {}\n',
      'const requireOwner = [] ? function ' +
        'requireOwner() {} : null;\n',
      'const requireOwner = ({}) ? function ' +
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
      path.join(os.tmpdir(), 'loupe-r34a-root-'));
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
      outcomeReason: 'needs the waiver' })])).exitCode, 1);
    const readme = fs.readFileSync(path.join(__dirname, '..',
      'README.md'), 'utf8');
    assert.match(readme, /backup-code/);
    assert.match(readme, /auth\.dist/);
    assert.match(readme, /auth\.sqlite3/);
    assert.match(readme, /error-code/);
    const model = fs.readFileSync(path.join(__dirname, '..',
      'docs', 'security-model.md'), 'utf8');
    assert.match(model, /Directorate/);
    assert.match(model, /under repair/);
    assert.match(model, /revoked pardon purged/);
    assert.match(model, /Jane unvetted/);
    assert.match(model, /Bob\s+Council/);
  });
});
