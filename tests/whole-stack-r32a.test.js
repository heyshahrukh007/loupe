'use strict';

// Round 32 Group A regressions: fake placeholder subjects
// (imaginary/nonexistent guard, banana/coffee ownership
// stuffing) vs legit and short evidence clauses, sanction/
// blessing/go-ahead/approve deferrals, collective/company/
// title/mailbox owners and un-approved name tokens vs
// separated named persons (Alice Security / Bob Team
// pinned as glued laundering, rejected), warrant/
// exemption/approbation/blessing disposal and maintenance/
// mothballed/dormant/inactive/read-only/caretaker scope
// phrases vs routine lifecycle disposal, compound/
// discussion/list redaction (then/plus) vs prose verbatim,
// bare secret stems and fullwidth percent-encoding vs the
// widened design-token exception (exact tails only) and
// auth pages, control wrapper-arg aliases and bitwise/
// .0/ternary dead forms vs factories and Go returns, and
// the shared lib symlinkedRoot helper used by
// scanner-leads. Each bad case is paired with a legit/
// benign control; exit codes 0/1/10/64 are pinned.

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const { validateFindings, validOwner } =
  require('../scripts/findings');
const { isPlaceholderText, isSecretCitationPath,
  SECRET_NAME, symlinkedRoot } = require('../scripts/lib');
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

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r32a-'));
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

describe('M1 placeholder fake subjects', () => {
  it('imaginary/nonexistent and stuffed ownership reject', () => {
    for (const text of [
      'imaginary guard rejects cross-tenant requests in staging',
      'nonexistent guard rejects cross-tenant requests in staging',
      'non existent guard rejects cross-tenant requests in staging',
      'awaiting review; banana dances ownership checks daily',
      'needs proof; coffee tastes ownership checks daily',
      'awaiting review; banana dances purple elephants ownership',
      'awaiting review; imaginary guard rejects cross-tenant ' +
        'requests in staging',
    ]) {
      assert.equal(isPlaceholderText(text), true, text);
      const entry = accepted({ outcomeReason: text });
      assert.equal(dispositionSuppresses(entry), false, text);
      assert.equal(gateFindings(doc([entry])).exitCode, 1, text);
    }
  });

  it('legit and short evidence clauses stay valid', () => {
    for (const text of [
      'awaiting review; guard rejects cross-tenant ' +
        'requests in staging',
      'needs proof; guard blocks cross tenant requests',
      'awaiting review; guard rejects requests',
      'needs proof; tests pass',
      'awaiting approval; compensating control blocks ' +
        'exploitation',
      'awaiting review; we accept this risk until ' +
        'migration completes',
    ]) {
      assert.equal(isPlaceholderText(text), false, text);
    }
    assert.equal(isPlaceholderText(
      'needs proof; guard blocks sink'), true);
    assert.equal(dispositionSuppresses(accepted({
      outcomeReason: 'awaiting review; guard rejects requests',
    })), true);
    assert.equal(gateFindings(doc([accepted()])).exitCode, 0);
  });

  it('sanction/blessing/go-ahead/approve deferrals reject', () => {
    for (const text of [
      'needs sanction', 'sanction required',
      'sanction outstanding', 'needs blessing',
      'blessing required', 'needs go-ahead',
      'go-ahead required', 'go-ahead outstanding',
      'will approve', 'must approve', 'to be approved',
      'unapproved', 'needs approbation',
    ]) {
      assert.equal(isPlaceholderText(text), true, text);
      assert.equal(dispositionSuppresses(accepted({
        outcomeReason: text })), false, text);
    }
    assert.equal(isPlaceholderText(
      'needs sanction; guard rejects cross-tenant ' +
      'requests in staging'), false);
    assert.match(validateFindings(doc([accepted({
      outcomeReason: 'needs sanction' })])).join('\n'),
      /outcomeReason is a placeholder/);
  });
});

describe('M3 collective/company/title/mailbox owners', () => {
  it('collective, company, title, mailbox owners reject', () => {
    for (const owner of [
      'Payments Alliance', 'Payments Coalition',
      'Payments Consortium', 'Payments Federation',
      'Payments Network', 'Payments Community',
      'Payments Forum', 'Payments Clan', 'Payments Circle',
      'Payments Cohort',
      'Foobar Kft', 'Foobar d.o.o.', 'Foobar Sp. z o.o.',
      'Foobar KK', 'Foobar GK',
      'Chief Strategy Officer', 'Head of Innovation',
      'Head of Delivery', 'Delivery Manager',
      'Change Manager',
      'cert@acme.com', 'psirt@acme.com',
      'disclosure@acme.com', 'vuln@acme.com',
      'securityteam@acme.com', 'purple-team@acme.com',
      'Jane unapproved', 'Jane unpermitted',
      'Jane unconsented', 'Jane unauthorised2',
      'Jane unauthorized2',
      // Decided + pinned: one name glued to a collective/
      // org word is laundering, not a surname.
      'Alice Security', 'Bob Team',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    const entry = accepted({ outcomeOwner: 'Payments Alliance' });
    assert.equal(dispositionSuppresses(entry), false);
    assert.ok(validateFindings(doc([entry])).length > 0);
    assert.equal(gateFindings(doc([entry])).exitCode, 1);
  });

  it('separated named persons and surnames stay valid', () => {
    for (const owner of [
      'Payments Team (Alice Chen)', 'Blue Team (Alice)',
      'Payments Team, Alice Chen',
      'Payments Alliance (Alice Chen)',
      'Alice Chen (Blue Team)',
      'Bob Sales', 'Alice Co', 'alice@company.com',
      'Alice Chen',
    ]) {
      assert.equal(validOwner(owner), true, owner);
    }
    assert.equal(dispositionSuppresses(accepted({
      outcomeOwner: 'Payments Alliance (Alice Chen)' })), true);
  });
});

describe('M4 disposal and scope phrases', () => {
  it('abstract disposal revokes; routine disposal covers', () => {
    for (const clause of [
      'revoked warrant purged', 'revoked exemption purged',
      'revoked approbation purged', 'revoked blessing purged',
      'revoked warrant records purged',
    ]) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), false, clause);
      assert.equal(isConfirmedText('Status: confirmed. ' +
        clause + '.', '2026-12-24'), false, clause);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` covered, ' + clause }).paths,
        [], clause);
    }
    for (const clause of [
      'expired sessions purged', 'dormant sessions purged',
      'inactive sessions purged', 'revoked tokens purged',
    ]) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), true, clause);
      assert.equal(isConfirmedText('Status: confirmed. ' +
        clause + '.', '2026-12-24'), true, clause);
    }
  });

  it('maintenance/state scope phrases revoke', () => {
    for (const clause of [
      'in maintenance', 'under maintenance',
      'maintenance window', 'mothballed', 'dormant',
      'inactive', 'caretaker mode',
    ]) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), false, clause);
      assert.equal(isConfirmedText(
        'Status: confirmed. ' + clause + '.', '2026-12-24'),
        false, clause);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` covered, ' + clause }).paths,
        [], clause);
    }
    // Read-only binds to the claim it predicates
    // ("covered, read-only" / "confirmed, read-only"
    // revoke), not as a structured exclusion rationale.
    assert.equal(scopeCovers('src/a.js covered, read-only',
      'src/a.js'), false);
    assert.deepEqual(exclusionScope(
      { text: '`src/a.js` covered, read-only' }).paths, []);
    assert.equal(isConfirmedText(
      'Status: confirmed, read-only.', '2026-12-24'), false);
    assert.equal(isConfirmedText(
      'Scope: `src/legacy/` category: authz \u2014 read-only. ' +
      'Owner: Alice Chen. Review by: 2027-06-30. ' +
      'Status: confirmed', '2026-12-24'), true);
    assert.equal(dispositionSuppresses(accepted({
      outcomeScope: 'src/a.js covered, in maintenance' })),
      false);
    assert.equal(dispositionSuppresses(accepted()), true);
  });
});

describe('M5 redaction compounds, discussion, lists', () => {
  it('compound and discussion values redact whole', () => {
    const inputs = [];
    for (const name of ['key_string', 'auth_string',
      'code_string', 'link_content', 'url_raw',
      'key_material', 'keyString', 'authString',
      'codeString', 'linkContent', 'urlRaw',
      'my_webhook_url', 'prod_auth_value', 'app_code_value',
      'my_key_value']) {
      inputs.push(name + '=' + VALUE, name + ': ' + VALUE,
        name + ' ' + VALUE);
    }
    for (const phrase of ['code audit', 'key management',
      'auth policy', 'token lifecycle', 'secret management',
      'webhook_url parsing', 'key-value pair']) {
      inputs.push(phrase + ' ' + VALUE);
    }
    for (const sep of [' then ', ' plus ']) {
      for (const name of ['codes:', 'keys:', 'links:',
        'urls:', 'token:', 'auth:']) {
        inputs.push(name + ' ' + VALUE + sep + VALUE + '2');
      }
    }
    for (const input of inputs) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      assert.ok(out.includes('[redacted]'), input + ' -> ' + out);
    }
  });

  it('prose stays verbatim', () => {
    for (const prose of [
      'code review policy', 'key escrow ceremony',
      'webhook_url parsing reviewed',
      'key-value pair documented',
      'code coverage report', 'token rotation policy',
      'key management policy', 'auth policy reviewed',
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
  it('bare stems and tail laundering are secret-named', () => {
    const secret = [];
    for (const stem of ['totp', 'mfa', '2fa', 'passcode',
      'private', 'salt']) {
      for (const ext of ['md', 'css']) {
        secret.push(stem + '.' + ext);
      }
    }
    for (const stem of ['signing-key', 'encryption-key',
      'master-key', 'auth-key', 'key-pair', 'ssh-key',
      'deploy-key']) {
      secret.push(stem + '.md');
    }
    secret.push(
      '％63redentials.json', 'src/％63redentials.json',
      'tokens.css.txt', 'tokens.css.json',
      'my-tokens.css.bak', 'design-tokens.scss.old',
      'tokens.less.txt', 'tokens.css.map.txt',
      'auth/tokens.css', 'x/auth/tokens.css',
      'src/auth/credentials.css', 'credentials.md',
      'password.html');
    for (const name of secret) {
      assert.equal(isSecretCitationPath(name), true, name);
    }
    for (const name of ['totp.md', 'salt.css', 'key-pair.md',
      'tokens.css.txt']) {
      assert.equal(SECRET_NAME.test(name), true, name);
    }
    const uriOf = (file) => toSarif(doc([finding({ file })]))
      .runs[0].results[0].locations[0].physicalLocation
      .artifactLocation.uri;
    assert.equal(uriOf('src/％63redentials.json'),
      '[redacted-path]');
    assert.equal(uriOf('src/a.js'), 'src/a.js');
  });

  it('design tokens and auth pages stay citable', () => {
    const citable = [];
    for (const stem of ['tokens', 'design-tokens',
      'theme-tokens']) {
      for (const ext of ['json', 'yaml', 'toml']) {
        citable.push(stem + '.' + ext);
      }
    }
    for (const prefix of ['app', 'base', 'core', 'global',
      'semantic', 'component', 'palette', 'auth']) {
      citable.push(prefix + '-tokens.css');
    }
    for (const dir of ['app', 'lib', 'frontend', 'src',
      'components', 'packages', 'ui']) {
      citable.push(dir + '/auth/tokens.css');
    }
    citable.push('x/src/auth/tokens.css', 'tokens.css',
      'design-tokens.css', 'tokens.css.map', 'my-tokens.css',
      'cookie-consent.css', 'src/token.rs',
      'signup-auth.html', 'auth-login.html',
      'forgot-password.html', 'password-login.html');
    for (const prefix of ['login', 'signin', 'enter',
      'create', 'set', 'update', 'confirm', 'new']) {
      citable.push(prefix + '-password.html');
    }
    for (const name of citable) {
      assert.equal(isSecretCitationPath(name), false, name);
    }
    for (const name of ['tokens.json', 'auth-tokens.css',
      'login-password.html', 'signup-auth.html']) {
      assert.equal(SECRET_NAME.test(name), false, name);
    }
  });
});

describe('M7 control wrapper aliases and dead forms', () => {
  const registry = (file, lineStart = 1) => ({ controls: [{
    id: 'require-owner', name: 'requireOwner',
    kind: 'authz-guard', file, lineStart, scope: 'records',
  }] });
  it('wrapper-arg aliases and dead forms reject', () => {
    const root = tempRepo();
    const mentions = [
      'const requireOwner = wrap(guard.requireOwner);\n',
      'const requireOwner = identity(guard.requireOwner);\n',
      'const requireOwner = memoize(guard.requireOwner);\n',
      'const requireOwner = bind(guard.requireOwner);\n',
      'if (0|0) { function requireOwner() {} }\n',
      'if (0&1) { function requireOwner() {} }\n',
      'if (1^1) { function requireOwner() {} }\n',
      'if (~-1) { function requireOwner() {} }\n',
      'if (.0) { function requireOwner() {} }\n',
      'const requireOwner = false ? function ' +
        'requireOwner() {} : null;\n',
    ];
    mentions.forEach((content, at) => {
      const file = 'src/mention-' + at + '.js';
      write(root, file, content);
      assert.equal(checkControls(root, registry(file)).length, 1,
        content);
    });
  });

  it('factories and Go return forms accept', () => {
    const root = tempRepo();
    const definitions = [
      'const requireOwner = wrap(makeGuard());\n',
      'const requireOwner = makeGuard();\n',
      'func requireOwner(req) func(bool) bool { return nil }\n',
      'func requireOwner(req) *[]Guard { return nil }\n',
      'func requireOwner(req) <-chan<-chan bool { return nil }\n',
      'function requireOwner(req) {}\n',
      'if (1|0) { function requireOwner() {} }\n',
      'const requireOwner = false ? null : function ' +
        'requireOwner() {};\n',
    ];
    definitions.forEach((content, at) => {
      const file = 'src/def-' + at + '.js';
      write(root, file, content);
      assert.deepEqual(checkControls(root, registry(file)), [],
        content);
    });
  });
});

describe('S4 shared symlinkedRoot helper', () => {
  it('lib helper judges every spelling; scanner exits 64', () => {
    const base = fs.mkdtempSync(
      path.join(os.tmpdir(), 'loupe-r32a-root-'));
    const real = path.join(base, 'real');
    fs.mkdirSync(path.join(real, 'src'), { recursive: true });
    fs.writeFileSync(path.join(real, 'src', 'a.js'),
      'export const a = 1;\n');
    const link = path.join(base, 'link');
    fs.symlinkSync(real, link, 'dir');
    assert.equal(symlinkedRoot(link), true);
    assert.equal(symlinkedRoot(link + '/'), true);
    assert.equal(symlinkedRoot(path.join(link, '.')), true);
    assert.equal(symlinkedRoot(
      path.join(link, 'src', '..')), true);
    assert.equal(symlinkedRoot(real), false);
    const parentLink = path.join(base, 'parent-link');
    fs.symlinkSync(base, parentLink, 'dir');
    // PR #19 r2: intermediate symlink components refuse too.
    assert.equal(symlinkedRoot(
      path.join(parentLink, 'real')), true);
    const script = path.join(__dirname, '..', 'scripts',
      'scanner-leads.js');
    const run = (args) => spawnSync(process.execPath,
      [script, ...args], { encoding: 'utf8' });
    for (const root of [link, link + '/',
      path.join(link, '.'), path.join(link, 'src', '..')]) {
      const linked = run(['detect', '--root', root]);
      assert.equal(linked.status, 64,
        root + ': ' + linked.stdout + linked.stderr);
      assert.match(linked.stderr, /--root is a symlink/);
    }
    assert.equal(run(['detect', '--root', real]).status, 10);
    assert.equal(run(['detect', '--root',
      path.join(parentLink, 'real')]).status, 64);
    const readme = fs.readFileSync(path.join(__dirname, '..',
      'README.md'), 'utf8');
    assert.match(readme, /bare secret stem/i);
    assert.match(readme, /symlinkedRoot/);
    assert.match(readme, /design-token/);
    const model = fs.readFileSync(path.join(__dirname, '..',
      'docs', 'security-model.md'), 'utf8');
    assert.match(model, /symlinked `--root` is refused/);
    assert.match(model, /Payments Team \(Alice Chen\)/);
    assert.match(model, /src\/auth\/tokens\.css/);
    assert.match(model, /symlinkedRoot/);
  });
});
