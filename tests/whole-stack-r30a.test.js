'use strict';

// Round 30 Group A regressions: placeholder laundering by
// noun/verb stuffing vs separator-delimited full clauses,
// placeholder/team/org/title owners and single-character
// owners, scope qualifier phrases, abstract disposal
// laundering vs routine lifecycle clauses, bare-name
// redaction (code/link/uri/url/key/auth, camel/digit/plural
// and value forms, lists) vs prose, secret names (auth
// data, bare stems on document/data/shell extensions,
// design-token exception, credential-store pairs,
// percent-encoded names, new source extensions), control
// .call/.apply aliases and dead if/for vs generators and
// Go return types, and symlinked --root refusal. Each bad
// case is paired with a legit/benign control.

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

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r30a-'));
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
const doc = (findings, extra = {}) => ({ version: 1, findings, ...extra });
const accepted = (overrides = {}) => finding({
  outcome: 'accepted-risk', outcomeReason: 'owner accepts it',
  outcomeOwner: 'Alice Chen', outcomeExpiresAt: FUTURE,
  outcomeScope: 'src/a.js', ...overrides,
});

describe('M1 placeholder laundering vs full clauses', () => {
  it('stuffed deferrals reject and suppress nothing', () => {
    for (const text of [
      'needs proof ownership', 'awaiting approval ownership',
      'will check ownership', 'must verify token',
      'pending review token', 'fake reason ownership',
      'evidence missing ownership',
      'sign-off required ownership',
      'needs proof handler returns',
      'awaiting approval guard blocks',
      'will validate handler denies',
      'awaiting review guard blocks',
      'needs sign-off handler checked',
      'to be verified guard blocks sink',
      'needs proof; guard blocks sink',
      'awaiting review guard rejects cross-tenant ' +
        'requests in staging',
    ]) {
      assert.equal(isPlaceholderText(text), true, text);
      const entry = accepted({ outcomeReason: text });
      assert.equal(dispositionSuppresses(entry), false, text);
      assert.equal(gateFindings(doc([entry])).exitCode, 1, text);
    }
    assert.match(validateFindings(doc([accepted({
      outcomeReason: 'needs proof ownership' })])).join('\n'),
      /outcomeReason is a placeholder/);
    assert.equal(dispositionSuppresses(accepted()), true);
    assert.equal(gateFindings(doc([accepted()])).exitCode, 0);
  });

  it('defect, short, and full-clause evidence stay valid', () => {
    for (const text of [
      'not checked ownership', 'no check in handler',
      'no proof owner consented', 'to verify tenant isolation',
      'missing evidence in audit log',
      'evidence missing from logs is the defect',
      'awaiting review; guard rejects cross-tenant ' +
        'requests in staging',
      'needs review; middleware enforces tenant isolation ' +
        'on every route',
      'awaiting signoff, rate limiter throttles login ' +
        'attempts per account',
      'guard rejects cross-tenant requests in staging; ' +
        'awaiting review',
      'owner accepts the residual risk',
    ]) {
      assert.equal(isPlaceholderText(text), false, text);
    }
    assert.equal(dispositionSuppresses(accepted({
      outcomeReason: 'awaiting review; guard rejects ' +
        'cross-tenant requests in staging' })), true);
  });
});

describe('M2 placeholder/team/org/title owners', () => {
  it('placeholder, team, org, and title owners reject', () => {
    for (const owner of [
      'todo', 'wip', 'xxx', 'unreviewed', 'unchecked',
      'skipped', 'deferred', 'assumed', 'postponed',
      'untested', 'awaited', 'unvalidated', 'todo123',
      'wip3', 'xxx123', 'Jane todo', 'Jane wip',
      'sec-team', 'app-sec', 'dev-team', 'eng-team',
      'Acme', 'Acme Corp', 'Acme Inc', 'Acme LLC',
      'Acme Ltd', 'Acme GmbH', 'Acme security team',
      '@acme/security-team', 'sec@acme.com',
      'Chief Information Security Officer', 'Vice President',
      'General Manager', 'Payments Team',
      'Acme Security Team', 'payments-team@company.com',
      'payments-oncall@company.com', '@acme/payments-team',
      'Foobar Corp',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    const entry = accepted({ outcomeOwner: 'Payments Team' });
    assert.equal(dispositionSuppresses(entry), false);
    assert.ok(validateFindings(doc([entry])).length > 0);
    assert.equal(gateFindings(doc([entry])).exitCode, 1);
  });

  it('named owners, surnames, and Unicode names stay valid', () => {
    for (const owner of [
      'Alice Chen', 'Alice (Engineering)', 'Alice (Blue Team)',
      'Alice (Office of the CISO)', 'Bob Sales', 'Henry Cloud',
      'می‌خواهم', 'Alice 👩‍💻', '田中太郎',
      'alice@company.com', 'Alice (Acme Inc)',
      'Alice - Security team lead',
    ]) {
      assert.equal(validOwner(owner), true, owner);
    }
    assert.equal(dispositionSuppresses(accepted()), true);
  });

  it('bare one-character ASCII rejects; initials accept', () => {
    for (const owner of ['x', 'a', 'j']) {
      assert.equal(validOwner(owner), false, owner);
    }
    for (const owner of ['ab', 'jd', 'J Chen', '田']) {
      assert.equal(validOwner(owner), true, owner);
    }
  });
});

describe('M3 scope phrases and abstract disposal', () => {
  it('qualifier phrases revoke scope/confirmation/exclusion', () => {
    for (const clause of [
      'shut down', 'rolled back', 'dead letter', 'wind down',
      'winding down', 'roll back',
    ]) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), false, clause);
      assert.equal(scopeCovers('src/a.js ' + clause,
        'src/a.js'), false, clause);
      assert.equal(isConfirmedText(
        'Status: confirmed. ' + clause + '.', '2026-12-24'),
        false, clause);
      assert.equal(isConfirmedText(
        'Status: confirmed, ' + clause, '2026-12-24'),
        false, clause);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` covered, ' + clause }).paths,
        [], clause);
    }
    assert.equal(dispositionSuppresses(accepted({
      outcomeScope: 'src/a.js covered, shut down' })), false);
    assert.equal(dispositionSuppresses(accepted()), true);
  });

  it('abstract disposal revokes; routine lifecycle covers', () => {
    for (const clause of [
      'revoked approvals purged', 'revoked decision deleted',
      'expired coverage purged', 'withdrawn consent removed',
      'invalid confirmation destroyed',
      'revoked approvals documented',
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
      'deprecated API removed', 'stale cache checked',
      'denial paths tested', 'expired sessions purged',
      'revoked tokens purged', 'stale tokens rotated weekly',
      'stale cache entries are evicted hourly',
      'old sessions terminated after timeout',
      'denied requests logged for audit',
      'invalid credentials rejected',
    ]) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), true, clause);
      assert.equal(isConfirmedText('Status: confirmed. ' +
        clause + '.', '2026-12-24'), true, clause);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` covered, ' + clause }).paths,
        ['src/a.js'], clause);
    }
  });
});

describe('M4 redaction bare names, lists, prose', () => {
  it('code/link/uri/url/key/auth forms redact whole', () => {
    const inputs = [];
    for (const name of ['code', 'link', 'uri']) {
      inputs.push(name + '=' + VALUE, name + ':' + VALUE,
        name + ' ' + VALUE, name + ' is ' + VALUE);
    }
    inputs.push(
      'url=' + VALUE, 'url ' + VALUE, 'url is ' + VALUE,
      'key ' + VALUE, 'auth ' + VALUE,
      'keyValue=' + VALUE, 'authValue=' + VALUE,
      'codeValue=' + VALUE, 'linkValue=' + VALUE,
      'uriValue=' + VALUE, 'urlValue=' + VALUE,
      'key2=' + VALUE, 'keyValue ' + VALUE,
      'key value ' + VALUE, 'auth value ' + VALUE,
      'code value ' + VALUE, 'link value ' + VALUE,
      'uri value ' + VALUE, 'url value ' + VALUE,
      'signing keys ' + VALUE, 'master keys ' + VALUE,
      'database urls ' + VALUE, 'dbUrl=' + VALUE,
      'dbUrl ' + VALUE,
      'password: ' + VALUE + '; ' + VALUE + '2',
      'codes: ' + VALUE + ', ' + VALUE + '2',
      'token=' + VALUE + '; ' + VALUE + '2');
    for (const input of inputs) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      assert.ok(out.includes('[redacted]'), input + ' -> ' + out);
    }
  });

  it('prose after credential names stays verbatim', () => {
    for (const prose of [
      'token rotation policy', 'secret scanning enabled',
      'csrf token rotation policy', 'key rotation policy',
      'code review policy', 'master key ceremony notes',
      'session key derivation reviewed',
      'pass phrase length policy', 'token~rotation policy',
      'password/policy page', 'link expiry policy',
      'uri parsing reviewed', 'url parsing reviewed',
      'auth flow reviewed', 'signing keys ceremony notes',
      'database urls parsing reviewed',
      'dbUrl parsing reviewed', 'key value rotation policy',
    ]) {
      assert.equal(sanitizeText(prose), prose, prose);
    }
    const out = sanitizeText(
      'password: ' + VALUE + '; rotation policy reviewed');
    assert.ok(!out.includes(VALUE), out);
    assert.ok(out.includes('rotation policy reviewed'), out);
  });
});

describe('M5 secret names, pairs, encodings, source exts', () => {
  it('auth data and bare stems are secret-named', () => {
    for (const name of [
      'authdata', 'authdata.txt', 'authData.txt', 'auth.txt',
      'auth.yaml', 'auth.yml', 'auth/value.txt',
      'auth/config.json', 'auth/data.json', 'auth/creds.txt',
      'auth/store.txt', '2facode.txt',
      'credentials.markdown', 'credentials.htm',
      'credentials.scss', 'credentials.ps1',
      'credentials.fish', 'credentials.bat',
      'credentials.cmd', 'token.fish', 'token.ps1',
      'secret.bat', 'passphrase.md', 'mnemonic.md',
      'wallet.md', 'otp.md', 'jwt.md', 'magic-link.md',
      'recovery-codes.md', 'seed-phrase.md',
      'docker/config.yaml', 'docker/config.yml',
      'gh/hosts.json', 'gh/hosts',
      'src/%63redentials.json', 'src/cred%65ntials.json',
    ]) {
      assert.equal(isSecretCitationPath(name), true, name);
    }
    for (const name of [
      'authdata.txt', 'auth.txt', 'credentials.markdown',
      'credentials.ps1', 'token.fish', 'passphrase.md',
      'otp.md', 'magic-link.md', 'recovery-codes.md',
    ]) {
      assert.equal(SECRET_NAME.test(name), true, name);
    }
    const uriOf = (file) => toSarif(doc([finding({ file })]))
      .runs[0].results[0].locations[0].physicalLocation
      .artifactLocation.uri;
    assert.equal(uriOf('src/%63redentials.json'),
      '[redacted-path]');
    assert.equal(uriOf('src/cred%65ntials.json'),
      '[redacted-path]');
    assert.equal(uriOf('src/a.js'), 'src/a.js');
  });

  it('design tokens and suffixed/source names stay citable', () => {
    assert.equal(isSecretCitationPath('password.html'), true);
    assert.equal(isSecretCitationPath('credentials.html'), true);
    for (const name of [
      'tokens.css', 'token.css', 'design-tokens.css',
      'tokens.scss', 'token.scss', 'password-login.html',
      'secretary.txt', 'keyboard.txt', 'monkey.txt',
      'tokenizer.txt', 'auth-token.js', 'credential-store.js',
      'password-policy.md', 'token-guide.md',
      'secret-santa.md', 'cookie-consent.css',
      'tokenValue.md', 'src/token.rs', 'src/token.fish',
      'src/token.ps1', 'docker/readme.md',
      'src/auth/session.ts', 'auth.js', 'auth/readme.md',
      'docs/100%.md',
      ...['rkt', 'el', 'awk', 'hbs', 'pug', 'styl', 'purs',
        'lean', 'f90', 'asm', 'scm', 'lisp', 'cl', 'vim',
        'jinja2', 'mustache', 'twig', 'liquid', 'njk', 'idr',
        'vhd', 'ada', 'cairo'].map((ext) => 'token.' + ext),
    ]) {
      assert.equal(isSecretCitationPath(name), false, name);
    }
    for (const name of ['tokens.css', 'design-tokens.css',
      'tokens.scss', 'token.rkt', 'token.cairo']) {
      assert.equal(SECRET_NAME.test(name), false, name);
    }
  });
});

describe('S2 control citations', () => {
  const registry = (file, lineStart = 1) => ({ controls: [{
    id: 'require-owner', name: 'requireOwner',
    kind: 'authz-guard', file, lineStart, scope: 'records',
  }] });
  it('.call/.apply aliases and dead if/for reject', () => {
    const root = tempRepo();
    const mentions = [
      'const requireOwner = guard.requireOwner.call(guard);\n',
      'const requireOwner = guard.requireOwner.apply(guard, []);\n',
      'const requireOwner = existingGuard.call(null);\n',
      'const requireOwner =\n guard.requireOwner.apply(guard, []);\n',
      'exports.requireOwner = guard.requireOwner.call(guard);\n',
      'if ("") { function requireOwner() {} }\n',
      "if ('') { function requireOwner() {} }\n",
      'if (NaN) { function requireOwner() {} }\n',
      'for (let i = 0; i < 0; i++) ' +
        '{ function requireOwner() {} }\n',
      'for (let i = 0; i < 0; i++)\n' +
        'function requireOwner() {}\n',
    ];
    mentions.forEach((content, at) => {
      const file = 'src/mention-' + at + '.js';
      write(root, file, content);
      assert.equal(checkControls(root, registry(file)).length, 1,
        content);
    });
  });

  it('generators, Go return types, factories accept', () => {
    const root = tempRepo();
    const definitions = [
      'function* requireOwner(req) {}\n',
      'async function* requireOwner(req) {}\n',
      'func requireOwner(req) bool {}\n',
      'func requireOwner(req *http.Request) bool ' +
        '{ return true }\n',
      'const requireOwner = makeGuard();\n',
      'const requireOwner = function* (req) {};\n',
      'if ("x") { function requireOwner() {} }\n',
      'for (let i = 0; i < 3; i++) ' +
        '{ function requireOwner() {} }\n',
    ];
    definitions.forEach((content, at) => {
      const file = 'src/def-' + at + '.js';
      write(root, file, content);
      assert.deepEqual(checkControls(root, registry(file)), [],
        content);
    });
  });
});

describe('symlinked --root refusal', () => {
  it('final/intermediate link exits 64; real root passes', () => {
    const base = fs.mkdtempSync(
      path.join(os.tmpdir(), 'loupe-r30a-root-'));
    const real = path.join(base, 'real');
    fs.mkdirSync(path.join(real, 'src'), { recursive: true });
    fs.writeFileSync(path.join(real, 'SECURITY_MODEL.md'), [
      '# Security model', '## Invariants',
      '- **INV-1** Only the owner reads a record. ' +
        'Enforced by `src/a.js`.', '',
    ].join('\n'));
    fs.writeFileSync(path.join(real, 'src', 'a.js'),
      'export const a = 1;\n');
    const link = path.join(base, 'link');
    fs.symlinkSync(real, link, 'dir');
    const script = path.join(__dirname, '..', 'scripts',
      'security-model.js');
    const run = (root) => spawnSync(process.execPath,
      [script, 'check', '--root', root], { encoding: 'utf8' });
    const linked = run(link);
    assert.equal(linked.status, 64, linked.stdout + linked.stderr);
    assert.match(linked.stderr, /--root is a symlink/);
    assert.equal(run(real).status, 0);
    const parentLink = path.join(base, 'parent-link');
    fs.symlinkSync(base, parentLink, 'dir');
    // PR #19 r2+: intermediate symlink components refuse too.
    const intermediate = run(path.join(parentLink, 'real'));
    assert.equal(intermediate.status, 64,
      intermediate.stdout + intermediate.stderr);
    assert.match(intermediate.stderr, /--root is a symlink/);
    const readme = fs.readFileSync(path.join(__dirname, '..',
      'README.md'), 'utf8');
    assert.match(readme, /bare secret stem/i);
    assert.match(readme, /any component is a symlink/);
    assert.match(readme, /design-token/);
    const model = fs.readFileSync(path.join(__dirname, '..',
      'docs', 'security-model.md'), 'utf8');
    assert.match(model, /symlinked `--root` is refused/);
    assert.match(model, /Payments Team/);
  });
});
