'use strict';

// Round 31 Group A regressions: placeholder rescue clauses
// need an evidence noun + real verb (stuffed lists, fake
// subjects, split deferrals, copula stuffing reject;
// five-token and risk-acceptance clauses stay valid),
// attestation deferral forms, collective/org/title/
// mailbox owners and name-token laundering vs separated
// named persons and two-character surnames, scope phrases
// and abstract disposal vs routine lifecycle disposal,
// compound/discussion/list redaction vs prose tails,
// bare secret stems vs the widened design-token exception
// and quadruple percent-encoding, control fetch aliases
// and dead constants vs factories/Go returns/generics,
// and symlinked --root refusal in scanner-leads. Each bad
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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r31a-'));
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

describe('M1 placeholder rescue needs evidence', () => {
  it('stuffed, fake-subject, split, copula forms reject', () => {
    for (const text of [
      'awaiting review; alpha bravo charlie deltas echos foxtrots',
      'needs proof; banana dances purple elephants during midnight',
      'awaiting review; stuff things items widgets gadgets gizmos',
      'awaiting review; coffee tastes better with oat milk today',
      'unknown guard rejects cross-tenant requests in staging',
      'nobody guard rejects cross-tenant requests in staging',
      'fake guard rejects cross-tenant requests in staging',
      'needs; proof guard rejects cross-tenant requests in staging',
      'needs, proof, guard rejects cross-tenant requests in staging',
      'evidence missing from banana is ownership banana',
      'evidence missing from logs is the ownership',
    ]) {
      assert.equal(isPlaceholderText(text), true, text);
      const entry = accepted({ outcomeReason: text });
      assert.equal(dispositionSuppresses(entry), false, text);
      assert.equal(gateFindings(doc([entry])).exitCode, 1, text);
    }
    assert.match(validateFindings(doc([accepted({
      outcomeReason: 'awaiting review; alpha bravo charlie ' +
        'deltas echos foxtrots' })])).join('\n'),
      /outcomeReason is a placeholder/);
  });

  it('evidence clauses and risk acceptance stay valid', () => {
    for (const text of [
      'awaiting review; guard rejects cross-tenant ' +
        'requests in staging',
      'needs proof; guard blocks cross tenant requests',
      'awaiting review; we accept this risk until ' +
        'migration completes',
      'owner accepts residual risk for now',
      'evidence missing from logs is the defect',
      'needs review; middleware enforces tenant isolation ' +
        'on every route',
      'awaiting signoff, rate limiter throttles login ' +
        'attempts per account',
    ]) {
      assert.equal(isPlaceholderText(text), false, text);
    }
    assert.equal(dispositionSuppresses(accepted({
      outcomeReason: 'needs proof; guard blocks cross ' +
        'tenant requests' })), true);
    assert.equal(gateFindings(doc([accepted()])).exitCode, 0);
  });

  it('attestation deferral forms reject', () => {
    const forms = [];
    for (const noun of ['attestation', 'ratification',
      'authorization', 'authorisation', 'permission',
      'consent', 'clearance', 'endorsement']) {
      forms.push('needs ' + noun, 'requires ' + noun,
        'awaiting ' + noun, noun + ' required',
        noun + ' outstanding');
    }
    forms.push('will attest', 'will ratify', 'must ratify',
      'must attest', 'to be ratified', 'to be attested',
      'will be endorsed', 'unattested', 'unratified',
      'unendorsed');
    for (const text of forms) {
      assert.equal(isPlaceholderText(text), true, text);
      assert.equal(dispositionSuppresses(accepted({
        outcomeReason: text })), false, text);
    }
    assert.equal(isPlaceholderText(
      'needs attestation; guard rejects cross-tenant ' +
      'requests in staging'), false);
  });
});

describe('M3 collective/org/title owners', () => {
  it('collective, org, title, mailbox owners reject', () => {
    for (const owner of [
      'Payments Crew', 'Payments Guild', 'Payments Chapter',
      'Payments Tribe', 'Payments Unit', 'Payments Function',
      'Security Guild', 'Security Collective', 'AppSec Guild',
      'Engineering Chapter',
      ...['Technologies', 'Systems', 'Solutions', 'Labs',
        'Holdings', 'Group', 'Partners', 'Associates',
        'Consulting', 'Software', 'Security', 'LLP', 'SAS',
        'NV', 'AB', 'Oy', 'SDN BHD', 'DMCC']
        .map((suffix) => 'Foobar ' + suffix),
      'Chief Technology Officer', 'Chief Operating Officer',
      'Chief Financial Officer', 'Chief Revenue Officer',
      'Head of Security', 'Head of Engineering',
      'Managing Director', 'General Counsel', 'Chief Counsel',
      'Data Protection Officer', 'Scrum Master', 'Agile Coach',
      'Shift Lead',
      'secops@acme.com', 'devsecops@acme.com',
      'csirt@acme.com', 'abuse@acme.com',
      'hostmaster@acme.com', '@acme/secops',
      'uninspected2', 'unexamined2', 'unaudited2',
      'unassessed2', 'unevaluated2', 'unproven2', 'xxxx2',
      'Jane unendorsed', 'Jane unattested',
      'a b', 'x y', '1 2', 'ß', 'Payments Team AB',
      'Alice Payments Team', 'Team Alice', 'Alice Team',
      'alice-team', 'team-alice', 'Corp Alice', 'Alice Acme',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    const entry = accepted({ outcomeOwner: 'Payments Guild' });
    assert.equal(dispositionSuppresses(entry), false);
    assert.ok(validateFindings(doc([entry])).length > 0);
    assert.equal(gateFindings(doc([entry])).exitCode, 1);
  });

  it('separated named persons and surnames stay valid', () => {
    for (const owner of [
      'Payments Team (Alice Chen)', 'Blue Team (Alice)',
      'Payments Team, Alice Chen', 'Alice Chen (Blue Team)',
      'Bob Sales', 'Alice Co', 'Alice Eu', 'Alice Us',
      'Alice Uk', 'Alice It', 'Alice Hr', 'jd', 'ab',
      'Alice Chen', 'J Chen', 'Alice (Acme Inc)',
      'Alice - Security team lead', 'alice@company.com',
    ]) {
      assert.equal(validOwner(owner), true, owner);
    }
    assert.equal(dispositionSuppresses(accepted({
      outcomeOwner: 'Payments Team (Alice Chen)' })), true);
  });
});

describe('M4 scope phrases and disposal', () => {
  it('scope phrases revoke scope/confirmation/exclusion', () => {
    for (const clause of [
      'closing down', 'closed down', 'decommissioned',
      'decommissioning', 'maintenance mode', 'descoped',
      'on ice', 'backburner', 'deprioritized',
      'grandfathered',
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
    assert.equal(dispositionSuppresses(accepted({
      outcomeScope: 'src/a.js covered, maintenance mode' })),
      false);
    assert.equal(dispositionSuppresses(accepted()), true);
  });

  it('abstract disposal revokes; routine disposal covers', () => {
    for (const clause of [
      'revoked ratification purged',
      'revoked certification purged',
      'revoked undertaking purged',
      'revoked dispensation purged',
      'revoked accreditation purged',
      'revoked charter purged',
      'revoked covenant purged',
      'revoked ratification records purged',
      'old approvals purged', 'old confirmation destroyed',
      'old grants purged',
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
      'expired grants purged', 'revoked permissions removed',
      'expired access tokens purged', 'expired files deleted',
      'revoked grant tokens purged',
      'expired session tokens purged',
      'revoked access tokens purged', 'expired sessions purged',
      'revoked tokens purged', 'deprecated API removed',
      'old sessions terminated after timeout',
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

describe('M5 redaction compounds, discussion, lists', () => {
  it('compound and discussion values redact whole', () => {
    const inputs = [];
    for (const name of ['key_value', 'auth_value', 'code_value',
      'link_value', 'uri_value', 'url_value', 'key-value',
      'code-data', 'webhook_url', 'signed_url', 'redirect_uri',
      'redirect_url', 'download_link', 'share_link', 'auth_url',
      'callback_url', 'db_uri', 'db_code', 'promo_code',
      'coupon_code']) {
      inputs.push(name + '=' + VALUE, name + ': ' + VALUE,
        name + ' ' + VALUE);
    }
    for (const name of ['codeText', 'linkText', 'uriText',
      'urlText', 'keyText', 'authText']) {
      inputs.push(name + '=' + VALUE);
    }
    for (const sep of [' ', '/', '|', ' and ']) {
      for (const name of ['codes:', 'keys:', 'links:', 'urls:',
        'token:', 'auth:']) {
        inputs.push(name + ' ' + VALUE + sep + VALUE + '2');
      }
    }
    inputs.push(
      'codes ' + VALUE + ' ' + VALUE + '2',
      'key-value: ' + VALUE,
      'signing keys are ' + VALUE,
      'code review ' + VALUE,
      'key ceremony ' + VALUE,
      'auth flow ' + VALUE,
      'token rotation ' + VALUE);
    for (const input of inputs) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      assert.ok(out.includes('[redacted]'), input + ' -> ' + out);
    }
  });

  it('prose stays verbatim and tails are not eaten', () => {
    for (const prose of [
      'code review policy', 'code coverage report',
      'link checker report', 'url encoding reviewed',
      'auth middleware reviewed', 'key escrow ceremony',
      'code signing certificate', 'token rotation policy',
      'auth flow reviewed', 'signing keys ceremony notes',
      'key-value pair documented',
      'webhook_url parsing reviewed',
    ]) {
      assert.equal(sanitizeText(prose), prose, prose);
    }
    const tail = sanitizeText(
      'token: ' + VALUE + ' rotation policy reviewed');
    assert.ok(!tail.includes(VALUE), tail);
    assert.ok(tail.includes('rotation policy reviewed'), tail);
    const comma = sanitizeText('password: ' + VALUE + ', rotation');
    assert.ok(!comma.includes(VALUE), comma);
    assert.ok(comma.includes('rotation'), comma);
  });
});

describe('M6 secret stems and design-token exception', () => {
  it('bare stems are secret-named', () => {
    for (const name of [
      'pin.md', 'cvv.md', 'psk.md', 'session.css',
      'cookie.css', 'key.css', 'seed.css', 'bearer.css',
      'shadow.css', 'key.md', 'seed.md', 'cookie.md',
      'session.md', 'bearer.md', 'auth/tokens.css',
      '%25252563redentials.json',
      'src/%25252563redentials.json',
    ]) {
      assert.equal(isSecretCitationPath(name), true, name);
    }
    for (const name of ['pin.md', 'session.css', 'key.md']) {
      assert.equal(SECRET_NAME.test(name), true, name);
    }
    const uriOf = (file) => toSarif(doc([finding({ file })]))
      .runs[0].results[0].locations[0].physicalLocation
      .artifactLocation.uri;
    assert.equal(uriOf('src/%25252563redentials.json'),
      '[redacted-path]');
    assert.equal(uriOf('src/a.js'), 'src/a.js');
  });

  it('design tokens and suffixed/source names stay citable', () => {
    for (const name of [
      'tokens.sass', 'tokens.less', 'design-tokens.sass',
      'design-tokens.less', 'my-tokens.css', 'brand-tokens.css',
      'color-tokens.css', 'spacing-tokens.scss',
      'tokens.css.map', 'src/auth/tokens.css',
      'forgot-password.html', 'reset-password.html',
      'change-password.html', 'password-login.html',
      'tokens.css', 'design-tokens.css', 'cookie-consent.css',
      'keyboard.txt', 'src/token.rs', 'docs/100%.md',
      ...['gleam', 'agda', 'wat', 'cob', 'fe', 'odin', 'pony',
        'roc', 'thy'].map((ext) => 'token.' + ext),
    ]) {
      assert.equal(isSecretCitationPath(name), false, name);
    }
    for (const name of ['tokens.sass', 'my-tokens.css',
      'tokens.css.map', 'forgot-password.html', 'token.gleam']) {
      assert.equal(SECRET_NAME.test(name), false, name);
    }
    assert.equal(isSecretCitationPath(
      'src/auth/credentials.css'), true);
    assert.equal(isSecretCitationPath('auth/tokens.css'), true);
  });
});

describe('M7 control fetch aliases and dead constants', () => {
  const registry = (file, lineStart = 1) => ({ controls: [{
    id: 'require-owner', name: 'requireOwner',
    kind: 'authz-guard', file, lineStart, scope: 'records',
  }] });
  it('fetch aliases and dead if forms reject', () => {
    const root = tempRepo();
    const mentions = [
      'const requireOwner = Reflect.get(guard, "requireOwner");\n',
      'const requireOwner = Object.assign(guard.requireOwner);\n',
      'const requireOwner = makeGuard().requireOwner;\n',
      'const requireOwner = guard.requireOwner\n.call(guard);\n',
      'const requireOwner =\n guard.requireOwner || fallback;\n',
      'if (0n) { function requireOwner() {} }\n',
      'if (0x0) { function requireOwner() {} }\n',
      'if (1-1) { function requireOwner() {} }\n',
      'if (void 0) { function requireOwner() {} }\n',
    ];
    mentions.forEach((content, at) => {
      const file = 'src/mention-' + at + '.js';
      write(root, file, content);
      assert.equal(checkControls(root, registry(file)).length, 1,
        content);
    });
  });

  it('factories and Go return/generic forms accept', () => {
    const root = tempRepo();
    const definitions = [
      'const requireOwner = makeGuard();\n',
      'func requireOwner(req) []string { return nil }\n',
      'func requireOwner(req) *Guard { return nil }\n',
      'func requireOwner(req) chan bool { return nil }\n',
      'func requireOwner[T any](req T) bool { return true }\n',
      'function requireOwner(req) {}\n',
      'if (1) { function requireOwner() {} }\n',
    ];
    definitions.forEach((content, at) => {
      const file = 'src/def-' + at + '.js';
      write(root, file, content);
      assert.deepEqual(checkControls(root, registry(file)), [],
        content);
    });
  });
});

describe('scanner-leads symlinked --root refusal', () => {
  it('every root command exits 64; real root passes', () => {
    const base = fs.mkdtempSync(
      path.join(os.tmpdir(), 'loupe-r31a-root-'));
    const real = path.join(base, 'real');
    fs.mkdirSync(path.join(real, 'src'), { recursive: true });
    fs.writeFileSync(path.join(real, 'src', 'a.js'),
      'export const a = 1;\n');
    const link = path.join(base, 'link');
    fs.symlinkSync(real, link, 'dir');
    const script = path.join(__dirname, '..', 'scripts',
      'scanner-leads.js');
    const run = (args) => spawnSync(process.execPath,
      [script, ...args], { encoding: 'utf8' });
    for (const args of [
      ['detect', '--root', link],
      ['config-audit', '--root', link],
      ['ingest', '--root', link],
      ['canary-fixture', '--root', link],
      ['controls', 'validate', '--root', link],
      ['canary', '--root', link, '--sarif',
        path.join(base, 'nope.sarif'),
        '--expect-file', 'src/a.js'],
    ]) {
      const linked = run(args);
      assert.equal(linked.status, 64,
        args.join(' ') + ': ' + linked.stdout + linked.stderr);
      assert.match(linked.stderr, /--root is a symlink/);
    }
    assert.equal(run(['detect', '--root', real]).status, 10);
    const parentLink = path.join(base, 'parent-link');
    fs.symlinkSync(base, parentLink, 'dir');
    // PR #19 r2: intermediate symlink components refuse too.
    assert.equal(run(['detect', '--root',
      path.join(parentLink, 'real')]).status, 64);
    const readme = fs.readFileSync(path.join(__dirname, '..',
      'README.md'), 'utf8');
    assert.match(readme, /bare secret stem/i);
    assert.match(readme, /any component is a symlink/);
    assert.match(readme, /design-token/);
    assert.match(readme, /every checker CLI \([^)]*scanner-leads/);
    const model = fs.readFileSync(path.join(__dirname, '..',
      'docs', 'security-model.md'), 'utf8');
    assert.match(model, /symlinked `--root` is refused/);
    assert.match(model, /Payments Team \(Alice Chen\)/);
    assert.match(model, /src\/auth\/tokens\.css/);
  });
});
