'use strict';

// Round 29 Group A regressions: secret run-on/code/link
// siblings, credential-store pair tails, bare secret stems
// on document/data extensions with widened code extensions,
// placeholder smuggling vs short real evidence (claim rule),
// revocation laundering through claim nouns/plurals with
// benign disposal clauses, redaction bare names/operators/
// lists/prose/encodings, bare role owners and laundering,
// invisible Cf siblings, control multiline alias/overload/
// dead-code citations, unknown-name echo redaction, JSON
// parse snippet redaction, not_inspected scope prose, and
// space paths in scope/SARIF. Each bad case is paired with
// a legit/benign control that must stay valid/clean.

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const { validateFindings, validOwner, parseJsonStrict } =
  require('../scripts/findings');
const { isPlaceholderText, isSecretCitationPath,
  isRepoRelativePath, QUALIFIER_NEGATIONS, REVOKED_QUALIFIERS,
  SECRET_NAME, CONTROL_OR_BIDI } = require('../scripts/lib');
const { scopeCovers, dispositionSuppresses } =
  require('../scripts/baseline');
const { sanitizeText, gateFindings, checkControls,
  leadsFromSarif } = require('../scripts/scanner-leads');
const { exclusionScope, isConfirmedText } =
  require('../scripts/security-model');
const { validateCoverage } = require('../scripts/coverage-ledger');
const { validateStandards } = require('../scripts/standards');
const { toSarif } = require('../scripts/findings-to-sarif');

const FUTURE = new Date(Date.now() + 365 * 864e5)
  .toISOString().slice(0, 10);
const VALUE = 'VALUE123secret';

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r29a-'));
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

describe('M1/M2/M3 secret names, pair tails, bare stems', () => {
  it('run-on/code/link siblings are secret-named', () => {
    for (const name of [
      'passworddump.txt', 'secretdump.txt', 'tokendump.txt',
      'credentialdump.txt', 'apikeydump.txt',
      'passwordinfo.txt', 'passworddetail.txt',
      'passworddetails.txt', 'passwordlist.txt',
      'passwordplain.txt', 'passwordfull.txt',
      'secretplain.txt', 'tokenplain.txt', 'keydump.txt',
      'keyinfo.txt', 'authvalue.txt', 'authenticatorcode.txt',
      'verificationlink.txt', 'loginlink.txt', 'resetlink.txt',
      'invitelink.txt', 'passkey.txt', 'passkeys.txt',
    ]) {
      assert.equal(isSecretCitationPath(name), true, name);
      assert.equal(SECRET_NAME.test(name), true, name);
    }
    for (const control of ['secretary.txt', 'keyboard.txt',
      'tokenizer.txt', 'monkey.txt', 'secretary.js',
      'auth.js', 'auth-token.js', 'author.txt']) {
      assert.equal(isSecretCitationPath(control), false, control);
    }
  });

  it('any tail after a credential-store filename is secret', () => {
    for (const name of [
      'docker/config.json.bak.bak', 'docker/config.json.old.bak',
      'docker/config.json.1', 'docker/config.json.txt',
      'docker/config.json.bak2', 'docker/config.json~.bak',
      'gh/hosts.yml.bak.bak', 'gh/hosts.yml.1',
      'gh/hosts.yml.txt', 'gh/hosts.yaml.bak.bak',
    ]) {
      assert.equal(isSecretCitationPath(name), true, name);
    }
    for (const control of ['docker/readme.md', 'config.json',
      'hosts.yaml', 'gh/readme.md']) {
      assert.equal(isSecretCitationPath(control), false, control);
    }
  });

  it('bare stems on doc/data exts secret; source citable', () => {
    for (const name of [
      'credentials.md', 'passwords.md', 'secret.md',
      'token.md', 'api_key.md', 'credentials.html',
      'passwords.html', 'credentials.css', 'credentials.sql',
      'passwords.sql', 'secret.sql', 'credentials.sh',
      'passwords.sh', 'secret.sh', 'token.sh',
    ]) {
      assert.equal(isSecretCitationPath(name), true, name);
      assert.equal(SECRET_NAME.test(name), true, name);
    }
    for (const control of [
      'tokenValue.md', 'src/token.rs', 'password-policy.md',
      'cookie-consent.css', 'tokenValue.mts',
      ...['fish', 'psm1', 'htm', 'markdown', 'm', 'mm', 'v',
        'sv', 'cr', 'elm', 'hx', 'move', 'prisma', 'nix',
        'ejs', 'erb', 'jsp', 'pyw', 'tcl', 'd', 'pas']
        .map((ext) => 'src/token.' + ext),
    ]) {
      assert.equal(isSecretCitationPath(control), false, control);
      assert.equal(SECRET_NAME.test(control), false, control);
    }
  });
});

describe('M4 placeholder smuggling vs short evidence', () => {
  it('smuggled deferrals reject, siblings included', () => {
    for (const text of [
      'needs proof trace handler', 'needs proof trace trace',
      'awaiting review trace handler',
      'needs proof, not verified, not checked',
      'verification required staging prod',
      'Needs proof handler trace', 'Fake reason handler trace',
      'Awaiting approval handler guard',
      'Will validate handler endpoint',
      'needs sign-off', 'requires sign off',
      'sign-off required', 'sign off needed',
      'needs an approval', 'approval outstanding',
      'proof outstanding', 'evidence outstanding',
      'verification outstanding', 'decision outstanding',
      'yet to be verified', 'to be verified',
      'will be verified', 'needs to be verified',
      'must verify', 'should verify', 'needs feedback',
      'needs input', 'needs response', 'needs owner',
      'waiting for response',
    ]) {
      assert.equal(isPlaceholderText(text), true, text);
    }
    const entry = accepted({
      outcomeReason: 'needs proof trace handler' });
    assert.equal(dispositionSuppresses(entry), false);
    assert.match(validateFindings(doc([entry])).join('\n'),
      /outcomeReason is a placeholder/);
    assert.equal(gateFindings(doc([entry])).exitCode, 1);
    assert.equal(dispositionSuppresses(accepted()), true);
    assert.equal(gateFindings(doc([accepted()])).exitCode, 0);
  });

  it('short real evidence and long claims stay valid', () => {
    for (const text of [
      'not checked ownership', 'no proof owner consented',
      'to verify tenant isolation', 'not verified signature',
      'missing evidence in audit log', 'unresolved tenant leak',
      'not tested authorization boundary',
      'Missing evidence handling verified',
      'No check in handler',
      'not checked input reaches sink',
      'missing evidence handling verified in handler',
      'Not verified in prod; staging trace confirms guard ' +
        'blocks cross-tenant read',
      'owner accepts the residual risk',
    ]) {
      assert.equal(isPlaceholderText(text), false, text);
    }
    assert.equal(isPlaceholderText(
      'approval awaited by the owner who has not yet ' +
      'responded to any messages at all'), true);
  });
});

describe('M5 revocation laundering and benign clauses', () => {
  it('claim nouns and plurals revoke everywhere', () => {
    const docs = fs.readFileSync(path.join(__dirname, '..',
      'docs', 'security-model.md'), 'utf8');
    for (const word of ['errors', 'froze', 'discontinuance',
      'vacatur', 'abolishment', 'extinguishment',
      'disapprovals', 'doubted', 'obsolescent']) {
      assert.ok(QUALIFIER_NEGATIONS.has(word), word);
      assert.ok(REVOKED_QUALIFIERS.has(word), word);
      assert.ok(docs.includes(word + '/') ||
        docs.includes('/' + word), 'docs token list: ' + word);
    }
    for (const noun of [
      'clearance', 'security clearance', 'attestation',
      'assurance', 'guarantee', 'ruling', 'determination',
      'safeguard', 'privilege', 'immunity', 'warranty',
      'membership', 'key', 'password', 'user', 'role',
      'verdict', 'grant', 'approvals', 'decisions',
      'findings', 'files', 'paths', 'reviews', 'signoffs',
      'scopes', 'statuses', 'claims', 'risks',
      'dispositions', 'confirmations', 'authorizations',
    ]) {
      const clause = 'revoked ' + noun + ' documented';
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), false, clause);
      assert.equal(isConfirmedText(
        'Status: confirmed. ' + clause + '.', '2026-12-24'),
        false, clause);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` covered, ' + clause }).paths,
        [], clause);
    }
    for (const clause of ['errors documented',
      'froze documented', 'discontinuance documented',
      'vacatur documented', 'abolishment documented',
      'extinguishment documented', 'disapprovals documented',
      'doubted documented', 'obsolescent documented']) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), false, clause);
      assert.equal(isConfirmedText(
        'Status: confirmed. ' + clause + '.', '2026-12-24'),
        false, clause);
    }
  });

  it('benign fragments, clauses, disposal stay covered', () => {
    for (const clause of [
      'data entered', 'relying on guard',
      'deprecated API endpoints in v1 removed',
      'stale cache entries in redis checked',
      'deprecated API endpoints retired',
      'stale cache entries expired',
      'expiry handling logic works',
      'denial paths return forbidden',
      'deprecated API was fully removed',
      'deprecated API endpoints are being removed',
      'Expired sessions purged', 'Revoked tokens purged',
      'the guard denies cross-tenant reads',
      'Invalid credentials rejected',
    ]) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), true, clause);
      assert.equal(isConfirmedText('Status: confirmed. ' +
        clause + '.', '2026-12-24'), true, clause);
      assert.deepEqual(exclusionScope(
        { text: '`src/a.js` covered, ' + clause }).paths,
        ['src/a.js'], clause);
    }
    assert.equal(isConfirmedText(
      'Status: confirmed. Revoked tokens documented.',
      '2026-12-24'), false);
  });
});

describe('M6/M7 redaction names, operators, prose, encodings', () => {
  it('bare and name= credential names redact', () => {
    const names = [
      'signing key', 'encryption key', 'master key',
      'session key', 'database key', 'db key', 'service key',
      'tenant key', 'client key', 'user key', 'hmac key',
      'pass key', 'passkey', 'authenticator code',
      'phone code', 'verification link', 'login link',
      'reset link', 'invite link', 'one time link',
      'connection uri', 'connection url', 'database uri',
      'redis uri', 'mongodb url', 'mysql url', 'amqp url',
      'jdbc url', 'db url', 'conn str', 'connectionstr',
      'pass phrase',
    ];
    for (const name of names) {
      for (const input of [name + ' ' + VALUE,
        name.replace(/ /g, '_') + '=' + VALUE]) {
        const out = sanitizeText(input);
        assert.ok(!out.includes(VALUE), input + ' -> ' + out);
        assert.ok(out.includes('[redacted]'),
          input + ' -> ' + out);
      }
    }
    const sarif = {
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'semgrep', rules: [] } },
        results: [{
          ruleId: 'js/secret',
          message: { text: 'signing key ' + VALUE +
            ' passkey ' + VALUE + ' connection uri ' + VALUE },
          locations: [{ physicalLocation: {
            artifactLocation: { uri: 'src/app.js' },
            region: { startLine: 1 },
          } }],
        }],
      }],
    };
    assert.ok(!JSON.stringify(leadsFromSarif(sarif))
      .includes(VALUE));
  });

  it('operators, separators, comma lists redact whole', () => {
    for (const input of [
      'token~' + VALUE, 'token~~=' + VALUE, 'token&' + VALUE,
      'token#' + VALUE, 'token@' + VALUE, 'token/' + VALUE,
      'token\\' + VALUE, 'password~' + VALUE,
      'password/' + VALUE, 'mfa code; ' + VALUE,
      'mfa code, ' + VALUE, 'mfa code. ' + VALUE,
      'mfa code/' + VALUE, 'connection string; ' + VALUE,
      'consumer key; ' + VALUE,
      'password&#32;' + VALUE, 'password%25253D' + VALUE,
      'pass%2577ord=' + VALUE, 'password%2520' + VALUE,
      'mfa+code+' + VALUE,
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
    }
    for (const input of [
      'backup phrase: alpha, bravo, charlie',
      'secret phrase alpha, bravo',
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes('bravo'), input + ' -> ' + out);
      assert.ok(!out.includes('charlie'), input + ' -> ' + out);
    }
  });

  it('prose after credential names stays verbatim', () => {
    for (const prose of [
      'secret phrase rotation policy',
      'dsn configuration page', 'reset code expiry policy',
      'invite code generation flow',
      'subscription key renewal page',
      'confirmation code expiry policy',
      'activation code generation flow',
      'email code verification flow',
      'magic link expiry policy', 'session cookie policy',
      'session timeout policy', 'sms code verification flow',
      'database url parsing reviewed',
      'subscription key renewal notice',
      'token bucket algorithm', 'password manager adoption',
      'session cookie attributes reviewed',
    ]) {
      assert.equal(sanitizeText(prose), prose, prose);
    }
  });
});

describe('M8 bare role owners, laundering, absence', () => {
  it('bare roles and laundered teams reject; named valid', () => {
    for (const owner of [
      'Infrastructure', 'Sales', 'Marketing', 'Finance',
      'HR', 'People', 'Data', 'Mobile', 'Web', 'Cloud',
      'Quality', 'Research', 'Growth', 'Risk', 'Audit',
      'Governance', 'Architecture', 'Enablement', 'Success',
      'Customer Success', 'Program Management',
      'Project Manager', 'Senior Engineer', 'Junior Engineer',
      'Operator', 'Responder', 'App Owner',
      'oncall@company.com', 'legal@company.com',
      'blue-team@company.com', 'Product Team (Acme)',
      'Blue Team at Acme', '@org/security-team',
      'Alice offline', 'Alice changed teams',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    for (const owner of [
      'Alice Chen', 'Alice (Engineering)',
      'Alice Smith (on-call)', 'Alice (Blue Team)', 'May Chen',
      'José García', '田中太郎', 'alice@company.com',
      'Alice (Office of the CISO)',
    ]) {
      assert.equal(validOwner(owner), true, owner);
    }
  });
});

describe('M9 invisible Cf siblings fold/strip', () => {
  it('siblings cannot launder owner/secret/confirmed/path', () => {
    const chars = ['\u206a', '\u206f', '\ufff9', '\ufffb',
      '\u{1bca0}', '\u061d', '\u070f', '\u0890', '\u08e2'];
    for (const ch of chars) {
      const label = 'U+' + ch.codePointAt(0).toString(16);
      assert.equal(validOwner('t' + ch + 'bd'), false, label);
      assert.equal(validOwner('Alice pend' + ch + 'ing'),
        false, label);
      assert.equal(isSecretCitationPath(
        'cred' + ch + 'entials.json'), true, label);
      assert.equal(isConfirmedText(
        'confirmed pend' + ch + 'ing', '2026-12-24'),
        false, label);
      assert.equal(isRepoRelativePath('src/a' + ch + 'b.js'),
        false, label);
      assert.equal(CONTROL_OR_BIDI.test(ch), true, label);
      assert.ok(!sanitizeText('password' + ch + '=' + VALUE)
        .includes(VALUE), label);
    }
    assert.equal(validOwner('می‌خواهم'), true);
    assert.equal(validOwner('Alice 👩‍💻'), true);
    assert.equal(CONTROL_OR_BIDI.test('\u200c'), false);
    assert.equal(CONTROL_OR_BIDI.test('\u200d'), false);
    assert.equal(validOwner('Alice Chen'), true);
  });
});

describe('M10 control multiline/dead citations', () => {
  const registry = (file, lineStart) => ({ controls: [{
    id: 'require-owner', name: 'requireOwner',
    kind: 'authz-guard', file, lineStart, scope: 'records',
  }] });
  it('aliases/overloads/dead reject; generator/generic ok', () => {
    const root = tempRepo();
    const mentions = [
      ['const requireOwner =\n existingGuard;\n', 1],
      ['const requireOwner =\n guard.requireOwner;\n', 1],
      ['function requireOwner(\n req: A): boolean;\n', 1],
      ['if (false)\nconst requireOwner = () => true;\n', 2],
      ['if (true) {} else if (true) ' +
        '{ function requireOwner() {} }\n', 1],
      ['while (true) { break; ' +
        'const requireOwner = () => true; }\n', 1],
      ['for (;;) { continue; ' +
        'const requireOwner = () => true; }\n', 1],
      ['if (false || false) ' +
        '{ const requireOwner = () => true; }\n', 1],
      ['if (!!false) { const requireOwner = () => true; }\n', 1],
      ['if (1 === 0) { const requireOwner = () => true; }\n', 1],
      ['if (true === false) ' +
        '{ const requireOwner = () => true; }\n', 1],
      ['switch (false) { case true: ' +
        'const requireOwner = () => true; }\n', 1],
      ['const requireOwner = ' +
        'guard.requireOwner.bind(guard);\n', 1],
    ];
    mentions.forEach(([content, lineStart], at) => {
      const file = 'src/mention-' + at + '.js';
      write(root, file, content);
      assert.equal(checkControls(root,
        registry(file, lineStart)).length, 1, content);
    });
    const definitions = [
      'const o = { *requireOwner(req) {} };\n',
      'const requireOwner = <T>(req: T) => true;\n',
      'const o = { requireOwner(req) { return true; } };\n',
      'class G { async requireOwner(req) {} }\n',
      'class G { static requireOwner(req) {} }\n',
      'const requireOwner = makeGuard();\n',
      'const requireOwner = (req) => guard(req);\n',
      'do { function requireOwner() {} } while (false);\n',
      'const requireOwner =\n (req) => true;\n',
      'function requireOwner(\n req) { return true; }\n',
    ];
    definitions.forEach((content, at) => {
      const file = 'src/def-' + at + '.js';
      write(root, file, content);
      assert.deepEqual(checkControls(root, registry(file, 1)),
        [], content);
    });
  });
});

describe('M11/B-M2 unknown names and JSON snippets redacted', () => {
  it('CLI unknown flags exit 64 without echoing the name', () => {
    const script = (name) => path.join(__dirname, '..',
      'scripts', name + '.js');
    const runs = [
      [script('baseline'), ['--' + VALUE]],
      [script('security-model'), ['--' + VALUE]],
      [script('security-model'), ['check', '--' + VALUE]],
      [script('scanner-leads'), ['gate', 'x.json', '--' + VALUE]],
      [script('scanner-leads'), ['ingest', '--' + VALUE]],
    ];
    for (const [file, args] of runs) {
      const run = spawnSync(process.execPath, [file, ...args],
        { encoding: 'utf8' });
      assert.equal(run.status, 64, file + ' ' + args.join(' '));
      assert.ok(!(run.stdout + run.stderr).includes(VALUE),
        file + ' echoed the unknown flag name');
    }
  });

  it('standards/coverage unknown and duplicate names redacted', () => {
    const standardsErrors = validateStandards(
      { [VALUE]: 1 }, 'finding[0]', 'HIGH');
    assert.match(standardsErrors.join('\n'),
      /unknown field 1 of 1 at position 1 \(name redacted\)/);
    assert.ok(!standardsErrors.join('\n').includes(VALUE));
    const unit = {
      id: VALUE, surface: 'GET /x', trust_boundary: 'tenant',
      attack_class: 'A01:2025', status: 'covered',
      reviewed_paths: ['src/a.js'],
      checks: [{ invariant: 'owner-only read',
        method: 'source trace', result: 'no_issue_found' }],
    };
    const coverageErrors = validateCoverage(
      { units: [unit, { ...unit, surface: 'GET /y' }] });
    assert.match(coverageErrors.join('\n'),
      /duplicate unit id \(id redacted\)/);
    assert.ok(!coverageErrors.join('\n').includes(VALUE));
  });

  it('JSON parse errors keep position, never the snippet', () => {
    assert.throws(() => parseJsonStrict(VALUE),
      (error) => error instanceof SyntaxError &&
        /invalid JSON/.test(error.message) &&
        !error.message.includes(VALUE));
    assert.throws(() => parseJsonStrict('{bad ' + VALUE),
      (error) => /invalid JSON at position 1/.test(error.message) &&
        !error.message.includes(VALUE));
    assert.deepEqual(parseJsonStrict('{"a":1}'), { a: 1 });
  });
});

describe('S6 not_inspected scope prose', () => {
  const unit = {
    id: 'get-x/tenant/a01-2025', surface: 'GET /x',
    trust_boundary: 'tenant', attack_class: 'A01:2025',
    status: 'covered', reviewed_paths: ['src/a.js'],
    checks: [{ invariant: 'owner-only read',
      method: 'source trace', result: 'no_issue_found' }],
  };
  it('secret prose scopes invalid; surface words valid', () => {
    for (const scope of [
      'private-key handling', 'aws credential', 'github hosts',
      'env file handling', 'secrets handling',
      'kubeconfig handling', 'netrc handling',
      'pgpass handling', 'htpasswd handling',
      'keystore handling', 'truststore handling',
      'keychain handling', 'mnemonic handling',
      'seed phrase handling', 'recovery phrase handling',
      'backup codes handling', 'service account key',
      'credential store', 'secret store', 'token store',
      'password store', 'connection string handling',
      'dsn handling', 'database url handling',
    ]) {
      assert.match(validateCoverage({ units: [unit],
        not_inspected: [{ scope, reason: 'scanner unavailable' }] })
        .join('\n'), /scope must not name a secret/, scope);
    }
    for (const scope of [
      'private key rotation policy', 'api key rotation',
      'secret scanning', 'token refresh flow',
      'password reset flow',
    ]) {
      assert.deepEqual(validateCoverage({ units: [unit],
        not_inspected: [{ scope, reason: 'scanner unavailable' }] }),
        [], scope);
    }
  });
});

describe('S7 space paths in scope and SARIF', () => {
  it('scopeCovers/exclusionScope/disposition handle spaces', () => {
    assert.equal(scopeCovers('src/my file.js covered',
      'src/my file.js'), true);
    assert.equal(scopeCovers('`src/my file.js` covered',
      'src/my file.js'), true);
    assert.equal(scopeCovers('src/my file.js excluded',
      'src/my file.js'), false);
    assert.equal(scopeCovers(
      'src/ covered but not src/my file.js', 'src/my file.js'),
      false);
    assert.deepEqual(exclusionScope(
      { text: '`src/my file.js` covered' }).paths,
      ['src/my file.js']);
    assert.equal(dispositionSuppresses(accepted({
      outcomeScope: 'src/my file.js covered',
      file: 'src/my file.js' })), true);
    assert.equal(scopeCovers('src/a.js covered', 'src/a.js'),
      true);
  });

  it('SARIF encodes space/#/% literally, no collisions', () => {
    const uriOf = (file) => toSarif(doc([finding({ file })]))
      .runs[0].results[0].locations[0].physicalLocation
      .artifactLocation.uri;
    assert.equal(uriOf('src/secret value.js'),
      'src/secret%20value.js');
    assert.equal(uriOf('src/secret other.js'),
      'src/secret%20other.js');
    assert.equal(uriOf('src/my file.js'), 'src/my%20file.js');
    assert.equal(uriOf('src/C#/Program.cs'),
      'src/C%23/Program.cs');
    assert.equal(uriOf('docs/100%.md'), 'docs/100%25.md');
    assert.equal(uriOf('src/credentials.json'),
      '[redacted-path]');
    assert.equal(uriOf('src/a.js'), 'src/a.js');
  });
});

describe('round 29 integration: bare auth is a module, not a secret', () => {
  it('auth directory citable; authvalue/auth.json secret', () => {
    assert.equal(isSecretCitationPath('src/auth'), false);
    assert.equal(isSecretCitationPath('src/auth/session.ts'), false);
    assert.equal(isSecretCitationPath('auth.js'), false);
    assert.equal(isSecretCitationPath('authvalue.txt'), true);
    assert.equal(isSecretCitationPath('auth-value.txt'), true);
    assert.equal(isSecretCitationPath('config/auth.json'), true);
  });
});
