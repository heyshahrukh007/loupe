'use strict';

// Round 28 Group A regressions: secret-name lowercase run-ons
// and code stems, credential-store pair tails, widened
// source extensions, placeholder sibling templates with an
// evidence-content rule, revocation morphology with benign
// multi-word clauses and claim-synonym nouns, redaction
// code/key/connection names, operators, encodings and
// provider prefixes with a prose guard, bare role owners,
// invisible fillers, control alias/declaration/dead-code
// citations, not_inspected scope prose, repo-relative paths
// with space/#/% , deduplicated JSON parsing, library main
// guards, dead-export removal, and redacted unknown/
// duplicate field names. Each bad case is paired with a
// legit/benign control that must stay valid/clean.

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const { validateFindings, validOwner, parseJsonStrict,
  findDuplicateJsonKeys } = require('../scripts/findings');
const { isPlaceholderText, isSecretCitationPath,
  isRepoRelativePath, unknownKeyErrors, QUALIFIER_NEGATIONS,
  REVOKED_QUALIFIERS, SECRET_NAME } = require('../scripts/lib');
const lib = require('../scripts/lib');
const { hashTree, controlHash, scopeCovers,
  dispositionSuppresses } = require('../scripts/baseline');
const { sanitizeText, gateFindings, checkControls,
  leadsFromSarif } = require('../scripts/scanner-leads');
const { exclusionScope, isConfirmedText } =
  require('../scripts/security-model');
const { validateCoverage } = require('../scripts/coverage-ledger');

const FUTURE = new Date(Date.now() + 365 * 864e5)
  .toISOString().slice(0, 10);
const VALUE = 'VALUE123secret';

function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r28a-'));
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

describe('M1/S1 secret names, pair tails, source extensions', () => {
  it('lowercase run-ons and code stems are secret-named', () => {
    for (const name of [
      'passwordtext.txt', 'passwordstring', 'secretcontent.txt',
      'tokenraw.txt', 'tokenbackup.txt', 'tokenfile.txt',
      'tokenstore.txt', 'secretfile.txt', 'credentialfile.txt',
      'apikeytext.txt', 'authtokentext.txt',
      'sessioncookietext.txt', 'keyfile.txt', 'keytext.txt',
      'passcode.txt', 'passCode.txt', 'passcodeValue.txt',
      'mfaCode.txt', 'twoFactorCode.txt', 'smsCode.txt',
      'emailCode.txt', 'resetCode.txt', 'confirmationCode.txt',
      'deviceCode.txt', 'pairingCode.txt', 'inviteCode.txt',
      'activationCode.txt', 'unlockCode.txt', 'magicLink.txt',
      'securityAnswer.txt',
      // Err-wide, kept: public/example spellings stay secret.
      'id_rsa.pub', '.env.example', 'credentials.json.example',
      'secrets.example.yaml',
    ]) {
      assert.equal(isSecretCitationPath(name), true, name);
      assert.equal(SECRET_NAME.test(name), true, name);
    }
    for (const control of ['secretary.js', 'keyboard.txt',
      'monkey.txt', 'tokenizer.txt', 'tokenValue.js',
      'docker/readme.md', 'config.json', 'hosts.yaml',
      'pin.js', 'jwt.js']) {
      assert.equal(isSecretCitationPath(control), false, control);
    }
  });

  it('credential-store pair tails are secret end to end', () => {
    const root = tempRepo();
    const secretPaths = [
      'docker/config.json.bak', 'docker/config.json.',
      'docker/config.json:ads', 'gh/hosts.yml.bak',
      'gh/hosts.yaml.', 'gh/hosts.yml:ads',
      'config/gh/hosts.yml.bak', 'passwordtext.txt',
    ];
    for (const secretPath of secretPaths) {
      assert.equal(isSecretCitationPath(secretPath), true,
        secretPath);
      write(root, secretPath, 'credential material\n');
      assert.throws(() => controlHash(root,
        { file: secretPath, lineStart: 1 }), /secret/,
        secretPath);
    }
    const files = hashTree(root);
    for (const secretPath of secretPaths) {
      assert.match(files[secretPath], /^secret:present:[0-7]{3,4}$/,
        secretPath);
    }
    const unit = {
      id: 'get-x/tenant/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: ['docker/config.json.bak'],
      checks: [{ invariant: 'owner-only read',
        method: 'source trace', result: 'no_issue_found' }],
    };
    assert.match(validateCoverage({ units: [unit] }).join('\n'),
      /secret|private/);
    // Controls: bare names and a docker readme stay citable.
    for (const control of ['config.json', 'hosts.yaml',
      'docker/readme.md']) {
      assert.equal(isSecretCitationPath(control), false, control);
    }
  });

  it('widened source extensions are citable source', () => {
    for (const name of [
      'tokenValue.mts', 'tokenValue.cts', 'tokenValue.rs',
      'tokenValue.cs', 'tokenValue.kt', 'tokenValue.swift',
      'tokenValue.vue', 'tokenValue.sh', 'passwordHash.swift',
      'secretKey.kt',
      ...['pyi', 'kts', 'scala', 'fs', 'c', 'h', 'cpp', 'hpp',
        'svelte', 'astro', 'ex', 'erl', 'lua', 'pl', 'hs',
        'ml', 'dart', 'groovy', 'clj', 'sol']
        .map((ext) => 'src/token.' + ext),
      // Suffixed names on document/data extensions stay
      // citable; bare stems there are dumps (round 29).
      ...['mdx', 'html', 'css', 'scss', 'md', 'sql']
        .map((ext) => 'src/tokenValue.' + ext),
    ]) {
      assert.equal(isSecretCitationPath(name), false, name);
      assert.equal(SECRET_NAME.test(name), false, name);
    }
    // .txt stays non-source; .js behavior unchanged.
    assert.equal(isSecretCitationPath('passwordtext.txt'), true);
    assert.equal(isSecretCitationPath('tokenValue.txt'), true);
    assert.equal(isSecretCitationPath('tokenValue.js'), false);
    // hashTree content-hashes source, so a change re-raises.
    const root = tempRepo();
    write(root, 'src/token.rs', 'one\n');
    const before = hashTree(root)['src/token.rs'];
    assert.doesNotMatch(before, /^secret:present/);
    write(root, 'src/token.rs', 'two\n');
    assert.notEqual(hashTree(root)['src/token.rs'], before);
  });
});

describe('M2/S2 placeholder deferrals vs evidence', () => {
  it('sibling deferrals are placeholder, even long ones', () => {
    for (const text of [
      'needs proof', 'requires proof', 'await proof',
      'await verification', 'waiting for proof',
      'waiting for verification', 'verification required',
      'verification needed', 'verification missing',
      'confirmation required', 'confirmation needed',
      'confirmation missing', 'approval required',
      'approval needed', 'decision required',
      'decision needed', 'review missing', 'review incomplete',
      'being validated', 'being investigated',
      'being processed', 'not validated', 'not investigated',
      'not processed', 'not completed', 'not done',
      'not finished', 'not started', 'unvalidated',
      'still unchecked', 'still awaiting', 'fake reason',
      'mock evidence', 'stub reason', 'example justification',
      'insert evidence', 'add evidence', 'fill in reason',
      'enter reason', 'provide reason', 'reason goes here',
      'evidence goes here', 'justification needed',
      'justification missing', 'incomplete verification',
      'missing verification', 'will validate', 'will test',
      'will inspect', 'shall validate', 'shall test',
      'shall inspect', 'yet to validate', 'yet to test',
      'yet to inspect', 'to validate', 'to test', 'to inspect',
      'needs validation', 'needs testing', 'needs inspection',
      'needs audit', 'needs signoff', 'needs check',
      'no validation', 'no testing', 'no signoff',
      'signoff needed', 'check needed', 'check required',
      'approval awaited by the owner who has not yet ' +
        'responded to any messages at all',
    ]) {
      assert.equal(isPlaceholderText(text), true, text);
      assert.equal(isPlaceholderText(text, { terseReason: true }),
        true, text);
    }
  });

  it('evidence-bearing text stays valid, even short', () => {
    for (const text of [
      'not checked input reaches sink',
      'missing evidence handling verified in handler',
      'evidence missing from logs is the defect',
      'no proof of ownership is checked',
      'to verify owner check runs before return',
      'unresolved promise returns record',
      'open question parameter reaches query',
      'not tested path returns record to caller',
      'Not verified in prod; staging trace confirms guard ' +
        'blocks cross-tenant read',
      'Not verified fully in prod; staging trace confirms ' +
        'guard blocks cross-tenant read',
      'Unknown to attacker: endpoint requires signed token ' +
        'verified in staging trace',
      'Later versions fixed this; pinned build verified ' +
        'against staging trace evidence',
      'owner accepts the residual risk',
      'reviewed and verified',
      'input not checked before the query',
    ]) {
      assert.equal(isPlaceholderText(text), false, text);
    }
  });

  it('accepted-risk "needs proof" suppresses nothing', () => {
    const entry = accepted({ outcomeReason: 'needs proof' });
    assert.equal(dispositionSuppresses(entry), false);
    assert.match(validateFindings(doc([entry])).join('\n'),
      /outcomeReason is a placeholder/);
    assert.equal(gateFindings(doc([entry])).exitCode, 1);
    assert.equal(dispositionSuppresses(accepted()), true);
    assert.equal(gateFindings(doc([accepted()])).exitCode, 0);
  });
});

describe('M3/S3/M4 revocation, benign clauses, claim nouns', () => {
  it('new morphology and phrases revoke everywhere', () => {
    const docs = fs.readFileSync(path.join(__dirname, '..',
      'docs', 'security-model.md'), 'utf8');
    const words = ('discontinue discontinuing ' +
      'discontinuation dissolve dissolved vacate vacated ' +
      'abolish abolished abolition eliminated extinguished ' +
      'cancelation cancelations deprecate deprecating ' +
      'deprecation retire retiring retirement sunsetting ' +
      'freeze freezing halt halting stop stopping kill ' +
      'killing scrap scrapping shelve shelving parking ' +
      'disapprove disapproved disapproval unapproved ' +
      'unratified unendorsed questioning doubting archive ' +
      'archiving obsolescence erroneous').split(' ');
    for (const word of words) {
      assert.ok(QUALIFIER_NEGATIONS.has(word), word);
      assert.ok(REVOKED_QUALIFIERS.has(word), word);
      assert.ok(docs.includes(word + '/') ||
        docs.includes('/' + word), 'docs token list: ' + word);
    }
    for (const phrase of [...words, 'rolling back',
      'rolls back', 'shutting down', 'shuts down',
      'wound down', 'entered by mistake', 'created in error',
      'filed in error', 'a mistake', 'stop relying']) {
      assert.equal(isConfirmedText(
        'Status: confirmed. ' + phrase + '.', '2026-12-24'),
        false, phrase);
      assert.equal(scopeCovers('src/a.js covered, ' + phrase,
        'src/a.js'), false, phrase);
    }
    assert.equal(isConfirmedText('Status: confirmed',
      '2026-12-24'), true);
    assert.equal(scopeCovers('src/a.js covered', 'src/a.js'),
      true);
  });

  it('benign multi-word clauses do not revoke', () => {
    for (const clause of [
      'deprecated API removed', 'stale cache checked',
      'expiry handling verified', 'denial paths tested',
      'withdrawal paths tested',
      'deprecated API endpoints removed',
      'stale cache entries checked',
      'expiry handling logic verified',
      'denial path tests passed', 'deprecated API disabled',
      'deprecated API migrated', 'deprecated API replaced',
      'deprecated API fixed', 'stale cache purged',
      'expiry handling addressed',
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

  it('claim-synonym nouns are not stripped as benign', () => {
    for (const clause of [
      'revoked authorization documented',
      'withdrawn permission noted',
      'terminated agreement recorded',
      'suspended access checked',
      'invalidated credential tracked',
      'cancelled consent documented',
      'deprecated policy documented',
      'stale control checked', 'invalid guard verified',
      'removed protection tested', 'denied entitlement noted',
      'withdrawn sanction recorded',
      'suspended mandate checked',
      'expired endorsement listed',
    ]) {
      assert.equal(scopeCovers('src/a.js covered, ' + clause,
        'src/a.js'), false, clause);
      assert.equal(isConfirmedText('Status: confirmed. ' +
        clause + '.', '2026-12-24'), false, clause);
    }
  });
});

describe('M5/S4 redaction names, operators, encodings, prose', () => {
  it('code/key/connection names and operators redact', () => {
    for (const input of [
      'mfa code ' + VALUE, 'mfa-code=' + VALUE,
      'two factor code ' + VALUE, 'sms code ' + VALUE,
      'email code ' + VALUE, 'reset code ' + VALUE,
      'confirmation code ' + VALUE, 'device code ' + VALUE,
      'pairing code ' + VALUE, 'invite code ' + VALUE,
      'activation code ' + VALUE, 'unlock code ' + VALUE,
      'magic link ' + VALUE, 'magic-link=' + VALUE,
      'consumer key ' + VALUE, 'subscription key ' + VALUE,
      'storage key ' + VALUE, 'account key ' + VALUE,
      'access-key ' + VALUE, 'connection string ' + VALUE,
      'connection-string=' + VALUE, 'conn string ' + VALUE,
      'dsn ' + VALUE, 'dsn=' + VALUE,
      'database-url=' + VALUE, 'redis url ' + VALUE,
      'mongodb uri ' + VALUE, 'token ~= ' + VALUE,
      'api_key ~= ' + VALUE, 'auth ~= ' + VALUE,
      'key ~= ' + VALUE, 'secret ::= ' + VALUE,
      'password; ' + VALUE, 'password, ' + VALUE,
      'password. ' + VALUE,
    ]) {
      const out = sanitizeText(input);
      assert.ok(!out.includes(VALUE), input + ' -> ' + out);
      assert.ok(out.includes('[redacted]'), input + ' -> ' + out);
    }
    for (const input of [
      'backup phrase alpha bravo charlie',
      'secret phrase alpha bravo charlie',
    ]) {
      assert.ok(!sanitizeText(input).includes('bravo'), input);
    }
    for (const input of ['security code: 111111 / 222222',
      'backup code 111111; 222222']) {
      const out = sanitizeText(input);
      assert.ok(!out.includes('111111'), input + ' -> ' + out);
      assert.ok(!out.includes('222222'), input + ' -> ' + out);
    }
  });

  it('encoded spellings and provider prefixes redact', () => {
    for (const input of [
      'password&#0061;' + VALUE,
      'password\\x3d' + VALUE,
      'password&Tab;' + VALUE,
      'password&NewLine;' + VALUE,
      'password%253D' + VALUE,
      'sq0atp-' + VALUE + 'aaaaaaaa',
      'tvly-' + VALUE + 'aaaaaaaa',
      'EAACEdEose0cBA' + VALUE + 'aaaa',
      'IGQVJ' + VALUE + 'aaaa',
      'mfa.' + VALUE + 'aaaaaaaa',
      'ls__' + VALUE + 'aaaaaaaa',
      'do.o1_' + VALUE + 'aaaaaaaa',
    ]) {
      assert.ok(!sanitizeText(input).includes(VALUE), input);
    }
    // Twilio AC/SK realistic-length ids.
    assert.ok(!sanitizeText('leak AC' + 'a1'.repeat(16) + ' end')
      .includes('a1a1a1'));
    assert.ok(!sanitizeText('leak SK' + 'b2'.repeat(16) + ' end')
      .includes('b2b2b2'));
    // SARIF end to end: the marker never rides into leads.
    const sarif = {
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'semgrep', rules: [] } },
        results: [{
          ruleId: 'js/secret',
          message: { text: 'mfa code ' + VALUE +
            ' connection string ' + VALUE },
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

  it('prose after credential names stays readable', () => {
    for (const prose of [
      'client id is documented', 'csrf token rotation policy',
      'webhook secret rotation policy',
      'token refresh flow reviewed', 'secret scanning enabled',
      'password correct horse battery staple is a famous ' +
        'example',
      'cookie policy page', 'jwt validation reviewed',
      'api key rotation policy', 'password policy page',
    ]) {
      assert.equal(sanitizeText(prose), prose, prose);
    }
  });
});

describe('M6 bare role owners and absence', () => {
  it('bare roles and absent people reject; named valid', () => {
    for (const owner of [
      'Product', 'Design', 'Legal', 'Compliance', 'Privacy',
      'Trust and Safety', 'Customer Support',
      'Technical Support', 'NOC', 'SOC', 'Blue Team',
      'Red Team', 'Release Manager', 'Product Manager',
      'Staff Engineer', 'Principal Engineer',
      'Software Engineer', 'Security Engineer',
      'Chief Architect', 'Architect', 'Consultant',
      'Contractor', 'Vendor', 'Partner', 'Agency', 'External',
      'Internal', 'Employee', 'Member', 'Alice PTO',
      'Alice OOO', 'Alice out of office', 'Alice deactivated',
      'Alice moved teams', 'On-call rotation',
    ]) {
      assert.equal(validOwner(owner), false, owner);
    }
    for (const owner of ['Alice (Engineering)',
      'Alice - Security team lead', 'Bob - Tech Lead',
      'May Chen', 'Will Smith', 'Grant Lee', 'José García',
      '田中太郎', 'Alice Smith (on-call)']) {
      assert.equal(validOwner(owner), true, owner);
    }
  });
});

describe('M7 invisible fillers fold/strip', () => {
  it('fillers cannot launder owner/secret/confirmation', () => {
    for (const ch of ['\u2800', '\u3164', '\uffa0', '\u115f',
      '\u1160']) {
      assert.equal(validOwner('t' + ch + 'bd'), false,
        JSON.stringify(ch));
      assert.equal(validOwner('Alice pend' + ch + 'ing'),
        false, JSON.stringify(ch));
      assert.equal(isSecretCitationPath(
        'cred' + ch + 'entials.json'), true, JSON.stringify(ch));
      assert.equal(isConfirmedText('confirmed pend' + ch + 'ing',
        '2026-12-24'), false, JSON.stringify(ch));
    }
    // Controls already handled stay handled; names stay valid.
    for (const ch of ['\u034f', '\ufe0f', '\u17b4', '\u{e0100}',
      '\u00ad']) {
      assert.equal(validOwner('t' + ch + 'bd'), false,
        JSON.stringify(ch));
    }
    assert.equal(validOwner('Alice Chen'), true);
    assert.equal(isConfirmedText('Status: confirmed',
      '2026-12-24'), true);
  });
});

describe('M8 control aliases, declarations, dead code', () => {
  const registry = (file, lineStart) => ({ controls: [{
    id: 'require-owner', name: 'requireOwner',
    kind: 'authz-guard', file, lineStart, scope: 'records',
  }] });
  it('aliases/declarations/dead reject; same-line methods ok', () => {
    const root = tempRepo();
    const mentions = [
      ['const requireOwner = guard.requireOwner;\n', 1],
      ['const requireOwner = existingGuard;\n', 1],
      ['exports.requireOwner = guard.requireOwner;\n', 1],
      ['this.requireOwner = guard;\n', 1],
      ['Guard.prototype.requireOwner = guardFn;\n', 1],
      ['export const requireOwner: Guard = guard;\n', 1],
      ['declare function requireOwner(): boolean;\n', 1],
      ['function requireOwner(req: A): boolean;\n', 1],
      ['if (!true) { function requireOwner() {} }\n', 1],
      ['if (true) {} else { function requireOwner() {} }\n', 1],
      ['for (;false;) { function requireOwner() {} }\n', 1],
      ['return; const requireOwner = () => true;\n', 1],
      ['throw new Error(); const requireOwner = () => true;\n', 1],
      ['process.exit(1); const requireOwner = () => true;\n', 1],
      ['if (!true) {\n  function requireOwner() {}\n}\n', 2],
      ['if (true) {\n} else {\n  function requireOwner() {}\n}\n', 3],
      ['for (;false;) {\n  const requireOwner = () => true;\n}\n', 2],
      ['function f() {\n  return;\n' +
        '  const requireOwner = () => true;\n}\n', 3],
      // r27 mentions stay rejected.
      ['// requireOwner runs\nexport const x = 1;\n', 1],
      ['guard.requireOwner(req);\n', 1],
      ['import { requireOwner } from "./guard";\n', 1],
      ['const { requireOwner } = guard;\n', 1],
      ['const o = { requireOwner };\n', 1],
      ['interface G { requireOwner(req: A): boolean }\n', 1],
    ];
    mentions.forEach(([content, lineStart], at) => {
      const file = 'src/mention-' + at + '.js';
      write(root, file, content);
      assert.equal(checkControls(root,
        registry(file, lineStart)).length, 1, content);
      assert.throws(() => controlHash(root,
        { file, lineStart, name: 'requireOwner' }),
        /does not name/, content);
    });
    const definitions = [
      'const o = { requireOwner(req) { return true; } };\n',
      'class G { requireOwner(req) { return true; } }\n',
      'export function requireOwner() { return true; }\n',
      'const requireOwner = (req) => true;\n',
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
    for (const scope of ['id_rsa handling', 'docker config',
      'gh hosts', 'aws credentials', 'private key material',
      'credentials handling']) {
      assert.match(validateCoverage({ units: [unit],
        not_inspected: [{ scope, reason: 'scanner unavailable' }] })
        .join('\n'), /scope must not name a secret/, scope);
    }
    for (const scope of ['token refresh flow',
      'password reset flow']) {
      assert.deepEqual(validateCoverage({ units: [unit],
        not_inspected: [{ scope, reason: 'scanner unavailable' }] }),
        [], scope);
    }
  });
});

describe('Ponytail paths, JSON dedupe, main guards, dead export', () => {
  it('space/#/percent paths recordable; tricks rejected', () => {
    for (const file of ['src/my file.js', 'src/C#/Program.cs',
      'docs/100%.md', 'src/a.js']) {
      assert.equal(isRepoRelativePath(file), true, file);
    }
    for (const file of ['../x.js', '/x.js', 'src//a.js',
      'src/%2e%2e/x', 'C:secret.txt', 'src\\a.js',
      'src/a.js?x=1', ' src/a.js', 'src/a.js ']) {
      assert.equal(isRepoRelativePath(file), false, file);
    }
  });

  it('findings JSON parser is lib iterative one', () => {
    const deep = '[' + '['.repeat(600) + ']'.repeat(600) + ']';
    assert.ok(parseJsonStrict(deep));
    assert.deepEqual(findDuplicateJsonKeys('{"a":1,"a":2}'),
      ['a']);
    assert.equal(parseJsonStrict, lib.parseJsonStrict);
  });

  it('library modules exit 64 directly, 0 on --help', () => {
    for (const name of ['coverage-ledger', 'findings', 'lib',
      'standards']) {
      const script = path.join(__dirname, '..', 'scripts',
        name + '.js');
      assert.equal(spawnSync(process.execPath,
        [script, '--bogus-flag']).status, 64, name);
      assert.equal(spawnSync(process.execPath,
        [script]).status, 64, name);
      assert.equal(spawnSync(process.execPath,
        [script, '--help']).status, 0, name);
    }
  });

  it('controlNameOnCodeLine dead export removed', () => {
    assert.equal(lib.controlNameOnCodeLine, undefined);
    assert.equal(typeof lib.controlNameAt, 'function');
  });
});

describe('B-M9 secret-shaped names never echoed', () => {
  it('duplicate and unknown names reported by count/position', () => {
    assert.throws(
      () => parseJsonStrict('{"' + VALUE + '":1,"' + VALUE +
        '":2}'),
      (error) => /duplicate JSON key/.test(error.message) &&
        !error.message.includes(VALUE));
    const errors = unknownKeyErrors(
      { known: 1, [VALUE]: 2 }, new Set(['known']), 'record');
    assert.equal(errors.length, 1);
    assert.ok(!errors[0].includes(VALUE), errors[0]);
    assert.match(errors[0], /unknown field 1 of 1 at position 2/);
    const coverageErrors = validateCoverage(
      { units: [], [VALUE]: 1 });
    assert.match(coverageErrors.join('\n'),
      /unknown field at position 2 \(name redacted/);
    assert.ok(!coverageErrors.join('\n').includes(VALUE));
    // Control: a clean record reports nothing.
    assert.deepEqual(unknownKeyErrors({ known: 1 },
      new Set(['known']), 'record'), []);
  });
});

describe('round 28 integration: cliGate never echoes flag names', () => {
  it('duplicate unknown flag and flag-shaped value are redacted', () => {
    const secretFlag = '--' + VALUE;
    assert.throws(
      () => lib.normalizeCliArgs([secretFlag, secretFlag], {}),
      (error) => /duplicate unknown flag/.test(error.message) &&
        !error.message.includes(VALUE));
    assert.throws(
      () => lib.normalizeCliArgs(
        ['--out', secretFlag], { valueFlags: ['--out'] }),
      (error) => /requires a value/.test(error.message) &&
        !error.message.includes(VALUE));
    // Control: known duplicate still names the known flag.
    assert.throws(
      () => lib.normalizeCliArgs(
        ['--out', 'a', '--out', 'b'], { valueFlags: ['--out'] }),
      /duplicate flag --out/);
  });
});
