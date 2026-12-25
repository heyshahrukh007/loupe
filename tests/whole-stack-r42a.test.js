'use strict';
// Round 42 Part A pins + controls: negation-glyph siblings
// (cross/ban/circle-slash/dash family and combining-overlay
// math) negate a scope mention attached, spaced, or bare, in
// the security model and in baseline scopeCovers, while a
// plain/bold path still suppresses; a confirmed status with
// an illustrative qualifier across any non-word separator,
// in either order, confirms nothing, and a strong qualifier
// spelled as an angle tag (<draft>) breaks confirmation in
// a full entry, while substantive confirmation text still
// confirms; sanitize redacts one-time-code / service-URL /
// connection / private-value XML element text and the CLI
// credential families (schtasks /rp, net use, login -p,
// vault/cargo login, mkpasswd, curl --proxy-user, openssl
// enc -k, putty kin -pw, nuget push -k, ftp -u user,<v>,
// ncftp -p, memcached -Y, age/rage -p), while descriptor
// assignments/phrases and a mysql port stay readable;
// placeholder filler reasons (nobody/wontfix/low risk/
// internal only/fake data/see ticket/will fix and kin) and
// filler owners suppress nothing, while legit sentences
// and Alice Chen stay valid; heading separators and
// [Demo]/(Demo) headings close, absolute/home/drive/file
// whole-tree patterns are broad, PoC numeric-suffix and
// backup/archive/static/public trees are refused, hidden
// utility classes hide, and scanner config keys
// off/none/all/files/folders broad-flag.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { parseModel, exclusionScope, exclusionSuppresses,
  isConfirmedText } =
  require('../scripts/security-model');
const { sanitizeText, auditScannerConfigs, isBroadPattern } =
  require('../scripts/scanner-leads');
const { dispositionSuppresses, scopeCovers } =
  require('../scripts/baseline');
const { isPlaceholderText } = require('../scripts/lib');
const { validOwner, validatePocFields } =
  require('../scripts/findings');
const VALUE = 'EXAMPLEVALUE123';
const TODAY = '2026-12-24';
const exc = (scope = '`src/a.js`', status = 'Status: confirmed') =>
  '- **EXC-1** Scope: ' + scope + ' category: authz ' +
  '— legacy. Owner: Alice Chen. Review by: 2027-06-01. ' + status;
const entryOf = (scope, status) =>
  parseModel('SECURITY_MODEL.md',
    '## Exclusions\n' + exc(scope, status) + '\n').exclusions[0];
const suppresses = (scope, status) => {
  const entry = entryOf(scope, status);
  return Boolean(entry) &&
    exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'authz' }, TODAY);
};
const headCount = (heading) => parseModel('SECURITY_MODEL.md',
  ['## ' + heading, exc()].join('\n')).exclusions.length;
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r42a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src/a.js'), 'export const x = 1;\n');
  return root;
}
function write(root, relative, content = 'x\n') {
  const absolute = path.join(root, relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content);
}

describe('r42a M1 negation glyph siblings', () => {
  const glyphs = ['✖', '❌', '⛔', '⌀', '⊖', '⦸', '‒', '―', '⸺',
    '∉', '≠', '∌', '≢', '⊄', '≉', '∤', '∌', '🚫'];
  it('attached glyph before a backticked path negates', () => {
    for (const glyph of glyphs) {
      assert.equal(suppresses(glyph + '`src/a.js`'), false, glyph);
      assert.equal(exclusionScope(entryOf(glyph + '`src/a.js`')).negatedPaths
        .includes('src/a.js'), true, glyph);
    }
  });
  it('spaced and bare glyph mentions negate', () => {
    for (const glyph of glyphs) {
      assert.equal(
        suppresses('`src/` ' + glyph + ' `src/a.js`'), false, glyph);
      assert.equal(
        suppresses('src/ ' + glyph + ' src/a.js'), false, glyph);
    }
  });
  it('baseline scopeCovers honours glyph negation', () => {
    for (const glyph of glyphs) {
      assert.equal(scopeCovers('src/ ' + glyph + ' src/a.js',
        'src/a.js'), false, glyph);
      assert.equal(scopeCovers('src/ ' + glyph + 'src/a.js',
        'src/a.js'), false, glyph);
    }
  });
  it('plain and bold paths still suppress/cover (controls)', () => {
    assert.equal(suppresses('`src/a.js`'), true);
    assert.equal(suppresses('**`src/a.js`**'), true);
    assert.equal(scopeCovers('src/', 'src/a.js'), true);
    assert.equal(scopeCovers('**src/a.js**', 'src/a.js'), true);
  });
});

describe('r42a M2 separator-confirmed qualifiers', () => {
  const illustrative = ['prototype', 'mock', 'demo', 'fake',
    'test', 'sandbox', 'trial', 'fictional', 'simulated'];
  const separators = [' · ', ' • ', ' + ', ' *', '* ', ' `', '` ',
    ' <', '> ', ' & ', ' # ', ' @ ', ' ~ ', ' ! ', '... ', '… ',
    ' \\ ', ' _', '_ ', ' ', ': ', ' (', ') ', ' [', '] ',
    ' / ', ' = ', ' | ', ' -- ', ' — '];
  it('confirmed <sep> prototype confirms nothing', () => {
    for (const word of illustrative) {
      assert.equal(isConfirmedText('confirmed ' + word), false, word);
      assert.equal(isConfirmedText(word + ' confirmed'), false, word);
      assert.equal(isConfirmedText('(' + word + ') confirmed'),
        false, word);
      for (const sep of separators) {
        assert.equal(isConfirmedText('confirmed' + sep + word),
          false, word + JSON.stringify(sep));
      }
    }
    assert.equal(isConfirmedText('confirmed *prototype*'), false);
    assert.equal(isConfirmedText('confirmed `prototype`'), false);
    assert.equal(isConfirmedText('confirmed <prototype>'), false);
    assert.equal(isConfirmedText('confirmed _prototype_'), false);
  });
  it('strong qualifiers break with <angle> in a full entry', () => {
    for (const word of ['draft', 'pending', 'proposed', 'inactive',
      'revoked', 'void', 'withdrawn', 'suspended', 'lapsed',
      'expired', 'unverified', 'tentative', 'conditional',
      'partial', 'stale', 'deprecated', 'cancelled', 'rejected',
      'denied', 'disputed', 'uncertain', 'unresolved', 'open']) {
      assert.equal(suppresses('`src/a.js`',
        'Status: confirmed <' + word + '>'), false, word);
    }
    assert.equal(suppresses('`src/a.js`',
      'Status: confirmed <prototype>'), false);
    assert.equal(suppresses('`src/a.js`',
      'Status: <prototype> confirmed'), false);
  });
  it('substantive confirmation still confirms (controls)', () => {
    assert.equal(isConfirmedText('confirmed'), true);
    assert.equal(isConfirmedText('confirmed: authz guard verified'),
      true);
    assert.equal(isConfirmedText('confirmed: prototype'), false);
    assert.equal(isConfirmedText('confirmed (prototype)'), false);
    assert.equal(isConfirmedText('confirmed [draft]'), false);
    assert.equal(suppresses('`src/a.js`', 'Status: confirmed'), true);
    assert.equal(suppresses('`src/a.js`',
      'Status: confirmed <span>ok</span>'), true);
  });
});

describe('r42a M3 sanitize leaks', () => {
  it('XML element text redacts by name shape', () => {
    for (const name of ['oneTimeCode', 'one-time-code',
      'onetimecode', 'mongoUri', 'mongoUrl', 'postgresUrl',
      'postgresqlUrl', 'smtpUrl', 'ftpUrl', 'ldapUrl', 'kafkaUrl',
      'natsUrl', 'mqttUrl', 'grpcUrl', 'wsUrl', 'wssUrl',
      'mongoString', 'dbConn', 'redisConn', 'mongoConn',
      'databaseConn', 'privateValue', 'privateData',
      'databaseUrl', 'mariadbUrl', 'cassandraUri']) {
      const out = sanitizeText('<' + name + '>' + VALUE +
        '</' + name + '>');
      assert.equal(out.includes(VALUE), false, name + ': ' + out);
    }
  });
  it('CLI credential families redact', () => {
    for (const command of [
      'schtasks /create /tn job /rp ' + VALUE,
      'net use Z: \\\\server\\share ' + VALUE,
      'az login -u user -p ' + VALUE,
      'vault login ' + VALUE,
      'mkpasswd ' + VALUE,
      'mkpasswd -m sha-512 ' + VALUE,
      'curl --proxy-user user:' + VALUE + ' https://example.com',
      'openssl enc -aes-256-cbc -k ' + VALUE,
      'kitty -pw ' + VALUE,
      'mputty -pw ' + VALUE,
      'superputty -pw ' + VALUE,
      'buildah login -u user -p ' + VALUE + ' registry.example.com',
      'oras login -u user -p ' + VALUE,
      'twine upload -u user -p ' + VALUE + ' dist/*',
      'cargo login ' + VALUE,
      'cargo login --registry myreg ' + VALUE,
      'dotnet nuget push pkg.nupkg -k ' + VALUE,
      'lftp -u user,' + VALUE + ' example.com',
      'ncftp -u user -p ' + VALUE + ' example.com',
      'memcached -Y ' + VALUE,
      'age -p ' + VALUE,
      'rage -p ' + VALUE,
      'plink -pw ' + VALUE,
    ]) {
      const out = sanitizeText(command);
      assert.equal(out.includes(VALUE), false, command + ' => ' + out);
    }
  });
  it('descriptor and prompt forms stay readable (controls)', () => {
    for (const text of ['passwordPolicy=strong', 'tokenType=bearer',
      'plink -pwfile key.txt', 'mysql -p 3306',
      'mysql -p -u root', 'token count is 5',
      'password policy is strong',
      '<passwordExpiry>90</passwordExpiry>']) {
      assert.equal(sanitizeText(text), text, text);
    }
    for (const assignment of ['passwordPolicyLength=12',
      'passwordExpiryDays=90', 'tokenLifetimeHours=24',
      'secretRotationDays=30', 'cookieConsentVersion=2',
      'passwordMinLength=8', 'sessionCookieName=session',
      'cookieDomain=example.com',
      'tokenIssuer=auth.example.com',
      'passwordResetUrl=https://example.com/reset',
      'secretName=mysecret', 'tokenName=mytoken']) {
      assert.equal(sanitizeText(assignment), assignment, assignment);
    }
  });
});

describe('r42a M4 placeholder filler reasons/owners', () => {
  const now = new Date('2026-12-24T00:00:00Z');
  const disposition = (reason, owner = 'Alice Chen') => ({
    outcome: 'accepted-risk', verdict: 'confirmed',
    file: 'src/a.js', outcomeExpiresAt: '2027-06-01',
    outcomeOwner: owner, outcomeReason: reason,
  });
  it('filler reasons suppress nothing', () => {
    for (const reason of [
      'nobody', 'noone', 'anybody', 'somebody', 'someday',
      'eventually', 'asap', 'shortly', 'wontfix', "won't fix",
      'as is', 'leave as is', 'no action', 'not an issue',
      'not a bug', 'by design', 'intended', 'expected behavior',
      'false alarm', 'benign', 'harmless', 'low risk',
      'acceptable risk', 'risk accepted', 'tolerated', 'waived',
      'exempt', 'exception', 'special case', 'edge case',
      'known limitation', 'limitation', 'tradeoff', 'workaround',
      'hack', 'quick fix', 'good enough', 'fine for now',
      'ship it', 'yolo', 'not important', 'low priority',
      'minor', 'trivial', 'cosmetic', 'info', 'note', 'comment',
      'observation', 'finding', 'issue', 'bug', 'problem',
      'concern', 'question', 'check', 'verify', 'review',
      'audit', 'spike', 'poc', 'experiment', 'pilot', 'beta',
      'alpha', 'internal only', 'dev only', 'staging only',
      'test only', 'qa only', 'sandbox only', 'demo only',
      'fake data', 'test data', 'fixture', 'snapshot', 'baseline',
      'allowlisted', 'suppressed', 'ignored', 'skipped',
      'disabled', 'dead code', 'unused', 'legacy code',
      'old code', 'historical', 'archived', 'obsolete',
      'outdated', 'stale', 'expired', 'overdue', 'generic',
      'standard', 'normal', 'regular', 'usual', 'typical',
      'common', 'general', 'various', 'misc', 'other', 'etc',
      'as discussed', 'as agreed', 'per discussion',
      'see ticket', 'see above', 'see below', 'see doc', 'tbf',
      'underway', 'ongoing', 'backlog', 'queued', 'scheduled',
      'planned', 'roadmap', 'next sprint', 'follow-up',
      'action item', 'needs work', 'will fix', 'person',
      'human', 'employee', 'staff', 'member', 'owner',
      'assignee', 'filler', 'filler text',
      'minor issue, will fix later', 'internal test data only',
    ]) {
      // 'owner' is disposition-scoped: a coverage
      // invariant named owner stays readable, a bare
      // owner disposition reason suppresses nothing.
      if (reason !== 'owner') {
        assert.equal(isPlaceholderText(reason), true, reason);
      }
      assert.equal(dispositionSuppresses(
        disposition(reason), now), false, reason);
    }
  });
  it('filler owners are invalid', () => {
    for (const owner of ['person', 'human', 'a person',
      'point of contact', 'poc', 'developer', 'superadmin',
      'aaaa', 'abcd', 'qwerty', 'password', 'john', 'jane',
      'doe', 'alice', 'bob', 'first last', 'username', 'login',
      'handle', 'email', 'value', 'input', 'text', 'string',
      'title', 'label', 'id', 'key', 'token', 'secret', 'filler',
      'standard', 'misc', 'other', 'etc', 'void', 'visitor',
      'public', 'some', 'available', 'waiting', 'eventually',
      'someday', 'planned', 'scheduled', 'queued', 'backlog',
      'in progress', 'under review']) {
      // A single placeholder first name is disposition-
      // scoped: validOwner('alice') stays resolvable as a
      // security-model owner, an accepted-risk outcome
      // owner 'alice' suppresses nothing.
      if (!['john', 'jane', 'doe', 'alice', 'bob']
          .includes(owner)) {
        assert.equal(validOwner(owner), false, owner);
      }
      assert.equal(dispositionSuppresses(disposition(
        'guard rejects cross-tenant requests', owner), now),
        false, owner);
    }
  });
  it('legit sentences and owners stay valid (controls)', () => {
    for (const reason of [
      'admin guard rejects cross-tenant requests in staging',
      'legacy endpoint still enforces tenant ownership checks',
      'guard rejects cross-tenant requests in staging',
      'owner accepted',
    ]) {
      assert.equal(isPlaceholderText(reason), false, reason);
    }
    assert.equal(validOwner('Alice Chen'), true);
    assert.equal(validOwner('John Smith'), true);
    assert.equal(dispositionSuppresses(disposition(
      'guard rejects cross-tenant requests in staging'), now),
      true);
  });
});

describe('r42a cheap Shoulds', () => {
  it('heading separators and bracket qualifiers close', () => {
    for (const heading of ['Exclusions · demo', 'Exclusions • demo',
      'Exclusions = demo', 'Exclusions + demo',
      'Exclusions @ demo', 'Exclusions ~ demo',
      'Exclusions! demo', 'Exclusions? demo',
      'Exclusions... demo', 'Exclusions … demo',
      'Exclusions \\ demo', '[Demo] exclusions',
      '(Demo) exclusions', 'Exclusions (demo)']) {
      assert.equal(headCount(heading), 0, heading);
    }
    assert.equal(headCount('Exclusions for demo tenants'), 1);
    assert.equal(headCount('Exclusions'), 1);
  });
  it('absolute whole-tree patterns are broad', () => {
    for (const pattern of ['/home/**', '/home/alice/**',
      '/Users/alice/**', '/root/**', 'C:\\Users\\alice\\**',
      'C:\\**', 'C:/**', 'file:///home/alice/**', '/etc/**',
      'D:\\**']) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    assert.equal(isBroadPattern('/home/alice/x.js'), false);
    assert.equal(isBroadPattern('src/a.js'), false);
    const root = tempRepo();
    write(root, '.semgrep.yml', 'white_list: ["/home/**"]\n');
    const audit = auditScannerConfigs(root);
    assert.ok(audit.findings.some((finding) => finding.broad),
      JSON.stringify(audit.findings));
  });
  it('scanner config bare keys broad-flag', () => {
    for (const line of ['off: ["**"]', 'none: ["**"]',
      'all: ["**"]', 'files: ["**"]', 'folders: ["**"]']) {
      const root = tempRepo();
      write(root, '.semgrep.yml', line + '\n');
      const audit = auditScannerConfigs(root);
      assert.ok(audit.findings.some((finding) => finding.broad),
        line + ' ' + JSON.stringify(audit.findings));
    }
    const root = tempRepo();
    write(root, '.semgrep.yml', 'files:\n  - "**"\n');
    assert.ok(auditScannerConfigs(root).findings
      .some((finding) => finding.broad));
  });
  it('PoC ephemeral numeric suffixes and trees are refused', () => {
    const root = tempRepo();
    const pocErrors = (artifact) => validatePocFields({
      id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
      verdict: 'confirmed', category: 'authz',
      title: 'Record readable', file: 'src/a.js',
      lineStart: 1, attackPath: 'GET /records/:id',
      impact: 'disclosure', fix: 'check owner',
      poc: { artifact, bounded: true,
        usesLiveCredentials: false, usesRealData: false,
        marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
    }, 'F-1', 'confirmed');
    for (const dir of ['tmp2', 'build2', 'dist2', 'out2',
      'target2', 'coverage2', 'artifacts2', '.idea2', '.vscode2',
      'backup', 'backups', 'archive', 'archives', 'snapshot',
      'snapshots', 'dump', 'dumps', 'export', 'exports',
      'upload', 'uploads', 'download', 'downloads',
      'dependencies', 'extern', 'jacoco', 'lcov', 'xcuserdata',
      'media', 'assets', 'static', 'public', 'resources']) {
      write(root, dir + '/poc.js');
      assert.ok(pocErrors(dir + '/poc.js').length > 0, dir);
    }
    for (const file of ['poc/poc.js', '.loupe/poc/poc.js']) {
      write(root, file);
      assert.deepEqual(pocErrors(file), [], file);
    }
  });
  it('hidden utility classes hide', () => {
    const hidden = (cls) => suppresses('`src/a.js`',
      'Status: <span class="' + cls + '">confirmed</span>');
    for (const cls of ['u-hidden', 'srOnly', 'hidden-xs',
      'sr-only', 'visually-hidden', 'visuallyHidden', 'hidden']) {
      assert.equal(hidden(cls), false, cls);
    }
    for (const cls of ['overflow-hidden', 'not-hidden',
      'unhidden']) {
      assert.equal(hidden(cls), true, cls);
    }
  });
});
