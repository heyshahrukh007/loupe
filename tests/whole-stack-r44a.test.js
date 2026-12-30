'use strict';
// Round 44 Part A pins + controls: negation glyph
// saltire/solidus/delete kin negate a scope mention
// attached, spaced, or bare, in the security model
// and in baseline scopeCovers, while a plain/bold
// path still suppresses; deleted text in every
// rendering (line-through style/class, Pandoc
// strikeout span, entity-encoded tildes) confirms,
// scopes, and heads nothing, while plain confirmed
// suppresses; qualifier-adjective morphology
// (alleged/apparent/.../theoretical and virtual/
// quasi/.../sketchy) breaks confirmation in either
// order and pretend/simulation/virtual/temporary/
// unverified/disputed/deleted/killed headings close,
// while demo-tenants and Active headings stay live;
// Cyrillic/Cherokee confusable pending/unknown
// spellings break confirmation; sanitize uses one
// credential/PII name-shape rule across assignment,
// JSON, colon, and XML while benign descriptors stay
// readable in every shape and a keytool keystore
// filename stays readable; CLI kin (flyctl auth
// login -t, sqlplus, smbclient, rabbitmqctl,
// poetry/composer config) redact without mangling
// the command words, while mysql -p 3306 stays a
// port; filler disposition reasons suppress nothing
// while legit sentences still suppress; role-shape
// owners (<noun> owner/officer, chief-officer kin)
// are invalid while Alice Chen stays valid; broad
// UNC/credential-tree/home patterns, served PoC
// trees and package suffixes, hidden utility
// classes, scanner verb-form scope keys, and
// comma-less brace groups behave by shape.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { parseModel, exclusionScope, exclusionSuppresses,
  isConfirmedText } = require('../scripts/security-model');
const { sanitizeText, auditScannerConfigs, isBroadPattern } =
  require('../scripts/scanner-leads');
const { dispositionSuppresses, scopeCovers } =
  require('../scripts/baseline');
const { isPlaceholderText, expandBraces } =
  require('../scripts/lib');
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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r44a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src/a.js'),
    'export const x = 1;\n');
  return root;
}
function write(root, relative, content = 'x\n') {
  const absolute = path.join(root, relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content);
}
const accepted = (reason, owner = 'Alice Chen') => ({
  id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
  verdict: 'confirmed', category: 'authz',
  title: 'Record readable', file: 'src/a.js', lineStart: 1,
  outcome: 'accepted-risk', outcomeReason: reason,
  outcomeOwner: owner, outcomeExpiresAt: '2027-06-01',
  outcomeScope: 'src/a.js',
});

describe('r44a M1 negation glyph kin', () => {
  const glyphs = ['⛝', '⭙', '⮾', '␥', '⧸', '⧹', '⫻', '⫽'];
  it('attached/spaced/bare glyph negates and does not cover', () => {
    for (const glyph of glyphs) {
      assert.equal(suppresses(glyph + '`src/a.js`'), false, glyph);
      assert.equal(suppresses(glyph + ' `src/a.js`'), false, glyph);
      assert.equal(suppresses(glyph + ' src/a.js'), false, glyph);
      assert.equal(
        exclusionScope(entryOf(glyph + '`src/a.js`'))
          .negatedPaths.includes('src/a.js'), true, glyph);
      assert.equal(scopeCovers('src/ ' + glyph + ' src/a.js',
        'src/a.js'), false, glyph);
      assert.equal(scopeCovers('src/ ' + glyph + 'src/a.js',
        'src/a.js'), false, glyph);
    }
  });
  it('plain and bold paths still suppress', () => {
    assert.equal(suppresses('`src/a.js`'), true);
    assert.equal(suppresses('**`src/a.js`**'), true);
    assert.equal(scopeCovers('src/', 'src/a.js'), true);
  });
});

describe('r44a M2 deleted shapes are not policy', () => {
  const deleted = [
    '<span style="text-decoration: line-through">confirmed</span>',
    '<span class="line-through">confirmed</span>',
    '[confirmed]{.strikeout}',
    '&#126;&#126;confirmed&#126;&#126;',
  ];
  it('deleted confirmation suppresses nothing', () => {
    for (const form of deleted) {
      assert.equal(suppresses('`src/a.js`',
        'Status: ' + form), false, form);
      assert.equal(isConfirmedText(form), false, form);
    }
  });
  it('deleted scope does not widen to category-only', () => {
    for (const scope of [
      '<span style="text-decoration: line-through">`src/a.js`</span>',
      '<span class="line-through">`src/a.js`</span>',
      '[`src/a.js`]{.strikeout}',
      '&#126;&#126;`src/a.js`&#126;&#126;',
    ]) {
      assert.equal(suppresses(scope), false, scope);
    }
  });
  it('deleted headings open no live section', () => {
    for (const heading of [
      '<span style="text-decoration: line-through">Exclusions</span>',
      '<span class="line-through">Exclusions</span>',
      '[Exclusions]{.strikeout}',
      '&#126;&#126;Exclusions&#126;&#126;',
    ]) {
      assert.equal(headCount(heading), 0, heading);
    }
  });
  it('plain confirmed suppresses; live heading opens', () => {
    assert.equal(suppresses('`src/a.js`'), true);
    assert.equal(headCount('Exclusions'), 1);
    assert.equal(isConfirmedText('confirmed'), true);
  });
});

describe('r44a M3 qualifier adjective morphology', () => {
  const words = ['alleged', 'apparent', 'ostensible',
    'nominal', 'purported', 'supposed', 'presumed',
    'reported', 'reputed', 'seeming', 'theoretical',
    'virtual', 'quasi', 'titular', 'unofficial',
    'informal', 'illegitimate', 'indeterminate',
    'lookalike', 'make-believe', 'rehearsal', 'iffy',
    'sketchy'];
  it('qualifier either order breaks confirmation', () => {
    for (const word of words) {
      assert.equal(isConfirmedText('confirmed ' + word),
        false, word);
      assert.equal(isConfirmedText(word + ' confirmed'),
        false, word);
      assert.equal(suppresses('`src/a.js`',
        'Status: confirmed ' + word), false, word);
    }
  });
  it('pretend/simulation/kin headings close', () => {
    for (const word of ['Pretend', 'Simulation', 'Virtual',
      'Temporary', 'Unverified', 'Disputed', 'Deleted',
      'Killed']) {
      assert.equal(headCount(word + ' exclusions'), 0, word);
      assert.equal(
        headCount('Exclusions ' + word.toLowerCase()), 0, word);
    }
  });
  it('demo-tenants and Active headings stay live', () => {
    assert.equal(headCount('Exclusions for demo tenants'), 1);
    assert.equal(headCount('Active exclusions'), 1);
    assert.equal(isConfirmedText(
      'confirmed: authz guard verified'), true);
  });
});

describe('r44a M4 confusable folding', () => {
  it('Cyrillic/Cherokee qualifiers break confirmation', () => {
    for (const form of ['uпknown', 'pendиng',
      'ᏢᎬᏁᎠᎥᏁᎦ']) {
      assert.equal(isConfirmedText('confirmed ' + form),
        false, form);
      assert.equal(suppresses('`src/a.js`',
        'Status: confirmed ' + form), false, form);
    }
  });
  it('plain confirmed still confirms', () => {
    assert.equal(suppresses('`src/a.js`'), true);
  });
});

describe('r44a M5 sanitize one name-shape rule', () => {
  const redacts = (text) =>
    !sanitizeText(text).includes(VALUE);
  const shapes = (name) => [
    name + '=' + VALUE,
    '"' + name + '": "' + VALUE + '"',
    '<' + name + '>' + VALUE + '</' + name + '>',
    name + ': ' + VALUE,
  ];
  it('XML/kin credential names redact every shape', () => {
    for (const name of ['code_verifier', 'saml_response',
      'user_code', 'dataSourceName', 'wwwAuthenticate',
      'kerberosTicket', 'ntlmHash', 'cvc']) {
      for (const shape of shapes(name)) {
        assert.equal(redacts(shape), true, shape);
      }
    }
  });
  it('PII names redact every shape', () => {
    for (const name of ['card_number', 'account_number',
      'routing_number', 'iban', 'ssn',
      'social_security_number', 'passport_number',
      'license_number', 'tax_id', 'ein']) {
      for (const shape of shapes(name)) {
        assert.equal(redacts(shape), true, shape);
      }
    }
  });
  it('benign descriptors stay readable every shape', () => {
    const descriptors = [
      ['tokenTtl', '3600'], ['passwordRequired', 'true'],
      ['cookieSameSite', 'Lax'], ['cookiePath', '/app'],
      ['sessionTimeout', '3600'], ['authMethod', 'oauth'],
      ['authProvider', 'example'],
      ['authUrl', 'https://evil.example/auth'],
      ['keySize', '256'], ['keyId', 'key-1'],
      ['authEnabled', 'true'], ['mfaEnabled', 'true'],
      ['credentialHelper', 'store'],
      ['credentialProvider', 'example'],
      ['authScheme', 'Bearer'],
      ['authorizationScheme', 'Bearer'],
      ['bearerScheme', 'Bearer'],
      ['logoutUrl', 'https://evil.example/logout'],
      ['registerUrl', 'https://evil.example/register'],
      ['publicKey', 'ssh-rsa'],
    ];
    for (const [name, value] of descriptors) {
      for (const shape of [name + '=' + value,
        '"' + name + '": "' + value + '"',
        '<' + name + '>' + value + '</' + name + '>',
        name + ': ' + value]) {
        assert.equal(sanitizeText(shape).includes(value),
          true, shape);
      }
    }
  });
  it('keytool keystore filename stays readable', () => {
    assert.equal(sanitizeText(
      'keytool -list -keystore mykeys.jks')
      .includes('mykeys.jks'), true);
    assert.equal(redacts('password=' + VALUE), true);
  });
});

describe('r44a M6 CLI kin', () => {
  const redacts = (text) =>
    !sanitizeText(text).includes(VALUE);
  it('embedded/positional credentials redact', () => {
    for (const line of [
      'flyctl auth login -t ' + VALUE,
      'sqlplus user/' + VALUE + '@db',
      'smbclient //evil.example/share -U user%' + VALUE,
      'rabbitmqctl set_password user ' + VALUE,
      'poetry config pypi-token.pypi ' + VALUE,
      'composer config http-basic.evil.example user ' + VALUE,
    ]) {
      assert.equal(redacts(line), true, line);
    }
  });
  it('command words survive; mysql port stays readable', () => {
    assert.equal(sanitizeText('flyctl auth login -t ' + VALUE)
      .includes('flyctl auth login'), true);
    assert.equal(sanitizeText('mysql -p 3306'),
      'mysql -p 3306');
    assert.equal(redacts('docker login -p ' + VALUE), true);
  });
});

describe('r44a M7 filler reasons', () => {
  const reasons = ('not a vulnerability|scanner error|' +
    'tool noise|sast noise|dependabot noise|codeql noise|' +
    'semgrep noise|compensating control|clearly safe|' +
    'tracked in jira|preexisting|internal use only|' +
    'approved by security|ciso approved|board approved|' +
    'committee approved|waiver|exception granted|' +
    'functioning as intended|operating as intended|' +
    'per spec|compliant|audit passed|pentest passed|' +
    'reviewed|defense in depth|waf|firewall|' +
    'rate limiting|monitoring in place|tested|verified|' +
    'validated|confirmed safe|no security impact|' +
    'no attack path|business requirement|' +
    'product requirement|customer requirement|' +
    'legacy requirement|product decision|beta feature|' +
    'preview feature|experimental feature|feature flagged|' +
    'off by default|documented behavior|no action needed|' +
    'invalid finding|bogus finding').split('|');
  it('filler reasons are placeholder and suppress nothing', () => {
    for (const reason of reasons) {
      assert.equal(isPlaceholderText(reason), true, reason);
      assert.equal(dispositionSuppresses(accepted(reason)),
        false, reason);
    }
  });
  it('legit sentences still suppress', () => {
    for (const reason of [
      'admin guard rejects cross-tenant requests in staging',
      'legacy endpoint still enforces tenant ownership checks',
      'business owner approved compensating control after review',
      'known issue mitigated by gateway rate limiting',
      'owner accepted',
      'waf blocks unauthenticated requests at the edge',
      'rate limiting caps login attempts per account',
      'firewall restricts admin port to vpn range',
    ]) {
      assert.equal(isPlaceholderText(reason), false, reason);
      assert.equal(dispositionSuppresses(accepted(reason)),
        true, reason);
    }
  });
});

describe('r44a M8 role-shape owners', () => {
  it('noun owner and officer titles are invalid', () => {
    for (const owner of ['banana owner', 'widget owner',
      'ethics officer', 'integrity officer',
      'chief experience officer', 'chief digital officer',
      'chief artificial intelligence officer']) {
      assert.equal(validOwner(owner), false, owner);
      assert.equal(dispositionSuppresses(accepted(
        'legacy endpoint still enforces tenant ' +
          'ownership checks', owner)), false, owner);
    }
  });
  it('Alice Chen stays valid', () => {
    assert.equal(validOwner('Alice Chen'), true);
    assert.equal(validOwner('product owner (Alice Chen)'),
      true);
  });
});

describe('r44a cheap Shoulds', () => {
  it('broad UNC/credential-tree/home patterns', () => {
    for (const pattern of ['//server/share/**',
      '**/.config/gcloud/**', '**/.secrets/**',
      '**/private/**', '**/keys/**', '**/vault/**',
      '**/.env', '**/*secret*', 'home/**']) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    assert.equal(isBroadPattern('src/a.js'), false);
    assert.equal(isBroadPattern('/home/alice/x.js'), false);
    assert.equal(isBroadPattern('//server/share/file.js'),
      false);
  });
  it('PoC served trees and package suffixes are refused', () => {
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
    for (const dir of ['served', 'serve', 'server', 'web',
      'website', 'content', 'templates', 'views', 'pages',
      'api', 'handlers', 'controllers', 'middleware',
      'plugins', 'extensions', 'themes']) {
      assert.ok(pocErrors(dir + '/poc.js').length > 0, dir);
    }
    for (const suffix of ['.whl', '.egg', '.gem', '.nupkg',
      '.vsix', '.crx', '.xpi', '.apk', '.ipa', '.dmg',
      '.pkg', '.msi', '.deb', '.rpm', '.iso', '.img',
      '.pyd', '.core', '.db', '.sqlite', '.pdf']) {
      const artifact = 'poc/poc' + suffix;
      assert.ok(pocErrors(artifact).length > 0, artifact);
    }
    for (const file of ['poc/poc.js', '.loupe/poc/poc.js']) {
      assert.deepEqual(pocErrors(file), [], file);
    }
  });
  it('hidden utility classes hide by shape', () => {
    const hidden = (cls) => suppresses(
      '<span class="' + cls + '">`src/a.js`</span>');
    for (const cls of ['a11y-only', 'accessibility-only',
      'transparent', 'opacity-00', 'font-size-0', 'w-0',
      'h-0', 'size-0', 'clip', 'clipped', 'left-[-9999px]',
      'visibility-collapse', 'collapsing']) {
      assert.equal(hidden(cls), false, cls);
    }
    for (const cls of ['overflow-hidden', 'not-hidden',
      'unhidden', 'xx']) {
      assert.equal(hidden(cls), true, cls);
    }
  });
  it('scanner verb-form scope keys broad-flag', () => {
    for (const key of ['allows', 'omits', 'suppresses']) {
      const root = tempRepo();
      write(root, '.semgrep.yml', key + ': ["**"]\n');
      assert.ok(auditScannerConfigs(root).findings
        .some((finding) => finding.broad), key);
    }
  });
  it('comma-less brace groups stay literal', () => {
    assert.deepEqual(expandBraces('{{a,b}}'), ['{{a,b}}']);
    assert.deepEqual(expandBraces('{a}'), ['{a}']);
    assert.deepEqual(expandBraces('{}'), ['{}']);
    assert.deepEqual(expandBraces('{a,b}'), ['a', 'b']);
    assert.equal(scopeCovers('{src/a.js}', 'src/a.js'),
      false);
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
  });
});
