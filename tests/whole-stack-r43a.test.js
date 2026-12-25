'use strict';
// Round 43 Part A pins + controls: negation glyphs by
// Unicode shape family (cross/saltire, circled/squared
// times/minus, ban/stop signs, combining stroke overlays
// U+0335/U+0336 and kin) negate a scope mention attached,
// spaced, or bare, in the security model and in baseline
// scopeCovers, while a plain/bold path still suppresses;
// deleted text (~~confirmed~~, <s>/<del>/<strike>
// confirmed, combining-struck letters, deleted headings)
// is not policy, while plain confirmed suppresses and a
// comment-confirmed does not; illustrative/uncertain
// qualifiers (counterfeit/synthetic/beta/stub/unknown/
// unauthorized and kin) break confirmation in either
// order and close headings, while "Exclusions for demo
// tenants" and "Active exclusions" stay live; confusable
// pending spellings (parenthesized, negative-squared,
// schwa, turned-e, regional-indicator) break confirmation;
// sanitize uses one credential name-shape rule across
// assignment/JSON/XML (*ConnectionString, sentryDsn,
// authorization, privateAuth, signedUrl and kin redact in
// every shape) while benign descriptor values stay
// readable; CLI credential flags redact every occurrence
// in the command segment (second flags, oc/cf/ibmcloud/
// crane login, poetry/flit/hatch publish, bw login,
// cqlsh, doctl auth init) while mysql -p 3306 stays a
// port; filler disposition reasons and filler owners
// suppress nothing, while legit sentences and Alice Chen
// stay valid; UNC/extended-length and credential-tree
// patterns are broad, served/ephemeral PoC trees and
// artifact suffixes are refused, hidden utility classes
// hide by segment shape, scanner config bare scope keys
// broad-flag, and escaped braces stay literal.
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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r43a-'));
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

describe('r43a M1 negation glyph shape family', () => {
  const glyphs = ['❎', '☒', '☓', '⊗', '⊠', '⊟', '⦰', '⍻',
    '⌧', '⧄', '⧅', '🛑', '⛒', '⨉', '⨂'];
  it('attached glyph before a backticked path negates', () => {
    for (const glyph of glyphs) {
      assert.equal(suppresses(glyph + '`src/a.js`'), false, glyph);
      assert.equal(
        exclusionScope(entryOf(glyph + '`src/a.js`'))
          .negatedPaths.includes('src/a.js'), true, glyph);
    }
  });
  it('spaced and bare glyph mentions negate and do not cover', () => {
    for (const glyph of glyphs) {
      assert.equal(suppresses(glyph + ' `src/a.js`'), false, glyph);
      assert.equal(scopeCovers('src/ ' + glyph + ' src/a.js',
        'src/a.js'), false, glyph);
      assert.equal(scopeCovers('src/ ' + glyph + 'src/a.js',
        'src/a.js'), false, glyph);
    }
  });
  it('combining stroke overlays negate like solidus kin', () => {
    for (const overlay of ['\u0335', '\u0336', '\u0337',
      '\u0338', '\u20d2']) {
      const cluster = 'x' + overlay;
      assert.equal(suppresses(cluster + '`src/a.js`'), false,
        JSON.stringify(cluster));
      assert.equal(suppresses(cluster + ' `src/a.js`'), false,
        JSON.stringify(cluster));
      assert.equal(scopeCovers('src/ ' + cluster + ' src/a.js',
        'src/a.js'), false, JSON.stringify(cluster));
      assert.equal(scopeCovers('src/ ' + cluster + 'src/a.js',
        'src/a.js'), false, JSON.stringify(cluster));
    }
  });
  it('plain and bold paths still suppress; known glyphs negate', () => {
    assert.equal(suppresses('`src/a.js`'), true);
    assert.equal(suppresses('**`src/a.js`**'), true);
    assert.equal(scopeCovers('src/', 'src/a.js'), true);
    assert.equal(scopeCovers('**src/a.js**', 'src/a.js'), true);
    for (const glyph of ['✖', '❌', '⛔']) {
      assert.equal(suppresses(glyph + '`src/a.js`'), false, glyph);
      assert.equal(scopeCovers('src/ ' + glyph + ' src/a.js',
        'src/a.js'), false, glyph);
    }
  });
});

describe('r43a M2 deleted text is not policy', () => {
  it('deleted confirmation suppresses nothing', () => {
    for (const status of ['Status: ~~confirmed~~',
      'Status: <s>confirmed</s>', 'Status: <del>confirmed</del>',
      'Status: <strike>confirmed</strike>',
      'Status: c\u0336o\u0336n\u0336f\u0336i\u0336r\u0336' +
        'm\u0336e\u0336d\u0336']) {
      assert.equal(suppresses('`src/a.js`', status), false, status);
    }
    assert.equal(isConfirmedText('~~confirmed~~'), false);
    assert.equal(isConfirmedText('<s>confirmed</s>'), false);
  });
  it('deleted headings open no live section', () => {
    for (const heading of ['~~Exclusions~~',
      '<s>Exclusions</s>', '<del>Exclusions</del>',
      '<strike>Exclusions</strike>']) {
      assert.equal(headCount(heading), 0, heading);
    }
  });
  it('deleted scope does not widen to category-only', () => {
    assert.equal(suppresses('~~`src/a.js`~~'), false);
    assert.equal(suppresses('<s>`src/a.js`</s>'), false);
    assert.equal(suppresses('<del>`src/a.js`</del>'), false);
  });
  it('plain confirmed suppresses; comment-confirmed does not', () => {
    assert.equal(suppresses('`src/a.js`'), true);
    assert.equal(suppresses('`src/a.js`',
      'Status: <!-- confirmed -->'), false);
    assert.equal(headCount('Exclusions'), 1);
  });
});

describe('r43a M3 illustrative/uncertain qualifiers', () => {
  const words = ['counterfeit', 'synthetic', 'artificial',
    'forged', 'spoofed', 'mocked', 'stub', 'fixture', 'seed',
    'beta', 'alpha', 'pilot', 'poc', 'experimental',
    'throwaway', 'disposable', 'ephemeral', 'stopgap',
    'unknown', 'unsure', 'dubious', 'unauthorized',
    'unvalidated'];
  it('qualifier either order breaks confirmation', () => {
    for (const word of words) {
      assert.equal(isConfirmedText('confirmed ' + word), false,
        word);
      assert.equal(isConfirmedText(word + ' confirmed'), false,
        word);
      assert.equal(suppresses('`src/a.js`',
        'Status: confirmed ' + word), false, word);
    }
  });
  it('qualifier headings close, including sham/bogus/workaround', () => {
    for (const word of [...words, 'sham', 'bogus',
      'workaround']) {
      const label = word[0].toUpperCase() + word.slice(1);
      assert.equal(headCount(label + ' exclusions'), 0, word);
      assert.equal(headCount('Exclusions ' + word), 0, word);
    }
  });
  it('demo-tenants and Active headings stay live', () => {
    assert.equal(headCount('Exclusions for demo tenants'), 1);
    assert.equal(headCount('Active exclusions'), 1);
    assert.equal(isConfirmedText(
      'confirmed: authz guard verified'), true);
  });
});

describe('r43a M4 confusable pending', () => {
  const forms = ['⒫⒠⒩⒟⒤⒩⒢', '🅿🅴🅽🅳🅸🅽🅶', 'pənding',
    'pǝnding', '🇵🇪🇳🇩🇮🇳🇬'];
  it('confusable pending breaks confirmation', () => {
    for (const form of forms) {
      assert.equal(isConfirmedText('confirmed ' + form), false,
        form);
      assert.equal(suppresses('`src/a.js`',
        'Status: confirmed ' + form), false, form);
    }
  });
});

describe('r43a M5 sanitize name-shape rule', () => {
  const redacts = (text) =>
    !sanitizeText(text).includes(VALUE);
  it('connection-string names redact assignment and JSON', () => {
    for (const prefix of ['mongo', 'azure', 'storage', 'redis',
      'sql', 'oracle', 'mysql', 'mongodb', 'amqp', 'kafka']) {
      const name = prefix + 'ConnectionString';
      assert.equal(redacts(name + '=' + VALUE), true, name);
      assert.equal(redacts('"' + name + '": "' + VALUE + '"'),
        true, name);
      assert.equal(redacts('<' + name + '>' + VALUE + '</' +
        name + '>'), true, name);
    }
  });
  it('dsn/authorization/private/auth names redact every shape', () => {
    for (const name of ['sentryDsn', 'authorization',
      'privateAuth', 'privateCode', 'keyMaterial',
      'sessionValue', 'authValue', 'basicAuth']) {
      assert.equal(redacts(name + '=' + VALUE), true, name);
      assert.equal(redacts('"' + name + '": "' + VALUE + '"'),
        true, name);
      assert.equal(redacts('<' + name + '>' + VALUE + '</' +
        name + '>'), true, name);
    }
  });
  it('service URL names redact XML like assignment', () => {
    for (const name of ['signedUrl', 'presignedUrl',
      'webhookUrl', 'solrUrl', 'dynamodbUrl', 'firestoreUrl',
      'supabaseUrl', 'firebaseUrl', 's3Url', 'gcsUrl']) {
      assert.equal(redacts('<' + name + '>' + VALUE + '</' +
        name + '>'), true, name);
      assert.equal(redacts(name + '=' + VALUE), true, name);
      assert.equal(redacts('"' + name + '": "' + VALUE + '"'),
        true, name);
    }
  });
  it('password and connectionString controls redact', () => {
    assert.equal(redacts('password=' + VALUE), true);
    assert.equal(redacts('connectionString=' + VALUE), true);
  });
  it('benign descriptor values stay readable every shape', () => {
    const descriptors = [
      ['tokenFormat', 'jwt'], ['passwordStrength', 'strong'],
      ['cookieSecure', 'true'], ['cookieHttpOnly', 'true'],
      ['tokenAlgorithm', 'RS256'],
      ['secretAlgorithm', 'HS256'],
      ['privateKeyFormat', 'pem'],
      ['loginUrl', 'https://example.com/login'],
      ['serviceUrl', 'https://example.com/service'],
      ['apiUrl', 'https://example.com/api'],
      ['baseUrl', 'https://example.com'],
      ['siteUrl', 'https://example.com/site'],
      ['homeUrl', 'https://example.com/home'],
      ['uploadUrl', 'https://example.com/upload'],
      ['callbackUrl', 'https://example.com/callback'],
      ['redirectUrl', 'https://example.com/redirect'],
    ];
    for (const [name, value] of descriptors) {
      assert.equal(sanitizeText(name + '=' + value),
        name + '=' + value, name);
      assert.equal(
        sanitizeText('"' + name + '": "' + value + '"')
          .includes(value), true, name);
      assert.equal(
        sanitizeText('<' + name + '>' + value + '</' + name + '>')
          .includes(value), true, name);
    }
  });
});

describe('r43a M6 CLI second flag and kin', () => {
  const redacts = (text) =>
    !sanitizeText(text).includes(VALUE);
  it('every flag occurrence in the segment redacts', () => {
    for (const line of [
      'keytool -storepass ' + VALUE + ' -keypass ' + VALUE,
      'keytool -keypass ' + VALUE + ' -storepass ' + VALUE,
      'mysql -p' + VALUE + ' -p' + VALUE,
      'docker login -p ' + VALUE + ' -p ' + VALUE,
      'az login -p ' + VALUE + ' -p ' + VALUE,
    ]) {
      assert.equal(redacts(line), true, line);
    }
  });
  it('login/publish kin redact', () => {
    for (const line of [
      'oc login -p ' + VALUE, 'cf login -p ' + VALUE,
      'ibmcloud login -p ' + VALUE,
      'poetry publish -p ' + VALUE,
      'flit publish -p ' + VALUE,
      'hatch publish -a ' + VALUE,
      'bw login user ' + VALUE, 'cqlsh -p ' + VALUE,
      'crane auth login -p ' + VALUE,
    ]) {
      assert.equal(redacts(line), true, line);
    }
  });
  it('doctl auth init keeps its words, redacts the token', () => {
    const out = sanitizeText('doctl auth init -t ' + VALUE);
    assert.equal(out.includes(VALUE), false);
    assert.equal(out.includes('doctl auth init'), true, out);
  });
  it('single forms redact; mysql port stays readable', () => {
    assert.equal(redacts('docker login -p ' + VALUE), true);
    assert.equal(redacts('mysql -p' + VALUE), true);
    assert.equal(sanitizeText('mysql -p 3306'),
      'mysql -p 3306');
  });
});

describe('r43a M7 filler reasons', () => {
  const reasons = ['working as intended', 'as designed',
    'false positive', 'fp', 'scanner noise',
    'not exploitable', 'no impact', 'negligible',
    'theoretical', 'duplicate', 'grandfathered', 'mitigated',
    'control exists', 'trust me', 'obviously safe',
    'see jira', 'see github', 'tracked elsewhere',
    'verbal approval', 'business decision',
    'permanent exception', 'out of scope', 'pre-existing',
    'third party', 'unlikely', 'unreachable',
    'not in production', 'non-sensitive', 'low severity',
    'best practice', 'tech debt', 'industry standard',
    'hypothetical', 'speculative', 'zero impact',
    'minimal impact', 'guard exists', 'auth required',
    'behind firewall', 'vpn only', 'owner approved',
    'security approved', 'see slack', 'see email',
    'see thread', 'informational severity', 'hardening',
    'cleanup', 'refactor', 'debt', 'standard practice',
    'common practice'];
  it('filler reasons are placeholder and suppress nothing', () => {
    for (const reason of reasons) {
      assert.equal(isPlaceholderText(reason), true, reason);
      assert.equal(dispositionSuppresses(accepted(reason)),
        false, reason);
    }
  });
  it('legit sentence controls still suppress', () => {
    for (const reason of [
      'admin guard rejects cross-tenant requests in staging',
      'legacy endpoint still enforces tenant ownership checks',
      'business owner approved compensating control after review',
      'known issue mitigated by gateway rate limiting',
      'owner accepted',
    ]) {
      assert.equal(isPlaceholderText(reason), false, reason);
      assert.equal(dispositionSuppresses(accepted(reason)),
        true, reason);
    }
  });
});

describe('r43a M8 filler owners', () => {
  const owners = ['control owner', 'third party',
    'leadership', 'grc', 'fullstack', 'deployment',
    'auditor', 'assessor', 'observer', 'watcher', 'monitor',
    'guardian', 'custodian', 'steward', 'champion',
    'sponsor', 'accountable', 'responsible', 'designated',
    'nominated'];
  it('filler owners are invalid and suppress nothing', () => {
    for (const owner of owners) {
      assert.equal(validOwner(owner), false, owner);
      assert.equal(dispositionSuppresses(
        accepted('legacy endpoint still enforces tenant ' +
          'ownership checks', owner)), false, owner);
    }
  });
  it('Alice Chen and known role owners behave', () => {
    assert.equal(validOwner('Alice Chen'), true);
    for (const owner of ['product owner', 'service owner',
      'risk owner']) {
      assert.equal(validOwner(owner), false, owner);
    }
  });
});

describe('r43a cheap Shoulds', () => {
  it('S2 UNC/extended/credential-tree patterns are broad', () => {
    assert.equal(isBroadPattern('\\\\server\\share\\**'), true);
    assert.equal(isBroadPattern('\\\\?\\C:\\**'), true);
    assert.equal(isBroadPattern('**/.ssh/**'), true);
    assert.equal(isBroadPattern('src/a.js'), false);
    assert.equal(isBroadPattern('/home/alice/x.js'), false);
    assert.equal(isBroadPattern('\\\\server\\share\\file.js'),
      false);
  });
  it('S3 PoC trees and artifact suffixes are refused', () => {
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
    for (const dir of ['www', 'wwwroot', 'htdocs', 'html',
      'webroot', 'docroot', 'dist-prod', 'out-dir', 'caches',
      'scratch', 'env', 'packages', '.npm']) {
      write(root, dir + '/poc.js');
      assert.ok(pocErrors(dir + '/poc.js').length > 0, dir);
    }
    for (const suffix of ['.bak', '~', '.orig', '.swp',
      '.min.js', '.bundle.js', '.js.map', '.zip', '.tar.gz',
      '.exe', '.dll', '.so', '.class', '.pyc']) {
      const artifact = 'poc/poc' + suffix;
      write(root, artifact);
      assert.ok(pocErrors(artifact).length > 0, artifact);
    }
    for (const file of ['poc/poc.js', '.loupe/poc/poc.js']) {
      write(root, file);
      assert.deepEqual(pocErrors(file), [], file);
    }
  });
  it('S4 hidden utility classes hide by segment shape', () => {
    const hidden = (cls) => suppresses(
      '<span class="' + cls + '">`src/a.js`</span>');
    for (const cls of ['sr-only-focusable', 'is-sr-only',
      'collapsed', 'd-md-none', 'd-lg-none', 'opacity-0-md',
      'text-hide', 'text-hidden', 'a11y-hidden',
      'accessibility-hidden', 'aria-hidden-class', 'offscreen',
      'off-screen', 'clip-hidden', 'hide-text', 'hidden-x',
      'hidden-xx']) {
      assert.equal(hidden(cls), false, cls);
    }
    for (const cls of ['overflow-hidden', 'not-hidden',
      'unhidden', 'xx']) {
      assert.equal(hidden(cls), true, cls);
    }
  });
  it('S5 scanner config bare scope keys broad-flag', () => {
    for (const key of ['path', 'dir', 'directory', 'glob',
      'pattern', 'patterns', 'match', 'matches', 'filter',
      'filters', 'scope', 'scopes', 'except', 'exception',
      'allow_files']) {
      const root = tempRepo();
      write(root, '.semgrep.yml', key + ': ["**"]\n');
      assert.ok(auditScannerConfigs(root).findings
        .some((finding) => finding.broad), key);
    }
    const root = tempRepo();
    write(root, '.semgrep.yml', 'scope:\n  - "**"\n');
    assert.ok(auditScannerConfigs(root).findings
      .some((finding) => finding.broad));
  });
  it('S7 escaped braces stay literal', () => {
    assert.deepEqual(expandBraces('\\{a,b\\}'), ['\\{a,b\\}']);
    assert.deepEqual(expandBraces('{a,b}'), ['a', 'b']);
    assert.deepEqual(expandBraces('src/{a,b}.js'),
      ['src/a.js', 'src/b.js']);
  });
});
