'use strict';
// Round 41 Group A pins + controls: spaced scope negation
// (src/ ! src/a.js and the not-equal/not-sign/!!/double-
// not/^^/-- spellings) overrides a broader prefix in
// baseline scopeCovers and in the security model, the
// not-a-member / not-identical / no-entry / empty-set /
// cross / set-minus glyph family negates an attached,
// spaced, or bare scope mention, and a bold path
// (**src/a.js**, **`src/a.js`**) still covers; a
// confirmed status with a separator qualifier
// (confirmed: prototype, confirmed -- prototype,
// confirmed/prototype, confirmed "prototype") confirms
// nothing; sanitize redacts csrf / databaseUrl /
// connectionString / dsn XML element text and plink -pw,
// while passwordPolicy=strong / tokenType=bearer /
// cookieConsent=yes stay readable; SARIF redacts
// $env:USERPROFILE and ${env:HOME} uris and /root/ +
// %APPDATA% text paths; placeholder reasons
// (unspecified/null/undefined/whatever/idk/dunno/
// someone/anyone/team/admin/root/user/test user/zxcv/
// letmein/changeme/default/temp/temporary/soon/because/
// stuff/ok/yes/approved/accepted/known/legacy/business)
// and the same words as owners suppress nothing, while
// legit sentences containing those words stay valid;
// display:&#110one (no-semicolon numeric entity) and a
// clip-path polygon of calc(0px) coordinates hide, while
// a real calc polygon stays visible; white_list flags
// broad, PoC artifacts under artifacts/reports/logs/
// .idea/.vscode/external/deps/.deps/site/_site/release/
// debug are refused, quoted demo / (e.g.) / (non-live)
// headings close a section, and isBroadPattern judges
// ~/**, $HOME/**, %USERPROFILE%/** broad.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { parseModel, exclusionScope, exclusionState,
  exclusionSuppresses } = require('../scripts/security-model');
const { sanitizeText, auditScannerConfigs, isBroadPattern,
  normalizeUri } = require('../scripts/scanner-leads');
const { createBaseline, dispositionSuppresses, scopeCovers } =
  require('../scripts/baseline');
const { isPlaceholderText } = require('../scripts/lib');
const { validOwner, validatePocFields } =
  require('../scripts/findings');
const { toSarif } = require('../scripts/findings-to-sarif');
const TODAY = '2026-12-24';
const VALUE = 'VALUE123secret';
const exc = (id = 'EXC-1', scope = '`src/a.js`',
  category = 'category: authz', status = 'Status: confirmed',
  owner = 'Alice Chen') =>
  '- **' + id + '** Scope: ' + scope + ' ' + category +
  ' \u2014 legacy. Owner: ' + owner + '. Review by: 2027-06-01. ' +
  status;
const idsOf = (lines) => parseModel('SECURITY_MODEL.md',
  ['## Exclusions', ...lines].join('\n')).exclusions
  .map((entry) => entry.id);
const headCount = (heading) => parseModel('SECURITY_MODEL.md',
  ['## ' + heading, exc()].join('\n')).exclusions.length;
const entryOf = (scope, status) =>
  parseModel('SECURITY_MODEL.md',
    '## Exclusions\n' + exc('EXC-1', scope, undefined, status) +
    '\n').exclusions[0];
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r41a-'));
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

describe('r41a M1 spaced/symbol scope negation', () => {
  it('spaced signs override a broader prefix (baseline)', () => {
    for (const sign of ['!', '\u2260', '\u00ac', '!!',
        '\u2260\u2260', '^^', '--']) {
      assert.equal(scopeCovers('src/ ' + sign + ' src/a.js',
        'src/a.js'), false, sign);
      assert.equal(scopeCovers('src/ ' + sign + 'src/a.js',
        'src/a.js'), false, sign + ' attached');
    }
    assert.equal(scopeCovers('src/', 'src/a.js'), true);
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
  });
  it('spaced signs negate in the security model', () => {
    for (const sign of ['!', '\u2260', '\u00ac', '!!',
        '\u2260\u2260', '^^', '--']) {
      for (const scope of ['`src/` ' + sign + ' `src/a.js`',
          'src/ ' + sign + ' src/a.js']) {
        const entry = entryOf(scope);
        assert.deepEqual(exclusionScope(entry).negatedPaths,
          ['src/a.js'], scope);
        assert.equal(exclusionSuppresses(entry,
          { file: 'src/a.js', category: 'authz' }, TODAY),
        false, scope);
      }
    }
  });
  it('symbol glyphs negate scope and baseline', () => {
    for (const symbol of ['\u220c', '\u2262', '\u21ae',
        '\u2298', '\u2205', '\u2718', '\u2715', '\u2573',
        '\u2a2f', '\u2013', '\u2010', '\u2216']) {
      const entry = entryOf(symbol + '`src/a.js`');
      assert.deepEqual(exclusionScope(entry).paths, [], symbol);
      assert.deepEqual(exclusionScope(entry).negatedPaths,
        ['src/a.js'], symbol);
      assert.equal(exclusionState(entry, TODAY).resolved,
        false, symbol);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'authz' }, TODAY),
      false, symbol);
      assert.equal(scopeCovers(symbol + 'src/a.js', 'src/a.js'),
        false, symbol + ' baseline attached');
      assert.equal(scopeCovers('src/ ' + symbol + 'src/a.js',
        'src/a.js'), false, symbol + ' baseline override');
      assert.equal(scopeCovers('src/ ' + symbol + ' src/a.js',
        'src/a.js'), false, symbol + ' baseline spaced');
      const spaced = entryOf('`src/` ' + symbol + ' `src/a.js`');
      assert.deepEqual(exclusionScope(spaced).negatedPaths,
        ['src/a.js'], symbol + ' model spaced');
    }
  });
  it('bold path control still covers', () => {
    for (const scope of ['**src/a.js**', '**`src/a.js`**',
        '`src/a.js`', 'src/a.js']) {
      const entry = entryOf(scope);
      assert.deepEqual(exclusionScope(entry).paths,
        ['src/a.js'], scope);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'authz' }, TODAY),
      true, scope);
      assert.equal(scopeCovers(scope, 'src/a.js'), true, scope);
    }
  });
});

describe('r41a M2 confirmed separator qualifier', () => {
  it('separator spellings do not confirm', () => {
    for (const status of ['Status: confirmed: prototype',
        'Status: confirmed \u2014 prototype',
        'Status: confirmed/prototype',
        'Status: confirmed "prototype"',
        "Status: confirmed 'prototype'",
        'Status: confirmed, prototype',
        'Status: confirmed; prototype']) {
      const entry = entryOf('`src/a.js`', status);
      assert.equal(exclusionState(entry, TODAY).resolved,
        false, status);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'authz' }, TODAY),
      false, status);
    }
  });
  it('plain and substantive confirmations still confirm', () => {
    for (const status of ['Status: confirmed',
        'Status: confirmed: authz guard verified']) {
      const entry = entryOf('`src/a.js`', status);
      assert.equal(exclusionState(entry, TODAY).resolved,
        true, status);
    }
  });
});

describe('r41a M3 sanitize XML names and plink', () => {
  it('csrf/databaseUrl/connectionString/dsn XML redacts', () => {
    for (const name of ['csrf', 'databaseUrl',
        'connectionString', 'dsn']) {
      assert.ok(!sanitizeText(name + '=' + VALUE)
        .includes(VALUE), name + '=');
      const xml = '<' + name + '>' + VALUE + '</' + name + '>';
      assert.ok(!sanitizeText(xml).includes(VALUE), xml);
    }
  });
  it('plink -pw redacts, -pwfile stays', () => {
    for (const text of ['plink -pw ' + VALUE + ' host',
        'plink -P 22 -pw ' + VALUE + ' user@host',
        'plink -pw' + VALUE + ' host',
        'pscp -pw ' + VALUE + ' file host:/tmp']) {
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
    assert.equal(sanitizeText('plink -pwfile key.txt host'),
      'plink -pwfile key.txt host');
  });
  it('descriptor assignments are not over-redacted', () => {
    for (const text of ['passwordPolicy=strong',
        'tokenType=bearer', 'cookieConsent=yes',
        'TokenCount=5', 'KeyCount=5']) {
      assert.equal(sanitizeText(text), text, text);
    }
    for (const text of
        ['<passwordPolicy>strong</passwordPolicy>',
          '<tokenType>bearer</tokenType>',
          '<cookieConsent>yes</cookieConsent>']) {
      assert.equal(sanitizeText(text), text, text);
    }
  });
});

describe('r41a M4 SARIF env/root/appdata paths', () => {
  const sarifOf = (file, title = 'T') => toSarif({
    version: 1, findings: [{
      id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
      verdict: 'confirmed', category: 'authz', title,
      file, lineStart: 1, attackPath: 'x', impact: 'y',
      fix: 'z',
    }] }, '1.0');
  it('PowerShell env uris export [redacted-path]', () => {
    for (const file of ['$env:USERPROFILE/secret.js',
        '${env:HOME}/secret.js',
        '$env:USERPROFILE\\secret.js',
        '${env:APPDATA}/secret.js']) {
      assert.equal(sarifOf(file).runs[0].results[0].locations[0]
        .physicalLocation.artifactLocation.uri,
      '[redacted-path]', file);
      assert.equal(normalizeUri(file), null, file);
    }
    assert.equal(sarifOf('src/a.js').runs[0].results[0]
      .locations[0].physicalLocation.artifactLocation.uri,
    'src/a.js');
  });
  it('root/appdata/env paths redact in text fields', () => {
    for (const title of ['leak /root/secret.js here',
        'leak %APPDATA%\\secret.js here',
        'leak $env:USERPROFILE\\secret.js here',
        'leak ${env:HOME}/secret.js here']) {
      assert.ok(!JSON.stringify(sarifOf('src/a.js', title))
        .includes('secret.js'), title);
      assert.ok(!sanitizeText(title).includes('secret.js'),
        title);
    }
  });
});

describe('r41a M5 placeholder reasons and owners', () => {
  const base = {
    outcome: 'accepted-risk', verdict: 'confirmed',
    file: 'src/a.js', outcomeExpiresAt: '2027-06-01',
    outcomeOwner: 'Alice Chen',
    outcomeReason:
      'guard rejects cross-tenant requests in staging',
  };
  const now = new Date(TODAY + 'T00:00:00Z');
  const words = ['unspecified', 'null', 'undefined',
    'whatever', 'idk', 'dunno', 'someone', 'anyone',
    'team', 'admin', 'root', 'user', 'test user', 'zxcv',
    'letmein', 'changeme', 'default', 'temp', 'temporary',
    'soon', 'because', 'stuff', 'ok', 'yes', 'approved',
    'accepted', 'known', 'legacy', 'business'];
  it('placeholder reasons suppress nothing', () => {
    for (const reason of words) {
      assert.equal(isPlaceholderText(reason), true, reason);
      assert.equal(dispositionSuppresses(
        { ...base, outcomeReason: reason }, now),
      false, reason);
    }
  });
  it('placeholder owners suppress nothing', () => {
    for (const owner of words) {
      assert.equal(validOwner(owner), false, owner);
      assert.equal(dispositionSuppresses(
        { ...base, outcomeOwner: owner }, now),
      false, owner);
    }
  });
  it('legit sentences containing the words stay valid', () => {
    for (const reason of [
        'admin guard rejects cross-tenant requests in staging',
        'legacy endpoint still enforces tenant ownership checks',
        'business owner approved compensating control after review',
        'team verified tenant isolation in staging tests',
        'default deny policy blocks unauthenticated requests',
        'known issue mitigated by gateway rate limiting',
        'user access verified against tenant ownership',
        base.outcomeReason]) {
      assert.equal(isPlaceholderText(reason), false, reason);
      assert.equal(dispositionSuppresses(
        { ...base, outcomeReason: reason }, now),
      true, reason);
    }
    assert.equal(validOwner('Alice Chen'), true);
    assert.equal(dispositionSuppresses(base, now), true);
  });
});

describe('r41a M6 entity and clip calc hiding', () => {
  it('no-semicolon numeric entity hides', () => {
    for (const style of ['display:&#110one',
        'display:&#x6eone', 'visibility:hid&#100en']) {
      assert.deepEqual(idsOf(
        ['<div style="' + style + '">', exc(), '</div>',
          exc('EXC-2')]), ['EXC-2'], style);
    }
  });
  it('clip polygon calc(0px) hides, real polygon shows', () => {
    assert.deepEqual(idsOf(
      ['<div style="clip-path:polygon(calc(0px) calc(0px),' +
        'calc(0px) calc(0px),calc(0px) calc(0px))">',
        exc(), '</div>', exc('EXC-2')]), ['EXC-2']);
    assert.deepEqual(idsOf(
      ['<div style="clip-path:polygon(calc(0px) calc(0px),' +
        'calc(10px) calc(0px),calc(0px) calc(10px))">',
        exc(), '</div>']), ['EXC-1']);
    assert.deepEqual(idsOf(
      ['<div style="display:block">', exc(), '</div>']),
    ['EXC-1']);
  });
});

describe('r41a cheap Shoulds', () => {
  it('white_list with ["**"] flags broad', () => {
    for (const key of ['white_list', 'white-list',
        'whitelist']) {
      const root = tempRepo();
      write(root, '.semgrep.yml', key + ': ["**"]\n');
      assert.ok(auditScannerConfigs(root).findings
        .some((finding) => finding.broad), key);
      const blockRoot = tempRepo();
      write(blockRoot, '.semgrep.yml',
        key + ':\n  - "**"\n');
      assert.ok(auditScannerConfigs(blockRoot).findings
        .some((finding) => finding.broad), key + ' block');
    }
  });
  it('PoC output/IDE/vendor/site trees are refused', () => {
    const pocFinding = (artifact) => ({
      id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
      verdict: 'confirmed', category: 'authz',
      title: 'Record readable', file: 'src/a.js',
      lineStart: 1, attackPath: 'GET /records/:id',
      impact: 'disclosure', fix: 'check owner',
      poc: { artifact, bounded: true,
        usesLiveCredentials: false, usesRealData: false,
        marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
    });
    for (const dir of ['artifacts', 'reports', 'logs',
        '.idea', '.vscode', 'external', 'deps', '.deps',
        'site', '_site', 'release', 'debug']) {
      const artifact = dir + '/f-1.js';
      const root = tempRepo();
      write(root, artifact, 'console.log(1);\n');
      assert.throws(() => createBaseline(root,
        { version: 1, findings: [pocFinding(artifact)] }),
      /poc/, artifact);
      assert.ok(validatePocFields(pocFinding(artifact),
        'F-1', 'confirmed').length > 0, artifact);
    }
    for (const artifact of ['.loupe/poc/f-1.js',
        'poc/f-1.js']) {
      const root = tempRepo();
      write(root, artifact, 'console.log(1);\n');
      const baseline = createBaseline(root,
        { version: 1, findings: [pocFinding(artifact)] });
      assert.match(baseline.files[artifact],
        /^[0-9a-f]{64}:/, artifact);
    }
  });
  it('quoted demo / (e.g.) / (non-live) headings close', () => {
    for (const heading of ['Exclusions "demo"',
        "Exclusions 'demo'", 'Exclusions (e.g.)',
        'Exclusions (non-live)', 'Non-live exclusions']) {
      assert.equal(headCount(heading), 0, heading);
    }
    for (const heading of ['Exclusions for demo tenants',
        'Active exclusions', 'Live exclusions']) {
      assert.equal(headCount(heading), 1, heading);
    }
  });
  it('home/env whole-tree patterns are broad', () => {
    for (const pattern of ['~/**', '$HOME/**',
        '%USERPROFILE%/**', '${HOME}/**',
        '$env:USERPROFILE/**']) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    assert.equal(isBroadPattern('~/src/a.js'), false);
    assert.equal(isBroadPattern('src/a.js'), false);
  });
});
