'use strict';
// Round 40 Group A pins + controls: HTML entities in
// style/class decode before judging (display:&#110;one,
// &Tab;, hid&#100;en) and a zero-area clip-path polygon
// hides, while a real polygon/display:block stay visible;
// prototype/fictional/simulated/fake/test/sandbox/trial/
// toy/null/extinct/EOL headings, <demo>/(for demo)/
// (not real) separators, and bare Prototype/Fictional/
// Test only/For example close a section, confirmed
// (prototype|simulated|fictional|test|fake) confirms
// nothing, confusable (Cyrillic/fullwidth/zero-width)
// heading/status/placeholder spellings judge as the words
// they read as, and "Exclusions for archived records"
// stays live like "for demo tenants"; symbol-cluster
// scope (≠∉−—+*✗×) negates, baseline scopeCovers
// —/* prefixes cover nothing and a !/≠ mention overrides
// a broader prefix; sanitize redacts seedPhrase/mnemonic/
// walletSeed/keystore/magicLink/hmac/digest/salt (XML
// and assignment), property name=password value=, and
// signtool /p / certutil -p importpfx, while numeric
// TokenCount/KeyCount stay; scanner exclusion keys
// (dirsToExclude, known_vulns, baseline_exclusions,
// permitted_cves, tolerated_risks, grandfathered, mute,
// silence, turned_off, opt_out/opted_out) flag broad,
// anti-/disabled-/muted-cwe-79 and cwe-79-excluded mint
// no CWE, and pmd-ruleset/spotbugs-exclude are inspected;
// placeholder reasons (test/fake/stub, foo/bar/baz/
// foobar/abc/abc123/xyz/12345/0000, nothing/missing/
// omitted/withheld/confidential, to be announced, verb
// something, test reason, ipsum, dolor sit amet,
// confusable spellings) and owners (demo123, foo/bar/
// abc/xyz, first/last/full name, firstname lastname,
// John/Jane Doe, owner here, put name) suppress nothing
// while a real reason + Alice Chen suppresses; PoC
// artifacts under framework/tool/output trees
// (.svelte-kit, .astro, .nx, .coverage, test-results,
// playwright-report, allure-results, jspm_packages,
// web_modules, .pnp, .yarn, .pnpm-store, .eggs,
// dist-packages, .bundle, .cargo, .stack-work,
// dist-newstyle, buck-out, bazel-out/bin, .m2, .ivy2,
// classes, autogen, .autogen, proto-gen, *-build,
// *-output/output-*, *-tmp) are refused while
// .loupe/poc and poc/ are accepted; home/env paths
// ($USER, ${USER}, %USERPROFILE%, %HOME%, fullwidth
// tilde user) redact in SARIF uri and text fields
// (/home/alice, C:\Users, %USERPROFILE%, file:///home,
// $USER), and normalizeUri returns null for secret
// citation paths (.env/id_rsa/credentials).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { parseModel, exclusionScope, exclusionState,
  exclusionSuppresses } = require('../scripts/security-model');
const { sanitizeText, auditScannerConfigs, cweFromRule,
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
  ' — legacy. Owner: ' + owner + '. Review by: 2027-06-01. ' +
  status;
const idsOf = (lines) => parseModel('SECURITY_MODEL.md',
  ['## Exclusions', ...lines].join('\n')).exclusions
  .map((entry) => entry.id);
const headCount = (heading) => parseModel('SECURITY_MODEL.md',
  ['## ' + heading, exc()].join('\n')).exclusions.length;
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r40a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src/a.js'), 'export const x = 1;\n');
  return root;
}
function write(root, relative, content = 'x\n') {
  const absolute = path.join(root, relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content);
}

describe('r40a M1 HTML entities and clip polygon', () => {
  const hidden = {
    'display numeric entity': 'display:&#110;one',
    'display hex entity': 'display:&#x6e;one',
    'display Tab entity': 'display:&Tab;none',
    'visibility entity': 'visibility:hid&#100;en',
    'display colon entity': 'display&#58;none',
    'clip polygon zero': 'clip-path:polygon(0 0,0 0,0 0)',
    'clip polygon zero pct':
      'clip-path:polygon(0% 0%,0% 0%,0% 0%)',
    'clip polygon degenerate':
      'clip-path:polygon(0 0,10px 0,20px 0)',
  };
  for (const [name, style] of Object.entries(hidden)) {
    it(name, () => assert.deepEqual(idsOf(
      ['<div style="' + style + '">', exc(), '</div>',
        exc('EXC-2')]), ['EXC-2'], name));
  }
  it('class entities decode', () => {
    for (const cls of ['hid&#100;en', '&#104;idden']) {
      assert.deepEqual(idsOf(
        ['<div class="' + cls + '">', exc(), '</div>',
          exc('EXC-2')]), ['EXC-2'], cls);
    }
  });
  it('visible controls stay visible', () => {
    for (const lines of [
      ['<div style="display:block">', exc(), '</div>'],
      ['<div style="clip-path:polygon(0 0,10px 0,0 10px)">',
        exc(), '</div>'],
      ['<div class="visible">', exc(), '</div>'],
      [exc()],
    ]) {
      assert.deepEqual(idsOf(lines), ['EXC-1'], lines[0]);
    }
  });
});

describe('r40a M2 headings, confirmed, confusables', () => {
  const words = ['Prototype', 'Fictional', 'Simulated',
    'Fake', 'Test', 'Sandbox', 'Trial', 'Toy', 'Null',
    'Extinct', 'EOL'];
  for (const word of words) {
    it(word + ' prefix/trailing', () => {
      for (const heading of [word + ' exclusions',
          'Exclusions (' + word.toLowerCase() + ')']) {
        assert.equal(headCount(heading), 0, heading);
      }
    });
  }
  it('separator forms close the section', () => {
    for (const heading of ['Exclusions <demo>',
        'Exclusions (for demo)', 'Exclusions (not real)']) {
      assert.equal(headCount(heading), 0, heading);
    }
  });
  it('bare forms end a live section', () => {
    for (const bare of ['Prototype', 'Fictional',
        'Test only', 'For example']) {
      const parsed = parseModel('SECURITY_MODEL.md', [
        '## Exclusions', exc(), '### ' + bare, exc('EXC-2'),
      ].join('\n'));
      assert.deepEqual(parsed.exclusions.map((e) => e.id),
        ['EXC-1'], bare);
    }
  });
  it('scoped live controls stay live', () => {
    for (const heading of ['Exclusions for archived records',
        'Exclusions for demo tenants',
        'Active exclusions', 'Live exclusions']) {
      assert.equal(headCount(heading), 1, heading);
    }
  });
  it('confirmed (prototype|...) does not confirm', () => {
    for (const word of ['prototype', 'simulated',
        'fictional', 'test', 'fake']) {
      const status = 'Status: confirmed (' + word + ')';
      const entry = parseModel('SECURITY_MODEL.md',
        '## Exclusions\n' +
        exc('EXC-1', '`src/a.js`', 'category: authz', status) +
        '\n').exclusions[0];
      assert.equal(exclusionState(entry, TODAY).resolved,
        false, status);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'authz' }, TODAY),
      false, status);
    }
  });
  it('confusable heading/status/placeholder fold', () => {
    for (const heading of ['Pr\u043etotype exclusions',
        '\uFF30rototype exclusions',
        'Proto\u200btype exclusions',
        'D\u0435mo exclusions']) {
      assert.equal(headCount(heading), 0, heading);
    }
    for (const status of [
        'Status: confirmed (pr\u043etotype)',
        'Status: confirmed (d\u0435mo)']) {
      const entry = parseModel('SECURITY_MODEL.md',
        '## Exclusions\n' +
        exc('EXC-1', '`src/a.js`', 'category: authz', status) +
        '\n').exclusions[0];
      assert.equal(exclusionState(entry, TODAY).resolved,
        false, status);
    }
    for (const text of ['t\u0432d', '\uFF54bd', 'tb\u200bd']) {
      assert.equal(isPlaceholderText(text), true, text);
    }
    const entry = parseModel('SECURITY_MODEL.md',
      '## Exclusions\n' + exc() + '\n').exclusions[0];
    assert.equal(exclusionState(entry, TODAY).resolved, true);
  });
});

describe('r40a M3 symbol-cluster scope negation', () => {
  const entryOf = (scope, category) =>
    parseModel('SECURITY_MODEL.md',
      '## Exclusions\n' + exc('EXC-1', scope, category) + '\n')
      .exclusions[0];
  it('symbol scope file suppresses nothing', () => {
    for (const symbol of ['≠', '∉', '−', '—', '+', '*',
        '✗', '×']) {
      const scope = symbol + '`src/a.js`';
      const entry = entryOf(scope, 'category: authz');
      assert.deepEqual(exclusionScope(entry).paths, [], scope);
      assert.deepEqual(exclusionScope(entry).negatedPaths,
        ['src/a.js'], scope);
      assert.equal(exclusionState(entry, TODAY).resolved,
        false, scope);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'authz' }, TODAY),
      false, scope);
    }
  });
  it('symbol category suppresses nothing', () => {
    for (const category of ['category: ≠authz',
        'category ≠ authz', 'category: *authz',
        'category: ✗authz']) {
      const entry = entryOf('`src/a.js`', category);
      assert.equal(exclusionState(entry, TODAY).resolved,
        false, category);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'authz' }, TODAY),
      false, category);
    }
  });
  it('baseline scopeCovers symbol forms cover nothing', () => {
    assert.equal(scopeCovers('—src/a.js', 'src/a.js'), false);
    assert.equal(scopeCovers('*src/a.js', 'src/a.js'), false);
    assert.equal(scopeCovers('src/ !src/a.js', 'src/a.js'),
      false);
    assert.equal(scopeCovers('src/ ≠src/a.js', 'src/a.js'),
      false);
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
    assert.equal(scopeCovers('src/', 'src/a.js'), true);
  });
});

describe('r40a M4 sanitize credential names and CLI', () => {
  it('assignment and XML forms redact', () => {
    for (const name of ['seedPhrase', 'mnemonic',
        'walletSeed', 'keystore', 'magicLink', 'hmac',
        'digest', 'salt']) {
      assert.ok(!sanitizeText(name + '=' + VALUE)
        .includes(VALUE), name + '=');
      const xml = '<' + name + '>' + VALUE + '</' + name + '>';
      assert.ok(!sanitizeText(xml).includes(VALUE), xml);
    }
  });
  it('property name=value form redacts', () => {
    for (const text of [
      'property name=password value=' + VALUE,
      '<property name="password" value="' + VALUE + '"/>',
      "<property name='password' value='" + VALUE + "'/>",
    ]) {
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
  });
  it('signtool/certutil password flags redact', () => {
    for (const text of [
      'signtool sign /p ' + VALUE + ' app.exe',
      'certutil -p ' + VALUE + ' -importpfx cert.pfx',
      'certutil -importpfx -p ' + VALUE + ' cert.pfx',
    ]) {
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
  });
  it('numeric counts are not credentials', () => {
    assert.equal(sanitizeText('TokenCount=5'), 'TokenCount=5');
    assert.equal(sanitizeText('KeyCount=5'), 'KeyCount=5');
  });
});

describe('r40a M5 scanner exclusion keys and files', () => {
  const auditOf = (file, content) => {
    const root = tempRepo();
    write(root, file, content);
    return auditScannerConfigs(root);
  };
  it('new keys with ["**"] flag broad in .semgrep.yml', () => {
    for (const key of ['dirsToExclude', 'known_vulns',
        'baseline_exclusions', 'permitted_cves',
        'tolerated_risks', 'grandfathered', 'mute',
        'silence', 'turned_off', 'opt_out', 'opted_out']) {
      const audit = auditOf('.semgrep.yml',
        key + ': ["**"]\n');
      assert.ok(audit.findings.some((f) => f.broad), key);
    }
  });
  it('negated CWE spellings mint no id', () => {
    for (const tag of ['anti-cwe-79', 'disabled-cwe-79',
        'muted-cwe-79', 'cwe-79-excluded']) {
      assert.equal(cweFromRule(
        { properties: { tags: [tag] } }, 'x'),
      undefined, tag);
      assert.equal(cweFromRule({}, tag), undefined, tag);
    }
    assert.equal(cweFromRule(
      { properties: { tags: ['cwe-79'] } }, 'x'), 'CWE-79');
  });
  it('pmd-ruleset/spotbugs-exclude are inspected', () => {
    for (const file of ['pmd-ruleset.xml',
        'spotbugs-exclude.xml']) {
      const audit = auditOf(file,
        '<ruleset><exclude>**</exclude></ruleset>\n');
      assert.ok(audit.inspected.includes(file), file);
      assert.ok(audit.findings.some((f) => f.broad), file);
    }
  });
});

describe('r40a M6 placeholder disposition', () => {
  const base = {
    outcome: 'accepted-risk', verdict: 'confirmed',
    file: 'src/a.js', outcomeExpiresAt: '2027-06-01',
    outcomeOwner: 'Alice Chen',
    outcomeReason:
      'guard rejects cross-tenant requests in staging',
  };
  const now = new Date(TODAY + 'T00:00:00Z');
  it('placeholder reasons are placeholder, gate closed', () => {
    for (const reason of ['test', 'fake', 'stub', 'foo',
        'bar', 'baz', 'foobar', 'abc', 'abc123', 'xyz',
        '12345', '0000', 'nothing', 'missing', 'omitted',
        'withheld', 'confidential', 'to be announced',
        'verb something', 'test reason', 'ipsum',
        'dolor sit amet', 't\u0432d']) {
      assert.equal(isPlaceholderText(reason), true, reason);
      assert.equal(dispositionSuppresses(
        { ...base, outcomeReason: reason }, now),
      false, reason);
    }
  });
  it('placeholder owners are invalid, gate closed', () => {
    for (const owner of ['demo123', 'foo', 'bar', 'abc',
        'xyz', 'first name', 'last name', 'full name',
        'firstname lastname', 'John Doe', 'Jane Doe',
        'owner here', 'put name']) {
      assert.equal(validOwner(owner), false, owner);
      assert.equal(dispositionSuppresses(
        { ...base, outcomeOwner: owner }, now),
      false, owner);
    }
  });
  it('real reason + Alice Chen suppresses (control)', () => {
    assert.equal(isPlaceholderText(base.outcomeReason), false);
    assert.equal(validOwner('Alice Chen'), true);
    assert.equal(validOwner('John Smith'), true);
    assert.equal(dispositionSuppresses(base, now), true);
  });
});

const pocFinding = (artifact) => ({
  id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
  verdict: 'confirmed', category: 'authz',
  title: 'Record readable', file: 'src/a.js', lineStart: 1,
  attackPath: 'GET /records/:id', impact: 'disclosure',
  fix: 'check owner',
  poc: { artifact, bounded: true, usesLiveCredentials: false,
    usesRealData: false, marker: 'LOUPE-POC-F1',
    reproducesOnBaseline: true },
});

describe('r40a M7 PoC ephemeral trees are refused', () => {
  it('framework/tool/output dirs refuse', () => {
    for (const dir of ['.svelte-kit', '.astro', '.nx',
        '.coverage', 'test-results', 'playwright-report',
        'allure-results', 'jspm_packages', 'web_modules',
        '.pnp', '.yarn', '.pnpm-store', '.eggs',
        'dist-packages', '.bundle', '.cargo',
        '.stack-work', 'dist-newstyle', 'buck-out',
        'bazel-out', 'bazel-bin', '.m2', '.ivy2', 'classes',
        'autogen', '.autogen', 'proto-gen', 'my-build',
        'foo-build', 'app-output', 'output-app', 'foo-tmp']) {
      const artifact = dir + '/f-1.js';
      const root = tempRepo();
      write(root, artifact, 'console.log(1);\n');
      assert.throws(() => createBaseline(root,
        { version: 1, findings: [pocFinding(artifact)] }),
      /poc/, artifact);
      assert.ok(validatePocFields(pocFinding(artifact),
        'F-1', 'confirmed').length > 0, artifact);
    }
  });
  it('.loupe/poc and poc/ artifacts are accepted', () => {
    for (const artifact of ['.loupe/poc/f-1.js',
        'poc/f-1.js']) {
      const root = tempRepo();
      write(root, artifact, 'console.log(1);\n');
      const baseline = createBaseline(root,
        { version: 1, findings: [pocFinding(artifact)] });
      assert.match(baseline.files[artifact],
        /^[0-9a-f]{64}:/, artifact);
      assert.deepEqual(validatePocFields(
        pocFinding(artifact), 'F-1', 'confirmed'), [], artifact);
    }
  });
});

describe('r40a M8 home/env paths redact', () => {
  const sarifOf = (file, title = 'T') => toSarif({
    version: 1, findings: [{
      id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
      verdict: 'confirmed', category: 'authz', title,
      file, lineStart: 1, attackPath: 'x', impact: 'y',
      fix: 'z',
    }] }, '1.0');
  it('env/home uri spellings export [redacted-path]', () => {
    for (const file of ['$USER/secret.js',
        '${USER}/secret.js', '%USERPROFILE%/secret.js',
        '%HOME%/secret.js', '\uFF5Ealice/secret.js']) {
      const sarif = sarifOf(file);
      assert.equal(sarif.runs[0].results[0].locations[0]
        .physicalLocation.artifactLocation.uri,
      '[redacted-path]', file);
    }
    assert.equal(sarifOf('src/a.js').runs[0].results[0]
      .locations[0].physicalLocation.artifactLocation.uri,
    'src/a.js');
  });
  it('home paths redact in text fields', () => {
    for (const title of ['leak /home/alice/secret.js here',
        'leak C:\\Users\\alice\\secret.js here',
        'leak %USERPROFILE%\\secret.js here',
        'leak file:///home/alice/secret.js here',
        'leak $USER/secret.js here']) {
      assert.ok(!JSON.stringify(sarifOf('src/a.js', title))
        .includes('secret.js'), title);
    }
  });
  it('normalizeUri returns null for home/secret paths', () => {
    for (const uri of ['$USER/secret.js',
        '${USER}/secret.js', '%USERPROFILE%/secret.js',
        '%HOME%/secret.js', '\uFF5Ealice/secret.js',
        '.env', 'id_rsa', 'credentials', 'src/.env',
        'src/id_rsa', 'src/credentials.json']) {
      assert.equal(normalizeUri(uri), null, uri);
    }
    assert.equal(normalizeUri('src/a.js'), 'src/a.js');
  });
});
