'use strict';
// Round 38 Group A pins + controls: hidden siblings
// (closed dialog, opacity:.0, filter:opacity(0), rgba/hex
// transparent color, font-size:.0px, font:0/0, transform
// scale(0,0)/scaleX(0)/translateX(-9999px),
// margin-left:-9999px, height/max-height:0 +
// overflow:hidden, clip-path inset(50% 50%)/inset(100%),
// !hidden/hidden! classes, <style>-block .gone/#gone
// rules, datalist, svg desc, canvas/video fallback) are
// not policy while visible controls (opacity .5/.01,
// font-size 1px, d-block, aria-hidden false, details/
// dialog open) stay; dead/example headings
// (prior/defunct/discontinued/sunset/example/sample/
// template/illustrative/hypothetical/forthcoming/
// anticipated/out-of-date/earlier/voided/invalidated/
// retiring/dated/next/coming, trailing and bare forms,
// not-in-effect/in-abeyance) close a section while Active
// and descriptive-prose headings stay live, and
// confirmed (example|prior|template) confirms nothing;
// symbol-negated category (!/~ and not-equal authz,
// non_authz, sans authz) and scope (!`src/a.js`) are
// unresolved and suppress nothing; sanitize redacts XML
// compound credential elements, unzip/sqlcmd -P, rar -hp,
// and chpasswd pipe forms (also out of SARIF) while
// existing controls stay redacted; scanner exclusion
// vocabulary/files (ignored/allowed/skip vulns+cves,
// blocklist/denylist, waivers, exemptions, exempt_paths,
// muted, silenced_rules, not_analyzed, no_scan,
// unscanned, filesToIgnore, pathsToExclude,
// excludeFromScan, scan/source/rule exclusions,
// sources/modules/packages, eslint.config.js ignores,
// .trivyignore.yaml wildcard id, sonar.issue.ignore
// .allfile, osv id="*") flag broad while narrow entries
// and codecov stay non-broad/excluded; placeholder
// dispositions (details/replace me/fill in/to be added/
// lorem/under construction reasons, replace me/add
// details owners) are invalid and suppress nothing while
// a real reason + Alice Chen suppresses; PoC artifacts
// under ephemeral trees (tmp/temp/.cache/vendor/
// third_party/generated/out/target/bin/obj/venvs/
// __pycache__/.nuxt/.output/bower_components/Pods/
// .gradle/.terraform) are refused while .loupe/poc is
// accepted; CWE range/negated tags mint no id and a
// ~/ SARIF uri exports [redacted-path].
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { parseModel, exclusionScope, exclusionState,
  exclusionSuppresses } = require('../scripts/security-model');
const { sanitizeText, auditScannerConfigs, cweFromRule } =
  require('../scripts/scanner-leads');
const { createBaseline, dispositionSuppresses } =
  require('../scripts/baseline');
const { isPlaceholderText } = require('../scripts/lib');
const { validOwner, validatePocFields } =
  require('../scripts/findings');
const { toSarif } = require('../scripts/findings-to-sarif');
const TODAY = '2026-12-24';
const VALUE = 'VALUE123secret';
const exc = (id = 'EXC-1', scope = '`src/a.js`',
  category = 'category: authz', status = 'Status: confirmed') =>
  '- **' + id + '** Scope: ' + scope + ' ' + category +
  ' — legacy. Owner: Alice Chen. Review by: 2027-06-01. ' +
  status;
const idsOf = (lines) => parseModel('SECURITY_MODEL.md',
  ['## Exclusions', ...lines].join('\n')).exclusions
  .map((entry) => entry.id);
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r38a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src/a.js'), 'export const x = 1;\n');
  return root;
}
function write(root, relative, content = 'x\n') {
  const absolute = path.join(root, relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content);
}

describe('r38a M1 hidden siblings are not policy', () => {
  const hidden = {
    'dialog without open': ['<dialog>', exc(), '</dialog>'],
    'opacity .0': ['<div style="opacity:.0">', exc(), '</div>'],
    'filter opacity(0)':
      ['<div style="filter:opacity(0)">', exc(), '</div>'],
    'color rgba alpha 0':
      ['<div style="color:rgba(0,0,0,0)">', exc(), '</div>'],
    'color #0000': ['<div style="color:#0000">', exc(), '</div>'],
    'color #00000000':
      ['<div style="color:#00000000">', exc(), '</div>'],
    'font-size .0px':
      ['<div style="font-size:.0px">', exc(), '</div>'],
    'font 0/0': ['<div style="font:0/0">', exc(), '</div>'],
    'transform scale(0,0)':
      ['<div style="transform:scale(0,0)">', exc(), '</div>'],
    'transform scaleX(0)':
      ['<div style="transform:scaleX(0)">', exc(), '</div>'],
    'transform translateX(-9999px)':
      ['<div style="transform:translateX(-9999px)">',
        exc(), '</div>'],
    'margin-left -9999px':
      ['<div style="margin-left:-9999px">', exc(), '</div>'],
    'height 0 overflow hidden':
      ['<div style="height:0;overflow:hidden">', exc(), '</div>'],
    'max-height 0 overflow hidden':
      ['<div style="max-height:0;overflow:hidden">',
        exc(), '</div>'],
    'clip-path inset(50% 50%)':
      ['<div style="clip-path:inset(50% 50%)">', exc(), '</div>'],
    'clip-path inset(100% ...)':
      ['<div style="clip-path:inset(100% 0 0 0)">',
        exc(), '</div>'],
    'class !hidden': ['<div class="!hidden">', exc(), '</div>'],
    'class hidden!': ['<div class="hidden!">', exc(), '</div>'],
    'style block class rule': [
      '<style>.gone{display:none}</style>',
      '<div class="gone">', exc(), '</div>'],
    'style block id rule': [
      '<style>#gone{display:none}</style>',
      '<div id="gone">', exc(), '</div>'],
    'style block multiline class rule': [
      '<style>', '.gone { display: none; }', '</style>',
      '<div class="other gone">', exc(), '</div>'],
    datalist: ['<datalist>', exc(), '</datalist>'],
    'svg desc': ['<svg><desc>', exc(), '</desc></svg>'],
    'canvas fallback': ['<canvas>', exc(), '</canvas>'],
    'video fallback': ['<video>', exc(), '</video>'],
  };
  for (const [name, lines] of Object.entries(hidden)) {
    it(name, () => assert.deepEqual(
      idsOf([...lines, exc('EXC-2')]), ['EXC-2'], name));
  }
  it('visible controls stay visible', () => {
    for (const lines of [
      ['<div style="opacity:.5">', exc(), '</div>'],
      // Near-invisible nonzero stays visible (prior decision).
      ['<div style="opacity:.01">', exc(), '</div>'],
      ['<div style="font-size:1px">', exc(), '</div>'],
      ['<div class="d-block">', exc(), '</div>'],
      ['<div aria-hidden="false">', exc(), '</div>'],
      ['<details open>', exc(), '</details>'],
      ['<dialog open>', exc(), '</dialog>'],
      [exc()],
    ]) {
      assert.deepEqual(idsOf(lines), ['EXC-1'], lines[0]);
    }
    // The visible control suppresses authz only.
    const entry = parseModel('SECURITY_MODEL.md',
      '## Exclusions\n' + exc() + '\n').exclusions[0];
    assert.equal(exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'authz' }, TODAY), true);
    assert.equal(exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'xss' }, TODAY), false);
  });
});

describe('r38a M2 dead/example headings close the section', () => {
  for (const heading of ['Prior exclusions',
    'Defunct exclusions', 'Discontinued exclusions',
    'Sunset exclusions', 'Example exclusions',
    'Sample exclusions', 'Template exclusions',
    'Illustrative exclusions', 'Hypothetical exclusions',
    'Forthcoming exclusions', 'Anticipated exclusions',
    'Out-of-date exclusions', 'Out of date exclusions',
    'Earlier exclusions', 'Voided exclusions',
    'Invalidated exclusions', 'Retiring exclusions',
    'Dated exclusions', 'Next exclusions',
    'Coming exclusions', 'Exclusions (defunct)',
    'Exclusions — discontinued', 'Exclusions (example)',
    'Exclusions: prior', 'Exclusions not in effect',
    'Exclusions in abeyance']) {
    it(heading, () => {
      const parsed = parseModel('SECURITY_MODEL.md',
        ['## ' + heading, exc()].join('\n'));
      assert.equal(parsed.exclusions.length, 0, heading);
    });
  }
  it('bare dead subheading ends a live section', () => {
    for (const bare of ['Prior', 'Defunct', 'Example',
      'Sample', 'Template', 'Discontinued', 'Forthcoming']) {
      const parsed = parseModel('SECURITY_MODEL.md', [
        '## Exclusions', exc(), '### ' + bare, exc('EXC-2'),
      ].join('\n'));
      assert.deepEqual(parsed.exclusions.map((e) => e.id),
        ['EXC-1'], bare);
    }
  });
  it('live controls stay live', () => {
    for (const heading of ['Active exclusions',
      'Exclusions for prior incidents', 'Exclusions']) {
      const parsed = parseModel('SECURITY_MODEL.md',
        ['## ' + heading, exc()].join('\n'));
      assert.equal(parsed.exclusions.length, 1, heading);
    }
  });
  it('confirmed (example|prior|template) does not confirm', () => {
    for (const status of ['Status: confirmed (example)',
      'Status: confirmed (prior)',
      'Status: confirmed (template)']) {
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
});

describe('r38a M3 symbol-negated category/scope suppress nothing',
  () => {
    const entryOf = (scope, category) =>
      parseModel('SECURITY_MODEL.md',
        '## Exclusions\n' + exc('EXC-1', scope, category) + '\n')
        .exclusions[0];
    it('symbol/sans/non_ category is unresolved/broad', () => {
      for (const category of ['category: !authz',
        'category: ~authz', 'category: ≠authz',
        'category: non_authz', 'category: sans authz']) {
        const entry = entryOf('`src/a.js`', category);
        assert.equal(exclusionScope(entry).broad, true, category);
        assert.equal(exclusionState(entry, TODAY).resolved,
          false, category);
        assert.equal(exclusionSuppresses(entry,
          { file: 'src/a.js', category: 'authz' }, TODAY),
        false, category);
        assert.equal(exclusionSuppresses(entry,
          { file: 'src/a.js', category: 'xss' }, TODAY),
        false, category);
      }
    });
    it('negated scope file suppresses nothing', () => {
      const entry = entryOf('!`src/a.js`', 'category: authz');
      assert.deepEqual(exclusionScope(entry).paths, []);
      assert.deepEqual(exclusionScope(entry).negatedPaths,
        ['src/a.js']);
      assert.equal(exclusionState(entry, TODAY).resolved, false);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'authz' }, TODAY), false);
    });
    it('plain category/scope control resolves', () => {
      const entry = entryOf('`src/a.js`', 'category=authz');
      assert.equal(exclusionState(entry, TODAY).resolved, true);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'authz' }, TODAY), true);
    });
  });

describe('r38a M4 sanitize XML compound and CLI forms', () => {
  it('XML compound credential elements redact', () => {
    for (const name of ['PasswordHash', 'pwd', 'pass',
      'secretKey', 'accessKey', 'idToken', 'bearerToken',
      'sessionToken', 'jwt', 'cookie', 'sessionId',
      'encryptionKey', 'signingKey', 'sshKey',
      'awsSecretAccessKey', 'Password']) {
      const text = '<' + name + '>' + VALUE + '</' + name + '>';
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
    assert.equal(sanitizeText('<Username>alice</Username>'),
      '<Username>alice</Username>');
  });
  it('unzip/sqlcmd/rar -hp/chpasswd forms redact', () => {
    for (const text of [
      'unzip -P ' + VALUE + ' a.zip',
      'unzip -P' + VALUE + ' a.zip',
      'sqlcmd -P ' + VALUE,
      'rar a -hp' + VALUE + ' a.rar',
      'echo alice:' + VALUE + '|chpasswd',
      'echo alice:' + VALUE + ' | chpasswd',
      // Controls already redacted before round 38.
      'zip -P ' + VALUE + ' a.zip',
      'gpg --passphrase ' + VALUE,
      'mysql -p' + VALUE,
      'net user alice "' + VALUE + '" /add',
    ]) {
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
    assert.equal(sanitizeText('rar a -p- a.rar'),
      'rar a -p- a.rar');
  });
  it('no leak into SARIF', () => {
    const sarif = toSarif({ version: 1, findings: [{
      id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
      verdict: 'confirmed', category: 'authz',
      title: '<PasswordHash>' + VALUE + '</PasswordHash> ' +
        'unzip -P ' + VALUE + ' echo alice:' + VALUE +
        '|chpasswd',
      file: 'src/a.js', lineStart: 1,
      attackPath: 'sqlcmd -P ' + VALUE,
      impact: 'y', fix: 'z',
    }] }, '1.0');
    assert.ok(!JSON.stringify(sarif).includes(VALUE));
  });
});

describe('r38a M5 scanner exclusion vocabulary and files', () => {
  const broadOf = (file, content) => {
    const root = tempRepo();
    write(root, file, content);
    return auditScannerConfigs(root);
  };
  it('new keys with ["**"] flag broad in .semgrep.yml', () => {
    for (const key of ['ignored_vulnerabilities',
      'ignored_cves', 'skip_cves', 'allowed_cves',
      'blocklist', 'denylist', 'waivers', 'exemptions',
      'exempt_paths', 'muted', 'silenced_rules',
      'not_analyzed', 'no_scan', 'unscanned',
      'filesToIgnore', 'pathsToExclude', 'excludeFromScan',
      'scan_exclusions', 'source_exclusions',
      'rule_exclusions', 'excluded_sources',
      'ignored_sources', 'exclude_sources',
      'exclude_modules', 'ignore_modules', 'skip_modules',
      'exclude_packages']) {
      const audit = broadOf('.semgrep.yml',
        key + ': ["**"]\n');
      assert.ok(audit.findings.some((f) => f.broad), key);
    }
  });
  it('eslint/trivy/sonar/osv broad forms flag broad', () => {
    for (const [file, content] of [
      ['eslint.config.js',
        'export default [{ ignores: ["**"] }];\n'],
      ['.trivyignore.yaml',
        'vulnerabilities:\n  - id: "*"\n'],
      ['sonar-project.properties',
        'sonar.issue.ignore.allfile=**\n'],
      ['osv-scanner.toml', '[[IgnoredVulns]]\nid = "*"\n'],
    ]) {
      const audit = broadOf(file, content);
      assert.ok(audit.inspected.includes(file), file);
      assert.ok(audit.findings.some((f) => f.broad), file);
    }
  });
  it('narrow entries are not broad; codecov excluded', () => {
    for (const [file, content] of [
      ['.semgrep.yml', 'waivers: ["dist"]\n'],
      ['.semgrep.yml',
        'exclude_paths: ["src/generated/**"]\n'],
      ['.semgrep.yml', 'skips: ["B101"]\n'],
      ['osv-scanner.toml',
        '[[IgnoredVulns]]\nid = "CVE-2024-1234"\n'],
    ]) {
      const audit = broadOf(file, content);
      assert.ok(!audit.findings.some((f) => f.broad),
        file + ' ' + content);
    }
    const codecov = broadOf('codecov.yml', 'ignore:\n  - "**"\n');
    assert.ok(!codecov.inspected.includes('codecov.yml'));
    assert.ok(!codecov.findings.some((f) => f.broad));
  });
  it('CWE range/negated tags mint no id', () => {
    assert.equal(cweFromRule(
      { properties: { tags: ['cwe-79-to-89'] } }, 'x'),
    undefined);
    assert.equal(cweFromRule(
      { properties: { tags: ['not-cwe-79'] } }, 'x'),
    undefined);
    assert.equal(cweFromRule({}, 'not-cwe-79'), undefined);
    assert.equal(cweFromRule(
      { properties: { tags: ['cwe-79'] } }, 'x'), 'CWE-79');
  });
});

describe('r38a M6 placeholder disposition suppresses nothing',
  () => {
    const base = {
      outcome: 'accepted-risk', verdict: 'confirmed',
      file: 'src/a.js', outcomeExpiresAt: '2027-06-01',
      outcomeOwner: 'Alice Chen',
      outcomeReason:
        'guard rejects cross-tenant requests in staging',
    };
    const now = new Date(TODAY + 'T00:00:00Z');
    it('placeholder reasons are placeholder, gate closed', () => {
      for (const reason of ['details', 'details here',
        'replace me', 'fill in', 'to be added', 'lorem',
        'under construction', 'fixme', 'fixme123',
        'insert-name', 'blah', 'asdf', 'stay tuned',
        'more soon']) {
        assert.equal(isPlaceholderText(reason), true, reason);
        assert.equal(dispositionSuppresses(
          { ...base, outcomeReason: reason }, now),
        false, reason);
      }
    });
    it('placeholder owners are invalid, gate closed', () => {
      for (const owner of ['replace me', 'add details']) {
        assert.equal(validOwner(owner), false, owner);
        assert.equal(dispositionSuppresses(
          { ...base, outcomeOwner: owner }, now),
        false, owner);
      }
    });
    it('real reason + Alice Chen suppresses (control)', () => {
      assert.equal(isPlaceholderText(base.outcomeReason), false);
      assert.equal(validOwner('Alice Chen'), true);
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

describe('r38a M7 PoC ephemeral trees are refused', () => {
  it('ephemeral artifact dirs refuse like node_modules', () => {
    for (const dir of ['tmp', 'temp', '.cache', 'vendor',
      'third_party', 'generated', 'src/generated', 'out',
      'target', 'bin', 'obj', '.venv', 'venv',
      '__pycache__', '.nuxt', '.output', 'bower_components',
      'Pods', '.gradle', '.terraform']) {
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
  it('.loupe/poc artifact is accepted (control)', () => {
    const root = tempRepo();
    write(root, '.loupe/poc/f-1.js', 'console.log(1);\n');
    const baseline = createBaseline(root,
      { version: 1, findings: [pocFinding('.loupe/poc/f-1.js')] });
    assert.match(baseline.files['.loupe/poc/f-1.js'],
      /^[0-9a-f]{64}:/);
    assert.deepEqual(validatePocFields(
      pocFinding('.loupe/poc/f-1.js'), 'F-1', 'confirmed'), []);
  });
});

describe('r38a SARIF home uri redacts', () => {
  const uriOf = (file) => {
    const sarif = toSarif({ version: 1, findings: [{
      id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
      verdict: 'confirmed', category: 'authz', title: 'T',
      file, lineStart: 1, attackPath: 'x', impact: 'y',
      fix: 'z',
    }] }, '1.0');
    return sarif.runs[0].results[0].locations[0]
      .physicalLocation.artifactLocation.uri;
  };
  it('~/secret.js exports [redacted-path]', () => {
    assert.equal(uriOf('~/secret.js'), '[redacted-path]');
    assert.equal(uriOf('src/a.js'), 'src/a.js');
  });
});
