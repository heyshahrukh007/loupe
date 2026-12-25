'use strict';
// Round 39 Group A pins + controls: hidden siblings
// (style-block selector shapes — .Gone case, DIV.gone,
// *.gone, compound .gone.also, descendant/child,
// section{display:none}, [data-x=gone], :is(.gone),
// .gone:not(.shown); inline rgba 0%, rgb/hsl slash 0%,
// opacity/font-size calc(0), scale(0,1)/(1,0)/(0%),
// translate3d(-9999), matrix zero, clip inset(50% 0) /
// (0 50%) / circle(0), CSS escapes display:\6e one and
// displ\61y; classes collapse, text-transparent, scale-0,
// [display:none], w-0 h-0 overflow-hidden, is-hidden,
// hide) are not policy while visible controls (display
// block, case-mismatch class, rgba 50%, scale(1,1),
// opacity .01) stay; demo/mock/dead/future headings and
// {example} / | example / / example / (not active) /
// — for example forms and bare Example:/Example only/
// Prior version/Template only/Draft version/Demo/Mock/
// Placeholder/Dead/Dormant close a section while Active/
// Live, for prior incidents, and for demo tenants stay
// live, and confirmed (demo|mock|dummy|fictitious|
// specimen|bygone|prospective|illustration) confirms
// nothing; symbol-cluster category (^/!=/<>/!!/∉ authz)
// and scope (-`src/a.js`, ^`src/a.js`) are unresolved
// and suppress nothing, baseline scopeCovers('-src/a.js')
// is false, plain category=authz / category authz
// resolve; sanitize redacts XML credential stems
// (passcode, pin, otp, totp, mfaCode, verificationCode,
// authorization, auth, creds, securityAnswer,
// keyMaterial; Username/publicKey untouched), isql/bcp
// -P, keytool/jarsigner -storepass/-keypass, psexec -p,
// smbpasswd -s alice <v>, chpasswd heredoc newline;
// scanner exclusion keys (ignored/allowed advisories,
// accepted cves/vulnerabilities/risks, waived/bypassed/
// allowlisted/denied/blocked, not_scanned, pathsToSkip,
// excluded_dependencies, exceptions/waiver list,
// risk_acceptances, false_positives, known_issues) flag
// broad, eslint.config.ts/.mts are inspected, and
// exclude-cwe-79 mints no CWE; placeholder reasons
// (demo/mock/illustrative/specimen, to be written/
// completed/filled, fill this/fill me in, write here,
// text/content/description/summary/name here, your text
// here, enter text, provide details, add text, insert
// value, replace this, change/edit/update me, none yet,
// n/a yet, blah blah, asdfasdf, qwerty, test123,
// sample123) and owners (mock, your name, name here,
// add name, enter name) suppress nothing while a real
// reason + Alice Chen suppresses; PoC artifacts under
// ephemeral trees (.tmp, cache, output, gen, codegen,
// .generated, __generated__, .nyc_output, htmlcov,
// .pytest_cache, .mypy_cache, .ruff_cache, .tox, .nox,
// _build, .build, DerivedData, .angular,
// storybook-static, .vercel, .netlify, .serverless,
// .aws-sam, cdk.out, site-packages, .swiftpm, elm-stuff)
// are refused while .loupe/poc and poc/ are accepted;
// home paths (${HOME}/, ~alice/) redact in SARIF uri and
// text fields and normalizeUri returns null for ~/,
// $HOME/, ${HOME}/, ~alice/, %7E/ spellings.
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
  category = 'category: authz', status = 'Status: confirmed') =>
  '- **' + id + '** Scope: ' + scope + ' ' + category +
  ' — legacy. Owner: Alice Chen. Review by: 2027-06-01. ' +
  status;
const idsOf = (lines) => parseModel('SECURITY_MODEL.md',
  ['## Exclusions', ...lines].join('\n')).exclusions
  .map((entry) => entry.id);
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r39a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src/a.js'), 'export const x = 1;\n');
  return root;
}
function write(root, relative, content = 'x\n') {
  const absolute = path.join(root, relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content);
}

describe('r39a M1 hidden siblings are not policy', () => {
  const hidden = {
    'style .Gone case': [
      '<style>.Gone{display:none}</style>',
      '<div class="Gone">', exc(), '</div>'],
    'style DIV.gone': [
      '<style>DIV.gone{display:none}</style>',
      '<div class="gone">', exc(), '</div>'],
    'style *.gone': [
      '<style>*.gone{display:none}</style>',
      '<div class="gone">', exc(), '</div>'],
    'style compound .gone.also': [
      '<style>.gone.also{display:none}</style>',
      '<div class="gone also">', exc(), '</div>'],
    'style descendant': [
      '<style>.wrap .gone{display:none}</style>',
      '<div class="wrap"><div class="gone">', exc(),
      '</div></div>'],
    'style child': [
      '<style>.wrap > .gone{display:none}</style>',
      '<div class="wrap"><div class="gone">', exc(),
      '</div></div>'],
    'style section element': [
      '<style>section{display:none}</style>',
      '<section>', exc(), '</section>'],
    'style attribute selector': [
      '<style>[data-x=gone]{display:none}</style>',
      '<div data-x="gone">', exc(), '</div>'],
    'style :is(.gone)': [
      '<style>:is(.gone){display:none}</style>',
      '<div class="gone">', exc(), '</div>'],
    'style .gone:not(.shown)': [
      '<style>.gone:not(.shown){display:none}</style>',
      '<div class="gone">', exc(), '</div>'],
    'rgba 0%': ['<div style="color:rgba(0,0,0,0%)">',
      exc(), '</div>'],
    'rgb slash 0%': ['<div style="color:rgb(0 0 0 / 0%)">',
      exc(), '</div>'],
    'hsl slash 0%':
      ['<div style="color:hsl(0 0% 0% / 0%)">', exc(), '</div>'],
    'opacity calc(0)': ['<div style="opacity:calc(0)">',
      exc(), '</div>'],
    'font-size calc(0)': ['<div style="font-size:calc(0)">',
      exc(), '</div>'],
    'scale(0,1)': ['<div style="transform:scale(0,1)">',
      exc(), '</div>'],
    'scale(1,0)': ['<div style="transform:scale(1,0)">',
      exc(), '</div>'],
    'scale(0%)': ['<div style="transform:scale(0%)">',
      exc(), '</div>'],
    'translate3d -9999':
      ['<div style="transform:translate3d(-9999px,0,0)">',
        exc(), '</div>'],
    'matrix zero':
      ['<div style="transform:matrix(0,0,0,0,0,0)">',
        exc(), '</div>'],
    'clip inset(50% 0)':
      ['<div style="clip-path:inset(50% 0)">', exc(), '</div>'],
    'clip inset(0 50%)':
      ['<div style="clip-path:inset(0 50%)">', exc(), '</div>'],
    'clip circle(0)':
      ['<div style="clip-path:circle(0)">', exc(), '</div>'],
    'escape display value':
      ['<div style="display:\\6e one">', exc(), '</div>'],
    'escape display property':
      ['<div style="displ\\61y:none">', exc(), '</div>'],
    'class collapse': ['<div class="collapse">', exc(), '</div>'],
    'class text-transparent':
      ['<div class="text-transparent">', exc(), '</div>'],
    'class scale-0': ['<div class="scale-0">', exc(), '</div>'],
    'class [display:none]':
      ['<div class="[display:none]">', exc(), '</div>'],
    'class w-0 h-0 overflow-hidden':
      ['<div class="w-0 h-0 overflow-hidden">', exc(), '</div>'],
    'class is-hidden': ['<div class="is-hidden">', exc(), '</div>'],
    'class hide': ['<div class="hide">', exc(), '</div>'],
  };
  for (const [name, lines] of Object.entries(hidden)) {
    it(name, () => assert.deepEqual(
      idsOf([...lines, exc('EXC-2')]), ['EXC-2'], name));
  }
  it('visible controls stay visible', () => {
    for (const lines of [
      ['<div style="display:block">', exc(), '</div>'],
      ['<style>.gone{display:none}</style>',
        '<div class="Gone">', exc(), '</div>'],
      ['<style>.Gone{display:none}</style>',
        '<div class="gone">', exc(), '</div>'],
      ['<div style="color:rgba(0,0,0,50%)">', exc(), '</div>'],
      ['<div style="transform:scale(1,1)">', exc(), '</div>'],
      ['<div style="opacity:.01">', exc(), '</div>'],
      ['<style>.gone.also{display:none}</style>',
        '<div class="gone">', exc(), '</div>'],
      ['<style>.gone:not(.shown){display:none}</style>',
        '<div class="gone shown">', exc(), '</div>'],
      [exc()],
    ]) {
      assert.deepEqual(idsOf(lines), ['EXC-1'], lines[0]);
    }
  });
});

describe('r39a M2 demo/dead/future headings close the section',
  () => {
    const words = ['Demo', 'Mock', 'Placeholder', 'Dummy',
      'Fictitious', 'Specimen', 'Illustration', 'Exemplar',
      'Bygone', 'Erstwhile', 'Abandoned', 'Discarded',
      'Scrapped', 'Shelved', 'Dormant', 'Frozen', 'Halted',
      'Ended', 'Inoperative', 'Dead', 'Prospective',
      'Imminent', 'Intended', 'Envisioned', 'WIP',
      'Work-in-progress'];
    for (const word of words) {
      it(word + ' prefix/trailing', () => {
        for (const heading of [word + ' exclusions',
            'Exclusions (' + word.toLowerCase() + ')']) {
          const parsed = parseModel('SECURITY_MODEL.md',
            ['## ' + heading, exc()].join('\n'));
          assert.equal(parsed.exclusions.length, 0, heading);
        }
      });
    }
    it('separator forms close the section', () => {
      for (const heading of ['Exclusions {example}',
          'Exclusions | example', 'Exclusions / example',
          'Exclusions (not active)',
          'Exclusions — for example']) {
        const parsed = parseModel('SECURITY_MODEL.md',
          ['## ' + heading, exc()].join('\n'));
        assert.equal(parsed.exclusions.length, 0, heading);
      }
    });
    it('bare forms end a live section', () => {
      for (const bare of ['Example:', 'Example.',
          'Example only', 'Prior version', 'Template only',
          'Draft version', 'Demo', 'Mock', 'Placeholder',
          'Dead', 'Dormant']) {
        const parsed = parseModel('SECURITY_MODEL.md', [
          '## Exclusions', exc(), '### ' + bare, exc('EXC-2'),
        ].join('\n'));
        assert.deepEqual(parsed.exclusions.map((e) => e.id),
          ['EXC-1'], bare);
      }
    });
    it('live controls stay live', () => {
      for (const heading of ['Active exclusions',
          'Live exclusions', 'Exclusions for prior incidents',
          'Exclusions for demo tenants',
          'Exclusions for demo tenants (live)']) {
        const parsed = parseModel('SECURITY_MODEL.md',
          ['## ' + heading, exc()].join('\n'));
        assert.equal(parsed.exclusions.length, 1, heading);
      }
    });
    it('confirmed (demo|mock|...) does not confirm', () => {
      for (const word of ['demo', 'mock', 'dummy',
          'fictitious', 'specimen', 'bygone', 'prospective',
          'illustration']) {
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
  });

describe('r39a M3 symbol-cluster negation suppresses nothing',
  () => {
    const entryOf = (scope, category) =>
      parseModel('SECURITY_MODEL.md',
        '## Exclusions\n' + exc('EXC-1', scope, category) + '\n')
        .exclusions[0];
    it('any symbol cluster before category is unresolved', () => {
      for (const symbol of ['^', '!=', '<>', '!!', '∉', '!',
          '~', '≠', '¬', '-', '+', '<', '>', '==', '===',
          '!==', '≤', '≥', '∅']) {
        const category = 'category: ' + symbol + 'authz';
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
    it('symbol-negated scope file suppresses nothing', () => {
      for (const scope of ['-`src/a.js`', '^`src/a.js`',
          '!=`src/a.js`', '<>`src/a.js`']) {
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
    it('baseline scopeCovers symbol forms cover nothing', () => {
      assert.equal(scopeCovers('-src/a.js', 'src/a.js'), false);
      assert.equal(scopeCovers('^src/a.js', 'src/a.js'), false);
      assert.equal(scopeCovers('src/ -src/a.js', 'src/a.js'),
        false);
      assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
    });
    it('plain category controls resolve', () => {
      for (const category of ['category=authz',
          'category authz', 'category: authz']) {
        const entry = entryOf('`src/a.js`', category);
        assert.equal(exclusionState(entry, TODAY).resolved,
          true, category);
        assert.equal(exclusionSuppresses(entry,
          { file: 'src/a.js', category: 'authz' }, TODAY),
        true, category);
      }
    });
  });

describe('r39a M4 sanitize XML stems and CLI forms', () => {
  it('XML credential stems redact, look-alikes stay', () => {
    for (const name of ['passcode', 'pin', 'otp', 'totp',
        'mfaCode', 'verificationCode', 'authorization',
        'auth', 'creds', 'securityAnswer', 'keyMaterial',
        'Passcode', 'PIN', 'OTP', 'authCode']) {
      const text = '<' + name + '>' + VALUE + '</' + name + '>';
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
    for (const name of ['Username', 'publicKey', 'Author',
        'Shipping', 'Keyboard']) {
      assert.equal(sanitizeText('<' + name + '>alice</' +
        name + '>'), '<' + name + '>alice</' + name + '>', name);
    }
  });
  it('CLI credential forms redact', () => {
    for (const text of [
      'isql -P ' + VALUE,
      'isql -P' + VALUE,
      'bcp db..t in f -P ' + VALUE,
      'keytool -storepass ' + VALUE,
      'keytool -keypass ' + VALUE,
      'jarsigner -storepass ' + VALUE + ' a.jar',
      'jarsigner -keypass ' + VALUE + ' a.jar',
      'psexec -p ' + VALUE + ' cmd',
      'psexec64 -p ' + VALUE,
      'smbpasswd -s alice ' + VALUE,
      'chpasswd <<EOF\nalice:' + VALUE + '\nEOF',
      "chpasswd <<'EOF'\nalice:" + VALUE + '\nbob:' + VALUE +
        '2\nEOF',
    ]) {
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
  });
  it('no leak into SARIF', () => {
    const sarif = toSarif({ version: 1, findings: [{
      id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
      verdict: 'confirmed', category: 'authz',
      title: '<passcode>' + VALUE + '</passcode> isql -P ' +
        VALUE,
      file: 'src/a.js', lineStart: 1,
      attackPath: 'keytool -storepass ' + VALUE,
      impact: 'y', fix: 'z',
    }] }, '1.0');
    assert.ok(!JSON.stringify(sarif).includes(VALUE));
  });
});

describe('r39a M5 scanner exclusion keys and files', () => {
  const broadOf = (file, content) => {
    const root = tempRepo();
    write(root, file, content);
    return auditScannerConfigs(root);
  };
  it('new keys with ["**"] flag broad in .semgrep.yml', () => {
    for (const key of ['ignored_advisories',
        'allowed_advisories', 'accepted_cves',
        'accepted_vulnerabilities', 'waived_cves',
        'bypassed_rules', 'not_scanned', 'pathsToSkip',
        'excluded_dependencies', 'allowlisted_cves',
        'denied_cves', 'blocked_cves', 'exceptions_list',
        'waiver_list', 'risk_acceptances', 'accepted_risks',
        'false_positives', 'known_issues']) {
      const audit = broadOf('.semgrep.yml',
        key + ': ["**"]\n');
      assert.ok(audit.findings.some((f) => f.broad), key);
    }
  });
  it('eslint.config.ts/.mts are inspected', () => {
    for (const file of ['eslint.config.ts',
        'eslint.config.mts']) {
      const audit = broadOf(file,
        'export default [{ ignores: ["**"] }];\n');
      assert.ok(audit.inspected.includes(file), file);
      assert.ok(audit.findings.some((f) => f.broad), file);
    }
  });
  it('exclude-cwe-79 mints no id', () => {
    assert.equal(cweFromRule(
      { properties: { tags: ['exclude-cwe-79'] } }, 'x'),
    undefined);
    assert.equal(cweFromRule({}, 'exclude-cwe-79'), undefined);
    assert.equal(cweFromRule(
      { properties: { tags: ['cwe-79'] } }, 'x'), 'CWE-79');
  });
});

describe('r39a M6 placeholder disposition suppresses nothing',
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
      for (const reason of ['demo', 'mock', 'illustrative',
          'specimen', 'to be written', 'to be completed',
          'to be filled', 'fill this', 'fill me in',
          'write here', 'text here', 'content here',
          'description here', 'summary here', 'name here',
          'your text here', 'enter text', 'provide details',
          'add text', 'insert value', 'replace this',
          'change me', 'edit me', 'update me', 'none yet',
          'n/a yet', 'blah blah', 'asdfasdf', 'qwerty',
          'test123', 'sample123']) {
        assert.equal(isPlaceholderText(reason), true, reason);
        assert.equal(dispositionSuppresses(
          { ...base, outcomeReason: reason }, now),
        false, reason);
      }
    });
    it('placeholder owners are invalid, gate closed', () => {
      for (const owner of ['mock', 'your name', 'name here',
          'add name', 'enter name']) {
        assert.equal(validOwner(owner), false, owner);
        assert.equal(dispositionSuppresses(
          { ...base, outcomeOwner: owner }, now),
        false, owner);
      }
    });
    it('CVSS justification placeholder is placeholder', () => {
      assert.equal(isPlaceholderText(
        'to be written later please placeholder'), true);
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

describe('r39a M7 PoC ephemeral trees are refused', () => {
  it('ephemeral artifact dirs refuse like node_modules', () => {
    for (const dir of ['.tmp', 'cache', 'output', 'gen',
        'codegen', '.generated', '__generated__',
        '.nyc_output', 'htmlcov', '.pytest_cache',
        '.mypy_cache', '.ruff_cache', '.tox', '.nox',
        '_build', '.build', 'DerivedData', '.angular',
        'storybook-static', '.vercel', '.netlify',
        '.serverless', '.aws-sam', 'cdk.out',
        'site-packages', '.swiftpm', 'elm-stuff']) {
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

describe('r39a M8 home paths redact', () => {
  const sarifOf = (file, title = 'T') => toSarif({
    version: 1, findings: [{
      id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
      verdict: 'confirmed', category: 'authz', title,
      file, lineStart: 1, attackPath: 'x', impact: 'y',
      fix: 'z',
    }] }, '1.0');
  it('home uri spellings export [redacted-path]', () => {
    for (const file of ['${HOME}/secret.js',
        '~alice/secret.js', '~/secret.js', '$HOME/secret.js',
        '%7E/secret.js']) {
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
    for (const title of ['leak ${HOME}/secret.js here',
        'leak ~alice/secret.js here',
        'leak ~/secret.js here']) {
      assert.ok(!JSON.stringify(sarifOf('src/a.js', title))
        .includes('secret.js'), title);
    }
  });
  it('normalizeUri returns null for home spellings', () => {
    for (const uri of ['~/secret.js', '$HOME/secret.js',
        '${HOME}/secret.js', '~alice/secret.js',
        '%7E/secret.js', '%7ealice/secret.js']) {
      assert.equal(normalizeUri(uri), null, uri);
    }
    assert.equal(normalizeUri('src/a.js'), 'src/a.js');
  });
});
