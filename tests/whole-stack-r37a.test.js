'use strict';
// Round 37 Group A pins + controls: hidden/non-rendered
// blocks (opacity:0, d-none/sr-only/visually-hidden,
// noscript/iframe/object/xmp/head/title, spaced aria-hidden,
// CSS-comment display:none, offscreen, font-size:0,
// transparent color) are not policy while visible controls
// stay; dead headings (cancelled/historical/rescinded/
// unapproved/under-review/future/deactivated/annulled/
// terminated/legacy/outdated/stale/lapsed/unreviewed/
// awaiting/upcoming/old/past/nonactive) close a section
// while descriptive trailing prose stays live; a negated
// category value is unresolved/broad and never widens while
// a plain category resolves and suppresses; sanitize
// redacts XML credential elements, zip -P, 7z/rar -p,
// net user passwords, and bare-space npm credential names
// while prompt forms stay; generic exclusion keys in
// block/inline/indented/list-nested form flag broad, known
// non-scanner basenames leave the generic root-YAML sweep,
// sonar/bandit/.eslintignore are audited, and CWE range
// tags mint no id; a PoC artifact need not contain its
// marker literally (non-empty, hash-recorded, outside
// ephemeral trees is the check; empty/ephemeral refused);
// placeholder fixme/fix me/coming soon/insert-forms;
// traversal/absolute/encoded SARIF URIs export
// [redacted-path] while dotfiles/normal paths stay literal.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { parseModel, exclusionScope, exclusionState,
  exclusionSuppresses } = require('../scripts/security-model');
const { sanitizeText, auditScannerConfigs, cweFromRule } =
  require('../scripts/scanner-leads');
const { createBaseline, compareBaseline } =
  require('../scripts/baseline');
const { isPlaceholderText } = require('../scripts/lib');
const { toSarif } = require('../scripts/findings-to-sarif');
const TODAY = '2026-12-24';
const VALUE = 'VALUE123secret';
const exc = (id = 'EXC-1', scope = '`src/a.js`',
  category = 'category: authz') =>
  '- **' + id + '** Scope: ' + scope + ' ' + category +
  ' — legacy. Owner: Alice Chen. Review by: 2027-06-01. ' +
  'Status: confirmed';
const idsOf = (lines) => parseModel('SECURITY_MODEL.md',
  ['## Exclusions', ...lines].join('\n')).exclusions
  .map((entry) => entry.id);
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r37a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src/a.js'), 'export const x = 1;\n');
  return root;
}
function write(root, relative, content = 'x\n') {
  const absolute = path.join(root, relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content);
}

describe('r37a M1 hidden/non-rendered blocks are not policy', () => {
  const hidden = {
    'opacity 0': ['<div style="opacity:0">', exc(), '</div>'],
    'opacity 0%': ['<div style="opacity: 0%">', exc(), '</div>'],
    'd-none class': ['<div class="d-none">', exc(), '</div>'],
    'responsive d-none': ['<div class="sm:d-none">', exc(), '</div>'],
    'sr-only class': ['<div class="sr-only">', exc(), '</div>'],
    'visually-hidden class': ['<div class="visually-hidden">',
      exc(), '</div>'],
    noscript: ['<noscript>', exc(), '</noscript>'],
    iframe: ['<iframe>', exc(), '</iframe>'],
    title: ['<title>', exc(), '</title>'],
    'spaced aria-hidden': ['<div aria-hidden = " true ">',
      exc(), '</div>'],
    'css comment before colon':
      ['<div style="display/*x*/:none">', exc(), '</div>'],
    'css comment after colon':
      ['<div style="display:/*x*/none">', exc(), '</div>'],
    offscreen: ['<div style="position:absolute;left:-9999px">',
      exc(), '</div>'],
    'text-indent offscreen':
      ['<div style="text-indent:-9999px">', exc(), '</div>'],
    'font-size 0': ['<div style="font-size:0">', exc(), '</div>'],
    'transparent color': ['<div style="color:transparent">',
      exc(), '</div>'],
    object: ['<object>', exc(), '</object>'],
    xmp: ['<xmp>', exc(), '</xmp>'],
    head: ['<head>', exc(), '</head>'],
    textarea: ['<textarea>', exc(), '</textarea>'],
    noframes: ['<noframes>', exc(), '</noframes>'],
  };
  for (const [name, lines] of Object.entries(hidden)) {
    it(name, () => assert.deepEqual(
      idsOf([...lines, exc('EXC-2')]), ['EXC-2'], name));
  }
  it('visible controls stay visible', () => {
    for (const lines of [
      ['<div style="opacity:0.5">', exc(), '</div>'],
      ['<div style="font-size:1px">', exc(), '</div>'],
      ['<div style="color:red">', exc(), '</div>'],
      ['<div class="d-block">', exc(), '</div>'],
      ['<div aria-hidden="false">', exc(), '</div>'],
      ['<div>', exc(), '</div>'],
      ['<details open>', exc(), '</details>'],
      [exc()],
    ]) {
      assert.deepEqual(idsOf(lines), ['EXC-1'], lines[0]);
    }
  });
});

describe('r37a M2 dead headings close the section', () => {
  for (const heading of ['Cancelled exclusions',
    'Canceled exclusions', 'Historical exclusions',
    'Rescinded exclusions', 'Unapproved exclusions',
    'Under-review exclusions', 'Under review exclusions',
    'Future exclusions', 'Deactivated exclusions',
    'Annulled exclusions', 'Terminated exclusions',
    'Legacy exclusions', 'Outdated exclusions',
    'Stale exclusions', 'Lapsed exclusions',
    'Unreviewed exclusions', 'Awaiting exclusions',
    'Upcoming exclusions', 'Old exclusions', 'Past exclusions',
    'Nonactive exclusions', 'Non-active exclusions',
    'Exclusions (historical)', 'Exclusions — legacy',
    'Exclusions: outdated', 'Cancelled accepted risks',
    'Historical invariants']) {
    it(heading, () => {
      const parsed = parseModel('SECURITY_MODEL.md',
        ['## ' + heading, exc()].join('\n'));
      assert.equal(parsed.exclusions.length, 0, heading);
      assert.equal(parsed.acceptedRisks.length, 0, heading);
      assert.equal(parsed.invariants.length, 0, heading);
    });
  }
  it('bare dead subheading ends a live section', () => {
    for (const bare of ['Cancelled', 'Historical', 'Legacy',
      'Future', 'Old', 'Past', 'Awaiting', 'Nonactive']) {
      const parsed = parseModel('SECURITY_MODEL.md', [
        '## Exclusions', exc(), '### ' + bare, exc('EXC-2'),
      ].join('\n'));
      assert.deepEqual(parsed.exclusions.map((e) => e.id),
        ['EXC-1'], bare);
    }
  });
  it('descriptive trailing prose stays live', () => {
    const legacy = parseModel('SECURITY_MODEL.md',
      ['## Exclusions for legacy API', exc()].join('\n'));
    assert.deepEqual(legacy.exclusions.map((e) => e.id), ['EXC-1']);
    const past = parseModel('SECURITY_MODEL.md', [
      '## Accepted risks from past incidents',
      '- **AR-1** Old risk. Owner: Alice Chen. ' +
        'Review by: 2027-06-01.',
    ].join('\n'));
    assert.deepEqual(past.acceptedRisks.map((e) => e.id), ['AR-1']);
    for (const heading of ['Exclusions', 'Active exclusions',
      'Confirmed exclusions']) {
      const parsed = parseModel('SECURITY_MODEL.md',
        ['## ' + heading, exc()].join('\n'));
      assert.equal(parsed.exclusions.length, 1, heading);
    }
  });
});

describe('r37a M3 negated category never widens', () => {
  const entryOf = (category) => parseModel('SECURITY_MODEL.md',
    '## Exclusions\n' + exc('EXC-1', '`src/a.js`', category) + '\n')
    .exclusions[0];
  it('plain category resolves and suppresses (control)', () => {
    const entry = entryOf('category: authz');
    assert.deepEqual(exclusionScope(entry).categories, ['authz']);
    assert.equal(exclusionScope(entry).broad, false);
    assert.equal(exclusionState(entry, TODAY).resolved, true);
    assert.equal(exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'authz' }, TODAY), true);
    assert.equal(exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'xss' }, TODAY), false);
  });
  it('negated forms are unresolved/broad, suppress nothing', () => {
    for (const category of ['category: not authz',
      'category: excluding authz', 'category: except authz',
      'category: non-authz', 'category: non authz',
      'category: never authz', 'category: no authz',
      'categories: not authz', 'category: "not authz"',
      "category: 'excluding authz'", 'category: [not authz]',
      'category: (excluding authz)',
      'category: [authz, not xss]',
      'category: authz, not xss']) {
      const entry = entryOf(category);
      const scope = exclusionScope(entry);
      assert.equal(scope.broad, true, category);
      assert.ok(scope.categories.includes(''), category);
      assert.equal(exclusionState(entry, TODAY).resolved, false,
        category);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'authz' }, TODAY), false,
        category);
      assert.equal(exclusionSuppresses(entry,
        { file: 'src/a.js', category: 'xss' }, TODAY), false,
        category);
    }
  });
});

describe('r37a M4 sanitize XML/CLI/npm credential forms', () => {
  it('XML credential elements redact', () => {
    for (const text of [
      '<Password>' + VALUE + '</Password>',
      '<Secret>' + VALUE + '</Secret>',
      '<Token>' + VALUE + '</Token>',
      '<apiKey>' + VALUE + '</apiKey>',
      '<ns:Password attr="x">' + VALUE + '</ns:Password>',
      '<Password><x>' + VALUE + '</x></Password>',
    ]) {
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
    assert.equal(sanitizeText('<Username>alice</Username>'),
      '<Username>alice</Username>');
  });
  it('zip/7z/rar/net user forms redact; prompts kept', () => {
    for (const text of [
      'zip -P ' + VALUE + ' a.zip f',
      'zip -P' + VALUE + ' a.zip',
      'zip -rP ' + VALUE + ' a.zip',
      '7z a -p' + VALUE + ' a.7z',
      '7z a -p ' + VALUE + ' a.7z',
      'rar a -p' + VALUE + ' a.rar',
      'unrar x -p ' + VALUE + ' a.rar',
      'net user alice ' + VALUE + ' /add',
      'net user alice ' + VALUE,
    ]) {
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
    for (const text of ['net user alice * /add',
      'net user alice /add', 'rar a -p- a.rar',
      'zip -r a.zip f', '7z a a.7z f']) {
      assert.equal(sanitizeText(text), text, text);
    }
  });
  it('bare-space npm credential names redact', () => {
    for (const text of ['_authToken ' + VALUE, '_auth ' + VALUE,
      '_password ' + VALUE,
      'npm config set //registry.npmjs.org/:_authToken ' + VALUE]) {
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
  });
});

describe('r37a M5 generic exclusion keys and config sweep', () => {
  const broadOf = (file, content) => {
    const root = tempRepo();
    write(root, file, content);
    return auditScannerConfigs(root);
  };
  it('generic keys block/inline/indented/list-nested flag broad', () => {
    for (const [file, content] of [
      ['.semgrep.yml', 'exclude_patterns:\n  - "**"\n'],
      ['scanner.json', '{"excludePatterns":["**"]}\n'],
      ['.semgrep.yml', 'ignored-globs: ["**"]\n'],
      ['.semgrep.yml', 'skip_checks:\n  - "**"\n'],
      ['.semgrep.yml', 'exclusions: ["**"]\n'],
      ['.semgrep.yml', 'ignorePatterns:\n  - "**"\n'],
      ['.semgrep.yml', 'omit_paths: ["**"]\n'],
      ['.semgrep.yml', 'disabled_rules: ["**"]\n'],
      ['.semgrep.yml', 'suppress_patterns:\n  - "**"\n'],
      ['.semgrep.yml', 'allowlist_patterns: ["**"]\n'],
      ['scanner.json', '{"excludeRegex":"**"}\n'],
      ['.semgrep.yml', 'skipped_files: ["**"]\n'],
      ['.semgrep.yml', 'exceptions:\n  - "**"\n'],
      ['.semgrep.yml', 'overrides: ["**"]\n'],
      ['.semgrep.yml', 'paths-ignore: ["**"]\n'],
      ['.semgrep.yml', 'exclude_dirs: ["**"]\n'],
      ['.semgrep.yml', 'ignoredPaths: ["**"]\n'],
      ['.semgrep.yml', 'skip-files: ["**"]\n'],
      ['.semgrep.yml', 'bypass: ["**"]\n'],
      ['.semgrep.yml', 'whitelist: ["**"]\n'],
      ['.semgrep.yml', 'scanner:\n  skip-dirs: ["src/**"]\n'],
      ['.semgrep.yml', '- exclude: ["**"]\n'],
      ['.semgrep.yml',
        'items:\n  - exclude_patterns:\n      - "**"\n'],
      ['custom.yml', 'exclude_patterns:\n  - "**"\n'],
      ['.semgrep.yml', 'excludes: ["**"]\n'],
      ['.semgrep.yml', 'ignores: ["**"]\n'],
    ]) {
      const audit = broadOf(file, content);
      assert.ok(audit.findings.some((f) => f.broad),
        file + ' ' + content);
    }
    const narrow = broadOf('.semgrep.yml',
      'exclude_patterns:\n  - "fixtures/**"\n');
    assert.ok(!narrow.findings.some((f) => f.broad));
    // Bare disabled/skipped are disabled-rule keys, not
    // exclusions: disabled: "false" flags nothing, while
    // disabled: "true" is a broad disabled-rule.
    const off = broadOf('.semgrep.yml', 'disabled: "false"\n');
    assert.deepEqual(off.findings, []);
    const on = broadOf('.semgrep.yml', 'disabled: "true"\n');
    assert.equal(on.findings[0].kind, 'disabled-rule');
    assert.equal(on.findings[0].broad, true);
  });
  it('sonar/bandit/.eslintignore are audited', () => {
    for (const [file, content] of [
      ['sonar-project.properties', 'sonar.exclusions=**\n'],
      ['sonar-project.properties', 'sonar.exclusions=src/**\n'],
      ['.bandit', '[bandit]\nexclude = **\n'],
      ['bandit.yaml', 'exclude_dirs: ["**"]\n'],
      ['.eslintignore', '**\n'],
      ['.eslintignore', 'src/**\n'],
    ]) {
      const audit = broadOf(file, content);
      assert.ok(audit.inspected.includes(file), file);
      assert.ok(audit.findings.some((f) => f.broad), file);
    }
  });
  it('known non-scanner basenames leave the generic sweep', () => {
    for (const file of ['codecov.yml', '.codecov.yaml',
      'dependabot.yml', 'docker-compose.yml', 'compose.yaml',
      'mkdocs.yml', '_config.yml', '.readthedocs.yml',
      'netlify.toml']) {
      const audit = broadOf(file, 'ignore:\n  - "**"\n');
      assert.ok(!audit.inspected.includes(file), file);
      assert.ok(!audit.findings.some((f) => f.broad), file);
    }
  });
  it('CWE range tags mint no first id; single id resolves', () => {
    assert.equal(cweFromRule(
      { properties: { tags: ['cwe-79-89'] } }, 'x'), undefined);
    assert.equal(cweFromRule(
      { properties: { cwe: 'CWE-79..CWE-89' } }, 'x'), undefined);
    assert.equal(cweFromRule({}, 'cwe-79-89'), undefined);
    assert.equal(cweFromRule(
      { relationships: [{ target: { id: 'CWE-79-89' } }] }, 'x'),
    undefined);
    assert.equal(cweFromRule(
      { properties: { tags: ['cwe-79'] } }, 'x'), 'CWE-79');
    assert.equal(cweFromRule({}, 'cwe-862'), 'CWE-862');
  });
});

const pocFinding = (artifact, marker = 'LOUPE-POC-F1') => ({
  id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
  verdict: 'confirmed', category: 'authz', title: 'Record readable',
  file: 'src/a.js', lineStart: 1, attackPath: 'GET /records/:id',
  impact: 'disclosure', fix: 'check owner',
  poc: { artifact, bounded: true, usesLiveCredentials: false,
    usesRealData: false, marker, reproducesOnBaseline: true },
});

describe('r37a baseline PoC marker is output, not a literal', () => {
  it('legit PoC without the literal marker is accepted', () => {
    const root = tempRepo();
    write(root, '.loupe/poc/f-1.js',
      'console.log("LOUPE-POC-" + "F1");\n');
    const doc = { version: 1,
      findings: [pocFinding('.loupe/poc/f-1.js')] };
    const baseline = createBaseline(root, doc);
    assert.match(baseline.files['.loupe/poc/f-1.js'],
      /^[0-9a-f]{64}:/);
    assert.equal(compareBaseline(root, baseline, doc).known.length, 1);
  });
  it('empty/ephemeral PoC still refused', () => {
    for (const [artifact, content] of [
      ['.loupe/poc/f-1.js', ''],
      ['.loupe/poc/f-1.js', ' \n'],
      ['node_modules/poc/f-1.js', 'console.log(1);\n'],
      ['dist/f-1.js', 'console.log(1);\n'],
      ['src/dist/f-1.js', 'console.log(1);\n'],
    ]) {
      const root = tempRepo();
      write(root, artifact, content);
      assert.throws(() => createBaseline(root,
        { version: 1, findings: [pocFinding(artifact)] }),
      /poc/, artifact);
    }
  });
});

describe('r37a lib placeholder forms', () => {
  it('fixme/fix me/coming soon/insert-forms are placeholders', () => {
    for (const text of ['fixme', 'FIXME', 'fix me', 'coming soon',
      'Coming soon.', 'insert', 'insert details', 'insert here',
      'insert text', 'insert content', 'insert description',
      'insert summary', 'fixme: later']) {
      assert.equal(isPlaceholderText(text), true, text);
    }
    assert.equal(isPlaceholderText(
      'insert the owner check in src/a.js before release ' +
      'because the record token leaks to other members'), false);
  });
});

describe('r37a SARIF traversal URIs redact, normal paths literal', () => {
  const uriOf = (file) => {
    const sarif = toSarif({ version: 1, findings: [{
      id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
      verdict: 'confirmed', category: 'authz', title: 'T', file,
      lineStart: 1, attackPath: 'x', impact: 'y', fix: 'z',
    }] }, '1.0');
    return sarif.runs[0].results[0].locations[0]
      .physicalLocation.artifactLocation.uri;
  };
  it('traversal/absolute/encoded URIs export [redacted-path]', () => {
    for (const file of ['a/b/../c.js', '../secret.js',
      '..%2fsecret.js', 'src/%2e%2e/x.js', 'src/%252e%252e/x.js',
      '/etc/passwd', 'C:\\x.js', '//host/x.js']) {
      assert.equal(uriOf(file), '[redacted-path]', file);
    }
  });
  it('dotfiles and normal paths stay literal', () => {
    assert.equal(uriOf('src/a.js'), 'src/a.js');
    assert.equal(uriOf('src/..hidden/a.js'), 'src/..hidden/a.js');
    assert.equal(uriOf('.github/workflows/ci.yml'),
      '.github/workflows/ci.yml');
    assert.equal(uriOf('.eslintrc.js'), '.eslintrc.js');
  });
});
