'use strict';
// Round 36 Group A pins + controls: hidden details/template/
// script/div blocks (multiline, self-closing, nested,
// comment/code closes) are not policy; proposed/draft/etc.
// headings close a section (numbered/appendix included);
// bare admin/Makefile/Dockerfile scopes and category=/""/''/
// backtick/- forms parse as restrictions; empty/
// node_modules/dist PoCs refused (a no-marker-literal PoC
// is accepted since round 37: the marker is its output) and
// post-baseline PoC deletion detected via the recorded files hash; placeholder
// errors redact the value (findings + standards CVSS);
// sanitize JSON-quoted OAuth names, EncryptedAssertion/
// SignatureValue XML, mysqldump/mongo/mongosh/podman/helm -p,
// redis -a, ldap -w, htpasswd -b; scanner discovery under
// tools/scanner/config and config/semgrep/main, one-line
// JSON, skip-dirs keys, cap flooding is a gap/nonzero.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { parseModel, exclusionScope, exclusionState,
  exclusionSuppresses } = require('../scripts/security-model');
const { createBaseline, compareBaseline, validateBaseline } =
  require('../scripts/baseline');
const { validateFindings, validateOutcomeFields,
  validatePocFields } = require('../scripts/findings');
const { validateStandards } = require('../scripts/standards');
const { sanitizeText, auditScannerConfigs, ingest } =
  require('../scripts/scanner-leads');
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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r36a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src/a.js'), 'export const x = 1;\n');
  return root;
}
function write(root, relative, content = 'x\n') {
  const absolute = path.join(root, relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content);
}

describe('r36a M1 hidden blocks are not policy', () => {
  const hidden = {
    'multiline details tag': ['<details', 'hidden>', exc(),
      '</details>', exc('EXC-2')],
    'multiline details attrs': ['<details', '>', exc(),
      '</details>', exc('EXC-2')],
    'nested same-line': ['<details><details>x</details>' +
      exc() + '</details>', exc('EXC-2')],
    'comment close inside': ['<details>', '<!-- </details> -->',
      exc(), '</details>', exc('EXC-2')],
    'code-span close inside': ['<details>', '`</details>`',
      exc(), '</details>', exc('EXC-2')],
    'fenced close inside': ['<details>', '```', '</details>',
      '```', exc(), '</details>', exc('EXC-2')],
    template: ['<template>', exc(), '</template>', exc('EXC-2')],
    'nested template': ['<template><template>x</template>',
      exc(), '</template>', exc('EXC-2')],
    script: ['<script>', exc(), '</script>', exc('EXC-2')],
    'div hidden': ['<div hidden>', exc(), '</div>', exc('EXC-2')],
    'div display none': ['<div style="display:none">', exc(),
      '</div>', exc('EXC-2')],
    'div multiline hidden': ['<div', 'hidden>', exc(), '</div>',
      exc('EXC-2')],
    'div hidden nested div': ['<div hidden><div>x</div>', exc(),
      '</div>', exc('EXC-2')],
    'details open hidden': ['<details open hidden>', exc(),
      '</details>', exc('EXC-2')],
    'multiline close': ['<details>', exc(), '</details', '>',
      exc('EXC-2')],
  };
  for (const [name, lines] of Object.entries(hidden)) {
    it(name, () => assert.deepEqual(idsOf(lines), ['EXC-2']));
  }
  it('visible controls count', () => {
    assert.deepEqual(idsOf(['<details/>', exc()]), ['EXC-1']);
    assert.deepEqual(idsOf(['<details />', exc()]), ['EXC-1']);
    assert.deepEqual(idsOf(['<div hidden/>', exc()]), ['EXC-1']);
    assert.deepEqual(idsOf(['<details open>', exc(),
      '</details>']), ['EXC-1']);
    assert.deepEqual(idsOf(['<div>', exc(), '</div>']), ['EXC-1']);
    assert.deepEqual(idsOf(['<!-->', exc()]), ['EXC-1']);
    assert.deepEqual(idsOf(['<!-- x --!>', exc()]), ['EXC-1']);
    assert.deepEqual(idsOf(['`<details>`', exc()]), ['EXC-1']);
    assert.deepEqual(idsOf(['<!-- <details> -->', exc()]),
      ['EXC-1']);
  });
});

describe('r36a M2 qualifier headings close the section', () => {
  for (const heading of ['Proposed exclusions', 'Draft exclusions',
    'Pending exclusions', 'Inactive exclusions',
    'Disabled exclusions', 'Suspended exclusions',
    'Unconfirmed exclusions', 'Formerly accepted risks',
    'Expired accepted risks', 'Exclusions (proposed)',
    'Proposed: exclusions', '1. Draft exclusions',
    '2) Pending invariants', 'Appendix A — proposed exclusions',
    'Appendix: exclusions we do not accept',
    'We do not accept exclusions',
    'Accepted risks we do not accept']) {
    it(heading, () => {
      const parsed = parseModel('SECURITY_MODEL.md',
        ['## ' + heading, exc()].join('\n'));
      assert.equal(parsed.exclusions.length, 0, heading);
      assert.equal(parsed.acceptedRisks.length, 0, heading);
      assert.equal(parsed.invariants.length, 0, heading);
    });
  }
  it('bare qualifier subheading ends a live section', () => {
    const parsed = parseModel('SECURITY_MODEL.md', [
      '## Exclusions', exc(), '### Draft', exc('EXC-2'),
    ].join('\n'));
    assert.deepEqual(parsed.exclusions.map((e) => e.id), ['EXC-1']);
  });
  it('live controls open', () => {
    for (const heading of ['Exclusions', '1. Exclusions',
      'Appendix: Exclusions', 'Active exclusions',
      'Confirmed exclusions']) {
      const parsed = parseModel('SECURITY_MODEL.md',
        ['## ' + heading, exc()].join('\n'));
      assert.equal(parsed.exclusions.length, 1, heading);
    }
  });
});

describe('r36a M3 bare scope and category forms', () => {
  const entryOf = (scope, category) => parseModel(
    'SECURITY_MODEL.md',
    '## Exclusions\n' + exc('EXC-1', scope, category) + '\n')
    .exclusions[0];
  it('bare admin/Makefile/Dockerfile not dropped', () => {
    for (const scope of ['admin', '`admin`', 'Makefile',
      '`Makefile`', 'Dockerfile', '`Dockerfile`', 'src/admin',
      '"admin"']) {
      const parsed = exclusionScope(entryOf(scope));
      assert.equal(parsed.paths.length, 1, scope);
      assert.deepEqual(parsed.categories, ['authz'], scope);
    }
    const admin = entryOf('admin');
    assert.equal(exclusionSuppresses(admin,
      { file: 'admin/panel.js', category: 'authz' }, TODAY), true);
    assert.equal(exclusionSuppresses(admin,
      { file: 'src/a.js', category: 'authz' }, TODAY), false);
    assert.equal(exclusionSuppresses(entryOf('Makefile'),
      { file: 'Makefile', category: 'authz' }, TODAY), true);
    assert.deepEqual(
      exclusionScope(entryOf('admin, billing')).paths,
      ['admin', 'billing']);
    assert.deepEqual(exclusionScope(entryOf('not admin')).paths,
      []);
  });
  it('category forms parse as restrictions', () => {
    for (const category of ['category=authz', 'category=`authz`',
      'category: `authz, xss`', 'category: "authz"',
      'category: [authz, xss]', 'categories=authz,xss']) {
      const parsed = exclusionScope(entryOf('`src/a.js`', category));
      assert.ok(parsed.categories.includes('authz'), category);
      assert.equal(parsed.broad, false, category);
      assert.equal(exclusionState(entryOf('`src/a.js`', category),
        TODAY).resolved, true, category);
    }
    for (const category of ['category=""', "category=''",
      'category: -', 'category=-', 'category:']) {
      const parsed = exclusionScope(entryOf('`src/a.js`', category));
      assert.deepEqual(parsed.categories, [''], category);
      assert.equal(parsed.broad, true, category);
      assert.equal(exclusionState(entryOf('`src/a.js`', category),
        TODAY).resolved, false, category);
      assert.equal(exclusionSuppresses(
        entryOf('`src/a.js`', category),
        { file: 'src/a.js', category: 'authz' }, TODAY), false);
    }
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

describe('r36a M4 poc proof and deletion detection', () => {
  it('empty/ephemeral poc refused', () => {
    for (const [artifact, content] of [
      ['.loupe/poc/f-1.js', ''],
      ['.loupe/poc/f-1.js', ' \n'],
      ['node_modules/poc/f-1.js', 'LOUPE-POC-F1\n'],
      ['dist/f-1.js', 'LOUPE-POC-F1\n'],
      ['src/dist/f-1.js', 'LOUPE-POC-F1\n'],
    ]) {
      const root = tempRepo();
      write(root, artifact, content);
      assert.throws(() => createBaseline(root,
        { version: 1, findings: [pocFinding(artifact)] }),
      /poc/, artifact);
    }
    assert.ok(validatePocFields(pocFinding('node_modules/x.js'),
      'finding', 'confirmed').length > 0);
    assert.ok(validatePocFields(
      pocFinding('.loupe/poc/f-1.js', 'TODO'),
      'finding', 'confirmed').length > 0);
  });
  it('recorded in files; deletion/change detected (control)', () => {
    const root = tempRepo();
    write(root, '.loupe/poc/f-1.js',
      'console.log("LOUPE-POC-F1");\n');
    const doc = { version: 1,
      findings: [pocFinding('.loupe/poc/f-1.js')] };
    const baseline = createBaseline(root, doc);
    assert.match(baseline.files['.loupe/poc/f-1.js'],
      /^[0-9a-f]{64}:/);
    assert.deepEqual(validateBaseline(baseline), []);
    assert.deepEqual(compareBaseline(root, baseline, doc)
      .removedFiles, []);
    assert.equal(compareBaseline(root, baseline, doc).known.length, 1);
    write(root, '.loupe/poc/f-1.js',
      'console.log("LOUPE-POC-F1 changed");\n');
    assert.ok(compareBaseline(root, baseline, doc).changedFiles
      .includes('.loupe/poc/f-1.js'));
    assert.equal(compareBaseline(root, baseline, doc).known.length, 0);
    fs.unlinkSync(path.join(root, '.loupe/poc/f-1.js'));
    const after = compareBaseline(root, baseline, doc);
    assert.ok(after.removedFiles.includes('.loupe/poc/f-1.js'));
    assert.equal(after.known.length, 0);
    const crafted = JSON.parse(JSON.stringify(baseline));
    delete crafted.files['.loupe/poc/f-1.js'];
    assert.ok(validateBaseline(crafted)
      .some((error) => /poc artifact/.test(error)));
  });
});

describe('r36a M5 placeholder errors redact the value', () => {
  const secret = 'TODO ' + VALUE;
  it('outcomeReason/pocWaiver/trace', () => {
    const errors = [
      ...validateOutcomeFields({ outcome: 'accepted-risk',
        outcomeReason: secret, outcomeExpiresAt: '2027-01-01',
        outcomeOwner: 'Alice Chen', file: 'src/a.js' },
        'finding', 'confirmed'),
      ...validatePocFields({ severity: 'HIGH',
        confidence: 'LIKELY', pocWaiver: { reason: secret },
        trace: { source: secret, sink: secret,
          precondition: secret } }, 'finding', 'confirmed'),
    ];
    assert.ok(errors.some((e) => /placeholder/.test(e)));
    assert.ok(!errors.join('\n').includes(VALUE), errors.join('\n'));
  });
  it('condition/verdictReason/standards CVSS', () => {
    const base = { id: 'F-1', severity: 'MEDIUM',
      confidence: 'LIKELY', category: 'authz', title: 'T',
      file: 'src/a.js', lineStart: 1, attackPath: 'x',
      impact: 'y', fix: 'z',
      trace: { source: 'a', sink: 'b', precondition: 'c' } };
    const errors = validateFindings({ version: 1, findings: [
      { ...base, verdict: 'conditional', condition: secret },
      { ...base, id: 'F-2', verdict: 'refuted',
        verdictReason: secret },
    ] });
    assert.ok(errors.some((e) => /condition is a placeholder/
      .test(e)), errors.join('\n'));
    assert.ok(errors.some((e) => /verdictReason is a placeholder/
      .test(e)), errors.join('\n'));
    assert.ok(!errors.join('\n').includes(VALUE));
    const standards = validateStandards({
      cwe: 'CWE-862', owaspTop10: 'A01:2025',
      cvss: { version: '4.0',
        vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
        baseScore: 9.3, justification: secret },
    }, 'finding', 'CRITICAL');
    assert.ok(standards.some((e) => /placeholder/.test(e)),
      standards.join('\n'));
    assert.ok(!standards.join('\n').includes(VALUE));
  });
});

describe('r36a M6 sanitize oauth/XML/CLI forms', () => {
  it('JSON-quoted oauth names and XML values redact', () => {
    for (const text of [
      '{"client_assertion":"' + VALUE + '"}',
      "{'code_verifier':'" + VALUE + "'}",
      '"assertion": "' + VALUE + '"',
      '{"psk":"' + VALUE + '"}',
      '{"signature":"' + VALUE + '"}',
      '<saml:EncryptedAssertion>' + VALUE +
        '</saml:EncryptedAssertion>',
      '<ds:SignatureValue>' + VALUE + '</ds:SignatureValue>',
      '<EncryptedAssertion><x>' + VALUE +
        '</x></EncryptedAssertion>',
    ]) {
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
    assert.equal(sanitizeText('signature verification policy'),
      'signature verification policy');
  });
  it('CLI -p/-a/-w/-b forms redact; prompt/port controls stay', () => {
    for (const text of [
      'mysqldump -p' + VALUE + ' db',
      'mysqldump -p ' + VALUE + ' db',
      'mongo -p ' + VALUE,
      'mongosh -p' + VALUE,
      'podman login -p ' + VALUE + ' registry',
      'helm repo add x url -p ' + VALUE,
      'helm registry login host -p ' + VALUE,
      'redis-cli -a ' + VALUE + ' ping',
      'redis-cli -a' + VALUE,
      'redis-cli --pass ' + VALUE,
      'ldapsearch -w ' + VALUE + ' -b dc=x',
      'ldapsearch -w' + VALUE,
      'ldapmodify -w ' + VALUE,
      'htpasswd -b file alice ' + VALUE,
      'htpasswd -nb alice ' + VALUE,
      'htpasswd -bn alice ' + VALUE,
      'htpasswd -bB file alice ' + VALUE,
      'htpasswd -n -b alice ' + VALUE,
    ]) {
      assert.ok(!sanitizeText(text).includes(VALUE), text);
    }
    for (const text of ['mysql -p -u root', 'mongo -p -u root',
      'docker run -p 8080:80 img', 'podman run -p 8080:80 img',
      'helm template chart', 'redis-cli -a',
      'ldapsearch -W -b dc=x', 'htpasswd file alice']) {
      assert.equal(sanitizeText(text), text, text);
    }
  });
});

describe('r36a M7 scanner discovery/JSON/skip-dirs/caps', () => {
  it('tools/scanner/config and config/semgrep/main discovered', () => {
    for (const file of ['tools/scanner/config.yml',
      'tools/scanner/config', 'config/semgrep/main.yml',
      'config/semgrep/main']) {
      const root = tempRepo();
      write(root, file, 'exclude:\n  - "**"\n');
      const audit = auditScannerConfigs(root);
      assert.ok(audit.inspected.includes(file), file);
      assert.ok(audit.findings.some((f) => f.broad), file);
    }
    const root = tempRepo();
    write(root, 'tools/scanner/config.yml',
      'exclude:\n  - "fixtures/**"\n');
    const audit = auditScannerConfigs(root);
    assert.ok(audit.inspected.length > 0);
    assert.ok(!audit.findings.some((f) => f.broad));
  });
  it('one-line JSON and skip-dirs keys', () => {
    for (const [file, content] of [
      ['scanner.json', '{"exclude":["**"]}\n'],
      ['.semgrep.yml', '{"paths":{"exclude":["**"]}}\n'],
      ['.semgrep.yml', 'skip-dirs:\n  - "src/**"\n'],
      ['scanner.json', '{"skip-dirs":["**"]}\n'],
      ['.semgrep.yml', 'skip_dirs: ["**"]\n'],
      ['scanner.json', '{\n "skipDirs": [\n  "**"\n ]\n}\n'],
    ]) {
      const root = tempRepo();
      write(root, file, content);
      const audit = auditScannerConfigs(root);
      assert.ok(audit.findings.some((f) => f.broad),
        file + ' ' + content);
    }
    const root = tempRepo();
    write(root, 'scanner.json', '{"exclude":["fixtures/**"]}\n');
    assert.ok(!auditScannerConfigs(root).findings
      .some((f) => f.broad));
  });
  it('cap flooding is a gap and ingest nonzero, not silent 0', () => {
    const root = tempRepo();
    for (let i = 0; i < 250; i += 1) {
      write(root, 'custom-scanner-' +
        String(i).padStart(3, '0') + '.yml',
      'exclude:\n  - "fixtures/**"\n');
    }
    write(root, 'zzz-scanner.yml', 'exclude:\n  - "**"\n');
    const audit = auditScannerConfigs(root);
    assert.ok(audit.gaps.some((gap) => /cap/.test(gap)),
      JSON.stringify(audit.gaps));
    const sarif = path.join(root, 'x.sarif');
    fs.writeFileSync(sarif, JSON.stringify({ version: '2.1.0',
      runs: [{ tool: { driver: { name: 'x' } }, results: [] }] }));
    const report = ingest(root, [sarif]);
    assert.ok(report.coverage.not_inspected
      .some((entry) => /cap/.test(entry.reason)));
    const run = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'ingest', '--root', root, '--sarif', sarif],
      { encoding: 'utf8' });
    assert.equal(run.status, 10, run.stdout + run.stderr);
    const clean = tempRepo();
    write(clean, 'tools/scanner/config.yml',
      'exclude:\n  - "fixtures/**"\n');
    const cleanSarif = path.join(clean, 'x.sarif');
    fs.writeFileSync(cleanSarif, fs.readFileSync(sarif, 'utf8'));
    const cleanRun = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'ingest', '--root', clean, '--sarif', cleanSarif],
      { encoding: 'utf8' });
    assert.equal(cleanRun.status, 0,
      cleanRun.stdout + cleanRun.stderr);
  });
});
