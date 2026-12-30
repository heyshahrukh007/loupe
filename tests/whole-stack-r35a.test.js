'use strict';
// Round 35 Group A pins + controls: HTML-comment/<details>
// exclusions and negated headings are not policy; nested
// bare scopes resolve beside the model; category underscore
// and anchored globs match (unanchored = unresolved, never
// inert); baseline secret/dir modes visible; PoC artifact
// exists symlink-safely at create; variant filesScanned>=1;
// validateBaseline secret invariants + redacted error keys;
// sanitize OAuth/SAML/signature/psk/id_token and -p forms;
// ingest broad exclude in custom config exits non-zero;
// dedupe upgrades level.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { checkSecurityModel, parseModel, exclusionSuppresses,
  exclusionState, exclusionScope } =
  require('../scripts/security-model');
const { hashTree, createBaseline, validateBaseline,
  compareBaseline } = require('../scripts/baseline');
const { validateVariantFields } = require('../scripts/findings');
const { sanitizeText, dedupeLeads } =
  require('../scripts/scanner-leads');
const TODAY = '2026-12-24';
const REVIEW = '2027-06-01';
const VALUE = 'VALUE123secret';
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r35a-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  for (const f of ['src/a.js', 'src/auth.js', 'auth.js']) {
    fs.writeFileSync(path.join(root, f), 'export const x = 1;\n');
  }
  return root;
}
function write(root, relative, content = 'x\n') {
  const absolute = path.join(root, relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, content);
}
const exc = (scope, category = 'authz', id = 'EXC-1') =>
  '- **' + id + '** Scope: ' + scope + ' category: ' + category +
  ' — legacy. Owner: Alice Chen. Review by: ' + REVIEW +
  '. Status: confirmed';
const modelWith = (body) => ['# Security model', '## Invariants',
  '- **INV-1** Only the owner reads a record. Enforced by `src/a.js`.',
  body, ''].join('\n');
const entryOf = (scope, category, file = 'SECURITY_MODEL.md') =>
  parseModel(file, '## Exclusions\n' + exc(scope, category) + '\n')
    .exclusions[0];

describe('r35a M1 comment/details exclusions are not policy', () => {
  it('commented exclusion does not resolve', () => {
    const root = tempRepo();
    write(root, 'SECURITY_MODEL.md', modelWith(
      '## Exclusions\n<!--\n' + exc('`src/a.js`') + '\n-->'));
    const report = checkSecurityModel(root, { today: TODAY });
    assert.equal(report.exclusions.length, 0);
    assert.equal(report.exitCode, 0, JSON.stringify(report));
  });
  it('single-line comment + commented confirmation', () => {
    const root = tempRepo();
    write(root, 'SECURITY_MODEL.md', modelWith([
      '## Exclusions',
      '<!-- ' + exc('`src/a.js`') + ' -->',
      '- **EXC-2** Scope: `src/a.js` category: authz. ' +
        'Owner: Alice Chen. Review by: ' + REVIEW +
        '. <!-- Status: confirmed -->',
    ].join('\n')));
    const report = checkSecurityModel(root, { today: TODAY });
    assert.equal(report.exclusions.length, 1);
    assert.equal(report.exclusions[0].resolved, false);
    assert.notEqual(report.exitCode, 0);
  });
  it('details exclusion hidden; visible control resolves', () => {
    const root = tempRepo();
    write(root, 'SECURITY_MODEL.md', modelWith([
      '## Exclusions', '<details>', '<summary>Old</summary>',
      exc('`src/a.js`'), '</details>',
    ].join('\n')));
    assert.equal(checkSecurityModel(root, { today: TODAY })
      .exclusions.length, 0);
    write(root, 'SECURITY_MODEL.md',
      modelWith('## Exclusions\n' + exc('`src/a.js`')));
    const report = checkSecurityModel(root, { today: TODAY });
    assert.equal(report.exclusions[0].resolved, true);
    assert.equal(exclusionSuppresses(entryOf('`src/a.js`'),
      { file: 'src/a.js', category: 'authz' }, TODAY), true);
  });
});

describe('r35a M2 negated headings', () => {
  for (const heading of ['Not exclusions', 'Exclusions we rejected',
    'Not invariants', 'No accepted risks', 'Rejected exclusions',
    'Exclusions (rejected)']) {
    it(heading, () => {
      const parsed = parseModel('SECURITY_MODEL.md', [
        '## ' + heading, exc('`src/a.js`'),
        '- **INV-9** X. Enforced by `src/a.js`.',
        '- **AR-1** Old. Owner: Alice Chen. Review by: 2000-01-01.',
      ].join('\n'));
      assert.equal(parsed.exclusions.length, 0);
      assert.equal(parsed.invariants.length, 0);
      assert.equal(parsed.acceptedRisks.length, 0);
    });
  }
  it('negated subheading ends live section; plain control', () => {
    const parsed = parseModel('SECURITY_MODEL.md', [
      '## Exclusions', exc('`src/a.js`'), '### Not exclusions',
      exc('`src/auth.js`', 'authz', 'EXC-2'),
      '## Accepted risks',
      '- **AR-1** Risk. Owner: Alice Chen. Review by: ' + REVIEW + '.',
    ].join('\n'));
    assert.equal(parsed.exclusions.length, 1);
    assert.equal(parsed.acceptedRisks.length, 1);
  });
});

describe('r35a M3/M4 nested scope, underscore, globs', () => {
  it('src model `auth.js` = src/auth.js, not root', () => {
    const root = tempRepo();
    write(root, 'src/SECURITY_MODEL.md',
      '# C\n## Exclusions\n' + exc('`auth.js`') + '\n');
    const report = checkSecurityModel(root,
      { today: TODAY, forPath: 'src/auth.js' });
    assert.equal(report.exclusions[0].resolved, true,
      JSON.stringify(report.unresolvedExclusions));
    const entry = entryOf('`auth.js`', 'authz', 'src/SECURITY_MODEL.md');
    assert.equal(exclusionSuppresses(entry,
      { file: 'src/auth.js', category: 'authz' }, TODAY), true);
    assert.equal(exclusionSuppresses(entry,
      { file: 'auth.js', category: 'authz' }, TODAY), false);
    const rootEntry = entryOf('`auth.js`');
    assert.equal(exclusionSuppresses(rootEntry,
      { file: 'auth.js', category: 'authz' }, TODAY), true);
    assert.equal(exclusionSuppresses(rootEntry,
      { file: 'src/auth.js', category: 'authz' }, TODAY), false);
  });
  it('category auth_z not truncated', () => {
    const entry = entryOf('`src/a.js`', 'auth_z');
    assert.deepEqual(exclusionScope(entry).categories, ['auth_z']);
    assert.equal(exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'auth_z' }, TODAY), true);
    assert.equal(exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'auth' }, TODAY), false);
  });
  it('globs src/admin/** and src/*.js match', () => {
    const admin = entryOf('`src/admin/**`');
    assert.equal(exclusionState(admin, TODAY).resolved, true);
    for (const [file, want] of [['src/admin/users.js', true],
      ['src/admin/deep/users.js', true], ['src/other.js', false]]) {
      assert.equal(exclusionSuppresses(admin,
        { file, category: 'authz' }, TODAY), want, file);
    }
    const star = entryOf('`src/*.js`');
    assert.equal(exclusionState(star, TODAY).resolved, true);
    for (const [file, want] of [['src/a.js', true],
      ['src/deep/a.js', false], ['src/a.ts', false]]) {
      assert.equal(exclusionSuppresses(star,
        { file, category: 'authz' }, TODAY), want, file);
    }
  });
  it('unanchored glob unresolved, not inert', () => {
    const entry = entryOf('`**/*.js`');
    assert.equal(exclusionState(entry, TODAY).resolved, false);
    assert.equal(exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'authz' }, TODAY), false);
  });
});

describe('r35a M5 secret/dir modes', () => {
  it('secret:present:600 and chmod visible', () => {
    const root = tempRepo();
    write(root, '.env', 'SECRET=1\n');
    fs.chmodSync(path.join(root, '.env'), 0o600);
    assert.equal(hashTree(root)['.env'], 'secret:present:600');
    const baseline = createBaseline(root, { version: 1, findings: [] });
    assert.deepEqual(validateBaseline(baseline), []);
    fs.chmodSync(path.join(root, '.env'), 0o644);
    assert.ok(compareBaseline(root, baseline, null)
      .changedFiles.includes('.env'));
  });
  it('empty dir visible; dir mode flips visible', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, { version: 1, findings: [] });
    fs.mkdirSync(path.join(root, 'empty-dir'));
    assert.ok(compareBaseline(root, baseline, null)
      .addedFiles.includes('empty-dir'));
    const withDir = createBaseline(root, { version: 1, findings: [] });
    assert.match(withDir.files['empty-dir'], /^dir:present:[0-7]{3,4}$/);
    assert.deepEqual(validateBaseline(withDir), []);
    fs.chmodSync(path.join(root, 'empty-dir'), 0o777);
    assert.ok(compareBaseline(root, withDir, null)
      .changedFiles.includes('empty-dir'));
    const before = createBaseline(root, { version: 1, findings: [] });
    fs.chmodSync(path.join(root, 'src'), 0o777);
    assert.ok(compareBaseline(root, before, null)
      .changedFiles.includes('src'));
  });
});

const pocFinding = (artifact) => ({
  id: 'F-1', severity: 'HIGH', confidence: 'LIKELY',
  verdict: 'confirmed', category: 'authz', title: 'Record readable',
  file: 'src/a.js', lineStart: 1, attackPath: 'GET /records/:id',
  impact: 'disclosure', fix: 'check owner',
  poc: { artifact, bounded: true, usesLiveCredentials: false,
    usesRealData: false, marker: 'LOUPE-POC-F1',
    reproducesOnBaseline: true },
});

describe('r35a M6 poc existence + variant filesScanned', () => {
  it('missing poc artifact refused', () => {
    assert.throws(() => createBaseline(tempRepo(),
      { version: 1, findings: [pocFinding('.loupe/poc/f-1.js')] }),
    /poc artifact/);
  });
  it('symlinked poc artifact and parent refused', () => {
    const root = tempRepo();
    write(root, 'real-poc.js');
    fs.mkdirSync(path.join(root, '.loupe', 'poc'), { recursive: true });
    fs.symlinkSync(path.join(root, 'real-poc.js'),
      path.join(root, '.loupe', 'poc', 'f-1.js'));
    assert.throws(() => createBaseline(root,
      { version: 1, findings: [pocFinding('.loupe/poc/f-1.js')] }),
    /poc artifact/);
    const root2 = tempRepo();
    write(root2, 'elsewhere/f-1.js');
    fs.mkdirSync(path.join(root2, '.loupe'), { recursive: true });
    fs.symlinkSync(path.join(root2, 'elsewhere'),
      path.join(root2, '.loupe', 'poc'));
    assert.throws(() => createBaseline(root2,
      { version: 1, findings: [pocFinding('.loupe/poc/f-1.js')] }),
    /poc artifact/);
  });
  it('regular poc artifact baselines (control)', () => {
    const root = tempRepo();
    write(root, '.loupe/poc/f-1.js', 'console.log("LOUPE-POC-F1");\n');
    const baseline = createBaseline(root,
      { version: 1, findings: [pocFinding('.loupe/poc/f-1.js')] });
    assert.equal(baseline.findings.length, 1);
    assert.deepEqual(validateBaseline(baseline), []);
  });
  it('filesScanned >= 1 both outcomes', () => {
    for (const outcome of ['none_found', 'variants_found']) {
      const q = (filesScanned) => validateVariantFields({
        variant_query: { patterns: ['requireOwner'],
          axes: ['identifier'], filesScanned, outcome },
      }, 'finding', null);
      assert.ok(q(0).some((e) => /filesScanned/.test(e)), outcome);
      assert.deepEqual(q(1), []);
    }
  });
});

describe('r35a M7 validateBaseline invariants + redacted keys', () => {
  const base = (files) => ({ version: 1, scope: 'all',
    generatedAt: '2026-12-24T00:00:00.000Z', files,
    findings: [], rejected: [] });
  const HASH = 'a'.repeat(64) + ':644';
  it('secret => marker; non-secret => hash', () => {
    assert.ok(validateBaseline(base({ '.env': HASH })).length > 0);
    assert.deepEqual(
      validateBaseline(base({ '.env': 'secret:present:600' })), []);
    assert.ok(validateBaseline(
      base({ 'src/a.js': 'secret:present:600' })).length > 0);
    assert.deepEqual(validateBaseline(base({ 'src/a.js': HASH })), []);
    // Link/dir markers carry no secret content: valid on
    // secret-named paths.
    assert.deepEqual(validateBaseline(base({
      '.env': 'link:present', secrets: 'dir:present:700',
    })), []);
  });
  it('errors never echo raw keys', () => {
    const errors = validateBaseline(base({
      ['../' + VALUE + '/.env']: 'not-a-hash',
      ['src/' + VALUE + '.js']: 'secret:present:600',
    }));
    assert.ok(errors.length > 0);
    assert.ok(!errors.join('\n').includes(VALUE), errors.join('\n'));
  });
});

describe('r35a M8 sanitize names and -p forms', () => {
  it('names redact operator/space/colon forms', () => {
    for (const name of ['client_assertion', 'code_verifier',
      'SAMLResponse', 'assertion', 'signature', 'psk', 'id_token',
      'clientAssertion', 'codeVerifier', 'idToken']) {
      for (const form of [name + '=' + VALUE, name + ' ' + VALUE,
        name + ': ' + VALUE]) {
        assert.ok(!sanitizeText(form).includes(VALUE),
          form + ' -> ' + sanitizeText(form));
      }
    }
  });
  it('prose controls verbatim', () => {
    for (const prose of ['signature verification policy',
      'assertion handling reviewed', 'psk rotation policy',
      'id_token validation reviewed',
      'code_verifier handling reviewed']) {
      assert.equal(sanitizeText(prose), prose);
    }
  });
  it('mysql/docker login/useradd -p redact; prompt control', () => {
    for (const form of ['mysql -u root -p' + VALUE,
      'mysql -u root -p ' + VALUE, 'mysql --password=' + VALUE,
      'docker login -p ' + VALUE,
      'docker login -p' + VALUE + ' registry.example',
      'docker login --password ' + VALUE,
      'useradd -p ' + VALUE + ' alice', 'useradd -p' + VALUE + ' alice',
      'usermod -p ' + VALUE + ' alice']) {
      assert.ok(!sanitizeText(form).includes(VALUE),
        form + ' -> ' + sanitizeText(form));
    }
    assert.equal(sanitizeText('mysql -p -u root'), 'mysql -p -u root');
  });
});

describe('r35a cheap Shoulds ingest + dedupe', () => {
  it('dedupe upgrades level', () => {
    const lead = (level, tool) => ({ tool, ruleId: 'r-' + tool,
      cwe: 'CWE-89', file: 'src/a.js', lineStart: 1, level,
      state: 'untriaged', sources: [{ tool, ruleId: 'r-' + tool }] });
    assert.equal(dedupeLeads([lead('note', 'a'), lead('error', 'b')])[0]
      .level, 'error');
    assert.equal(dedupeLeads([lead('error', 'a'), lead('note', 'b')])[0]
      .level, 'error');
    assert.equal(dedupeLeads([lead('none', 'a'), lead('warning', 'b')])[0]
      .level, 'warning');
  });
  it('ingest broad exclude custom config non-zero; narrow clean', () => {
    const root = tempRepo();
    write(root, 'scanner-evidence/out.sarif', JSON.stringify({
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'semgrep' } }, results: [] }],
    }));
    const run = () => spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'ingest', '--root', root], { encoding: 'utf8' });
    write(root, 'custom-scanner.yml', 'exclude:\n  - "**"\n');
    assert.notEqual(run().status, 0);
    write(root, 'custom-scanner.yml',
      'exclude:\n  - "src/legacy.js"\n');
    const clean = run();
    assert.equal(clean.status, 0, clean.stdout + clean.stderr);
  });
});
