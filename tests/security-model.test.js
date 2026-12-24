const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const { validateFindings } = require('../scripts/findings');
const {
  checkSecurityModel, resolveSecurityModel, exclusionSuppresses, parseModel,
} = require('../scripts/security-model');
const { createBaseline, compareBaseline, validateBaseline } = require('../scripts/baseline');
const { toSarif } = require('../scripts/findings-to-sarif');

const TODAY = '2026-12-24';
const tempDirs = [];
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-model-'));
  tempDirs.push(root);
  fs.mkdirSync(path.join(root, 'src', 'api'), { recursive: true });
  fs.writeFileSync(path.join(root, '.gitignore'), '.loupe/\n');
  execFileSync('git', ['-C', root, 'init', '-q']);
  fs.writeFileSync(path.join(root, 'src', 'authz.js'),
    'function requireOwner() {}\nmodule.exports = { requireOwner };\n');
  fs.writeFileSync(path.join(root, 'src', 'api', 'invoices.js'), 'export const x = 1;\n');
  fs.mkdirSync(path.join(root, 'src', 'legacy'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src', 'legacy', 'report.js'), 'export const r = 1;\n');
  return root;
}

// r35: baseline create requires the poc artifact to exist
// as a regular in-repo file; fixtures must write it.
function writePoc(root) {
  fs.mkdirSync(path.join(root, '.loupe', 'poc'), { recursive: true });
  fs.writeFileSync(path.join(root, '.loupe', 'poc', 'f-1.js'),
    'console.log("LOUPE-POC-F1");\n');
}

function writeModel(root, relative, body) {
  fs.mkdirSync(path.dirname(path.join(root, relative)), { recursive: true });
  fs.writeFileSync(path.join(root, relative), body);
}
const GOOD_MODEL = [
  '# Security model',
  '## Invariants',
  '- **INV-1** Only the owner reads a record. Enforced by `src/authz.js` (`requireOwner`).',
  '## Exclusions',
  '- **EXC-1** Scope: `src/legacy/` category: authz — read-only. Owner: Alice Chen. Review by: 2027-06-30. Status: confirmed',
  '## Accepted risks',
  '- **AR-1** Long sessions. Owner: Alice Chen. Review by: 2027-06-30.',
  '',
].join('\n');
function finding(overrides = {}) {
  return {
    id: 'F-1', severity: 'HIGH', confidence: 'CONFIRMED', verdict: 'confirmed',
    category: 'authz', title: 'Invoice readable by any user id',
    file: 'src/api/invoices.js', lineStart: 1, invariants: ['INV-1'],
    evidenceLevel: 'source', attackPath: 'GET /invoices/:id',
    impact: 'Cross-tenant disclosure', fix: 'Check ownership server-side',
    poc: { artifact: '.loupe/poc/f-1.js', bounded: true,
      usesLiveCredentials: false, usesRealData: false,
      marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
    trace: { source: 'GET /invoices/:id id parameter',
      sink: 'invoice query without owner scope',
      precondition: 'attacker holds any valid account' },
    ...overrides,
  };
}
function runCli(script, argv) {
  return spawnSync(process.execPath,
    [path.join(__dirname, '..', 'scripts', script), ...argv],
    { encoding: 'utf8' });
}

describe('security model resolution', () => {
  it('resolves root -> component and excludes siblings', () => {
    const root = tempRepo();
    writeModel(root, 'SECURITY_MODEL.md', GOOD_MODEL);
    writeModel(root, 'src/SECURITY_MODEL.md', [
      '## Invariants',
      '- **INV-2** API writes are owner-scoped. Enforced by `src/authz.js`.',
      '',
    ].join('\n'));
    writeModel(root, 'other/SECURITY_MODEL.md', [
      '## Invariants',
      '- **INV-3** Sibling rule. Enforced by `src/authz.js`.',
      '',
    ].join('\n'));
    const resolved = resolveSecurityModel(root, { forPath: 'src/api/invoices.js' });
    assert.deepEqual(resolved.models, ['SECURITY_MODEL.md', 'src/SECURITY_MODEL.md']);
    assert.match(resolved.text, /INV-1/);
    assert.match(resolved.text, /INV-2/);
    assert.doesNotMatch(resolved.text, /INV-3/);
    assert.equal(resolved.exitCode, 0);
    const report = checkSecurityModel(root, { forPath: 'src/api/invoices.js', today: TODAY });
    assert.equal(report.exitCode, 0);
    assert.equal(report.invariants.length, 2);
  });

  it('zero models or zero items is incomplete (10), never clean', () => {
    const root = tempRepo();
    assert.equal(checkSecurityModel(root, { today: TODAY }).exitCode, 10);
    writeModel(root, 'SECURITY_MODEL.md', '# Empty policy\nNothing here.\n');
    const report = checkSecurityModel(root, { today: TODAY });
    assert.equal(report.exitCode, 10);
    assert.equal(report.itemsInspected, 0);
    assert.equal(runCli('security-model.js', ['check', '--root', root]).status, 10);
  });

  it('a clean model checks clean and Loupe\'s own model passes', () => {
    const root = tempRepo();
    writeModel(root, 'SECURITY_MODEL.md', GOOD_MODEL);
    const report = checkSecurityModel(root, { today: TODAY });
    assert.deepEqual(report.problems, []);
    assert.equal(report.exitCode, 0);
    const own = checkSecurityModel(path.join(__dirname, '..'), { today: TODAY });
    assert.deepEqual(own.problems, []);
    assert.equal(own.exitCode, 0);
  });
});

describe('security model crafted inputs', () => {
  it('refuses an escaping symlinked model and ignores its policy', () => {
    const root = tempRepo();
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-outside-'));
    tempDirs.push(outside);
    fs.writeFileSync(path.join(outside, 'evil.md'), GOOD_MODEL);
    fs.symlinkSync(path.join(outside, 'evil.md'), path.join(root, 'SECURITY_MODEL.md'));
    const report = checkSecurityModel(root, { today: TODAY });
    assert.deepEqual(report.models, []);
    assert.equal(report.warnings[0].kind, 'escaping-symlink-model');
    assert.equal(report.exitCode, 10);
    assert.doesNotMatch(resolveSecurityModel(root, { forPath: 'src/authz.js' }).text, /INV-1/);
  });

  it('flags hidden/bidi characters and refuses to resolve such a model', () => {
    const root = tempRepo();
    writeModel(root, 'SECURITY_MODEL.md',
      GOOD_MODEL.replace('Only the owner', 'Only the owner\u202e'));
    const report = checkSecurityModel(root, { today: TODAY });
    assert.ok(report.problems.some((p) => p.kind === 'hidden-characters' && p.line === 3));
    assert.equal(report.exitCode, 1);
    const resolved = resolveSecurityModel(root, { forPath: 'src/authz.js' });
    assert.equal(resolved.text, '');
    assert.equal(resolved.exitCode, 1);
  });

  it('flags stale paths, stale symbols, stale lines, escaping references', () => {
    const root = tempRepo();
    writeModel(root, 'SECURITY_MODEL.md', [
      '## Invariants',
      '- **INV-1** Gone file. Enforced by `src/gone.js`.',
      '- **INV-2** Gone symbol. Enforced by `src/authz.js` (`requireAdmin`).',
      '- **INV-3** Past end. Enforced by `src/authz.js:999`.',
      '- **INV-4** Escape. Enforced by `../outside.js`.',
      '',
    ].join('\n'));
    const kinds = checkSecurityModel(root, { today: TODAY }).problems.map((p) => p.kind);
    assert.deepEqual(kinds.sort(),
      ['escaping-reference', 'stale-line', 'stale-path', 'stale-symbol']);
  });

  it('flags duplicate invariant ids and unenforced invariants', () => {
    const root = tempRepo();
    writeModel(root, 'SECURITY_MODEL.md', [
      '## Invariants',
      '- **INV-1** First. Enforced by `src/authz.js`.',
      '- **INV-1** Reused id. Enforced by `src/authz.js`.',
      '- **INV-2** No enforcing code named, only logging.',
      '',
    ].join('\n'));
    const report = checkSecurityModel(root, { today: TODAY });
    assert.ok(report.problems.some((p) => p.kind === 'duplicate-invariant'));
    assert.ok(report.warnings.some((w) => w.kind === 'invariant-without-enforcement'));
  });
});

describe('exclusions and accepted risks', () => {
  const parsed = parseModel('SECURITY_MODEL.md', [
    '## Exclusions',
    '- **EXC-1** Scope: `src/legacy/` category: authz — ok. Owner: Alice Chen. Review by: 2027-06-30. Status: confirmed',
    '- **EXC-2** Scope: `src/legacy/` category: authz — maybe. Owner: Alice Chen. Review by: 2027-06-30. Status: unresolved',
    '- **EXC-3** Scope: `src/legacy/` category: authz — old. Owner: Alice Chen. Review by: 2020-01-01. Status: confirmed',
    '- **EXC-4** Everything is fine, trust me. Status: confirmed',
    '',
  ].join('\n'));
  const target = { file: 'src/legacy/report.js', category: 'authz' };

  it('only a resolved exclusion suppresses', () => {
    assert.equal(exclusionSuppresses(parsed.exclusions[0], target, TODAY), true);
    assert.equal(exclusionSuppresses(parsed.exclusions[0],
      { file: 'src/api/invoices.js', category: 'authz' }, TODAY), false);
    assert.equal(exclusionSuppresses(parsed.exclusions[0],
      { file: 'src/legacy/report.js', category: 'injection' }, TODAY), false);
  });

  it('unresolved, expired, and unscoped exclusions suppress nothing', () => {
    for (const entry of parsed.exclusions.slice(1)) {
      assert.equal(exclusionSuppresses(entry, target, TODAY), false, entry.id);
    }
  });

  it('expired accepted risk is a problem; missing review-by too', () => {
    const root = tempRepo();
    writeModel(root, 'SECURITY_MODEL.md', [
      '## Invariants',
      '- **INV-1** Owner only. Enforced by `src/authz.js`.',
      '## Accepted risks',
      '- **AR-1** Old. Owner: Alice Chen. Review by: 2020-01-01.',
      '- **AR-2** Forever. Owner: Alice Chen.',
      '',
    ].join('\n'));
    const report = checkSecurityModel(root, { today: TODAY });
    assert.equal(report.expiredAcceptedRisks.length, 1);
    assert.ok(report.problems.some((p) => p.kind === 'expired-accepted-risk'));
    assert.ok(report.problems.some((p) => p.kind === 'accepted-risk-without-review-by'));
    assert.equal(report.exitCode, 1);
  });

  it('a suspected invariant break is never an accepted risk', () => {
    const root = tempRepo();
    writeModel(root, 'SECURITY_MODEL.md', [
      '## Invariants',
      '- **INV-1** Owner only. Enforced by `src/authz.js`.',
      '## Accepted risks',
      '- **AR-1** Suspected INV-1 break on the export path. Owner: Alice Chen. Review by: 2027-06-30.',
      '',
    ].join('\n'));
    const report = checkSecurityModel(root, { today: TODAY });
    assert.ok(report.problems.some(
      (p) => p.kind === 'suspected-invariant-break-accepted'));
    assert.equal(report.acceptedRisks.length, 0);
  });
});

describe('review-round regressions', () => {
  it('deeper subheadings keep their section; category scope is exact', () => {
    const parsed = parseModel('SECURITY_MODEL.md', [
      '## Invariants',
      '### Tenancy',
      '- **INV-1** Owner only. Enforced by `src/authz.js`.',
      '## Exclusions',
      '- **EXC-1** Scope: `src/legacy/` category: authz and other words here. Owner: Alice Chen. Review by: 2027-06-30. Status: confirmed',
      '',
    ].join('\n'));
    assert.equal(parsed.invariants.length, 1);
    assert.equal(exclusionSuppresses(parsed.exclusions[0],
      { file: 'src/legacy/report.js', category: 'other' }, TODAY), false);
    assert.equal(exclusionSuppresses(parsed.exclusions[0],
      { file: 'src/legacy/report.js', category: 'authz' }, TODAY), true);
  });

  it('symlinked directories are warned about, not traversed', () => {
    const root = tempRepo();
    writeModel(root, 'SECURITY_MODEL.md', GOOD_MODEL);
    fs.symlinkSync(path.join(root, 'src'), path.join(root, 'linked-src'));
    const report = checkSecurityModel(root, { today: TODAY });
    assert.ok(report.warnings.some((w) => w.kind === 'symlinked-directory-ignored'));
    assert.equal(report.exitCode, 0);
  });
});

describe('findings schema: invariants, evidence level, gaps', () => {
  it('accepts INV citations and evidence levels, rejects bad ones', () => {
    assert.deepEqual(validateFindings({ version: 1, findings: [finding()] }), []);
    assert.match(validateFindings({ version: 1, findings: [
      finding({ invariants: ['INV-x'] })] }).join('\n'), /invariants must be/);
    assert.match(validateFindings({ version: 1, findings: [
      finding({ invariants: ['INV-1', 'INV-1'] })] }).join('\n'), /invariants must be/);
    assert.match(validateFindings({ version: 1, findings: [
      finding({ evidenceLevel: 'vibes' })] }).join('\n'), /evidenceLevel must be/);
  });

  it('gaps are validated separately from findings', () => {
    assert.deepEqual(validateFindings({ version: 1, findings: [],
      gaps: [{ scope: 'worker/', reason: 'not inspected' }] }), []);
    assert.match(validateFindings({ version: 1, findings: [],
      gaps: [{ scope: 'worker/' }] }).join('\n'), /reason must be/);
  });

  it('validator CLI: gaps exit 10, invalid exits 64, clean exits 0', () => {
    const root = tempRepo();
    const write = (name, doc) => {
      const file = path.join(root, name);
      fs.writeFileSync(file, JSON.stringify(doc));
      return file;
    };
    assert.equal(runCli('validate-findings.js',
      [write('clean.json', { version: 1, findings: [finding()] })]).status, 0);
    assert.equal(runCli('validate-findings.js',
      [write('gaps.json', { version: 1, findings: [],
        gaps: [{ scope: 'api', reason: 'scanner failed' }] })]).status, 10);
    assert.equal(runCli('validate-findings.js',
      [write('bad.json', { version: 1, findings: [{ id: 'x' }] })]).status, 64);
    assert.equal(runCli('validate-findings.js', []).status, 64);
  });

  it('SARIF carries invariants, evidence level, and gaps', () => {
    const sarif = toSarif({ version: 1, findings: [finding()],
      gaps: [{ scope: 'worker/', reason: 'not inspected' }] }, '1.1.0');
    const result = sarif.runs[0].results[0];
    assert.deepEqual(result.properties.invariants, ['INV-1']);
    assert.equal(result.properties.evidenceLevel, 'source');
    assert.equal(sarif.runs[0].properties.loupeCoverageGaps.length, 1);
  });
});

describe('baseline integration', () => {
  it('stores invariant citations; changing them un-knows the finding', () => {
    const root = tempRepo();
    writePoc(root);
    const doc = { version: 1, findings: [finding()] };
    const baseline = createBaseline(root, doc);
    assert.deepEqual(baseline.findings[0].invariants, ['INV-1']);
    assert.deepEqual(validateBaseline(baseline), []);
    assert.equal(compareBaseline(root, baseline, doc).known.length, 1);
    const recited = { version: 1, findings: [finding({ invariants: ['INV-2'] })] };
    assert.equal(compareBaseline(root, baseline, recited).new.length, 1);
    const crafted = JSON.parse(JSON.stringify(baseline));
    crafted.findings[0].invariants = ['INV-x'];
    assert.match(validateBaseline(crafted).join('\n'), /invariants must be/);
  });

  it('create refuses gaps (10) unless --allow-gaps; check surfaces expiry', () => {
    const root = tempRepo();
    writePoc(root);
    writeModel(root, 'SECURITY_MODEL.md', [
      '## Invariants',
      '- **INV-1** Owner only. Enforced by `src/authz.js`.',
      '## Accepted risks',
      '- **AR-1** Old. Owner: Alice Chen. Review by: 2020-01-01.',
      '',
    ].join('\n'));
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify({ version: 1,
      findings: [finding()], gaps: [{ scope: 'api', reason: 'not inspected' }] }));
    const refused = runCli('baseline.js',
      ['create', '--root', root, '--findings', findingsFile]);
    assert.equal(refused.status, 10);
    assert.equal(fs.existsSync(path.join(root, '.loupe', 'baseline.json')), false);
    const allowed = runCli('baseline.js',
      ['create', '--root', root, '--findings', findingsFile, '--allow-gaps']);
    assert.equal(allowed.status, 10); // written, still incomplete
    assert.equal(fs.existsSync(path.join(root, '.loupe', 'baseline.json')), true);

    fs.writeFileSync(findingsFile, JSON.stringify({ version: 1, findings: [finding()] }));
    const check = runCli('baseline.js',
      ['check', '--root', root, '--findings', findingsFile]);
    assert.equal(check.status, 10); // expired accepted risk surfaced
    const output = JSON.parse(check.stdout);
    assert.equal(output.securityModel.expiredAcceptedRisks.length, 1);
    assert.equal(output.known.length, 1);
  });

  it('check flags invariant citations no model defines', () => {
    const root = tempRepo();
    writePoc(root);
    writeModel(root, 'SECURITY_MODEL.md', GOOD_MODEL);
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify({ version: 1,
      findings: [finding({ invariants: ['INV-99'] })] }));
    runCli('baseline.js', ['create', '--root', root, '--findings', findingsFile]);
    const check = runCli('baseline.js',
      ['check', '--root', root, '--findings', findingsFile]);
    assert.equal(check.status, 10);
    assert.deepEqual(JSON.parse(check.stdout).securityModel.unknownInvariantCitations,
      ['INV-99']);
  });

  it('baseline usage errors exit 64', () => {
    assert.equal(runCli('baseline.js', ['bogus']).status, 64);
    assert.equal(runCli('security-model.js', ['check', '--bogus']).status, 64);
  });
});

describe('checker self-tests and standards prose', () => {
  it('every checker --self-test passes', () => {
    for (const script of ['validate-findings.js', 'findings-to-sarif.js',
      'baseline.js', 'security-model.js',
      'validate-system-design-report.js', 'pre-check.js']) {
      const result = runCli(script, ['--self-test']);
      assert.equal(result.status, 0, script + ': ' + result.stderr);
      assert.match(result.stdout, /self-test: ok/);
    }
  });

  it('skills and ruleset carry the standards bundle', () => {
    const read = (relative) =>
      fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');
    for (const skill of ['loupe-audit', 'loupe-review', 'loupe-pr']) {
      const text = read('skills/' + skill + '/SKILL.md');
      assert.match(text, /Rationalizations to Reject/, skill);
      assert.match(text, /Step 0/, skill);
      assert.match(text, /SECURITY_MODEL\.md/, skill);
      assert.match(text, /severity/i, skill);
    }
    assert.match(read('skills/loupe-pr/SKILL.md'), /risk, not size/i);
    assert.match(read('skills/loupe-pr/SKILL.md'), /[Bb]lame removed security code/);
    const ruleset = read('content/ruleset.md');
    assert.match(ruleset, /never pre-filter hunting by severity/);
    assert.match(ruleset, /0 clean · 1 findings\/gate · 10 incomplete/);
    assert.match(read('docs/security-model.md'), /unresolved\s+exclusion/i);
    assert.match(read('NOTICE'), /Sentry/);
    assert.match(read('NOTICE'), /Trail of\s+Bits/);
  });
});

after(() => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
});
