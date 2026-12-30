const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const { validateFindings, fingerprint } = require('../scripts/findings');
const {
  sanitizeText, normalizeUri, leadsFromSarif, dedupeLeads,
  detectScanners, auditScannerConfigs, validateControls, checkControls,
  canaryVerdict, gateFindings, ingest,
} = require('../scripts/scanner-leads');
const {
  createBaseline, compareBaseline, validateBaseline,
} = require('../scripts/baseline');
const { toSarif } = require('../scripts/findings-to-sarif');
const {
  validateTripwireInput, generateTripwire, validateTripwireYaml,
  recurringFindings,
} = require('../scripts/semgrep-tripwire');

const tempDirs = [];
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-leads-'));
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, '.gitignore'), '.loupe/\n');
  execFileSync('git', ['-C', root, 'init', '-q']);
  fs.writeFileSync(path.join(root, 'src', 'app.js'),
    'export const app = 1;\nexport const b = 2;\n');
  fs.writeFileSync(path.join(root, 'src', 'guard.js'),
    'export function requireOwner() { return true; }\n');
  tempDirs.push(root);
  return root;
}

// r35: baseline create requires the poc artifact to exist
// as a regular in-repo file; fixtures must write it.
function writePoc(root) {
  fs.mkdirSync(path.join(root, '.loupe', 'poc'), { recursive: true });
  fs.writeFileSync(path.join(root, '.loupe', 'poc', 'f-1.js'),
    'console.log("LOUPE-POC-F1");\n');
}

after(() => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
});

function sarifDoc(results, rules = []) {
  return {
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'semgrep', rules } },
      results,
    }],
  };
}
function result(overrides = {}) {
  return {
    ruleId: 'js/code-injection',
    message: { text: 'eval on user input' },
    locations: [{ physicalLocation: {
      artifactLocation: { uri: 'src/app.js' },
      region: { startLine: 1 },
    } }],
    ...overrides,
  };
}
function finding(overrides = {}) {
  return {
    id: 'F-1', severity: 'HIGH', confidence: 'CONFIRMED',
    verdict: 'confirmed', category: 'injection',
    title: 'Eval on user input', file: 'src/app.js', lineStart: 1,
    attackPath: 'GET /run?code=', impact: 'RCE', fix: 'remove eval',
    poc: { artifact: '.loupe/poc/f-1.js', bounded: true,
      usesLiveCredentials: false, usesRealData: false,
      marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
    trace: { source: 'GET /invoices/:id id parameter',
      sink: 'invoice query without owner scope',
      precondition: 'attacker holds any valid account' },
    ...overrides,
  };
}
function fpFinding(overrides = {}) {
  return finding({
    id: 'F-2', verdict: 'refuted',
    verdictReason: 'owner guard on the path kills the claim',
    title: 'Eval reachable without owner check',
    outcome: 'false-positive',
    outcomeReason: 'requireOwner runs before the handler',
    outcomeExpiresAt: new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10),
    control: { file: 'src/guard.js', lineStart: 1 },
    scannerEvidence: [{
      tool: 'semgrep', ruleId: 'js/code-injection', cwe: 'CWE-94',
      file: 'src/app.js', lineStart: 1,
    }],
    ...overrides,
  });
}

describe('scanner SARIF ingestion', () => {
  it('normalizes leads with rule, CWE, file:line, message', () => {
    const { leads, dropped } = leadsFromSarif(sarifDoc([result()], [{
      id: 'js/code-injection',
      properties: { tags: ['security', 'external/cwe/cwe-94'] },
    }]), { root: '/repo' });
    assert.deepEqual(dropped, []);
    assert.equal(leads[0].cwe, 'CWE-94');
    assert.equal(leads[0].file, 'src/app.js');
    assert.equal(leads[0].lineStart, 1);
    assert.equal(leads[0].state, 'untriaged');
  });

  it('dedupes CWE+sink across tools and keeps both sources', () => {
    const a = leadsFromSarif(sarifDoc([result()], [{
      id: 'js/code-injection', properties: { cwe: 'CWE-94' },
    }]), { root: '/repo' }).leads;
    const b = leadsFromSarif({
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'codeql' } }, results: [result({
        ruleId: 'js/code-injection-2',
        suppressions: [{ kind: 'external' }],
      })] }],
    }, { root: '/repo' }).leads;
    // b has no CWE, so give it one via rule id shape to test the merge.
    b[0].cwe = 'CWE-94';
    const leads = dedupeLeads([...a, ...b]);
    assert.equal(leads.length, 1);
    assert.equal(leads[0].sources.length, 2);
    // A scanner-suppressed twin never downgrades an untriaged lead.
    assert.equal(leads[0].state, 'untriaged');
    assert.match(leads[0].leadId, /^lead-[0-9a-f]{16}$/);
  });

  it('hostile SARIF: escapes, schemes, bidi, and secrets are neutralized', () => {
    const hostile = sarifDoc([
      result({ locations: [{ physicalLocation: {
        artifactLocation: { uri: '../../etc/passwd' },
        region: { startLine: 1 },
      } }] }),
      result({ locations: [{ physicalLocation: {
        artifactLocation: { uri: 'https://evil.example/x.js' },
        region: { startLine: 1 },
      } }] }),
      result({
        message: { text: 'leak\u202e password=hunter2secret Bearer abcdefghijklmnop' },
        locations: [{ physicalLocation: {
          artifactLocation: { uri: 'src/app.js' },
          region: { startLine: 2, snippet: { text: 'AKIAIOSFODNN7EXAMPLE' } },
        } }],
      }),
      { message: { text: 'no rule' } },
      'not-an-object',
    ]);
    hostile.runs[0].tool.driver.name = 'evil\u202escanner';
    const { leads, dropped } = leadsFromSarif(hostile, { root: '/repo' });
    assert.equal(leads.length, 1);
    assert.equal(dropped.length, 4);
    const serialized = JSON.stringify(leads);
    assert.ok(!serialized.includes('hunter2'));
    assert.ok(!serialized.includes('AKIA'));
    assert.ok(!serialized.includes('abcdefghijklmnop'));
    assert.ok(!serialized.includes('\u202e'));
  });

  it('normalizes file:// and absolute-in-repo URIs, rejects outside', () => {
    assert.equal(normalizeUri('file:///repo/src/app.js', '/repo'), 'src/app.js');
    assert.equal(normalizeUri('/repo/src/app.js', '/repo'), 'src/app.js');
    assert.equal(normalizeUri('/etc/passwd', '/repo'), null);
    assert.equal(normalizeUri('src%2Fapp.js', '/repo'), 'src/app.js');
    assert.equal(normalizeUri('src/../secret.js', '/repo'), null);
    assert.equal(normalizeUri('data:text/plain,hi', '/repo'), null);
  });

  it('sanitizeText caps and redacts token shapes', () => {
    assert.ok(!sanitizeText('key ghp_1234567890abcdefghij').includes('ghp_'));
    assert.ok(sanitizeText('x'.repeat(5000)).length <= 1001);
  });

  it('absence of evidence is a not_inspected note, never a blocker', () => {
    const root = tempRepo();
    const report = ingest(root, []);
    assert.deepEqual(report.leads, []);
    assert.equal(report.coverage.not_inspected[0].scope, 'scanner-evidence');
    const cli = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'ingest', '--root', root], { encoding: 'utf8' });
    assert.equal(cli.status, 10); // incomplete, not 1 (gate)
    const allowed = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'ingest', '--root', root, '--allow-no-evidence'],
      { encoding: 'utf8' });
    assert.equal(allowed.status, 0);
  });

  it('ingests scanner-evidence/*.sarif by default and writes only under .loupe', () => {
    const root = tempRepo();
    fs.mkdirSync(path.join(root, 'scanner-evidence'));
    fs.writeFileSync(path.join(root, 'scanner-evidence', 'semgrep.sarif'),
      JSON.stringify(sarifDoc([result()])));
    const cli = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'ingest', '--root', root, '--out', '.loupe/leads.json'],
      { encoding: 'utf8' });
    assert.equal(cli.status, 0, cli.stderr);
    const written = JSON.parse(
      fs.readFileSync(path.join(root, '.loupe', 'leads.json'), 'utf8'));
    assert.equal(written.leads.length, 1);
    const refused = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'ingest', '--root', root, '--out', 'leads.json', '--force'],
      { encoding: 'utf8' });
    assert.equal(refused.status, 64);
  });

  it('detect is report-only PATH lookup, no execution', () => {
    const root = tempRepo();
    const fakeBin = path.join(root, 'bin');
    fs.mkdirSync(fakeBin);
    const fake = path.join(fakeBin, 'semgrep');
    fs.writeFileSync(fake, '#!/bin/sh\necho should-not-run\n');
    fs.chmodSync(fake, 0o755);
    const detected = detectScanners(fakeBin);
    assert.equal(detected.find((s) => s.name === 'semgrep').installed, true);
    assert.equal(detected.find((s) => s.name === 'gitleaks').installed, false);
  });
});

describe('hostile scanner-config audit', () => {
  it('flags allowlists and trips on broad ones', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, '.gitleaks.toml'), [
      'title = "gitleaks"',
      '[allowlist]',
      'paths = [',
      '  ".*",',
      '  "fixtures/example.json",',
      ']',
      '',
    ].join('\n'));
    fs.writeFileSync(path.join(root, '.semgrepignore'), 'src/\n');
    const audit = auditScannerConfigs(root);
    assert.ok(audit.inspected.includes('.gitleaks.toml'));
    assert.ok(audit.findings.some((f) => f.broad && f.file === '.gitleaks.toml'));
    const cli = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'config-audit', '--root', root], { encoding: 'utf8' });
    assert.equal(cli.status, 1);
  });

  it('narrow allowlist is flagged as attack surface but does not trip', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, '.gitleaks.toml'),
      '[allowlist]\npaths = ["fixtures/example.json"]\n');
    const audit = auditScannerConfigs(root);
    assert.ok(audit.findings.length >= 1);
    assert.ok(!audit.findings.some((f) => f.broad));
  });
});

describe('canary', () => {
  it('silence at the canary is broken, a match is detected', () => {
    assert.equal(canaryVerdict([], { file: '.loupe/canary/canary.js' }).ok, false);
    const root = tempRepo();
    const fixture = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'canary-fixture', '--root', root], { encoding: 'utf8' });
    assert.equal(fixture.status, 0, fixture.stderr);
    assert.ok(fs.existsSync(path.join(root, '.loupe', 'canary', 'canary.js')));
    const refused = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'canary-fixture', '--root', root, '--out', 'src/canary'],
      { encoding: 'utf8' });
    assert.equal(refused.status, 64);
    // Scanner reported nothing: exit 1 (broken, not clean).
    const emptySarif = path.join(root, 'empty.sarif');
    fs.writeFileSync(emptySarif, JSON.stringify(sarifDoc([])));
    const verdict = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'scanner-leads.js'),
        'canary', '--root', root, '--sarif', emptySarif,
        '--expect-file', '.loupe/canary/canary.js'], { encoding: 'utf8' });
    assert.equal(verdict.status, 1);
    assert.match(verdict.stdout, /NOT DETECTED/);
  });
});

describe('outcome vocabulary and scannerEvidence schema', () => {
  it('accepts a refuted false-positive with control + scannerEvidence', () => {
    assert.deepEqual(validateFindings(
      { version: 1, findings: [fpFinding()] }), []);
  });

  it('false-positive without a file:line control is rejected', () => {
    const errors = validateFindings({ version: 1, findings: [
      fpFinding({ control: undefined }),
    ] });
    assert.match(errors.join('\n'), /control must be an object/);
  });

  it('accepted-risk cannot hide as refuted; FP cannot stay confirmed', () => {
    assert.match(validateFindings({ version: 1, findings: [
      fpFinding({ outcome: 'accepted-risk' }),
    ] }).join('\n'), /cannot be verdict "refuted"/);
    assert.match(validateFindings({ version: 1, findings: [
      fpFinding({ verdict: 'confirmed', verdictReason: undefined }),
    ] }).join('\n'), /verdict must be "refuted"/);
  });

  it('outcomes expire: missing or bad expiry is rejected', () => {
    assert.match(validateFindings({ version: 1, findings: [
      fpFinding({ outcomeExpiresAt: undefined }),
    ] }).join('\n'), /outcomeExpiresAt/);
    assert.match(validateFindings({ version: 1, findings: [
      fpFinding({ outcomeExpiresAt: '2999-02-30' }),
    ] }).join('\n'), /outcomeExpiresAt/);
  });

  it('scannerEvidence attaches only after a trace verdict', () => {
    const lead = [{
      tool: 'semgrep', ruleId: 'r', file: 'src/app.js', lineStart: 1,
    }];
    assert.match(validateFindings({ version: 1, findings: [
      finding({ verdict: 'unclear', scannerEvidence: lead }),
    ] }).join('\n'), /only after a Loupe trace/);
    assert.deepEqual(validateFindings({ version: 1, findings: [
      finding({ scannerEvidence: lead }),
    ] }), []);
    // A lead about another file is a different finding.
    assert.match(validateFindings({ version: 1, findings: [
      finding({ scannerEvidence: [{ ...lead[0], file: 'src/other.js' }] }),
    ] }).join('\n'), /must match the finding file/);
  });
});

describe('false-positive feedback loop in the baseline', () => {
  it('rejected persists with refutation/scope/expiry/control hash', () => {
    const root = tempRepo();
    writePoc(root);
    const baseline = createBaseline(root,
      { version: 1, findings: [finding(), fpFinding()] });
    assert.equal(baseline.rejected.length, 1);
    assert.equal(baseline.rejected[0].outcome, 'false-positive');
    assert.equal(baseline.rejected[0].scope, 'src/app.js');
    assert.match(baseline.rejected[0].control.hash, /^[0-9a-f]{64}$/);
    assert.deepEqual(validateBaseline(baseline), []);
    const check = compareBaseline(root, baseline,
      { version: 1, findings: [finding()] });
    assert.deepEqual(check.rejectedSuppressed, [fingerprint(fpFinding())]);
    assert.deepEqual(check.rejectedReraise, []);
    assert.equal(
      check.falsePositiveShare.byCategory.injection.share, 0.5);
  });

  it('re-raises only when the cited control code changes or expiry passes', () => {
    const root = tempRepo();
    const baseline = createBaseline(root,
      { version: 1, findings: [fpFinding()] });
    // Unrelated change elsewhere: still suppressed.
    fs.appendFileSync(path.join(root, 'src', 'app.js'), 'export const c = 3;\n');
    let check = compareBaseline(root, baseline, { version: 1, findings: [] });
    assert.equal(check.rejectedSuppressed.length, 1);
    // Control lines change: re-raise.
    fs.writeFileSync(path.join(root, 'src', 'guard.js'),
      'export function requireOwner() { return false; }\n');
    check = compareBaseline(root, baseline, { version: 1, findings: [] });
    assert.equal(check.rejectedReraise.length, 1);
    assert.match(check.rejectedReraise[0].reasons.join(' '), /control code changed/);
    // Expiry passes (control restored): re-raise.
    fs.writeFileSync(path.join(root, 'src', 'guard.js'),
      'export function requireOwner() { return true; }\n');
    check = compareBaseline(root, baseline, { version: 1, findings: [] },
      { now: new Date('3000-01-01T00:00:00Z') });
    assert.match(check.rejectedReraise[0].reasons.join(' '), /expired/);
  });

  it('a crafted rejected record cannot suppress a real finding', () => {
    const root = tempRepo();
    const baseline = createBaseline(root,
      { version: 1, findings: [fpFinding()] });
    const crafted = JSON.parse(JSON.stringify(baseline));
    crafted.rejected[0].title = 'Something else entirely';
    assert.ok(validateBaseline(crafted).length > 0);
    const noExpiry = JSON.parse(JSON.stringify(baseline));
    delete noExpiry.rejected[0].expiresAt;
    assert.ok(validateBaseline(noExpiry).length > 0);
  });

  it('refuted without an outcome records nothing and suppresses nothing', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, { version: 1, findings: [
      finding({ verdict: 'refuted', verdictReason: 'not reachable' }),
    ] });
    assert.deepEqual(baseline.rejected, []);
  });
});

describe('SARIF suppressions export', () => {
  it('outcome refutations export suppressed; bare refutations stay out', () => {
    const sarif = toSarif({ version: 1, findings: [
      fpFinding(),
      finding({ id: 'F-3', verdict: 'refuted', verdictReason: 'nope',
        title: 'Other claim' }),
      finding({ id: 'F-4', title: 'Accepted eval', outcome: 'accepted-risk', outcomeOwner: 'Alice Chen',
        outcomeReason: 'internal tool, owner accepted',
        outcomeExpiresAt: new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10) }),
    ] });
    const results = sarif.runs[0].results;
    assert.equal(results.length, 2);
    for (const entry of results) {
      assert.equal(entry.suppressions[0].kind, 'external');
      assert.equal(entry.suppressions[0].status, 'accepted');
    }
    assert.match(results[0].suppressions[0].justification,
      /false-positive.*src\/guard\.js:1/);
  });
});

describe('controls registry', () => {
  it('validates shape and flags stale locations', () => {
    const root = tempRepo();
    const doc = { version: 1, controls: [{
      id: 'require-owner', name: 'requireOwner', kind: 'authz-guard',
      file: 'src/guard.js', lineStart: 1,
      protects: ['CWE-862'], scope: 'record routes',
    }] };
    assert.deepEqual(validateControls(doc), []);
    assert.deepEqual(checkControls(root, doc), []);
    const stale = { version: 1, controls: [
      { ...doc.controls[0], lineStart: 99 },
      { ...doc.controls[0], id: 'gone', file: 'src/gone.js' },
    ] };
    assert.equal(checkControls(root, stale).length, 2);
    assert.ok(validateControls({ version: 1, controls: [{ id: 'x' }] }).length > 0);
  });

  it('CLI: missing registry is incomplete (10), stale is 10, bad shape 64', () => {
    const root = tempRepo();
    const script = path.join(__dirname, '..', 'scripts', 'scanner-leads.js');
    let cli = spawnSync(process.execPath,
      [script, 'controls', 'validate', '--root', root], { encoding: 'utf8' });
    assert.equal(cli.status, 10);
    fs.mkdirSync(path.join(root, '.loupe'));
    fs.writeFileSync(path.join(root, '.loupe', 'controls.json'),
      JSON.stringify({ version: 1, controls: [{ id: 'bad' }] }));
    cli = spawnSync(process.execPath,
      [script, 'controls', 'validate', '--root', root], { encoding: 'utf8' });
    assert.equal(cli.status, 64);
  });
});

describe('gate command', () => {
  it('exit codes: confirmed gates, refuted does not, unclear is incomplete', () => {
    assert.equal(gateFindings({ version: 1, findings: [finding()] }).exitCode, 1);
    assert.equal(gateFindings(
      { version: 1, findings: [fpFinding()] }).exitCode, 0);
    assert.equal(gateFindings({ version: 1, findings: [
      finding({ verdict: 'unclear' }),
    ] }).exitCode, 10);
    assert.equal(gateFindings({ version: 1, findings: [
      finding({ verdict: 'unclear' }),
    ] }, { failOnUnclear: true }).exitCode, 1);
    assert.equal(gateFindings({ version: 1, findings: [
      finding({ severity: 'LOW' }),
    ] }).exitCode, 0);
    assert.equal(gateFindings({ version: 1, findings: [], gaps: [
      { scope: 'api', reason: 'not inspected' },
    ] }).exitCode, 10);
  });
});

describe('hardening from review rounds', () => {
  it('used-in-tests must cite a test location; .loupe is not a control', () => {
    assert.match(validateFindings({ version: 1, findings: [
      fpFinding({ outcome: 'used-in-tests' }),
    ] }).join('\n'), /must cite a test/);
    assert.deepEqual(validateFindings({ version: 1, findings: [
      fpFinding({ outcome: 'used-in-tests',
        control: { file: 'tests/app.test.js', lineStart: 3 } }),
    ] }), []);
    assert.match(validateFindings({ version: 1, findings: [
      fpFinding({ control: { file: '.loupe/controls.json', lineStart: 1 } }),
    ] }).join('\n'), /not a control/);
  });

  it('SARIF pass results are not leads; ignore files are exclusion lists', () => {
    const { leads, dropped } = leadsFromSarif(
      sarifDoc([result({ kind: 'pass' })]), { root: '/repo' });
    assert.deepEqual(leads, []);
    assert.equal(dropped.length, 1);
    const root = tempRepo();
    fs.writeFileSync(path.join(root, '.semgrepignore'), 'src/\nfixtures/\n');
    const audit = auditScannerConfigs(root);
    assert.equal(audit.findings.length, 2);
    assert.ok(audit.findings[0].broad);
  });

  it('expired accepted-risk in the baseline surfaces in files-only check', () => {
    const root = tempRepo();
    writePoc(root);
    const baseline = createBaseline(root, { version: 1, findings: [
      finding({ outcome: 'accepted-risk', outcomeOwner: 'Alice Chen',
        outcomeReason: 'owner accepted', outcomeExpiresAt: '2020-01-01' }),
    ] });
    assert.deepEqual(validateBaseline(baseline), []);
    const check = compareBaseline(root, baseline, null);
    assert.equal(check.expiredOutcomes.length, 1);
  });
});

describe('review-round regressions', () => {
  it('falsePositiveShare is prototype-pollution safe', () => {
    const { falsePositiveShare } = require('../scripts/baseline');
    const share = falsePositiveShare({
      findings: [{ category: '__proto__' }],
      rejected: [{ category: '__proto__' }],
    });
    assert.equal(share.byCategory['__proto__'].share, 0.5);
    assert.equal({}.known, undefined);
  });

  it('symlinked scanner config is flagged broad, not skipped', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'elsewhere.toml'), '[allowlist]\n');
    fs.symlinkSync(path.join(root, 'elsewhere.toml'),
      path.join(root, '.gitleaks.toml'));
    const audit = auditScannerConfigs(root);
    assert.ok(audit.findings.some(
      (f) => f.kind === 'symlinked-config' && f.broad));
  });

  it('a control citation into a secret file is refused at baseline time', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, '.env'), 'SECRET=1\n');
    assert.throws(() => createBaseline(root, { version: 1, findings: [
      fpFinding({ control: { file: '.env', lineStart: 1 } }),
    ] }), /secret file/);
  });
});

describe('semgrep tripwire', () => {
  const input = {
    id: 'loupe-no-eval-user-input', category: 'injection',
    pattern: 'eval($X)', message: 'eval on traced user input',
    languages: ['javascript', 'typescript'], severity: 'ERROR',
    cwe: 'CWE-94', positive: 'eval(req.query.code);',
    negative: 'eval("1 + 1");', findingIds: ['F-1', 'F-2'],
  };

  it('generates shape-valid YAML plus annotated fixtures', () => {
    const generated = generateTripwire(input);
    assert.deepEqual(validateTripwireYaml(generated.yaml, input.id), []);
    assert.match(generated.yaml, / {2}- id: loupe-no-eval-user-input/);
    assert.ok(generated.positive.startsWith('// ruleid: ' + input.id));
    assert.ok(generated.negative.startsWith('// ok: ' + input.id));
  });

  it('hostile pattern/message cannot inject YAML structure', () => {
    const generated = generateTripwire({
      ...input,
      message: 'x"\n    injected: true\nrules: []',
      pattern: 'eval($X) # comment',
    });
    assert.deepEqual(validateTripwireYaml(generated.yaml, input.id), []);
    assert.ok(!/^ {4}injected:/m.test(generated.yaml));
    assert.equal(
      generated.yaml.split('\n').filter((l) => /^ {2}- id: /.test(l)).length, 1);
    assert.ok(validateTripwireInput(
      { ...input, pattern: 'patterns:\n  - pattern: eval($X)' }).length > 0);
    assert.ok(validateTripwireInput(
      { ...input, id: '../escape' }).length > 0);
  });

  it('recurrence is enforced: one confirmed instance is not a tripwire', () => {
    const doc = { version: 1, findings: [
      finding(),
      finding({ id: 'F-2', title: 'Second eval', file: 'src/guard.js' }),
      fpFinding({ id: 'F-3' }),
    ] };
    assert.equal(recurringFindings(doc, 'injection').length, 2);
    const root = tempRepo();
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(
      { version: 1, findings: [finding()] }));
    const cli = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'semgrep-tripwire.js'),
        '--findings', findingsFile, '--category', 'injection',
        '--id', input.id, '--pattern', input.pattern,
        '--message', input.message, '--languages', 'javascript',
        '--positive', input.positive, '--negative', input.negative,
        '--out-dir', '.semgrep/loupe', '--root', root],
      { encoding: 'utf8' });
    assert.equal(cli.status, 10);
    assert.ok(!fs.existsSync(path.join(root, '.semgrep')));
  });

  it('CLI generates into the target only on opt-in --out-dir', () => {
    const root = tempRepo();
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify({ version: 1, findings: [
      finding(),
      finding({ id: 'F-2', title: 'Second eval', file: 'src/guard.js' }),
    ] }));
    const cli = spawnSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'semgrep-tripwire.js'),
        '--findings', findingsFile, '--category', 'injection',
        '--id', input.id, '--pattern', input.pattern,
        '--message', input.message, '--languages', 'javascript',
        '--cwe', 'CWE-94',
        '--positive', input.positive, '--negative', input.negative,
        '--out-dir', '.semgrep/loupe', '--root', root],
      { encoding: 'utf8' });
    assert.equal(cli.status, 0, cli.stderr);
    const yaml = fs.readFileSync(
      path.join(root, '.semgrep', 'loupe', input.id + '.yml'), 'utf8');
    assert.deepEqual(validateTripwireYaml(yaml, input.id), []);
    assert.ok(fs.existsSync(path.join(root, '.semgrep', 'loupe',
      'fixtures', input.id + '.positive.js')));
  });
});
