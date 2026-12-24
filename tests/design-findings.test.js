const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { validateFindings, isIncomplete } = require('../scripts/findings');
const {
  designFingerprint, isGatingDesignFinding, effectiveStatus,
} = require('../scripts/design-findings');
const {
  createDesignBaseline, validateDesignBaseline, compareDesignBaseline,
  loadDecisions, validateDebtRegister,
} = require('../scripts/design');
const { createBaseline, compareBaseline } = require('../scripts/baseline');
const { toSarif } = require('../scripts/findings-to-sarif');

const root = path.join(__dirname, '..');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');

function designFinding(overrides = {}) {
  return {
    kind: 'design', id: 'D-1', ruleId: 'dual-write-no-reconciliation',
    axis: 'data-consistency', severity: 'major', confidence: 'CONFIRMED',
    verdict: 'confirmed',
    evidenceKind: { state: 'implemented', source: 'code', strength: 'observed' },
    title: 'Orders dual-written without reconciliation',
    flow: 'checkout', component: 'orders-api',
    invariant: 'one authoritative store per order',
    consequence: 'stores diverge silently',
    smallestFix: 'write once and derive the copy',
    reversibility: 'hard-to-reverse', blastRadius: 'system',
    status: 'open',
    location: { file: 'src/orders.js', lineStart: 42 },
    ...overrides,
  };
}

function securityFinding(overrides = {}) {
  return {
    id: 'F-1', severity: 'HIGH', confidence: 'CONFIRMED',
    verdict: 'confirmed', category: 'authz',
    title: 'Record readable by any user id', file: 'src/a.js',
    lineStart: 1, attackPath: 'GET /records/:id',
    impact: 'disclosure', fix: 'check owner',
    poc: { artifact: '.loupe/poc/f-1.js', bounded: true,
      usesLiveCredentials: false, usesRealData: false,
      marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
    trace: { source: 'GET /invoices/:id id parameter',
      sink: 'invoice query without owner scope',
      precondition: 'attacker holds any valid account' },
    ...overrides,
  };
}

function tempRepo(files = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-design-'));
  for (const [name, content] of Object.entries(files)) {
    const absolute = path.join(dir, name);
    fs.mkdirSync(path.dirname(absolute), { recursive: true });
    fs.writeFileSync(absolute, content);
  }
  return dir;
}

function runCli(script, args, cwd) {
  return spawnSync(process.execPath,
    [path.join(root, 'scripts', script), ...args],
    { encoding: 'utf8', cwd });
}

const ADR = (status = 'accepted', extra = '') =>
  '# ADR-0001: One authoritative store\nStatus: ' + status + '\n' +
  'Date: 2026-12-24\nRevisit-when: a second writer appears\n' +
  'Findings: D-1\n' + extra + '\n## Context\nTwo stores diverge.\n\n' +
  '## Decision\nOne authoritative store.\n\n' +
  '## Consequences\nDerived copies may lag.\n\n' +
  '## Confirmation\nReconciliation reports zero divergence.\n';

describe('design findings envelope', () => {
  it('accepts design and security findings in one document', () => {
    const doc = { version: 1, findings: [securityFinding(), designFinding()] };
    assert.deepEqual(validateFindings(doc), []);
  });

  it('rejects unknown kind and security severity on design findings', () => {
    assert.ok(validateFindings({ version: 1, findings: [
      { ...securityFinding(), kind: 'perf' }] }).length > 0);
    const errors = validateFindings({ version: 1, findings: [
      designFinding({ severity: 'HIGH' })] });
    assert.ok(errors.some((e) => /design scale/.test(e)));
  });

  it('validates evidence kind triple, axis, status, verdict', () => {
    for (const bad of [
      designFinding({ evidenceKind: { state: 'live', source: 'code', strength: 'observed' } }),
      designFinding({ evidenceKind: { state: 'implemented', source: 'vibes', strength: 'observed' } }),
      designFinding({ evidenceKind: { state: 'implemented', source: 'code', strength: 'proven' } }),
      designFinding({ axis: 'scalability' }),
      designFinding({ status: 'wontfix' }),
      designFinding({ verdict: 'unclear' }),
      designFinding({ reversibility: 'easy' }),
      designFinding({ blastRadius: 'galaxy' }),
      designFinding({ ruleId: 'Dual Write!' }),
    ]) {
      assert.ok(validateFindings({ version: 1, findings: [bad] }).length > 0,
        JSON.stringify(bad));
    }
  });

  it('requires verdict at major+, allows minor unchecked', () => {
    const noVerdict = designFinding();
    delete noVerdict.verdict;
    assert.ok(validateFindings({ version: 1, findings: [noVerdict] })
      .some((e) => /verdict is required/.test(e)));
    assert.deepEqual(validateFindings({ version: 1, findings: [
      designFinding({ severity: 'minor', verdict: undefined })] }), []);
  });

  it('fingerprint is ruleId+component/flow+invariant, not wording/severity/line', () => {
    const a = designFinding();
    const b = designFinding({
      title: 'Completely reworded', severity: 'blocker',
      location: { file: 'src/other.js', lineStart: 9 },
    });
    assert.equal(designFingerprint(a), designFingerprint(b));
    assert.notEqual(designFingerprint(a),
      designFingerprint(designFinding({ component: 'billing-api' })));
    assert.notEqual(designFingerprint(a),
      designFingerprint(designFinding({ invariant: 'orders are immutable' })));
    const dup = validateFindings({ version: 1, findings: [a,
      designFinding({ id: 'D-2', title: 'same identity' })] });
    assert.ok(dup.some((e) => /duplicate fingerprint/.test(e)));
  });

  it('accepted trade-off must link ADR, revisit trigger, expiry', () => {
    const base = {
      status: 'accepted-tradeoff', verdict: 'tradeoff-accepted',
    };
    assert.ok(validateFindings({ version: 1, findings: [
      designFinding(base)] }).length >= 3);
    assert.deepEqual(validateFindings({ version: 1, findings: [
      designFinding({ ...base, decisionRef: 'ADR-0001',
        revisitWhen: 'second writer', expiresAt: '2027-12-24' })] }), []);
    assert.ok(validateFindings({ version: 1, findings: [
      designFinding({ ...base, decisionRef: 'see wiki',
        revisitWhen: 'second writer', expiresAt: '2027-12-24' })] }).length > 0);
  });

  it('deferred debt needs trigger and due expiry; status/verdict agree', () => {
    assert.ok(validateFindings({ version: 1, findings: [
      designFinding({ status: 'deferred-debt', verdict: 'debt-recorded' })] })
      .length > 0);
    assert.ok(validateFindings({ version: 1, findings: [
      designFinding({ status: 'accepted-tradeoff', verdict: 'confirmed',
        decisionRef: 'ADR-0001', revisitWhen: 'x',
        expiresAt: '2027-01-01' })] })
      .some((e) => /requires verdict tradeoff-accepted/.test(e)));
    assert.ok(validateFindings({ version: 1, findings: [
      designFinding({ verdict: 'tradeoff-accepted' })] })
      .some((e) => /open finding cannot/.test(e)));
  });

  it('calibration: assumed evidence cannot confirm a gate; gate floor is major', () => {
    const assumed = designFinding({
      evidenceKind: { state: 'proposed', source: 'document', strength: 'assumed' },
    });
    assert.ok(validateFindings({ version: 1, findings: [assumed] })
      .some((e) => /needs-evidence, not a gate/.test(e)));
    const gateMinor = designFinding({ severity: 'minor', gate: 'migration' });
    assert.ok(validateFindings({ version: 1, findings: [gateMinor] })
      .some((e) => /non-compensable/.test(e)));
    assert.deepEqual(validateFindings({ version: 1, findings: [
      designFinding({ gate: 'tenant-authorization' })] }), []);
    assert.ok(validateFindings({ version: 1, findings: [
      designFinding({ gate: 'performance' })] }).length > 0);
  });

  it('only confirmed open blocker/major gates; expiry returns to open', () => {
    const now = new Date('2026-12-24T00:00:00Z');
    assert.equal(isGatingDesignFinding(designFinding(), now), true);
    assert.equal(isGatingDesignFinding(
      designFinding({ severity: 'minor' }), now), false);
    assert.equal(isGatingDesignFinding(
      designFinding({ verdict: 'needs-evidence', status: 'needs-evidence' }),
      now), false);
    const accepted = designFinding({
      status: 'accepted-tradeoff', verdict: 'tradeoff-accepted',
      decisionRef: 'ADR-0001', revisitWhen: 'x', expiresAt: '2026-01-01',
    });
    assert.equal(effectiveStatus(accepted, now), 'open');
    assert.equal(isIncomplete({ version: 1, findings: [accepted] }, now), true);
    assert.equal(isIncomplete({ version: 1, findings: [
      designFinding({ status: 'needs-evidence', verdict: 'needs-evidence' })] },
      now), true);
    assert.equal(isIncomplete({ version: 1, findings: [designFinding()] },
      now), false);
  });
});

describe('design baseline', () => {
  it('known on re-check; new/worsened gate; resolved drops out', () => {
    const doc = { version: 1, findings: [designFinding()] };
    const baseline = createDesignBaseline(doc);
    assert.deepEqual(validateDesignBaseline(baseline), []);
    assert.equal(compareDesignBaseline(baseline, doc).known.length, 1);

    const worsened = compareDesignBaseline(baseline, { version: 1, findings: [
      designFinding({ severity: 'blocker' })] });
    assert.equal(worsened.worsened.length, 1);
    assert.equal(worsened.gating.length, 1);
    assert.match(worsened.worsened[0].reasons.join(' '), /severity raised/);

    const fresh = compareDesignBaseline(baseline, { version: 1, findings: [
      designFinding({ component: 'billing-api' })] });
    assert.equal(fresh.new.length, 1);
    assert.equal(fresh.gating.length, 1);
    assert.equal(fresh.resolved.length, 1);

    const minor = compareDesignBaseline(
      { version: 1, kind: 'design-baseline', generatedAt: '2026-01-01T00:00:00Z', findings: [] },
      { version: 1, findings: [designFinding({ severity: 'minor' })] });
    assert.equal(minor.new.length, 1);
    assert.equal(minor.gating.length, 0);
  });

  it('needs-evidence and refuted findings never enter the baseline', () => {
    const baseline = createDesignBaseline({ version: 1, findings: [
      designFinding({ status: 'needs-evidence', verdict: 'needs-evidence' }),
      designFinding({ id: 'D-2', component: 'billing-api',
        status: 'refuted', verdict: 'refuted' }),
      designFinding({ id: 'D-3', component: 'search-api' }),
    ] });
    assert.equal(baseline.findings.length, 1);
    assert.equal(baseline.findings[0].component, 'search-api');
  });

  it('expired acceptance worsens; silent renewal un-knows', () => {
    const accepted = designFinding({
      status: 'accepted-tradeoff', verdict: 'tradeoff-accepted',
      decisionRef: 'ADR-0001', revisitWhen: 'second writer',
      expiresAt: '2027-06-01',
    });
    const baseline = createDesignBaseline(
      { version: 1, findings: [accepted] },
      { now: new Date('2026-12-24T00:00:00Z') });
    const renewed = compareDesignBaseline(baseline,
      { version: 1, findings: [{ ...accepted, expiresAt: '2028-06-01' }] },
      { now: new Date('2026-12-24T00:00:00Z') });
    assert.equal(renewed.worsened.length, 1);
    assert.match(renewed.worsened[0].reasons.join(' '), /silent|without a new ADR/);

    const expired = compareDesignBaseline(baseline,
      { version: 1, findings: [accepted] },
      { now: new Date('2027-07-01T00:00:00Z') });
    assert.equal(expired.expiredAcceptances.length, 1);
    assert.equal(expired.worsened.length, 1);
    assert.equal(expired.worsened[0].status, 'open');
  });

  it('crafted baseline record cannot suppress another finding', () => {
    const baseline = createDesignBaseline(
      { version: 1, findings: [designFinding()] });
    const crafted = { ...baseline, findings: [
      { ...baseline.findings[0], component: 'billing-api' }] };
    assert.ok(validateDesignBaseline(crafted)
      .some((e) => /does not match its fingerprint/.test(e)));
  });

  it('security baseline ignores design findings entirely', () => {
    const dir = tempRepo({ 'src/a.js': 'export const a = 1;\n',
      '.loupe/poc/f-1.js': 'console.log("LOUPE-POC-F1");\n' });
    const doc = { version: 1, findings: [securityFinding(), designFinding()] };
    const baseline = createBaseline(dir, doc);
    assert.equal(baseline.findings.length, 1);
    const result = compareBaseline(dir, baseline, doc);
    assert.equal(result.known.length, 1);
    assert.equal(result.new.length, 0);
  });
});

describe('design CLI', () => {
  it('create/check round-trip with gate, expiry, and exit codes', () => {
    const dir = tempRepo({
      '.gitignore': '.loupe/\n',
      'src/orders.js': 'export const orders = [];\n',
    });
    const findingsFile = path.join(dir, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(
      { version: 1, findings: [designFinding()] }));
    const created = runCli('design.js', ['baseline', 'create',
      '--root', dir, '--findings', findingsFile, '--allow-unignored']);
    assert.equal(created.status, 0, created.stderr);
    assert.ok(fs.existsSync(path.join(dir, '.loupe', 'baseline.design.json')));

    const known = runCli('design.js', ['baseline', 'check',
      '--root', dir, '--findings', findingsFile, '--fail-on-new']);
    assert.equal(known.status, 0, known.stderr);
    assert.equal(JSON.parse(known.stdout).known.length, 1);

    fs.writeFileSync(findingsFile, JSON.stringify({ version: 1, findings: [
      designFinding({ severity: 'blocker' })] }));
    const gated = runCli('design.js', ['baseline', 'check',
      '--root', dir, '--findings', findingsFile, '--fail-on-new']);
    assert.equal(gated.status, 1, gated.stderr);
    assert.equal(JSON.parse(gated.stdout).gating.length, 1);

    fs.writeFileSync(findingsFile, JSON.stringify({ version: 1, findings: [
      designFinding({ status: 'needs-evidence', verdict: 'needs-evidence' })] }));
    const incomplete = runCli('design.js', ['baseline', 'check',
      '--root', dir, '--findings', findingsFile, '--fail-on-new']);
    assert.equal(incomplete.status, 10, incomplete.stderr);

    assert.equal(runCli('design.js', ['bogus']).status, 64);
    assert.equal(runCli('design.js', ['--self-test']).status, 0);
  });

  it('refuses empty design baseline and unbacked acceptance', () => {
    const dir = tempRepo({ '.gitignore': '.loupe/\n' });
    const findingsFile = path.join(dir, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(
      { version: 1, findings: [securityFinding()] }));
    const empty = runCli('design.js', ['baseline', 'create',
      '--root', dir, '--findings', findingsFile, '--allow-unignored']);
    assert.equal(empty.status, 10, empty.stderr);

    fs.writeFileSync(findingsFile, JSON.stringify({ version: 1, findings: [
      designFinding({ status: 'accepted-tradeoff',
        verdict: 'tradeoff-accepted', decisionRef: 'ADR-0001',
        revisitWhen: 'second writer', expiresAt: '2027-12-24' })] }));
    const unbacked = runCli('design.js', ['baseline', 'create',
      '--root', dir, '--findings', findingsFile, '--allow-unignored']);
    assert.equal(unbacked.status, 64, unbacked.stderr);
    assert.match(unbacked.stderr, /suppression/);

    // With a real accepted ADR the same document baselines cleanly.
    fs.mkdirSync(path.join(dir, '.loupe', 'decisions'), { recursive: true });
    fs.writeFileSync(path.join(dir, '.loupe', 'decisions',
      '0001-one-store.md'), ADR());
    const backed = runCli('design.js', ['baseline', 'create',
      '--root', dir, '--findings', findingsFile, '--allow-unignored']);
    assert.equal(backed.status, 0, backed.stderr);

    // ADR-1 resolves to the same record as ADR-0001.
    fs.writeFileSync(findingsFile, JSON.stringify({ version: 1, findings: [
      designFinding({ status: 'accepted-tradeoff',
        verdict: 'tradeoff-accepted', decisionRef: 'ADR-1',
        revisitWhen: 'second writer', expiresAt: '2027-12-24' })] }));
    const shortRef = runCli('design.js', ['baseline', 'create',
      '--root', dir, '--findings', findingsFile,
      '--allow-unignored', '--force']);
    assert.equal(shortRef.status, 0, shortRef.stderr);

    // Expired acceptance is not silently dropped from the backlog.
    fs.writeFileSync(findingsFile, JSON.stringify({ version: 1, findings: [
      designFinding({ status: 'accepted-tradeoff',
        verdict: 'tradeoff-accepted', decisionRef: 'ADR-0001',
        revisitWhen: 'second writer', expiresAt: '2020-01-01' })] }));
    const expired = runCli('design.js', ['baseline', 'create',
      '--root', dir, '--findings', findingsFile,
      '--allow-unignored', '--force']);
    assert.equal(expired.status, 10, expired.stderr);
    assert.match(expired.stderr, /expired acceptance/);
  });
});

describe('decision records', () => {
  it('validates ADR-lite shape, confirmation, supersession links', () => {
    const dir = tempRepo({
      '.loupe/decisions/0001-one-store.md': ADR('superseded',
        'Superseded-by: ADR-0002\n'),
      '.loupe/decisions/0002-derived-copies.md':
        '# ADR-0002: Derived copies\nStatus: accepted\nDate: 2026-12-24\n' +
        'Supersedes: ADR-0001\nRevisit-when: divergence alarm fires\n\n' +
        '## Context\nc\n\n## Decision\nd\n\n## Consequences\nx\n\n' +
        '## Confirmation\nreconciliation job\n',
    });
    const loaded = loadDecisions(path.join(dir, '.loupe', 'decisions'));
    assert.deepEqual(loaded.errors, []);
    assert.equal(loaded.adrs.length, 2);

    const bad = tempRepo({
      '.loupe/decisions/0001-one-store.md': ADR('accepted')
        .replace('## Confirmation\nReconciliation reports zero divergence.\n', ''),
      '.loupe/decisions/0003-dangling.md':
        '# ADR-0003: Dangling\nStatus: superseded\nDate: 2026-12-24\n' +
        'Superseded-by: ADR-0009\n\n## Context\nc\n\n## Decision\nd\n\n' +
        '## Consequences\nx\n',
    });
    const errors = loadDecisions(path.join(bad, '.loupe', 'decisions')).errors;
    assert.ok(errors.some((e) => /Confirmation/.test(e)));
    assert.ok(errors.some((e) => /does not resolve/.test(e)));
  });

  it('debt register requires interest, principal, frequency, trigger', () => {
    assert.deepEqual(validateDebtRegister({ version: 1, debts: [{
      id: 'debt-1', title: 'Dual write', interest: 'weekly manual fix',
      principal: 'M', frequency: 'weekly', trigger: 'second writer',
      dueDate: '2027-03-31', status: 'open', findingIds: ['D-1'],
    }] }), []);
    for (const bad of [
      { id: 'd', title: 't', principal: 'M', frequency: 'weekly', trigger: 'x', status: 'open' },
      { id: 'd', title: 't', interest: 'i', principal: 'XL', frequency: 'weekly', trigger: 'x', status: 'open' },
      { id: 'd', title: 't', interest: 'i', principal: 'M', frequency: 'sometimes', trigger: 'x', status: 'open' },
      { id: 'd', title: 't', interest: 'i', principal: 'M', frequency: 'weekly', status: 'open' },
    ]) {
      assert.ok(validateDebtRegister({ version: 1, debts: [bad] }).length > 0);
    }
  });

  it('decisions validate CLI: 0 valid, 10 zero inspected, 64 invalid', () => {
    const dir = tempRepo({
      '.loupe/decisions/0001-one-store.md': ADR(),
      '.loupe/decisions/debt.json': JSON.stringify({ version: 1, debts: [{
        id: 'debt-1', title: 'Dual write', interest: 'weekly manual fix',
        principal: 'M', frequency: 'weekly', trigger: 'second writer',
        status: 'open', findingIds: ['D-1'],
      }] }),
    });
    const ok = runCli('design.js', ['decisions', 'validate', '--root', dir]);
    assert.equal(ok.status, 0, ok.stderr);
    assert.equal(JSON.parse(ok.stdout).decisions[0].id, 'ADR-0001');

    const empty = tempRepo({});
    assert.equal(runCli('design.js',
      ['decisions', 'validate', '--root', empty]).status, 10);

    const invalid = tempRepo({
      '.loupe/decisions/0001-one-store.md': '# nope\n',
    });
    assert.equal(runCli('design.js',
      ['decisions', 'validate', '--root', invalid]).status, 64);
  });
});

describe('design SARIF run', () => {
  it('separate Loupe Design run, confirmed locatable only, no security-severity', () => {
    const doc = { version: 1, findings: [
      securityFinding(),
      designFinding(),
      designFinding({ id: 'D-2', component: 'billing-api',
        severity: 'blocker' }),
      designFinding({ id: 'D-3', component: 'search-api',
        severity: 'minor' }),
      designFinding({ id: 'D-4', component: 'cache-api',
        status: 'accepted-tradeoff', verdict: 'tradeoff-accepted',
        decisionRef: 'ADR-0001', revisitWhen: 'x', expiresAt: new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10) }),
      designFinding({ id: 'D-5', component: 'queue-api',
        status: 'needs-evidence', verdict: 'needs-evidence' }),
      designFinding({ id: 'D-6', component: 'report-api',
        location: undefined }),
      designFinding({ id: 'D-7', component: 'audit-api',
        severity: 'note', verdict: undefined }),
    ] };
    const sarif = toSarif(doc, '0.0.0');
    assert.equal(sarif.runs.length, 2);
    assert.equal(sarif.runs[0].tool.driver.name, 'Loupe');
    assert.equal(sarif.runs[0].results.length, 1);
    const design = sarif.runs[1];
    assert.equal(design.tool.driver.name, 'Loupe Design');
    assert.deepEqual(design.results.map((r) => r.level),
      ['warning', 'error', 'note']);
    for (const rule of design.tool.driver.rules) {
      assert.ok(!('security-severity' in rule.properties));
      assert.ok(rule.properties.tags.includes('design'));
    }
    assert.match(design.results[0].partialFingerprints.loupeDesignFindingId,
      /^loupe-design-[0-9a-f]{16}$/);
  });

  it('no design run when nothing qualifies', () => {
    const sarif = toSarif({ version: 1, findings: [securityFinding()] });
    assert.equal(sarif.runs.length, 1);
  });
});

describe('design prose', () => {
  it('skills and ruleset carry envelope, verifier, conflict, handoff rules', () => {
    for (const file of [
      'skills/loupe-architecture/SKILL.md',
      'skills/loupe-design/SKILL.md',
      'skills/loupe-system-design/SKILL.md',
      'skills/loupe-system-design/references/evaluation-evidence.md',
      'content/ruleset.md',
    ]) {
      const text = read(file);
      assert.match(text, /Preserve \/ Layer/, file);
      assert.match(text, /non-compensable/, file);
      assert.match(text, /scorecard/, file);
    }
    const evaluation = read(
      'skills/loupe-system-design/references/evaluation-evidence.md');
    assert.match(evaluation, /tradeoff-accepted/);
    assert.match(evaluation, /Anti-vocabulary/);
    assert.match(evaluation, /Handoff rules/);
    assert.match(read('content/ruleset.md'), /baseline\.design\.json/);
    assert.match(read('content/ruleset.md'), /expired acceptance returns to open/);
  });

  it('docs, README, CHANGELOG, NOTICE cover design findings and licensing', () => {
    const docs = read('docs/design-findings.md');
    assert.match(docs, /kind: "design"/);
    assert.match(docs, /Loupe Design/);
    assert.match(docs, /decision-debt/i);
    assert.match(read('README.md'), /design-findings\.md/);
    assert.match(read('CHANGELOG.md'), /Design-findings envelope/);
    const notice = read('NOTICE');
    assert.match(notice, /MADR/);
    assert.match(notice, /CC0/);
  });
});
