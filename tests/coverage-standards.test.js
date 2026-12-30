const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const { validateFindings, fingerprint, isIncomplete } = require('../scripts/findings');
const {
  validateStandards, cweName, CWE_NAMES,
} = require('../scripts/standards');
const {
  validateCoverage, summarizeCoverage, isPartial, unitId,
} = require('../scripts/coverage');
const { createBaseline, compareBaseline, validateBaseline } =
  require('../scripts/baseline');
const { toSarif, ruleId } = require('../scripts/findings-to-sarif');

function finding(overrides = {}) {
  return {
    id: 'F-1',
    severity: 'HIGH',
    confidence: 'CONFIRMED',
    verdict: 'confirmed',
    category: 'authz',
    title: 'Invoice readable by any user id',
    file: 'src/invoices.js',
    lineStart: 42,
    attackPath: 'GET /invoices/:id without ownership check',
    impact: 'Cross-tenant invoice disclosure',
    fix: 'Check ownership on the server before returning the invoice',
    standards: { cwe: 'CWE-862', owaspTop10: 'A01:2025', apiTop10: 'API1:2023' },
    poc: { artifact: '.loupe/poc/f-1.js', bounded: true,
      usesLiveCredentials: false, usesRealData: false,
      marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
    trace: { source: 'GET /invoices/:id id parameter',
      sink: 'invoice query without owner scope',
      precondition: 'attacker holds any valid account' },
    ...overrides,
  };
}

function unit(overrides = {}) {
  return {
    id: 'get-invoices-id/tenant/a01-2025',
    surface: 'GET /invoices/:id',
    trust_boundary: 'tenant',
    attack_class: 'A01:2025',
    status: 'covered',
    reviewed_paths: ['src/invoices.js'],
    checks: [{
      invariant: 'invoice reads are owner-only',
      method: 'source trace route to query',
      result: 'no_issue_found',
    }],
    ...overrides,
  };
}

function doc(findings, extra = {}) {
  return { version: 1, findings, ...extra };
}

const tempDirs = [];
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-coverage-'));
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, '.gitignore'), '.loupe/\n');
  execFileSync('git', ['-C', root, 'init', '-q']);
  fs.writeFileSync(path.join(root, 'src', 'invoices.js'), 'export const x = 1;\n');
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

function runCli(script, args) {
  return spawnSync(process.execPath,
    [path.join(__dirname, '..', 'scripts', script), ...args],
    { encoding: 'utf8' });
}

describe('standards tagging schema', () => {
  it('accepts tagged and explicitly not_applicable findings; untagged stays valid', () => {
    assert.deepEqual(validateFindings(doc([finding()])), []);
    assert.deepEqual(validateFindings(doc([finding({
      standards: { cwe: 'not_applicable', owaspTop10: 'not_applicable' },
    })])), []);
    const untagged = finding();
    delete untagged.standards;
    assert.deepEqual(validateFindings(doc([untagged])), []);
    assert.deepEqual(validateFindings(doc([finding({
      standards: {
        cwe: 'CWE-918', cweSecondary: ['CWE-807'],
        owaspTop10: 'A01:2025', apiTop10: 'API7:2023', llmTop10: 'not_applicable',
      },
    })])), []);
  });

  it('rejects bare/unpinned ids, wrong editions, and malformed CWE', () => {
    for (const standards of [
      { cwe: 'CWE-862', owaspTop10: 'A01' },
      { cwe: 'CWE-862', owaspTop10: 'A01:2021' },
      { cwe: 'CWE-862', owaspTop10: 'A11:2025' },
      { cwe: '862', owaspTop10: 'A01:2025' },
      { cwe: 'CWE-0862', owaspTop10: 'A01:2025' },
      { cwe: 'CWE-862', owaspTop10: 'A01:2025', apiTop10: 'API1' },
      { cwe: 'CWE-862', owaspTop10: 'A01:2025', apiTop10: 'API1:2019' },
      { cwe: 'CWE-862', owaspTop10: 'A01:2025', llmTop10: 'LLM1:2025' },
      { cwe: 'CWE-862', owaspTop10: 'A01:2025', llmTop10: 'LLM01:2026' },
    ]) {
      assert.ok(validateStandards(standards, 'x').length > 0, JSON.stringify(standards));
    }
  });

  it('requires cwe + owaspTop10 when standards is present; rejects typo fields', () => {
    assert.match(validateStandards({ owaspTop10: 'A01:2025' }, 'x').join('\n'),
      /standards\.cwe is required/);
    assert.match(validateStandards({ cwe: 'CWE-862' }, 'x').join('\n'),
      /standards\.owaspTop10 is required/);
    assert.match(validateStandards(
      { cwe: 'CWE-862', owaspTop10: 'A01:2025', owasp: 'A01:2025' }, 'x').join('\n'),
      /not a known field/);
    assert.ok(validateStandards('CWE-862', 'x').length > 0);
  });

  it('secondary CWEs are unique, bounded, and differ from primary', () => {
    const base = { cwe: 'CWE-862', owaspTop10: 'A01:2025' };
    assert.ok(validateStandards({ ...base, cweSecondary: ['CWE-862'] }, 'x').length > 0);
    assert.ok(validateStandards(
      { ...base, cweSecondary: ['CWE-863', 'CWE-863'] }, 'x').length > 0);
    assert.ok(validateStandards({ ...base, cweSecondary: 'CWE-863' }, 'x').length > 0);
    assert.deepEqual(validateStandards({ ...base, cweSecondary: ['CWE-863'] }, 'x'), []);
  });

  it('curated CWE table is a subset with names; unknown ids still validate', () => {
    const count = Object.keys(CWE_NAMES).length;
    assert.ok(count >= 40 && count <= 60, 'curated ~40-entry table, got ' + count);
    assert.equal(cweName('CWE-862'), 'Missing authorization');
    assert.equal(cweName('CWE-9999'), null);
    assert.deepEqual(validateStandards(
      { cwe: 'CWE-9999', owaspTop10: 'A01:2025' }, 'x'), []);
  });

  it('tagging does not change fingerprint identity', () => {
    const untagged = finding();
    delete untagged.standards;
    assert.equal(fingerprint(finding()), fingerprint(untagged));
  });
});

describe('coverage ledger schema', () => {
  it('accepts a covered unit with evidence and a not_inspected list', () => {
    assert.deepEqual(validateFindings(doc([finding()], {
      coverage: {
        units: [unit()],
        not_inspected: [{ scope: 'worker/', reason: 'scanner unavailable' }],
      },
    })), []);
  });

  it('covered requires reviewed_paths and a conclusive named check', () => {
    for (const overrides of [
      { reviewed_paths: [] },
      { reviewed_paths: undefined },
      { checks: [] },
      { checks: undefined },
      { checks: [{ invariant: 'i', method: 'm', result: 'inconclusive' }] },
      { checks: [{ invariant: '', method: 'm', result: 'no_issue_found' }] },
      { reviewed_paths: ['../outside.js'] },
    ]) {
      assert.ok(validateCoverage({ units: [unit(overrides)] }).length > 0,
        JSON.stringify(overrides));
    }
  });

  it('decision statuses require a reason; unknown status/class rejected', () => {
    for (const status of ['blocked', 'deferred', 'out_of_scope', 'not_applicable']) {
      assert.ok(validateCoverage({ units: [unit({ status })] }).length > 0, status);
      assert.deepEqual(validateCoverage(
        { units: [unit({ status, reason: 'decided' })] }), [], status);
    }
    assert.ok(validateCoverage({ units: [unit({ status: 'done' })] }).length > 0);
    assert.ok(validateCoverage({ units: [unit({ attack_class: 'A01' })] }).length > 0);
    assert.ok(validateCoverage(
      { units: [unit({ attack_class: 'not_applicable' })] }).length > 0);
  });

  it('duplicate ids and duplicate triples are rejected; empty ledger invalid', () => {
    assert.match(validateCoverage({ units: [unit(), unit()] }).join('\n'),
      /duplicate unit id/);
    assert.match(validateCoverage(
      { units: [unit(), unit({ id: 'other/id' })] }).join('\n'), /duplicate unit/);
    assert.ok(validateCoverage({ units: [], not_inspected: [] }).length > 0);
    assert.ok(validateCoverage({ bogus: [] }).length > 0);
    assert.deepEqual(validateCoverage(undefined), []);
  });

  it('unitId derivation is stable and slug-shaped', () => {
    assert.equal(unitId('GET /invoices/:id', 'tenant', 'A01:2025'),
      'get-invoices-id/tenant/a01-2025');
    assert.equal(unitId('POST /transfer', 'owner', 'API1:2023'),
      'post-transfer/owner/api1-2023');
  });
});

describe('coverage honesty semantics', () => {
  it('deferred/blocked/not_inspected/gaps make a run partial, never clean', () => {
    for (const extra of [
      { coverage: { units: [unit({ status: 'deferred', reason: 'later' })] } },
      { coverage: { units: [unit({ status: 'blocked', reason: 'no access' })] } },
      { coverage: { units: [unit({ status: 'planned' })] } },
      { coverage: { not_inspected: [{ scope: 'api', reason: 'scanner failed' }] } },
      { gaps: [{ scope: 'api', reason: 'not inspected' }] },
    ]) {
      assert.equal(isIncomplete(doc([], extra)), true, JSON.stringify(extra));
      assert.equal(summarizeCoverage(doc([], extra)).partial, true);
    }
    const complete = doc([], { coverage: { units: [
      unit(),
      unit({ id: 'x/y/api2-2023', surface: 'POST /login', attack_class: 'API2:2023',
        status: 'not_applicable', reason: 'no login surface' }),
    ] } });
    // PR #19 r2: complete only once reviewed_paths are
    // verified against a real tree; unverified is partial.
    assert.equal(isIncomplete(complete), true);
    assert.equal(summarizeCoverage(complete).partial, true);
    assert.equal(isIncomplete(complete, undefined,
      { pathsVerified: true }), false);
    assert.equal(summarizeCoverage(complete,
      { pathsVerified: true }).partial, false);
  });

  it('percent is always emitted next to deferred/blocked lists', () => {
    // PR #19 r2: percent only over verified reviewed_paths.
    const summary = summarizeCoverage(doc([], { coverage: { units: [
      unit(),
      unit({ id: 'a/b/a05-2025', attack_class: 'A05:2025',
        status: 'deferred', reason: 'next run' }),
      unit({ id: 'a/b/a07-2025', attack_class: 'A07:2025',
        status: 'blocked', reason: 'no creds' }),
      unit({ id: 'a/b/a10-2025', attack_class: 'A10:2025',
        status: 'not_applicable', reason: 'no such surface' }),
    ] } }), { pathsVerified: true });
    assert.equal(summary.coveragePercent, 33.3);
    assert.deepEqual(summary.deferred, ['a/b/a05-2025']);
    assert.deepEqual(summary.blocked, ['a/b/a07-2025']);
    assert.match(summary.header, /^partial/);
    assert.match(summary.header, /no issues found/);
    // No applicable units: percent is null, not a fake 100.
    const na = summarizeCoverage(doc([], { coverage: { units: [
      unit({ status: 'not_applicable', reason: 'n/a' }),
    ] } }));
    assert.equal(na.coveragePercent, null);
    // Zero covered units is partial (SS7): all-not_applicable must
    // not read as complete without an explicit opt-out.
    assert.equal(na.partial, true);
    assert.ok(na.reasons.includes('no_covered_units'));
    const optedOut = summarizeCoverage(doc([], { coverage: { units: [
      unit({ status: 'not_applicable', reason: 'n/a' }),
    ] } }), { allowNoCovered: true });
    assert.equal(optedOut.partial, false);
  });

  it('no ledger is incomplete for the coverage gate, valid as findings', () => {
    assert.deepEqual(validateFindings(doc([])), []);
    assert.equal(isIncomplete(doc([])), false);
    assert.equal(isPartial(doc([]), { requireLedger: true }), true);
    assert.deepEqual(summarizeCoverage(doc([])).reasons, ['no_coverage_ledger']);
  });
});

describe('coverage CLI exit codes', () => {
  it('validate/summary: 0 complete, 10 partial, 1 gated partial, 64 invalid', () => {
    const root = tempRepo();
    const write = (name, document) => {
      const file = path.join(root, name);
      fs.writeFileSync(file, JSON.stringify(document));
      return file;
    };
    const complete = write('complete.json',
      doc([finding()], { coverage: { units: [unit()] } }));
    const partial = write('partial.json', doc([], { coverage: { units: [
      unit({ status: 'deferred', reason: 'later' })] } }));
    const noLedger = write('no-ledger.json', doc([]));
    const invalid = write('invalid.json', doc([], { coverage: { units: [
      unit({ reviewed_paths: [], checks: [] })] } }));

    assert.equal(runCli('coverage.js',
      ['validate', complete, '--root', root]).status, 0);
    const partialRun = runCli('coverage.js', ['validate', partial]);
    assert.equal(partialRun.status, 10);
    assert.match(partialRun.stdout, /partial/);
    assert.match(partialRun.stdout, /deferred: get-invoices-id/);
    assert.equal(runCli('coverage.js', ['validate', partial, '--gate']).status, 1);
    assert.equal(runCli('coverage.js', ['summary', partial]).status, 10);
    assert.equal(runCli('coverage.js', ['validate', noLedger]).status, 10);
    assert.equal(runCli('coverage.js', ['validate', invalid]).status, 64);
    assert.equal(runCli('coverage.js', ['bogus', complete]).status, 64);
    assert.equal(runCli('coverage.js', ['--self-test']).status, 0);

    const summary = JSON.parse(runCli('coverage.js',
      ['summary', complete, '--root', root]).stdout);
    assert.equal(summary.partial, false);
    assert.equal(summary.coveragePercent, 100);
  });

  it('validate-findings exits 10 on partial coverage, 0 when complete', () => {
    const root = tempRepo();
    const partial = path.join(root, 'partial.json');
    fs.writeFileSync(partial, JSON.stringify(doc([], {
      coverage: { not_inspected: [{ scope: 'api', reason: 'scanner absent' }] },
    })));
    assert.equal(runCli('validate-findings.js', [partial]).status, 10);
    const complete = path.join(root, 'complete.json');
    fs.writeFileSync(complete, JSON.stringify(
      doc([finding()], { coverage: { units: [unit()] } })));
    // PR #19 r2: covered without --root is unverified (10);
    // verified against the tree it is complete (0).
    assert.equal(runCli('validate-findings.js', [complete]).status, 10);
    assert.equal(runCli('validate-findings.js',
      [complete, '--root', root]).status, 0);
  });
});

describe('sarif two layers', () => {
  it('emits CWE taxonomy, relationships, GitHub tags, precision, fingerprints', () => {
    const sarif = toSarif(doc([
      finding({ standards: {
        cwe: 'CWE-862', cweSecondary: ['CWE-863'],
        owaspTop10: 'A01:2025', apiTop10: 'API1:2023',
      } }),
      finding({ id: 'F-2', title: 'SQL injection in search', category: 'injection',
        confidence: 'LIKELY',
        standards: { cwe: 'CWE-89', owaspTop10: 'A05:2025' } }),
    ], { coverage: { units: [unit({ status: 'blocked', reason: 'no creds' })] } }),
    '1.1.0');
    const run = sarif.runs[0];
    assert.equal(run.taxonomies.length, 1);
    assert.equal(run.taxonomies[0].name, 'CWE');
    assert.deepEqual(run.taxonomies[0].taxa.map((taxon) => taxon.id),
      ['CWE-89', 'CWE-862', 'CWE-863']);
    assert.equal(run.taxonomies[0].taxa[1].name, 'Missing authorization');
    const [authzRule, injectionRule] = run.tool.driver.rules;
    assert.deepEqual(authzRule.relationships.map((rel) => rel.target.id),
      ['CWE-862', 'CWE-863']);
    assert.equal(authzRule.relationships[0].target.toolComponent.name, 'CWE');
    assert.deepEqual(authzRule.relationships[0].kinds, ['relevant']);
    assert.ok(authzRule.properties.tags.includes('security'));
    assert.ok(authzRule.properties.tags.includes('external/cwe/cwe-862'));
    assert.ok(authzRule.properties.tags.includes('external/cwe/cwe-863'));
    assert.ok(authzRule.properties.tags.includes('owasp-top10/a01-2025'));
    assert.ok(authzRule.properties.tags.includes('owasp-api-top10/api1-2023'));
    assert.equal(authzRule.properties['security-severity'], '8.0');
    assert.equal(authzRule.properties.precision, 'high');
    assert.equal(injectionRule.properties.precision, 'medium');
    assert.equal(run.results[0].partialFingerprints.loupeFindingId,
      fingerprint(finding()));
    assert.deepEqual(run.results[0].properties.standards.cwe, 'CWE-862');
    // Coverage rides along; partial state is visible to consumers.
    assert.equal(run.properties.loupeCoverage.partial, true);
    assert.deepEqual(run.properties.loupeCoverage.blocked,
      ['get-invoices-id/tenant/a01-2025']);
  });

  it('rules stay homogeneous: confidence or standards change mints a new rule', () => {
    const base = finding();
    assert.notEqual(ruleId(base), ruleId(finding({ confidence: 'POSSIBLE' })));
    assert.notEqual(ruleId(base), ruleId(finding({
      standards: { cwe: 'CWE-863', owaspTop10: 'A01:2025' } })));
    const untagged = finding();
    delete untagged.standards;
    assert.equal(ruleId(untagged), 'loupe/authz-29ba2f/high-confirmed');
    // Same everything: same rule id across runs (stable).
    assert.equal(ruleId(base), ruleId(finding()));
    const sarif = toSarif(doc([base, finding({ id: 'F-2', title: 'Other idor',
      confidence: 'POSSIBLE' })]), '1.1.0');
    assert.equal(sarif.runs[0].tool.driver.rules.length, 2);
  });

  it('crafted tags and unit ids cannot inject into SARIF or paths', () => {
    const run = toSarif(doc([finding({
      standards: { cwe: 'evil', owaspTop10: 'x/y z', apiTop10: 'API1:2023' },
    })]), '1.1.0').runs[0];
    assert.equal(run.taxonomies, undefined);
    assert.deepEqual(run.tool.driver.rules[0].properties.tags,
      ['security', 'loupe', 'owasp-api-top10/api1-2023']);
    for (const id of ['a/../b', 'a//b', 'a/./b', '/a', 'A/b']) {
      assert.ok(validateCoverage({ units: [unit({ id })] }).length > 0, id);
    }
    // Secondary order does not mint a different rule.
    const a = finding({ standards: { cwe: 'CWE-862',
      cweSecondary: ['CWE-863', 'CWE-807'], owaspTop10: 'A01:2025' } });
    const b = finding({ standards: { cwe: 'CWE-862',
      cweSecondary: ['CWE-807', 'CWE-863'], owaspTop10: 'A01:2025' } });
    assert.equal(ruleId(a), ruleId(b));
  });

  it('untagged findings export without taxonomy or CWE tags', () => {
    const untagged = finding();
    delete untagged.standards;
    const run = toSarif(doc([untagged]), '1.1.0').runs[0];
    assert.equal(run.taxonomies, undefined);
    assert.equal(run.tool.driver.rules[0].relationships, undefined);
    assert.deepEqual(run.tool.driver.rules[0].properties.tags, ['security', 'loupe']);
    assert.equal(run.properties, undefined);
  });
});

describe('baseline interplay', () => {
  it('adding tags to an untagged baselined finding keeps it known', () => {
    const root = tempRepo();
    writePoc(root);
    const untagged = finding();
    delete untagged.standards;
    const baseline = createBaseline(root, doc([untagged]));
    const result = compareBaseline(root, baseline, doc([finding()]));
    assert.deepEqual(result.known, [fingerprint(finding())]);
    assert.equal(result.new.length, 0);
  });

  it('reclassifying or dropping tags un-knows; secondary change does not', () => {
    const root = tempRepo();
    writePoc(root);
    const baseline = createBaseline(root, doc([finding()]));
    assert.deepEqual(validateBaseline(baseline), []);
    assert.equal(baseline.findings[0].standards.cwe, 'CWE-862');

    const reclassified = compareBaseline(root, baseline, doc([finding({
      standards: { cwe: 'CWE-863', owaspTop10: 'A01:2025', apiTop10: 'API1:2023' },
    })]));
    assert.equal(reclassified.new.length, 1);

    const dropped = finding();
    delete dropped.standards;
    assert.equal(compareBaseline(root, baseline, doc([dropped])).new.length, 1);

    const secondary = compareBaseline(root, baseline, doc([finding({
      standards: { cwe: 'CWE-862', cweSecondary: ['CWE-863'],
        owaspTop10: 'A01:2025', apiTop10: 'API1:2023' },
    })]));
    assert.equal(secondary.known.length, 1);
  });

  it('crafted baseline with invalid standards is rejected', () => {
    const root = tempRepo();
    writePoc(root);
    const baseline = createBaseline(root, doc([finding()]));
    const crafted = JSON.parse(JSON.stringify(baseline));
    crafted.findings[0].standards = { cwe: '862', owaspTop10: 'A01' };
    assert.ok(validateBaseline(crafted).length > 0);
  });

  it('partial coverage cannot create a baseline without --allow-incomplete', () => {
    const root = tempRepo();
    writePoc(root);
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding()], {
      coverage: { units: [unit({ status: 'deferred', reason: 'later' })] },
    })));
    const refused = runCli('baseline.js',
      ['create', '--root', root, '--findings', findingsFile]);
    assert.equal(refused.status, 10);
    assert.match(refused.stderr, /incomplete/);
    assert.equal(fs.existsSync(path.join(root, '.loupe', 'baseline.json')), false);
    const allowed = runCli('baseline.js',
      ['create', '--root', root, '--findings', findingsFile, '--allow-incomplete']);
    assert.equal(allowed.status, 10); // written, but still incomplete
    assert.equal(fs.existsSync(path.join(root, '.loupe', 'baseline.json')), true);
    const check = runCli('baseline.js',
      ['check', '--root', root, '--findings', findingsFile]);
    assert.equal(check.status, 10);
    assert.equal(JSON.parse(check.stdout).coverage.partial, true);
  });
});

describe('prose carries tagging + coverage discipline', () => {
  const read = (file) => fs.readFileSync(path.join(__dirname, '..', file), 'utf8');

  it('skills and ruleset require tags, ledger, critic, partial header', () => {
    for (const file of ['skills/loupe-audit/SKILL.md', 'content/ruleset.md']) {
      const text = read(file);
      assert.match(text, /not_inspected/, file);
      assert.match(text, /coverage critic/i, file);
      assert.match(text, /A01:2025|edition-pinned/, file);
      assert.match(text, /partial/, file);
    }
    for (const file of ['skills/loupe-review/SKILL.md', 'skills/loupe-pr/SKILL.md']) {
      const text = read(file);
      assert.match(text, /not_inspected/, file);
      assert.match(text, /standards/, file);
    }
  });

  it('docs, README, CHANGELOG, NOTICE cover tagging, ledger, licensing', () => {
    const docs = read('docs/standards-coverage.md');
    assert.match(docs, /CWE-862/);
    assert.match(docs, /reviewed_paths/);
    assert.match(docs, /coverage critic/i);
    assert.match(docs, /never shown alone/);
    assert.match(read('README.md'), /standards-coverage\.md/);
    assert.match(read('CHANGELOG.md'), /coverage ledger/i);
    const notice = read('NOTICE');
    assert.match(notice, /MITRE/);
    assert.match(notice, /CC BY-SA/);
    assert.match(notice, /not endorsed|no endorsement/i);
  });
});

after(() => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
});
