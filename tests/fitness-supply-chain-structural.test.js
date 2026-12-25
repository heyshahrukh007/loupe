const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const designNotes = require('../scripts/design-notes');
const design = require('../scripts/design');
const supply = require('../scripts/supply-chain');
const structural = require('../scripts/structural-diff');
const { couplingTrend } = require('../scripts/boundaries');
const { validateStandards, standardsSignature } =
  require('../scripts/standards');
const { validateFindings } = require('../scripts/findings');
const { toSarif } = require('../scripts/findings-to-sarif');

function run(script, args) {
  try {
    const stdout = execFileSync(process.execPath,
      [path.join(ROOT, 'scripts', script), ...args],
      { encoding: 'utf8' });
    return { code: 0, stdout };
  } catch (error) {
    return { code: error.status, stdout: String(error.stdout || ''),
      stderr: String(error.stderr || '') };
  }
}
function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-s13-test-'));
}
function write(root, rel, text) {
  const file = path.join(root, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

describe('fitness registry (P3-1)', () => {
  it('Loupe ships its own registry and it passes with checks run', () => {
    const report = designNotes.validateNotes(ROOT,
      { required: ['fitness'], runFitness: true });
    assert.equal(report.exitCode, 0, JSON.stringify(report, null, 2));
    assert.ok(report.fitness.entries.length >= 3);
    assert.ok(report.fitness.entries
      .some((e) => e.status === 'passed'));
  });

  it('drift is a fingerprinted design finding; tracked exits 10', () => {
    const root = tmpDir();
    try {
      write(root, '.loupe/fitness.md', [
        '# Fitness functions', '',
        '## FF-1 Tracked check',
        '- Protects: invariant: docs stay linked from the README',
        '- Check: reference: docs/missing.md',
        '- Mode: tracked', '',
      ].join('\n'));
      const report = designNotes.validateNotes(root,
        { required: ['fitness'] });
      assert.equal(report.exitCode, 10);
      assert.equal(report.findings[0].kind, 'design');
      assert.match(report.findings[0].id, /^loupe-design-[0-9a-f]{16}$/);
      // The finding is envelope-valid for the design baseline.
      assert.deepEqual(validateFindings(
        { version: 1, findings: report.findings }), []);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('non-node commands are referenced, never executed', () => {
    const root = tmpDir();
    try {
      write(root, '.loupe/fitness.md', [
        '# Fitness functions', '',
        '## FF-1 External check',
        '- Protects: invariant: the build stays green',
        '- Check: command: make verify-everything',
        '- Mode: blocking', '',
      ].join('\n'));
      const report = designNotes.validateNotes(root,
        { required: ['fitness'], runFitness: true });
      assert.equal(report.fitness.entries[0].status, 'not-executed');
      // Not-executed is incomplete, never a silent pass (r2 Q3).
      assert.equal(report.exitCode, 10);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('malformed registry entries are invalid, not drift', () => {
    const root = tmpDir();
    try {
      write(root, '.loupe/fitness.md',
        '# Fitness functions\n\n## FF-1 No mode\n' +
        '- Protects: invariant: something important holds\n' +
        '- Check: reference: README.md\n');
      const report = designNotes.validateNotes(root,
        { required: ['fitness'] });
      assert.equal(report.exitCode, 64);
      assert.ok(report.errors.some((e) => /Mode/.test(e)));
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('stale ADR confirmation references are caught by design.js', () => {
    const root = tmpDir();
    try {
      const dir = path.join(root, '.loupe', 'decisions');
      write(root, '.loupe/decisions/0007-one-store.md', [
        '# ADR-0007: One store', 'Status: accepted',
        'Date: 2026-01-01', 'Revisit-when: second store proposed', '',
        '## Context', 'Two stores diverge.', '',
        '## Decision', 'One authoritative store.', '',
        '## Consequences', 'Derived copies rebuild.', '',
        '## Confirmation',
        'Run `node scripts/reconcile.js` and `npm run reconcile`.',
        '',
      ].join('\n'));
      const stale = design.loadDecisions(dir, { root });
      assert.ok(stale.errors.some((e) => /stale confirmation/.test(e) &&
        /reconcile\.js/.test(e)), stale.errors.join('; '));
      assert.ok(stale.errors.some((e) => /npm script/.test(e)));
      write(root, 'scripts/reconcile.js', 'process.exit(0);\n');
      write(root, 'package.json', JSON.stringify(
        { scripts: { reconcile: 'node scripts/reconcile.js' } }));
      assert.deepEqual(design.loadDecisions(dir, { root }).errors, []);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });
});

describe('supply-chain subset (P3-2)', () => {
  const fixtures = path.join(__dirname, 'fixtures', 'supply-chain');

  it('parses fixture lockfiles (package-lock + pnpm subset)', () => {
    const npm = supply.parsePackageLock(fs.readFileSync(
      path.join(fixtures, 'package-lock.json'), 'utf8'));
    assert.equal(npm.length, 2);
    assert.ok(npm.some((p) => p.name === '@scope/native' &&
      p.hasInstallScript));
    const pnpm = supply.parsePnpmLock(fs.readFileSync(
      path.join(fixtures, 'pnpm-lock.yaml'), 'utf8'));
    assert.equal(pnpm.packages.length, 2);
    assert.ok(pnpm.packages.some((p) => p.name === '@scope/native' &&
      p.hasInstallScript));
    assert.deepEqual(pnpm.direct, ['express']);
  });

  it('flags install scripts, non-registry sources, reachable OSV', () => {
    const root = tmpDir();
    try {
      write(root, 'package.json', JSON.stringify({
        dependencies: { express: '^4.18.0' } }));
      write(root, 'src/app.js',
        "const express = require('express');\n");
      fs.copyFileSync(path.join(fixtures, 'package-lock.json'),
        path.join(root, 'package-lock.json'));
      fs.copyFileSync(path.join(fixtures, 'osv.json'),
        path.join(root, 'osv.json'));
      const report = supply.scanSupplyChain(root, { osv: 'osv.json' });
      assert.equal(report.verdict, 'flagged');
      assert.equal(report.exitCode, 1);
      const kinds = report.flags.map((f) => f.kind);
      assert.ok(kinds.includes('install-script'));
      assert.ok(kinds.includes('non-registry-source'));
      assert.ok(kinds.includes('advisory-reachable'));
      assert.equal(report.measured.packages, 2);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('clean requires measured packages and supplied OSV', () => {
    const root = tmpDir();
    try {
      write(root, 'package.json', JSON.stringify({
        dependencies: { express: '4.18.2' } }));
      write(root, 'src/app.js',
        "const express = require('express');\n");
      write(root, 'package-lock.json', JSON.stringify({
        lockfileVersion: 3,
        packages: { '': {},
          'node_modules/express': { version: '4.18.2',
            resolved: 'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
            integrity: 'sha512-' + 'A'.repeat(86) + '==' } },
      }));
      write(root, 'osv.json', JSON.stringify({ vulns: [] }));
      // No node_modules metadata: publisher gap keeps it honest.
      const partial = supply.scanSupplyChain(root, { osv: 'osv.json' });
      assert.equal(partial.verdict, 'unassessable');
      assert.ok(partial.gaps.some((g) => g.scope === 'publisher'));
      write(root, 'node_modules/express/package.json', JSON.stringify({
        name: 'express', version: '4.18.2',
        maintainers: [{ name: 'fixture-maintainer' }] }));
      const clean = supply.scanSupplyChain(root, { osv: 'osv.json' });
      assert.equal(clean.verdict, 'clean', JSON.stringify(clean, null, 2));
      assert.equal(clean.exitCode, 0);
      const noOsv = supply.scanSupplyChain(root, {});
      assert.notEqual(noOsv.verdict, 'clean');
      assert.ok(noOsv.gaps.some((g) => g.scope === 'advisories'));
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('zero measured refuses clean; CLI exit codes hold', () => {
    const root = tmpDir();
    try {
      const report = supply.scanSupplyChain(root, {});
      assert.equal(report.verdict, 'unassessable');
      assert.equal(report.exitCode, 10);
      assert.equal(run('supply-chain.js',
        ['scan', '--root', root]).code, 10);
      assert.equal(run('supply-chain.js', ['--bogus']).code, 64);
      assert.equal(run('supply-chain.js', ['--self-test']).code, 0);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('transitive-only guidance alone is not clean', () => {
    const root = tmpDir();
    try {
      write(root, 'package.json', JSON.stringify({
        dependencies: { express: '4.18.2' } }));
      write(root, 'src/app.js',
        "const express = require('express');\n");
      write(root, 'package-lock.json', JSON.stringify({
        lockfileVersion: 3,
        packages: { '': {},
          'node_modules/express': { version: '4.18.2',
            resolved: 'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
            integrity: 'sha512-' + 'A'.repeat(86) + '==' },
          'node_modules/transitive-dep': { version: '2.0.0',
            resolved: 'https://registry.npmjs.org/transitive-dep/-/transitive-dep-2.0.0.tgz',
            integrity: 'sha512-' + 'A'.repeat(86) + '==' } },
      }));
      write(root, 'node_modules/express/package.json', JSON.stringify({
        name: 'express', version: '4.18.2',
        maintainers: [{ name: 'fixture-maintainer' }] }));
      write(root, 'osv.json', JSON.stringify({ vulns: [{
        id: 'GHSA-fixture-2',
        affected: [{ package: { name: 'transitive-dep' },
          versions: ['2.0.0'] }] }] }));
      const report = supply.scanSupplyChain(root, { osv: 'osv.json' });
      assert.equal(report.flags.length, 0);
      assert.equal(report.guidance.length, 1);
      assert.equal(report.verdict, 'unassessable');
      assert.equal(report.exitCode, 10);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('publisher concentration is measured from offline metadata', () => {
    const root = tmpDir();
    try {
      const packages = { '': {} };
      const deps = {};
      for (let i = 0; i < 10; i += 1) {
        const name = 'pkg-' + i;
        deps[name] = '1.0.0';
        packages['node_modules/' + name] = { version: '1.0.0',
          resolved: 'https://registry.npmjs.org/' + name + '/-/' +
            name + '-1.0.0.tgz', integrity: 'sha512-' + 'A'.repeat(86) + '==' };
        write(root, 'node_modules/' + name + '/package.json',
          JSON.stringify({ name, version: '1.0.0',
            maintainers: [{ name: i < 6 ? 'one-publisher'
              : 'other-' + i }] }));
      }
      write(root, 'package.json',
        JSON.stringify({ dependencies: deps }));
      write(root, 'package-lock.json', JSON.stringify(
        { lockfileVersion: 3, packages }));
      write(root, 'osv.json', JSON.stringify({ vulns: [] }));
      const report = supply.scanSupplyChain(root, { osv: 'osv.json' });
      assert.ok(report.flags.some((f) =>
        f.kind === 'publisher-concentration'));
      assert.equal(report.publisherConcentration.share, 0.6);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });
});

describe('structural diff + coupling trend (P3-4)', () => {
  it('diff triggers on new surface, not on coupling drift alone', () => {
    const base = {
      version: 1, kind: 'structural-baseline',
      generatedAt: '2026-12-24T00:00:00.000Z',
      filesInspected: { entryPoints: 3, boundaries: 3 },
      entryPoints: [{ label: 'POST /transfer', kind: 'route',
        classification: 'authenticated', file: 'src/routes.js' }],
      boundaryFindings: [],
      modules: [{ module: 'src', ca: 1, ce: 1, instability: 0.5 }],
      gaps: [],
    };
    const grown = JSON.parse(JSON.stringify(base));
    grown.modules[0].ca = 4;
    const trendOnly = structural.diffStructural(base, grown);
    assert.equal(trendOnly.triggers.length, 0);
    assert.equal(trendOnly.exitCode, 0);
    assert.equal(trendOnly.couplingTrend.modules[0].ca.delta, 3);
    grown.entryPoints.push({ label: 'POST /admin/export',
      kind: 'route', classification: 'review-required',
      file: 'src/routes.js' });
    const diff = structural.diffStructural(base, grown);
    assert.equal(diff.exitCode, 1);
    assert.ok(diff.triggers.some((t) => t.kind === 'new-entry-point'));
  });

  it('gaps in either snapshot make the diff incomplete', () => {
    const doc = {
      version: 1, kind: 'structural-baseline',
      generatedAt: '2026-12-24T00:00:00.000Z',
      filesInspected: { entryPoints: 1, boundaries: 1 },
      entryPoints: [], boundaryFindings: [], modules: [],
      gaps: [{ scope: 'boundaries', reason: 'unresolved specifier' }],
    };
    assert.equal(structural.diffStructural(doc, doc).exitCode, 10);
    assert.throws(() => structural.diffStructural({}, doc),
      /structural-baseline|version/);
    const malformed = { ...doc, boundaryFindings: [null], gaps: [null] };
    assert.throws(() => structural.diffStructural(malformed, doc),
      /entries must be objects/);
  });

  it('couplingTrend names new and removed modules', () => {
    const trend = couplingTrend(
      [{ module: 'a', ca: 1, ce: 0, instability: 0 },
        { module: 'gone', ca: 0, ce: 1, instability: 1 }],
      [{ module: 'a', ca: 2, ce: 1, instability: 0.3333 },
        { module: 'new', ca: 0, ce: 0, instability: 0 }]);
    assert.equal(trend.summary.newModules, 1);
    assert.equal(trend.summary.removedModules, 1);
    assert.equal(run('structural-diff.js', ['--self-test']).code, 0);
    assert.equal(run('structural-diff.js', ['bogus']).code, 64);
  });
});

describe('ASVS / CVSS / OpenCRE tagging (P3-5)', () => {
  const base = { cwe: 'CWE-862', owaspTop10: 'A01:2025' };
  const vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/' +
    'SC:N/SI:N/SA:N';

  it('accepts chapter tags, justified CVSS, CRE ids', () => {
    assert.deepEqual(validateStandards({ ...base,
      asvs: [{ version: '5.0', chapter: 'V8', requirement: null },
        { version: '4.0.3', chapter: 'V4', requirement: '4.1.2' }],
      cvss: { version: '4.0', vector, baseScore: 9.3,
        justification: 'unauthenticated remote path traced end to end' },
      opencre: ['123-456'],
    }, 'x', 'CRITICAL'), []);
  });

  it('rejects conformance fields, chapter/requirement mismatch', () => {
    for (const asvs of [
      [{ version: '5.0', chapter: 'V8', requirement: null, level: 2 }],
      [{ version: '5.0', chapter: 'V8', requirement: '4.1.2' }],
      [{ version: '4.0.3', chapter: 'V15', requirement: null }],
      [{ version: '9.9', chapter: 'V1', requirement: null }],
      [],
    ]) {
      assert.ok(validateStandards({ ...base, asvs }, 'x').length > 0,
        JSON.stringify(asvs));
    }
  });

  it('CVSS needs evidence, a base vector, and band consistency', () => {
    const good = { version: '4.0', vector, baseScore: 9.3,
      justification: 'unauthenticated remote path traced end to end' };
    assert.ok(validateStandards({ ...base,
      cvss: { ...good, justification: 'bad' } }, 'x', 'CRITICAL')
      .some((e) => /justification/.test(e)));
    assert.ok(validateStandards({ ...base,
      cvss: { ...good, vector: 'CVSS:3.1/AV:N' } }, 'x', 'CRITICAL')
      .some((e) => /vector/.test(e)));
    assert.ok(validateStandards({ ...base, cvss: good }, 'x', 'LOW')
      .some((e) => /outside the LOW band/.test(e)));
    assert.ok(validateStandards({ ...base,
      cvss: { ...good, baseScore: 9.35 } }, 'x', 'CRITICAL')
      .some((e) => /one decimal/.test(e)));
    assert.ok(validateStandards({ ...base, opencre: ['nope'] }, 'x')
      .length > 0);
  });

  it('tags change the standards signature (reclassification)', () => {
    const tagged = { ...base,
      asvs: [{ version: '5.0', chapter: 'V8', requirement: null }] };
    assert.notEqual(standardsSignature(base),
      standardsSignature(tagged));
  });

  it('SARIF carries ASVS tags; security-severity stays Loupe band', () => {
    const sarif = toSarif({ version: 1, findings: [{
      id: 'F-1', severity: 'CRITICAL', confidence: 'CONFIRMED',
      verdict: 'confirmed', category: 'authz', title: 'x',
      file: 'src/a.js', lineStart: 1, attackPath: 'a', impact: 'i',
      fix: 'f',
      standards: { ...base,
        asvs: [{ version: '5.0', chapter: 'V8', requirement: null }],
        cvss: { version: '4.0', vector, baseScore: 9.3,
          justification: 'unauthenticated remote path traced fully' } },
    }] }, '0.0.0');
    const rule = sarif.runs[0].tool.driver.rules[0];
    assert.ok(rule.properties.tags.includes('owasp-asvs/5-0-v8'));
    // Fixed band map, not the self-assessed 9.3.
    assert.equal(rule.properties['security-severity'], '9.5');
    assert.equal(sarif.runs[0].results[0].properties
      .standards.cvss.baseScore, 9.3);
  });
});
