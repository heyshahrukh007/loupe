const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { validateReport, countPhysicalLines } = require('../scripts/validate-system-design-report');

function fixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-host-report-'));
  for (const [rel, content] of [
    ['src/routes/orders.js', 'function getOrders() {\n  return [];\n}\n'],
    ['src/services/orders.js', 'module.exports = {};\n'],
    ['src/db/orders.js', 'module.exports = {};\n'],
    ['src/routes/reports.js', 'module.exports = {};\n'],
  ]) {
    const file = path.join(root, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
  }
  return root;
}

function validReport() {
  return {
    schemaVersion: 1,
    mode: 'existing',
    depth: 'focused',
    scope: 'orders',
    inspectedFiles: ['src/routes/orders.js', 'src/services/orders.js'],
    uninspectedFiles: ['src/routes/reports.js'],
    findings: [{
      id: 'SD-001',
      category: 'reliability',
      title: 'Example evidence-backed finding',
      severity: 'medium',
      confidence: 'high',
      classification: 'verified',
      sources: [{ path: 'src/routes/orders.js', line: 1 }],
      observation: 'The route calls the orders service.',
      impact: 'The request depends on the service result.',
      qualityAttribute: 'reliability',
      recommendation: 'Keep the request boundary covered by a regression test.',
      tradeoffs: 'The test adds small maintenance overhead.',
      validation: 'Run the route test with a service failure.',
      status: 'open',
    }],
    unknowns: [{ topic: 'production', reason: 'No production deployment config is present.' }],
    diagrams: [],
  };
}

describe('live-host System Design report contract', () => {
  it('counts physical lines without treating a trailing newline as an extra citation line', () => {
    assert.equal(countPhysicalLines('content'), 1);
    assert.equal(countPhysicalLines('content\\n'), 1);
    assert.equal(countPhysicalLines('first\\nsecond\\n'), 2);
    assert.equal(countPhysicalLines('first\\r\\nsecond\\r\\n'), 2);
    assert.equal(countPhysicalLines(''), 0);
  });

  it('rejects a citation on the phantom line after a trailing newline', () => {
    const root = fixture();
    try {
      fs.writeFileSync(path.join(root, 'src/routes/orders.js'), 'module.exports = {};\\n');
      const report = validReport();
      report.findings[0].sources = [{ path: 'src/routes/orders.js', line: 2 }];
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(errors.some((item) => /line exceeds file length/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('accepts a focused evidence manifest and validates required/excluded scope', () => {
    const root = fixture();
    try {
      assert.deepEqual(validateReport(validReport(), {
        repoRoot: root,
        mode: 'existing',
        depth: 'focused',
        mustInspect: ['src/routes/orders.js', 'src/services/orders.js'],
        mustNotInspect: ['src/routes/reports.js'],
      }), []);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects a verified citation outside inspected scope and fabricated line numbers', () => {
    const root = fixture();
    try {
      const report = validReport();
      report.findings[0].sources = [{ path: 'src/routes/reports.js', line: 200 }];
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(errors.some((item) => /not in inspectedFiles/.test(item)));
      assert.ok(errors.some((item) => /exceeds file length/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects repository traversal, overlap, and mode/depth mismatches', () => {
    const root = fixture();
    try {
      const report = validReport();
      report.inspectedFiles.push('../outside.js');
      report.uninspectedFiles.push('src/routes/orders.js');
      const errors = validateReport(report, { repoRoot: root, mode: 'compare', depth: 'deep' });
      assert.ok(errors.some((item) => /escapes the repository/.test(item)));
      assert.ok(errors.some((item) => /both inspected and uninspected/.test(item)));
      assert.ok(errors.some((item) => /does not match expected mode/.test(item)));
      assert.ok(errors.some((item) => /does not match expected depth/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects missing required files and inspected files under a forbidden directory', () => {
    const root = fixture();
    try {
      const report = validReport();
      const errors = validateReport(report, {
        repoRoot: root,
        mustInspect: ['src/db/orders.js'],
        mustNotInspect: ['src/routes'],
      });
      assert.ok(errors.some((item) => /required path was not inspected/.test(item)));
      assert.ok(errors.some((item) => /out-of-scope path was inspected/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects a symlink alias that resolves into a forbidden directory', () => {
    const root = fixture();
    try {
      fs.symlinkSync(path.join(root, 'src', 'routes'), path.join(root, 'src', 'route-alias'), 'dir');
      const report = validReport();
      report.inspectedFiles = ['src/route-alias/orders.js'];
      report.uninspectedFiles = ['src/routes/reports.js'];
      report.findings[0].sources = [{ path: 'src/route-alias/orders.js', line: 1 }];
      const errors = validateReport(report, { repoRoot: root, mustNotInspect: ['src/routes'] });
      assert.ok(errors.some((item) => /out-of-scope path was inspected/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('requires supporting observations and explicit assumed/unknown explanations', () => {
    const root = fixture();
    try {
      const report = validReport();
      const finding = report.findings[0];
      finding.classification = 'inferred';
      finding.supportingObservations = [];
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(errors.some((item) => /needs supportingObservations/.test(item)));

      finding.classification = 'assumed';
      delete finding.supportingObservations;
      assert.ok(validateReport(report, { repoRoot: root }).some((item) => /needs a disclosed assumption/.test(item)));

      finding.classification = 'unknown';
      delete finding.assumption;
      assert.ok(validateReport(report, { repoRoot: root }).some((item) => /needs unknownReason/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('requires diagrams to contain Mermaid source and unknowns to explain their reason', () => {
    const root = fixture();
    try {
      const report = validReport();
      report.unknowns = [{ topic: 'deployment' }];
      report.diagrams = [{ type: 'component', mermaid: ' ' }];
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(errors.some((item) => /unknowns\[0\] must include a reason/.test(item)));
      assert.ok(errors.some((item) => /diagrams\[0\] must include type and Mermaid source/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
