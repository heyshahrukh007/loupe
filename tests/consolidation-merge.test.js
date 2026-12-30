const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { validateReport } = require('../scripts/validate-system-design-report');

function fixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-consolidation-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'src/app.js'), 'module.exports = {};\n');
  fs.writeFileSync(path.join(root, '.env'), 'SECRET=1\n');
  return root;
}

function baseReport() {
  return {
    schemaVersion: 1, mode: 'existing', depth: 'focused', scope: 'app',
    inspectedFiles: ['src/app.js'], uninspectedFiles: [],
    findings: [{
      id: 'SD-001', category: 'reliability', title: 'Example finding',
      severity: 'medium', confidence: 'high', classification: 'verified',
      sources: [{ path: 'src/app.js', line: 1 }],
      observation: 'The app module exists.', impact: 'None observed.',
      qualityAttribute: 'reliability', recommendation: 'Keep it covered.',
      tradeoffs: 'Small overhead.', validation: 'Run the test.',
      status: 'open',
    }],
    unknowns: [], diagrams: [],
  };
}

describe('consolidation merge regressions', () => {
  it('never reads a credential-like source to check its line count', () => {
    const root = fixture();
    try {
      const report = baseReport();
      report.findings[0].sources = [{ path: '.env', line: 999 }];
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(errors.some((e) => /credential/i.test(e)), errors.join('; '));
      assert.ok(!errors.some((e) => /line exceeds/.test(e)),
        'credential file must not be read: ' + errors.join('; '));
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('allows blocking unknowns and accepted-finding owner/rationale fields', () => {
    const root = fixture();
    try {
      const report = baseReport();
      report.unknowns = [{ topic: 'prod', reason: 'Unknown.', blocking: true }];
      report.findings[0].status = 'accepted';
      report.findings[0].owner = 'Shahrukh Mansuri';
      report.findings[0].acceptanceRationale = 'Accepted for now.';
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(!errors.some((e) => /unknown field/.test(e)), errors.join('; '));
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });
});
