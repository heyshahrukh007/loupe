'use strict';
// PR #19 round-1 regression pins. Each test names the
// finding it closes and fails on the pre-fix code.
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const tempDirs = [];
function tempDir(prefix = 'loupe-pr19-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, body) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, body);
  return file;
}
function runCli(script, args, options = {}) {
  return spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', ...options });
}
after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('pr19 quality M1/S1 system-design report', () => {
  const { validateReport } = require(
    '../scripts/validate-system-design-report');
  const emptyReport = (mode, depth) => ({
    schemaVersion: 1, mode, depth, scope: 'orders',
    inspectedFiles: [], uninspectedFiles: [], findings: [],
    unknowns: [], diagrams: [],
  });

  it('zero inspected files never passes outside greenfield', () => {
    const root = tempDir();
    write(root, 'src/app.js', 'export const app = 1;\n');
    for (const mode of ['existing', 'proposed', 'compare']) {
      for (const depth of ['focused', 'standard', 'deep']) {
        const errors = validateReport(emptyReport(mode, depth),
          { repoRoot: root });
        assert.ok(errors.some((error) =>
          /zero inspected|at least one inspected/i.test(error)),
          mode + '/' + depth + ': ' + errors.join('; '));
      }
    }
    // CLI surface: exit 1 (validation failed), named gap.
    const report = write(root, 'report.json',
      JSON.stringify(emptyReport('existing', 'deep')));
    const cli = runCli('validate-system-design-report.js',
      ['--repo', root, '--report', report]);
    assert.equal(cli.status, 1, cli.stdout + cli.stderr);
    assert.match(cli.stderr, /zero inspected|at least one inspected/i);
  });

  it('one inspected file still passes (control)', () => {
    const root = tempDir();
    write(root, 'src/app.js', 'export const app = 1;\n');
    const report = emptyReport('existing', 'deep');
    report.inspectedFiles = ['src/app.js'];
    assert.deepEqual(validateReport(report, { repoRoot: root }), []);
  });

  it('design object is rejected outside greenfield', () => {
    const root = tempDir();
    write(root, 'src/app.js', 'export const app = 1;\n');
    for (const mode of ['existing', 'proposed', 'compare']) {
      const report = emptyReport(mode, 'standard');
      report.inspectedFiles = ['src/app.js'];
      report.design = { anything: 'unvalidated' };
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(errors.some((error) =>
        /design.*only.*greenfield|design.*greenfield.*only/i
          .test(error)), mode + ': ' + errors.join('; '));
    }
  });

  it('unknown fields inside greenfield design are rejected', () => {
    const root = tempDir();
    write(root, 'requirements/BRIEF.md',
      '# Product brief\nThe system manages projects for teams.\n');
    write(root, 'requirements/CONSTRAINTS.md',
      '# Constraints\nSingle region deployment.\n');
    const report = {
      schemaVersion: 1, mode: 'greenfield', depth: 'standard',
      scope: 'project workspace',
      inspectedFiles: ['requirements/BRIEF.md',
        'requirements/CONSTRAINTS.md'],
      uninspectedFiles: [], findings: [], unknowns: [],
      diagrams: [],
      design: {
        readiness: 'ready-with-open-decisions',
        readinessRationale: 'One decision remains proposed.',
        recommendedArchitecture: {
          chosenOptionId: 'OPT-1',
          summary: 'A web client uses an application API.',
          components: [{ id: 'CMP-API', name: 'API',
            responsibility: 'Serve project workflows.' }],
          relationships: [],
          relationshipsRationale: 'Single component.',
          dataOwnership: [{ id: 'DATA-1',
            ownerComponentId: 'CMP-API', data: 'Projects.' }],
        },
        requirements: [{
          id: 'FR-001', statement: 'Members create projects.',
          priority: 'must', status: 'addressed',
          coverage: 'API component covers project creation.',
          coveredBy: ['CMP-API'],
          validation: 'Contract tests cover creation.',
          source: { kind: 'file', path: 'requirements/BRIEF.md',
            heading: 'Product brief' },
        }],
        options: [
          { id: 'OPT-1', name: 'Modular monolith',
            summary: 'One deployable.', tradeoffs: 'Simpler ops.' },
          { id: 'OPT-2', name: 'Services',
            summary: 'Many deployables.', tradeoffs: 'More ops.' },
        ],
        decisions: [{
          id: 'ADR-001', title: 'Start modular',
          choice: 'One deployable.', rationale: 'No scale need yet.',
          alternativesConsidered: ['Services'],
          requirementIds: ['FR-001'], status: 'proposed',
        }],
        assumptions: [], openQuestions: [],
        validationPlan: [{
          id: 'VAL-001', area: 'authorization',
          method: 'Test cross-organization access.',
          successCriteria: 'Access is rejected.',
          requirementIds: ['FR-001'],
        }],
        implementationSlices: [{
          id: 'SLICE-001', name: 'Foundation',
          outcome: 'Members create projects.',
          acceptanceCriteria: ['Project is organization-scoped.'],
          requirementIds: ['FR-001'], dependsOn: [],
        }],
      },
    };
    assert.deepEqual(validateReport(report, { repoRoot: root }), [],
      'valid greenfield control');
    const mutations = [
      (r) => { r.design.bogusField = 1; },
      (r) => { r.design.recommendedArchitecture.bogusField = 1; },
      (r) => {
        r.design.recommendedArchitecture.components[0]
          .bogusField = 1;
      },
      (r) => { r.design.requirements[0].bogusField = 1; },
      (r) => { r.design.requirements[0].source.bogusField = 1; },
      (r) => { r.design.options[0].bogusField = 1; },
      (r) => { r.design.decisions[0].bogusField = 1; },
      (r) => { r.design.validationPlan[0].bogusField = 1; },
      (r) => { r.design.implementationSlices[0].bogusField = 1; },
      (r) => {
        r.design.assumptions.push({
          id: 'ASM-1', statement: 's', impact: 'i',
          validation: 'v', owner: 'Alice Chen',
          duePoint: 'before launch', bogusField: 1,
        });
      },
      (r) => {
        r.design.openQuestions.push({
          id: 'Q-1', question: 'q', whyItMatters: 'w',
          blocking: false, owner: 'Alice Chen',
          duePoint: 'before launch', bogusField: 1,
        });
      },
    ];
    for (const mutate of mutations) {
      const copy = JSON.parse(JSON.stringify(report));
      mutate(copy);
      const errors = validateReport(copy, { repoRoot: root });
      assert.ok(errors.some((error) =>
        /unknown field/.test(error)), errors.join('; '));
    }
  });
});

describe('pr19 security M1 scanner-leads descriptor stash', () => {
  const { sanitizeText } = require('../scripts/scanner-leads');
  const SECRET = 'secret' + 'value123';
  const HEX = 'dead' + 'beef123456';

  it('URL-embedded secrets in descriptor values redact', () => {
    for (const text of [
      'passwordResetUrl=https://example.com/reset?token=' + HEX,
      'loginUrl=https://example.com/login?code=' + SECRET,
      '"loginUrl": "https://example.com/login?code=' + SECRET + '"',
      'loginUrl: https://example.com/login?code=' + SECRET,
      '<loginUrl>https://example.com/login?code=' + SECRET +
        '</loginUrl>',
      'loginUrl=https://user:' + SECRET + '@example.com/login',
      'loginUrl=https://example.com/login#access_token=' + SECRET,
      'callbackUrl=https://example.com/cb?state=' + SECRET,
      'cookieDomain=example.com?token=' + HEX,
      'tokenIssuer=https://auth.example.com?token=' + HEX,
      'passwordResetUrl=https://example.com/reset;token=' + HEX,
    ]) {
      const out = sanitizeText(text);
      assert.ok(!out.includes(SECRET) && !out.includes(HEX),
        text + ' => ' + out);
    }
  });

  it('publicKey blob shapes redact in every shape', () => {
    for (const text of [
      'publicKey=' + SECRET,
      'publicKey=EXAMPLEVALUE123',
      '"publicKey": "' + SECRET + '"',
      'publicKey: ' + SECRET,
      '<publicKey>' + SECRET + '</publicKey>',
      'public_key=' + SECRET,
    ]) {
      const out = sanitizeText(text);
      assert.ok(!out.includes(SECRET) &&
        !out.includes('EXAMPLEVALUE123'), text + ' => ' + out);
    }
  });

  it('legitimate descriptors stay readable (controls)', () => {
    for (const text of [
      'passwordResetUrl=https://example.com/reset',
      'loginUrl=https://example.com/login',
      'callbackUrl=https://example.com/callback',
      'cookieDomain=example.com',
      'tokenIssuer=auth.example.com',
      'passwordPolicy=strong',
      'publicKey=ssh-rsa',
      '<publicKey>alice</publicKey>',
      'keyId=key-1',
    ]) {
      assert.equal(sanitizeText(text), text, text);
    }
  });
});
