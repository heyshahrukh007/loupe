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

describe('pr19 security S1 coverage --root', () => {
  const findingsDoc = (reviewedPaths) => JSON.stringify({
    version: 1, findings: [],
    coverage: { units: [{
      id: 'api/x/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: reviewedPaths,
      checks: [{ invariant: 'owner only',
        method: 'source trace', result: 'no_issue_found' }],
    }] },
  });

  it('covered verdict without --root is refused', () => {
    const root = tempDir();
    write(root, 'src/a.js', 'export const a = 1;\n');
    // Fabricated reviewed_paths, bare invocation (the old
    // skill form): used to validate complete, exit 0.
    const fabricated = write(root, 'fabricated.json',
      findingsDoc(['src/ghost.js']));
    for (const command of ['validate', 'summary']) {
      const cli = runCli('coverage.js', [command, fabricated]);
      assert.equal(cli.status, 64,
        command + ': ' + cli.stdout + cli.stderr);
      assert.match(cli.stderr, /--root/);
    }
    // Even real paths need --root to be verified.
    const real = write(root, 'real.json', findingsDoc(['src/a.js']));
    assert.equal(runCli('coverage.js', ['validate', real]).status, 64);
    assert.equal(runCli('coverage.js',
      ['validate', real, '--root', root]).status, 0);
    assert.equal(runCli('coverage.js',
      ['validate', fabricated, '--root', root]).status, 64);
  });

  it('no covered units: bare invocation still reports partial', () => {
    const root = tempDir();
    const file = write(root, 'findings.json', JSON.stringify({
      version: 1, findings: [],
      coverage: { units: [{
        id: 'api/x/a01-2025', surface: 'GET /x',
        trust_boundary: 'tenant', attack_class: 'A01:2025',
        status: 'deferred', reason: 'scanner unavailable in CI',
      }] },
    }));
    assert.equal(runCli('coverage.js', ['validate', file]).status, 10);
  });

  it('skills and docs pass --root to coverage validate', () => {
    for (const rel of ['skills/loupe-audit/SKILL.md',
      'skills/loupe-pr/SKILL.md', 'skills/loupe-review/SKILL.md',
      'docs/standards-coverage.md']) {
      const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
      for (const line of text.split('\n')) {
        if (/coverage\.js (validate|summary)/.test(line) &&
            line.includes('.loupe/findings.json')) {
          assert.match(line, /--root/, rel + ': ' + line);
        }
      }
    }
  });
});

describe('pr19 security S2 pre-check plain multi-file diff', () => {
  const { parseAddedLines, scanDiff } = require('../scripts/pre-check');

  it('added lines attribute to their own file, not the first', () => {
    const diff = [
      '--- a/docs.md',
      '+++ b/docs.md',
      '@@ -1,1 +1,1 @@',
      '-old docs',
      '+new docs',
      '--- a/src/app.js',
      '+++ b/src/app.js',
      '@@ -1,1 +1,1 @@',
      '-const x = 1;',
      '+eval(userInput);',
      '',
    ].join('\n');
    const added = parseAddedLines(diff);
    assert.deepEqual(
      (added.get('src/app.js') || []).map((entry) => entry.text),
      ['eval(userInput);']);
    assert.deepEqual(
      (added.get('docs.md') || []).map((entry) => entry.text),
      ['new docs']);
    const scan = scanDiff(diff);
    assert.ok(scan.findings.some((finding) =>
      finding.file === 'src/app.js'),
      JSON.stringify(scan.findings));
  });

  it('hunk counts end a hunk before the next plain header', () => {
    // Context-heavy first hunk, then a second file whose
    // added line is a live-key shape: attribution decides
    // whether the lead is scanned as code at all.
    const diff = [
      '--- a/README.md',
      '+++ b/README.md',
      '@@ -1,3 +1,3 @@',
      ' context one',
      '-old',
      '+new',
      ' context two',
      '--- a/src/util.js',
      '+++ b/src/util.js',
      '@@ -1,1 +1,2 @@',
      ' const a = 1;',
      '+eval(userInput);',
      '',
    ].join('\n');
    const scan = scanDiff(diff);
    assert.ok(scan.findings.some((finding) =>
      finding.file === 'src/util.js' && finding.line === 2),
      JSON.stringify(scan.findings));
  });

  it('git multi-file diff still attributes correctly (control)', () => {
    const diff = [
      'diff --git a/docs.md b/docs.md',
      '--- a/docs.md',
      '+++ b/docs.md',
      '@@ -1,1 +1,1 @@',
      '-old docs',
      '+new docs',
      'diff --git a/src/app.js b/src/app.js',
      '--- a/src/app.js',
      '+++ b/src/app.js',
      '@@ -1,1 +1,1 @@',
      '-const x = 1;',
      '+eval(userInput);',
      '',
    ].join('\n');
    const scan = scanDiff(diff);
    assert.ok(scan.findings.some((finding) =>
      finding.file === 'src/app.js'),
      JSON.stringify(scan.findings));
  });
});

describe('pr19 security S3 boundaries tsconfig extends guards', () => {
  const { checkBoundaries } = require('../scripts/boundaries');
  const NOW = new Date('2026-12-30T00:00:00Z');
  const RULES = { version: 1, rules: [{
    id: 'domain-no-infra', from: 'src/domain/**',
    to: 'src/infrastructure/**',
  }] };
  const ALIAS_CONFIG = JSON.stringify({ compilerOptions: {
    baseUrl: '.', paths: { '@infra/*': ['src/infrastructure/*'] },
  } });
  function aliasRepo(extendsPath) {
    const root = tempDir();
    write(root, 'tsconfig.json',
      JSON.stringify({ extends: extendsPath }));
    write(root, 'src/domain/order.js',
      "import { db } from '@infra/db.js';\nexport const o = db;\n");
    write(root, 'src/infrastructure/db.js', 'export const db = 1;\n');
    return root;
  }
  const gapText = (report) =>
    report.gaps.map((gap) => gap.scope + ' ' + gap.reason).join('\n');

  it('normal extends parent still resolves aliases (control)', () => {
    const root = aliasRepo('./base.json');
    write(root, 'base.json', ALIAS_CONFIG);
    const report = checkBoundaries(root, { config: RULES, now: NOW });
    assert.equal(report.summary.boundaryViolations, 1,
      gapText(report));
  });

  it('symlinked extends parent is not read', () => {
    const root = aliasRepo('./base.json');
    const outside = tempDir();
    write(outside, 'base.json', ALIAS_CONFIG);
    fs.symlinkSync(path.join(outside, 'base.json'),
      path.join(root, 'base.json'));
    const report = checkBoundaries(root, { config: RULES, now: NOW });
    assert.equal(report.summary.boundaryViolations, 0);
    assert.match(gapText(report), /base\.json/);
    assert.match(gapText(report), /symlink|not read|unresolved/);
    assert.equal(report.exitCode, 10);
  });

  it('extends through a symlinked directory cannot escape root', () => {
    const root = aliasRepo('./link/base.json');
    const outside = tempDir();
    // baseUrl '..' from link/ names the repo root, so a
    // followed symlink would resolve the alias and cross.
    write(outside, 'base.json', JSON.stringify({
      compilerOptions: {
        baseUrl: '..',
        paths: { '@infra/*': ['src/infrastructure/*'] },
      },
    }));
    fs.symlinkSync(outside, path.join(root, 'link'), 'dir');
    const report = checkBoundaries(root, { config: RULES, now: NOW });
    assert.equal(report.summary.boundaryViolations, 0);
    assert.match(gapText(report), /escapes|symlink|not read/);
    assert.equal(report.exitCode, 10);
  });

  it('oversized and secret-named extends parents are not read', () => {
    const big = aliasRepo('./base.json');
    write(big, 'base.json', JSON.stringify({
      compilerOptions: {
        baseUrl: '.',
        paths: { '@infra/*': ['src/infrastructure/*'] },
      },
      padding: 'x'.repeat(1024 * 1024),
    }));
    const bigReport = checkBoundaries(big,
      { config: RULES, now: NOW });
    assert.equal(bigReport.summary.boundaryViolations, 0);
    assert.match(gapText(bigReport), /size|exceeds|not read/);

    const secret = aliasRepo('./credentials/base.json');
    write(secret, 'credentials/base.json', ALIAS_CONFIG);
    const secretReport = checkBoundaries(secret,
      { config: RULES, now: NOW });
    assert.equal(secretReport.summary.boundaryViolations, 0);
    assert.match(gapText(secretReport), /secret|not read/);
  });

  it('package.json main cycle is unresolved, never a crash', () => {
    const root = tempDir();
    write(root, 'src/app.js',
      "import { lib } from './lib';\nexport const a = lib;\n");
    write(root, 'src/lib/package.json',
      JSON.stringify({ main: '.' }));
    const report = checkBoundaries(root,
      { config: { version: 1 }, now: NOW });
    assert.equal(report.exitCode, 10, gapText(report));
    assert.match(gapText(report), /cycle/);
  });

  it('oversized probe package.json is not read', () => {
    const root = tempDir();
    write(root, 'src/app.js',
      "import { lib } from './lib';\nexport const a = lib;\n");
    write(root, 'src/lib/entry.js', 'export const lib = 1;\n');
    write(root, 'src/lib/package.json', JSON.stringify({
      main: 'entry.js', padding: 'x'.repeat(1024 * 1024),
    }));
    const report = checkBoundaries(root,
      { config: { version: 1 }, now: NOW });
    assert.equal(report.edges, 0, gapText(report));
    assert.match(gapText(report), /package\.json|unresolved/);
    // Control: a normal manifest resolves.
    write(root, 'src/lib/package.json',
      JSON.stringify({ main: 'entry.js' }));
    const ok = checkBoundaries(root,
      { config: { version: 1 }, now: NOW });
    assert.equal(ok.edges, 1, gapText(ok));
  });
});

describe('pr19 security S4 supply-chain redactUrl', () => {
  const { redactUrl } = require('../scripts/supply-chain');
  const SECRET = 'secret' + 'value123';

  it('matrix params, bare token segments, @ passwords redact', () => {
    for (const url of [
      'https://example.com/pkg.tgz;token=' + SECRET,
      'https://example.com/pkg;jsessionid=' + SECRET + '/file.tgz',
      'https://example.com/token/' + SECRET + '/pkg.tgz',
      'https://example.com/' + SECRET + '/pkg.tgz',
      'https://example.com/pkg.tgz?token=' + SECRET,
      'https://user:p@' + SECRET + '@example.com/pkg.tgz',
      'git+https://user:p@ss@github.com/org/repo.git',
      'https://' + SECRET + '@example.com/pkg.tgz',
    ]) {
      const out = redactUrl(url);
      assert.ok(!out.includes(SECRET) && !out.includes('p@ss'),
        url + ' => ' + out);
    }
  });

  it('benign registry URLs stay readable (controls)', () => {
    for (const url of [
      'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
      'https://example.com/releases/v1.2.3/pkg.tgz',
      'https://example.com/path;version=1.0/pkg.tgz',
      'git+https://github.com/org/repo.git',
    ]) {
      const out = redactUrl(url);
      assert.ok(out.includes('example.com') ||
        out.includes('registry.npmjs.org') ||
        out.includes('github.com'), url + ' => ' + out);
    }
    assert.equal(
      redactUrl('https://registry.npmjs.org/express/-/express-4.18.2.tgz'),
      'https://registry.npmjs.org/express/-/express-4.18.2.tgz');
  });
});
