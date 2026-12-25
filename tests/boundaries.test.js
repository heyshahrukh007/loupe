'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  checkBoundaries, validateConfig, parseSpecifiers, matchPattern,
  generateDependencyCruiser,
} = require('../scripts/boundaries');
const { validateFindings } = require('../scripts/findings');
const { toSarif } = require('../scripts/findings-to-sarif');

const tempDirs = [];
function tempRepo(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-boundaries-'));
  tempDirs.push(root);
  for (const [relative, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, relative)), { recursive: true });
    fs.writeFileSync(path.join(root, relative), body);
  }
  return root;
}
after(() => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
});
function runCli(argv) {
  return spawnSync(process.execPath,
    [path.join(__dirname, '..', 'scripts', 'boundaries.js'), ...argv],
    { encoding: 'utf8' });
}
const NOW = new Date('2026-12-24T00:00:00Z');

describe('boundaries: specifier parsing', () => {
  it('parses import, export-from, require, and literal dynamic import', () => {
    const { specifiers, dynamic } = parseSpecifiers([
      "import { a } from './a.js';",
      "import './side-effect.js';",
      "export { b } from './b.js';",
      "const c = require('./c.js');",
      "const load = () => import('./d.js');",
      "import type { T } from './types.js';",
      "const name = 'x';",
      'const lazy = () => import(name);',
      "const tpl = () => import(`./e-${name}.js`);",
      "// import { ghost } from './ghost.js';",
      'const text = "require(\'./also-ghost.js\')";',
      '',
    ].join('\n'));
    assert.deepEqual(specifiers.map((s) => s.specifier),
      ['./a.js', './side-effect.js', './b.js', './c.js', './d.js', './types.js']);
    assert.equal(specifiers.find((s) => s.specifier === './types.js').typeOnly, true);
    assert.equal(specifiers.find((s) => s.specifier === './d.js').kind,
      'dynamic-import');
    assert.equal(dynamic.length, 2);
  });

  it('matches glob patterns with segment, prefix, and peer captures', () => {
    assert.ok(matchPattern('src/domain/**', 'src/domain/order.js'));
    assert.ok(matchPattern('src/domain', 'src/domain/order.js'));
    assert.ok(matchPattern('domain', 'src/domain/order.js'));
    assert.equal(matchPattern('src/domain/**', 'src/domainx/order.js'), null);
    assert.equal(matchPattern('games/*/**', 'games/blocks/deep/main.js')[0],
      'blocks');
    assert.ok(matchPattern('src/**/*.{ts,tsx}', 'src/app/main.tsx'));
  });
});

describe('boundaries: cycles and rules', () => {
  it('detects an import cycle as a confirmed design finding', () => {
    const root = tempRepo({
      'src/a.js': "import { b } from './b.js';\nexport const a = b;\n",
      'src/b.js': "import { a } from './a.js';\nexport const b = a;\n",
      'src/c.js': "import { a } from './a.js';\nexport const c = a;\n",
    });
    const report = checkBoundaries(root, { config: { version: 1 }, now: NOW });
    assert.equal(report.exitCode, 1);
    assert.equal(report.summary.cycleFindings, 1);
    const finding = report.findings[0];
    assert.equal(finding.kind, 'design');
    assert.equal(finding.ruleId, 'import-cycle');
    assert.equal(finding.verdict, 'confirmed');
    assert.equal(finding.confidence, 'CONFIRMED');
    assert.equal(finding.severity, 'major');
    assert.match(finding.title, /src\/a\.js -> src\/b\.js -> src\/a\.js/);
    assert.deepEqual(validateFindings(
      { version: 1, findings: report.findings, gaps: report.gaps }), []);
  });

  it('does not call a type-only cycle an import cycle', () => {
    const root = tempRepo({
      'src/a.ts': "import type { B } from './b.ts';\nexport interface A { b?: B }\n",
      'src/b.ts': "import type { A } from './a.ts';\nexport interface B { a?: A }\n",
    });
    const report = checkBoundaries(root, { config: { version: 1 }, now: NOW });
    assert.equal(report.summary.cycles, 0);
    assert.equal(report.exitCode, 0);
  });

  it('flags a declared boundary violation with location', () => {
    const root = tempRepo({
      'src/domain/order.js':
        "import { db } from '../infrastructure/db.js';\nexport const o = db;\n",
      'src/infrastructure/db.js': 'export const db = {};\n',
      'src/domain/pricing.js': 'export const price = 1;\n',
    });
    const report = checkBoundaries(root, {
      config: {
        version: 1,
        rules: [{
          id: 'domain-no-infra', from: 'src/domain/**',
          to: 'src/infrastructure/**',
        }],
      },
      now: NOW,
    });
    assert.equal(report.exitCode, 1);
    assert.equal(report.summary.boundaryViolations, 1);
    const finding = report.findings[0];
    assert.equal(finding.ruleId, 'boundary-domain-no-infra');
    assert.deepEqual(finding.location,
      { file: 'src/domain/order.js', lineStart: 1 });
    assert.match(finding.invariant, /must not depend on/);
  });

  it('enforces peer isolation between sibling modules', () => {
    const root = tempRepo({
      'games/blocks/main.js':
        "import { rail } from '../lanternrail/main.js';\n" +
        "import { own } from './engine.js';\nexport const b = rail + own;\n",
      'games/blocks/engine.js': 'export const own = 1;\n',
      'games/lanternrail/main.js': 'export const rail = 1;\n',
    });
    const report = checkBoundaries(root, {
      config: {
        version: 1,
        rules: [{
          id: 'games-peer-isolation', from: 'games/*/**',
          to: 'games/*/**', peer: true,
        }],
      },
      now: NOW,
    });
    assert.equal(report.summary.boundaryViolations, 1);
    assert.match(report.findings[0].title, /lanternrail/);
  });

  it('allowlist suppresses only while unexpired, with reason recorded', () => {
    const root = tempRepo({
      'src/domain/order.js':
        "import { db } from '../infrastructure/db.js';\nexport const o = db;\n",
      'src/infrastructure/db.js': 'export const db = {};\n',
    });
    const base = {
      version: 1,
      rules: [{
        id: 'domain-no-infra', from: 'src/domain/**',
        to: 'src/infrastructure/**',
      }],
    };
    const entry = {
      rule: 'domain-no-infra', from: 'src/domain/order.js',
      to: 'src/infrastructure/db.js', reason: 'migration in flight',
    };
    const allowed = checkBoundaries(root, {
      config: { ...base, allowlist: [{ ...entry, expires: '2027-01-01' }] },
      now: NOW,
    });
    assert.equal(allowed.exitCode, 0);
    assert.equal(allowed.allowed.length, 1);
    assert.equal(allowed.allowed[0].reason, 'migration in flight');
    const expired = checkBoundaries(root, {
      config: { ...base, allowlist: [{ ...entry, expires: '2026-01-01' }] },
      now: NOW,
    });
    assert.equal(expired.exitCode, 1);
    assert.equal(expired.summary.boundaryViolations, 1);
    assert.equal(expired.expiredAllowlist.length, 1);
    assert.equal(expired.expiredAllowlist[0].matched, true);
  });

  it('rejects allowlist entries without reason or expiry', () => {
    const errors = validateConfig({
      version: 1,
      allowlist: [{ rule: 'x-rule', from: 'a/**', to: 'b/**' }],
    });
    assert.ok(errors.some((e) => e.includes('reason is required')));
    assert.ok(errors.some((e) => e.includes('expires must be')));
  });
});

describe('boundaries: resolution and coverage honesty', () => {
  it('resolves tsconfig paths and baseUrl aliases', () => {
    const root = tempRepo({
      'tsconfig.json': JSON.stringify({
        compilerOptions: {
          baseUrl: '.',
          paths: { '@domain/*': ['src/domain/*'] },
        },
      }),
      'src/app/main.ts':
        "import { order } from '@domain/order';\n" +
        "import { db } from 'src/infrastructure/db';\n" +
        'export const main = order + db;\n',
      'src/domain/order.ts': 'export const order = 1;\n',
      'src/infrastructure/db.ts': 'export const db = 2;\n',
    });
    const report = checkBoundaries(root, {
      config: {
        version: 1,
        rules: [{
          id: 'app-no-infra', from: 'src/app/**',
          to: 'src/infrastructure/**',
        }],
      },
      now: NOW,
    });
    assert.equal(report.edges, 2);
    assert.equal(report.summary.boundaryViolations, 1);
    assert.equal(report.gaps.length, 0);
  });

  it('names non-literal dynamic imports and unresolved specifiers as gaps', () => {
    const root = tempRepo({
      'src/app.js':
        'const name = process.argv[2];\n' +
        'export const load = () => import(name);\n' +
        "import { missing } from './missing.js';\n" +
        'export const x = missing;\n',
    });
    const report = checkBoundaries(root, { config: { version: 1 }, now: NOW });
    assert.equal(report.exitCode, 10);
    assert.ok(report.gaps.some((g) => g.reason.includes('non-literal')));
    assert.ok(report.gaps.some((g) => g.reason.includes('unresolved')));
    assert.equal(report.findings.length, 0);
  });

  it('zero inspected files is incomplete, never clean', () => {
    const root = tempRepo({ 'README.md': '# nothing\n' });
    const report = checkBoundaries(root, { config: { version: 1 }, now: NOW });
    assert.equal(report.filesInspected, 0);
    assert.equal(report.exitCode, 10);
    assert.ok(report.gaps.some((g) => g.reason.includes('zero source files')));
  });

  it('does not follow symlinks or read secret-named files', () => {
    const root = tempRepo({
      'src/app.js': "import { b } from './b.js';\nexport const a = b;\n",
      'src/b.js': 'export const b = 1;\n',
      'src/.env.local.js':
        "import { a } from './app.js';\nexport const secret = a;\n",
    });
    const outside = tempRepo({
      'evil.js': "import { a } from '../src/app.js';\nexport const e = a;\n",
    });
    fs.symlinkSync(outside, path.join(root, 'linked'), 'dir');
    const report = checkBoundaries(root, { config: { version: 1 }, now: NOW });
    assert.equal(report.summary.cycles, 0);
    assert.ok(report.gaps.some((g) => g.scope === 'linked'));
    assert.equal(report.filesInspected, 2);
  });

  it('external packages are counted, not gaps', () => {
    const root = tempRepo({
      'src/app.js':
        "import express from 'express';\n" +
        "import { readFile } from 'node:fs';\n" +
        'export const app = express;\n',
    });
    const report = checkBoundaries(root, { config: { version: 1 }, now: NOW });
    assert.equal(report.exitCode, 0);
    assert.deepEqual(report.externalDependencies, ['express', 'node:fs']);
  });
});

describe('boundaries: coupling metrics', () => {
  it('reports Ca/Ce/instability and zone-of-pain guidance without gating', () => {
    const files = {
      'core/engine.js': 'export const engine = 1;\n',
    };
    for (const name of ['alpha', 'beta', 'gamma', 'delta']) {
      files[name + '/main.js'] =
        "import { engine } from '../core/engine.js';\n" +
        'export const main = engine;\n';
    }
    const root = tempRepo(files);
    const report = checkBoundaries(root, { config: { version: 1 }, now: NOW });
    const core = report.metrics.modules.find((m) => m.module === 'core');
    assert.equal(core.ca, 4);
    assert.equal(core.ce, 0);
    assert.equal(core.instability, 0);
    assert.equal(core.zoneOfPain, true);
    const alpha = report.metrics.modules.find((m) => m.module === 'alpha');
    assert.equal(alpha.instability, 1);
    const zone = report.findings.find(
      (f) => f.ruleId === 'coupling-zone-of-pain');
    assert.ok(zone);
    assert.equal(zone.severity, 'minor');
    assert.equal(zone.status, 'needs-evidence');
    assert.equal(report.exitCode, 0);
  });
});

describe('boundaries: SARIF and dependency-cruiser export', () => {
  it('exports confirmed findings through the Loupe Design SARIF run', () => {
    const root = tempRepo({
      'src/domain/order.js':
        "import { db } from '../infrastructure/db.js';\nexport const o = db;\n",
      'src/infrastructure/db.js': 'export const db = {};\n',
    });
    const report = checkBoundaries(root, {
      config: {
        version: 1,
        rules: [{
          id: 'domain-no-infra', from: 'src/domain/**',
          to: 'src/infrastructure/**',
        }],
      },
      now: NOW,
    });
    const sarif = toSarif(
      { version: 1, findings: report.findings, gaps: report.gaps }, '0.0.0');
    const designRun = sarif.runs.find(
      (run) => run.tool.driver.name === 'Loupe Design');
    assert.ok(designRun);
    assert.equal(designRun.results.length, 1);
    assert.equal(designRun.results[0].level, 'warning');
    assert.equal(
      designRun.results[0].locations[0].physicalLocation
        .artifactLocation.uri,
      'src/domain/order.js');
    assert.equal(
      designRun.tool.driver.rules[0].properties['security-severity'],
      undefined);
  });

  it('generates a dependency-cruiser config without translating peer rules', () => {
    const text = generateDependencyCruiser({
      version: 1,
      rules: [
        { id: 'domain-no-infra', from: 'src/domain/**', to: 'src/infrastructure/**' },
        { id: 'games-peer-isolation', from: 'games/*/**', to: 'games/*/**', peer: true },
      ],
    });
    assert.match(text, /no-circular/);
    assert.match(text, /domain-no-infra/);
    assert.match(text, /Peer-isolation rules are not translated/);
    assert.match(text, /does not bundle or require it/);
  });
});

describe('boundaries: CLI and Loupe self-check', () => {
  it('CLI exits 0/1/10/64 per contract', () => {
    const clean = tempRepo({ 'src/a.js': 'export const a = 1;\n' });
    assert.equal(runCli(['--root', clean]).status, 0);
    const cyclic = tempRepo({
      'src/a.js': "import { b } from './b.js';\nexport const a = b;\n",
      'src/b.js': "import { a } from './a.js';\nexport const b = a;\n",
    });
    assert.equal(runCli(['--root', cyclic]).status, 1);
    const empty = tempRepo({ 'README.md': '# x\n' });
    assert.equal(runCli(['--root', empty]).status, 10);
    assert.equal(runCli(['--bogus']).status, 64);
    assert.equal(runCli(['--root', clean, '--config', 'nope.json']).status, 64);
    assert.equal(runCli(['--self-test']).status, 0);
  });

  it('CLI writes findings and SARIF outputs', () => {
    const root = tempRepo({
      '.loupe/boundaries.json': JSON.stringify({
        version: 1,
        rules: [{
          id: 'domain-no-infra', from: 'src/domain/**',
          to: 'src/infrastructure/**',
        }],
      }),
      'src/domain/order.js':
        "import { db } from '../infrastructure/db.js';\nexport const o = db;\n",
      'src/infrastructure/db.js': 'export const db = {};\n',
    });
    const findingsOut = path.join(root, 'out-findings.json');
    const sarifOut = path.join(root, 'out.sarif');
    const result = runCli(['--root', root,
      '--findings-out', findingsOut, '--sarif-out', sarifOut]);
    assert.equal(result.status, 1);
    const findings = JSON.parse(fs.readFileSync(findingsOut, 'utf8'));
    assert.deepEqual(validateFindings(findings), []);
    assert.equal(findings.findings[0].kind, 'design');
    const sarif = JSON.parse(fs.readFileSync(sarifOut, 'utf8'));
    assert.ok(sarif.runs.some(
      (run) => run.tool.driver.name === 'Loupe Design'));
  });

  it('Loupe ships a boundaries config that passes clean on itself', () => {
    const repoRoot = path.join(__dirname, '..');
    const report = checkBoundaries(repoRoot, { now: NOW });
    assert.equal(report.config, '.loupe/boundaries.json');
    assert.equal(report.exitCode, 0);
    assert.equal(report.findings.length, 0);
    assert.equal(report.gaps.length, 0);
    // The coverage->findings cycle is gone (coverage-ledger leaf),
    // so no allowlist exception is needed or shipped.
    assert.equal(report.allowed.length, 0);
    assert.ok(report.filesInspected > 20);
  });
});

describe('boundaries: regression (review rounds)', () => {
  it('importing the same forbidden module twice is one finding', () => {
    const root = tempRepo({
      'src/domain/order.js':
        "import { db } from '../infrastructure/db.js';\n" +
        "import { db as other } from '../infrastructure/db.js';\n" +
        'export const o = db + other;\n',
      'src/infrastructure/db.js': 'export const db = {};\n',
    });
    const report = checkBoundaries(root, {
      config: {
        version: 1,
        rules: [{
          id: 'domain-no-infra', from: 'src/domain/**',
          to: 'src/infrastructure/**',
        }],
      },
      now: NOW,
    });
    assert.equal(report.summary.boundaryViolations, 1);
    assert.equal(report.exitCode, 1);
  });

  it('a filename with a space still yields a valid finding', () => {
    const root = tempRepo({
      'src/domain/my order.js':
        "import { db } from '../infrastructure/db.js';\nexport const o = db;\n",
      'src/infrastructure/db.js': 'export const db = {};\n',
    });
    const report = checkBoundaries(root, {
      config: {
        version: 1,
        rules: [{
          id: 'domain-no-infra', from: 'src/domain/**',
          to: 'src/infrastructure/**',
        }],
      },
      now: NOW,
    });
    assert.equal(report.summary.boundaryViolations, 1);
    // Round 28: space filenames are recordable, so the location
    // is carried instead of dropped.
    assert.deepEqual(report.findings[0].location,
      { file: 'src/domain/my order.js', lineStart: 1 });
    assert.deepEqual(validateFindings(
      { version: 1, findings: report.findings, gaps: report.gaps }), []);
  });

  it('unknown config keys are rejected, not silently ignored', () => {
    const errors = validateConfig({
      version: 1,
      rule: [{ id: 'domain-no-infra', from: 'a/**', to: 'b/**' }],
    });
    assert.ok(errors.some((e) => e.includes('unknown config key "rule"')));
  });

  it('resolves query-suffixed specifiers and reports a config hash', () => {
    const root = tempRepo({
      'src/app.js':
        "import { worker } from './worker.js?worker';\n" +
        'export const app = worker;\n',
      'src/worker.js': 'export const worker = 1;\n',
    });
    const report = checkBoundaries(root, {
      config: { version: 1 }, now: NOW,
    });
    assert.equal(report.edges, 1);
    assert.equal(report.gaps.length, 0);
    assert.match(report.configHash, /^[0-9a-f]{16}$/);
  });

  it('hostile import-spam source scans in bounded time', () => {
    const { specifiers } = parseSpecifiers('import '.repeat(50000));
    assert.equal(specifiers.length, 0);
    const big = parseSpecifiers(
      "import { a } from './a.js';\n" + 'const x = a + '.repeat(20000) + 'a;\n');
    assert.deepEqual(big.specifiers.map((s) => s.specifier), ['./a.js']);
  });
});
