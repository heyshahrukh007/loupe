'use strict';

// Regression tests for whole-stack review round 8 fixes.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { scanSpecifiers, NON_LITERAL_SPECIFIER } =
  require('../scripts/check-deps');
const { checkBoundaries } = require('../scripts/boundaries');
const { scopeCovers } = require('../scripts/baseline');
const { isBroadPattern } = require('../scripts/scanner-leads');

const tempDirs = [];
function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r8-'));
  tempDirs.push(dir);
  return dir;
}
after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
const inDays = (days) =>
  new Date(Date.now() + days * 864e5).toISOString().slice(0, 10);
const flagged = (source) =>
  scanSpecifiers(source).includes(NON_LITERAL_SPECIFIER) ||
  scanSpecifiers(source).includes('evil');

describe('r8 M1: check-deps loader chains walk every hop', () => {
  it('require.main chains capture or flag at any depth', () => {
    for (const source of [
      "require.main.parent.require('evil')",
      "require.main.children[0].require('evil')",
      "require.main.constructor._load('evil', module)",
      "(require.main).require('evil')",
      "(module.parent).require('evil')",
      "module.parent.parent.parent.parent.parent.require('evil')",
    ]) {
      assert.ok(flagged(source), source);
    }
  });
  it('alias positions flag; comparisons and call args stay clean', () => {
    for (const source of [
      'function g() { return module; }',
      'function g() { return process; }',
      'const box = { m: module };',
      'const pair = [0, module];',
      'const g = () => module;',
      'const { x = module } = {};',
      'const m = (module);',
      'const o = { module };',
      'return (module);',
    ]) {
      assert.ok(flagged(source), source);
    }
    for (const source of [
      'const isMain = require.main === module;',
      'if (require.main === module) {}',
      'return require.main === module;',
      'const x = a !== process;',
      'module;',
      'const o = { module: 1, process: 2 };',
      'const o = { a: 1, module: 2 };',
      'register(module);',
      'foo(process);',
      'typeof (module);',
      'module.exports = {};',
      'process.env.X;',
    ]) {
      assert.deepEqual(scanSpecifiers(source), [], source);
    }
  });
  it('computed factory fragments and template keys flag', () => {
    for (const source of [
      "m['cre' + 'ateRequire'](__filename)('evil')",
      "const { ['create' + 'Require']: cr } = " +
        "require('node:module');",
      'const { [`createRequire`]: cr } = ' +
        "require('node:module');",
    ]) {
      assert.ok(flagged(source), source);
    }
  });
});

describe('r8 M2: boundaries specific file under wildcard rule', () => {
  function boundaryRepo() {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, 'src/domain'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src/infra'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src/domain/a.js'),
      "import { db } from '../infra/db.js';\nexport const a = db;\n");
    fs.writeFileSync(path.join(dir, 'src/infra/db.js'),
      'export const db = {};\n');
    return dir;
  }
  const reportFor = (rule, from, to) => checkBoundaries(
    boundaryRepo(), {
      config: { version: 1, rules: [rule],
        allowlist: [{ rule: rule.id, from, to,
          reason: 'because', expires: inDays(30) }] },
    });
  const hasBroadGap = (report) =>
    report.gaps.some((g) => /broad allowlist/.test(g.reason));
  it('specific file under src/*/a.js rule stays clean', () => {
    const rule = { id: 'domain-no-infra', from: 'src/*/a.js', to: 'src/infra/**' };
    const report = reportFor(rule, 'src/domain/a.js',
      'src/infra/db.js');
    assert.ok(!hasBroadGap(report));
    assert.equal(report.exitCode, 0);
  });
  it('wholesale branch under src/*/a.js rule is still a gap', () => {
    const rule = { id: 'domain-no-infra', from: 'src/*/a.js', to: 'src/infra/**' };
    assert.ok(hasBroadGap(reportFor(rule, 'src/domain/**',
      'src/infra/db.js')));
    const rule2 = { id: 'domain-no-infra', from: 'src/*/**', to: 'src/infra/**' };
    assert.ok(hasBroadGap(reportFor(rule2, 'src/domain/**',
      'src/infra/db.js')));
  });
});

describe('r8 S1: scopeCovers modal window and attached synonyms', () => {
  it('modal negations cover nothing', () => {
    for (const scope of [
      'src/a.js might be excluded', 'src/a.js could be excluded',
      'src/a.js would be excluded', 'src/a.js can be excluded',
      'src/a.js may be excluded',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
  });
  it('attached synonym negations cover nothing', () => {
    for (const scope of [
      'src/ other:src/a.js', 'src/ minus:src/a.js',
      'src/ apart:src/a.js', 'src/ excepted:src/a.js',
      'src/ deleted:src/a.js', 'src/ left:src/a.js',
      'src/ carved:src/a.js', 'src/ bypassed:src/a.js',
      'src/ omitted:src/a.js', 'src/ skipped:src/a.js',
      'src/ ignored:src/a.js', 'src/ exempted:src/a.js',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
  });
  it('positive scopes still cover', () => {
    // Future coverage ('will be covered') covers nothing as of
    // round 10; assertive scopes still cover.
    assert.equal(scopeCovers('src/a.js will be covered',
      'src/a.js'), false);
    for (const scope of ['src/a.js must be covered',
      'src/a.js is covered']) {
      assert.equal(scopeCovers(scope, 'src/a.js'), true, scope);
    }
  });
});

describe('r8 S2: scanner braced single-char classes normalize', () => {
  it('braced unicode/hex class spellings of a tree are broad', () => {
    assert.equal(isBroadPattern(String.raw`[\u{73}]rc/**`), true);
    assert.equal(isBroadPattern(String.raw`[\x{73}]rc/**`), true);
    assert.equal(isBroadPattern('src/*.js'), false);
  });
});
