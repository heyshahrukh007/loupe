'use strict';

// Regression tests for whole-stack review round 9 fixes.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { scanSpecifiers } = require('../scripts/check-deps');
const { checkBoundaries } = require('../scripts/boundaries');
const { scopeCovers } = require('../scripts/baseline');
const { isBroadPattern, isBroadLine } =
  require('../scripts/scanner-leads');

const tempDirs = [];
function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r9-'));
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

describe('r9 check-deps: loader-bearing member aliases', () => {
  it('member aliases flag at any spelling', () => {
    for (const source of [
      'const p = module.parent;',
      'const p = module.parent.parent;',
      'const p = module?.parent;',
      'const c = module.constructor;',
      'const ch = module.children;',
      'const p = process.mainModule.parent;',
      'const m = require.main;',
      'const p = require.main.parent;',
      'const c = require.main.constructor;',
      'const o = { p: module.parent };',
      'function g() { return module.parent; }',
      'globalThis.process.mainModule.require("evil")',
      'global.process.mainModule.require("evil")',
      'const p = globalThis.process;',
    ]) {
      assert.ok(scanSpecifiers(source).length, source);
    }
  });
  it('keyword, paren-sequence, and default-param aliases flag', () => {
    for (const source of [
      'function* g() { yield module; }',
      'async function g() { await module; }',
      'const m = await module;',
      'throw module;',
      'export default module;',
      'switch (x) { case module: break; }',
      'const g = () => (module);',
      'throw (module);',
      'const m = (0, module);',
      'function g(m = module) {}',
      'const g = (m = process) => {};',
      'f(m = module);',
      'const m = /*c*/ module;',
      'function g() { return/*c*/module; }',
      'const m = ((module));',
      'const x = other || module;',
    ]) {
      assert.ok(scanSpecifiers(source).length, source);
    }
  });
  it('deep chains flag; legit forms stay clean', () => {
    assert.ok(scanSpecifiers(
      'module' + '.parent'.repeat(40) + ".require('evil')").length);
    assert.ok(scanSpecifiers(
      'require.main' + '.parent'.repeat(40) +
      ".require('evil')").length);
    for (const source of [
      'const isMain = require.main === module;',
      'const isMain = (require.main === module);',
      'const x = require.main === (module);',
      'foo(module, 1);',
      'foo(1, module, 2);',
      'register(module, process);',
      'const x = module ? 1 : 2;',
      'const o = { module: 1, process: 2 };',
      'const e = module.exports;',
      'const f = require.main.filename;',
      'globalThis.process.env.X;',
    ]) {
      assert.deepEqual(scanSpecifiers(source), [], source);
    }
  });
  it('fragment factory variants flag', () => {
    for (const source of [
      "const { ['c' + 'reateRequire']: cr } = " +
        "require('node:module');",
      'const { [`create` + `Require`]: cr } = ' +
        "require('node:module');",
      "const { ['create' + `Require`]: cr } = " +
        "require('node:module');",
      "const { ['cre' + 'ate' + 'Require']: cr } = " +
        "require('node:module');",
      "const { ['createRequire' + '']: cr } = " +
        "require('node:module');",
      "const { ['createRequire'.slice(0)]: cr } = " +
        "require('node:module');",
      "m['cre' + 'ateRequ\\u0069re'](__filename)('evil')",
    ]) {
      assert.ok(scanSpecifiers(source).length, source);
    }
  });
});

describe('r9 boundaries: prefix branch and brace specific file', () => {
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
  it('prefix entries suppressing a wildcard branch gap', () => {
    const rule = { id: 'domain-no-infra', from: 'src/*/a.js',
      to: 'src/infra/**' };
    for (const from of ['src/domain', 'domain', 'src/dom*',
      'src/dom?in']) {
      assert.ok(hasBroadGap(reportFor(rule, from,
        'src/infra/db.js')), from);
    }
    const toRule = { id: 'domain-no-infra', from: 'src/domain/**',
      to: 'src/*/db.js' };
    for (const to of ['src/infra', 'infra', 'src/inf*']) {
      assert.ok(hasBroadGap(reportFor(toRule, 'src/domain/a.js',
        to)), to);
    }
  });
  it('specific file stays clean, brace rule included', () => {
    const rule = { id: 'domain-no-infra', from: 'src/*/a.js',
      to: 'src/infra/**' };
    assert.equal(reportFor(rule, 'src/domain/a.js',
      'src/infra/db.js').exitCode, 0);
    const brace = { id: 'domain-no-infra',
      from: 'src/{domain,app}/a.js', to: 'src/infra/**' };
    const report = reportFor(brace, 'src/domain/a.js',
      'src/infra/db.js');
    assert.ok(!hasBroadGap(report));
    assert.equal(report.exitCode, 0);
  });
});

describe('r9 baseline: uncertain and phrasal scope negation', () => {
  it('modal/adverb/phrasal negations cover nothing', () => {
    for (const scope of [
      'src/a.js ought to be excluded',
      'src/a.js is expected to be excluded',
      'src/a.js might possibly be excluded',
      'src/a.js could well be excluded',
      'src/a.js will soon be excluded',
      'src/a.js is permanently excluded',
      'src/a.js is hereby excluded',
      'src/a.js is ruled out',
      'src/a.js is set aside',
      'src/a.js is ineligible',
      'src/a.js is off-limits',
      'src/a.js is forbidden',
      'src/ not:/src/a.js',
      'src/ not:src//a.js',
      'src/a.js —excluded',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
  });
  it('uncertain covered scopes cover nothing', () => {
    for (const scope of [
      'src/a.js might be covered', 'src/a.js could be covered',
      'src/a.js may be included', 'src/a.js is maybe covered',
      'src/a.js possibly covered', 'src/a.js probably covered',
      'src/a.js tentatively covered',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
  });
  it('carve-out keeps the broader prefix for other files', () => {
    assert.equal(scopeCovers('src/ excluding src/a.js',
      'src/b.js'), true);
    assert.equal(scopeCovers('src/ excluding src/a.js',
      'src/a.js'), false);
    assert.equal(scopeCovers('src/a.js is covered', 'src/a.js'),
      true);
  });
});

describe('r9 scanner: single-char tree spellings', () => {
  it('degenerate range, {1}, and bare escapes are broad', () => {
    for (const pattern of [
      '[s-s]rc/**', '[\\x73-\\x73]rc/**', '[l-l]ib/**',
      '[s]{1}rc/**', 's{1}rc/**', 'sr{1}c/**', 'src{1}/**',
      '\\x73rc/**', '\\u0073rc/**', 's\\x72c/**', '\\163rc/**',
    ]) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    assert.equal(isBroadLine("paths = ['[s-s]rc/.*']"), true);
    for (const pattern of ['src/*.js', 'src/generated/**',
      '[a-z]rc/**', 'fixtures/**']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
    }
  });
});
