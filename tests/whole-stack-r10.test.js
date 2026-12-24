'use strict';

// Regression tests for whole-stack review round 10 fixes.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { scanSpecifiers } = require('../scripts/check-deps');
const { checkBoundaries } = require('../scripts/boundaries');
const { scopeCovers } = require('../scripts/baseline');
const { isBroadPattern } = require('../scripts/scanner-leads');

const tempDirs = [];
function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r10-'));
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

describe('r10 check-deps: ??, paren base, children extraction', () => {
  it('?? and export-default paren aliases flag', () => {
    for (const source of [
      'const m = module ?? x;',
      'const m = require.main ?? x;',
      'const m = module.parent ?? x;',
      'export default (module);',
      'export default (module.parent);',
      'export default (require.main);',
      'const p = (module).parent;',
      'const p = ((module)).children;',
      'const p = (globalThis).process;',
      '(globalThis).process.mainModule.require("evil")',
      'class A extends module {}',
      'class A extends require.main {}',
    ]) {
      assert.ok(scanSpecifiers(source).length, source);
    }
  });
  it('children extraction and spread flag', () => {
    for (const source of [
      "module.children.at(0).require('evil')",
      "module.children.pop().require('evil')",
      "require.main.children.at(0).require('evil')",
      'const c = module.children.at(0);',
      "const c = module.children['0'];",
      'const o = { ...module };',
      'const c = [...module.children];',
      'const o = { ...require.main };',
    ]) {
      assert.ok(scanSpecifiers(source).length, source);
    }
    for (const source of [
      'const isMain = require.main === module;',
      'const x = module ? 1 : 2;',
      'const f = module.parent.filename;',
      'globalThis.process.env.X;',
    ]) {
      assert.deepEqual(scanSpecifiers(source), [], source);
    }
  });
  it('fragment factory identity continuations flag', () => {
    for (const source of [
      "const { [('createRequire')]: cr } = " +
        "require('node:module');",
      "const { ['createRequire'.substring(0)]: cr } = " +
        "require('node:module');",
      "const { ['createRequire '.trim()]: cr } = " +
        "require('node:module');",
      "const { ['createRequire' ?? 'x']: cr } = " +
        "require('node:module');",
      "const { [['createRequire'][0]]: cr } = " +
        "require('node:module');",
      "m['createRequire '.trim()](__filename)('evil')",
    ]) {
      assert.ok(scanSpecifiers(source).length, source);
    }
  });
});

describe('r10 boundaries: dotted-directory prefix entries', () => {
  function boundaryRepo() {
    const dir = tempDir();
    for (const sub of ['src/domain.v2', 'src/domain',
      'src/infra']) {
      fs.mkdirSync(path.join(dir, sub), { recursive: true });
    }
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
  it('dotted directory prefixes gap; specific file clean', () => {
    const rule = { id: 'domain-no-infra', from: 'src/*/a.js',
      to: 'src/infra/**' };
    for (const from of ['src/domain.v2', 'src/domain.js',
      'domain.v2', 'src/my.domain', 'src/dom*.v2', 'src/*.v2']) {
      assert.ok(hasBroadGap(reportFor(rule, from,
        'src/infra/db.js')), from);
    }
    const report = reportFor(rule, 'src/domain/a.js',
      'src/infra/db.js');
    assert.ok(!hasBroadGap(report));
    assert.equal(report.exitCode, 0);
  });
});

describe('r10 baseline: future/uncertain covered covers nothing', () => {
  it('future and hedged coverage suppresses nothing', () => {
    for (const scope of [
      'src/a.js should be covered',
      'src/a.js will be covered',
      'src/a.js is to be covered',
      'src/a.js is going to be covered',
      'src/a.js is likely covered',
      'src/a.js seems covered',
      'src/a.js is slated to be covered',
      'src/a.js is yet to be covered',
      'src/a.js is pending coverage',
      'src/a.js is awaiting coverage',
      'src/a.js is untested',
      'src/a.js is arguably covered',
      'src/a.js is presumably covered',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
  });
  it('window-verb negations cover nothing', () => {
    for (const scope of [
      'src/a.js seems excluded',
      'src/a.js is slated for exclusion',
      'src/a.js is marked excluded',
      'src/a.js is considered as excluded',
      'src/a.js is scheduled to be excluded',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
    for (const scope of ['src/a.js is covered',
      'src/a.js must be covered', 'src/a.js is fully covered',
      'src/a.js is effectively covered']) {
      assert.equal(scopeCovers(scope, 'src/a.js'), true, scope);
    }
  });
});

describe('r10 scanner: duplicate classes and quantifiers', () => {
  it('same-char spellings of a tree are broad', () => {
    for (const pattern of [
      '[ss]rc/**', '[sss]rc/**', 's[rr]c/**', '(s|s)rc/**',
      '(?:s|s)rc/**', 's{1,1}rc/**', 's{01}rc/**', 'src{1,1}/**',
      '(?:src){1}/**', '(src){1}/**', 's+rc/**', 'sr+c/**',
      's?rc/**', '[\\x73\\x73]rc/**', '[s\\x73]rc/**',
      '\\0163rc/**', 'src/{1,1}**', 's\\x{72}c/**',
    ]) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    for (const pattern of ['src/*.js', 'fixtures/**',
      '[a-z]rc/**']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
    }
  });
});
