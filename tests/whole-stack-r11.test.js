'use strict';

// Regression tests for whole-stack review round 11 fixes.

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r11-'));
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

describe('r11 check-deps: for-of and copy callees', () => {
  it('iteration over children flags', () => {
    for (const source of [
      "for (const c of module.children) c.require('evil');",
      "for (let c of require.main.children) c.require('evil');",
      'async function f() { for await (const c of ' +
        "module.children) c.require('evil'); }",
    ]) {
      assert.ok(scanSpecifiers(source).length, source);
    }
  });
  it('known copy callees flag; benign children reads clean', () => {
    for (const source of [
      'Object.assign({}, module);',
      'Object.assign(module);',
      'Object.create(module);',
      'Object.freeze(module);',
      'new Proxy(module, {});',
      'Array.from(module.children);',
    ]) {
      assert.ok(scanSpecifiers(source).length, source);
    }
    for (const source of [
      'const n = module.children.length;',
      'const ids = module.children.map(c => c.id);',
      'const f = module.children[0].filename;',
      'const n = (module).children.length;',
      'foo(module, 1);',
    ]) {
      assert.deepEqual(scanSpecifiers(source), [], source);
    }
  });
});

describe('r11 boundaries: dotted directory under any rule', () => {
  function boundaryRepo() {
    const dir = tempDir();
    for (const sub of ['src/domain.js', 'src/domain',
      'src/infra']) {
      fs.mkdirSync(path.join(dir, sub), { recursive: true });
    }
    for (const file of ['src/domain.js/a.js',
      'src/domain.js/b.js', 'src/domain/a.js']) {
      fs.writeFileSync(path.join(dir, file),
        "import { db } from '../infra/db.js';\n" +
        'export const a = db;\n');
    }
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
  const rule = (from, to) => ({ id: 'domain-no-infra', from, to });
  it('dotted directory branch gaps under ** rules too', () => {
    assert.ok(hasBroadGap(reportFor(
      rule('src/**', 'src/infra/**'),
      'src/domain.js', 'src/infra/db.js')));
    assert.ok(hasBroadGap(reportFor(
      rule('**', 'src/infra/**'),
      'src/domain.js', 'src/infra/db.js')));
    assert.ok(hasBroadGap(reportFor(
      rule('src/*/a.js', 'src/infra/**'),
      '**/domain.js', 'src/infra/db.js')));
    assert.ok(hasBroadGap(reportFor(
      rule('src/*/a.js', 'src/infra/**'),
      'domain.js', 'src/infra/db.js')));
    assert.ok(!hasBroadGap(reportFor(
      rule('src/**', 'src/infra/**'),
      'src/domain/a.js', 'src/infra/db.js')));
  });
});

describe('r11 baseline: needs/pending coverage covers nothing', () => {
  it('absence and pending phrasings suppress nothing', () => {
    for (const scope of [
      'src/a.js needs coverage',
      'src/a.js requires coverage',
      'src/a.js lacks coverage',
      'src/a.js awaits coverage',
      'src/a.js is due for coverage',
      'src/a.js is set for coverage',
      'src/a.js is marked for coverage',
      'src/a.js coverage pending',
      'src/a.js is pending',
      'pending src/a.js',
      'TODO: src/a.js',
      'src/a.js is missing coverage',
      'src/a.js is covered soon',
      'src/a.js is covered eventually',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
    for (const scope of ['src/a.js is covered',
      'src/a.js is covered']) {
      assert.equal(scopeCovers(scope, 'src/a.js'), true, scope);
    }
  });
});

describe('r11 scanner: brace ranges and nested groups', () => {
  it('range quantifiers and alternations are broad', () => {
    for (const pattern of [
      's{0,1}rc/**', 'src{0,1}/**', 's{1,2}rc/**',
      '((s))rc/**', '(s|s|s)rc/**', '(s|ss)rc/**',
      '(|s)rc/**', 's(?:r|)c/**', '[sS]rc/**',
      '[sS][rR][cC]/**', 's[rc]c/**', '(src)+/**',
      '(?:src)*/**', 's(?:rc)/**',
    ]) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    assert.equal(isBroadPattern('SRC/**'), true, 'SRC/**');
    for (const pattern of ['s{2}rc/**', 'src/*.js',
      'src/a.js']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
    }
  });
});
