'use strict';

// Regression tests for whole-stack review round 12 fixes.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const { scanSpecifiers } = require('../scripts/check-deps');
const { scopeCovers } = require('../scripts/baseline');
const { isBroadPattern } = require('../scripts/scanner-leads');

describe('r12 check-deps: iteration callbacks and copy callees', () => {
  it('loader-reaching iteration callbacks flag', () => {
    for (const source of [
      "module.children.forEach(c => c.require('evil'));",
      "module.children.map(c => c.require('evil'));",
      'module.children.map(c => c);',
      "module.children.filter(() => true)[0].require('evil');",
      "module.children.some(c => c.require('evil'));",
      "module.children.reduce((a, c) => c.require('evil'), null);",
      "new Set(module.children).forEach(c => c.require('evil'));",
    ]) {
      assert.ok(scanSpecifiers(source).length, source);
    }
  });
  it('copy callee spellings and siblings flag', () => {
    for (const source of [
      'const m = Object.assign /*c*/ ({}, module);',
      "const m = Object['assign']({}, module);",
      'Object.freeze /*c*/ (module);',
      'const m = Object.setPrototypeOf({}, module);',
      'const m = Object.preventExtensions(module);',
      'const p = Proxy.revocable(module, {});',
      'const e = Object.entries(module);',
      'const v = Object.values(module);',
      'const s = new Set(module.children);',
      'Promise.resolve(module);',
      'Array(module);',
    ]) {
      assert.ok(scanSpecifiers(source).length, source);
    }
  });
  it('benign reads stay clean', () => {
    for (const source of [
      'const ids = module.children.map(c => c.id);',
      'const n = module.children.reduce(' +
        '(a, c) => a + c.id.length, 0);',
      'const f = (module).children[0].filename;',
      'const ids = (module).children.map(c => c.id);',
      'foo(module, 1);',
    ]) {
      assert.deepEqual(scanSpecifiers(source), [], source);
    }
  });
});

describe('r12 baseline: noun-form and future-date coverage', () => {
  it('absence phrasings cover nothing', () => {
    for (const scope of [
      'src/a.js coverage needed',
      'src/a.js coverage required',
      'coverage needed: src/a.js',
      'awaiting coverage for src/a.js',
      'src/a.js is covered tomorrow',
      'src/a.js is covered next week',
      'src/a.js is covered in the future',
      'src/a.js needs covering',
      'src/a.js is needing coverage',
      'src/a.js is in need of coverage',
      'src/a.js coverage gap',
      'src/a.js coverage: none',
      'src/a.js is waiting for coverage',
      'src/a.js needs a review',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
    assert.equal(scopeCovers('src/a.js is covered', 'src/a.js'),
      true);
  });
});

describe('r12 scanner: ranges, nested groups, alternations', () => {
  it('tree spellings are broad', () => {
    for (const pattern of [
      's{0,3}rc/**', 's{1,3}rc/**', 's{1,9}rc/**',
      '((s)r)c/**', '(src|)/**', '(src)?/**', 's(r)?c/**',
      '(s|ss|sss)rc/**', '(ss|s)rc/**', 's(r|rr|rrr)c/**',
      '(s(?:s|))rc/**', '(s|){0,1}rc/**', 's(?i:r)c/**',
      '(?<n>s)rc/**', '(src)/**',
    ]) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    assert.equal(isBroadPattern('SRC/**'), true, 'SRC/**');
    for (const pattern of ['s{2}rc/**', 'src/*.js',
      'src/a.js']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
    }
    assert.equal(isBroadPattern('[\\s\\S]{0,9999}'), true);
  });
});
