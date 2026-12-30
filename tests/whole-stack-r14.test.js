const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanSpecifiers } = require('../scripts/check-deps');
const { scopeCovers } = require('../scripts/baseline');
const { isBroadPattern } = require('../scripts/scanner-leads');
const { parseSpecifiers } = require('../scripts/boundaries');
const { isConfirmedText } = require('../scripts/security-model');

test('r14 check-deps bypasses flag, benign reads clean', () => {
  for (const src of [
    "const a=4,b=2;const y={return:6}.return/2;require('evil');",
    "require('node:module')._load('evil',module,false);",
    "require('node:module').Module._load('evil',module,false);",
    "require('node:module').register('evil');",
    'module.children.map(c=>({x:c}));',
    'let x;module.children.forEach(c=>{x=c});',
    'const f=c=>c;module.children.map(f);',
    'const y=module.children.filter(c=>true).map(c=>c);',
    'a.push(module);', 's.add(module);', 'm.set(1,module);',
    "Object.getOwnPropertyDescriptor(module,'children');",
    'Object.assign.bind(null,{}) (module);',
    "Object['assign'].call(null,{},module);",
    '(Object.assign).call(null,{},module);',
    'Object.ass\\u0069gn({},module);',
    "Object['ass\\u0069gn']({},module);",
    'function f(){return /*xxxxxxxxxxxxxxxxxxxx*/ module;}',
    'const o={... /*xxxxxxxxxxxxxxxxxxxx*/ module};',
  ]) assert.ok(scanSpecifiers(src).length, src);
  for (const src of [
    'module.children.map(c=>c?.id);',
    'module.children.map(c=>c===other);',
    "module.children.map(c=>c['id']);",
    'module.children.map(c=>c in seen);',
    'myLib.assign({},module);', 'assign({},module);',
    'foo.freeze(module);', 'foo.Promise.resolve(module);',
    "require.resolve.paths('node:fs');",
    'Object.keys(require.cache);',
    'process.mainModule===module;',
  ]) assert.deepEqual(scanSpecifiers(src), [], src);
});

test('r14 baseline deferred/partial, positives pinned', () => {
  for (const scope of [
    'src/a.js covered by tomorrow',
    'src/a.js covered by next week',
    'src/a.js covered by EOD',
    'src/a.js covered in part',
    'src/a.js covered except auth',
    'src/a.js covered?',
    'src/a.js coverage deferred',
    'src/a.js coverage on hold',
    'src/a.js coverage in backlog',
    'src/a.js zero coverage',
    'src/a.js covered in future',
    'src/a.js covered on 2027-01-01',
    'by Friday src/a.js covered',
    'next sprint src/a.js',
  ]) assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
  for (const scope of [
    'src/a.js covered by tests',
    'excluded lib/b.js, included src/a.js',
  ]) assert.equal(scopeCovers(scope, 'src/a.js'), true, scope);
});

test('r14 scanner and boundaries and security-model', () => {
  for (const pattern of [
    '!(x)src/**', '!(lib)/**', 'src/lib/../../src/**',
    'ss?rc/**', 's?src/**', 'src?c/**',
    '[a-zA-Z0-9/._-]*', '[\\w/.-]*',
  ]) assert.equal(isBroadPattern(pattern), true, pattern);
  for (const pattern of ['s{01}rc/a.js', '@(src)/a.js']) {
    assert.equal(isBroadPattern(pattern), false, pattern);
  }
  for (const src of [
    "const y={return:6}.return/2;import z from './evil.js';",
    "if(x)/'/.test(y);import z from './evil.js';",
    "throw /'/.source;import z from './evil.js';",
    "const s=`${require('./evil.js')}`;",
    "import x from '\\x2e/evil.js';",
  ]) {
    assert.ok(parseSpecifiers(src).specifiers
      .some((entry) => entry.specifier === './evil.js'), src);
  }
  for (const text of [
    'confirmed deferred', 'confirmed postponed',
    'confirmed on hold', 'confirmed upcoming',
    'confirmed anticipated',
  ]) assert.equal(isConfirmedText(text), false, text);
});
