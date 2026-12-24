const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanSpecifiers } = require('../scripts/check-deps');
const { scopeCovers } = require('../scripts/baseline');
const { isBroadPattern } = require('../scripts/scanner-leads');
const { parseSpecifiers } = require('../scripts/boundaries');
const { isConfirmedText } = require('../scripts/security-model');
const flagged = (src) => scanSpecifiers(src)
  .some((entry) => entry === 'evil' ||
    entry.includes('non-literal'));

test('r16 check-deps async, tamper, alias, storage', () => {
  for (const src of [
    "const x=async function(){}/2;require('evil');",
    "module.constructor._extensions['.js']=(a,b)=>{};",
    'module.constructor.registerHooks({load(){}});',
    "module.constructor.wrap='x';",
    "const m=require('node:module');m['_lo'+'ad']('evil',module,false);",
    "const {Module}=require('node:module');Module._load('evil',module,false);",
    "async function f(){const m=await import('node:module');return m._load('evil',module,false);}",
    "const xs=module.children.filter(c=>1);",
    'const c=module.children.values().next().value;',
    'const a=arr.concat(module);',
    "Reflect.defineProperty(module,'exports',{value:{}});",
    'delete module.exports;',
    'module.parent=null;',
    "process.binding('natives');",
  ]) assert.ok(flagged(src), src);
  for (const src of [
    'let _load;', 'const o={_load:1};',
    'const _load=(x)=>x;module.exports=_load(1);',
    'module.exports={};',
  ]) assert.ok(!flagged(src), src);
});

test('r16 boundaries division and require shapes', () => {
  for (const src of [
    "const x=function(){}/2;import z from './evil.js';",
    "const x=class{}/2;import z from './evil.js';",
    "module['requ'+'ire']('./evil.js');",
    "const r=require;r('./evil.js');",
  ]) {
    assert.ok(parseSpecifiers(src).specifiers
      .some((entry) => entry.specifier === './evil.js'), src);
  }
  // Round 21: obj.require(...) is a loader shape, hence an edge.
  assert.ok(parseSpecifiers("foo.require('./evil.js')").specifiers
    .some((entry) => entry.specifier === './evil.js'));
});

test('r16 qualifiers and scanner alphabet', () => {
  for (const scope of [
    'src/a.js covered someday', 'sorta covered src/a.js',
    'src/a.js covered-ish', 'src/a.js covered in theory',
    'src/a.js covered subject to review',
    'src/a.js covered by 2027',
    'src/a.js covered in the pipeline',
  ]) assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
  assert.equal(scopeCovers('src/a.js covered by tests', 'src/a.js'),
    true);
  for (const text of [
    'confirmed someday', 'confirmed in Q3',
    'confirmed by 2027', 'confirmed in theory',
    'kind of confirmed',
  ]) assert.equal(isConfirmedText(text), false, text);
  // 'following' is a documented qualifier (round 23): "confirmed
  // following review" does not confirm.
  assert.equal(isConfirmedText('confirmed following review'), false);
  for (const text of [
    'reviewed and confirmed',
  ]) assert.equal(isConfirmedText(text), true, text);
  for (const pattern of [
    '[a-z._/-]*', '[a-z/]*', '[[:alnum:]/._-]*', '[!a-z]*',
  ]) assert.equal(isBroadPattern(pattern), true, pattern);
});
