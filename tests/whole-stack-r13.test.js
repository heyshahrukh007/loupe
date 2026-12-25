const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanSpecifiers } = require('../scripts/check-deps');
const { scopeCovers } = require('../scripts/baseline');
const { isBroadPattern } = require('../scripts/scanner-leads');

test('r13 iteration params, returns, siblings, extraction', () => {
  for (const src of [
    'module.children.map((c,i)=>c);',
    'module.children.reduce((a,c)=>c,null);',
    'module.children.map(async c=>c);',
    'module.children.map(c=>{return (c)});',
    'module.children.map(c=>[c]);',
    'module.children.map(c=>({c}));',
    'module.children.map(c=>c,null);',
    "module.children.reduceRight((a,c)=>c.require('x'),null);",
    "module.children.findLastIndex(c=>c.require('x'));",
    "module.children.filter(()=>true).at(0).require('x');",
    "module.children.filter(()=>true).pop().require('x');",
    "module.children.values().next().value.require('x');",
    "module.children.entries().next().value[1].require('x');",
    "module.children.slice().at(0).require('x');",
    'Object.assign?.({},module);',
    '(Object.assign)({},module);',
    'Object.assign //c\n({},module);',
    'Object.assign.call(null,{},module);',
    "Object['ass'+'ign']({},module);",
    'Promise.reject(module);',
    'new WeakRef(module);',
    'Object.groupBy(module.children,c=>1);',
    'Object.getOwnPropertyDescriptors(module);',
  ]) assert.ok(scanSpecifiers(src).length, src);
  for (const src of [
    'module.children.map((c,i)=>i);',
    'module.children.map(c=>c.id);',
    'module.children.findLastIndex(c=>c.loaded);',
    'module.children.filter(c=>c.loaded)[0].filename;',
    'module.children.map(c=>c.id)[0];',
    'const x=module.children.findLast(c=>c.id);',
  ]) assert.deepEqual(scanSpecifiers(src), [], src);
});

test('r13 baseline future phrasings, covered-in stays positive', () => {
  for (const scope of [
    'will cover src/a.js', 'to be covered: src/a.js',
    'scheduled for coverage: src/a.js',
    'planned coverage for src/a.js',
    'coverage due for src/a.js',
    'src/a.js is covered on Monday',
    'src/a.js covered by Friday',
    'src/a.js coverage forthcoming',
    'src/a.js coverage TBD',
    'src/a.js coverage to follow',
    'src/a.js coverage coming soon',
    'src/a.js coverage expected',
    'src/a.js coverage in progress',
    'src/a.js coverage incomplete',
    'src/a.js coverage partial',
    'src/a.js coverage WIP',
    'src/a.js coverage underway',
    'src/a.js audit required',
    'we intend to cover src/a.js',
  ]) assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
  for (const scope of [
    'src/a.js is covered in full',
    'src/a.js covered in tests',
    'src/a.js included in scope',
    'src/a.js covered at 100%',
    'covered: src/a.js',
  ]) assert.equal(scopeCovers(scope, 'src/a.js'), true, scope);
});

test('r13 scanner spellings', () => {
  for (const pattern of [
    's{01,02}rc/**', '[s]+rc/**', '[s]?rc/**',
    "(?'n'src)/**", '(?P<n>src)/**', '@(src)/**',
    '+(s)rc/**', '?(src)/**', 'src/../src/**',
  ]) assert.equal(isBroadPattern(pattern), true, pattern);
});
