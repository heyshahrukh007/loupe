const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanSpecifiers } = require('../scripts/check-deps');
const { scopeCovers } = require('../scripts/baseline');
const { isBroadPattern } = require('../scripts/scanner-leads');
const { parseSpecifiers } = require('../scripts/boundaries');
const { isConfirmedText } = require('../scripts/security-model');

test('r15 check-deps division, loader tamper, iteration', () => {
  for (const src of [
    "const x={valueOf(){return 6}}/2;require('evil');",
    "const C=class{}/2;require('evil');",
    "f(.../'/.source);require('evil');",
    "class A{#return=6;m(){return this.#return/2;}} require('evil');",
    "(require('node:module'))._load('evil',module,false);",
    "const {_load}=require('node:module');_load('evil',module,false);",
    "const m=require('node:module');m._load('evil',module,false);",
    "module.constructor.register('evil');",
    'const m=module.children.find(c=>true);',
    'const xs=module.children.filter(c=>true);',
    'module.children.map(c=>cond?c:null);',
    'module.children.map(c=>x||c);',
    "module.children.map(c=>c.requ\\u0069re('evil'));",
    'a.push.call(a,module);', 'arr.splice(0,0,module);',
    'arr.fill(module);',
    "process.dlopen({exports:{}}, './evil.node');",
    "require.extensions['.js'] = (m,f)=>{};",
    "require.cache['x'] = {exports:{}};",
    "module.paths.push('/tmp/evil');",
    "Object.defineProperty(module,'exports',{value:{}});",
    "require('node:module').registerHooks({load(){}});",
  ]) assert.ok(scanSpecifiers(src).length, src);
  for (const src of [
    'module.children.map(c=>c.id);',
    'Object.keys(require.cache);',
    'const id=module.children.find(c=>c.id)?.id;',
  ]) assert.deepEqual(scanSpecifiers(src), [], src);
});

test('r15 baseline negated inclusion and post qualifiers', () => {
  for (const scope of [
    'not covered src/a.js', 'not yet covered src/a.js',
    'almost covered src/a.js', 'partially covered src/a.js',
    'src/a.js covered after release',
    'src/a.js covered at some point',
    'src/a.js covered partially',
    'src/a.js covered TBD',
    'src/a.js covered in Q3',
    'src/a.js covered for now',
  ]) assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
  for (const scope of [
    'src/a.js covered by tests',
    'excluded lib/b.js, included src/a.js',
    'not lib/b.js, covered src/a.js',
  ]) assert.equal(scopeCovers(scope, 'src/a.js'), true, scope);
});

test('r15 scanner, boundaries, security-model', () => {
  for (const pattern of [
    '^[\\w/.-]*$', '[\\w/.-]{1,}', '[a-z0-9/._-]*',
    '@(src|lib)/**', '?(src|lib)/**',
  ]) assert.equal(isBroadPattern(pattern), true, pattern);
  for (const src of [
    "const x={valueOf(){return 6}}/2;import z from './evil.js';",
    "let y=x++/2;import z from './evil.js';",
    "import $x from './evil.js';",
    'import {"a-b" as x} from \'./evil.js\';',
    "require?.('./evil.js');",
    "(require)('./evil.js');",
    "module.require('./evil.js');",
    "requ\\u0069re('./evil.js');",
    "require(`\\x2e/evil.js`);",
    "const s=`${/'/.test(y)}`;import z from './evil.js';",
  ]) {
    assert.ok(parseSpecifiers(src).specifiers
      .some((entry) => entry.specifier === './evil.js'), src);
  }
  for (const text of [
    'confirmed in due course', 'confirmed at some point',
    'confirmed post-release', 'confirmed upon review',
    'confirmed (provisional)', 'confirmed in backlog',
    'maybe confirmed', 'confirmed probably',
    'confirmed on approval',
  ]) assert.equal(isConfirmedText(text), false, text);
});
