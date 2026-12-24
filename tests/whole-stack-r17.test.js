const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanSpecifiers } = require('../scripts/check-deps');
const { scopeCovers } = require('../scripts/baseline');
const { isBroadPattern } = require('../scripts/scanner-leads');
const { parseSpecifiers } = require('../scripts/boundaries');
const { isConfirmedText } = require('../scripts/security-model');
const { SECRET_NAME, isWholeTreePattern } = require('../scripts/lib');
const flagged = (src) => scanSpecifiers(src)
  .some((entry) => entry === 'evil' ||
    entry.includes('non-literal'));

test('r17 static import alias and tamper list', () => {
  for (const src of [
    "import m from 'node:module';m._load('evil',module,false);",
    "import {_load} from 'node:module';_load('evil',module,false);",
    "import * as m from 'module';m._load('evil',module,false);",
    "const m=require('node:module');m.Module._load('evil',module,false);",
    "Reflect.deleteProperty(module,'exports');",
    'module.constructor.prototype._compile=f;',
    'module.constructor._resolveFilename=f;',
    'module.parent??=null;', 'module.loaded++;',
    'module.children.pop();',
  ]) assert.ok(flagged(src), src);
});

test('r17 secret names and brace cap', () => {
  for (const name of [
    '.env.local', 'prod.env.local', 'credentials-backup.json',
    'secrets-backup.js', 'key.pem.bak',
  ]) assert.ok(SECRET_NAME.test(name), name);
  const alts = Array.from({ length: 64 }, (_, i) => 'a' + i)
    .concat('src').join(',');
  assert.equal(isWholeTreePattern('{' + alts + '}/**'), true);
});

test('r17 boundaries, qualifiers, scanner', () => {
  for (const src of [
    "const r=module.require;r('./evil.js');",
    "const r=require;r?.('./evil.js');",
    "require.call(null,'./evil.js');",
    "process.mainModule.require('./evil.js');",
  ]) {
    assert.ok(parseSpecifiers(src).specifiers
      .some((entry) => entry.specifier === './evil.js'), src);
  }
  for (const scope of [
    'presumably covered src/a.js',
    'src/a.js covered with caveats',
    'src/a.js coverage under review',
    'hopefully covered src/a.js',
  ]) assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
  assert.equal(isConfirmedText('hopefully confirmed'), false);
  for (const pattern of [
    '[[:word:]/._-]*', '[[:print:]]*',
    '[\\p{L}\\p{N}/._-]*', '[a-z]rc/.*', '[^x]rc/.*',
  ]) assert.equal(isBroadPattern(pattern), true, pattern);
});
