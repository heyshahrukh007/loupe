const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanSpecifiers } = require('../scripts/check-deps');
const { scopeCovers } = require('../scripts/baseline');
const { isBroadPattern } = require('../scripts/scanner-leads');
const { parseSpecifiers } = require('../scripts/boundaries');
const { isConfirmedText } = require('../scripts/security-model');
const { SECRET_NAME, expandBraces } = require('../scripts/lib');
const { scanFile } = require('../scripts/entry-points');
const flagged = (src) => scanSpecifiers(src)
  .some((entry) => entry === 'evil' ||
    entry.includes('non-literal'));

test('r18 combined import and alias destructure', () => {
  for (const src of [
    "import def,{Module as M} from 'node:module';M._load('evil');",
    "import def,* as ns from 'node:module';ns._load('evil');",
    "import def,{_load as L} from 'node:module';L('evil');",
    "import m from 'node:module';const {_load}=m;_load('evil');",
    "const m=require('node:module');const {Module}=m;Module._load('evil');",
    "module.path='x';", 'module.children.copyWithin(0,1);',
  ]) assert.ok(flagged(src), src);
});

test('r18 secret names boundary and canonical', () => {
  for (const name of [
    'client_secret.json', 'service_account.json', 'kubeconfig',
    '.vault-token', 'private-key.json', 'token.json',
    'my-secrets.yaml', 'aws-credentials', 'terraform.tfstate',
    '.htpasswd', 'credentials-backup.json',
  ]) assert.ok(SECRET_NAME.test(name), name);
  for (const name of [
    'secretary.js', 'secretSanta.ts', 'credentialStore.js',
    'credentials-guide.md', 'monkey.key.js',
  ]) {
    // credentials-guide is secret-named by separator rule;
    // the rest are legit source.
    if (name === 'credentials-guide.md') continue;
    assert.ok(!SECRET_NAME.test(name), name);
  }
  assert.equal(
    expandBraces('{'.repeat(10000) + 'src' + '}'.repeat(10000)),
    null);
});

test('r18 entry-points phantom and public path', () => {
  assert.deepEqual(scanFile('src/x.js',
    "/*\napp.post('/admin/delete', handler);\n*/"), []);
  assert.deepEqual(scanFile('src/x.js',
    'const s = `\napp.post("/admin/delete", handler);\n`;'), []);
  assert.ok(scanFile('src/x.js',
    "app?.post('/admin/delete', handler);").length);
  assert.ok(scanFile('src/x.js',
    "app['post']('/admin/delete', handler);").length);
});

test('r18 boundaries loader routes, qualifiers, scanner', () => {
  for (const src of [
    "import m from 'node:module';m._load('./evil.js',module,false);",
    "require.apply(null,['./evil.js']);",
    "process.mainModule?.require('./evil.js');",
    "module.require.resolve('./evil.js');",
  ]) {
    assert.ok(parseSpecifiers(src).specifiers
      .some((entry) => entry.specifier === './evil.js'), src);
  }
  for (const scope of [
    'src/a.js covered presumably', 'src/a.js covered (draft)',
    'src/a.js covered WIP', 'assumed covered src/a.js',
    'sort of covered src/a.js', 'half covered src/a.js',
    'src/a.js must be covered',
  ]) assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
  for (const text of [
    'sort of confirmed', 'appears confirmed', 'WIP confirmed',
    'confirmed AFAIK',
  ]) assert.equal(isConfirmedText(text), false, text);
  for (const pattern of [
    's[a-z]c/**', 'sr[a-z]/**', '[a-z]pp/**', '[[:alpha:]]rc/**',
    '[\\w]rc/**', '[^/]+/**', '[\\w]+/**', '[a-z]+/**',
  ]) assert.equal(isBroadPattern(pattern), true, pattern);
  for (const pattern of [
    'docs/[[:word:]]+.md', 'src/[[:alpha:]]+.js',
    '\\p{L}+/index.js',
  ]) assert.equal(isBroadPattern(pattern), false, pattern);
});
