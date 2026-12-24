'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { SECRET_NAME, expandBraces, isWholeTreePattern } = require('../scripts/lib.js');
const { scanFile } = require('../scripts/entry-points.js');
const { parseSpecifiers } = require('../scripts/boundaries.js');
const { scanSupplyChain } = require('../scripts/supply-chain.js');
const { scopeCovers } = require('../scripts/baseline.js');

test('r19 template routes, auth negation, scoped boundary', () => {
  assert.equal(scanFile('a.js', 'app.post(`/admin/delete`, handler)')[0].name, '/admin/delete');
  assert.equal(scanFile('a.js', "app.use(`/admin`, requireAdmin); app.post('/public/delete', h)")[0].classification, 'review-required');
  assert.equal(scanFile('a.js', "app.use('/admin', requireAdmin); app.post('/administrator/delete', h)")[0].classification, 'review-required');
  assert.equal(scanFile('a.js', "app.post('/admin/delete', { requireAuth: false }, h)")[0].classification, 'review-required');
  assert.equal(scanFile('a.js', "const requireAuth = false; app.use(requireAuth); app.post('/admin/delete', h)")[0].classification, 'review-required');
  assert.equal(scanFile('a.js', "const r = /['\"]/; app.post('/admin/delete', h)").length, 1);
  assert.equal(scanFile('a.js', "app?.['post']('/admin/delete', h)").length, 1);
  assert.equal(scanFile('a.js', "server?.tool('delete_user', h)").length, 1);
});

test('r19 boundaries createRequire assigned and variants', () => {
  for (const src of [
    "const req = createRequire(import.meta.url); req('./evil.js');",
    "const req = m.createRequire(__filename); req('./evil.js');",
    "m.createRequire(__filename)('./evil.js');",
    "createRequire(new URL(import.meta.url))('./evil.js');",
    "module?.require('./evil.js');",
    "process?.mainModule?.require('./evil.js');",
    "m?._load('./evil.js');",
    "Reflect.apply(module.require, null, ['./evil.js']);",
    "require.bind(null)('./evil.js');",
    "const L = m._load; L('./evil.js');",
  ]) assert.ok(parseSpecifiers(src).specifiers.some((e) => e.specifier === './evil.js'), src);
  assert.ok(!parseSpecifiers("function _load(x) {} _load('./evil.js');").specifiers.some((e) => e.specifier === './evil.js'));
});

test('r19 secret names: data secret, source code not', () => {
  for (const name of ['tokens.json', 'private_keys.json', 'service_accounts.json', 'api-key.json', 'apikey.json', 'password.json', 'signing-key.json', 'token.json']) assert.ok(SECRET_NAME.test(name), name);
  for (const name of ['auth-token.js', 'credential-store.js', 'secret-rotation.js', 'credentials.test.js', 'privateKey.tsx', 'clientSecret.js', 'token.py', 'foo.key.jsx']) assert.ok(!SECRET_NAME.test(name), name);
  assert.equal(expandBraces('{a}'.repeat(40)).length, 1);
});

test('r19 OSV malformed/case advisories never clean', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r19-'));
  try {
    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ dependencies: { lodash: '4.17.21' } }));
    fs.writeFileSync(path.join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { lodash: '4.17.21' } }, 'node_modules/lodash': { version: '4.17.21' } } }));
    const cases = [
      { vulns: [{ id: 'X', affected: 'garbage' }] },
      { vulns: [{ id: 'X' }] },
      { vulns: [{ id: 'X', affected: [] }] },
      { vulns: [{ id: 'X', affected: [{ package: { name: 'Lodash' }, versions: ['4.17.21'] }] }] },
      { vulns: [{ id: 'X', affected: [{ package: { name: ' lodash ' }, versions: ['4.17.21'] }] }] },
      { vulns: [{ id: 'X', affected: [{ package: { name: 'lodash' }, versions: [] }] }] },
    ];
    for (const osv of cases) {
      fs.writeFileSync(path.join(root, 'osv.json'), JSON.stringify(osv));
      assert.notEqual(scanSupplyChain(root, { osv: 'osv.json' }).verdict, 'clean', JSON.stringify(osv));
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('r19 scanner negation and qualifier synonyms', () => {
  assert.equal(isWholeTreePattern('[!s]rc/**'), false);
  assert.equal(isWholeTreePattern('\\p{L}rc/**'), true);
  for (const scope of ['src/a.js covered apparently', 'covered seemingly src/a.js', 'src/a.js covered TBC', 'is src/a.js covered']) assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
});
