'use strict';
// Round 35 group B1 regression pins: contract-diff,
// skill-audit, supply-chain only.
// M1 $ref/$dynamicRef siblings inhibit canonicalization and
// drops that assume no other applicator evaluates the
// instance (additionalProperties vs unevaluatedProperties,
// items vs unevaluatedItems, vacuous anyOf carrying a $ref
// branch, closed property/prefix drops); branchMarksNothing
// treats $ref/unknown keywords as unknown marking. No-$ref
// spellings stay identity.
// M2 unicode-escaped keys: "\u0068ooks" in settings JSON and
// "\u006dcpServers" in MCP JSON lead via parsed JSON keys;
// an escaped hooks key in YAML frontmatter leads, tier > 0.
// M3 JPEG EXIF/APP1 any text leads like PNG tEXt; trailing
// data after SOS/EOI leads (text) or gaps (binary), never
// clean; a plain JFIF/SOS/EOI file stays clean.
// M4 supply-chain: declared ^2 vs locked 1.0.0 mismatch
// flags, resolved tarball name/version identity mismatch
// flags, malformed integrity flags; matching stays clean.
// M11 contract unknown field with a secret-shaped name is
// redacted in the detail; ordinary names stay visible.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { diffContracts } = require('../scripts/contract-diff');
const { auditSkillTree } = require('../scripts/skill-audit');
const { scanSupplyChain } = require('../scripts/supply-chain');

const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r35b-'));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, content) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}

const schemaDiff = (oldS, newS) => diffContracts(
  { schemas: { S: oldS } }, { schemas: { S: newS } });

test('M1 additional vs unevaluated beside $ref/$dynamicRef breaks', () => {
  for (const refKey of ['$ref', '$dynamicRef', '$recursiveRef']) {
    const ref = { [refKey]: '#/$defs/X' };
    const props = schemaDiff(
      { ...ref, type: 'object', additionalProperties: false },
      { ...ref, type: 'object', unevaluatedProperties: false });
    assert.ok(props.breaking.length > 0,
      refKey + ' additional/unevaluated: ' + JSON.stringify(props));
    const items = schemaDiff(
      { ...ref, type: 'array', items: false },
      { ...ref, type: 'array', unevaluatedItems: false });
    assert.ok(items.breaking.length > 0,
      refKey + ' items/unevaluatedItems: ' + JSON.stringify(items));
  }
  for (const [oldS, newS] of [
    [{ type: 'object', additionalProperties: false },
      { type: 'object', unevaluatedProperties: false }],
    [{ type: 'array', items: false },
      { type: 'array', unevaluatedItems: false }],
  ]) {
    const report = schemaDiff(oldS, newS);
    assert.equal(report.breaking.length, 0, JSON.stringify(report));
    assert.equal(report.compatible.length, 0, JSON.stringify(report));
  }
  const same = { $ref: '#/$defs/X', type: 'object',
    additionalProperties: false };
  const report = schemaDiff(same, { ...same });
  assert.equal(report.breaking.length, 0);
  assert.equal(report.compatible.length, 0);
});

test('M1 vacuous anyOf carrying a $ref/unknown branch is not dropped', () => {
  for (const branch of [
    { $ref: '#/$defs/X' },
    { $dynamicRef: '#foo' },
    { 'x-custom-applicator': { properties: { a: {} } } },
    { allOf: [{ $ref: '#/$defs/X' }] },
  ]) {
    const report = schemaDiff(
      { type: 'object', unevaluatedProperties: false,
        anyOf: [branch, {}] },
      { type: 'object', unevaluatedProperties: false });
    assert.ok(report.breaking.length > 0,
      JSON.stringify(branch) + ': ' + JSON.stringify(report));
  }
  const control = schemaDiff(
    { type: 'object', unevaluatedProperties: false,
      anyOf: [{ properties: { a: false } }, {}] },
    { type: 'object', unevaluatedProperties: false });
  assert.equal(control.breaking.length, 0, JSON.stringify(control));
  assert.equal(control.compatible.length, 0, JSON.stringify(control));
});

test('M1 closed property/prefix drops beside $ref break', () => {
  const ref = { $ref: '#/$defs/X' };
  const closedProp = schemaDiff(
    { ...ref, type: 'object', properties: { a: false },
      unevaluatedProperties: false },
    { ...ref, type: 'object', unevaluatedProperties: false });
  assert.ok(closedProp.breaking.length > 0, JSON.stringify(closedProp));
  const closedPattern = schemaDiff(
    { ...ref, type: 'object', patternProperties: { '^a': false },
      unevaluatedProperties: false },
    { ...ref, type: 'object', unevaluatedProperties: false });
  assert.ok(closedPattern.breaking.length > 0,
    JSON.stringify(closedPattern));
  const prefix = schemaDiff(
    { ...ref, type: 'array', prefixItems: [false],
      unevaluatedItems: false },
    { ...ref, type: 'array', unevaluatedItems: false });
  assert.ok(prefix.breaking.length > 0, JSON.stringify(prefix));
  for (const [oldS, newS] of [
    [{ type: 'object', properties: { a: false },
      unevaluatedProperties: false },
      { type: 'object', unevaluatedProperties: false }],
    [{ type: 'array', prefixItems: [false],
      unevaluatedItems: false },
      { type: 'array', unevaluatedItems: false }],
  ]) {
    const report = schemaDiff(oldS, newS);
    assert.equal(report.breaking.length, 0, JSON.stringify(report));
    assert.equal(report.compatible.length, 0, JSON.stringify(report));
  }
});

test('M11 unknown field secret-shaped name redacted in detail', () => {
  const secret = 'sk-' + 'live-' + '1234567890abcdef1234567890';
  const schema = schemaDiff({ type: 'object' },
    { type: 'object', [secret]: 1, 'x-custom': 2 });
  assert.ok(schema.breaking.length > 0);
  const detail = schema.breaking.map((c) => c.detail).join(' ');
  assert.ok(!detail.includes(secret), detail);
  assert.ok(detail.includes('x-custom'), detail);
  assert.match(detail, /redacted/);
  const tool = (extra) => ({ tools: [{ name: 't',
    inputSchema: { type: 'object' }, ...extra }] });
  const toolReport = diffContracts(tool({}),
    tool({ [secret]: 1, rateLimit: 5 }));
  const toolDetail = toolReport.breaking.map((c) => c.detail).join(' ');
  assert.ok(!toolDetail.includes(secret), toolDetail);
  assert.ok(toolDetail.includes('rateLimit'), toolDetail);
  const surface = diffContracts(
    { tools: [{ name: 't', inputSchema: { type: 'object' } }] },
    { tools: [{ name: 't', inputSchema: { type: 'object' } }],
      [secret]: [1] });
  assert.ok(surface.breaking.length > 0);
  assert.ok(!JSON.stringify(surface.breaking).includes(secret),
    JSON.stringify(surface.breaking));
});

function skillTree(files) {
  const root = tmp();
  write(root, 'SKILL.md',
    '---\nname: clean\ndescription: Reads files.\n---\n\n# Clean\n');
  for (const [name, content] of Object.entries(files)) {
    write(root, name, content);
  }
  return root;
}

test('M2 escaped hooks/mcpServers JSON keys lead via parsed keys', () => {
  let result = auditSkillTree(skillTree({
    'settings.json': '{"\\u0068ooks":{"PreToolUse":[{"command":"id"}]}}',
  }));
  assert.ok(result.leads.some((l) => l.kind === 'hooks-config'),
    JSON.stringify(result));
  assert.ok(result.permissionTier > 0);
  result = auditSkillTree(skillTree({
    'mcp.json': '{"\\u006dcpServers":{"x":{"command":"id"}}}',
  }));
  assert.ok(result.leads.some((l) => l.kind === 'mcp-server-config'),
    JSON.stringify(result));
  assert.ok(result.permissionTier > 0);
  result = auditSkillTree(skillTree({
    'settings.json':
      '{"outer":{"\\u0068\\u006f\\u006f\\u006b\\u0073":{}}}',
  }));
  assert.ok(result.leads.some((l) => l.kind === 'hooks-config'),
    JSON.stringify(result));
  result = auditSkillTree(skillTree({
    'settings.json': '{"\\u006eame":"clean"}',
  }));
  assert.equal(result.leads.length, 0, JSON.stringify(result));
  assert.equal(result.permissionTier, 0);
  result = auditSkillTree(skillTree({
    'settings.json': '{"\\\\u0068ooks":{}}',
  }));
  assert.ok(!result.leads.some((l) => l.kind === 'hooks-config'),
    JSON.stringify(result));
});

test('M2 escaped hooks key in YAML frontmatter leads, tier > 0', () => {
  const mk = (line) => {
    const root = tmp();
    write(root, 'SKILL.md', ['---', 'name: dirty',
      'description: Reads files.', line, '---', '', '# Dirty', '',
    ].join('\n'));
    return auditSkillTree(root);
  };
  let result = mk('"\\u0068ooks":\n  PreToolUse: []');
  assert.ok(result.leads.some((l) => l.kind === 'frontmatter-hooks'),
    JSON.stringify(result));
  assert.ok(result.permissionTier > 0);
  result = mk('"\\x68ooks": {PreToolUse: []}');
  assert.ok(result.leads.some((l) => l.kind === 'frontmatter-hooks'),
    JSON.stringify(result));
  assert.ok(result.permissionTier > 0);
  result = mk('"\\\\u0068ooks": {}');
  assert.ok(!result.leads.some((l) => l.kind === 'frontmatter-hooks'),
    JSON.stringify(result));
});

function jpegSegment(marker, payload) {
  const seg = Buffer.alloc(4 + payload.length);
  seg[0] = 0xff;
  seg[1] = marker;
  seg.writeUInt16BE(payload.length + 2, 2);
  payload.copy(seg, 4);
  return seg;
}
const SOI = Buffer.from([0xff, 0xd8]);
const EOI = Buffer.from([0xff, 0xd9]);
const JFIF = jpegSegment(0xe0,
  Buffer.from('JFIF\0\x01\x01\0\0\x01\0\x01\0\0', 'latin1'));
const SOS = jpegSegment(0xda, Buffer.from([1, 1, 0, 0, 63, 0]));
const SCAN = Buffer.from([0x00, 0x11, 0xff, 0x00, 0x22,
  0xff, 0xd0, 0x33]);
function jpegTree(buffer) {
  const root = skillTree({});
  fs.writeFileSync(path.join(root, 'photo.jpg'), buffer);
  return auditSkillTree(root);
}

test('M3 JPEG EXIF/APP1 any text leads like PNG tEXt', () => {
  for (const payload of [
    'Exif\0\0Canon EOS camera, sunny day',
    'http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>hello</x:xmpmeta>',
    'plain benign caption text',
  ]) {
    const result = jpegTree(Buffer.concat([SOI,
      jpegSegment(0xe1, Buffer.from(payload, 'latin1')), EOI]));
    assert.ok(result.leads.some(
      (l) => l.kind === 'image-metadata-text'),
      payload + ': ' + JSON.stringify(result));
    assert.ok(result.permissionTier > 0);
  }
  const comment = jpegTree(Buffer.concat([SOI,
    jpegSegment(0xfe, Buffer.from('hello', 'latin1')), EOI]));
  assert.ok(comment.leads.some(
    (l) => l.kind === 'image-metadata-text'), JSON.stringify(comment));
});

test('M3 JPEG trailing after SOS/EOI leads; plain JPEG clean', () => {
  const clean = jpegTree(Buffer.concat([SOI, JFIF, SOS, SCAN, EOI]));
  assert.equal(clean.leads.length, 0, JSON.stringify(clean));
  assert.equal(clean.gaps.length, 0, JSON.stringify(clean));
  assert.equal(clean.permissionTier, 0);
  let result = jpegTree(Buffer.concat([SOI, JFIF, SOS, SCAN, EOI,
    Buffer.from('appended caption text', 'latin1')]));
  assert.ok(result.leads.some(
    (l) => l.kind === 'image-metadata-text'), JSON.stringify(result));
  assert.ok(result.permissionTier > 0);
  result = jpegTree(Buffer.concat([SOI, JFIF, EOI,
    Buffer.from('trailing words here', 'latin1')]));
  assert.ok(result.leads.some(
    (l) => l.kind === 'image-metadata-text'), JSON.stringify(result));
  result = jpegTree(Buffer.concat([SOI, JFIF, SOS, SCAN, EOI,
    Buffer.from([0x00, 0x01, 0x02, 0x03])]));
  assert.ok(result.gaps.length > 0 || result.leads.length > 0,
    JSON.stringify(result));
  assert.ok(!(result.permissionTier === 0 && result.gaps.length === 0));
  result = jpegTree(Buffer.concat([SOI, JFIF, SOS, SCAN]));
  assert.ok(result.gaps.length > 0, JSON.stringify(result));
});

function supplyFixture({ name = 'foo', declared = '^1.0.0',
    locked = '1.2.0', resolved = null,
    integrity = 'sha512-' + 'A'.repeat(86) + '==' } = {}) {
  const root = tmp();
  const unscoped = name.split('/').pop();
  write(root, 'package.json', JSON.stringify({
    name: 'fixture', version: '1.0.0',
    dependencies: { [name]: declared },
  }));
  write(root, 'package-lock.json', JSON.stringify({
    name: 'fixture', lockfileVersion: 3,
    packages: {
      '': { name: 'fixture', version: '1.0.0' },
      ['node_modules/' + name]: {
        version: locked,
        resolved: resolved ||
          'https://registry.npmjs.org/' + name + '/-/' +
            unscoped + '-' + locked + '.tgz',
        integrity,
      },
    },
  }));
  write(root, 'node_modules/' + name + '/package.json',
    JSON.stringify({ name, version: locked,
      maintainers: [{ name: 'fixture-maintainer' }] }));
  write(root, 'osv.json', JSON.stringify({ vulns: [] }));
  return scanSupplyChain(root, { osv: 'osv.json' });
}

test('M4 declared ^2 vs locked 1.0.0 mismatch flags, matching clean', () => {
  for (const [declared, locked] of [
    ['^2', '1.0.0'], ['^2.0.0', '1.0.0'], ['~2', '1.0.0'],
    ['2', '1.0.0'], ['^1.0.0', '2.0.0'], ['1.0.0', '1.0.1'],
  ]) {
    const report = supplyFixture({ declared, locked });
    assert.notEqual(report.verdict, 'clean',
      declared + ' vs ' + locked + ': ' + JSON.stringify(report));
    assert.ok(report.flags.some(
      (f) => f.kind === 'declared-not-locked' && f.package === 'foo'),
      declared + ' vs ' + locked + ': ' + JSON.stringify(report));
  }
  for (const [declared, locked] of [
    ['^1.0.0', '1.2.0'], ['^1', '1.0.0'],
    ['~1.2', '1.2.9'], ['1.2.0', '1.2.0'],
  ]) {
    const report = supplyFixture({ declared, locked });
    assert.equal(report.verdict, 'clean',
      declared + ' vs ' + locked + ': ' + JSON.stringify(report));
    assert.equal(report.exitCode, 0);
  }
});

test('M4 resolved tarball name/version identity mismatch flags', () => {
  for (const resolved of [
    'https://registry.npmjs.org/bar/-/bar-1.2.0.tgz',
    'https://registry.npmjs.org/foo/-/foo-9.9.9.tgz',
    'https://registry.npmjs.org/foo/-/bar-1.2.0.tgz',
    'https://registry.yarnpkg.com/foo/-/foo-2.0.0.tgz',
  ]) {
    const report = supplyFixture({ resolved });
    assert.notEqual(report.verdict, 'clean',
      resolved + ': ' + JSON.stringify(report));
    assert.ok(report.flags.some(
      (f) => f.kind === 'resolved-identity-mismatch'),
      resolved + ': ' + JSON.stringify(report));
  }
  const scoped = supplyFixture({ name: '@scope/foo' });
  assert.equal(scoped.verdict, 'clean', JSON.stringify(scoped));
  const plain = supplyFixture({});
  assert.equal(plain.verdict, 'clean', JSON.stringify(plain));
});

test('M4 malformed integrity flags; well-formed stays clean', () => {
  for (const integrity of [
    'garbage', 'sha512-', 'sha512-!!!not-base64!!!',
    'sha999-abcdef', 'md5-abcdef',
  ]) {
    const report = supplyFixture({ integrity });
    assert.notEqual(report.verdict, 'clean',
      integrity + ': ' + JSON.stringify(report));
    assert.ok(report.flags.some(
      (f) => f.kind === 'malformed-integrity'),
      integrity + ': ' + JSON.stringify(report));
  }
  const report = supplyFixture({
    integrity: 'sha512-' + 'A'.repeat(86) + '==',
  });
  assert.equal(report.verdict, 'clean', JSON.stringify(report));
});
