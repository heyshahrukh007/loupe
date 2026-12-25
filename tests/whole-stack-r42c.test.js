'use strict';
// Round 42 group C pins: contract-diff hybrid root schema
// beside a named-schema container (M1), OpenAPI info
// metadata, fitness --run-fitness message honesty, and
// install malformed hooks.json exit 64. Pin + control
// tests: every loosening is paired with the breaking /
// invalid shape that must stay breaking / invalid.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const { diffContracts, Invalid } = require('../scripts/contract-diff');
const designNotes = require('../scripts/design-notes');
const { installErrorExitCode } = require('../scripts/install');

const clone = (v) => JSON.parse(JSON.stringify(v));
const breaking = (r) => r.breaking.map((c) => c.kind + '@' + c.path);
const compatible = (r) => r.compatible.map((c) => c.kind + '@' + c.path);
const tmpDir = () =>
  fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r42c-'));
function run(script, args, options = {}) {
  const result = spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', ...options });
  return { code: result.status, stdout: result.stdout || '',
    stderr: result.stderr || '' };
}

// The normal 2020-12 hybrid shape and its container twins.
function hybrid(container) {
  const root = {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'https://evil.example/root.json',
    type: 'object',
    properties: { id: { $ref: '#/$defs/Id' } },
    required: ['id'],
  };
  if (container === '$defs') root.$defs = { Id: { type: 'string' } };
  if (container === 'definitions') {
    root.$schema = 'http://json-schema.org/draft-07/schema#';
    root.properties.id = { $ref: '#/definitions/Id' };
    root.definitions = { Id: { type: 'string' } };
  }
  if (container === 'schemas') root.schemas = { Id: { type: 'string' } };
  if (container === 'components') {
    root.properties.id = { $ref: '#/components/schemas/Id' };
    root.components = { schemas: { Id: { type: 'string' } } };
  }
  return root;
}
const CONTAINERS = ['$defs', 'definitions', 'schemas', 'components'];
function addNamed(doc, container, name, schema) {
  if (container === 'components') doc.components.schemas[name] = schema;
  else doc[container][name] = schema;
}

describe('r42c M1 contract-diff hybrid root schema', () => {
  it('optional root field and root description are compatible', () => {
    for (const container of CONTAINERS) {
      const oldDoc = hybrid(container);
      const note = clone(oldDoc);
      note.properties.note = { type: 'string' };
      const noteReport = diffContracts(oldDoc, note);
      assert.deepEqual(breaking(noteReport), [], container);
      assert.ok(compatible(noteReport)
        .includes('field-added@schema:(root).note'), container);
      const desc = clone(oldDoc);
      desc.description = 'Root wording EXAMPLEVALUE123';
      const descReport = diffContracts(oldDoc, desc);
      assert.deepEqual(breaking(descReport), [], container);
      assert.ok(compatible(descReport)
        .includes('description-changed@schema:(root)'), container);
    }
  });

  it('identical hybrids clean; unused named schema compatible', () => {
    for (const container of CONTAINERS) {
      const oldDoc = hybrid(container);
      const same = diffContracts(oldDoc, clone(oldDoc));
      assert.deepEqual(breaking(same), [], container);
      assert.deepEqual(compatible(same), [], container);
      assert.equal(same.complete, true, container);
      assert.equal(same.inspected.oldSchemas, 2, container);
      const unused = clone(oldDoc);
      addNamed(unused, container, 'Extra', { type: 'number' });
      const report = diffContracts(oldDoc, unused);
      assert.deepEqual(breaking(report), [], container);
      assert.ok(compatible(report)
        .includes('schema-added@schema:Extra'), container);
    }
  });

  it('breaking root changes still break in hybrids', () => {
    for (const container of CONTAINERS) {
      const oldDoc = hybrid(container);
      const removed = clone(oldDoc);
      delete removed.properties.id;
      removed.required = [];
      assert.ok(breaking(diffContracts(oldDoc, removed))
        .includes('field-removed@schema:(root).id'), container);
      const narrowed = clone(oldDoc);
      narrowed.type = 'string';
      assert.ok(breaking(diffContracts(oldDoc, narrowed))
        .includes('type-changed@schema:(root)'), container);
      const relaxed = clone(oldDoc);
      relaxed.required = [];
      assert.deepEqual(breaking(diffContracts(oldDoc, relaxed)), [],
        container);
      assert.ok(breaking(diffContracts(relaxed, oldDoc))
        .includes('newly-required-input@schema:(root).id'), container);
      const identity = clone(oldDoc);
      identity.$id = 'https://evil.example/other.json';
      assert.ok(breaking(diffContracts(oldDoc, identity))
        .includes('schema-identity-changed@schema:(root)'), container);
    }
  });

  it('controls: bare, schema map, components-only, tool $defs', () => {
    const bare = { type: 'object',
      properties: { id: { type: 'string' } }, required: ['id'] };
    const bareNote = clone(bare);
    bareNote.properties.note = { type: 'string' };
    assert.deepEqual(breaking(diffContracts(bare, bareNote)), []);
    assert.deepEqual(breaking(diffContracts(
      { schemas: { S: bare } }, { schemas: { S: bareNote } })), []);
    assert.deepEqual(breaking(diffContracts(
      { components: { schemas: { S: bare } } },
      { components: { schemas: { S: bareNote } } })), []);
    const tool = { tools: [{ name: 'get_thing', inputSchema: {
      type: 'object',
      properties: { id: { $ref: '#/$defs/Id' } },
      required: ['id'], $defs: { Id: { type: 'string' } } } }] };
    const toolNote = clone(tool);
    toolNote.tools[0].inputSchema.properties.note = { type: 'string' };
    assert.deepEqual(breaking(diffContracts(tool, toolNote)), []);
  });

  it('shape transitions and empty containers', () => {
    const bare = { type: 'object',
      properties: { id: { type: 'string' } }, required: ['id'] };
    assert.deepEqual(breaking(diffContracts(bare,
      { ...clone(bare), $defs: { Extra: { type: 'number' } } })), []);
    assert.ok(compatible(diffContracts(
      { $defs: { Id: { type: 'string' } } }, hybrid('$defs')))
      .includes('schema-added@schema:(root)'));
    assert.ok(breaking(diffContracts(hybrid('$defs'),
      { $defs: { Id: { type: 'string' } } }))
      .includes('schema-removed@schema:(root)'));
    const emptyNote = { ...clone(bare), $defs: {} };
    emptyNote.properties.note = { type: 'string' };
    assert.deepEqual(breaking(diffContracts(
      { ...clone(bare), $defs: {} }, emptyNote)), []);
    assert.equal(diffContracts({ $defs: {} }, { $defs: {} })
      .complete, false);
    assert.deepEqual(breaking(diffContracts(
      { $defs: { Id: { type: 'string' } }, description: 'a' },
      { $defs: { Id: { type: 'string' } }, description: 'b' })), []);
    assert.throws(() => diffContracts(
      { description: 'a' }, { description: 'b' }), Invalid);
  });

  it('invalid and unclassified hybrid shapes stay loud', () => {
    const collision = hybrid('$defs');
    collision.$defs['(root)'] = { type: 'string' };
    assert.throws(() => diffContracts(collision, clone(collision)),
      /duplicate schema name \(root\)/);
    assert.throws(() => diffContracts(
      { type: 123, $defs: { Id: { type: 'string' } } },
      { type: 123, $defs: { Id: { type: 'string' } } }), Invalid);
    assert.throws(() => diffContracts(
      { schemas: { S: { type: 'string' } } }, { type: 123 }), Invalid);
    const unknown = hybrid('$defs');
    unknown['x-custom'] = 1;
    const unknown2 = clone(unknown);
    unknown2['x-custom'] = 2;
    assert.ok(breaking(diffContracts(unknown, unknown2))
      .includes('unhandled-schema-change@schema:(root)'));
    const nested = hybrid('components');
    nested.components.responses = { R: {} };
    const nested2 = clone(nested);
    nested2.components.responses = { R: { description: 'x' } };
    assert.ok(breaking(diffContracts(nested, nested2))
      .includes('unhandled-surface-change@surface:components.responses'));
    const manifest = {
      tools: [{ name: 'get_thing',
        inputSchema: { type: 'object', properties: {} } }],
      type: 'object', properties: { id: { type: 'string' } },
      $defs: { Id: { type: 'string' } } };
    const manifest2 = clone(manifest);
    manifest2.properties.note = { type: 'string' };
    assert.ok(breaking(diffContracts(manifest, manifest2))
      .includes('unhandled-surface-change@surface:properties'));
  });

  it('CLI: hybrid note exits 0, root removal exits 1', () => {
    const dir = tmpDir();
    try {
      const oldFile = path.join(dir, 'old.json');
      const newFile = path.join(dir, 'new.json');
      fs.writeFileSync(oldFile, JSON.stringify(hybrid('$defs')));
      const note = hybrid('$defs');
      note.properties.note = { type: 'string' };
      fs.writeFileSync(newFile, JSON.stringify(note));
      assert.equal(run('contract-diff.js', [oldFile, newFile]).code, 0);
      const removed = hybrid('$defs');
      delete removed.properties.id;
      removed.required = [];
      fs.writeFileSync(newFile, JSON.stringify(removed));
      assert.equal(run('contract-diff.js', [oldFile, newFile]).code, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('r42c contract-diff OpenAPI info metadata', () => {
  const openApi = () => ({
    openapi: '3.1.0', info: { title: 'Things', version: '1.0.0' },
    paths: {}, components: { schemas: { Id: { type: 'string' } } } });

  it('info.version bump alone is clean; schema change breaks', () => {
    const bump = openApi();
    bump.info.version = '1.0.1';
    const report = diffContracts(openApi(), bump);
    assert.deepEqual(breaking(report), []);
    assert.deepEqual(compatible(report), []);
    assert.equal(report.complete, true);
    const schemaChange = openApi();
    schemaChange.components.schemas.Id = { type: 'number' };
    assert.ok(breaking(diffContracts(openApi(), schemaChange))
      .includes('type-changed@schema:Id'));
    const swagger = { swagger: '2.0',
      info: { title: 'T', version: '1' }, paths: {},
      definitions: { Id: { type: 'string' } } };
    const swaggerBump = clone(swagger);
    swaggerBump.info.version = '2';
    assert.deepEqual(breaking(diffContracts(swagger, swaggerBump)), []);
    assert.deepEqual(breaking(diffContracts(
      { components: { schemas: { Id: { type: 'string' } } },
        info: { version: '1' } },
      { components: { schemas: { Id: { type: 'string' } } },
        info: { version: '2' } })), []);
  });

  it('controls: paths, version key, non-OpenAPI info break', () => {
    const paths = openApi();
    paths.paths = { '/things': { get: {} } };
    assert.ok(breaking(diffContracts(openApi(), paths))
      .includes('unhandled-surface-change@surface:paths'));
    const version = openApi();
    version.openapi = '3.0.0';
    assert.ok(breaking(diffContracts(openApi(), version))
      .includes('unhandled-surface-change@surface:openapi'));
    assert.ok(breaking(diffContracts(
      { schemas: { Id: { type: 'string' } }, info: { version: '1' } },
      { schemas: { Id: { type: 'string' } }, info: { version: '2' } }))
      .includes('unhandled-surface-change@surface:info'));
    const rootInfo = hybrid('$defs');
    rootInfo.info = { version: '1' };
    const rootInfo2 = clone(rootInfo);
    rootInfo2.info.version = '2';
    assert.ok(breaking(diffContracts(rootInfo, rootInfo2))
      .includes('unhandled-schema-change@schema:(root)'));
  });
});

describe('r42c fitness --run-fitness message honesty', () => {
  function fitnessRoot(check, extraFiles = {}) {
    const dir = tmpDir();
    fs.mkdirSync(path.join(dir, '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(dir, '.loupe', 'fitness.md'), [
      '# Fitness functions', '', '## FF-1 Sync check',
      '- Protects: invariant: copies stay in sync',
      '- Check: ' + check, '- Mode: tracked', '',
    ].join('\n'));
    for (const [rel, body] of Object.entries(extraFiles)) {
      const file = path.join(dir, rel);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, body);
    }
    return dir;
  }

  it('npm/script/reference gap exit 10 with honest message', () => {
    const cases = [
      ['command: npm run sync:check', { 'package.json': JSON.stringify(
        { scripts: { 'sync:check': 'node scripts/check.js' } }) }],
      ['script: scripts/check.js',
        { 'scripts/check.js': 'process.exit(0);\n' }],
      ['reference: docs/check.md', { 'docs/check.md': '# check\n' }],
    ];
    for (const [check, files] of cases) {
      const dir = fitnessRoot(check, files);
      try {
        const report = designNotes.validateNotes(dir,
          { required: ['fitness'], runFitness: true });
        assert.equal(report.exitCode, 10, check);
        assert.equal(report.fitness.entries[0].status,
          'not-executed', check);
        const gap = report.gaps.join('\n');
        assert.match(gap,
          /only command: node <script> checks execute/, check);
        assert.match(gap,
          /npm\/script:\/reference: checks are shape-validated only/,
          check);
        assert.match(gap, /gap \(exit 10\)/, check);
        assert.doesNotMatch(gap,
          /npm script checks are shape-validated/, check);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('control: command: node <script> executes and passes', () => {
    const dir = fitnessRoot('command: node scripts/check.js',
      { 'scripts/check.js': 'process.exit(0);\n' });
    try {
      const report = designNotes.validateNotes(dir,
        { required: ['fitness'], runFitness: true });
      assert.equal(report.exitCode, 0, JSON.stringify(report.gaps));
      assert.equal(report.fitness.entries[0].status, 'passed');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('CLI trust refusal and warning name the executable form', () => {
    const dir = fitnessRoot('command: npm run sync:check',
      { 'package.json': JSON.stringify(
        { scripts: { 'sync:check': 'node scripts/check.js' } }) });
    try {
      const refused = run('design-notes.js',
        ['validate', '--root', dir, '--require', 'fitness',
          '--run-fitness']);
      assert.equal(refused.code, 64);
      assert.match(refused.stderr,
        /executes only command: node <script> checks/);
      assert.match(refused.stderr, /they never execute/);
      const ran = run('design-notes.js',
        ['validate', '--root', dir, '--require', 'fitness',
          '--run-fitness', '--i-trust-this-repo']);
      assert.equal(ran.code, 10);
      assert.match(ran.stderr,
        /WARNING --run-fitness executes only command: node <script>/);
      assert.match(ran.stdout, /shape-validated only and gap/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('r42c install malformed hooks.json exit 64', () => {
  it('helper maps malformed shapes, keeps other failures at 1', () => {
    for (const message of [
      '/x/.cursor/hooks.json is not valid strict JSON (invalid ' +
        'JSON at position 3); comments and trailing commas (JSONC) ' +
        'are not supported; nothing was changed',
      '/x/.cursor/hooks.json must contain a JSON object; ' +
        'nothing was changed',
      '/x/.cursor/hooks.json: hooks must be an object; ' +
        'nothing was changed',
      '/x/.cursor/hooks.json: hooks.stop must be an array; ' +
        'nothing was changed',
    ]) {
      assert.equal(installErrorExitCode(new Error(message)), 64, message);
    }
    const duplicate = new Error('duplicate JSON key');
    duplicate.exitCode = 64;
    assert.equal(installErrorExitCode(duplicate), 64);
    assert.equal(installErrorExitCode(
      new Error('vendor/ponytail is missing')), 1);
    assert.equal(installErrorExitCode(
      new Error('/x/.cursor/hooks.json must be a regular file; ' +
        'nothing was changed')), 1);
    assert.equal(installErrorExitCode(null), 1);
  });

  it('CLI exits 64 and leaves malformed hooks.json unchanged', () => {
    const bodies = [
      '{\n  // hand-edited\n  "version": 1, "hooks": {}\n}\n',
      '{"version": 1, "hooks": {},}\n',
      '[1, 2]\n',
      '{"hooks": []}\n',
      '{"hooks": {"stop": {}}}\n',
    ];
    for (const body of bodies) {
      const dir = tmpDir();
      try {
        const workspace = path.join(dir, 'ws');
        const home = path.join(dir, 'home');
        fs.mkdirSync(path.join(workspace, '.cursor'),
          { recursive: true });
        fs.mkdirSync(home, { recursive: true });
        const hooksFile = path.join(workspace, '.cursor', 'hooks.json');
        fs.writeFileSync(hooksFile, body);
        const result = run('install.js',
          ['--project', '--skip-skills'], {
            cwd: workspace,
            env: { ...process.env, HOME: home,
              XDG_CONFIG_HOME: path.join(dir, 'xdg') } });
        assert.equal(result.code, 64, body + result.stderr);
        assert.equal(fs.readFileSync(hooksFile, 'utf8'), body);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });
});

describe('r42c docs and changelog disclosure', () => {
  it('contract and fitness docs state the fixed shapes', () => {
    const contracts = read('docs/reliability-c4-contracts.md');
    assert.match(contracts, /hybrid root/);
    assert.match(contracts, /adding an optional root/);
    assert.match(contracts, /info\.version` bump alone/);
    const fitness = read('docs/fitness-supply-chain-structural.md');
    assert.match(fitness,
      /Only `command: node <script>` is an executable check form/);
    assert.match(fitness, /shape-validated only and gap \(exit 10\)/);
    assert.match(read('README.md'),
      /install exits \*\*64\*\* naming your `hooks\.json`/);
  });

  it('changelog: breaking, narrowed claim, Should backlog', () => {
    const changelog = read('CHANGELOG.md');
    assert.match(changelog,
      /Install malformed `hooks\.json` exits 64\*\* \(was 1\)/);
    assert.match(changelog, /Whole-stack hardening round 42/);
    assert.doesNotMatch(changelog, /valid in every\s+prose field/);
    assert.match(changelog,
      /noun-phrase shapes the placeholder check/);
    assert.match(changelog, /forms stay invalid/);
    assert.match(changelog, /Round-42 Should backlog/);
    assert.match(changelog, /`#12` and `owner\/repo#12`/);
    assert.match(changelog, /ignores the whole `info` block/);
    // entry-points figure recounted at 87c3683: unchanged.
    assert.match(changelog, /entry-points\.js heuristic is 15,628/);
  });
});
