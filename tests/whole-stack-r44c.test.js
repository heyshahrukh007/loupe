'use strict';
// Round 44 group C pins: contract-diff OpenAPI-shaped
// zero-schema consistency, unused nested $defs, accurate
// metadata kinds; fitness pnpm/yarn/bun script checks and
// bold/checkbox field labels; stack-classify malformed
// manifest shape checks; design-notes --allow-partial
// zero-notes exception; install/cursor non-numeric
// hooks.json version warning. Pin + control tests: every
// loosening is paired with the breaking / gap / silent
// shape that must stay breaking / gapped / silent.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const { diffContracts } = require('../scripts/contract-diff');
const designNotes = require('../scripts/design-notes');
const { classify } = require('../scripts/stack-classify');

const clone = (v) => JSON.parse(JSON.stringify(v));
const breaking = (r) => r.breaking.map((c) => c.kind + '@' + c.path);
const compatible = (r) => r.compatible.map((c) => c.kind + '@' + c.path);
const tmpDir = () =>
  fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r44c-'));
function run(script, args, options = {}) {
  const result = spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', ...options });
  return { code: result.status, stdout: result.stdout || '',
    stderr: result.stderr || '' };
}
function writeFiles(dir, files) {
  for (const [rel, body] of Object.entries(files)) {
    const file = path.join(dir, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, body);
  }
  return dir;
}

function openApi(extra = {}) {
  return {
    openapi: '3.1.0',
    info: { title: 'T', version: '1.0.0' },
    paths: {},
    components: { schemas: { Id: { type: 'string' } } },
    ...extra,
  };
}

describe('r44c contract-diff OpenAPI-shaped zero schemas', () => {
  it('inline-only / components-only / empty schemas all ' +
      'exit 10 zero-inspected, never 64 or clean', () => {
    const shapes = [
      { info: { title: 'T', version: '1' },
        paths: { '/orders': { get: { responses: {} } } } },
      { openapi: '3.1.0', info: { title: 'T', version: '1' },
        paths: {} },
      { components: { responses: {} } },
      { components: { schemas: {} } },
      { components: {} },
    ];
    for (const shape of shapes) {
      const report = diffContracts(shape, clone(shape));
      assert.equal(report.complete, false, JSON.stringify(shape));
      assert.ok(report.gaps.some((gap) =>
        gap.includes('zero contract items inspected')),
      JSON.stringify(shape));
      assert.deepEqual(breaking(report), [], JSON.stringify(shape));
    }
    // CLI: self-diff of an inline-only document exits 10.
    const dir = tmpDir();
    try {
      const file = path.join(dir, 'inline.json');
      fs.writeFileSync(file, JSON.stringify(shapes[0]));
      const result = run('contract-diff.js', [file, file]);
      assert.equal(result.code, 10, result.stdout + result.stderr);
      assert.match(result.stdout, /zero contract items inspected/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('controls: unrecognized shape still 64; paths change ' +
      'still breaking; real schemas still inspected', () => {
    assert.throws(() => diffContracts({ nope: true }, openApi()),
      /unrecognized snapshot shape/);
    const inline = { info: { title: 'T', version: '1' }, paths: {} };
    const moved = clone(inline);
    moved.paths = { '/orders': {} };
    assert.ok(breaking(diffContracts(inline, moved))
      .includes('unhandled-surface-change@surface:paths'));
    const report = diffContracts(openApi(), openApi());
    assert.equal(report.complete, true);
    assert.deepEqual(breaking(report), []);
  });
});

describe('r44c contract-diff unused nested $defs', () => {
  const tool = () => ({ tools: [{
    name: 'get_order',
    inputSchema: { type: 'object',
      properties: { id: { type: 'string' } }, required: ['id'] },
    outputSchema: { type: 'object',
      properties: { id: { type: 'string' } }, required: ['id'] },
  }] });

  it('unused $defs/definitions added to input/output ' +
      'schemas is compatible', () => {
    const after = tool();
    after.tools[0].inputSchema.$defs =
      { Extra: { type: 'number' } };
    after.tools[0].outputSchema.definitions =
      { Extra: { type: 'number' } };
    const report = diffContracts(tool(), after);
    assert.deepEqual(breaking(report), []);
    assert.ok(compatible(report).some((kind) =>
      kind.startsWith('unused-defs-added@')));
    // Adding beside an existing unused definition, and an
    // empty container, are likewise compatible.
    const more = clone(after);
    more.tools[0].inputSchema.$defs.More = { type: 'boolean' };
    assert.deepEqual(breaking(diffContracts(after, more)), []);
    const empty = tool();
    empty.tools[0].inputSchema.$defs = {};
    assert.deepEqual(breaking(diffContracts(tool(), empty)), []);
  });

  it('controls: used, changed, removed, or anchored ' +
      'definitions still break', () => {
    // Used: a property now $refs the added definition.
    const used = tool();
    used.tools[0].inputSchema.properties.id =
      { $ref: '#/$defs/Id' };
    used.tools[0].inputSchema.$defs = { Id: { type: 'string' } };
    assert.ok(breaking(diffContracts(tool(), used)).length > 0);
    // A pre-existing dangling $ref the addition satisfies is
    // a used definition, not an unused one.
    const dangling = tool();
    dangling.tools[0].inputSchema.properties.id =
      { $ref: '#/$defs/Id' };
    const satisfied = clone(dangling);
    satisfied.tools[0].inputSchema.$defs =
      { Id: { type: 'string' } };
    assert.ok(breaking(diffContracts(dangling, satisfied))
      .some((kind) => kind.startsWith('unhandled-schema-change@')));
    // Changed and removed definitions stay unhandled.
    const withDefs = tool();
    withDefs.tools[0].inputSchema.$defs =
      { Extra: { type: 'number' } };
    const changed = clone(withDefs);
    changed.tools[0].inputSchema.$defs.Extra = { type: 'string' };
    assert.ok(breaking(diffContracts(withDefs, changed))
      .some((kind) => kind.startsWith('unhandled-schema-change@')));
    assert.ok(breaking(diffContracts(withDefs, tool()))
      .some((kind) => kind.startsWith('unhandled-schema-change@')));
    // Anchored definitions are referenceable from outside
    // the subtree, so not provably unused.
    const anchored = tool();
    anchored.tools[0].inputSchema.$defs =
      { Extra: { $anchor: 'extra', type: 'number' } };
    assert.ok(breaking(diffContracts(tool(), anchored))
      .some((kind) => kind.startsWith('unhandled-schema-change@')));
  });
});

describe('r44c contract-diff metadata kinds are accurate', () => {
  it('tag reorder is metadata-reordered, description-add ' +
      'is metadata-extended, new entry is metadata-added', () => {
    const before = openApi({
      tags: [{ name: 'orders' }, { name: 'billing' }],
      externalDocs: { url: 'https://evil.example/docs' },
    });
    const reordered = clone(before);
    reordered.tags.reverse();
    const reorderReport = diffContracts(before, reordered);
    assert.deepEqual(breaking(reorderReport), []);
    assert.deepEqual(compatible(reorderReport),
      ['metadata-reordered@surface:tags']);
    const described = clone(before);
    described.tags[0].description = 'EXAMPLEVALUE123';
    described.externalDocs.description = 'EXAMPLEVALUE123';
    const describedReport = diffContracts(before, described);
    assert.deepEqual(breaking(describedReport), []);
    assert.ok(compatible(describedReport)
      .includes('metadata-extended@surface:tags'));
    assert.ok(compatible(describedReport)
      .includes('metadata-extended@surface:externalDocs'));
    assert.ok(!compatible(describedReport)
      .some((kind) => kind.startsWith('metadata-added@')));
    const added = clone(before);
    added.tags.push({ name: 'users' });
    assert.ok(compatible(diffContracts(before, added))
      .includes('metadata-added@surface:tags'));
  });

  it('controls: x-tagGroups/jsonSchemaDialects stay ' +
      'breaking surfaces (backlog, not metadata)', () => {
    for (const extra of [
      { 'x-tagGroups': [{ name: 'g', tags: ['orders'] }] },
      { jsonSchemaDialects: { default: 'https://evil.example' } },
    ]) {
      assert.ok(breaking(diffContracts(openApi(), openApi(extra)))
        .some((kind) => kind.startsWith('unhandled-surface-change@')),
      JSON.stringify(extra));
    }
  });
});

describe('r44c fitness package-manager script checks', () => {
  function fitnessRoot(check, scripts) {
    const dir = tmpDir();
    return writeFiles(dir, {
      '.loupe/fitness.md': [
        '# Fitness functions', '', '## FF-1 Perf check',
        '- Protects: invariant: perf stays inside budget',
        '- Check: ' + check, '- Mode: tracked', '',
      ].join('\n'),
      'package.json': JSON.stringify({ scripts }),
    });
  }

  it('pnpm/yarn/bun script forms shape-validate like npm', () => {
    const forms = ['pnpm run perf', 'pnpm perf', 'pnpm test',
      'yarn run perf', 'yarn perf', 'yarn test',
      'bun run perf', 'npm run perf', 'npm test'];
    for (const form of forms) {
      const dir = fitnessRoot('command: ' + form,
        { perf: 'node scripts/check.js',
          test: 'node scripts/check.js' });
      try {
        const report = designNotes.validateNotes(dir,
          { required: ['fitness'] });
        assert.equal(report.exitCode, 0,
          form + ' ' + JSON.stringify(report.gaps));
        assert.equal(report.fitness.entries[0].status,
          'referenced', form);
        // Under --run-fitness: shape-validated only, gap 10.
        const ran = designNotes.validateNotes(dir,
          { required: ['fitness'], runFitness: true });
        assert.equal(ran.exitCode, 10, form);
        assert.equal(ran.fitness.entries[0].status,
          'not-executed', form);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('controls: missing script drifts; manager verbs, ' +
      'bun test, and node check.ts gap unknown-shape', () => {
    for (const form of ['pnpm run missing', 'yarn missing',
      'bun run missing']) {
      const dir = fitnessRoot('command: ' + form,
        { perf: 'node scripts/check.js' });
      try {
        const report = designNotes.validateNotes(dir,
          { required: ['fitness'] });
        assert.equal(report.fitness.entries[0].status, 'drift',
          form);
        assert.ok(report.findings.some((finding) =>
          finding.ruleId === 'fitness-missing-check'), form);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
    for (const form of ['pnpm install', 'yarn add left-pad',
      'bun test', 'node scripts/check.ts']) {
      const dir = fitnessRoot('command: ' + form,
        { perf: 'node scripts/check.js',
          test: 'node scripts/check.js',
          install: 'node scripts/check.js' });
      try {
        const report = designNotes.validateNotes(dir,
          { required: ['fitness'] });
        assert.equal(report.exitCode, 10, form);
        assert.equal(report.fitness.entries[0].status,
          'not-executed', form);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });
});

describe('r44c fitness bold/checkbox field labels', () => {
  function fitnessRoot(lines) {
    const dir = tmpDir();
    return writeFiles(dir, {
      '.loupe/fitness.md': [
        '# Fitness functions', '', '## FF-1 Sync check',
        ...lines, '',
      ].join('\n'),
      'scripts/check.js': 'process.exit(0);\n',
    });
  }

  it('bold labels and checkbox bullets parse as fields', () => {
    const variants = [
      ['- **Protects:** invariant: copies stay in sync',
        '- **Check:** command: node scripts/check.js',
        '- **Mode:** tracked'],
      ['- **Protects**: invariant: copies stay in sync',
        '- **Check**: command: node scripts/check.js',
        '- **Mode**: tracked'],
      ['- [ ] Protects: invariant: copies stay in sync',
        '- [x] Check: command: node scripts/check.js',
        '- [ ] Mode: tracked'],
    ];
    for (const lines of variants) {
      const dir = fitnessRoot(lines);
      try {
        const report = designNotes.validateNotes(dir,
          { required: ['fitness'] });
        assert.equal(report.exitCode, 0,
          lines[0] + ' ' + JSON.stringify(report.errors));
        assert.equal(report.fitness.entries[0].mode, 'tracked');
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('controls: bold duplicate Mode and missing Mode ' +
      'still error accurately', () => {
    const duplicate = fitnessRoot([
      '- Protects: invariant: copies stay in sync',
      '- Check: command: node scripts/check.js',
      '- Mode: blocking',
      '- **Mode:** tracked',
    ]);
    try {
      const report = designNotes.validateNotes(duplicate,
        { required: ['fitness'] });
      assert.equal(report.exitCode, 64);
      assert.ok(report.errors.some((error) =>
        error.includes('duplicate field "Mode"')));
    } finally {
      fs.rmSync(duplicate, { recursive: true, force: true });
    }
    const noMode = fitnessRoot([
      '- **Protects:** invariant: copies stay in sync',
      '- **Check:** command: node scripts/check.js',
    ]);
    try {
      const report = designNotes.validateNotes(noMode,
        { required: ['fitness'] });
      assert.equal(report.exitCode, 64);
      assert.ok(report.errors.some((error) =>
        error.includes('needs "- Mode: blocking"')));
    } finally {
      fs.rmSync(noMode, { recursive: true, force: true });
    }
  });
});

describe('r44c stack-classify malformed manifests gap', () => {
  function classifyFiles(files) {
    const dir = tmpDir();
    try {
      writeFiles(dir, { 'src/index.js': 'console.log(1);\n',
        ...files });
      return classify(dir);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it('malformed pyproject/Cargo/go.mod/composer exit ' +
      'incomplete like package.json', () => {
    const malformed = [
      ['pyproject.toml', 'this is not toml !!!\n'],
      ['pyproject.toml', '[project\nname = "x"\n'],
      ['Cargo.toml', '[package\nname = \n'],
      ['Cargo.toml', 'name = "x"\n'],
      ['go.mod', 'hello world !!!\n'],
      ['go.mod', 'require example.com/x v1.0.0\n'],
      ['composer.json', '{not json'],
      ['composer.json', '{"require": ["laravel/framework"]}'],
      ['package.json', '{not json'],
    ];
    for (const [file, body] of malformed) {
      const report = classifyFiles({ [file]: body });
      assert.equal(report.complete, false, file + ': ' + body);
      assert.ok(report.gaps.some((gap) =>
        gap.includes('manifest') && gap.includes(file)),
      file + ' ' + JSON.stringify(report.gaps));
    }
  });

  it('controls: well-formed manifests classify complete', () => {
    const good = [
      ['pyproject.toml',
        '[project]\nname = "x"\ndependencies = [\n' +
        '  "django>=5",\n]\n'],
      ['Cargo.toml',
        '[package]\nname = "x"\nversion = "0.1.0"\n\n' +
        '[dependencies]\naxum = "0.7"\n'],
      ['go.mod',
        'module example.com/x\n\ngo 1.22\n\nrequire (\n' +
        '\tgithub.com/gin-gonic/gin v1.9.1\n)\n'],
      ['composer.json',
        JSON.stringify({ require: { 'laravel/framework': '^11' } })],
    ];
    for (const [file, body] of good) {
      const report = classifyFiles({ [file]: body });
      assert.equal(report.complete, true,
        file + ' ' + JSON.stringify(report.gaps));
    }
  });
});

describe('r44c design-notes --allow-partial zero notes', () => {
  it('zero inspected still exits 10; partial with a note ' +
      'inspected exits 0', () => {
    const empty = tmpDir();
    try {
      const result = run('design-notes.js',
        ['validate', '--root', empty, '--allow-partial']);
      assert.equal(result.code, 10, result.stdout + result.stderr);
      assert.match(result.stdout, /zero design notes inspected/);
    } finally {
      fs.rmSync(empty, { recursive: true, force: true });
    }
    const partial = tmpDir();
    try {
      writeFiles(partial, {
        '.loupe/fitness.md': [
          '# Fitness functions', '', '## FF-1 Sync check',
          '- Protects: invariant: copies stay in sync',
          '- Check: reference: README.md',
          '- Mode: tracked', '',
        ].join('\n'),
        'README.md': '# fixture\n',
      });
      const result = run('design-notes.js',
        ['validate', '--root', partial, '--allow-partial']);
      assert.equal(result.code, 0, result.stdout + result.stderr);
    } finally {
      fs.rmSync(partial, { recursive: true, force: true });
    }
  });
});

describe('r44c hooks.json non-numeric version warns', () => {
  function workspaceWith(config) {
    const dir = tmpDir();
    const workspace = path.join(dir, 'ws');
    const home = path.join(dir, 'home');
    fs.mkdirSync(path.join(workspace, '.cursor'),
      { recursive: true });
    fs.mkdirSync(home, { recursive: true });
    const hooksFile = path.join(workspace, '.cursor', 'hooks.json');
    fs.writeFileSync(hooksFile, JSON.stringify(config));
    const env = { ...process.env, HOME: home,
      XDG_CONFIG_HOME: path.join(dir, 'xdg') };
    return { dir, workspace, hooksFile, env };
  }

  it('version "1" warns, is preserved, exits 0 ' +
      '(cursor and umbrella install)', () => {
    for (const scriptArgs of [
      ['cursor-hooks.js', ['install', '--project']],
      ['install.js', ['--project', '--skip-skills']],
    ]) {
      const { dir, workspace, hooksFile, env } = workspaceWith({
        version: '1',
        hooks: { sessionStart: [{ command: 'echo EXAMPLEVALUE123' }] },
      });
      try {
        const result = run(scriptArgs[0], scriptArgs[1],
          { cwd: workspace, env });
        assert.equal(result.code, 0,
          scriptArgs[0] + ' ' + result.stderr);
        const warnings = result.stderr
          .match(/"version" is not a number/g) || [];
        assert.equal(warnings.length, 1, result.stderr);
        assert.match(result.stderr, /preserving it unchanged/);
        const config = JSON.parse(fs.readFileSync(hooksFile, 'utf8'));
        assert.equal(config.version, '1');
        assert.deepEqual(config.hooks.sessionStart[0],
          { command: 'echo EXAMPLEVALUE123' });
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('controls: numeric or absent version installs silently', () => {
    for (const config of [
      { version: 1, hooks: { sessionStart: [
        { command: 'echo EXAMPLEVALUE123' }] } },
      { hooks: { sessionStart: [
        { command: 'echo EXAMPLEVALUE123' }] } },
    ]) {
      const { dir, workspace, hooksFile, env } =
        workspaceWith(config);
      try {
        const result = run('cursor-hooks.js',
          ['install', '--project'], { cwd: workspace, env });
        assert.equal(result.code, 0, result.stderr);
        assert.equal(result.stderr, '');
        const written = JSON.parse(
          fs.readFileSync(hooksFile, 'utf8'));
        assert.equal(written.version, 1);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });
});

describe('r44c docs and changelog disclosure', () => {
  it('docs state the new shapes and backlog gaps', () => {
    const contracts = read('docs/reliability-c4-contracts.md');
    assert.match(contracts, /metadata-reordered/);
    assert.match(contracts, /metadata-extended/);
    assert.match(contracts, /zero items, so it exits 10/);
    assert.match(contracts, /unused-defs-added/);
    assert.match(contracts, /x-tagGroups/);
    assert.match(contracts, /jsonSchemaDialects/);
    assert.match(contracts,
      /--allow-partial`[\s\S]*zero notes inspected/);
    const fitness = read('docs/fitness-supply-chain-structural.md');
    assert.match(fitness, /pnpm run <name>/);
    assert.match(fitness, /bun run <name>/);
    assert.match(fitness, /\*\*Protects:\*\*/);
    assert.match(fitness, /node\s+check\.ts/);
    const evalHarness = read('docs/eval-harness.md');
    assert.match(evalHarness, /composer\.json` strict JSON/);
    assert.match(evalHarness, /routed by presence and dependency tokens only/);
    for (const rel of ['README.md', 'INSTALL.md']) {
      const text = read(rel);
      assert.match(text, /non-numeric top-level `version`/, rel);
      assert.match(text, /preserved unchanged/, rel);
    }
  });

  it('changelog: round-44 group C, backlog, figure kept', () => {
    const changelog = read('CHANGELOG.md');
    assert.match(changelog, /Whole-stack hardening round 44/);
    const round44 = changelog.slice(
      changelog.indexOf('### Whole-stack hardening round 44'),
      changelog.indexOf('### Whole-stack hardening round 32'));
    assert.match(round44, /Group C:/);
    assert.match(round44, /whole-stack-r44c\.test\.js/);
    const backlog = changelog.slice(
      changelog.indexOf('- Round-44 Should backlog'));
    assert.match(backlog, /x-tagGroups/);
    assert.match(backlog, /jsonSchemaDialects/);
    assert.match(backlog, /node check\.ts/);
    assert.match(changelog,
      /entry-points\.js heuristic is 15,628 lines/);
  });
});
