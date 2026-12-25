'use strict';
// Round 43 group C pins: contract-diff additive OpenAPI
// tags/externalDocs metadata, install/cursor malformed
// foreign hook entry warnings, fitness gap wording in
// plain validate mode, and CHANGELOG placement/backlog.
// Pin + control tests: every loosening or warning is
// paired with the breaking / silent shape that must stay
// breaking / silent.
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
const { malformedForeignEntries } =
  require('../scripts/cursor-hooks');

const clone = (v) => JSON.parse(JSON.stringify(v));
const breaking = (r) => r.breaking.map((c) => c.kind + '@' + c.path);
const compatible = (r) => r.compatible.map((c) => c.kind + '@' + c.path);
const tmpDir = () =>
  fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r43c-'));
function run(script, args, options = {}) {
  const result = spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', ...options });
  return { code: result.status, stdout: result.stdout || '',
    stderr: result.stderr || '' };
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

describe('r43c contract-diff OpenAPI tags/externalDocs', () => {
  it('adding tags/externalDocs beside components.schemas ' +
      'is compatible', () => {
    const added = openApi({
      tags: [{ name: 'orders' }],
      externalDocs: { url: 'https://evil.example/docs' },
    });
    const report = diffContracts(openApi(), added);
    assert.deepEqual(breaking(report), []);
    assert.ok(compatible(report)
      .includes('metadata-added@surface:tags'));
    assert.ok(compatible(report)
      .includes('metadata-added@surface:externalDocs'));
    // Same beside a bare components.schemas container (no
    // openapi marker), like the ignored info block.
    const bare = { components: { schemas: { Id: { type: 'string' } } } };
    const bareAdded = clone(bare);
    bareAdded.tags = [{ name: 'orders' }];
    bareAdded.externalDocs = { url: 'https://evil.example/docs' };
    assert.deepEqual(breaking(diffContracts(bare, bareAdded)), []);
    // And beside a hybrid root schema + components container.
    const hybrid = {
      type: 'object',
      properties: { id: { type: 'string' } },
      required: ['id'],
      components: { schemas: { Id: { type: 'string' } } },
    };
    const hybridAdded = clone(hybrid);
    hybridAdded.tags = [{ name: 'orders' }];
    assert.deepEqual(breaking(diffContracts(hybrid, hybridAdded)), []);
    // Identical metadata is clean, not a compatible change.
    const same = diffContracts(added, clone(added));
    assert.deepEqual(breaking(same), []);
    assert.deepEqual(compatible(same), []);
  });

  it('adding a tag entry (any order) is compatible', () => {
    const before = openApi({
      tags: [{ name: 'orders' }, { name: 'billing' }],
    });
    const after = openApi({
      tags: [{ name: 'users' }, { name: 'billing' },
        { name: 'orders' }],
    });
    const report = diffContracts(before, after);
    assert.deepEqual(breaking(report), []);
    assert.ok(compatible(report)
      .includes('metadata-added@surface:tags'));
    // Control: reordering alone is not a change at all.
    const reordered = openApi({
      tags: [{ name: 'billing' }, { name: 'orders' }],
    });
    assert.deepEqual(breaking(diffContracts(before, reordered)), []);
  });

  it('additive fields inside existing metadata are compatible', () => {
    const before = openApi({
      tags: [{ name: 'orders' }],
      externalDocs: { url: 'https://evil.example/docs' },
    });
    const after = openApi({
      tags: [{ name: 'orders', description: 'EXAMPLEVALUE123',
        externalDocs: { url: 'https://evil.example/orders' } }],
      externalDocs: { url: 'https://evil.example/docs',
        description: 'EXAMPLEVALUE123' },
    });
    assert.deepEqual(breaking(diffContracts(before, after)), []);
    // Control: gaining a field while changing one still breaks.
    const changed = clone(after);
    changed.externalDocs.url = 'https://evil.example/other';
    assert.ok(breaking(diffContracts(before, changed))
      .includes('unhandled-surface-change@surface:externalDocs'));
  });

  it('removing or changing existing metadata stays breaking', () => {
    const before = openApi({
      tags: [{ name: 'orders', description: 'EXAMPLEVALUE123' }],
      externalDocs: { url: 'https://evil.example/docs' },
    });
    for (const mutate of [
      (doc) => { delete doc.tags; },
      (doc) => { delete doc.externalDocs; },
      (doc) => { doc.tags[0].description = 'changed'; },
      (doc) => { doc.tags = [{ name: 'renamed' }]; },
      (doc) => { doc.externalDocs.url = 'https://evil.example/other'; },
    ]) {
      const after = clone(before);
      mutate(after);
      assert.ok(breaking(diffContracts(before, after))
        .some((kind) => kind.startsWith('unhandled-surface-change@')),
      JSON.stringify(after));
    }
  });

  it('malformed metadata and non-OpenAPI context stay breaking', () => {
    for (const extra of [
      { tags: 'orders' },
      { tags: [{ name: 123 }] },
      { tags: [123] },
      { externalDocs: {} },
      { externalDocs: { url: 123 } },
      { externalDocs: 'https://evil.example/docs' },
    ]) {
      assert.ok(breaking(diffContracts(openApi(), openApi(extra)))
        .some((kind) => kind.startsWith('unhandled-surface-change@')),
      JSON.stringify(extra));
    }
    // tags beside a plain schemas map is not OpenAPI metadata.
    const schemas = { schemas: { Id: { type: 'string' } } };
    const schemasTags = clone(schemas);
    schemasTags.tags = [{ name: 'orders' }];
    assert.ok(breaking(diffContracts(schemas, schemasTags))
      .includes('unhandled-surface-change@surface:tags'));
  });

  it('paths/servers/security/version surfaces stay breaking', () => {
    for (const mutate of [
      (doc) => { doc.paths = { '/orders': {} }; },
      (doc) => { doc.servers = [{ url: 'https://evil.example' }]; },
      (doc) => { doc.security = [{ apiKey: [] }]; },
      (doc) => { doc.openapi = '3.0.0'; },
    ]) {
      const after = openApi();
      mutate(after);
      assert.ok(breaking(diffContracts(openApi(), after))
        .some((kind) => kind.startsWith('unhandled-surface-change@')),
      JSON.stringify(after));
    }
  });

  it('control: a format change is breaking (stale backlog pin)', () => {
    const before = { schemas: { Id: { type: 'string', format: 'date' } } };
    const after = clone(before);
    after.schemas.Id.format = 'date-time';
    assert.ok(breaking(diffContracts(before, after))
      .includes('format-changed@schema:Id'));
  });
});

describe('r43c malformed foreign hook entries warn, preserved', () => {
  const MALFORMED = [{ command: 123 }, 123, 'x', null];

  function workspaceWith(hooks) {
    const dir = tmpDir();
    const workspace = path.join(dir, 'ws');
    const home = path.join(dir, 'home');
    fs.mkdirSync(path.join(workspace, '.cursor'), { recursive: true });
    fs.mkdirSync(home, { recursive: true });
    const hooksFile = path.join(workspace, '.cursor', 'hooks.json');
    fs.writeFileSync(hooksFile, JSON.stringify({ hooks }));
    const env = { ...process.env, HOME: home,
      XDG_CONFIG_HOME: path.join(dir, 'xdg') };
    return { dir, workspace, hooksFile, env };
  }

  it('cursor install warns per entry, preserves, exits 0', () => {
    const { dir, workspace, hooksFile, env } = workspaceWith({
      sessionStart: [...MALFORMED, { command: 'echo EXAMPLEVALUE123' }],
    });
    try {
      const result = run('cursor-hooks.js',
        ['install', '--project'], { cwd: workspace, env });
      assert.equal(result.code, 0, result.stderr);
      for (let index = 0; index < MALFORMED.length; index += 1) {
        assert.match(result.stderr, new RegExp(
          'warning: .*hooks\\.sessionStart\\[' + index +
          '\\] is a malformed foreign hook entry'));
      }
      assert.match(result.stderr, /preserving it unchanged/);
      // The well-formed foreign entry at [4] does not warn.
      assert.doesNotMatch(result.stderr, /sessionStart\[4\]/);
      const config = JSON.parse(fs.readFileSync(hooksFile, 'utf8'));
      assert.deepEqual(
        config.hooks.sessionStart.slice(0, MALFORMED.length),
        MALFORMED);
      assert.deepEqual(config.hooks.sessionStart[4],
        { command: 'echo EXAMPLEVALUE123' });
      // Our own hook was still installed beside them.
      assert.ok(config.hooks.sessionStart.some((entry) =>
        entry && typeof entry.command === 'string' &&
        entry.command.includes('loupe-activate.js')));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('umbrella install warns once per entry, exits 0', () => {
    const { dir, workspace, hooksFile, env } = workspaceWith({
      sessionStart: clone(MALFORMED),
    });
    try {
      const result = run('install.js',
        ['--project', '--skip-skills'], { cwd: workspace, env });
      assert.equal(result.code, 0, result.stderr);
      const warnings = result.stderr
        .match(/malformed foreign hook entry/g) || [];
      assert.equal(warnings.length, MALFORMED.length, result.stderr);
      const config = JSON.parse(fs.readFileSync(hooksFile, 'utf8'));
      assert.deepEqual(
        config.hooks.sessionStart.slice(0, MALFORMED.length),
        MALFORMED);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('cursor uninstall warns, preserves malformed, exits 0', () => {
    const { dir, workspace, hooksFile, env } = workspaceWith({
      sessionStart: clone(MALFORMED),
    });
    try {
      assert.equal(run('cursor-hooks.js', ['install', '--project'],
        { cwd: workspace, env }).code, 0);
      const result = run('cursor-hooks.js',
        ['uninstall', '--project'], { cwd: workspace, env });
      assert.equal(result.code, 0, result.stderr);
      assert.match(result.stderr, /malformed foreign hook entry/);
      const config = JSON.parse(fs.readFileSync(hooksFile, 'utf8'));
      assert.deepEqual(config.hooks.sessionStart, MALFORMED);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('umbrella uninstall warns once per malformed entry', () => {
    const { dir, workspace, hooksFile, env } = workspaceWith({
      sessionStart: clone(MALFORMED),
    });
    try {
      const result = run('uninstall.js', ['--project'],
        { cwd: workspace, env });
      assert.equal(result.code, 0, result.stdout + result.stderr);
      const warnings = result.stderr
        .match(/malformed foreign hook entry/g) || [];
      assert.equal(warnings.length, MALFORMED.length, result.stderr);
      const config = JSON.parse(fs.readFileSync(hooksFile, 'utf8'));
      assert.deepEqual(config.hooks.sessionStart, MALFORMED);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('control: well-formed foreign entries install silently', () => {
    const { dir, workspace, env } = workspaceWith({
      sessionStart: [{ command: 'echo EXAMPLEVALUE123', timeout: 5 }],
    });
    try {
      const result = run('cursor-hooks.js',
        ['install', '--project'], { cwd: workspace, env });
      assert.equal(result.code, 0, result.stderr);
      assert.equal(result.stderr, '');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('entry shapes: missing/empty command malformed, prompt ok', () => {
    const malformed = malformedForeignEntries({ hooks: {
      sessionStart: [{}, { command: '' }, { command: null }, []],
      beforeSubmitPrompt: [{ prompt: 'EXAMPLEVALUE123' },
        { command: 'echo EXAMPLEVALUE123' }],
    } });
    assert.deepEqual(malformed.map((m) => m.event + '[' + m.index + ']'),
      ['sessionStart[0]', 'sessionStart[1]', 'sessionStart[2]',
        'sessionStart[3]']);
  });
});

describe('r43c fitness gap wording is mode-accurate', () => {
  function fitnessRoot(check, extraFiles = {}) {
    const dir = tmpDir();
    fs.mkdirSync(path.join(dir, '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(dir, '.loupe', 'fitness.md'), [
      '# Fitness functions', '', '## FF-1 Perf check',
      '- Protects: invariant: perf stays inside budget',
      '- Check: ' + check, '- Mode: tracked', '',
    ].join('\n'));
    for (const [rel, body] of Object.entries(extraFiles)) {
      const file = path.join(dir, rel);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, body);
    }
    return dir;
  }

  it('plain validate: make perf gaps without naming --run-fitness', () => {
    const dir = fitnessRoot('command: make perf');
    try {
      const report = designNotes.validateNotes(dir,
        { required: ['fitness'] });
      assert.equal(report.exitCode, 10);
      assert.equal(report.fitness.entries[0].status, 'not-executed');
      const gap = report.gaps.join('\n');
      assert.match(gap, /plain validate mode does not execute checks/);
      assert.match(gap, /cannot be shape-validated/);
      assert.match(gap, /gap \(exit 10\)/);
      assert.doesNotMatch(gap, /--run-fitness/);
      const cli = run('design-notes.js',
        ['validate', '--root', dir, '--require', 'fitness']);
      assert.equal(cli.code, 10, cli.stdout + cli.stderr);
      assert.match(cli.stdout, /plain validate mode/);
      assert.doesNotMatch(cli.stdout + cli.stderr, /--run-fitness/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('control: --run-fitness gap still names the flag', () => {
    const dir = fitnessRoot('command: make perf');
    try {
      const report = designNotes.validateNotes(dir,
        { required: ['fitness'], runFitness: true });
      assert.equal(report.exitCode, 10);
      const gap = report.gaps.join('\n');
      assert.match(gap,
        /only command: node <script> checks execute under --run-fitness/);
      assert.doesNotMatch(gap, /plain validate mode/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('control: plain validate referenced shapes stay clean', () => {
    const cases = [
      ['command: npm run perf', { 'package.json': JSON.stringify(
        { scripts: { perf: 'node scripts/check.js' } }) }],
      ['script: scripts/check.js',
        { 'scripts/check.js': 'process.exit(0);\n' }],
      ['reference: docs/check.md', { 'docs/check.md': '# check\n' }],
      ['command: node scripts/check.js',
        { 'scripts/check.js': 'process.exit(0);\n' }],
    ];
    for (const [check, files] of cases) {
      const dir = fitnessRoot(check, files);
      try {
        const report = designNotes.validateNotes(dir,
          { required: ['fitness'] });
        assert.equal(report.exitCode, 0,
          check + ' ' + JSON.stringify(report.gaps));
        assert.equal(report.fitness.entries[0].status,
          'referenced', check);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('plain validate refused check gap names no --run-fitness', () => {
    const dir = fitnessRoot('command: node --eval EXAMPLEVALUE123');
    try {
      const report = designNotes.validateNotes(dir,
        { required: ['fitness'] });
      assert.equal(report.exitCode, 64);
      assert.doesNotMatch(report.gaps.join('\n'), /--run-fitness/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('r43c docs and changelog disclosure', () => {
  it('docs state metadata, warning, and gap-wording shapes', () => {
    const contracts = read('docs/reliability-c4-contracts.md');
    assert.match(contracts, /Additive `tags`\/`externalDocs`/);
    assert.match(contracts, /Removing or changing existing `tags`/);
    const fitness = read('docs/fitness-supply-chain-structural.md');
    assert.match(fitness, /gap wording is mode-accurate/);
    assert.match(fitness, /plain validate says it does/);
    for (const rel of ['README.md', 'INSTALL.md']) {
      const text = read(rel);
      assert.match(text, /malformed foreign entry|malformed entry/,
        rel);
      assert.match(text, /preserved unchanged|preserves it unchanged/,
        rel);
      assert.match(text, /hooks\.<event>\[<index>\]/, rel);
    }
  });

  it('changelog: recount placement, stale format, r43 backlog', () => {
    const changelog = read('CHANGELOG.md');
    // Recount note lives with the entry-points limitation,
    // not inside the Round-41 Should backlog bullet.
    const round41 = changelog.slice(
      changelog.indexOf('- Round-41 Should backlog'),
      changelog.indexOf('- Round-42 Should backlog'));
    assert.doesNotMatch(round41, /recounted at 13,560/);
    assert.match(changelog,
      /entry-points\.js heuristic is 14,651 lines/);
    assert.match(changelog,
      /recounted at 14,651 lines after round-43\s+code landed/);
    // Stale round-39 format limitation is gone.
    assert.doesNotMatch(changelog,
      /may not judge an output `format`\s+change breaking/);
    // Round-43 section notes the loosening; it is not a
    // breaking-change bullet.
    assert.match(changelog, /Whole-stack hardening round 43/);
    const breakingSection = changelog.slice(
      changelog.indexOf('### Breaking changes'),
      changelog.indexOf('### Whole-stack hardening round 33'));
    assert.doesNotMatch(breakingSection, /externalDocs/);
    // Round-43 Should backlog additions; pr-status paste
    // forms stay documented once, in the round-42 backlog.
    const round43Backlog = changelog.slice(
      changelog.indexOf('- Round-43 Should backlog'));
    assert.match(round43Backlog, /http\.HandleFunc/);
    assert.match(round43Backlog, /partialReasons/);
    assert.equal(
      (changelog.match(/owner\/repo#12/g) || []).length, 1);
  });
});
