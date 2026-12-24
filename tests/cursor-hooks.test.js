const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  install,
  uninstall,
  installPonytail,
  uninstallPonytail,
  isLoupeHook,
  isPonytailHook,
  hooksPath,
  readConfig,
} = require('../scripts/cursor-hooks');

describe('cursor-hooks install/uninstall', () => {
  let temporaryDirectory;
  let previousCwd;

  beforeEach(() => {
    temporaryDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-hooks-'));
    previousCwd = process.cwd();
    process.chdir(temporaryDirectory);
    fs.mkdirSync(path.join(temporaryDirectory, '.cursor'), { recursive: true });
    fs.writeFileSync(
      path.join(temporaryDirectory, '.cursor', 'hooks.json'),
      JSON.stringify({
        version: 1,
        hooks: {
          sessionStart: [
            { command: 'node "C:/other/hooks/ponytail-activate.js"', timeout: 15 },
          ],
        },
      }, null, 2) + '\n',
    );
  });

  afterEach(() => {
    process.chdir(previousCwd);
    fs.rmSync(temporaryDirectory, { recursive: true, force: true });
  });

  it('resolves workspace-specific project scopes to that workspace hooks file', () => {
    const workspace = path.join(temporaryDirectory, 'nested-workspace');
    fs.mkdirSync(workspace, { recursive: true });
    const expected = path.join(workspace, '.cursor', 'hooks.json');
    assert.equal(hooksPath('project:' + workspace), expected);
    installPonytail('project:' + workspace);
    assert.equal(fs.existsSync(expected), true);
    assert.equal(
      Object.values(readConfig(path.join(temporaryDirectory, '.cursor', 'hooks.json')).hooks)
        .flat().some((entry) => isPonytailHook(entry)),
      false,
    );
    assert.throws(() => hooksPath('project:relative-workspace'), /absolute workspace path/);
    assert.throws(() => hooksPath('unexpected-scope'), /Unknown Cursor hook scope/);
  });

  it('merges Loupe hooks without removing foreign hooks', () => {
    const file = install('project');
    const config = readConfig(file);
    const commands = config.hooks.sessionStart.map((entry) => entry.command);
    assert.ok(commands.some((command) => command.includes('ponytail-activate')));
    assert.ok(commands.some((command) => /loupe-activate\.js/.test(command)));
    assert.ok(commands.every((command) => !command.includes('LOUPE_DIR')));
  });

  it('uninstall removes only Loupe hooks', () => {
    install('project');
    const file = uninstall('project');
    const config = readConfig(file);
    assert.equal(config.hooks.sessionStart.length, 1);
    assert.match(config.hooks.sessionStart[0].command, /ponytail/);
    assert.ok(!config.hooks.beforeSubmitPrompt);
  });

  it('detects Loupe and only bundled Ponytail hook entries', () => {
    assert.equal(isLoupeHook({ command: 'node "/x/hooks/loupe-activate.js"' }), false);
    assert.equal(isLoupeHook({ command: 'node "/x/loupe/hooks/loupe-activate.js"' }), true);
    assert.equal(isLoupeHook({ command: 'node "/x/hooks/ponytail-activate.js"' }), false);
    assert.equal(isPonytailHook({ command: 'node "C:/other/hooks/ponytail-activate.js"' }), false);
    assert.equal(isPonytailHook({
      command: 'node "C:/old/loupe/vendor/ponytail/hooks/ponytail-activate.js"',
    }), true);
  });

  it('installs bundled Ponytail hooks idempotently and preserves other vendors', () => {
    const file = path.join(temporaryDirectory, '.cursor', 'hooks.json');
    fs.writeFileSync(file, JSON.stringify({
      version: 1,
      hooks: {
        sessionStart: [
          { command: 'node "C:/other/hooks/other-vendor-activate.js"', timeout: 15 },
        ],
      },
    }, null, 2) + '\n');

    installPonytail('project');
    installPonytail('project');

    const config = readConfig(file);
    const commands = Object.values(config.hooks).flat().map((entry) => entry.command);
    assert.equal(commands.filter((command) => /ponytail-activate\.js/.test(command)).length, 1);
    assert.equal(commands.filter((command) => /ponytail-mode-tracker\.js/.test(command)).length, 1);
    assert.ok(commands.some((command) => command.includes('C:/other/hooks/other-vendor-activate.js')));
    assert.ok(commands.every((command) => !command.includes('PONYTAIL_DIR')));
    assert.equal(commands.filter((command) => isPonytailHook({ command })).length, 2);

    uninstallPonytail('project');
    const afterUninstall = readConfig(file);
    const remaining = Object.values(afterUninstall.hooks).flat();
    assert.ok(remaining.some((entry) => entry.command.includes('C:/other/hooks/other-vendor-activate.js')));
    assert.equal(remaining.some(isPonytailHook), false);
  });
});
