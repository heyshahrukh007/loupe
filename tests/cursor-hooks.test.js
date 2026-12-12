const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { install, uninstall, isLoupeHook, readConfig } = require('../scripts/cursor-hooks');

describe('cursor-hooks install/uninstall', () => {
  let tmp;
  let prevCwd;

  beforeEach(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-hooks-'));
    prevCwd = process.cwd();
    process.chdir(tmp);
    fs.mkdirSync(path.join(tmp, '.cursor'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, '.cursor', 'hooks.json'),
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
    process.chdir(prevCwd);
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it('merges loupe without removing foreign hooks', () => {
    const file = install('project');
    const config = readConfig(file);
    const cmds = config.hooks.sessionStart.map((e) => e.command);
    assert.ok(cmds.some((c) => c.includes('ponytail-activate')));
    assert.ok(cmds.some((c) => /loupe-activate\.js/.test(c)));
    assert.ok(cmds.every((c) => !c.includes('LOUPE_DIR')));
  });

  it('uninstall removes only loupe', () => {
    install('project');
    const file = uninstall('project');
    const config = readConfig(file);
    assert.equal(config.hooks.sessionStart.length, 1);
    assert.match(config.hooks.sessionStart[0].command, /ponytail/);
    assert.ok(!config.hooks.beforeSubmitPrompt);
  });

  it('detects loupe hook entries', () => {
    assert.equal(isLoupeHook({ command: 'node "/x/hooks/loupe-activate.js"' }), true);
    assert.equal(isLoupeHook({ command: 'node "/x/hooks/ponytail-activate.js"' }), false);
  });
});
