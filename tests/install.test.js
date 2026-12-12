const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { setPonytailDefaultMode, getPonytailConfigPath } = require('../scripts/ponytail-config');
const { uninstall, install, readConfig } = require('../scripts/cursor-hooks');
const { PONYTAIL_HOOKS } = require('../scripts/install');

describe('ponytail defaultMode writer', () => {
  let prevXdg;
  let dir;

  beforeEach(() => {
    prevXdg = process.env.XDG_CONFIG_HOME;
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-pony-cfg-'));
    process.env.XDG_CONFIG_HOME = dir;
  });

  afterEach(() => {
    if (prevXdg === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = prevXdg;
  });

  it('writes defaultMode full', () => {
    const cfgPath = setPonytailDefaultMode('full');
    assert.equal(cfgPath, getPonytailConfigPath());
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    assert.equal(cfg.defaultMode, 'full');
  });

  it('merges with existing config', () => {
    const cfgPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
    fs.writeFileSync(cfgPath, JSON.stringify({ hideStatus: true }, null, 2));
    setPonytailDefaultMode('full');
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    assert.equal(cfg.defaultMode, 'full');
    assert.equal(cfg.hideStatus, true);
  });
});

describe('install prerequisites', () => {
  it('vendored ponytail cursor-hooks exists', () => {
    assert.equal(fs.existsSync(PONYTAIL_HOOKS), true, PONYTAIL_HOOKS);
  });
});

describe('loupe hooks strip leaves foreign hooks', () => {
  let tmp;
  let prevCwd;

  beforeEach(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-strip-'));
    prevCwd = process.cwd();
    process.chdir(tmp);
    fs.mkdirSync(path.join(tmp, '.cursor'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, '.cursor', 'hooks.json'),
      JSON.stringify({
        version: 1,
        hooks: {
          sessionStart: [
            { command: 'node "C:/x/hooks/ponytail-activate.js"', timeout: 15 },
            { command: 'node "E:/projects/loupe/hooks/loupe-activate.js"', timeout: 15 },
          ],
        },
      }, null, 2) + '\n',
    );
  });

  afterEach(() => {
    process.chdir(prevCwd);
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it('uninstall removes only loupe', () => {
    const file = uninstall('project');
    const config = readConfig(file);
    assert.equal(config.hooks.sessionStart.length, 1);
    assert.match(config.hooks.sessionStart[0].command, /ponytail/);
  });
});
