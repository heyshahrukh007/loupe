const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  normalizeMode,
  isShellSafe,
  isDeactivationCommand,
  getDefaultMode,
  writeDefaultMode,
  readModeFlag,
  writeModeFlag,
  getConfigPath,
} = require('../hooks/loupe-config');

describe('normalizeMode', () => {
  it('accepts runtime modes', () => {
    assert.equal(normalizeMode('full'), 'full');
    assert.equal(normalizeMode(' ULTRA '), 'ultra');
  });
  it('rejects unknown', () => {
    assert.equal(normalizeMode('review'), null);
    assert.equal(normalizeMode(''), null);
  });
});

describe('isShellSafe', () => {
  it('allows normal paths', () => {
    assert.equal(isShellSafe('C:/Users/me/loupe'), true);
    assert.equal(isShellSafe('/home/me/loupe'), true);
  });
  it('rejects metacharacters', () => {
    assert.equal(isShellSafe('C:/Users/me/loupe;rm'), false);
    assert.equal(isShellSafe('a$(x)'), false);
  });
});

describe('isDeactivationCommand', () => {
  it('matches whole message only', () => {
    assert.equal(isDeactivationCommand('stop loupe'), true);
    assert.equal(isDeactivationCommand('normal mode.'), true);
    assert.equal(isDeactivationCommand('add a normal mode toggle'), false);
  });
});

describe('mode flag + config', () => {
  it('round-trips mode flag atomically', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-'));
    const file = path.join(dir, 'flag');
    writeModeFlag(file, 'ultra');
    assert.equal(readModeFlag(file), 'ultra');
  });

  it('resolves default from env', () => {
    const prev = process.env.LOUPE_DEFAULT_MODE;
    process.env.LOUPE_DEFAULT_MODE = 'lite';
    try {
      assert.equal(getDefaultMode(), 'lite');
    } finally {
      if (prev === undefined) delete process.env.LOUPE_DEFAULT_MODE;
      else process.env.LOUPE_DEFAULT_MODE = prev;
    }
  });

  it('writes defaultMode to config', () => {
    const prevHome = process.env.XDG_CONFIG_HOME;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-cfg-'));
    process.env.XDG_CONFIG_HOME = dir;
    try {
      writeDefaultMode('ultra');
      const cfg = JSON.parse(fs.readFileSync(getConfigPath(), 'utf8'));
      assert.equal(cfg.defaultMode, 'ultra');
    } finally {
      if (prevHome === undefined) delete process.env.XDG_CONFIG_HOME;
      else process.env.XDG_CONFIG_HOME = prevHome;
    }
  });
});
