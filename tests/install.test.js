const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  setPonytailDefaultMode,
  getPonytailConfigPath,
  getLoupeInstallStatePath,
  setLoupeManagedDefaultMode,
  restoreLoupeManagedDefaultMode,
} = require('../scripts/ponytail-config');
const { PONYTAIL_HOOKS, installSkills, installPonytailAndConfigure } = require('../scripts/install');
const { completePonytailUninstall } = require('../scripts/uninstall');

describe('Ponytail configuration lifecycle', () => {
  let previousXdg;
  let directory;

  beforeEach(() => {
    previousXdg = process.env.XDG_CONFIG_HOME;
    directory = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-pony-cfg-'));
    process.env.XDG_CONFIG_HOME = directory;
  });

  afterEach(() => {
    if (previousXdg === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previousXdg;
    fs.rmSync(directory, { recursive: true, force: true });
  });

  it('runs project install and uninstall against the selected workspace, not global hooks', () => {
    const workspace = path.join(directory, 'project-workspace');
    fs.mkdirSync(workspace, { recursive: true });
    const installScript = path.resolve(__dirname, '../scripts/install.js');
    const uninstallScript = path.resolve(__dirname, '../scripts/uninstall.js');
    const home = path.join(directory, 'home');
    fs.mkdirSync(home, { recursive: true });
    const env = { ...process.env, HOME: home, XDG_CONFIG_HOME: directory };
    const install = spawnSync(process.execPath, [installScript, '--project', '--skip-skills'], {
      cwd: workspace, env, encoding: 'utf8',
    });
    assert.equal(install.status, 0, install.stderr || install.stdout);
    const projectHooks = path.join(workspace, '.cursor', 'hooks.json');
    assert.equal(fs.existsSync(projectHooks), true);
    const globalHooks = path.join(home, '.cursor', 'hooks.json');
    assert.equal(fs.existsSync(globalHooks), false);

    const uninstall = spawnSync(process.execPath, [uninstallScript, '--project'], {
      cwd: workspace, env, encoding: 'utf8',
    });
    assert.equal(uninstall.status, 0, uninstall.stderr || uninstall.stdout);
    assert.equal(fs.existsSync(projectHooks), false);
    assert.equal(fs.existsSync(getLoupeInstallStatePath()), false);
  });

  it('writes defaultMode and merges with existing config', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ hideStatus: true }, null, 2));
    assert.equal(setPonytailDefaultMode('full'), configPath);
    const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    assert.equal(config.defaultMode, 'full');
    assert.equal(config.hideStatus, true);
  });

  it('restores the previous default mode and preserves unrelated settings', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'lite', hideStatus: true }, null, 2));

    setLoupeManagedDefaultMode('full');
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'full');

    const restored = restoreLoupeManagedDefaultMode();
    const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    assert.deepEqual(restored, { restored: true, reason: 'restored-original-value' });
    assert.equal(config.defaultMode, 'lite');
    assert.equal(config.hideStatus, true);
    assert.equal(fs.existsSync(getLoupeInstallStatePath()), false);
  });

  it('removes the Loupe-added default when no previous value existed in an existing config', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ hideStatus: false }, null, 2));

    setLoupeManagedDefaultMode('full');
    const restored = restoreLoupeManagedDefaultMode();
    const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));

    assert.equal(restored.restored, true);
    assert.equal(Object.prototype.hasOwnProperty.call(config, 'defaultMode'), false);
    assert.equal(config.hideStatus, false);
  });

  it('removes the config file on uninstall when Loupe created it', () => {
    const configPath = getPonytailConfigPath();
    assert.equal(fs.existsSync(configPath), false);

    setLoupeManagedDefaultMode('full');
    assert.equal(fs.existsSync(configPath), true);

    const restored = restoreLoupeManagedDefaultMode();
    assert.equal(restored.restored, true);
    assert.equal(fs.existsSync(configPath), false);
  });

  it('preserves a default mode changed by the user after installation', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'lite' }, null, 2));

    setLoupeManagedDefaultMode('full');
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'ultra' }, null, 2));

    const restored = restoreLoupeManagedDefaultMode();
    const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    assert.deepEqual(restored, { restored: false, reason: 'user-value-preserved' });
    assert.equal(config.defaultMode, 'ultra');
  });

  it('uses a user-edited mode as the new baseline on a subsequent install', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'lite' }, null, 2));

    setLoupeManagedDefaultMode('full');
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'ultra' }, null, 2));
    setLoupeManagedDefaultMode('full');

    restoreLoupeManagedDefaultMode();
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'ultra');
  });
  it('does not restore the global mode when only the project scope is uninstalled', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'lite' }, null, 2));

    setLoupeManagedDefaultMode('full', 'user');
    const result = restoreLoupeManagedDefaultMode('project');

    assert.deepEqual(result, { restored: false, reason: 'scope-not-managed' });
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'full');
    assert.equal(JSON.parse(fs.readFileSync(getLoupeInstallStatePath(), 'utf8')).scopes.join(','), 'user');
  });

  it('restores the baseline only after the last user/project scope is removed', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'lite' }, null, 2));

    setLoupeManagedDefaultMode('full', 'user');
    setLoupeManagedDefaultMode('full', 'project');

    const projectResult = restoreLoupeManagedDefaultMode('project');
    assert.deepEqual(projectResult, { restored: false, reason: 'other-installation-scopes-remain' });
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'full');

    const userResult = restoreLoupeManagedDefaultMode('user');
    assert.deepEqual(userResult, { restored: true, reason: 'restored-original-value' });
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'lite');
    assert.equal(fs.existsSync(getLoupeInstallStatePath()), false);
  });


  it('tracks separate project workspaces independently', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'lite' }, null, 2));

    setLoupeManagedDefaultMode('full', 'project:/workspace/alpha');
    setLoupeManagedDefaultMode('full', 'project:/workspace/beta');

    const alpha = restoreLoupeManagedDefaultMode('project:/workspace/alpha');
    assert.deepEqual(alpha, { restored: false, reason: 'other-installation-scopes-remain' });
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'full');

    const beta = restoreLoupeManagedDefaultMode('project:/workspace/beta');
    assert.deepEqual(beta, { restored: true, reason: 'restored-original-value' });
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'lite');
  });

  it('releases all shared ownership on keep and treats a later install as a new baseline', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'lite' }, null, 2));

    setLoupeManagedDefaultMode('full', 'project');
    const kept = restoreLoupeManagedDefaultMode('project', { keepPonytail: true });
    assert.deepEqual(kept, { restored: false, reason: 'ownership-released' });
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'full');
    assert.equal(fs.existsSync(getLoupeInstallStatePath()), false);

    setLoupeManagedDefaultMode('full', 'user');
    const restored = restoreLoupeManagedDefaultMode('user');
    assert.deepEqual(restored, { restored: true, reason: 'restored-original-value' });
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'full');
  });

  it('keeps global mode ownership until all scopes are gone after one scope chooses keep', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'lite' }, null, 2));
    setLoupeManagedDefaultMode('full', 'user');
    setLoupeManagedDefaultMode('full', 'project:/workspace/app');
    const kept = restoreLoupeManagedDefaultMode('project:/workspace/app', { keepPonytail: true });
    assert.deepEqual(kept, { restored: false, reason: 'other-installation-scopes-remain' });
    const final = restoreLoupeManagedDefaultMode('user');
    assert.deepEqual(final, { restored: false, reason: 'kept-by-user-request' });
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'full');
    assert.equal(fs.existsSync(getLoupeInstallStatePath()), false);
  });

  it('migrates an existing global schema-v1 install state', () => {
    const configPath = getPonytailConfigPath();
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ defaultMode: 'full' }, null, 2));
    fs.writeFileSync(getLoupeInstallStatePath(), JSON.stringify({
      schemaVersion: 1,
      previousConfigExisted: true,
      previousDefaultModePresent: true,
      previousDefaultMode: 'lite',
      managedDefaultMode: 'full',
    }));

    const result = restoreLoupeManagedDefaultMode('user');
    assert.deepEqual(result, { restored: true, reason: 'restored-original-value' });
    assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).defaultMode, 'lite');
  });

});

describe('installer reporting', () => {
  it('detects a missing vendored Ponytail hook installer in the checkout', () => {
    assert.equal(fs.existsSync(PONYTAIL_HOOKS), true, PONYTAIL_HOOKS);
  });

  it('does not restore Ponytail configuration if hook removal fails', () => {
    let restored = false;
    assert.throws(() => completePonytailUninstall('user', false, {
      uninstallPonytail() { throw new Error('simulated hook write failure'); },
      restoreLoupeManagedDefaultMode() { restored = true; },
    }), /simulated hook write failure/);
    assert.equal(restored, false);
  });

  it('restores Ponytail configuration only after successful hook removal', () => {
    const calls = [];
    completePonytailUninstall('user', false, {
      uninstallPonytail(scope) { calls.push('remove:' + scope); },
      restoreLoupeManagedDefaultMode(scope) { calls.push('restore:' + scope); return {}; },
    });
    assert.deepEqual(calls, ['remove:user', 'restore:user']);
  });

  it('does not remove existing Ponytail hooks when configuration fails during reinstall', () => {
    let hooksInstalled = true; // Represents the existing, working installation.
    const calls = [];
    assert.throws(() => installPonytailAndConfigure('user', {
      installPonytail(scope) {
        calls.push('install:' + scope);
        hooksInstalled = true;
      },
      setLoupeManagedDefaultMode(mode, scope) {
        calls.push('configure:' + mode + ':' + scope);
        throw new Error('simulated config write failure');
      },
    }), /left in place to avoid removing a previously working installation/);
    assert.deepEqual(calls, ['install:user', 'configure:full:user']);
    assert.equal(hooksInstalled, true);
  });

  it('reports Skills CLI failures as incomplete installation', () => {
    assert.equal(installSkills(() => ({ status: 1, error: null })), false);
    assert.equal(installSkills(() => ({ status: 0, error: null })), true);
  });

  it('spawns Skills CLI with a shell on Windows so npx.cmd does not EINVAL', () => {
    let seen;
    assert.equal(installSkills((cmd, args, options) => {
      seen = { cmd, args, options };
      return { status: 0, error: null };
    }), true);
    assert.equal(seen.options.shell, process.platform === 'win32');
    if (process.platform === 'win32') {
      assert.equal(seen.cmd, 'npx.cmd');
    } else {
      assert.equal(seen.cmd, 'npx');
    }
    assert.deepEqual(seen.args.slice(0, 2), ['--yes', 'skills']);
  });
});
