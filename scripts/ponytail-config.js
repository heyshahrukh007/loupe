#!/usr/bin/env node
// Manage Ponytail's default mode without discarding the value that pre-dated Loupe.

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { withFileLock, writeFileAtomic } = require('./atomic-file');
const { parseJsonStrict, cliGate } = require('./lib');

function getPonytailConfigPath() {
  if (process.env.XDG_CONFIG_HOME) {
    // A relative XDG_CONFIG_HOME would resolve against whatever
    // cwd the installer happens to run in (XDG spec: relative
    // values are invalid). Reject it, never write there.
    if (!path.isAbsolute(process.env.XDG_CONFIG_HOME)) {
      throw new Error('XDG_CONFIG_HOME must be an absolute path ' +
        '(got a relative value); refusing to resolve the ' +
        'Ponytail config against the current directory');
    }
    return path.join(process.env.XDG_CONFIG_HOME, 'ponytail', 'config.json');
  }
  if (process.platform === 'win32') {
    return path.join(
      process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'),
      'ponytail',
      'config.json',
    );
  }
  return path.join(os.homedir(), '.config', 'ponytail', 'config.json');
}

function getLoupeInstallStatePath() {
  return path.join(path.dirname(getPonytailConfigPath()), 'loupe-install-state.json');
}

function readJsonObject(file, missingValue, description) {
  let raw;
  try {
    const stat = fs.lstatSync(file);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(description + ' must be a regular file: ' + file);
    }
    if (stat.size > 1024 * 1024) {
      throw new Error(description + ' exceeds 1048576 bytes: ' + file);
    }
    raw = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
  } catch (error) {
    if (error.code === 'ENOENT') return missingValue;
    throw error;
  }

  let value;
  try {
    // Duplicate keys are a parser differential: rejected, never
    // last-wins.
    value = parseJsonStrict(raw);
  } catch (error) {
    const wrapped = new Error(description +
      (/duplicate/.test(error.message)
        ? ' contains duplicate JSON keys: '
        : ' contains invalid JSON: ') + file);
    wrapped.cause = error;
    throw wrapped;
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(description + ' must contain a JSON object: ' + file);
  }
  return value;
}

function writeJson(file, value) {
  assertConfigDirSafe(file);
  writeFileAtomic(file, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
}

// A symlinked config directory must not redirect writes (or the
// lock file) outside the config home.
function assertConfigDirSafe(file) {
  const dir = path.dirname(file);
  for (const component of [path.dirname(dir), dir]) {
    let stat = null;
    try { stat = fs.lstatSync(component); } catch (_) { /* new */ }
    if (stat && stat.isSymbolicLink()) {
      throw new Error('Ponytail config directory is a symlink (' +
        component + '); refusing to write through it');
    }
    if (stat && !stat.isDirectory()) {
      throw new Error('Ponytail config directory is not a ' +
        'directory: ' + component);
    }
  }
}

function setPonytailDefaultMode(mode) {
  if (typeof mode !== 'string' || !mode.trim()) {
    throw new Error('Ponytail default mode must be a non-empty string');
  }
  const configPath = getPonytailConfigPath();
  assertConfigDirSafe(configPath);
  return withFileLock(configPath, () => {
    const config = readJsonObject(configPath, {}, 'Ponytail config');
    config.defaultMode = mode;
    writeJson(configPath, config);
    return configPath;
  });
}

function isValidInstallScope(scope) {
  return scope === 'user' || scope === 'project' ||
    (typeof scope === 'string' && scope.startsWith('project:') && scope.length > 'project:'.length);
}

function normalizeInstallState(state, statePath) {
  if (!state) return null;
  // Migrate state written by earlier Loupe versions. Those installs were global.
  if (state.schemaVersion === 1) {
    state = { ...state, schemaVersion: 2, scopes: ['user'] };
  }
  if (state.schemaVersion !== 2 ||
      typeof state.managedDefaultMode !== 'string' ||
      typeof state.previousConfigExisted !== 'boolean' ||
      typeof state.previousDefaultModePresent !== 'boolean' ||
      (state.restoreOnFinalUninstall !== undefined && typeof state.restoreOnFinalUninstall !== 'boolean') ||
      !Array.isArray(state.scopes) ||
      state.scopes.some((scope) => !isValidInstallScope(scope))) {
    throw new Error('Loupe install state has an unsupported format: ' + statePath);
  }
  // Inconsistent baseline is rejected, never "restored": a
  // present-flag without the recorded value used to restore
  // undefined, report success, and delete the state (the
  // original value lost with no trace). The mirror shape
  // (value recorded, flag false) is equally inconsistent.
  // Throwing here leaves config and state untouched.
  const hasPrevious = Object.prototype.hasOwnProperty.call(
    state, 'previousDefaultMode');
  if (!state.previousConfigExisted &&
      (state.previousDefaultModePresent || hasPrevious)) {
    // No config existed, yet a previous defaultMode is recorded:
    // restoring would fabricate a config that never existed.
    throw new Error('Loupe install state is inconsistent ' +
      '(previousConfigExisted=false but a previous ' +
      'defaultMode is recorded); refusing to fabricate a ' +
      'config on restore: ' + statePath);
  }
  if (hasPrevious && typeof state.previousDefaultMode !== 'string') {
    throw new Error('Loupe install state is inconsistent ' +
      '(previousDefaultMode is not a string); refusing to ' +
      'restore or discard it: ' + statePath);
  }
  if (state.previousDefaultModePresent !== hasPrevious) {
    throw new Error('Loupe install state is inconsistent ' +
      '(previousDefaultModePresent=' +
      state.previousDefaultModePresent + ' but previousDefaultMode ' +
      (hasPrevious ? 'is recorded' : 'is missing') +
      '); refusing to restore or discard it: ' + statePath);
  }
  if (state.restoreOnFinalUninstall === undefined) state.restoreOnFinalUninstall = true;
  state.scopes = [...new Set(state.scopes)];
  return state;
}

/**
 * Record the pre-Loupe value once, then set the requested managed value.
 * Global and project hook installations share the global Ponytail config, so
 * both scopes are tracked before the original value can be restored.
 */
function setLoupeManagedDefaultMode(mode = 'full', scope = 'user') {
  if (typeof mode !== 'string' || !mode.trim()) {
    throw new Error('Loupe-managed Ponytail mode must be a non-empty string');
  }
  if (!isValidInstallScope(scope)) {
    throw new Error('Loupe installation scope must be user or a project:<absolute-workspace-path> identifier');
  }
  const configPath = getPonytailConfigPath();
  const statePath = getLoupeInstallStatePath();
  assertConfigDirSafe(configPath);

  return withFileLock(configPath, () => {
    const configExists = fs.existsSync(configPath);
    const config = readJsonObject(configPath, {}, 'Ponytail config');
    let state = normalizeInstallState(
      readJsonObject(statePath, null, 'Loupe install state'),
      statePath,
    );
    const currentPresent = Object.prototype.hasOwnProperty.call(config, 'defaultMode');

    if (!state) {
      state = {
        schemaVersion: 2,
        previousConfigExisted: configExists,
        previousDefaultModePresent: currentPresent,
        managedDefaultMode: mode,
        scopes: [],
        restoreOnFinalUninstall: true,
      };
      if (currentPresent) state.previousDefaultMode = config.defaultMode;
    } else {
      const stillManaged = currentPresent && config.defaultMode === state.managedDefaultMode;
      if (!stillManaged) {
        state.previousConfigExisted = configExists;
        state.previousDefaultModePresent = currentPresent;
        if (currentPresent) state.previousDefaultMode = config.defaultMode;
        else delete state.previousDefaultMode;
      }
      state.managedDefaultMode = mode;
    }

    if (!state.scopes.includes(scope)) state.scopes.push(scope);

    // Persist recovery information before changing the user's config.
    writeJson(statePath, state);
    config.defaultMode = mode;
    writeJson(configPath, config);
    return configPath;
  });
}

/**
 * Relinquish one installation scope. Normal uninstall restores the original
 * mode only after the last scope is removed. --keep-ponytail relinquishes
 * ownership without changing the current mode or removing retained hooks.
 */
function restoreLoupeManagedDefaultMode(scope = 'user', options = {}) {
  if (!isValidInstallScope(scope)) {
    throw new Error('Loupe installation scope must be user or a project:<absolute-workspace-path> identifier');
  }
  const configPath = getPonytailConfigPath();
  const statePath = getLoupeInstallStatePath();
  assertConfigDirSafe(configPath);

  return withFileLock(configPath, () => {
    let state = normalizeInstallState(
      readJsonObject(statePath, null, 'Loupe install state'),
      statePath,
    );
    if (!state) return { restored: false, reason: 'no-install-state' };
    if (!state.scopes.includes(scope)) {
      return { restored: false, reason: 'scope-not-managed' };
    }

    state.scopes = state.scopes.filter((item) => item !== scope);
    if (options.keepPonytail) {
      // Ponytail's mode is global. A keep decision by any scope means the
      // original baseline must not be restored when another scope is removed.
      state.restoreOnFinalUninstall = false;
      if (state.scopes.length) {
        writeJson(statePath, state);
        return { restored: false, reason: 'other-installation-scopes-remain' };
      }
      fs.unlinkSync(statePath);
      return { restored: false, reason: 'ownership-released' };
    }

    if (state.scopes.length) {
      writeJson(statePath, state);
      return { restored: false, reason: 'other-installation-scopes-remain' };
    }

    const configExists = fs.existsSync(configPath);
    const config = readJsonObject(configPath, {}, 'Ponytail config');
    const currentPresent = Object.prototype.hasOwnProperty.call(config, 'defaultMode');
    let restored = false;

    if (state.restoreOnFinalUninstall !== false &&
        currentPresent && config.defaultMode === state.managedDefaultMode) {
      if (state.previousDefaultModePresent) {
        config.defaultMode = state.previousDefaultMode;
      } else {
        delete config.defaultMode;
      }

      if (!state.previousConfigExisted && Object.keys(config).length === 0 && configExists) {
        fs.unlinkSync(configPath);
      } else {
        writeJson(configPath, config);
      }
      restored = true;
    }

    fs.unlinkSync(statePath);
    return {
      restored,
      reason: restored ? 'restored-original-value' :
        state.restoreOnFinalUninstall === false ? 'kept-by-user-request' : 'user-value-preserved',
    };
  });
}

const USAGE = 'usage: ponytail-config.js --help ' +
  '(library module; no CLI operations)';

function main(argv = process.argv.slice(2)) {
  const gated = cliGate(argv, {}, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  console.error(USAGE);
  return 64;
}

if (require.main === module) {
  process.exitCode = main();
}

module.exports = {
  main,
  getPonytailConfigPath,
  getLoupeInstallStatePath,
  setPonytailDefaultMode,
  setLoupeManagedDefaultMode,
  restoreLoupeManagedDefaultMode,
};
