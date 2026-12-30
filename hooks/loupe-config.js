#!/usr/bin/env node
// loupe — shared configuration resolver
//
// Default mode: LOUPE_DEFAULT_MODE → config.json defaultMode → 'full'

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const DEFAULT_MODE = 'full';
const RUNTIME_MODES = ['off', 'lite', 'full', 'ultra'];
const MAX_MODE_BYTES = 64;
const MAX_CONFIG_BYTES = 1024 * 1024;

function normalizeMode(mode) {
  if (typeof mode !== 'string') return null;
  const normalized = mode.trim().toLowerCase();
  return RUNTIME_MODES.includes(normalized) ? normalized : null;
}

function isDeactivationCommand(text) {
  const t = String(text || '').trim().toLowerCase().replace(/[.!?\s]+$/, '');
  return t === 'stop loupe' || t === 'normal mode';
}

function isShellSafe(p) {
  return typeof p === 'string' && /^[A-Za-z0-9 _.\-:/\\~]+$/.test(p);
}

function getConfigDir() {
  // Relative XDG_CONFIG_HOME is invalid per the XDG spec and
  // would resolve against the hook's cwd: ignore it and use
  // the absolute home config dir.
  if (process.env.XDG_CONFIG_HOME &&
      path.isAbsolute(process.env.XDG_CONFIG_HOME)) {
    return path.join(process.env.XDG_CONFIG_HOME, 'loupe');
  }
  if (process.platform === 'win32') {
    return path.join(
      process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'),
      'loupe'
    );
  }
  return path.join(os.homedir(), '.config', 'loupe');
}

function getConfigPath() {
  return path.join(getConfigDir(), 'config.json');
}

function getClaudeDir() {
  return process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude');
}

function getQoderDir() {
  return process.env.QODER_CONFIG_DIR || path.join(os.homedir(), '.qoder');
}

// Duplicate keys are a parser differential ({"defaultMode":
// "off","defaultMode":"full"} last-wins): detect them with a
// string-aware scan before JSON.parse decides for us.
function hasDuplicateKeys(text) {
  const stack = [];
  let i = 0;
  while (i < text.length) {
    const char = text[i];
    if (char === '"') {
      let j = i + 1;
      while (j < text.length) {
        if (text[j] === '\\') { j += 2; continue; }
        if (text[j] === '"') break;
        j += 1;
      }
      const top = stack[stack.length - 1];
      if (top && top.type === 'object' && top.expectKey) {
        let key;
        try { key = JSON.parse(text.slice(i, j + 1)); }
        catch (_) { return false; }
        if (top.keys.has(key)) return true;
        top.keys.add(key);
        top.expectKey = false;
      }
      i = j + 1;
      continue;
    }
    if (char === '{') {
      stack.push({ type: 'object', keys: new Set(),
        expectKey: true });
    } else if (char === '[') {
      stack.push({ type: 'array' });
    } else if (char === '}' || char === ']') {
      stack.pop();
    } else if (char === ',') {
      const top = stack[stack.length - 1];
      if (top && top.type === 'object') top.expectKey = true;
    }
    i += 1;
  }
  return false;
}

function configError(message) {
  const err = new Error(message);
  err.code = 'LOUPE_CONFIG_INVALID';
  return err;
}

// Bounded, symlink-refusing, duplicate-key-rejecting config
// read. Returns null when the file does not exist.
function readConfigObject(configPath) {
  let stat;
  try {
    stat = fs.lstatSync(configPath);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw configError('config.json must be a regular file, ' +
      'not a symlink. Correct the file and try again.');
  }
  if (stat.size > MAX_CONFIG_BYTES) {
    throw configError('config.json exceeds ' + MAX_CONFIG_BYTES +
      ' bytes. Correct the file and try again.');
  }
  const text = fs.readFileSync(configPath, 'utf8')
    .replace(/^\uFEFF/, '');
  if (hasDuplicateKeys(text)) {
    throw configError('config.json contains duplicate keys. ' +
      'Correct the file and try again.');
  }
  let config;
  try {
    config = JSON.parse(text);
  } catch (_) {
    throw configError('config.json must contain a valid JSON ' +
      'object. Correct the file and try again.');
  }
  if (!config || typeof config !== 'object' ||
      Array.isArray(config)) {
    throw configError('config.json must contain a valid JSON ' +
      'object. Correct the file and try again.');
  }
  return config;
}

function getDefaultMode() {
  const envMode = normalizeMode(process.env.LOUPE_DEFAULT_MODE);
  if (envMode) return envMode;
  try {
    const config = readConfigObject(getConfigPath());
    const configMode = config &&
      normalizeMode(config.defaultMode);
    if (configMode) return configMode;
  } catch (_) { /* fall through */ }
  return DEFAULT_MODE;
}

function readModeFlag(file) {
  if (!file) return null;
  let fd;
  try {
    const entry = fs.lstatSync(file, { bigint: true });
    if (!entry.isFile() || entry.size > MAX_MODE_BYTES) return null;
    const flags = fs.constants.O_RDONLY | fs.constants.O_NONBLOCK |
      (fs.constants.O_NOFOLLOW || 0);
    fd = fs.openSync(file, flags);
    const opened = fs.fstatSync(fd, { bigint: true });
    if (!opened.isFile() || opened.size > MAX_MODE_BYTES) return null;
    if (!fs.constants.O_NOFOLLOW) {
      const matches = (stat) => stat.isFile() && stat.dev === opened.dev && stat.ino === opened.ino;
      if (!matches(entry) && !matches(fs.lstatSync(file, { bigint: true }))) return null;
    }
    const bytes = Buffer.alloc(MAX_MODE_BYTES + 1);
    const count = fs.readSync(fd, bytes, 0, bytes.length, 0);
    if (count > MAX_MODE_BYTES || BigInt(count) !== opened.size) return null;
    return normalizeMode(bytes.toString('utf8', 0, count));
  } catch (_) {
    return null;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function writeModeFlag(file, mode) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = file + '.' + crypto.randomBytes(8).toString('hex') + '.tmp';
  const fd = fs.openSync(temp, 'wx', 0o600);
  try {
    try { fs.writeFileSync(fd, mode); }
    finally { fs.closeSync(fd); }
    fs.renameSync(temp, file);
  } catch (error) {
    try { fs.unlinkSync(temp); } catch (_) { /* preserve write error */ }
    throw error;
  }
}

function writeDefaultMode(mode) {
  const normalized = normalizeMode(mode);
  if (!normalized) return null;
  const configPath = getConfigPath();
  const configDir = path.dirname(configPath);
  // A symlinked config directory (or its parent) must not
  // redirect the write outside the config home.
  for (const component of [path.dirname(configDir), configDir]) {
    let stat = null;
    try { stat = fs.lstatSync(component); } catch (_) { /* new */ }
    if (stat && stat.isSymbolicLink()) {
      throw configError('config directory is a symlink (' +
        component + '); refusing to write through it. ' +
        'Correct the directory and try again.');
    }
    if (stat && !stat.isDirectory()) {
      throw configError('config directory is not a directory (' +
        component + '). Correct it and try again.');
    }
  }
  fs.mkdirSync(configDir, { recursive: true });
  const config = readConfigObject(configPath) || {};
  config.defaultMode = normalized;
  const temp = configPath + '.' + crypto.randomBytes(8).toString('hex') + '.tmp';
  try {
    fs.writeFileSync(temp, JSON.stringify(config, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(temp, configPath);
  } catch (error) {
    try { fs.unlinkSync(temp); } catch (_) { /* preserve */ }
    throw error;
  }
  return normalized;
}

module.exports = {
  DEFAULT_MODE,
  RUNTIME_MODES,
  getDefaultMode,
  getConfigDir,
  getConfigPath,
  getClaudeDir,
  getQoderDir,
  isShellSafe,
  normalizeMode,
  readModeFlag,
  writeModeFlag,
  isDeactivationCommand,
  writeDefaultMode,
  hasDuplicateKeys,
  readConfigObject,
};
