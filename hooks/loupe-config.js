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
  if (process.env.XDG_CONFIG_HOME) {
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

function getDefaultMode() {
  const envMode = normalizeMode(process.env.LOUPE_DEFAULT_MODE);
  if (envMode) return envMode;
  try {
    const config = JSON.parse(fs.readFileSync(getConfigPath(), 'utf8').replace(/^\uFEFF/, ''));
    const configMode = normalizeMode(config.defaultMode);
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
  fs.mkdirSync(path.dirname(configPath), { recursive: true });
  let config = {};
  try {
    config = JSON.parse(fs.readFileSync(configPath, 'utf8').replace(/^\uFEFF/, ''));
  } catch (e) {
    if (e.code !== 'ENOENT') {
      if (e instanceof SyntaxError) {
        const err = new Error('config.json must contain a valid JSON object. Correct the file and try again.');
        err.code = 'LOUPE_CONFIG_INVALID';
        throw err;
      }
      throw e;
    }
  }
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    const err = new Error('config.json must contain a valid JSON object. Correct the file and try again.');
    err.code = 'LOUPE_CONFIG_INVALID';
    throw err;
  }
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
};
