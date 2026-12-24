#!/usr/bin/env node
// Safe, serialized Cursor hook updates for Loupe and its vendored Ponytail hooks.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isShellSafe } = require('../hooks/loupe-config');
const { withFileLock, writeFileAtomic } = require('./atomic-file');
const { cliGate } = require('./lib');

const ROOT = path.join(__dirname, '..');
const LOUPE_TEMPLATE = path.join(ROOT, 'hooks', 'cursor-hooks.json');
const PONYTAIL_ROOT = path.join(ROOT, 'vendor', 'ponytail');
const PONYTAIL_TEMPLATE = path.join(PONYTAIL_ROOT, 'hooks', 'cursor-hooks.json');
const LOUPE_HOOK = /[\\/]hooks[\\/]loupe-[\w-]+\.js(?=["'\s]|$)/;
const PONYTAIL_HOOK = /[\\/]hooks[\\/]ponytail-[\w-]+\.js(?=["'\s]|$)/;

function isLoupeHook(entry) {
  return Boolean(entry && typeof entry.command === 'string' && LOUPE_HOOK.test(entry.command));
}

function isPonytailHook(entry) {
  if (!entry || typeof entry.command !== 'string' || !PONYTAIL_HOOK.test(entry.command)) return false;
  const command = entry.command.replace(/\\/g, '/').toLowerCase();
  const root = PONYTAIL_ROOT.replace(/\\/g, '/').replace(/\/$/, '').toLowerCase();
  // The stable suffix also lets uninstall remove hooks left behind if the
  // Loupe checkout was moved after installation. A standalone Ponytail path
  // (without the vendor/ponytail segment) is left alone.
  return command.includes(root + '/hooks/ponytail-') ||
    command.includes('/vendor/ponytail/hooks/ponytail-');
}

function hooksPath(scope = 'user') {
  if (scope === 'project') return path.join(process.cwd(), '.cursor', 'hooks.json');
  if (typeof scope === 'string' && scope.startsWith('project:')) {
    const workspace = scope.slice('project:'.length);
    if (!workspace || !path.isAbsolute(workspace)) {
      throw new Error('Project hook scope must contain an absolute workspace path');
    }
    return path.join(path.resolve(workspace), '.cursor', 'hooks.json');
  }
  if (scope === 'user') return path.join(os.homedir(), '.cursor', 'hooks.json');
  throw new Error('Unknown Cursor hook scope: ' + scope);
}

function readConfig(file) {
  let config = {};
  try {
    const stat = fs.lstatSync(file);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(file + ' must be a regular file; nothing was changed');
    }
    config = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new Error(file + ' must contain a JSON object; nothing was changed');
  }
  if (config.hooks === undefined) config.hooks = {};
  if (!config.hooks || typeof config.hooks !== 'object' || Array.isArray(config.hooks)) {
    throw new Error(file + ': hooks must be an object; nothing was changed');
  }
  for (const [event, entries] of Object.entries(config.hooks)) {
    if (!Array.isArray(entries)) {
      throw new Error(file + ': hooks.' + event + ' must be an array; nothing was changed');
    }
  }
  return config;
}

function writeConfig(file, config) {
  writeFileAtomic(file, JSON.stringify(config, null, 2) + '\n', { mode: 0o600 });
}

function entriesFromTemplate(templatePath, token, installRoot, owner) {
  if (!fs.existsSync(templatePath)) {
    throw new Error(owner + ' hook template is missing: ' + templatePath);
  }
  const root = installRoot.replace(/\\/g, '/');
  if (!isShellSafe(root)) {
    throw new Error(owner + ' is checked out at a path with shell metacharacters (' + installRoot +
      '); move it, or quote/copy the hook configuration manually');
  }
  const template = JSON.parse(fs.readFileSync(templatePath, 'utf8'));
  if (!template || !template.hooks || typeof template.hooks !== 'object' || Array.isArray(template.hooks)) {
    throw new Error(owner + ' hook template must contain a hooks object');
  }
  const result = {};
  for (const [event, entries] of Object.entries(template.hooks)) {
    if (!Array.isArray(entries)) throw new Error(owner + ' hook template hooks.' + event + ' must be an array');
    result[event] = entries.map((entry) => {
      if (!entry || typeof entry.command !== 'string' || !entry.command.includes(token)) {
        throw new Error(owner + ' hook template contains an unsupported entry for ' + event);
      }
      return { ...entry, command: entry.command.replace(new RegExp(token, 'g'), root) };
    });
  }
  return result;
}

function loupeEntries() {
  return entriesFromTemplate(LOUPE_TEMPLATE, 'LOUPE_DIR', ROOT, 'Loupe');
}

function ponytailEntries() {
  return entriesFromTemplate(PONYTAIL_TEMPLATE, 'PONYTAIL_DIR', PONYTAIL_ROOT, 'Ponytail');
}

function stripHooks(config, predicate) {
  for (const [event, entries] of Object.entries(config.hooks)) {
    const kept = entries.filter((entry) => !predicate(entry));
    if (kept.length) config.hooks[event] = kept;
    else delete config.hooks[event];
  }
}

function installEntries(scope, getEntries, predicate) {
  const file = hooksPath(scope);
  return withFileLock(file, () => {
    const config = readConfig(file);
    if (config.version === undefined) config.version = 1;
    stripHooks(config, predicate);
    for (const [event, entries] of Object.entries(getEntries())) {
      config.hooks[event] = [...(config.hooks[event] || []), ...entries];
    }
    writeConfig(file, config);
    return file;
  });
}

function uninstallEntries(scope, predicate) {
  const file = hooksPath(scope);
  if (!fs.existsSync(file)) return null;
  return withFileLock(file, () => {
    if (!fs.existsSync(file)) return null;
    const config = readConfig(file);
    const before = JSON.stringify(config);
    stripHooks(config, predicate);
    if (JSON.stringify(config) === before) return null;
    const otherKeys = Object.keys(config).filter((key) => key !== 'version' && key !== 'hooks');
    if (Object.keys(config.hooks).length === 0 && otherKeys.length === 0) {
      fs.unlinkSync(file);
    } else {
      writeConfig(file, config);
    }
    return file;
  });
}

function install(scope) {
  return installEntries(scope, loupeEntries, isLoupeHook);
}

function uninstall(scope) {
  return uninstallEntries(scope, isLoupeHook);
}

function installPonytail(scope) {
  return installEntries(scope, ponytailEntries, isPonytailHook);
}

function uninstallPonytail(scope) {
  return uninstallEntries(scope, isPonytailHook);
}

if (require.main === module) {
  const gated = cliGate(process.argv.slice(2), {
    boolFlags: ['--project'],
  }, 'usage: node scripts/cursor-hooks.js install|uninstall [--project]');
  if (gated.exitCode !== undefined) process.exit(gated.exitCode);
  const args = gated.args;
  const action = args[0];
  const scope = args.includes('--project') ? 'project' : 'user';
  if (args.some((arg) => arg !== action && arg !== '--project')) {
    console.error('usage: node scripts/cursor-hooks.js install|uninstall [--project]');
    process.exit(64);
  }
  try {
    if (action === 'install') {
      const file = install(scope);
      console.log('Installed Loupe hooks in ' + file);
      console.log('Cursor reloads hooks.json on save; start a new chat to activate.');
    } else if (action === 'uninstall') {
      const file = uninstall(scope);
      console.log(file ? 'Removed Loupe hooks from ' + file : 'No Loupe hooks in ' + hooksPath(scope));
    } else {
      console.error('usage: node scripts/cursor-hooks.js install|uninstall [--project]');
      process.exit(64);
    }
  } catch (error) {
    console.error(error.message || error);
    process.exit(1);
  }
}

module.exports = {
  hooksPath,
  install,
  uninstall,
  installPonytail,
  uninstallPonytail,
  isLoupeHook,
  isPonytailHook,
  loupeEntries,
  ponytailEntries,
  stripHooks,
  readConfig,
};
