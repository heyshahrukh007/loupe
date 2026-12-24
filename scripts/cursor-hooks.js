#!/usr/bin/env node
// Safe, serialized Cursor hook updates for Loupe and its vendored Ponytail hooks.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isShellSafe } = require('../hooks/loupe-config');
const { withFileLock, writeFileAtomic } = require('./atomic-file');
const { cliGate, parseJsonStrict } = require('./lib');

const ROOT = path.join(__dirname, '..');
const LOUPE_TEMPLATE = path.join(ROOT, 'hooks', 'cursor-hooks.json');
const PONYTAIL_ROOT = path.join(ROOT, 'vendor', 'ponytail');
const PONYTAIL_TEMPLATE = path.join(PONYTAIL_ROOT, 'hooks', 'cursor-hooks.json');
const LOUPE_HOOK = /[\\/]hooks[\\/]loupe-(?:activate|mode-tracker)\.js(?=["'\s]|$)/;
const PONYTAIL_HOOK = /[\\/]hooks[\\/]ponytail-[\w-]+\.js(?=["'\s]|$)/;

function isLoupeHook(entry) {
  if (!entry || typeof entry.command !== 'string' ||
      !LOUPE_HOOK.test(entry.command)) return false;
  const command = entry.command.replace(/\\/g, '/').toLowerCase();
  const root = ROOT.replace(/\\/g, '/').replace(/\/$/, '').toLowerCase();
  // Scoped like isPonytailHook: own checkout root, or the stable
  // loupe*/hooks/loupe-<known>.js suffix a moved checkout keeps.
  // A foreign /x/hooks/loupe-activate.js is someone else's hook
  // and must survive install/uninstall.
  return command.includes(root + '/hooks/loupe-') ||
    /(^|[\s"'])(?:\S*\/)?loupe[^/\s"']*\/hooks\/loupe-(?:activate|mode-tracker)\.js(?=["'\s]|$)/
      .test(command);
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
    if (stat.size > 1024 * 1024) {
      throw new Error(file + ' exceeds 1048576 bytes; nothing was changed');
    }
    // Duplicate keys are a parser differential; refuse (64).
    try {
      config = parseJsonStrict(
        fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
    } catch (error) {
      if (/duplicate JSON key/.test(error.message)) error.exitCode = 64;
      throw error;
    }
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

// Component-walk the parent chain before any write (including
// the lock file withFileLock creates beside hooks.json): a
// symlinked .cursor directory must not redirect the hooks write
// outside the workspace/home. The bound is the directory that
// contains .cursor; components at/below it are checked, the
// user's own symlinks above it are their environment.
function assertHooksPathSafe(file) {
  const bound = path.dirname(path.dirname(path.resolve(file)));
  // Walk each component below the bound (the .cursor directory):
  // the bound itself (workspace/home) may legitimately be reached
  // through the user's own symlinks, but a symlinked component
  // below it is the redirect attack.
  let current = bound;
  const parts = path.relative(bound, path.dirname(path.resolve(file)))
    .split(path.sep).filter((part) => part && part !== '.');
  for (const part of parts) {
    current = path.join(current, part);
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch (error) {
      if (error.code === 'ENOENT') break;
      throw error;
    }
    if (stat.isSymbolicLink()) {
      throw new Error('refusing to write through symlinked directory: ' +
        current + '; nothing was changed');
    }
    if (!stat.isDirectory()) {
      throw new Error('hooks parent is not a directory: ' + current);
    }
  }
  let existing = null;
  try {
    existing = fs.lstatSync(file);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
    throw new Error(file + ' must be a regular file; nothing was changed');
  }
}

function writeConfig(file, config) {
  assertHooksPathSafe(file);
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
  let template;
  try {
    template = parseJsonStrict(fs.readFileSync(templatePath, 'utf8'));
  } catch (error) {
    if (/duplicate JSON key/.test(error.message)) error.exitCode = 64;
    throw error;
  }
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
  assertHooksPathSafe(file);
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
  assertHooksPathSafe(file);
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
    process.exit(error.exitCode || 1);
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
  writeConfig,
  assertHooksPathSafe,
};
