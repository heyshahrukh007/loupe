#!/usr/bin/env node
// Safe, serialized Cursor hook updates for Loupe and its vendored Ponytail hooks.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isShellSafe } = require('../hooks/loupe-config');
const { withFileLock, writeFileAtomic } = require('./atomic-file');
const { CONTROL_OR_BIDI, cliGate, parseJsonStrict } = require('./lib');

const ROOT = path.join(__dirname, '..');
const LOUPE_TEMPLATE = path.join(ROOT, 'hooks', 'cursor-hooks.json');
const PONYTAIL_ROOT = path.join(ROOT, 'vendor', 'ponytail');
const PONYTAIL_TEMPLATE = path.join(PONYTAIL_ROOT, 'hooks', 'cursor-hooks.json');
// Only the script actually executed counts. The interpreter
// may be bare node/node.exe (exact lowercase: bare NODE.EXE
// is a different spelling and survives), or a pathed node
// from a known install layout anchored where that layout
// actually lives: version managers under a home directory
// (/home/<user>, /Users/<user>, /root, C:/Users/<user>),
// system/brew prefixes (/usr/local/bin, /opt/homebrew/bin,
// /opt/node/bin, /usr/local/opt/node@22/bin,
// /opt/homebrew/opt/node@22/bin), Program Files\nodejs,
// nvm-windows under AppData\Roaming, and scoop's
// apps\nodejs\current (Windows layouts are case-insensitive,
// so NODE.EXE there is the same interpreter). The anchor is
// the point: /tmp/evil/.volta/bin/node,
// /tmp/evil/.nvm/versions/node/.../bin/node (quoted or not)
// and D:/evil/AppData/Roaming/nvm/.../node.exe wear a known
// layout's tail under a foreign root and survive, as do
// /tmp/evil/node and C:/nodejs/node.exe. A '.' or '..'
// segment in the interpreter path (/home/./.volta/bin/node
// — '.' is not a user name — /home/../.volta/bin/node,
// C:/Users/../AppData/Roaming/nvm/.../node.exe), or the
// percent-encoded spelling of one (/home/%2e%2e/.volta/
// bin/node), breaks the anchor and is foreign, however
// the tail is spelled.
// Legit spellings of an anchored layout stay own: a
// doubled leading slash (//usr/local/bin/node), nodenv
// (~/.nodenv/versions/<v>/bin/node), the GitHub Actions
// hostedtoolcache (/opt/hostedtoolcache/node/<v>/x64/bin/
// node and kin), and a value-free node flag before the
// script (node --no-warnings /x/loupe/hooks/...); a flag
// that loads code (node --require evil.js ...) is foreign.
// The `env node ...` / `/usr/bin/env node ...` prefix and
// the `node -- <script>` separator (alone or combined:
// `env node -- ...`) are the same own hook; an env
// assignment (`env NODE_OPTIONS=... node ...`) or any
// other env operand is foreign, since it can inject code
// or options the template never emitted.
// The script path
// may be double- or single-quoted or bare,
// Windows-backslashed, and spelled with /./, //, or a
// trailing slash; it is normalized before the ownership
// suffix check. A '..' segment in the script path
// (/x/loupe/hooks/../hooks/loupe-activate.js), or its
// percent-encoded spelling (%2e%2e), is traversal, not a
// moved checkout: foreign, however it would normalize. A loupe/ponytail path appearing as a later
// argument (node evil.js "/old/loupe/hooks/..."), in an echo,
// behind an env assignment, or with extra arguments / a
// compound tail is someone else's hook and must survive: a
// '; <command>' tail (node /x/loupe/hooks/loupe-activate.js;
// /usr/bin/notify-done) is a user segment stripping must not
// eat. Only a bare trailing ';' still recognises our hook.
// Residual: a plain moved-checkout spelling (node
// "/anywhere/loupe[-rNN]/hooks/loupe-activate.js") is
// indistinguishable from a foreign tree with that name; that
// is the documented caveat of suffix ownership.
const HOME_NODE =
  '(?:/(?:home|Users|var/home)/[^/]+|/root)';
const PATHED_NODE = [
  /^\/(?:usr\/local\/bin|usr\/bin|opt\/homebrew\/bin|opt\/local\/bin|opt\/node\/bin|home\/linuxbrew\/\.linuxbrew\/bin)\/node$/,
  /^\/(?:usr\/local|opt\/homebrew)\/opt\/node(?:@\d+)?\/bin\/node$/,
  new RegExp('^' + HOME_NODE +
    '/\\.nvm/versions/node/[^/]+/bin/node$'),
  new RegExp('^' + HOME_NODE + '/\\.volta/bin/node$'),
  new RegExp('^' + HOME_NODE +
    '/\\.asdf/installs/nodejs/[^/]+/bin/node$'),
  new RegExp('^' + HOME_NODE +
    '/(?:\\.local/share/)?fnm/node-versions/[^/]+/installation/bin/node$'),
  new RegExp('^' + HOME_NODE +
    '/(?:\\.local/share/)?mise/installs/node/[^/]+/bin/node$'),
  /^\/usr\/local\/n\/versions\/node\/[^/]+\/bin\/node$/,
  /^[A-Za-z]:\/Program Files(?: \(x86\))?\/nodejs\/node\.exe$/i,
  /^[A-Za-z]:\/Users\/[^/]+\/AppData\/Roaming\/nvm\/[^/]+\/node\.exe$/i,
  /^[A-Za-z]:\/Users\/[^/]+\/scoop\/apps\/nodejs(?:-lts)?\/current\/node\.exe$/i,
  /^[A-Za-z]:\/scoop\/apps\/nodejs(?:-lts)?\/current\/node\.exe$/i,
  new RegExp('^' + HOME_NODE +
    '/\.nodenv/(?:versions/[^/]+/bin|shims)/node$'),
  /^\/(?:opt|home\/[^/]+|Users\/[^/]+)\/hostedtoolcache\/(?:windows\/)?node\/[^/]+\/[^/]+\/bin\/node$/,
  /^[A-Za-z]:\/hostedtoolcache\/(?:windows\/)?node\/[^/]+\/[^/]+\/(?:bin\/)?node\.exe$/i,
];
function hookScriptPath(entry) {
  if (!entry || typeof entry.command !== 'string') return null;
  const match = /^\s*(?:(?:\/usr\/bin\/env|\/bin\/env|env)\s+(?:--\s+)?)?(?:"([^"]+)"|'([^']+)'|(\S+))\s+(?:--no-warnings\s+)*(?:--\s+)?(?:"([^"]+)"|'([^']+)'|([^\s;|&'"]+))/
    .exec(entry.command);
  if (!match) return null;
  const interpreter = (match[1] || match[2] || match[3] || '')
    .replace(/\\/g, '/').replace(/\/{2,}/g, '/');
  // A '.'/'..' segment breaks the install-layout anchor:
  // the path only wears a known layout's tail after
  // traversal (/home/../.volta/bin/node), or '.' poses as
  // the home user (/home/./.volta/bin/node). The
  // percent-encoded spellings (%2e, %2e%2e, .%2e) are the
  // same segments to anything that decodes the path.
  if (interpreter.split('/').some((segment) =>
      /^(?:\.|%2e)+$/i.test(segment))) return null;
  // A quoted bare interpreter ("node" ...) is a spelling
  // the template never emits and survives; quoting is only
  // recognized around a pathed install layout (Program
  // Files), where the space requires it.
  const quotedInterpreter = Boolean(match[1] || match[2]);
  if (quotedInterpreter &&
      (interpreter === 'node' || interpreter === 'node.exe')) {
    return null;
  }
  if (interpreter !== 'node' && interpreter !== 'node.exe' &&
      !PATHED_NODE.some((pattern) => pattern.test(interpreter))) {
    return null;
  }
  const script = match[4] || match[5] || match[6] || '';
  const rest = entry.command.slice(match[0].length).trim();
  // Only a bare trailing ';' still recognises our own hook;
  // every other rest — a '; <command>' user segment, an
  // '&&'/'||'/'|' chain, a $(...) substitution, an extra
  // argument, a newline compound — is a compound command
  // whose other half is not ours to strip: foreign, it
  // survives. A substitution inside the script path itself
  // ($(evil)/loupe/hooks/...) is likewise not a moved checkout.
  if (rest && rest !== ';') return null;
  if (/[$`;&|<>\n\r]/.test(script)) return null;
  // Relative traversal (../loupe/...) is not a moved checkout:
  // ownership needs an absolute script path.
  const slashed = script.replace(/\\/g, '/');
  if (!slashed.startsWith('/') &&
      !/^[A-Za-z]:\//.test(slashed)) return null;
  // Normalize spelling: collapse //, drop /./ and a trailing
  // slash. A '..' segment (or its percent-encoded spelling)
  // is traversal, not a moved checkout, and is foreign
  // however it would normalize (hooks/../hooks/...).
  const drive = /^[A-Za-z]:/.exec(slashed);
  const prefix = drive ? drive[0].toLowerCase() : '';
  const segments = [];
  for (const segment of slashed.slice(prefix.length).split('/')) {
    if (!segment || segment === '.') continue;
    if (/^(?:\.|%2e)+$/i.test(segment)) return null;
    segments.push(segment);
  }
  // Case is part of ownership: /old/LOUPE/HOOKS/... is a
  // different tree spelling, not this checkout moved. Only the
  // drive letter is case-folded (Windows).
  return prefix + '/' + segments.join('/');
}

function isLoupeHook(entry) {
  const script = hookScriptPath(entry);
  if (!script) return false;
  const root = ROOT.replace(/\\/g, '/').replace(/\/$/, '')
    .replace(/^[A-Za-z]:/, (drive) => drive.toLowerCase());
  // Own checkout root, or the stable loupe[-rNN]/hooks/
  // loupe-<known>.js suffix a moved checkout keeps. loupe-evil/
  // and other loupe-* trees are foreign and must survive.
  return script === root + '/hooks/loupe-activate.js' ||
    script === root + '/hooks/loupe-mode-tracker.js' ||
    /(^|\/)loupe(?:-r\d+)?\/hooks\/loupe-(?:activate|mode-tracker)\.js$/
      .test(script);
}

function isPonytailHook(entry) {
  const script = hookScriptPath(entry);
  if (!script) return false;
  const root = PONYTAIL_ROOT.replace(/\\/g, '/')
    .replace(/\/$/, '')
    .replace(/^[A-Za-z]:/, (drive) => drive.toLowerCase());
  // Own vendored root, or loupe[-rNN]/vendor/ponytail/... from a
  // moved checkout, with a known template script name only:
  // ponytail-evil.js in a loupe-shaped tree is not a hook the
  // template installs. Known names are the vendor templates'
  // (cursor/claude-codex/qoder): activate, mode-tracker,
  // subagent. A foreign vendor/ponytail tree
  // (evil/vendor/ponytail) is someone else's and must survive.
  return new RegExp('^' + root.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') +
      '/hooks/ponytail-(?:activate|mode-tracker|subagent)\\.js$').test(script) ||
    /(^|\/)loupe(?:-r\d+)?\/vendor\/ponytail\/hooks\/ponytail-(?:activate|mode-tracker|subagent)\.js$/
      .test(script);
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
    // A JSONC hooks.json (comments / trailing commas — a
    // common Cursor hand-edit) must name the file and the
    // remedy, not surface a bare "invalid JSON at position
    // N" the user cannot act on. Strict JSON only: nothing
    // is stripped or rewritten on their behalf.
    try {
      config = parseJsonStrict(
        fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
    } catch (error) {
      const duplicate = /duplicate JSON key/.test(error.message);
      const wrapped = new Error(file + ' is not valid strict JSON (' +
        error.message + '); comments and trailing commas (JSONC) ' +
        'are not supported — remove them and fix the JSON in ' +
        file + ', then re-run; nothing was changed');
      wrapped.exitCode = 64; // invalid input, like install
      throw wrapped;
    }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    const e = new Error(file + ' must contain a JSON object; nothing was changed'); e.exitCode = 64; throw e;
  }
  if (config.hooks === undefined) config.hooks = {};
  if (!config.hooks || typeof config.hooks !== 'object' || Array.isArray(config.hooks)) {
    const e = new Error(file + ': hooks must be an object; nothing was changed'); e.exitCode = 64; throw e;
  }
  for (const [event, entries] of Object.entries(config.hooks)) {
    if (!Array.isArray(entries)) {
      const e = new Error(file + ': hooks.' + event + ' must be an array; nothing was changed'); e.exitCode = 64; throw e;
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
  // A symlinked template (or symlinked vendor/ponytail/hooks
  // component above it) must not supply hook commands from
  // outside the checkout.
  {
    const parts = path.resolve(templatePath).split(path.sep);
    for (let i = Math.max(1, parts.length - 4); i <= parts.length;
        i += 1) {
      const component = parts.slice(0, i).join(path.sep) || path.sep;
      let stat;
      try {
        stat = fs.lstatSync(component);
      } catch (_) {
        throw new Error(owner + ' hook template is missing: ' +
          templatePath);
      }
      if (stat.isSymbolicLink()) {
        throw new Error(owner + ' hook template path contains a ' +
          'symlink (' + component + '); refusing to read hook ' +
          'commands through it');
      }
      if (i === parts.length &&
          (!stat.isFile() || stat.size > 1024 * 1024)) {
        throw new Error(owner + ' hook template must be a ' +
          'regular file <=1048576 bytes: ' + templatePath);
      }
    }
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
    const duplicate = /duplicate JSON key/.test(error.message);
    const wrapped = new Error(owner + ' hook template ' +
      templatePath + ' is not valid strict JSON (' +
      error.message + '); comments and trailing commas ' +
      '(JSONC) are not supported — restore the real ' +
      'checkout template and re-run; nothing was changed');
    wrapped.exitCode = 64; // invalid input, like install
    throw wrapped;
  }
  if (!template || !template.hooks || typeof template.hooks !== 'object' || Array.isArray(template.hooks)) {
    throw new Error(owner + ' hook template must contain a hooks object');
  }
  const result = {};
  for (const [event, entries] of Object.entries(template.hooks)) {
    if (!Array.isArray(entries)) throw new Error(owner + ' hook template hooks.' + event + ' must be an array');
    result[event] = entries.map((entry) => {
      // Template command shape is validated, not just token
      // presence: exactly node "<TOKEN>/hooks/<name>.js" —
      // a template smuggling 'curl ... | sh # TOKEN' or a
      // compound command is refused, never installed.
      const shape = new RegExp(
        '^node\\s+(?:"' + token +
        '/hooks/[A-Za-z0-9][A-Za-z0-9._-]*\\.js"|' + token +
        '/hooks/[A-Za-z0-9][A-Za-z0-9._-]*\\.js)$');
      if (!entry || typeof entry.command !== 'string' ||
          !shape.test(entry.command.trim())) {
        throw new Error(owner + ' hook template contains an unsupported entry for ' + event +
          ' (command must be exactly node "' + token +
          '/hooks/<name>.js")');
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

// Entry-level malformation inside an otherwise valid hooks
// object ({"command":123}, 123, "x", null, ...) is foreign user
// data: install/uninstall preserve it verbatim and still exit
// 0 — deleting it would eat user configuration, and refusing
// would block installing beside one broken entry. It must not
// be silent, though: Cursor may not run such an entry, so name
// each one on stderr (event + index + shape, never the value,
// which may be secret-shaped) and say it was preserved. A
// well-formed foreign entry (non-empty string command, or a
// prompt entry) and our own entries never warn.
function malformedForeignEntries(config) {
  const malformed = [];
  for (const [event, entries] of Object.entries(config.hooks)) {
    entries.forEach((entry, index) => {
      let reason = null;
      if (!entry || typeof entry !== 'object' ||
          Array.isArray(entry)) {
        reason = 'entry is not an object';
      } else if ('command' in entry &&
          (typeof entry.command !== 'string' ||
           entry.command.trim() === '')) {
        reason = '"command" is not a non-empty string';
      } else if (!('command' in entry) &&
          !(typeof entry.prompt === 'string' &&
            entry.prompt.trim() !== '')) {
        reason = 'entry has no "command"';
      }
      if (reason) malformed.push({ event, index, reason });
    });
  }
  return malformed;
}

// Once per process per entry: umbrella install/uninstall
// reads hooks.json more than once in one invocation, and the
// same malformed entry must not warn repeatedly. The key
// carries an occurrence ordinal among identical entries in
// the event (not the index, which shifts when our own
// entries are stripped) so [123, 123] still warns twice.
const warnedMalformed = new Set();
function warnMalformedForeignEntries(config, file) {
  // A non-numeric top-level version (version: "1", true, null,
  // an object) is foreign user data of the same class: Cursor
  // expects a numeric version, so it may not load the file at
  // all. Preserve it unchanged and still exit 0, but warn
  // naming the shape (never the value) instead of silently
  // carrying it through install/uninstall. A numeric version
  // (including a future one) and an absent version (install
  // writes 1) never warn.
  if (config.version !== undefined &&
      typeof config.version !== 'number') {
    const key = file + '\0version\0' +
      JSON.stringify(config.version);
    if (!warnedMalformed.has(key)) {
      warnedMalformed.add(key);
      console.error('warning: ' + file + ': "version" is not ' +
        'a number (Cursor expects a numeric hooks version); ' +
        'preserving it unchanged — Cursor may not load this ' +
        'file, so fix "version" in ' + file);
    }
  }
  const malformed = malformedForeignEntries(config);
  for (const { event, index, reason } of malformed) {
    const entryKey = JSON.stringify(config.hooks[event][index]);
    const ordinal = malformed.filter((other) =>
      other.event === event && other.index < index &&
      JSON.stringify(config.hooks[event][other.index]) ===
        entryKey).length;
    const key = file + '\0' + event + '\0' + reason + '\0' +
      ordinal + '\0' + entryKey;
    if (warnedMalformed.has(key)) continue;
    warnedMalformed.add(key);
    // The event name is user-controlled text: strip control /
    // bidi characters so it cannot forge extra warning lines.
    const label = String(event).replace(
      new RegExp(CONTROL_OR_BIDI.source, 'gu'), '?');
    console.error('warning: ' + file + ': hooks.' + label +
      '[' + index + '] is a malformed foreign hook entry (' +
      reason + '); preserving it unchanged — Cursor may not ' +
      'run it, so fix or remove that entry in ' + file);
  }
}

function stripHooks(config, predicate) {
  for (const [event, entries] of Object.entries(config.hooks)) {
    const kept = entries.filter((entry) => !predicate(entry));
    if (kept.length) config.hooks[event] = kept;
    else delete config.hooks[event];
  }
}

function installEntries(scope, getEntries, predicate, options = {}) {
  const file = hooksPath(scope);
  assertHooksPathSafe(file);
  return withFileLock(file, () => {
    const config = readConfig(file);
    if (options.warnMalformedForeign !== false) {
      warnMalformedForeignEntries(config, file);
    }
    if (config.version === undefined) config.version = 1;
    stripHooks(config, predicate);
    for (const [event, entries] of Object.entries(getEntries())) {
      config.hooks[event] = [...(config.hooks[event] || []), ...entries];
    }
    writeConfig(file, config);
    return file;
  });
}

function uninstallEntries(scope, predicate, options = {}) {
  const file = hooksPath(scope);
  if (!fs.existsSync(file)) return null;
  assertHooksPathSafe(file);
  return withFileLock(file, () => {
    if (!fs.existsSync(file)) return null;
    const config = readConfig(file);
    if (options.warnMalformedForeign !== false) {
      warnMalformedForeignEntries(config, file);
    }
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

function install(scope, options) {
  return installEntries(scope, loupeEntries, isLoupeHook, options);
}

function uninstall(scope, options) {
  return uninstallEntries(scope, isLoupeHook, options);
}

function installPonytail(scope, options) {
  return installEntries(scope, ponytailEntries, isPonytailHook,
    options);
}

function uninstallPonytail(scope, options) {
  return uninstallEntries(scope, isPonytailHook, options);
}

if (require.main === module) {
  const gated = cliGate(process.argv.slice(2), {
    boolFlags: ['--project'],
  }, 'usage: node scripts/cursor-hooks.js install|uninstall [--project]');
  if (gated.exitCode !== undefined) process.exit(gated.exitCode);
  const args = gated.args;
  const action = args[0];
  const scope = args.includes('--project') ? 'project' : 'user';
  // Exact shape only: a duplicate action (install install)
  // or duplicate --project is invalid usage (64), never a
  // silently deduplicated install.
  if (!['install', 'uninstall'].includes(action) ||
      args.length > 2 ||
      (args.length === 2 && args[1] !== '--project')) {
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
      // "Recognized": foreign or unrecognized entries may
      // still be in the file; uninstall only strips ours,
      // so it must not claim no Loupe hooks are present.
      console.log(file ? 'Removed Loupe hooks from ' + file : 'No recognized Loupe hooks in ' + hooksPath(scope));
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
  malformedForeignEntries,
  warnMalformedForeignEntries,
  entriesFromTemplate,
  readConfig,
  writeConfig,
  assertHooksPathSafe,
};
