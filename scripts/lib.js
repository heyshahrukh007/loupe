'use strict';

// Shared leaf module: constants and small helpers every checker agrees
// on, so copies cannot drift (one SECRET_NAME, one CONTROL_OR_BIDI,
// one CLI convention, one guarded writer). Imports nothing from the
// other checkers; the only dependency is atomic-file.js (also a leaf).

const fs = require('node:fs');
const path = require('node:path');
const { writeFileAtomic } = require('./atomic-file');

// Strongest secret-file name pattern (formerly boundaries.js): skips
// credentials(.json), secrets(.json), service-account* as well as the
// classic .env/key material names. Secret-named files are never read
// for content by any checker.
const SECRET_NAME = /^(\.env([._-].*)?|.*\.env([._-].*)?|\.envrc.*|\.npmrc.*|\.netrc.*|\.git-credentials.*|\.pypirc.*|auth\.json.*|id_(rsa|ed25519|ecdsa|dsa)([._-].*)?|(.*[._-])?(credentials?|secrets?|tokens?|passwords?|passwd|htpasswd|top[_-]?secrets?|client[_-]?secrets?|service[_-]?accounts?|private[_-]?keys?|api[_-]?keys?|apikeys?|signing[_-]?keys?|access[_-]?keys?|encryption[_-]?keys?)\d*(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)$)([._-].*)?|kubeconfig.*|\.vault-token.*|firebase-adminsdk.*|terraform\.tfstate.*|.*\.keytab.*|\.htpasswd.*|\.dockercfg.*|service-account.*|.*\.(pem|p12|pfx|keystore|jks|kdbx|ppk|tfvars)([._-].*)?|.*\.key($|\.(?!js$|ts$|tsx$|jsx$|mjs$|cjs$).*))$/i;

// Control, bidi-override, zero-width and Unicode tag characters
// (U+E0000-E007F): invisible text that can hide instructions or
// spoof identifiers. One set for every checker.
const CONTROL_OR_BIDI = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;

const SEVERITY_RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

// Base directory skip set; callers add their own extras explicitly
// (e.g. entry-points also skips test trees, corpus also skips out/).
const BASE_SKIP_DIRS = [
  '.git', 'node_modules', '.loupe', 'dist', 'build', '.next',
  'coverage', '.turbo',
];
function skipDirs(...extra) {
  return new Set([...BASE_SKIP_DIRS, ...extra]);
}
const SKIP_DIRS = skipDirs('vendor');

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function relPosix(root, absolute) {
  return path.relative(root, absolute).split(path.sep).join('/');
}

function inside(parent, child) {
  const relative = path.relative(parent, child);
  return relative === '' ||
    (!relative.startsWith('..' + path.sep) && relative !== '..' &&
     !path.isAbsolute(relative));
}

function validCalendarDate(ymd) {
  if (typeof ymd !== 'string') return false;
  const parts = ymd.split('-').map(Number);
  if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n))) {
    return false;
  }
  const [y, m, d] = parts;
  const date = new Date(Date.UTC(y, m - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === m - 1 &&
    date.getUTCDate() === d;
}

// Expiry horizon: an acceptance/rejection/exception may suppress for
// at most two years from the validation date. A 9999-12-31 expiry is
// forever wearing a date costume. `from` is a YYYY-MM-DD string (or
// Date); returns true when `ymd` is a valid date within the horizon
// (past dates are within it — they are expired, not invalid).
const MAX_EXPIRY_YEARS = 2;
function expiryWithinHorizon(ymd, from = new Date()) {
  if (!validCalendarDate(ymd)) return false;
  const fromDay = typeof from === 'string'
    ? from.slice(0, 10)
    : from.toISOString().slice(0, 10);
  if (!validCalendarDate(fromDay)) return false;
  const [y, m, d] = fromDay.split('-').map(Number);
  // Two calendar years later (Feb 29 clamps to Feb 28).
  const limit = new Date(Date.UTC(y + MAX_EXPIRY_YEARS, m - 1, d));
  if (limit.getUTCMonth() !== m - 1) limit.setUTCDate(0);
  return ymd <= limit.toISOString().slice(0, 10);
}

// Canonical repository-relative POSIX path only: no schemes, drive
// letters, dot segments, duplicate slashes, percent-encoding, or
// whitespace/invisible characters — one spelling per file.
function isRepoRelativePath(value) {
  if (typeof value !== 'string' || !value || value.length > 1024) return false;
  if (/[\0-\x20\x7f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}\\:%#]/u.test(value)) return false;
  if (value.startsWith('/') || value.endsWith('/')) return false;
  return value.split('/').every((part) => part && part !== '.' && part !== '..');
}

function todayUtc(now = new Date()) {
  return now.toISOString().slice(0, 10);
}

// Reject unknown keys in a nested record: an unrecognized field is
// either a typo (silently dropping intent) or smuggled payload that
// an exporter would copy verbatim. Returns error strings.
function unknownKeyErrors(record, allowedInput, label) {
  if (!isPlainObject(record)) return [];
  const allowed = allowedInput instanceof Set
    ? allowedInput : new Set(allowedInput);
  return Object.keys(record)
    .filter((key) => !allowed.has(key))
    .map((key) => label + ': unknown field "' + key + '" (allowed: ' +
      [...allowed].join(', ') + ')');
}

// Pick only the named fields (when present) — exporters copy through
// this so unknown keys can never ride into SARIF/baseline output even
// if a validator missed them.
function pickFields(record, fields) {
  const out = {};
  if (!isPlainObject(record)) return out;
  for (const field of fields) {
    if (record[field] !== undefined) out[field] = record[field];
  }
  return out;
}

// --- Guarded writer -------------------------------------------------
// Every --out write goes through here: refuse a symlinked final file
// and any symlinked parent directory component (a committed symlink
// .loupe -> /elsewhere must not redirect the write), then write
// atomically. `force` keeps the caller's overwrite semantics: without
// it an existing regular file is refused; with it, replaced.
function assertNoSymlinkDirs(targetPath, boundPath) {
  const target = path.resolve(targetPath);
  // Only components at/below the bound (repo root, default cwd) are
  // checked: a committed symlink inside the repo is the attack; the
  // user's own home/tmp symlinks above the repo are their environment.
  const bound = boundPath ? path.resolve(boundPath) : process.cwd();
  // The bound root itself must not be a symlink when explicitly
  // named: root -> /elsewhere would redirect every guarded write
  // while each component below it looks clean.
  if (boundPath) {
    try {
      if (fs.lstatSync(bound).isSymbolicLink()) {
        throw new Error('refusing to write through symlinked root: ' +
          bound);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
  const base = inside(bound, target) ? bound : path.parse(target).root;
  const parts = path.relative(base, path.dirname(target))
    .split(path.sep).filter((part) => part && part !== '.');
  let current = base;
  for (const part of parts) {
    current = path.join(current, part);
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch (error) {
      if (error.code === 'ENOENT') return; // rest will be created fresh
      throw error;
    }
    if (stat.isSymbolicLink()) {
      throw new Error('refusing to write through symlinked directory: ' +
        current);
    }
    if (!stat.isDirectory()) {
      throw new Error('output parent is not a directory: ' + current);
    }
  }
}

function writeGuarded(targetPath, contents, options = {}) {
  const target = path.resolve(targetPath);
  assertNoSymlinkDirs(target, options.root);
  let existing = null;
  try {
    existing = fs.lstatSync(target);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (existing) {
    if (existing.isSymbolicLink()) {
      throw new Error('refusing to replace a symbolic-link file: ' + target);
    }
    if (!existing.isFile()) {
      throw new Error('output destination is not a regular file: ' + target);
    }
    if (!options.force) {
      throw new Error('output already exists (pass --force to replace): ' +
        target);
    }
  }
  // The parent chain was verified above; mkdir only creates the
  // missing tail, which cannot be a symlink yet.
  if (options.dirMode !== undefined) {
    fs.mkdirSync(path.dirname(target),
      { recursive: true, mode: options.dirMode });
  }
  writeFileAtomic(target, contents, options);
  return target;
}

// --- Shared CLI convention ------------------------------------------
// One parser shape for every checker:
//   --help / -h            -> help (exit 0), alone or with nothing else
//   --self-test            -> only alone; extra args are invalid (64)
//   --flag=value           -> accepted for value flags everywhere
//   duplicate flags        -> invalid (repeatable flags opt in)
//   value flag + --flag    -> invalid in space form (a flag is
//                             never a value); --flag=--value is the
//                             explicit = form and IS consumed
// normalizeCliArgs rewrites argv (the args after `node script.js`)
// into canonical `--flag value` form for each checker's own parser,
// or throws CliUsageError. Returns { help: true } for --help.
class CliUsageError extends Error {}

function normalizeCliArgs(argv, spec = {}) {
  const valueFlags = new Set(spec.valueFlags || []);
  const boolFlags = new Set(spec.boolFlags || []);
  const repeatable = new Set(spec.repeatable || []);
  // A lone --help/-h anywhere with no other args prints usage, exit 0.
  if (argv.length === 1 && (argv[0] === '--help' || argv[0] === '-h')) {
    return { help: true, args: [] };
  }
  if (argv.includes('--self-test')) {
    if (argv.length !== 1) {
      throw new CliUsageError('--self-test takes no other arguments');
    }
    return { help: false, args: argv.slice() };
  }
  const seen = new Set();
  const out = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      throw new CliUsageError('--help takes no other arguments');
    }
    if (!arg.startsWith('--')) {
      out.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    const name = eq === -1 ? arg : arg.slice(0, eq);
    const inlineValue = eq === -1 ? undefined : arg.slice(eq + 1);
    if (valueFlags.has(name)) {
      if (seen.has(name) && !repeatable.has(name)) {
        throw new CliUsageError('duplicate flag ' + name);
      }
      seen.add(name);
      if (inlineValue !== undefined) {
        if (inlineValue === '') {
          throw new CliUsageError(name + ' requires a non-empty value');
        }
        // --flag=--value splits like any = form: the = spelling is
        // the explicit "this is a value" signal, and every checker
        // parser consumes the token after a value flag as its
        // value (the space form above still rejects a following
        // flag, so a forgotten value cannot swallow the next flag).
        out.push(name, inlineValue);
      } else {
        const next = argv[i + 1];
        if (next === undefined || next.startsWith('--')) {
          throw new CliUsageError(name + ' requires a value (got ' +
            (next === undefined ? 'nothing' : next) + ')');
        }
        out.push(name, next);
        i++;
      }
    } else if (boolFlags.has(name)) {
      if (inlineValue !== undefined) {
        throw new CliUsageError(name + ' takes no value');
      }
      if (seen.has(name) && !repeatable.has(name)) {
        throw new CliUsageError('duplicate flag ' + name);
      }
      seen.add(name);
      out.push(name);
    } else {
      // Unknown flag: pass through untouched so the checker's own
      // parser rejects it with its usage message (still exit 64).
      // A duplicate unknown is still a duplicate.
      if (seen.has(name) && !repeatable.has(name)) {
        throw new CliUsageError('duplicate flag ' + name);
      }
      seen.add(name);
      out.push(arg);
    }
  }
  return { help: false, args: out };
}

// Convenience for main(): normalize or print usage + return 64.
// Returns { args } on success, { exitCode } when the caller should
// return immediately (help printed, or usage error).
function cliGate(argv, spec, usage) {
  try {
    const normalized = normalizeCliArgs(argv, spec);
    if (normalized.help) {
      console.log(usage);
      return { exitCode: 0 };
    }
    return { args: normalized.args };
  } catch (error) {
    if (error instanceof CliUsageError) {
      console.error(error.message + '\n' + usage);
      return { exitCode: 64 };
    }
    throw error;
  }
}

// Backdating guard (SS2): a --now/--today in the past revives expired
// suppressions silently. CLI dates must not precede the real today;
// tests inject clocks through the library API, not the CLI.
function assertNotBackdated(flag, ymd, now = new Date()) {
  if (typeof ymd === 'string' && ymd.slice(0, 10) < todayUtc(now)) {
    throw new CliUsageError(flag + ' ' + ymd.slice(0, 10) +
      ' is in the past; backdating revives expired suppressions and ' +
      'is refused (inject a clock via the library API in tests)');
  }
}


// Whole source-tree names, shared by scanner-leads (broad scanner
// allowlists) and boundaries (broad allowlist entries) so the two
// cannot drift: an allowlist covering one of these trees wholesale
// (src/**, web/**, {src,lib}/**, sr?/**, s*/**) suppresses a whole
// tree, not a specific crossing/lead. Documented in
// docs/boundaries.md and docs/scanner-leads-fp-loop.md.
const TREE_NAMES = [
  'src', 'app', 'lib', 'packages', 'services', 'scripts', 'tests',
  'hooks', 'server', 'backend', 'source', 'code', 'internal', 'pkg',
  'web', 'api', 'client', 'frontend',
];

// Expand {a,b} brace groups (bounded); a pattern with no braces
// expands to itself.
function expandBraces(pattern, cap = 4096, nesting = 0) {
  const value = String(pattern);
  if (value.length > 100000) return null;
  if (nesting === 0) {
    let maxDepth = 0;
    let current = 0;
    for (const char of value) {
      if (char === '{') { current += 1; maxDepth = Math.max(maxDepth, current); }
      else if (char === '}') current = Math.max(0, current - 1);
    }
    if (maxDepth > 32) return null;
  }
  const open = value.indexOf('{');
  if (open === -1) return [value];
  let depth = 0;
  let close = -1;
  for (let i = open; i < value.length; i += 1) {
    if (value[i] === '{') depth += 1;
    else if (value[i] === '}') {
      depth -= 1;
      if (depth === 0) { close = i; break; }
    }
  }
  if (close === -1) return [value];
  const inner = value.slice(open + 1, close);
  const parts = [];
  let partDepth = 0;
  let start = 0;
  for (let i = 0; i < inner.length; i += 1) {
    if (inner[i] === '{') partDepth += 1;
    else if (inner[i] === '}') partDepth -= 1;
    else if (inner[i] === ',' && partDepth === 0) {
      parts.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(inner.slice(start));
  const out = [];
  for (const part of parts) {
    const expansions = expandBraces(
      value.slice(0, open) + part + value.slice(close + 1),
      cap, nesting + 1);
    if (expansions === null) return null;
    for (const expanded of expansions) {
      out.push(expanded);
      if (out.length > cap) return null;
    }
  }
  return out;
}

// Does a glob segment (with * / ?) match a literal name?
function segmentMatchesName(segment, name) {
  if (String(segment).includes('*') &&
      String(segment).includes('[')) return false;
  let source = '';
  const text = String(segment);
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (char === '*') source += '[^/]*';
    else if (char === '?') source += '[^/]';
    else if (char === '[') {
      let j = i + 1;
      if (text[j] === '!' || text[j] === '^') j += 1;
      if (text[j] === ']') j += 1;
      while (j < text.length && text[j] !== ']') j += 1;
      if (j >= text.length) { source += '\\['; continue; }
      let body = text.slice(i + 1, j);
      const negated = body.startsWith('!') || body.startsWith('^');
      if (negated) body = body.slice(1);
      source += '[' + (negated ? '^' : '') + body + ']';
      i = j;
    } else if (char === '\\' && text[i + 1] === 'p' &&
        text[i + 2] === '{') {
      const close = text.indexOf('}', i + 3);
      if (close === -1) { source += '\\\\'; continue; }
      source += '[\\p{' + text.slice(i + 3, close) + '}]';
      i = close;
    } else {
      source += char.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  try {
    return new RegExp('^' + source + '$', 'u').test(name);
  } catch {
    return false;
  }
}

// A segment that matches (nearly) any name: *, **, ?*, *?, ???* ...
function isWildSegment(segment) {
  return /^[?*]+$/.test(segment) && segment.includes('*');
}

// Whole-tree pattern: a tree name (possibly glob-spelled, possibly
// one brace alternative) followed only by wild segments, optionally
// behind a leading **/. A bare tree name counts: patterns cover
// everything under them. Any brace alternative being whole-tree
// makes the pattern whole-tree (it suppresses that tree).
function isWholeTreePattern(pattern) {
  const protectedPattern = String(pattern).trim()
    .replace(/\\p\{[^}]+\}/g, '[\\p{L}]')
    .replace(/\[\\p\{L\}\]/g, '\u0001');
  const expansions = expandBraces(protectedPattern)
    ?.map((expanded) => expanded.replace(/\u0001/g, '[\\p{L}]'));
  if (expansions === null) return true;
  return expansions.some((expanded) => {
    const segments = expanded.replace(/^\.\//, '')
      .split('/').filter((part) => part !== '');
    const check = (parts) => parts.length > 0 &&
      TREE_NAMES.some((name) => segmentMatchesName(parts[0], name)) &&
      parts.slice(1).every(isWildSegment);
    return check(segments) ||
      (segments.length >= 2 && segments[0] === '**' &&
        check(segments.slice(1)));
  });
}

// Matches-everything pattern: every segment wild (*, **, ?*, ...),
// in any brace alternative.
function isMatchAllPattern(pattern) {
  const expansions = expandBraces(String(pattern).trim());
  if (expansions === null) return true;
  return expansions.some((expanded) => {
    const segments = expanded.replace(/^\.\//, '')
      .split('/').filter((part) => part !== '');
    return segments.length > 0 && segments.every(isWildSegment);
  });
}

// TypeScript declaration files are not runtime source; one
// definition so checkers cannot drift (.d.ts/.d.mts/.d.cts).
const DECL_FILE = /\.d\.(ts|mts|cts)$/i;

module.exports = {
  DECL_FILE,
  SECRET_NAME,
  CONTROL_OR_BIDI,
  SEVERITY_RANK,
  SKIP_DIRS,
  skipDirs,
  isPlainObject,
  relPosix,
  inside,
  validCalendarDate,
  isRepoRelativePath,
  MAX_EXPIRY_YEARS,
  expiryWithinHorizon,
  todayUtc,
  unknownKeyErrors,
  pickFields,
  assertNoSymlinkDirs,
  writeGuarded,
  CliUsageError,
  normalizeCliArgs,
  cliGate,
  assertNotBackdated,
  TREE_NAMES,
  expandBraces,
  segmentMatchesName,
  isWildSegment,
  isWholeTreePattern,
  isMatchAllPattern,
};
