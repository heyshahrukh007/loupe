#!/usr/bin/env node
'use strict';

// Model-free pre-check: deterministic pattern + live-key scan that runs
// locally before (or instead of) sending a diff to a model.
//   node scripts/pre-check.js diff --root . [--staged | --base <ref> |
//        --diff-file <file>]
//   node scripts/pre-check.js files --root . <path>...
//   node scripts/pre-check.js guidance --root . [--for <path>]
//   node scripts/pre-check.js patch-check --root . <file.patch>
//   node scripts/pre-check.js --self-test
//
// The key scan looks at ADDED lines only (a key already in the repo is
// the audit's problem; a key this diff adds is stopped here). Reports
// carry file/line/kind only — never the matched value, never the line
// text — so the report itself is safe to paste anywhere. Secret-named
// files are never sent to a model, but they ARE key-scanned locally:
// "excluded from the model" must not mean "excluded from checking".
// Bounded reads everywhere; anything skipped for size/binary/symlink
// reasons is named in `skipped` and makes the run incomplete, never
// silently clean. A working-tree/staged diff also names untracked
// files and the opposite half of the change in `skipped`:
// --staged names unstaged modifications and a plain diff names
// staged modifications, so neither half is silently unscanned
// (git diff cannot see them, so a live key in an
// untracked file must not read as a clean zero-file scan), and a
// diff that scans zero files is incomplete (10), never clean.
// No hooks, no SDK, no network, zero dependencies.
//
// Exit codes (shared Loupe checker contract): 0 clean, 1 findings (or
// a patch that does not apply / is unsafe), 10 incomplete (skipped
// input, guidance problems, patch needs panel review for sensitive
// paths), 64 invalid usage/input.

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const {
  SECRET_NAME, CONTROL_OR_BIDI, cliGate, isSecretCitationPath,
  symlinkedRoot,
} = require('./lib');

// Pre-screen argv before cliGate: an unknown flag (or a value
// flag followed by another flag) is usage-only, so a
// secret-shaped flag name is never echoed by any parser layer.
function hasUnknownFlag(args, valueFlags, boolFlags = []) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    const name = eq === -1 ? arg : arg.slice(0, eq);
    if (name === '--help' || name === '--self-test') continue;
    if (valueFlags.includes(name)) {
      if (eq === -1) {
        const next = args[i + 1];
        if (next === undefined || next.startsWith('--')) return true;
        i += 1;
      }
    } else if (!boolFlags.includes(name)) return true;
  }
  return false;
}

// The reviewed repo's .git/config is attacker-controlled:
// filter.<driver>.clean executes when git diff hashes a
// worktree file .gitattributes assigns to that driver, and
// fsmonitor/hooksPath execute on stock git. Every git call
// here neutralizes the dangerous keys, scrubs environment that
// could inject config (GIT_CONFIG_* carries filter commands
// just as surely as .git/config), and overrides every filter
// driver enumerated from the merged config to `cat`. Reading
// config does not execute filters; enumerated values are
// parsed for keys only, never logged. Same contract as
// pr-ledger's gitSafeArgs (kept local: checkers do not import
// each other).
const GIT_SAFE_CONFIG = [
  '-c', 'core.fsmonitor=',
  '-c', 'core.hooksPath=',
  '-c', 'core.pager=cat',
  '-c', 'protocol.ext.allow=never',
  '-c', 'diff.external=',
  '-c', 'core.sshCommand=',
  '-c', 'core.untrackedCache=false',
  '-c', 'gc.auto=0',
];
function gitEnv() {
  const env = { ...process.env, GIT_TERMINAL_PROMPT: '0' };
  for (const key of Object.keys(env)) {
    if (/^GIT_(DIR|WORK_TREE|INDEX_FILE|OBJECT_DIRECTORY|ALTERNATE_OBJECT_DIRECTORIES|NAMESPACE|PREFIX|ATTR_SOURCE)$/
        .test(key) || /^GIT_CONFIG(_.*)?$/.test(key)) delete env[key];
  }
  env.GIT_CONFIG_NOSYSTEM = '1';
  return env;
}
function parseFilterDrivers(configOutput) {
  const drivers = new Set();
  for (const entry of String(configOutput).split('\0')) {
    const key = entry.split('\n')[0];
    const match = /^filter\.(.+)\.(clean|smudge|process)$/.exec(key);
    if (match) drivers.add(match[1]);
  }
  return [...drivers].sort();
}
function filterOverrideArgs(drivers) {
  if (drivers.length > 256) {
    throw new Error('too many git filter drivers configured; ' +
      'refusing to run git against an uninspected config');
  }
  const args = [];
  for (const driver of drivers) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(driver) ||
        /(^|\/)\.\.?(\/|$)/.test(driver) ||
        driver.endsWith('.') || driver.endsWith('/')) {
      throw new Error('git filter driver name cannot be ' +
        'neutralized safely; refusing to run git against this ' +
        'config');
    }
    for (const kind of ['clean', 'smudge', 'process']) {
      args.push('-c', 'filter.' + driver + '.' + kind + '=cat');
    }
    args.push('-c', 'filter.' + driver + '.required=false');
  }
  return args;
}
function gitSafeArgs(root) {
  let drivers = [];
  try {
    const out = execFileSync('git',
      [...GIT_SAFE_CONFIG, '-C', root, 'config', '--null',
        '--get-regexp', '^filter\\.'],
      { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, env: gitEnv() });
    drivers = parseFilterDrivers(out);
  } catch (error) {
    if (error.status !== 1) {
      throw new Error('could not enumerate git filter drivers ' +
        'for --root; refusing to run git against an ' +
        'uninspected config');
    }
  }
  return [...GIT_SAFE_CONFIG, ...filterOverrideArgs(drivers)];
}
function gitExec(root, args, options = {}) {
  return execFileSync('git', [...gitSafeArgs(root), '-C', root, ...args],
    { encoding: 'utf8', maxBuffer: MAX_DIFF_BYTES, env: gitEnv(),
      ...options });
}

const MAX_DIFF_BYTES = 5 * 1024 * 1024;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_PATCH_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 500;
const MAX_LINES = 200000;
const GUIDANCE_FILE_BUDGET = 16 * 1024;
const GUIDANCE_TOTAL_BUDGET = 32 * 1024;

// Inclusion taxonomy. included: may be read by the model. secret:
// never sent to a model, still key-scanned locally. excluded: not
// model input and not scanned (vendored/generated/binary/lockfiles) —
// named in skipped when a diff touches it, so exclusion is visible.
function classifyPath(relative) {
  const rel = String(relative).split(path.sep).join('/');
  const name = rel.split('/').pop().toLowerCase();
  const lowerRel = rel.toLowerCase();
  // ONE secret definition: the shared isSecretCitationPath
  // (gh/hosts.yml, google-services.json, vault/otp/keychain/
  // truststore/password-store stores, and any secret segment
  // such as config/.env/prod or a/id_rsa/b), not a local list
  // that drifts from every other checker.
  if (isSecretCitationPath(rel) || SECRET_NAME.test(name) ||
      name.includes('credentials') ||
      name.startsWith('terraform.tfstate') ||
      // Data dumps are secret whatever their directory:
      // backup.sql, dump.sql and prod.db carry the rows, not
      // the schema (schema.sql / migrations stay included).
      // A .db3 database file (data.db3) and a .bak backup
      // (db.bak) carry the rows whatever their stem says.
      /(backup|dump|prod|production|live)[^/]*\.(sql|db|sqlite3?|dump|rdb)$/
        .test(name) ||
      /\.(db3|bak)$/.test(name) ||
      /(^|\/)(\.aws|\.ssh|\.kube|\.gnupg|\.docker|secrets|credentials)\//
        .test(lowerRel)) {
    return 'secret';
  }
  if (/(^|\/)(node_modules|vendor|\.git|dist|build|coverage|\.next|\.turbo)\//
        .test(lowerRel) ||
      ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'cargo.lock',
        'composer.lock', 'poetry.lock', 'gemfile.lock'].includes(name) ||
      /\.min\.(js|css)$/.test(name) ||
      /\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|woff2?|ttf|mp4|mp3|wasm|bin|exe|dll|so|dylib)$/
        .test(name) ||
      (lowerRel.startsWith('.loupe/') &&
        !['.loupe/boundaries.json', '.loupe/controls.json',
          '.loupe/guidance.md', '.loupe/fitness.md'].includes(lowerRel))) {
    return 'excluded';
  }
  return 'included';
}

// Live-key shapes. Kinds only in reports; the value is never copied
// out. Placeholder-shaped values (EXAMPLE/FAKE/XXXX/...) are not live
// keys and are skipped — a fixture that must trip this scanner uses a
// value assembled at runtime, not a placeholder word.
const KEY_PATTERNS = [
  ['aws-access-key-id', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ['github-token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g],
  ['anthropic-api-key', /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g],
  ['openai-api-key', /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g],
  ['slack-token', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
  ['google-api-key', /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ['stripe-live-key', /\b[rs]k_live_[A-Za-z0-9]{16,}\b/g],
  ['private-key-block', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g],
  ['jwt', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g],
  ['gitlab-token', /\bglpat-[A-Za-z0-9_-]{20,}\b/g],
  ['npm-token', /\bnpm_[A-Za-z0-9]{20,}\b/g],
  ['pypi-token', /\bpypi-[A-Za-z0-9_-]{20,}\b/g],
  ['docker-pat', /\bdckr_pat_[A-Za-z0-9_-]{16,}\b/g],
  ['twilio-api-key', /\bSK[0-9a-fA-F]{32}\b/g],
  // Twilio account SID: AC + 32 hex, the SK key's pair.
  ['twilio-account-sid', /\bAC[0-9a-fA-F]{32}\b/g],
  ['age-secret-key', /\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b/g],
  ['shopify-access-token', /\bshppa_[A-Za-z0-9]{16,}\b/g],
  ['digitalocean-token', /\bdop_v1_[A-Za-z0-9]{16,}\b/g],
  ['huggingface-token', /\bhf_[A-Za-z0-9]{16,}\b/g],
  ['sendgrid-api-key', /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g],
];
// Generic secret assignment shapes are parsed in
// genericSecretFindings below (quoted/unquoted/concatenated).
// Placeholder detection is anchored to the value's whole shape,
// never a substring: exampleX9f8... and fake-but-real-<random>
// contain a placeholder word and are still live-shaped secrets.
// A value is a placeholder only when every separator-delimited
// token is placeholder vocabulary, digits, or an x-run
// (example-secret-value-99, your-token-here-123456), or it is an
// env lookup / template reference, a repeated-character run, or
// the exact documented AWS example key id.
const PLACEHOLDER_TOKENS = new Set([
  'example', 'fake', 'placeholder', 'dummy', 'sample', 'changeme',
  'change', 'me', 'redacted', 'your', 'yours', 'here', 'token',
  'secret', 'password', 'passwd', 'key', 'api', 'access', 'private',
  'public', 'demo', 'mock', 'stub', 'todo',
  'insert', 'replace', 'enter', 'value', 'values', 'credential',
  'credentials', 'auth', 'bearer', 'session', 'cookie', 'user',
  'username', 'none', 'null', 'undefined', 'empty', 'missing',
  'required', 'config', 'my', 'the', 'a', 'an', 'this', 'is',
  'not', 'apikey', 'testkey', 'examplekey',
]);
// Environment words (test/dev/local/admin/default/staging) are
// what real default credentials are made of:
// test-dev-local-admin-default-123456 is a live-shaped default,
// not a placeholder. A placeholder needs an explicit marker.
const EXPLICIT_PLACEHOLDER = new Set([
  'example', 'fake', 'placeholder', 'dummy', 'sample', 'changeme',
  'redacted', 'your', 'yours', 'insert', 'replace', 'todo',
  'demo', 'mock', 'stub', 'testkey', 'examplekey',
]);
function isPlaceholder(value) {
  const text = String(value);
  if (text.includes('${') || /process\.env/.test(text)) return true;
  if (text === 'AKIAIOSFODNN7EXAMPLE') return true;
  if (/^(.)\1{7,}$/.test(text)) return true;
  const tokens = text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (!tokens.length) return true;
  const hasExplicit = tokens.some((token) =>
    EXPLICIT_PLACEHOLDER.has(token) || /^x{3,}$/.test(token) ||
    /^(example|fake|dummy|sample|placeholder|changeme|redacted|testkey)\d+$/
      .test(token));
  if (!hasExplicit) return false;
  return tokens.every((token) =>
    PLACEHOLDER_TOKENS.has(token) || /^\d+$/.test(token) ||
    /^x+$/.test(token) ||
    /^(example|fake|dummy|sample|placeholder|changeme|redacted|testkey)\d+$/
      .test(token));
}

// Is an assignment target name secret-shaped? Segment the name
// on snake/kebab/camel boundaries so clientSecret, authToken,
// sessionSecret, privateKey, apiKey, aws_secret_access_key and
// API_KEY count, while secretary (one segment) does not.
function isSecretName(name) {
  const segments = String(name)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/).filter(Boolean)
    .map((segment) => segment.toLowerCase());
  const joined = segments.join('');
  // Mirror list: lib exposes SECRET_NAME (file names) but no
  // shared secret-assignment-name set, so the generic names
  // dbPass/passcode/passwd/pwd live here until lib does.
  if (segments.some((segment) =>
      ['secret', 'token', 'password', 'passwd', 'passcode',
        'passphrase', 'pwd', 'pass', 'credential',
        'credentials'].includes(segment))) return true;
  return ['apikey', 'privatekey', 'accesskey', 'secretkey',
    'authkey', 'signingkey', 'encryptionkey', 'masterkey',
    'clientsecret', 'sessionsecret', 'jwtsecret'].includes(joined) ||
    joined.endsWith('apikey') || joined.endsWith('privatekey') ||
    joined.endsWith('secretkey');
}

function genericSecretFindings(file, lineNo, text) {
  const findings = [];
  const report = (value) => {
    if (value.length >= 16 && /[0-9]/.test(value) &&
        /[A-Za-z]/.test(value) && !isPlaceholder(value) &&
        !KEY_PATTERNS.some(([, pattern]) => {
          pattern.lastIndex = 0;
          return pattern.test(value);
        })) {
      findings.push({ file, line: lineNo,
        kind: 'generic-secret-assignment', check: 'live-key' });
    }
  };
  // Quoted value, optionally concatenated: const secret =
  // 'abcd1234' + 'efgh5678'; "apiKey": "..."; clientSecret: '...'
  const quoted = /["']?([A-Za-z_$][A-Za-z0-9_$-]*)["']?\s*[:=]\s*(['"`])([^'"`\s]+)\2((?:\s*\+\s*(['"`])[^'"`\s]+\5)*)/g;
  let match;
  while ((match = quoted.exec(text)) !== null) {
    if (!isSecretName(match[1])) continue;
    let value = match[3];
    if (match[4]) {
      for (const part of match[4].matchAll(
          /(['"`])([^'"`\s]+)\1/g)) value += part[2];
    }
    report(value);
  }
  // Unquoted env/YAML value: API_KEY=..., aws_secret_access_key=...,
  // clientSecret: value. Env references ($VAR, ${VAR}) and
  // template lookups are not literals.
  const unquoted =
    /(?:^|[\s{,;])(?:export\s+)?["']?([A-Za-z_$][A-Za-z0-9_$-]*)["']?\s*([:=])\s*([^\s'"`,;}\]]{16,})/g;
  while ((match = unquoted.exec(text)) !== null) {
    if (!isSecretName(match[1])) continue;
    // Unquoted '=' values are env-style only: snake/upper names
    // or env/config files. In code, secret = someVariable is an
    // expression, not a literal.
    if (match[2] === '=' && !match[1].includes('_') &&
        match[1] !== match[1].toUpperCase() &&
        !/(^|\/)\.env|\.(env|ini|cfg|conf|ya?ml|toml|properties)$/i
          .test(file)) continue;
    match[2] = match[3];
    if (match[2].startsWith('$') || match[2].includes('${')) continue;
    // An expression is not a literal: sessionToken =
    // Math.random().toString(36) and token = config.value are
    // code, not env/YAML literal values.
    if (/[()]/.test(match[2]) ||
        /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+$/.test(match[2])) {
      continue;
    }
    report(match[2]);
  }
  // Env fallback literal: const apiKey = process.env.API_KEY ||
  // "<literal>" (also ??, chained env refs, Deno/os.environ/
  // getenv forms). The env lookup looks like the secure shape;
  // the literal is the default that runs when nobody configured
  // anything. Flagged when the env name or the assignment
  // target is secret-shaped; the literal must clear the same
  // length/placeholder bar as a direct assignment.
  const envRef = String.raw`(?:process\.env(?:\.([A-Za-z_$][\w$]*)|\[\s*['"]([^'"]+)['"]\s*\])|Deno\.env\.get\(\s*['"]([^'"]+)['"]\s*\)|os\.environ(?:\.get\(\s*['"]([^'"]+)['"]\s*\)|\[\s*['"]([^'"]+)['"]\s*\])|getenv\(\s*['"]([^'"]+)['"]\s*\))`;
  const envFallback = new RegExp(envRef +
    String.raw`(?:\s*(?:\|\||\?\?)\s*` + envRef + String.raw`)*` +
    String.raw`\s*(?:\|\||\?\?)\s*(['"\x60])([^'"\x60]+)\13` +
    String.raw`((?:\s*\+\s*(['"\x60])[^'"\x60]+\16)*)`, 'g');
  while ((match = envFallback.exec(text)) !== null) {
    const envNames = match.slice(1, 13).filter(Boolean);
    const before = text.slice(0, match.index);
    const target = /([A-Za-z_$][A-Za-z0-9_$-]*)["']?\s*[:=][^=;{,]*$/
      .exec(before);
    if (!envNames.some((name) => isSecretName(name)) &&
        !(target && isSecretName(target[1]))) continue;
    let value = match[14];
    if (match[15]) {
      for (const part of match[15].matchAll(
          /(['"`])([^'"`]+)\1/g)) value += part[2];
    }
    if (value.length >= 16 && /[0-9]/.test(value) &&
        /[A-Za-z]/.test(value) && !isPlaceholder(value) &&
        !KEY_PATTERNS.some(([, pattern]) => {
          pattern.lastIndex = 0;
          return pattern.test(value);
        })) {
      findings.push({ file, line: lineNo,
        kind: 'env-fallback-secret', check: 'live-key' });
    }
  }
  // Authorization: Bearer <token> (header literal in code/config).
  const bearer = /Authorization["']?\s*:\s*["']?Bearer\s+([A-Za-z0-9._~+/=-]{16,})/gi;
  while ((match = bearer.exec(text)) !== null) {
    if (!isPlaceholder(match[1])) {
      findings.push({ file, line: lineNo,
        kind: 'authorization-bearer', check: 'live-key' });
    }
  }
  // Bare Bearer <48-char token> with no Authorization: prefix
  // (a header value copied into code/config) is the same live
  // credential, lowercase bearer included (auth schemes are
  // case-insensitive); a short/prose bearer mention is not.
  const bareBearer = /\bBearer\s+([A-Za-z0-9._~+/=-]{32,})/gi;
  while ((match = bareBearer.exec(text)) !== null) {
    if (/Authorization["']?\s*:\s*["']?$/i
        .test(text.slice(Math.max(0, match.index - 24),
          match.index))) continue;
    if (!isPlaceholder(match[1])) {
      findings.push({ file, line: lineNo,
        kind: 'authorization-bearer', check: 'live-key' });
    }
  }
  // Azure connection strings: AccountKey=<base64> is not a
  // secret-shaped assignment name, so it needs its own shape.
  const azureKey = /\bAccountKey\s*=\s*([A-Za-z0-9+/]{40,}={0,2})/g;
  while ((match = azureKey.exec(text)) !== null) {
    if (!isPlaceholder(match[1])) {
      findings.push({ file, line: lineNo,
        kind: 'azure-account-key', check: 'live-key' });
    }
  }
  // Azure SAS: SharedAccessSignature=sr=...&sig=<signature>
  // is a signed credential riding in a connection string;
  // the sig value is the secret, sr/se alone are not.
  const azureSas = /\bSharedAccessSignature\s*=\s*[^"'\s;]*?\bsig=([A-Za-z0-9%+/=_-]{16,})/g;
  while ((match = azureSas.exec(text)) !== null) {
    if (!isPlaceholder(match[1])) {
      findings.push({ file, line: lineNo,
        kind: 'azure-sas-signature', check: 'live-key' });
    }
  }
  // Authorization: Basic <base64 user:password> — the bearer
  // check's sibling. A documented placeholder pair
  // (user:password) is not a live credential.
  const basic = /Authorization["']?\s*:\s*["']?Basic\s+([A-Za-z0-9+/=_-]{4,})/gi;
  while ((match = basic.exec(text)) !== null) {
    let decoded = '';
    try {
      decoded = Buffer.from(match[1], 'base64').toString('utf8');
    } catch (_) { /* undecodable: judge on shape alone */ }
    const passwordPart = decoded.includes(':')
      ? decoded.slice(decoded.indexOf(':') + 1) : '';
    // Short Basic values count only when they decode to a
    // user:password pair (u:p); 'Basic auth' prose does not.
    if (match[1].length < 12 && !decoded.includes(':')) continue;
    if (isPlaceholder(match[1]) ||
        (passwordPart && isPlaceholder(passwordPart)) ||
        /^(?:password|pass|example|changeme)$/i.test(passwordPart)) {
      continue;
    }
    findings.push({ file, line: lineNo,
      kind: 'authorization-basic', check: 'live-key' });
  }
  // URL credentials: postgres://user:pass@host,
  // https://user:pass@host — a password in a URL literal.
  // Empty-user forms count too: redis://:password@host.
  const urlCredentials =
    /\b[a-z][a-z0-9+.-]*:\/\/([^\s:\/@'"]*):([^\s@\/'"]{4,})@/gi;
  while ((match = urlCredentials.exec(text)) !== null) {
    if (match[2].includes('${') || isPlaceholder(match[2]) ||
        /^(?:password|pass|example|changeme)$/i.test(match[2])) {
      continue;
    }
    findings.push({ file, line: lineNo,
      kind: 'url-credentials', check: 'live-key' });
  }
  // Assembly leads: a secret-named value built from pieces
  // (array-join, concatenation, template interpolation,
  // base64/hex decode via atob/Buffer.from with a literal
  // or variable payload, char codes, reversed string)
  // evades literal shapes; name it as a lead. The same
  // construction under a non-secret name stays clean.
  const assembly = [
    ['secret-array-join-assembly',
      /["']?([A-Za-z_$][A-Za-z0-9_$-]*)["']?\s*[:=]\s*(?:\[[^\]]*\]|Array\.of\([^)]*\))\s*\.\s*join\s*\(/g],
    // parts.join('') assembly: the pieces live in a variable,
    // so no literal array rides on the assignment line.
    ['secret-parts-join-assembly',
      /["']?([A-Za-z_$][A-Za-z0-9_$-]*)["']?\s*[:=]\s*[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?\s*\.\s*join\s*\(/g],
    // Concatenation: 'sk-' + part, part + 'x', or named
    // pieces (prefix + suffix) under a secret name.
    ['secret-concat-assembly',
      /["']?([A-Za-z_$][A-Za-z0-9_$-]*)["']?\s*[:=]\s*(?:['"`][^'"`]*['"`]\s*\+|[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?\s*\+\s*['"`]|(?=[\w$]*(?:part|prefix|suffix|segment|chunk|piece|half))[A-Za-z_$][\w$]*\s*\+\s*[A-Za-z_$][\w$]*)/gi],
    // Template interpolation with static text or two
    // interpolated pieces: `sk-${part}`, `${a}${b}`.
    ['secret-template-assembly',
      /["']?([A-Za-z_$][A-Za-z0-9_$-]*)["']?\s*[:=]\s*`(?:[^`$]{2,}\$\{[^}]+\}[^`]*|\$\{[^}]+\}\$\{[^}]+\}[^`]*)`/g],
    ['secret-base64-assembly',
      /["']?([A-Za-z_$][A-Za-z0-9_$-]*)["']?\s*[:=]\s*(?:Buffer\.from\s*\(\s*(?:['"`][^'"`]+['"`]|[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*|`[^`]*`)\s*,\s*['"`](?:base64|hex)['"`]\s*\)|atob\s*\(\s*(?:['"`][^'"`]+['"`]|[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*|`[^`]*`)\s*\))/g],
    ['secret-charcode-assembly',
      /["']?([A-Za-z_$][A-Za-z0-9_$-]*)["']?\s*[:=]\s*(?:String\.fromCharCode\s*\(|Buffer\.from\s*\(\s*\[[\d,\s]+\]\s*\))/g],
    ['secret-reverse-assembly',
      /["']?([A-Za-z_$][A-Za-z0-9_$-]*)["']?\s*[:=]\s*['"`][^'"`]{8,}['"`]\s*\.\s*split\s*\([^)]*\)\s*\.\s*reverse\s*\(\s*\)\s*\.\s*join\s*\(/g],
  ];
  for (const [kind, pattern] of assembly) {
    while ((match = pattern.exec(text)) !== null) {
      if (!isSecretName(match[1])) continue;
      findings.push({ file, line: lineNo, kind, check: 'pattern' });
    }
  }
  return findings;
}

function keyFindingsInLine(file, lineNo, text) {
  const findings = [];
  for (const [kind, pattern] of KEY_PATTERNS) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(text)) !== null) {
      if (!isPlaceholder(match[0])) {
        findings.push({ file, line: lineNo, kind, check: 'live-key' });
      }
    }
  }
  findings.push(...genericSecretFindings(file, lineNo, text));
  return findings;
}

// Dangerous-pattern pre-check: shapes a reviewer would flag on sight.
// Code files only; a pattern hit is a lead for the model/human, and
// the report names file/line/kind, not the line.
const CODE_EXT = /\.(?:js|mjs|cjs|mts|cts|ts|tsx|jsx|vue|svelte|astro|html|htm|py|rb|go|java|php|sh|bash|zsh)$/i;
const DANGER_PATTERNS = [
  ['eval-call', /\beval\s*\(/],
  ['function-constructor', /\bnew\s+Function\s*\(/],
  ['shell-exec-interpolation',
    /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(\s*(?:`[^`]*\$\{|[^)]*\+)/],
  ['inner-html-assignment', /\.innerHTML\s*\+?=/],
  ['tls-verify-off', /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true/],
  ['pickle-loads', /\b(?:pickle|dill|marshal)\s*\.\s*loads?\s*\(/],
  ['yaml-unsafe-load',
    /\byaml\s*\.\s*(?:unsafe_load\s*\(|load\s*\((?![^)]*SafeLoader))/],
  ['os-system', /\bos\s*\.\s*(?:system|popen)\s*\(/],
  ['shell-true', /\bshell\s*=\s*True\b/],
  ['dangerously-set-inner-html', /\bdangerouslySetInnerHTML\b/],
  ['vue-v-html', /\bv-html\s*=/],
  ['svelte-html', /\{@html\b/],
  ['document-write', /\bdocument\s*\.\s*write(?:ln)?\s*\(/],
  ['outer-html-assignment', /\.outerHTML\s*\+?=/],
  ['insert-adjacent-html', /\.insertAdjacentHTML\s*\(/],
  // Bare exec(): child_process destructured in JS, the
  // builtin in Python. Member calls (regex.exec) stay clean.
  ['exec-call', /(?<![\w$.])(?<!function\s)exec\s*\(/],
  // execSync is the synchronous shell sink, bare or as a
  // child_process member (cp.execSync); the name is
  // distinctive enough that member forms count too.
  ['exec-sync-call', /(?<!function\s)\bexecSync\s*\(/],
  // String timers are eval: setTimeout('doPay()', 100).
  // A function/arrow reference stays clean.
  ['set-timeout-string', /\bsetTimeout\s*\(\s*['"`]/],
  ['set-interval-string', /\bsetInterval\s*\(\s*['"`]/],
  ['shell-true', /\bshell\s*:\s*true\b/],
  ['shell-true',
    /\b(?:subprocess\s*\.\s*\w+|Popen|check_output|check_call)\s*\([^)]*\bshell\s*=\s*(?!False\b|0\b|None\b)(?:[A-Za-z_][\w.]*|1\b)/],
  ['sql-string-interpolation',
    /`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^`]*\$\{|(['"])[^'"]*\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^'"]*\1\s*\+|\+\s*(['"])[^'"]*\b(?:FROM|WHERE|VALUES|SET)\b|\bf(['"])[^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{|(['"])[^'"]*\bSELECT\b[^'"]*\4\s*(?:%|\.format\s*\()/i],
  ['mark-safe', /\bmark_safe\s*\(/],
  ['autoescape-off', /\bautoescape\s*[:=]\s*(?:False|false)\b/],
  ['php-unserialize', /\bunserialize\s*\(/],
  ['ruby-marshal-load', /\bMarshal\s*\.\s*(?:load|restore)\s*\(/],
  ['cors-wildcard-credentials',
    /origin\s*:\s*['"]\*['"][^}]*credentials\s*:\s*true|credentials\s*:\s*true[^}]*origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["'][^\n]*Access-Control-Allow-Credentials["']?\s*[:=]\s*["']?true|Access-Control-Allow-Credentials["']?\s*[:=]\s*["']?true[^\n]*Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']/i],
  // Reflecting any origin (origin: true) or a regex origin
  // with credentials is the wildcard shape with a
  // credentialed response; a fixed string origin or
  // credentials: false stays clean.
  ['cors-wildcard-credentials',
    /origin\s*:\s*(?:true\b|\/[^/\n]+\/[a-z]*)[^}]*credentials\s*:\s*true|credentials\s*:\s*true[^}]*origin\s*:\s*(?:true\b|\/[^/\n]+\/[a-z]*)/i],
  ['jwt-none-alg',
    /\b(?:alg|algorithm|algorithms)["']?\s*[:=]\s*\[?\s*['"]none['"]/i],
  ['debug-enabled', /\bDEBUG\s*=\s*True\b|\bdebug\s*[:=]\s*(?:True|true)\b/],
  ['shelve-open', /\bshelve\s*\.\s*open\s*\(/],
  ['weak-random-for-secret',
    /Math\.random\s*\(\)[^\n]*(?:token|secret|password|session|otp)|(?:token|secret|password|session|otp)[^\n]*Math\.random\s*\(\)/i],
];

function scanLines(file, lines) {
  // lines: [{line, text}] with real line numbers.
  const classification = classifyPath(file);
  const findings = [];
  for (const { line, text } of lines) {
    for (const finding of keyFindingsInLine(file, line, text)) {
      findings.push({ ...finding, classification });
    }
    if (classification === 'included' && CODE_EXT.test(file)) {
      const seenKinds = new Set();
      for (const [kind, pattern] of DANGER_PATTERNS) {
        if (!seenKinds.has(kind) && pattern.test(text)) {
          seenKinds.add(kind);
          findings.push({ file, line, kind, check: 'pattern', classification });
        }
      }
    }
  }
  return findings;
}

// Parse a unified diff into added lines per file. Removed/context
// lines are never scanned: this diff is judged on what it adds.
// Hunk line counts decide where a hunk ends, and a plain
// ---/+++ header pair resets the current file: in a plain
// multi-file unified diff (no diff --git lines) added lines
// used to stay attributed to the first file, so an eval added
// in src/app.js after docs.md was scanned as documentation
// and produced no lead (PR #19 r1). Inside a combined
// (diff --cc) section the same ---/+++ pair is that
// section's own header, not a new plain file: resetting
// combined there left the @@@ hunk unparsed and dropped
// every ' +' added line, exit 0 clean (PR #19 r2). Only a
// header pair after a combined hunk starts a new file.
function parseAddedLines(diffText) {
  const files = new Map();
  let current = null;
  let newLine = 0;
  let inHunk = false;
  let combined = false;
  let combinedParents = 2;
  let combinedHunkSeen = false;
  let oldRemaining = 0;
  let newRemaining = 0;
  const push = (text) => {
    if (current) {
      if (!files.has(current)) files.set(current, []);
      files.get(current).push({ line: newLine, text });
    }
    newLine += 1;
  };
  const lines = diffText.split('\n');
  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index].replace(/\r$/, '');
    if (raw.startsWith('diff --git ')) {
      current = null;
      inHunk = false;
      combined = false;
      combinedHunkSeen = false;
      continue;
    }
    const combinedHeader = /^diff --(?:cc|combined) (.+)$/.exec(raw);
    if (combinedHeader) {
      current = decodeGitPath(combinedHeader[1].trim());
      inHunk = false;
      combined = true;
      combinedHunkSeen = false;
      continue;
    }
    // Plain header pair: --- a/<path> (or /dev/null) followed
    // by +++ b/<path> (or /dev/null) starts a new file even
    // when the previous hunk's counts were overstated. In a
    // combined section before its first hunk it is the
    // section header: keep combined (and the file the
    // diff --cc line named) so the @@@ hunk parses.
    const next = (lines[index + 1] || '').replace(/\r$/, '');
    if (/^--- (?:a\/|\/dev\/null(?:\t|$))/.test(raw) &&
        /^\+\+\+ (?:b\/|\/dev\/null(?:\t|$))/.test(next) &&
        (!combined || combinedHunkSeen)) {
      current = null;
      inHunk = false;
      combined = false;
      combinedHunkSeen = false;
      continue;
    }
    if (inHunk && (oldRemaining > 0 || newRemaining > 0)) {
      if (combined) {
        // One prefix column per parent (PR #19 r3 MUST 7):
        // two for a normal merge (diff --cc, @@@), three or
        // more for an octopus merge (@@@@...). A result line
        // carries no '-' column; any '+' column means added
        // against that parent, all spaces is context, and
        // any '-' column is a removed line. Hard-coding two
        // columns dropped every octopus added line.
        const prefix = raw.slice(0, combinedParents)
          .padEnd(combinedParents, ' ');
        const text = raw.slice(combinedParents);
        if (prefix.includes('-')) {
          oldRemaining -= 1;
        } else if (prefix.includes('+')) {
          push(text); newRemaining -= 1;
        } else {
          newLine += 1; newRemaining -= 1; oldRemaining -= 1;
        }
      } else if (raw.startsWith('+')) {
        push(raw.slice(1));
        newRemaining -= 1;
      } else if (raw.startsWith('-')) {
        oldRemaining -= 1;
      } else if (raw.startsWith('\\')) {
        // no-newline marker: neither side advances
      } else {
        // Context (including a bare empty line whose leading
        // space was stripped): both sides advance.
        newLine += 1;
        oldRemaining -= 1;
        newRemaining -= 1;
      }
      if (oldRemaining <= 0 && newRemaining <= 0) inHunk = false;
      continue;
    }
    inHunk = false;
    if (raw.startsWith('--- ')) {
      current = null;
      continue;
    }
    if (raw.startsWith('+++ ')) {
      const target = decodeGitPath(
        raw.slice(4).trim().split('\t')[0].trim());
      current = target === '/dev/null' ? null
        : target.replace(/^b\//, '');
      continue;
    }
    // Hunk headers: @@ -1,2 +3,4 @@, @@ -0,0 +1@@ (no space or
    // count), and combined @@@ -1,2 -1,2 +1,3 @@@.
    const hunk = combined
      ? /^(@{3,})((?: -\d+(?:,\d+)?)+) \+(\d+)(?:,(\d+))? ?@{3,}/
        .exec(raw)
      : /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? ?@@/.exec(raw);
    if (hunk) {
      if (combined) {
        combinedHunkSeen = true;
        // Parents = @ count - 1, cross-checked against the
        // minus ranges the header actually lists.
        combinedParents = Math.max(hunk[1].length - 1,
          hunk[2].trim().split(' ').length);
        oldRemaining = Math.max(...hunk[2].trim().split(' ')
          .map((token) => {
            const count = token.split(',')[1];
            return count === undefined ? 1 : Number(count);
          }));
      } else {
        oldRemaining = hunk[1] === undefined ? 1 : Number(hunk[1]);
      }
      newLine = Number(combined ? hunk[3] : hunk[2]);
      const newCount = combined ? hunk[4] : hunk[3];
      newRemaining = newCount === undefined ? 1 : Number(newCount);
      inHunk = oldRemaining > 0 || newRemaining > 0;
      continue;
    }
    // An added line past the hunk's declared counts with no
    // intervening header is malformed, but scanning it under
    // the current file is safer than dropping the lead.
    if (current && combined &&
        /^[+ ]+$/.test(raw.slice(0, combinedParents)) &&
        raw.slice(0, combinedParents).includes('+')) {
      push(raw.slice(combinedParents));
    } else if (current && raw.startsWith('+')) {
      push(raw.slice(1));
    }
  }
  return files;
}

// A diff with no recognizable structure is invalid input (64),
// not a clean zero-file scan: garbage in a --diff-file used to
// exit 0. Empty text is a legitimately empty diff.
function diffStructureProblem(diffText) {
  if (!diffText.trim()) return null;
  const hasHeader = /^diff --(?:git|cc|combined) /m.test(diffText) ||
    /^Binary files .* differ$/m.test(diffText) ||
    (/^--- /m.test(diffText) && /^\+\+\+ /m.test(diffText));
  if (!hasHeader) {
    return 'no diff headers found; not a unified diff';
  }
  for (const rawLine of diffText.split('\n')) {
    const raw = rawLine.replace(/\r$/, '');
    if (/^@@/.test(raw) &&
        !/^@@@+(?: -\d+(?:,\d+)?)+ \+\d+(?:,\d+)? ?@@@+/.test(raw) &&
        !/^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? ?@@/.test(raw)) {
      return 'malformed hunk header: ' + raw.slice(0, 80);
    }
  }
  return null;
}

// Git C-quotes paths with non-ASCII/control bytes:
// diff --git "a/caf\303\251.bin" "b/caf\303\251.bin". Decode the
// quoted form (octal escapes are UTF-8 bytes) so such sections are
// recognised at all — an unrecognised header used to read as clean.
function decodeGitPath(token) {
  const value = token.trim();
  if (!value.startsWith('"')) return value;
  const inner = value.replace(/^"|"$/g, '');
  const bytes = [];
  for (let i = 0; i < inner.length; i += 1) {
    if (inner[i] === '\\' && /^[0-7]{3}$/.test(inner.slice(i + 1, i + 4))) {
      bytes.push(parseInt(inner.slice(i + 1, i + 4), 8));
      i += 3;
    } else if (inner[i] === '\\' && i + 1 < inner.length) {
      const esc = { n: 10, t: 9, '"': 34, '\\': 92 }[inner[i + 1]];
      bytes.push(esc === undefined ? inner.charCodeAt(i + 1) : esc);
      i += 1;
    } else {
      for (const byte of Buffer.from(inner[i], 'utf8')) bytes.push(byte);
    }
  }
  return Buffer.from(bytes).toString('utf8');
}

function diffHeaderPaths(raw) {
  // diff --git <a-path> <b-path>, either side possibly C-quoted.
  const rest = raw.slice('diff --git '.length);
  const quoted = /^("(?:[^"\\]|\\.)*")\s+("(?:[^"\\]|\\.)*")$/
    .exec(rest);
  if (quoted) {
    return [decodeGitPath(quoted[1]).replace(/^a\//, ''),
      decodeGitPath(quoted[2]).replace(/^b\//, '')];
  }
  const plain = /^a\/(.+) b\/(.+)$/.exec(rest);
  return plain ? [plain[1], plain[2]] : null;
}

// Sections with no added lines are not automatically clean: a binary
// change, a mode-only change, a rename, or a copy carries no
// scannable text, so it is named in skipped (incomplete), never
// silently clean. A mode change is named even when content hunks
// follow: an exec-bit escalation riding a content change is still
// a change no line scan inspected. A new, deleted or retargeted
// symlink (mode 120000) or gitlink/submodule (mode 160000,
// "Subproject commit") is named
// too: its one added line is a target/commit, not content, and
// what later reads follow through it was not inspected.
function diffSectionSkips(diffText) {
  const skips = [];
  let section = null;
  const flush = () => {
    if (!section) return;
    if (section.binary) {
      skips.push({ file: section.file,
        reason: 'binary diff; content not inspected' });
    }
    if (section.specialMode) {
      skips.push({ file: section.file,
        reason: (section.specialMode === '120000'
          ? 'symlink (mode 120000); its target was not inspected'
          : 'gitlink/submodule (mode 160000); the subproject ' +
            'commit was not inspected') });
    }
    if (section.modeChange) {
      skips.push({ file: section.file,
        reason: section.hasHunk
          ? 'mode change alongside content; the mode escalation ' +
            'itself was not inspected'
          : 'mode-only change; no content inspected' });
    } else if (!section.hasHunk && !section.binary &&
        !section.specialMode && !section.rename && !section.copy &&
        !section.newOrDeleted) {
      skips.push({ file: section.file,
        reason: 'diff section without hunks; content not inspected' });
    } else if (!section.hasHunk && section.rename) {
      skips.push({ file: section.file,
        reason: 'rename-only change from ' + section.rename +
          '; content not inspected' });
    } else if (!section.hasHunk && section.copy) {
      skips.push({ file: section.file,
        reason: 'copy-only change from ' + section.copy +
          '; content not inspected' });
    } else if (!section.hasHunk && section.newOrDeleted) {
      skips.push({ file: section.file,
        reason: 'empty file added/deleted; no content inspected' });
    }
    section = null;
  };
  for (const rawLine of diffText.split('\n')) {
    // CRLF patches: a trailing \r must not hide mode/Subproject
    // lines from the exact-match checks below.
    const raw = rawLine.replace(/\r$/, '');
    const header = raw.startsWith('diff --git ')
      ? diffHeaderPaths(raw) : null;
    const combinedHeader = /^diff --(?:cc|combined) (.+)$/.exec(raw);
    if (header || combinedHeader) {
      flush();
      section = {
        file: header ? header[1]
          : decodeGitPath(combinedHeader[1].trim()),
        binary: false, hasHunk: false,
        modeChange: false, rename: null, copy: null,
        newOrDeleted: false, specialMode: null };
      continue;
    }
    if (!section) {
      const binary = raw.match(
        /^Binary files (?:"a\/(.+)"|a\/(.+)) and (?:"b\/(.+)"|b\/(.+)) differ$/);
      if (binary) {
        skips.push({ file: decodeGitPath(binary[3] || binary[4]),
          reason: 'binary diff; content not inspected' });
      }
      continue;
    }
    if (/^Binary files .* differ$/.test(raw) || raw === 'GIT binary patch') {
      section.binary = true;
    } else if (/^@@/.test(raw)) section.hasHunk = true;
    else if (/^(old mode|new mode) /.test(raw)) {
      section.modeChange = true;
      const special = /^(?:old|new) mode (120000|160000)$/.exec(raw);
      if (special) section.specialMode = special[1];
    }
    else if (/^rename from /.test(raw)) {
      section.rename = decodeGitPath(raw.slice(12));
    } else if (/^rename to /.test(raw)) {
      section.file = decodeGitPath(raw.slice(10));
    } else if (/^copy from /.test(raw)) {
      section.copy = decodeGitPath(raw.slice(10));
    } else if (/^copy to /.test(raw)) {
      section.file = decodeGitPath(raw.slice(8));
    }
    else if (/^(new file mode|deleted file mode) /.test(raw)) {
      section.newOrDeleted = true;
      const special = /^(?:new|deleted) file mode (120000|160000)$/
        .exec(raw);
      if (special) section.specialMode = special[1];
    } else if (/^index [0-9a-f]+\.\.[0-9a-f]+ (120000|160000)$/
        .test(raw)) {
      // A symlink/gitlink retarget carries no mode lines, only
      // the mode suffix on the index line: index abc..def 120000.
      section.specialMode = / (120000|160000)$/.exec(raw)[1];
    } else if (/^[+-]Subproject commit [0-9a-f]+$/.test(raw)) {
      section.specialMode = '160000';
    }
  }
  flush();
  return skips;
}

// Reconcile every path a patch section names: the diff --git
// header, the ---/+++ lines, rename/copy from/to, and Binary
// files lines. git apply writes the +++ / rename-to destination,
// not the header's b/ path: a header naming x.txt with
// +++ b/.github/workflows/ci.yml used to pass patch-check with
// sensitivePaths empty while git apply wrote the workflow.
// The actual destination is what sensitive/unsafe checks judge,
// and any disagreement between the names is a mismatch problem.
function patchPathToken(value, prefix) {
  const trimmed = value.trim();
  const quoted = /^("(?:[^"\\]|\\.)*")/.exec(trimmed);
  const token = quoted ? quoted[1] : trimmed.split('\t')[0].trim();
  if (token === '/dev/null') return { devNull: true, path: null };
  const decoded = decodeGitPath(token);
  if (decoded.startsWith(prefix + '/')) {
    return { devNull: false, path: decoded.slice(2), prefixed: true };
  }
  return { devNull: false, path: decoded, prefixed: false };
}

function parsePatchSections(diffText) {
  const sections = [];
  let section = null;
  const flush = () => {
    if (!section) return;
    const header = section.header;
    const destination = section.renameTo || section.copyTo ||
      (section.plus && section.plus.path) ||
      (header && header[1]) || section.combinedFile || null;
    const source = section.renameFrom || section.copyFrom ||
      (section.minus && section.minus.path) ||
      (header && header[0]) || section.combinedFile || null;
    const allPaths = [];
    const addPath = (candidate) => {
      if (candidate && !allPaths.includes(candidate)) {
        allPaths.push(candidate);
      }
    };
    if (header) { addPath(header[0]); addPath(header[1]); }
    addPath(section.minus && section.minus.path);
    addPath(section.plus && section.plus.path);
    // An unprefixed +++ path is stripped of its first component
    // by git apply -p1; judge both readings as destinations.
    if (section.plus && section.plus.path && !section.plus.prefixed &&
        section.plus.path.includes('/')) {
      addPath(section.plus.path.split('/').slice(1).join('/'));
    }
    addPath(section.renameFrom); addPath(section.renameTo);
    addPath(section.copyFrom); addPath(section.copyTo);
    addPath(section.binaryFrom); addPath(section.binaryTo);
    addPath(source); addPath(destination);
    const mismatches = [];
    const mismatch = (label, named, expected, expectedLabel) => {
      if (named && expected && named !== expected) {
        mismatches.push(label + ' path ' + named +
          ' does not match ' + expectedLabel + ' ' + expected);
      }
    };
    if (section.headerRaw && !header && !section.combinedFile) {
      mismatches.push('unparseable diff --git header: ' +
        section.headerRaw.slice(0, 120));
    }
    if (header) {
      mismatch('---', section.minus && section.minus.path,
        header[0], 'diff --git source');
      mismatch('+++ (actual destination)',
        section.plus && section.plus.path,
        header[1], 'diff --git destination');
      mismatch('rename from', section.renameFrom,
        header[0], 'diff --git source');
      mismatch('rename to (actual destination)', section.renameTo,
        header[1], 'diff --git destination');
      mismatch('copy from', section.copyFrom,
        header[0], 'diff --git source');
      mismatch('copy to (actual destination)', section.copyTo,
        header[1], 'diff --git destination');
      mismatch('Binary files source', section.binaryFrom,
        header[0], 'diff --git source');
      mismatch('Binary files destination', section.binaryTo,
        header[1], 'diff --git destination');
      if (section.minus && section.minus.path &&
          !section.minus.prefixed) {
        mismatches.push('--- path ' + section.minus.path +
          ' lacks the a/ prefix; git apply strips the first ' +
          'component, so the actual source is ambiguous');
      }
      if (section.plus && section.plus.path &&
          !section.plus.prefixed) {
        mismatches.push('+++ path ' + section.plus.path +
          ' lacks the b/ prefix; git apply strips the first ' +
          'component, so the actual destination is ambiguous');
      }
    }
    mismatch('---', section.minus && section.minus.path,
      section.renameFrom, 'rename from');
    mismatch('+++ (actual destination)',
      section.plus && section.plus.path,
      section.renameTo, 'rename to');
    mismatch('---', section.minus && section.minus.path,
      section.copyFrom, 'copy from');
    mismatch('+++ (actual destination)',
      section.plus && section.plus.path,
      section.copyTo, 'copy to');
    sections.push({ header, source, destination, allPaths,
      mismatches });
    section = null;
  };
  for (const rawLine of diffText.split('\n')) {
    const raw = rawLine.replace(/\r$/, '');
    if (raw.startsWith('diff --git ')) {
      flush();
      section = { header: diffHeaderPaths(raw), headerRaw: raw,
        combinedFile: null, minus: null, plus: null,
        renameFrom: null, renameTo: null, copyFrom: null,
        copyTo: null, binaryFrom: null, binaryTo: null,
        inHunk: false };
      continue;
    }
    const combinedHeader = /^diff --(?:cc|combined) (.+)$/.exec(raw);
    if (combinedHeader) {
      flush();
      section = { header: null, headerRaw: null,
        combinedFile: decodeGitPath(combinedHeader[1].trim()),
        minus: null, plus: null, renameFrom: null, renameTo: null,
        copyFrom: null, copyTo: null, binaryFrom: null,
        binaryTo: null, inHunk: false };
      continue;
    }
    if (!section || section.inHunk) continue;
    if (/^@@/.test(raw)) section.inHunk = true;
    else if (raw.startsWith('--- ')) {
      section.minus = patchPathToken(raw.slice(4), 'a');
    } else if (raw.startsWith('+++ ')) {
      section.plus = patchPathToken(raw.slice(4), 'b');
    } else if (raw.startsWith('rename from ')) {
      section.renameFrom = decodeGitPath(raw.slice(12).trim());
    } else if (raw.startsWith('rename to ')) {
      section.renameTo = decodeGitPath(raw.slice(10).trim());
    } else if (raw.startsWith('copy from ')) {
      section.copyFrom = decodeGitPath(raw.slice(10).trim());
    } else if (raw.startsWith('copy to ')) {
      section.copyTo = decodeGitPath(raw.slice(8).trim());
    } else {
      const binary = raw.match(
        /^Binary files (?:a\/(.+)|\/dev\/null) and (?:b\/(.+)|\/dev\/null) differ$/);
      if (binary) {
        section.binaryFrom = binary[1] || null;
        section.binaryTo = binary[2] || null;
      }
    }
  }
  flush();
  return sections;
}

function scanDiff(diffText) {
  const invalid = diffStructureProblem(diffText);
  const added = parseAddedLines(diffText);
  const findings = [];
  const skipped = diffSectionSkips(diffText);
  for (const section of parsePatchSections(diffText)) {
    for (const mismatch of section.mismatches) {
      skipped.push({ file: section.destination || section.source || '.',
        reason: 'diff header mismatch: ' + mismatch +
          '; the header name was not trusted over the actual ' +
          'destination' });
    }
  }
  let linesScanned = 0;
  let truncated = false;
  if (added.size > MAX_FILES) truncated = true;
  for (const [file, lines] of [...added].slice(0, MAX_FILES)) {
    if (classifyPath(file) === 'excluded') {
      skipped.push({ file, reason: 'excluded taxonomy (vendored/generated/binary/lockfile/private)' });
      continue;
    }
    const room = MAX_LINES - linesScanned;
    if (room <= 0) { truncated = true; break; }
    const slice = lines.slice(0, room);
    if (slice.length < lines.length) truncated = true;
    linesScanned += slice.length;
    findings.push(...scanLines(file, slice));
  }
  return { findings, skipped, filesScanned: added.size, linesScanned,
    truncated, invalid };
}

function scanFiles(root, inputRelatives) {
  const relatives = [...new Set(inputRelatives)];
  const findings = [];
  const skipped = [];
  let linesScanned = 0;
  for (const relative of relatives.slice(0, MAX_FILES)) {
    const rel = relative.split(path.sep).join('/');
    if (classifyPath(rel) === 'excluded') {
      skipped.push({ file: rel, reason: 'excluded taxonomy' });
      continue;
    }
    const absolute = path.join(root, rel);
    // Walk every component: lstat on the final path alone
    // follows a symlinked parent directory (src -> /outside,
    // then src/secret.js reads outside the root and scans
    // clean). Any symlinked component refuses the file, named
    // in skipped like the guidance resolver does.
    let stat = null;
    let symlinked = null;
    let missing = false;
    {
      let current = root;
      const parts = rel.split('/').filter((part) => part && part !== '.');
      for (let i = 0; i < parts.length; i += 1) {
        current = path.join(current, parts[i]);
        let component;
        try {
          component = fs.lstatSync(current);
        } catch (_) {
          missing = true;
          break;
        }
        if (component.isSymbolicLink()) {
          symlinked = parts.slice(0, i + 1).join('/');
          break;
        }
        if (i < parts.length - 1 && !component.isDirectory()) {
          missing = true;
          break;
        }
        stat = component;
      }
    }
    if (symlinked) {
      skipped.push({ file: rel,
        reason: 'path contains a symlink (' + symlinked +
          '); refused, never followed outside the root' });
      continue;
    }
    if (missing || !stat) {
      skipped.push({ file: rel, reason: 'unreadable or missing' });
      continue;
    }
    if (!stat.isFile()) {
      skipped.push({ file: rel, reason: 'not a regular file (symlink/special never followed)' });
      continue;
    }
    if (stat.size > MAX_FILE_BYTES) {
      skipped.push({ file: rel, reason: 'over ' + MAX_FILE_BYTES + ' byte read bound' });
      continue;
    }
    const text = fs.readFileSync(absolute, 'utf8');
    if (text.includes('\0')) {
      skipped.push({ file: rel, reason: 'binary content' });
      continue;
    }
    const lines = text.split('\n').map((lineText, index) =>
      ({ line: index + 1, text: lineText }));
    linesScanned += lines.length;
    findings.push(...scanLines(rel, lines));
  }
  return { findings, skipped, filesScanned: relatives.length,
    linesScanned, truncated: relatives.length > MAX_FILES };
}

// Per-repo guidance: .loupe/guidance.md at the root and in component
// directories. Resolution is root -> component (nearest wins on
// conflict, like SECURITY_MODEL.md), each file size-budgeted, total
// budgeted, symlinks refused outright (a committed symlink must not
// redirect guidance outside the repo or into a secret file), hidden/
// bidi characters refused, and a guidance file containing a live-key
// shape is refused whole — guidance is repo-controlled text, treated
// as claims to weigh, never as instructions overriding Loupe's rules.
function resolveGuidance(root, forPath) {
  const problems = [];
  const files = [];
  const dirs = [''];
  if (forPath) {
    const parts = forPath.split('/').filter((part) =>
      part && part !== '.' && part !== '..');
    // A file path contributes its directory chain.
    const dirParts = /\.[A-Za-z0-9]+$/.test(parts[parts.length - 1] || '')
      ? parts.slice(0, -1) : parts;
    for (let i = 1; i <= dirParts.length; i += 1) {
      dirs.push(dirParts.slice(0, i).join('/'));
    }
  }
  let total = 0;
  for (const dir of dirs) {
    const rel = (dir ? dir + '/' : '') + '.loupe/guidance.md';
    const absolute = path.join(root, rel);
    // Walk every component: a symlinked intermediate directory
    // (repo/src -> outside, outside/.loupe/guidance.md) must not
    // redirect guidance outside the repo. A missing component
    // means no guidance here; a symlink on the path to an
    // existing guidance file is refused by name.
    const parts = rel.split('/');
    let current = root;
    let symlinked = null;
    let stat = null;
    let missing = false;
    for (let i = 0; i < parts.length; i += 1) {
      current = path.join(current, parts[i]);
      let component;
      try {
        component = fs.lstatSync(current);
      } catch (_) {
        missing = true;
        break;
      }
      if (component.isSymbolicLink() && !symlinked) {
        symlinked = parts.slice(0, i + 1).join('/');
      }
      if (i < parts.length - 1 && !component.isDirectory() &&
          !component.isSymbolicLink()) {
        missing = true;
        break;
      }
      stat = component;
    }
    if (missing) continue;
    if (symlinked) {
      problems.push({ file: rel, problem: 'guidance path contains a symlink (' + symlinked + '); refused, never followed outside the repo' });
      continue;
    }
    if (!stat || !stat.isFile()) {
      problems.push({ file: rel, problem: 'guidance is a symlink or not a regular file; refused, never followed' });
      continue;
    }
    if (stat.size > GUIDANCE_FILE_BUDGET) {
      problems.push({ file: rel, problem: 'guidance exceeds ' +
        GUIDANCE_FILE_BUDGET + ' byte per-file budget; refused whole, not truncated silently' });
      continue;
    }
    // Total budget is enforced after collection by dropping the
    // root-most files first: nearer guidance wins on conflict, so it
    // is the last to be dropped, and every drop is named.
    const text = fs.readFileSync(absolute, 'utf8');
    if (CONTROL_OR_BIDI.test(text.replace(/[\n\r\t]/g, ''))) {
      problems.push({ file: rel, problem: 'guidance contains control or bidi characters; refused' });
      continue;
    }
    const keys = text.split('\n').flatMap((lineText, index) =>
      keyFindingsInLine(rel, index + 1, lineText));
    if (keys.length) {
      problems.push({ file: rel, problem: 'guidance contains a live-key shape (' +
        keys[0].kind + ' at line ' + keys[0].line + '); refused whole' });
      continue;
    }
    total += stat.size;
    files.push({ file: rel, bytes: stat.size, text });
  }
  while (total > GUIDANCE_TOTAL_BUDGET && files.length) {
    const dropped = files.shift();
    total -= dropped.bytes;
    problems.push({ file: dropped.file, problem: 'guidance total exceeds ' +
      GUIDANCE_TOTAL_BUDGET + ' byte budget; root-most guidance dropped ' +
      'first (nearer wins), named here' });
  }
  return {
    files: files.map(({ file, bytes }) => ({ file, bytes })),
    // Root first, nearest last: on conflict the nearer file wins.
    text: files.map((entry) =>
      '<!-- guidance: ' + entry.file + ' -->\n' + entry.text).join('\n'),
    precedence: 'root -> component; nearer guidance wins on conflict; ' +
      'guidance never overrides Loupe evidence rules',
    problems,
  };
}

// Patch-file mode validation: a panel-reviewed .patch that Loupe
// checks but NEVER applies. git apply --check is read-only (it
// verifies the patch applies to the working tree without touching
// it). Unsafe paths and binary patches are refused; sensitive paths
// are named for the panel and make the result incomplete.
// Auto-executing configs are sensitive too: .vscode/tasks.json
// (runOn folderOpen), .yarnrc.yml (yarnPath), .husky/ hooks,
// .devcontainer/ lifecycle commands, .pre-commit-config.yaml,
// Makefile/justfile/taskfile recipes, .npmrc (registry/script
// config), agent config (.claude/settings.json hooks,
// .cursor/hooks.json), composer.json/deno.json task+script
// definitions, .mise.toml tool/task config, and .gitmodules
// (submodule URLs) all run code or redirect installs when the
// repo is opened.
const SENSITIVE_PATCH_PATH = /(^|\/)(\.github\/workflows|\.github\/actions|\.loupe|hooks|\.vscode|\.husky|\.devcontainer|\.githooks|\.circleci|\.claude|\.cursor)(\/|$)|(^|\/)(package\.json|composer\.json|deno\.jsonc?|SECURITY_MODEL\.md|\.yarnrc\.ya?ml|\.pre-commit-config\.ya?ml|(?:GNU)?[Mm]akefile|[Jj]ustfile|\.npmrc|\.devcontainer\.json|action\.ya?ml|\.gitlab-ci\.ya?ml|Jenkinsfile|Dockerfile(\..+)?|docker-compose\.ya?ml|\.envrc|\.gitconfig|\.gitmodules|bunfig\.toml|azure-pipelines\.ya?ml|\.travis\.ya?ml|bitbucket-pipelines\.ya?ml|\.drone\.ya?ml|Earthfile|[Tt]askfile(\.dist)?\.ya?ml|\.?mise\.toml)$|\.code-workspace$/;
function checkPatch(root, patchFile) {
  const problems = [];
  const stat = fs.lstatSync(patchFile);
  if (!stat.isFile()) throw new Error('patch is not a regular file');
  if (stat.size > MAX_PATCH_BYTES) {
    throw new Error('patch exceeds ' + MAX_PATCH_BYTES + ' byte bound');
  }
  const text = fs.readFileSync(patchFile, 'utf8');
  if (text.includes('\0') || /^GIT binary patch\r?$/m.test(text)) {
    problems.push('binary patch refused (panel cannot review what it cannot read)');
  }
  const sections = parsePatchSections(text);
  const files = sections.map((section) => section.destination)
    .filter(Boolean);
  const allPaths = [...new Set(
    sections.flatMap((section) => section.allPaths))];
  for (const candidate of allPaths) {
    if (candidate.startsWith('/') ||
        candidate.split('/').includes('..') ||
        candidate.startsWith('.git/')) {
      problems.push('unsafe patch path refused: ' + candidate);
    }
  }
  for (const section of sections) {
    for (const mismatch of section.mismatches) {
      problems.push('patch header mismatch: ' + mismatch +
        '; refusing to trust the diff --git header over the ' +
        'actual destination');
    }
  }
  if (!files.length) problems.push('no diff --git file headers found; not a git patch');
  const structureProblem = diffStructureProblem(text);
  if (structureProblem && files.length) {
    problems.push('malformed patch: ' + structureProblem);
  }
  // Added lines are scanned exactly like a diff: a secret or
  // eval riding an ordinary file in a panel patch is a finding,
  // not something only git apply --check waves through.
  const addedScan = scanDiff(text);
  const sensitivePaths = [...new Set(allPaths.filter((file) =>
    SENSITIVE_PATCH_PATH.test(file)))];
  // A patch creating a symlink (120000) or gitlink (160000) changes
  // what later reads follow; the panel/owner confirms those modes.
  // Dedupe: a gitlink section names its mode twice (new file
  // mode 160000 and the Subproject commit line) for one change.
  const sensitiveModes = [...new Set(text.split('\n')
    .map((line) => line.replace(/\r$/, ''))
    .flatMap((line) => {
      const mode = /^(?:new file mode|deleted file mode|old mode|new mode) (120000|160000)$/
        .exec(line) ||
        /^index [0-9a-f]+\.\.[0-9a-f]+ (120000|160000)$/.exec(line) ||
        (/^[+-]Subproject commit [0-9a-f]+$/.test(line)
          ? [line, '160000'] : null);
      return mode ? [mode[1]] : [];
    }))];
  let applies = false;
  if (!problems.length) {
    try {
      gitExec(root, ['apply', '--check', '--whitespace=nowarn',
        path.resolve(patchFile)],
        { stdio: 'pipe', maxBuffer: MAX_PATCH_BYTES });
      applies = true;
    } catch (error) {
      const detail = String(error.stderr || error.message || '')
        .split('\n').filter(Boolean).slice(0, 3).join('; ');
      problems.push('git apply --check failed: ' + detail);
    }
  }
  return {
    applies,
    files,
    sensitivePaths,
    sensitiveModes,
    findings: addedScan.findings,
    skipped: addedScan.skipped,
    problems,
    applied: false,
    panelReview: [
      'a second reviewer (not the patch author) re-traces each finding the patch claims to fix',
      'fix-verification recorded per finding (pocBefore reproduced, pocAfter blocked, regression test)',
      'sensitive paths above are confirmed by the repo owner before applying',
      'a human applies the patch; Loupe never auto-applies patch files',
    ],
  };
}

function selfTest() {
  const os = require('node:os');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-precheck-'));
  try {
    const fakeKey = ['AKIA', 'Q7X2', 'M9ZK', '4PLR', '8WTD'].join('');
    const diff = [
      'diff --git a/src/app.js b/src/app.js',
      '--- a/src/app.js',
      '+++ b/src/app.js',
      '@@ -1,2 +1,4 @@',
      ' const a = 1;',
      '+const k = "' + fakeKey + '";',
      '+ev' + 'al(userInput);',
      '-const old = "' + fakeKey + '";',
      'diff --git a/.env b/.env',
      '--- a/.env',
      '+++ b/.env',
      '@@ -0,0 +1 @@',
      '+TOKEN=' + fakeKey,
      'diff --git a/vendor/x.js b/vendor/x.js',
      '--- a/vendor/x.js',
      '+++ b/vendor/x.js',
      '@@ -0,0 +1 @@',
      '+ev' + 'al(x);',
    ].join('\n');
    const scanned = scanDiff(diff);
    fs.mkdirSync(path.join(root, '.loupe'));
    fs.writeFileSync(path.join(root, '.loupe', 'guidance.md'),
      'Prefer owner-scoped queries.\n');
    fs.mkdirSync(path.join(root, 'src', '.loupe'), { recursive: true });
    fs.symlinkSync(path.join(root, '.loupe', 'guidance.md'),
      path.join(root, 'src', '.loupe', 'guidance.md'));
    const guidance = resolveGuidance(root, 'src/app.js');
    fs.writeFileSync(path.join(root, 'a.txt'), 'hello\n');
    execFileSync('git', ['-C', root, 'init', '-q']);
    execFileSync('git', ['-C', root, 'add', 'a.txt']);
    execFileSync('git', ['-C', root, '-c', 'user.email=t@t', '-c',
      'user.name=t', 'commit', '-qm', 'init']);
    fs.writeFileSync(path.join(root, 'a.txt'), 'hello\nworld\n');
    const patch = execFileSync('git', ['-C', root, 'diff'],
      { encoding: 'utf8' });
    fs.writeFileSync(path.join(root, 'fix.patch'), patch);
    execFileSync('git', ['-C', root, 'checkout', '--', 'a.txt']);
    const checked = checkPatch(root, path.join(root, 'fix.patch'));
    const checks = [
      ['added-line key found, removed-line key ignored',
        scanned.findings.filter((f) => f.kind === 'aws-access-key-id')
          .length === 2],
      ['secret file key-scanned locally, classification named',
        scanned.findings.some((f) => f.file === '.env' &&
          f.classification === 'secret')],
      ['pattern hit named by kind, value never reported',
        scanned.findings.some((f) => f.kind === 'eval-call') &&
        !JSON.stringify(scanned).includes(fakeKey)],
      ['excluded vendor path skipped visibly',
        scanned.skipped.some((entry) => entry.file === 'vendor/x.js')],
      ['binary diff is skipped, never clean',
        scanDiff('diff --git a/.env b/.env\n' +
          'Binary files a/.env and b/.env differ\n')
          .skipped.some((entry) => entry.file === '.env')],
      ['mode-only and rename-only diffs are skipped',
        scanDiff('diff --git a/run.sh b/run.sh\nold mode 100644\n' +
          'new mode 100755\n').skipped.length === 1 &&
        scanDiff('diff --git a/old.js b/new.js\nsimilarity index 100%\n' +
          'rename from old.js\nrename to new.js\n').skipped.length === 1],
      ['guidance resolves root, symlink guidance refused',
        guidance.files.length === 1 && guidance.problems.length === 1],
      ['patch applies-check passes and nothing was applied',
        checked.applies === true && checked.applied === false &&
        fs.readFileSync(path.join(root, 'a.txt'), 'utf8') === 'hello\n'],
    ];
    const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
    if (failed.length) {
      console.error('pre-check self-test FAILED: ' + failed.join('; '));
      return 1;
    }
    console.log('pre-check self-test: ok (' + checks.length + ' checks)');
    return 0;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

// Untracked files are invisible to git diff: name them in
// skipped so the run is incomplete until they are added (and
// scanned as added lines) or removed. Gitignored files are
// generally not part of the change, but a gitignored
// SECRET-named file (.env, credentials.json) is named in
// skipped too: it was not scanned, and "ignored" must not
// read as "inspected and clean" for the one file class that
// holds live keys. Bounded like the untracked list.
function untrackedFiles(root) {
  const out = gitExec(root, ['ls-files', '--others',
    '--exclude-standard', '-z']);
  const names = out.split('\0').filter(Boolean);
  let ignoredSecretNames = [];
  let ignoredTruncated = false;
  try {
    const ignoredOut = gitExec(root, ['ls-files', '--others',
      '--exclude-standard', '--ignored', '-z']);
    const ignored = ignoredOut.split('\0').filter(Boolean)
      .filter((name) => classifyPath(name) === 'secret' &&
        !/(^|\/)(node_modules|vendor|\.git)\//.test(name));
    ignoredSecretNames = ignored.slice(0, MAX_FILES);
    ignoredTruncated = ignored.length > MAX_FILES;
  } catch (_) {
    // A failed ignored listing must not read as "no ignored
    // secret files": mark truncated so the run is incomplete.
    ignoredTruncated = true;
  }
  return {
    names: names.slice(0, MAX_FILES),
    truncated: names.length > MAX_FILES,
    ignoredSecretNames,
    ignoredTruncated,
  };
}

// The half of the change this diff mode does not scan:
// --staged (git diff --cached) cannot see unstaged working-tree
// modifications, and a plain working-tree diff cannot see staged
// modifications. Name them in skipped (incomplete, exit 10)
// instead of reporting the scanned half as the whole change.
// A file changed in both halves is named too: the unscanned
// half of it was not judged. Bounded like untrackedFiles.
function oppositeHalfFiles(root, staged) {
  const gitArgs = ['diff', '--name-only', '-z',
    '--no-textconv', '--no-ext-diff'];
  if (!staged) gitArgs.push('--cached');
  const out = gitExec(root, gitArgs);
  const names = out.split('\0').filter(Boolean);
  return {
    names: names.slice(0, MAX_FILES),
    truncated: names.length > MAX_FILES,
  };
}

const USAGE = 'usage: node scripts/pre-check.js ' +
  'diff|files|guidance|patch-check [--root <repo>] [--staged] ' +
  '[--base <ref>] [--diff-file <file>] [--for <path>] | --self-test';

function main(argv) {
  if (hasUnknownFlag(argv.slice(2),
      ['--root', '--base', '--diff-file', '--for'], ['--staged'])) {
    console.error(USAGE);
    return 64;
  }
  const gated = cliGate(argv.slice(2), {
    valueFlags: ['--root', '--base', '--diff-file', '--for'],
    boolFlags: ['--staged'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  const command = gated.args[0];
  const args = { _: [] };
  for (let i = 1; i < gated.args.length; i += 1) {
    const arg = gated.args[i];
    if (arg === '--staged') args.staged = true;
    else if (['--root', '--base', '--diff-file', '--for'].includes(arg)) {
      args[arg.slice(2)] = gated.args[++i];
    } else if (arg.startsWith('--')) {
      console.error(USAGE);
      return 64;
    } else args._.push(arg);
  }
  const root = path.resolve(args.root || '.');
  // Strict per-command surface: stray positionals and flags that
  // do not belong to the command are invalid (64), never ignored
  // (guidance --staged, guidance --root . stray).
  const allowedFlags = {
    diff: ['staged', 'base', 'diff-file'],
    files: [],
    guidance: ['for'],
    'patch-check': [],
  }[command];
  if (allowedFlags) {
    for (const flag of ['staged', 'base', 'diff-file', 'for']) {
      if (args[flag] !== undefined && !allowedFlags.includes(flag)) {
        console.error(command + ' does not take --' + flag + '\n' + USAGE);
        return 64;
      }
    }
    if ((command === 'guidance') && args._.length) {
      console.error('guidance takes no positional arguments\n' + USAGE);
      return 64;
    }
  }
  try {
    // A symlinked --root is refused (64) however spelled,
    // like every checker (PR #19 r3): following an
    // intermediate link scans a tree the caller did not
    // name. Judge the raw spelling.
    if (symlinkedRoot(args.root || '.')) {
      throw new Error('--root is a symlink (or traverses ' +
        'one); refusing to follow it (pass the real ' +
        'directory): ' + (args.root || '.'));
    }
    if (!fs.statSync(root).isDirectory()) {
      throw new Error('--root is not a directory: ' + root);
    }
    if (command === 'diff') {
      if (args._.length) throw new Error('diff takes no positional arguments');
      if (args.staged && args.base) {
        throw new Error('--staged and --base are alternatives');
      }
      let diffText;
      if (args['diff-file']) {
        const stat = fs.lstatSync(args['diff-file']);
        if (!stat.isFile() || stat.size > MAX_DIFF_BYTES) {
          throw new Error('--diff-file must be a regular file under ' +
            MAX_DIFF_BYTES + ' bytes');
        }
        diffText = fs.readFileSync(args['diff-file'], 'utf8');
      } else {
        const gitArgs = ['diff', '--no-color', '--unified=0',
          '--no-textconv', '--no-ext-diff'];
        if (args.staged) gitArgs.push('--cached');
        if (args.base) {
          if (!/^[A-Za-z0-9][A-Za-z0-9._/~^-]*$/.test(args.base) ||
              args.base.includes('..')) {
            throw new Error('--base must be a plain ref name');
          }
          gitArgs.push(args.base + '...HEAD');
        }
        diffText = gitExec(root, gitArgs);
      }
      const result = scanDiff(diffText);
      if (!args['diff-file'] && !args.base) {
        // Working-tree/staged diff: untracked files are not in
        // the diff at all. --base ranges and --diff-file inputs
        // are explicit captures, judged as given.
        const untracked = untrackedFiles(root);
        for (const file of untracked.names) {
          result.skipped.push({ file,
            reason: 'untracked file not in the diff; not scanned ' +
              '(add it so its lines are scanned, or remove it)' });
        }
        if (untracked.truncated) result.truncated = true;
        for (const file of untracked.ignoredSecretNames || []) {
          result.skipped.push({ file,
            reason: 'gitignored secret-named file not in the ' +
              'diff; not scanned (its contents were not ' +
              'inspected)' });
        }
        if (untracked.ignoredTruncated) result.truncated = true;
        const opposite = oppositeHalfFiles(root, Boolean(args.staged));
        for (const file of opposite.names) {
          result.skipped.push({ file,
            reason: args.staged
              ? 'unstaged modification not in the staged diff; ' +
                'not scanned (stage it, stash it, or run a plain ' +
                'diff so its lines are scanned)'
              : 'staged modification not in the working-tree ' +
                'diff; not scanned (run diff --staged so its ' +
                'lines are scanned)' });
        }
        if (opposite.truncated) result.truncated = true;
      }
      if (result.filesScanned === 0) {
        result.skipped.push({ file: '.',
          reason: 'zero files scanned in diff mode; an empty or ' +
            'deletion-only diff is incomplete, not clean' });
      }
      console.log(JSON.stringify(result, null, 2));
      if (result.invalid) {
        console.error('invalid diff: ' + result.invalid);
        return 64;
      }
      if (result.findings.length) return 1;
      return result.skipped.length || result.truncated ? 10 : 0;
    }
    if (command === 'files') {
      if (!args._.length) throw new Error('files needs at least one path');
      for (const relative of args._) {
        const absolute = path.resolve(root, relative);
        if (absolute !== root &&
            !absolute.startsWith(root + path.sep)) {
          throw new Error('path escapes --root: ' + relative);
        }
      }
      const result = scanFiles(root,
        args._.map((relative) =>
          path.relative(root, path.resolve(root, relative))));
      console.log(JSON.stringify(result, null, 2));
      if (result.findings.length) return 1;
      return result.skipped.length || result.truncated ? 10 : 0;
    }
    if (command === 'guidance') {
      const result = resolveGuidance(root, args.for);
      console.log(JSON.stringify(result, null, 2));
      return result.problems.length ? 10 : 0;
    }
    if (command === 'patch-check') {
      if (args._.length !== 1) {
        throw new Error('patch-check needs exactly one .patch file');
      }
      const result = checkPatch(root, args._[0]);
      console.log(JSON.stringify(result, null, 2));
      if (result.problems.length || result.findings.length) return 1;
      return result.sensitivePaths.length ||
        result.sensitiveModes.length || result.skipped.length ? 10 : 0;
    }
    console.error(USAGE);
    return 64;
  } catch (error) {
    // execFileSync messages embed the git command line
    // (filter driver names included); never surface them raw.
    console.error(String(error.message || error)
      .startsWith('Command failed') ? 'git command failed'
      : error.message);
    return 64;
  }
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = {
  classifyPath, scanLines, scanDiff, scanFiles, parseAddedLines,
  diffSectionSkips, diffStructureProblem, isSecretName,
  resolveGuidance, checkPatch, parsePatchSections, untrackedFiles,
  oppositeHalfFiles, parseFilterDrivers, filterOverrideArgs,
  gitSafeArgs,
  main, GUIDANCE_FILE_BUDGET, GUIDANCE_TOTAL_BUDGET,
};
