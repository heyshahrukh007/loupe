#!/usr/bin/env node
'use strict';

// Entry-point inventory: audit step 1. A zero-dependency, heuristic
// scan for the places outside input can change state or read sensitive
// data — mutating HTTP routes, MCP write tools, jobs/cron, webhooks,
// and sensitive reads (balances, exports, admin reads) — classified by
// the auth signal visible at the registration site:
//   unauthenticated | authenticated | owner-scoped | admin |
//   internal | review-required
// Ambiguous auth is review-required, never assumed safe: no visible
// signal may mean global middleware in another file, so the inventory
// says so instead of guessing either way.
//
//   node scripts/entry-points.js [--root <repo>] [--out <file.json>]
//   node scripts/entry-points.js --self-test
//
// Exit codes (shared Loupe checker contract):
//   0 inventory complete, nothing review-required
//   1 inventory complete, review-required entries need classification
//   10 incomplete (zero files/entry points inspected, or coverage gaps)
//   64 invalid usage/input
// This is a heuristic over source text, not a parser: dynamic route
// registration, generated code, and auth enforced in another file can
// be missed or misclassified. The JSON says so in `limits`; a human or
// agent still traces each entry point before hunting.
//
// Design adapted in Loupe's own words from Trail of Bits' skills
// (CC-BY-SA-4.0; ideas only, no text copied). See
// docs/audit-context-entry-points.md and NOTICE.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  SECRET_NAME, skipDirs, relPosix, writeGuarded, cliGate,
  DECL_FILE,
} = require('./lib');

const SKIP_DIRS = skipDirs('vendor', '__tests__', '__mocks__', 'fixtures');
const SOURCE_EXT = /\.(js|mjs|cjs|jsx|ts|tsx|mts|cts)$/i;
const TEST_FILE = /\.(test|spec)\.[^.]+$/i;
const MAX_FILES = 20000;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;

const CLASSIFICATIONS = [
  'unauthenticated', 'authenticated', 'owner-scoped', 'admin',
  'internal', 'review-required',
];

// Auth signals, strongest first. Each is a name pattern an auditor
// would recognise as a gate; absence proves nothing (see header).
const ADMIN_SIGNAL = /\b(requireAdmin|adminOnly|isAdmin|checkAdmin|ensureAdmin|adminGuard|hasRole\s*\(\s*['"]admin|requireRole\s*\(\s*['"]admin|role\s*===?\s*['"]admin|isSuperAdmin|superAdminOnly)\b/;
const OWNER_SIGNAL = /\b(requireOwner|ownerOnly|assertOwner|checkOwnership|ensureOwner|verifyOwnership|isOwner)\b|ownerId\s*!==?\s*(req|request|ctx|context)\b|(req|request|ctx|context)\.[a-zA-Z.]*user\.?i?d?\s*!==?\s*[a-zA-Z.]*owner/i;
const INTERNAL_SIGNAL = /\b(internalOnly|requireInternal|serviceToken|requireServiceAuth|machineOnly|localhostOnly|cronSecret|verifyCronSecret|internalAuth)\b|x-internal-(token|secret)/i;
const AUTH_SIGNAL = /\b(requireAuth|authenticate|isAuthenticated|authMiddleware|verifyToken|verifyJwt|requireLogin|ensureLoggedIn|passport\.authenticate|authGuard|AuthGuard|UseGuards|requireSession|sessionAuth|bearerAuth|requireScope|checkScope|hasScope|verifyAccessToken|clerkMiddleware|withAuth)\b/;
const PUBLIC_SIGNAL = /\b(publicRoute|noAuth|allowAnonymous|anonymousOnly|skipAuth|isPublic)\b|@Public\s*\(/;
const SIGNATURE_SIGNAL = /\b(constructEvent|verifySignature|verifyWebhook|validateSignature|timingSafeEqual)\b|createHmac\s*\([^)]*\)\s*\.update/;
// A gate name assigned false is not a gate: { requireAdmin: false },
// isAdmin = false, internalOnly: false disable the very signal the
// name suggests. The auth names already had this rule; admin, owner
// and internal names get it too. Other shapes in the signal regex
// (hasRole('admin'), ownerId !== req.user.id, x-internal-token)
// still count when every named occurrence is negated this way.
function namedSignal(chunk, regex, names) {
  if (!regex.test(chunk)) return false;
  const occurrences = [...chunk.matchAll(
    new RegExp('\\b(?:' + names.join('|') + ')\\b', 'g'))];
  if (!occurrences.length) return true;
  const live = occurrences.some((match) => !new RegExp(
    '^\\s*[:=]\\s*false\\b').test(chunk.slice(match.index + match[0].length)));
  if (live) return true;
  const stripped = chunk.replace(
    new RegExp('\\b(?:' + names.join('|') + ')\\s*[:=]\\s*false\\b', 'g'),
    ' ');
  return regex.test(stripped);
}
const ADMIN_NAMES = ['requireAdmin', 'adminOnly', 'isAdmin', 'checkAdmin',
  'ensureAdmin', 'adminGuard', 'isSuperAdmin', 'superAdminOnly'];
const OWNER_NAMES = ['requireOwner', 'ownerOnly', 'assertOwner',
  'checkOwnership', 'ensureOwner', 'verifyOwnership', 'isOwner'];
const INTERNAL_NAMES = ['internalOnly', 'requireInternal', 'serviceToken',
  'requireServiceAuth', 'machineOnly', 'localhostOnly', 'cronSecret',
  'verifyCronSecret', 'internalAuth'];
const AUTH_NAMES = ['requireAuth', 'authenticate', 'authMiddleware',
  'verifyToken', 'authGuard'];
const SENSITIVE = /(balance|export|admin|invoice|ledger|account|download|statement|transaction|profile|settings|token|secret|credential|billing|payment|wallet|user-data|personal|report)/i;
const WRITE_WORDS = new Set([
  'create', 'update', 'delete', 'remove', 'add', 'set', 'write', 'purge',
  'transfer', 'pay', 'charge', 'refund', 'upsert', 'insert', 'modify',
  'edit', 'send', 'post', 'submit', 'approve', 'reject', 'cancel',
  'revoke', 'grant',
]);
// Token match, not substring: settings_get and address_lookup are reads.
function isWriteName(name) {
  return name.split(/[^a-zA-Z]+|(?<=[a-z])(?=[A-Z])/)
    .some((token) => WRITE_WORDS.has(token.toLowerCase()));
}

// Collect candidate source files. Symlinks are never followed (a
// committed link must not pull outside code into the inventory, and
// linked directories are reported as gaps, not silently skipped).
// Secret-named files are never read.
function collectFiles(root) {
  const files = [];
  const gaps = [];
  const walk = (dir, depth = 0) => {
    if (depth > 100) {
      gaps.push({ scope: relPosix(root, dir) || '.',
        reason: 'directory tree deeper than 100 levels; not traversed' });
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      gaps.push({ scope: relPosix(root, dir) || '.', reason: 'unreadable directory: ' + error.message });
      return;
    }
    for (const entry of entries) {
      const absolute = path.join(dir, entry.name);
      const relative = relPosix(root, absolute);
      if (entry.isSymbolicLink()) {
        let isDirLink = false;
        try { isDirLink = fs.statSync(absolute).isDirectory(); } catch (_) { /* dangling */ }
        if (isDirLink && !SKIP_DIRS.has(entry.name.toLowerCase())) {
          gaps.push({ scope: relative, reason: 'symlinked directory not traversed; entry points under it are not inventoried' });
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) walk(absolute, depth + 1);
      } else if (entry.isFile() && SOURCE_EXT.test(entry.name) &&
          !TEST_FILE.test(entry.name) && !DECL_FILE.test(entry.name) &&
          !SECRET_NAME.test(entry.name)) {
        files.push(relative);
      }
    }
  };
  walk(root);
  files.sort();
  return { files, gaps };
}

// Length-preserving mask of comments, string contents, and regex
// literals, so auth signals are matched on code only:
// `// requireAuth TODO`, a "requireAuth" string, or a /requireAuth/
// regex in handler args must not classify a route as authenticated.
// The literal 'admin' survives (hasRole('admin') is a real signal).
// A slash opens a regex literal only in expression position (after
// an operator/opener/keyword, never after an identifier, number,
// string, or closing bracket — that slash is division).
function regexLiteralAt(text, index) {
  let j = index - 1;
  while (j >= 0 && /[ \t]/.test(text[j])) j--;
  if (j < 0) return true;
  const prev = text[j];
  if ('(,=:[!&|?{};+-*%<>^~'.includes(prev)) return true;
  if (/[\w$]/.test(prev)) {
    let k = j;
    while (k >= 0 && /[\w$]/.test(text[k])) k--;
    const word = text.slice(k + 1, j + 1);
    return ['return', 'typeof', 'case', 'in', 'of', 'new', 'delete',
      'void', 'instanceof', 'yield', 'await', 'do', 'else']
      .includes(word);
  }
  return false;
}

function maskCommentsAndStrings(text) {
  const chars = [...text];
  const blank = (from, to) => {
    for (let i = from; i < to && i < chars.length; i++) {
      if (chars[i] !== '\n') chars[i] = ' ';
    }
  };
  let i = 0;
  while (i < text.length) {
    const two = text.slice(i, i + 2);
    if (two === '//') {
      const end = text.indexOf('\n', i);
      blank(i, end === -1 ? text.length : end);
      i = end === -1 ? text.length : end;
    } else if (two === '/*') {
      const end = text.indexOf('*/', i + 2);
      const stop = end === -1 ? text.length : end + 2;
      blank(i, stop);
      i = stop;
    } else if (text[i] === '/' && regexLiteralAt(text, i)) {
      let j = i + 1;
      let inClass = false;
      while (j < text.length && text[j] !== '\n') {
        if (text[j] === '\\') { j += 2; continue; }
        if (text[j] === '[') inClass = true;
        else if (text[j] === ']') inClass = false;
        else if (text[j] === '/' && !inClass) break;
        j++;
      }
      blank(i + 1, j);
      i = j + 1;
      while (i < text.length && /[a-z]/i.test(text[i])) i++; // flags
    } else if (text[i] === "'" || text[i] === '"' || text[i] === '`') {
      const quote = text[i];
      let j = i + 1;
      while (j < text.length && text[j] !== quote) {
        if (text[j] === '\\') j++;
        else if (text[j] === '\n' && quote !== '`') break;
        j++;
      }
      const content = text.slice(i + 1, j);
      if (content !== 'admin') blank(i + 1, j);
      i = j + 1;
    } else {
      i++;
    }
  }
  return chars.join('');
}

function isCommentLine(line) {
  const trimmed = line.trimStart();
  return trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*');
}

// Auth window for one registration: a few lines before (decorators)
// through the inline handler, stopping at the next registration so a
// neighbour's gate does not bleed into this entry point.
function windowText(lines, index, registrationLines) {
  // Only contiguous decorator lines above count as "before": reaching
  // further back would import the previous handler's gates.
  let start = index;
  while (start > 0 && lines[start - 1].trimStart().startsWith('@')) start -= 1;
  let end = Math.min(lines.length, index + 16);
  for (const other of registrationLines) {
    if (other > index && other < end) end = other;
  }
  // A file-level gate registered after this entry point does not cover
  // it, so it must not enter the window as evidence either.
  for (let i = index + 1; i < end; i += 1) {
    if (/\b(?:app|router|server|fastify)\s*\.\s*(?:use|addHook)\s*\(/.test(lines[i])) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join('\n');
}

// File-level gates registered before a route (app.use(requireAuth),
// fastify addHook) plausibly cover it; gates after it do not.
function globalAuthBefore(lines, index, routeName) {
  // Mask the whole prefix at once: a block comment spanning lines
  // (/* ... app.use(requireAuth); ... */) must hide the gate on its
  // middle lines too — per-line masking cannot see the opener.
  const maskedLines = maskCommentsAndStrings(
    lines.slice(0, index).join('\n')).split('\n');
  for (let i = 0; i < index; i += 1) {
    const line = lines[i];
    const masked = maskedLines[i] || '';
    if (!/\.(use|addHook)\s*\(/.test(masked) ||
        !(namedSignal(masked, AUTH_SIGNAL, AUTH_NAMES) ||
          namedSignal(masked, ADMIN_SIGNAL, ADMIN_NAMES) ||
          namedSignal(masked, INTERNAL_SIGNAL, INTERNAL_NAMES))) {
      continue;
    }
    // app.use('/admin', requireAdmin) gates only that subtree; treating
    // it as file-wide would mark unrelated routes admin/authenticated.
    const scoped = line.match(/\.(?:use|addHook)\s*\(\s*(['"`])(\/[^'"`]*)\1/);
    if (scoped && routeName !== scoped[2] &&
        !(routeName || '').startsWith(scoped[2] + '/')) continue;
    const gateNames = [...masked.matchAll(new RegExp(
      '\\b(' + [...AUTH_NAMES, ...ADMIN_NAMES, ...INTERNAL_NAMES]
        .join('|') + ')\\b', 'g'))]
      .map((match) => match[1]);
    const prefix = lines.slice(0, i + 1).join('\n');
    if (gateNames.length && gateNames.every((name) =>
        new RegExp('\\b' + name + '\\s*[:=]\\s*false\\b')
          .test(prefix))) continue;
    return { line: i + 1, admin: namedSignal(masked, ADMIN_SIGNAL, ADMIN_NAMES), internal: namedSignal(masked, INTERNAL_SIGNAL, INTERNAL_NAMES) };
  }
  return null;
}

function classify(chunk, context) {
  const evidence = [];
  const admin = namedSignal(chunk, ADMIN_SIGNAL, ADMIN_NAMES);
  const owner = namedSignal(chunk, OWNER_SIGNAL, OWNER_NAMES);
  const internal = namedSignal(chunk, INTERNAL_SIGNAL, INTERNAL_NAMES);
  const authNames = [...chunk.matchAll(
    /\b(requireAuth|authenticate|authMiddleware|verifyToken|authGuard)\b/g)]
    .map((match) => match[1]);
  const auth = (AUTH_SIGNAL.test(chunk) && !authNames.length) ||
    authNames.some((name) => !new RegExp(
      '\\b' + name + '\\s*[:=]\\s*false\\b').test(chunk));
  const isPublic = PUBLIC_SIGNAL.test(chunk);
  const signed = context.kind === 'webhook' && SIGNATURE_SIGNAL.test(chunk);
  if (admin) evidence.push('admin gate visible at registration/handler');
  if (owner) evidence.push('owner check visible at registration/handler');
  if (internal) evidence.push('internal/service gate visible');
  if (auth) evidence.push('auth gate visible at registration/handler');
  if (isPublic) evidence.push('explicit public marker');
  if (signed) evidence.push('webhook signature verification visible');
  if (context.globalAuth) {
    evidence.push('file-level gate registered before this entry point (line ' +
      context.globalAuth.line + ')');
  }

  if (isPublic && (admin || owner || internal || auth || context.globalAuth)) {
    return { classification: 'review-required', evidence,
      reason: 'conflicting public marker and auth gate; trace which one runs' };
  }
  if (context.kind === 'job') {
    return { classification: 'internal', evidence,
      reason: 'scheduled/background job; not directly reachable from outside ' +
        '(any route that triggers it is inventoried separately)' };
  }
  if (admin || (context.globalAuth && context.globalAuth.admin && !owner)) {
    return { classification: 'admin', evidence, reason: 'admin gate on the path' };
  }
  if (owner) {
    return { classification: 'owner-scoped', evidence, reason: 'owner check on the path' };
  }
  if (internal || signed || (context.globalAuth && context.globalAuth.internal)) {
    return { classification: 'internal', evidence,
      reason: signed ? 'signature-verified machine-to-machine call'
        : 'internal/service gate on the path' };
  }
  if (auth || context.globalAuth) {
    return { classification: 'authenticated', evidence,
      reason: 'auth gate on the path; ownership not visible here' };
  }
  if (isPublic) {
    return { classification: 'unauthenticated', evidence,
      reason: 'explicitly marked public' };
  }
  const publicExact = context.name &&
    /^\/(login|log-in|signin|sign-in|signup|sign-up|register|health|healthz|ping|public|forgot-password|reset-password|request-otp|verify-otp|verify-email|oauth\/callback|auth\/callback|callback)\/?$/i
      .test(context.name);
  if (publicExact) {
    return { classification: 'unauthenticated', evidence,
      reason: 'conventionally public path with no auth gate visible; ' +
        'confirm it is meant to be reachable signed-out' };
  }
  return { classification: 'review-required', evidence,
    reason: 'no auth signal at registration or in file; global middleware ' +
      'elsewhere is not ruled out — classify by tracing, never assume safe' };
}

const ROUTE_CALL = /\b(?:app|router|server|fastify|api|routes?|[A-Za-z_$][\w$]*[Rr]outer)\s*(?:(?:\?\.|\.)\s*(get|post|put|patch|delete|all|head|options)|(?:\?\.)?\[\s*['\"`](get|post|put|patch|delete|all|head|options)['\"`]\s*\])\s*(?:\?\.)?\s*\(\s*(['\"`])(\/[^'\"`]*)\3/i;
const ROUTE_CHAIN = /\.route\s*\(\s*(['"`])(\/[^'"`]*)\1\s*\)\s*\.\s*(get|post|put|patch|delete|all)\s*\(/i;
const NEST_ROUTE = /@(Get|Post|Put|Patch|Delete|All)\s*\(\s*(?:(['"`])([^'"`]*)\2)?\s*\)/;
const NEXT_HANDLER = /\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|\bexport\s+const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*=/;
const MCP_TOOL = /\b(?:server|mcp|mcpServer)\s*(?:(?:\?\.|\.)\s*(?:tool|registerTool|addTool)|(?:\?\.)?\[\s*['"`](?:tool|registerTool|addTool)['"`]\s*\])\s*(?:\?\.)?\s*\(\s*(['"`])([^'"`]+)\1/;
const JOB_CALL = /\b(?:cron\.schedule|schedule\.scheduleJob|scheduleJob|agenda\.define|queue\.process|worker\.process|boss\.work)\s*\(\s*(?:(['"`])([^'"`]+)\1)?|new\s+(?:CronJob|Worker)\s*\(\s*(['"`])([^'"`]+)\3|@Cron\s*\(\s*(?:(['"`])([^'"`]+)\5|CronExpression\.[A-Z_]+)/;
const INTERVAL_JOB = /\bsetInterval\s*\(/;
const JOB_FILE = /(cron|job|worker|schedul|queue)/i;

function maskPhantomText(text) {
  const chars = [...text];
  const blank = (from, to) => {
    for (let i = from; i < to && i < chars.length; i++) {
      if (chars[i] !== '\n') chars[i] = ' ';
    }
  };
  const codeShaped = (content) =>
    /\b(?:app|router|server|fastify)\s*(?:\?\.)?\s*(?:\.|\[)\s*['"]?(?:get|post|put|patch|delete|use|all|route|tool|registerTool)\b/.test(content) ||
    /@(Get|Post|Put|Patch|Delete)\s*\(/.test(content) ||
    /\bcron\.schedule\s*\(/.test(content);
  let i = 0;
  while (i < text.length) {
    const two = text.slice(i, i + 2);
    if (two === '//') {
      const end = text.indexOf('\n', i);
      const stop = end === -1 ? text.length : end;
      blank(i, stop);
      i = stop;
    } else if (two === '/*') {
      const end = text.indexOf('*/', i + 2);
      const stop = end === -1 ? text.length : end + 2;
      blank(i, stop);
      i = stop;
    } else if (text[i] === '/' && regexLiteralAt(text, i)) {
      let j = i + 1;
      let inClass = false;
      while (j < text.length && text[j] !== '\n') {
        if (text[j] === '\\') { j += 2; continue; }
        if (text[j] === '[') inClass = true;
        else if (text[j] === ']') inClass = false;
        else if (text[j] === '/' && !inClass) break;
        j++;
      }
      blank(i + 1, j);
      i = j + 1;
      while (i < text.length && /[a-z]/i.test(text[i])) i++;
    } else if (text[i] === "'" || text[i] === '"') {
      const quote = text[i];
      let j = i + 1;
      while (j < text.length && text[j] !== quote && text[j] !== '\n') {
        if (text[j] === '\\') j++;
        j++;
      }
      if (codeShaped(text.slice(i + 1, j))) blank(i + 1, j);
      i = j + 1;
    } else if (text[i] === '`') {
      let j = i + 1;
      while (j < text.length) {
        if (text[j] === '\\') { j += 2; continue; }
        if (text[j] === '$' && text[j + 1] === '{') {
          let depth = 1;
          j += 2;
          while (j < text.length && depth > 0) {
            if (text[j] === '{') depth++;
            else if (text[j] === '}') depth--;
            j++;
          }
          continue;
        }
        if (text[j] === '`') break;
        j++;
      }
      const content = text.slice(i + 1, j);
      // Blank code-shaped template literal parts, but keep
      // interpolation code and path/name-shaped templates.
      if (codeShaped(content)) {
        let k = i + 1;
        while (k < j) {
          if (text[k] === '$' && text[k + 1] === '{') {
            let depth = 1;
            k += 2;
            const exprStart = k;
            while (k < j && depth > 0) {
              if (text[k] === '{') depth++;
              else if (text[k] === '}') depth--;
              if (depth > 0) k++;
            }
            const masked = maskPhantomText(text.slice(exprStart, k));
            for (let m = 0; m < masked.length; m++) {
              chars[exprStart + m] = masked[m];
            }
            k++;
          } else {
            if (chars[k] !== '\n') chars[k] = ' ';
            k++;
          }
        }
      }
      i = j + 1;
    } else {
      i++;
    }
  }
  return chars.join('');
}

function scanFile(relative, text) {
  const lines = maskPhantomText(text).split('\n');
  const registrations = []; // { index, kind, method, name, stateChanging, sensitiveRead }
  // Nest @Controller('admin') prefixes every route decorator below
  // it in the file (last literal prefix seen wins; a dynamic prefix
  // leaves routes unprefixed and review-required rather than public).
  let controllerPrefix = '';
  lines.forEach((line, index) => {
    if (isCommentLine(line)) return;
    const controller = line.match(
      /@Controller\s*\(\s*(?:(['"`])([^'"`]*)\1|\{[^}]*\bpath\s*:\s*(['"`])([^'"`]*)\3)?/);
    if (controller) {
      controllerPrefix = (controller[2] || controller[4] || '')
        .replace(/^\/+|\/+$/g, '');
      return;
    }
    // Formatter style: registration call opens on one line, the path or
    // tool name lands on the next. Probe the joined lines only then, so
    // a following registration is never double-counted. Covers
    // router.route('/transfer')\n.post(handler), a receiver split
    // across lines (router\n.post('/transfer', ...)), and a route
    // chain whose path lands on the next line.
    const nextLine = lines[index + 1] || '';
    const needsJoin =
      /\.\s*(?:get|post|put|patch|delete|all|head|options|tool|registerTool|addTool|route)\s*\(\s*$/.test(line) ||
      /\.route\s*\(\s*(['"`])[^'"`]*\1\s*\)\s*$/.test(line) ||
      /\.\s*$/.test(line) ||
      (/^\s*(?:app|router|server|fastify|api|routes?|[A-Za-z_$][\w$]*[Rr]outer)\s*$/.test(line) &&
        /^\s*\./.test(nextLine));
    const probe = needsJoin
      ? [line, nextLine, lines[index + 2] || ''].join(' ')
      : line;
    // Fastify route({ method: 'POST', url: '/transfer', handler }):
    // the object may span lines; probe a bounded window.
    if (/\b(?:fastify|app|server)\s*(?:\?\.)?\s*\.\s*route\s*\(\s*\{/.test(line)) {
      const window = lines.slice(index, index + 10).join(' ');
      const methodMatch = window.match(
        /\bmethod\s*:\s*(?:\[\s*)?(['"`])(GET|POST|PUT|PATCH|DELETE|ALL|HEAD|OPTIONS)\1/i);
      const urlMatch = window.match(
        /\b(?:url|path)\s*:\s*(['"`])(\/[^'"`]*)\1/);
      if (methodMatch && urlMatch) {
        registrations.push({ index, kind: 'http-route',
          method: methodMatch[2].toUpperCase(), name: urlMatch[2] });
        return;
      }
    }
    let match = probe.match(ROUTE_CALL) || probe.match(ROUTE_CHAIN);
    if (match) {
      const isChain = ROUTE_CHAIN.test(probe) &&
        !ROUTE_CALL.test(probe);
      const method = (isChain ? match[3]
        : (match[1] || match[2])).toUpperCase();
      const routePath = isChain ? match[2] : match[4];
      registrations.push({ index, kind: 'http-route', method, name: routePath });
      return;
    }
    match = line.match(NEST_ROUTE);
    if (match) {
      const sub = (match[3] || '').replace(/^\/+|\/+$/g, '');
      const full = [controllerPrefix, sub].filter(Boolean).join('/');
      registrations.push({ index, kind: 'http-route', method: match[1].toUpperCase(),
        name: full ? '/' + full : '/' });
      return;
    }
    if (/(^|\/)route\.[^.]+$/.test(relative) || /(^|\/)app\/api\//.test(relative)) {
      match = line.match(NEXT_HANDLER);
      if (match) {
        registrations.push({ index, kind: 'http-route',
          method: (match[1] || match[2]).toUpperCase(), name: relative });
        return;
      }
    }
    match = probe.match(MCP_TOOL);
    if (match) {
      registrations.push({ index, kind: 'mcp-tool', name: match[2] });
      return;
    }
    match = line.match(JOB_CALL);
    if (match) {
      registrations.push({ index, kind: 'job',
        name: match[2] || match[4] || match[6] || 'scheduled job' });
      return;
    }
    if (JOB_FILE.test(relative) && INTERVAL_JOB.test(line)) {
      registrations.push({ index, kind: 'job', name: 'setInterval in ' + relative });
    }
  });
  // MCP tools declared as manifest objects ({ name: 'x', inputSchema })
  // only count in files that look like MCP servers, to avoid matching
  // every named config object in the repo.
  if (/mcp/i.test(relative) || /\bMcpServer\b|modelcontextprotocol/i.test(text)) {
    lines.forEach((line, index) => {
      if (isCommentLine(line)) return;
      const match = line.match(/\bname\s*:\s*(['"`])([a-zA-Z0-9_.-]+)\1/);
      if (!match) return;
      const chunk = lines.slice(index, index + 12).join('\n');
      if (/inputSchema|input_schema/.test(chunk) &&
          !registrations.some((r) => r.index === index)) {
        registrations.push({ index, kind: 'mcp-tool', name: match[2] });
      }
    });
  }

  const registrationLines = registrations.map((r) => r.index).sort((a, b) => a - b);
  const entries = [];
  for (const reg of registrations) {
    const chunk = maskCommentsAndStrings(
      windowText(lines, reg.index, registrationLines));
    const isWebhook = /webhook/i.test(reg.name || '') ||
      (reg.kind === 'http-route' &&
        /webhook/i.test(maskCommentsAndStrings(lines[reg.index])));
    const kind = isWebhook && reg.kind === 'http-route' ? 'webhook' : reg.kind;
    let stateChanging = false;
    let sensitiveRead = false;
    if (kind === 'http-route' || kind === 'webhook') {
      stateChanging = !['GET', 'HEAD', 'OPTIONS'].includes(reg.method);
      sensitiveRead = !stateChanging && SENSITIVE.test(reg.name + ' ' + chunk);
      if (!stateChanging && !sensitiveRead) continue; // plain reads: out of scope
    } else if (kind === 'mcp-tool') {
      // A write-named tool cannot hide behind its own
      // readOnlyHint: true annotation — the annotation is
      // self-declared, the name is the evidence. Only a tool with
      // no write verb and no destructive hint is a read.
      stateChanging = isWriteName(reg.name) ||
        /destructiveHint\s*:\s*true/.test(chunk) ||
        /readOnlyHint\s*:\s*false/.test(chunk);
      sensitiveRead = !stateChanging && SENSITIVE.test(reg.name + ' ' + chunk);
      if (!stateChanging && !sensitiveRead) continue;
    } else if (kind === 'job') {
      stateChanging = true; // jobs exist to change state; assume so
    }
    const globalAuth = kind === 'job' ? null : globalAuthBefore(lines, reg.index, reg.name);
    let classifyChunk = chunk;
    const scopedGates = [...lines[reg.index].matchAll(
      /\.(?:use|addHook)\s*\(\s*(['"`])(\/[^'"`]*)\1/g)];
    if (scopedGates.some((gate) => reg.name !== gate[2] &&
        !(reg.name || '').startsWith(gate[2] + '/'))) {
      classifyChunk = classifyChunk.replace(
        /\b[\w$]+\s*\.\s*(?:use|addHook)\s*\([^;]*\);?/g, ' ');
    }
    const verdict = classify(classifyChunk,
      { kind, name: reg.name, globalAuth });
    const label = kind === 'http-route' || kind === 'webhook'
      ? reg.method + ' ' + reg.name : reg.name;
    entries.push({
      id: 'ep-' + crypto.createHash('sha256')
        .update([kind, relative, label].join('|')).digest('hex').slice(0, 12),
      kind,
      ...(reg.method ? { method: reg.method } : {}),
      name: reg.name,
      label,
      file: relative,
      line: reg.index + 1,
      stateChanging,
      sensitiveRead,
      classification: verdict.classification,
      evidence: verdict.evidence,
      reason: verdict.reason,
    });
  }
  return entries;
}

function inventoryEntryPoints(root) {
  const { files, gaps } = collectFiles(root);
  const entryPoints = [];
  let filesInspected = 0;
  let totalBytes = 0;
  for (const relative of files) {
    if (filesInspected >= MAX_FILES || totalBytes >= MAX_TOTAL_BYTES) {
      gaps.push({ scope: relative, reason: 'scan cap reached; remaining files not inspected' });
      break;
    }
    let text;
    try {
      const stat = fs.lstatSync(path.join(root, relative));
      if (!stat.isFile()) continue;
      if (stat.size > MAX_FILE_BYTES) {
        gaps.push({ scope: relative, reason: 'file exceeds ' + MAX_FILE_BYTES + ' bytes; not inspected' });
        continue;
      }
      text = fs.readFileSync(path.join(root, relative), 'utf8');
      totalBytes += stat.size;
    } catch (error) {
      gaps.push({ scope: relative, reason: 'unreadable: ' + error.message });
      continue;
    }
    filesInspected += 1;
    entryPoints.push(...scanFile(relative, text));
  }
  entryPoints.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  const seenIds = new Map();
  for (const entry of entryPoints) {
    const seen = (seenIds.get(entry.id) || 0) + 1;
    seenIds.set(entry.id, seen);
    if (seen > 1) entry.id = entry.id + '-' + seen;
  }
  const byKind = {};
  const byClassification = {};
  for (const entry of entryPoints) {
    byKind[entry.kind] = (byKind[entry.kind] || 0) + 1;
    byClassification[entry.classification] =
      (byClassification[entry.classification] || 0) + 1;
  }
  const reviewRequired = byClassification['review-required'] || 0;
  if (filesInspected === 0) {
    gaps.push({ scope: '.', reason: 'zero source files inspected; inventory is incomplete, not empty-and-clean' });
  } else if (entryPoints.length === 0) {
    gaps.push({ scope: '.', reason: 'no entry points detected in ' + filesInspected +
      ' files; heuristic may miss dynamic registration — confirm the surface by hand' });
  }
  const exitCode = gaps.length ? 10 : reviewRequired ? 1 : 0;
  return {
    version: 1,
    heuristic: true,
    limits: [
      'Source-text heuristic, not a parser: dynamic/generated registration can be missed.',
      'Auth enforced in another file (global middleware, gateway, platform) is not visible; ' +
        'no visible signal is review-required, never assumed safe or unsafe.',
      'Test files, fixtures, vendored and build output, symlinked directories, and ' +
        'secret-named files are not inspected.',
      'Plain non-sensitive reads are out of scope; sensitive reads match a keyword list.',
      'Fastify route({method, url}) objects are detected only with literal method/url in a bounded window; dynamic route objects and project-specific wrappers can be missed.',
      'Nest @Controller() literal prefixes are resolved from the last prefix seen in the file; dynamic prefixes, multiple controllers per file, and controller-level guards in another file are not resolved.',
    ],
    filesInspected,
    entryPoints,
    summary: { total: entryPoints.length, byKind, byClassification, reviewRequired },
    gaps,
    exitCode,
  };
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-entry-points-'));
  try {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src', 'routes.js'), [
      "const express = require('express');",
      'const router = express.Router();',
      "router" + ".post('/transfer', requireAuth, async (req, res) => {});",
      "router" + ".delete('/admin/users/:id', requireAdmin, async (req, res) => {});",
      "router" + ".get('/account/balance', requireAuth, async (req, res) => {",
      '  if (account.ownerId !== req.user.id) return res.sendStatus(403);',
      '});',
      "router" + ".post('/webhooks/payments', async (req, res) => {",
      '  const event = stripe.webhooks.constructEvent(req.body, sig, secret);',
      '});',
      "router" + ".post('/mystery', async (req, res) => {});",
      "router" + ".post('/transfer2', handler); // requireAuth TODO",
      "router" + ".post('/transfer3', handler, 'requireAdmin');",
      "router" + ".get('/health', async (req, res) => {});",
      '',
    ].join('\n'));
    fs.writeFileSync(path.join(root, 'src', 'mcp-server.js'), [
      "server" + ".tool('ledger_create_entry', {}, async () => { requireScope('ledger:write'); });",
      "server" + ".tool('ledger_get_balance', {}, async () => {});",
      '',
    ].join('\n'));
    fs.writeFileSync(path.join(root, 'src', 'jobs.js'),
      "cron" + ".schedule('0 3 * * *', runNightlyReconcile);\n");
    const report = inventoryEntryPoints(root);
    const byLabel = Object.fromEntries(report.entryPoints.map((e) => [e.label, e]));
    const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-entry-empty-'));
    let emptyExit;
    try {
      emptyExit = inventoryEntryPoints(empty).exitCode;
    } finally {
      fs.rmSync(empty, { recursive: true, force: true });
    }
    const checks = [
      ['authenticated mutating route', byLabel['POST /transfer']?.classification === 'authenticated'],
      ['admin route', byLabel['DELETE /admin/users/:id']?.classification === 'admin'],
      ['owner-scoped sensitive read', byLabel['GET /account/balance']?.classification === 'owner-scoped'],
      ['signed webhook is internal', byLabel['POST /webhooks/payments']?.kind === 'webhook' &&
        byLabel['POST /webhooks/payments']?.classification === 'internal'],
      ['ambiguous auth is review-required', byLabel['POST /mystery']?.classification === 'review-required'],
      ['comment auth signal does not authenticate',
        byLabel['POST /transfer2']?.classification === 'review-required'],
      ['string auth signal does not authenticate',
        byLabel['POST /transfer3']?.classification === 'review-required'],
      ['plain health read out of scope', !byLabel['GET /health']],
      ['MCP write tool scope-gated', byLabel.ledger_create_entry?.classification === 'authenticated'],
      ['MCP sensitive read review-required', byLabel.ledger_get_balance?.classification === 'review-required'],
      ['cron job internal', report.entryPoints.some((e) => e.kind === 'job' && e.classification === 'internal')],
      ['review-required gates with exit 1', report.exitCode === 1],
      ['zero inspected is incomplete (10)', emptyExit === 10],
    ];
    const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
    if (failed.length) {
      console.error('entry-points self-test FAILED: ' + failed.join('; '));
      return 1;
    }
    console.log('entry-points self-test: ok (' + checks.length + ' checks)');
    return 0;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const USAGE = 'usage: node scripts/entry-points.js [--root <repo>] ' +
  '[--out <file.json>] | --self-test';

function main(argv) {
  const gated = cliGate(argv.slice(2),
    { valueFlags: ['--root', '--out'] }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  const args = {};
  for (let i = 0; i < gated.args.length; i += 1) {
    const arg = gated.args[i];
    if (!['--root', '--out'].includes(arg)) {
      console.error(USAGE);
      return 64;
    }
    args[arg.slice(2)] = gated.args[++i];
  }
  const root = path.resolve(args.root || '.');
  try {
    if (!fs.statSync(root).isDirectory()) throw new Error('--root is not a directory: ' + root);
  } catch (error) {
    console.error(error.message);
    return 64;
  }
  const report = inventoryEntryPoints(root);
  const json = JSON.stringify(report, null, 2) + '\n';
  if (args.out) {
    try {
      // Inventory is regenerated in place (overwrite), but never
      // through a symlinked file or directory.
      writeGuarded(args.out, json, { force: true, root });
    } catch (error) {
      console.error('cannot write --out: ' + error.message);
      return 64;
    }
    console.error('entry-points: ' + report.summary.total + ' entry points, ' +
      report.summary.reviewRequired + ' review-required, ' + report.gaps.length +
      ' gaps -> ' + args.out);
  } else {
    process.stdout.write(json);
  }
  return report.exitCode;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = {
  inventoryEntryPoints, scanFile, classify, CLASSIFICATIONS, main,
  maskCommentsAndStrings,
};
