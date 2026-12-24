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
  DECL_FILE, isSecretCitationPath,
} = require('./lib');

const SKIP_DIRS = skipDirs('vendor', '__tests__', '__mocks__', 'fixtures');
const SOURCE_EXT =
  /\.(js|mjs|cjs|jsx|ts|tsx|mts|cts|py|astro|svelte|vue)$/i;
// Server languages this scanner does not parse. Their handlers
// (Go http.HandleFunc, Ruby/Rails routes, PHP, Java, Rust, ...)
// beside clean JS used to exit 0 with no gap: each such file is
// a named gap instead, never silently uninspected.
const UNINSPECTED_SERVER_EXT =
  /\.(go|rb|php|java|kt|kts|scala|cs|rs|ex|exs|erl|hrl|lua|pl|pm|swift|groovy|clj|cljs|hs|ml|fs|vb|dart)$/i;
const OTHER_TEST_FILE =
  /(^test_|(_test|_spec|Test|Tests|_tests)\.[^.]+$)/;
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
const ADMIN_SIGNAL = /\b(requireAdmin|adminOnly|isAdmin|checkAdmin|ensureAdmin|adminGuard|adminProcedure|hasRole\s*\(\s*['"]admin|requireRole\s*\(\s*['"]admin|role\s*===?\s*['"]admin|isSuperAdmin|superAdminOnly|admin_required|requires_admin)\b/;
const OWNER_SIGNAL = /\b(requireOwner|ownerOnly|assertOwner|checkOwnership|ensureOwner|verifyOwnership|isOwner)\b|ownerId\s*!==?\s*(req|request|ctx|context)\b|(req|request|ctx|context)\.[a-zA-Z.]*user\.?i?d?\s*!==?\s*[a-zA-Z.]*owner/i;
const INTERNAL_SIGNAL = /\b(internalOnly|requireInternal|serviceToken|requireServiceAuth|machineOnly|localhostOnly|cronSecret|verifyCronSecret|internalAuth)\b|x-internal-(token|secret)/i;
const AUTH_SIGNAL = /\b(requireAuth|authenticate|isAuthenticated|authMiddleware|verifyToken|verifyJwt|requireLogin|ensureLoggedIn|passport\.authenticate|authGuard|AuthGuard|UseGuards|requireSession|sessionAuth|bearerAuth|requireScope|checkScope|hasScope|verifyAccessToken|clerkMiddleware|withAuth|requireUserSession|protectedProcedure|authedProcedure|authenticatedProcedure|login_required|requires_auth|jwt_required|token_required|auth_required)\b/;
const PUBLIC_SIGNAL = /\b(publicRoute|noAuth|allowAnonymous|anonymousOnly|skipAuth|isPublic)\b|@Public\s*\(/;
const SIGNATURE_SIGNAL = /\b(constructEvent|verifySignature|verifyWebhook|validateSignature|timingSafeEqual|verifySignatureOrThrow|verifyWebhookOrThrow|verifyOrThrow|assertValidSignature|requireValidSignature)\b|createHmac\s*\([^)]*\)\s*\.update/;
// A gate name assigned a falsy value is not a gate:
// { requireAdmin: false }, { requireLogin: null },
// { withAuth: 'false' }, isAdmin = false disable the very signal
// the name suggests — for every auth-ish name, not a whitelist.
// Other shapes in the signal regex (hasRole('admin'),
// ownerId !== req.user.id, x-internal-token) still count when
// every named occurrence is negated this way.
const NEGATED_VALUE = String.raw`(?:false|False|None|null|undefined|0|'false'|"false"|` + '`false`' + String.raw`)`;
function isNegatedAt(chunk, endIndex) {
  return new RegExp(String.raw`^\s*[:=]\s*` + NEGATED_VALUE + String.raw`(?![\w$])`)
    .test(chunk.slice(endIndex));
}
function namedSignal(chunk, regex, names) {
  if (!regex.test(chunk)) return false;
  const occurrences = [...chunk.matchAll(
    new RegExp('\\b(?:' + names.join('|') + ')\\b', 'g'))];
  if (!occurrences.length) return true;
  const live = occurrences.some((match) =>
    !isNegatedAt(chunk, match.index + match[0].length));
  if (live) return true;
  const stripped = chunk.replace(
    new RegExp('\\b(?:' + names.join('|') + ')\\s*[:=]\\s*' +
      NEGATED_VALUE + '(?![\\w$])', 'g'),
    ' ');
  return regex.test(stripped);
}
const ADMIN_NAMES = ['requireAdmin', 'adminOnly', 'isAdmin', 'checkAdmin',
  'ensureAdmin', 'adminGuard', 'adminProcedure', 'isSuperAdmin',
  'superAdminOnly', 'admin_required', 'requires_admin'];
const OWNER_NAMES = ['requireOwner', 'ownerOnly', 'assertOwner',
  'checkOwnership', 'ensureOwner', 'verifyOwnership', 'isOwner'];
const INTERNAL_NAMES = ['internalOnly', 'requireInternal', 'serviceToken',
  'requireServiceAuth', 'machineOnly', 'localhostOnly', 'cronSecret',
  'verifyCronSecret', 'internalAuth'];
const AUTH_NAMES = ['requireAuth', 'authenticate', 'isAuthenticated',
  'authMiddleware', 'verifyToken', 'verifyJwt', 'requireLogin',
  'ensureLoggedIn', 'authGuard', 'AuthGuard', 'UseGuards',
  'requireSession', 'sessionAuth', 'bearerAuth', 'requireScope',
  'checkScope', 'hasScope', 'verifyAccessToken', 'clerkMiddleware',
  'withAuth', 'requireUserSession', 'protectedProcedure',
  'authedProcedure', 'authenticatedProcedure', 'login_required',
  'requires_auth', 'jwt_required', 'token_required', 'auth_required'];
const ALL_GATE_NAMES = [...ADMIN_NAMES, ...OWNER_NAMES,
  ...INTERNAL_NAMES, ...AUTH_NAMES];

// Remove bodies of if/else blocks from a classification chunk: a
// gate call inside `if (false) { requireAdmin(); }` never runs,
// and one inside `if (process.env.AUTH) { requireAuth(); }` runs
// only conditionally — neither is a gate on the path. The
// condition itself stays (if (!isAdmin(req)) return 403 and
// ownerId !== req.user.id are real checks in the condition).
function stripConditionalBodies(chunk) {
  let out = '';
  let i = 0;
  while (i < chunk.length) {
    const match = /\b(?:if|else\s+if)\s*\(|\belse\b(?!\s+if\b)/.exec(chunk.slice(i));
    if (!match) { out += chunk.slice(i); break; }
    if (!match[0].includes('(')) {
      // else body (block or single statement): conditional too.
      const elseStart = i + match.index;
      out += chunk.slice(i, elseStart + match[0].length);
      let k = elseStart + match[0].length;
      while (k < chunk.length && /\s/.test(chunk[k])) k += 1;
      if (chunk[k] === '{') {
        let braceDepth = 1;
        k += 1;
        const bodyStart = k;
        while (k < chunk.length && braceDepth > 0) {
          if (chunk[k] === '{') braceDepth += 1;
          else if (chunk[k] === '}') braceDepth -= 1;
          k += 1;
        }
        out += ' {' + ' '.repeat(Math.max(0, k - bodyStart - 1)) + '}';
        i = k;
      } else {
        const stmtStart = k;
        while (k < chunk.length && chunk[k] !== ';' &&
            chunk[k] !== '\n') k += 1;
        if (chunk[k] === ';') k += 1;
        out += ' ' + ' '.repeat(Math.max(0, k - stmtStart));
        i = k;
      }
      continue;
    }
    const condStart = i + match.index;
    let j = condStart + match[0].length;
    let depth = 1;
    while (j < chunk.length && depth > 0) {
      if (chunk[j] === '(') depth += 1;
      else if (chunk[j] === ')') depth -= 1;
      j += 1;
    }
    out += chunk.slice(i, j);
    let k = j;
    while (k < chunk.length && /\s/.test(chunk[k])) k += 1;
    if (chunk[k] === '{') {
      let braceDepth = 1;
      k += 1;
      const bodyStart = k;
      while (k < chunk.length && braceDepth > 0) {
        if (chunk[k] === '{') braceDepth += 1;
        else if (chunk[k] === '}') braceDepth -= 1;
        k += 1;
      }
      out += ' {' + ' '.repeat(Math.max(0, k - bodyStart - 1)) + '}';
      i = k;
    } else {
      // Single-statement body: drop to the terminating ';' at
      // paren depth 0, but keep a following else for its own pass.
      let parenDepth = 0;
      const stmtStart = k;
      while (k < chunk.length) {
        if (chunk[k] === '(') parenDepth += 1;
        else if (chunk[k] === ')') parenDepth -= 1;
        else if (chunk[k] === ';' && parenDepth === 0) { k += 1; break; }
        else if (chunk[k] === '\n' && parenDepth === 0 &&
            /^\s*(?:else\b|\)|}|$)/.test(chunk.slice(k + 1))) break;
        k += 1;
      }
      out += ' ' + ' '.repeat(Math.max(0, k - stmtStart));
      i = k;
    }
  }
  return out;
}

// A predicate in a condition is a gate only when the branch
// actually blocks: if (!isAdmin(req)) { console.log('no'); }
// doPay() logs and then pays. The negated branch must return,
// throw, send a response, or next(err); a positive branch
// counts only when its else branch blocks. Anything else
// blanks the predicate names in the condition (the body is
// blanked later by stripConditionalBodies either way).
const BOOLEAN_SIGNATURE_NAMES = ['verifySignature', 'verifyWebhook',
  'validateSignature', 'timingSafeEqual'];
const PREDICATE_SIGNAL_NAMES = [...ALL_GATE_NAMES, 'hasRole',
  'requireRole', 'ownerId', 'role', ...BOOLEAN_SIGNATURE_NAMES];
function blankSignalNames(text) {
  return text.replace(new RegExp(
    '\\b(?:' + PREDICATE_SIGNAL_NAMES.join('|') + ')\\b', 'g'),
    (name) => ' '.repeat(name.length));
}
function conditionHasSignal(condition) {
  return ADMIN_SIGNAL.test(condition) ||
    OWNER_SIGNAL.test(condition) ||
    INTERNAL_SIGNAL.test(condition) ||
    AUTH_SIGNAL.test(condition) ||
    new RegExp('\\b(?:' + BOOLEAN_SIGNATURE_NAMES.join('|') +
      ')\\b').test(condition) ||
    new RegExp('\\b(?:' + ALL_GATE_NAMES.join('|') + ')\\b')
      .test(condition);
}
function bodyBlocks(body, isBlock) {
  // Nested conditional branches may never run: blank them so
  // only unconditional top-level statements can block.
  let top = stripConditionalBodies(body);
  if (isBlock) {
    const chars = [...top];
    let depth = 0;
    for (let i = 0; i < top.length; i += 1) {
      if (top[i] === '{') { depth += 1; chars[i] = ' '; } else if (top[i] === '}') {
        depth = Math.max(0, depth - 1);
        chars[i] = ' ';
      } else if (depth > 0 && top[i] !== '\n') chars[i] = ' ';
    }
    top = chars.join('');
  }
  // A sent response (res.sendStatus/json/send) or next(err)
  // without return/throw does not stop fallthrough: the
  // handler keeps running into the mutation after the check
  // (if (!isAdmin(req)) res.sendStatus(403); doPay() pays).
  // Only return/throw/abort/exit hard-block the path.
  return /\b(?:return|throw)\b/.test(top) ||
    /\bctx\s*(?:\?\.)?\s*\.\s*throw\s*\(/.test(top) ||
    /\babort\s*\(/.test(top) ||
    /\bprocess\s*\.\s*exit\s*\(/.test(top);
}
function jsBranchBody(chunk, start) {
  let k = start;
  while (k < chunk.length && /\s/.test(chunk[k])) k += 1;
  if (chunk[k] === '{') {
    const end = matchingClose(chunk, k, '{', '}');
    return { body: chunk.slice(k + 1, end), isBlock: true,
      after: end + 1 };
  }
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let j = k;
  for (; j < chunk.length; j += 1) {
    const char = chunk[j];
    if (char === '(') paren += 1;
    else if (char === ')') { if (!paren) break; paren -= 1; } else if (char === '[') bracket += 1;
    else if (char === ']') bracket -= 1;
    else if (char === '{') brace += 1;
    else if (char === '}') { if (!brace) break; brace -= 1; } else if (char === ';' && !paren && !bracket && !brace) {
      j += 1;
      break;
    } else if (char === '\n' && !paren && !bracket && !brace &&
        /^\s*(?:else\b|\)|}|$)/.test(chunk.slice(j + 1))) break;
  }
  return { body: chunk.slice(k, j), isBlock: false, after: j };
}
function stripIgnoredPredicates(chunk, isPython) {
  if (isPython) {
    const lines = chunk.split('\n');
    const indentOf = (line) =>
      /^[ \t]*/.exec(line)[0].replace(/\t/g, '    ').length;
    const branchBody = (from, indent) => {
      const body = [];
      for (let i = from; i < lines.length; i += 1) {
        if (!lines[i].trim()) continue;
        if (indentOf(lines[i]) <= indent) break;
        body.push(lines[i]);
      }
      return body;
    };
    const pyBlocks = (body) => {
      if (!body.length) return false;
      const topIndent = Math.min(...body.map(indentOf));
      return body.filter((line) => indentOf(line) === topIndent)
        .some((line) => /^\s*(?:return|raise)\b/.test(line) ||
          /\babort\s*\(/.test(line));
    };
    lines.forEach((line, index) => {
      const match = /^([ \t]*)(?:if|elif)\s+(.+):\s*$/.exec(line);
      if (!match || !conditionHasSignal(match[2])) return;
      const indent = indentOf(line);
      const condition = match[2].trim();
      const negated = /^not\b/.test(condition) ||
        /!=/.test(condition) || /\bis\s+False\b/.test(condition) ||
        /==\s*False\b/.test(condition);
      let elseBody = null;
      for (let i = index + 1; i < lines.length; i += 1) {
        if (!lines[i].trim()) continue;
        if (indentOf(lines[i]) === indent &&
            /^\s*else\s*:\s*$/.test(lines[i])) {
          elseBody = branchBody(i + 1, indent);
        }
        if (indentOf(lines[i]) <= indent) break;
      }
      const keeps = negated
        ? pyBlocks(branchBody(index + 1, indent))
        : elseBody !== null && pyBlocks(elseBody);
      if (!keeps) lines[index] = blankSignalNames(line);
    });
    return lines.join('\n');
  }
  const chars = [...chunk];
  const pattern = /\b(?:if|else\s+if)\s*\(/g;
  let match;
  while ((match = pattern.exec(chunk)) !== null) {
    const condOpen = match.index + match[0].length - 1;
    const condClose = matchingClose(chunk, condOpen, '(', ')');
    const condition = chunk.slice(condOpen + 1, condClose);
    if (!conditionHasSignal(condition)) continue;
    const branch = jsBranchBody(chunk, condClose + 1);
    let elseBody = null;
    const rest = chunk.slice(branch.after);
    const elseMatch = /^\s*else\b(?!\s+if\b)/.exec(rest);
    if (elseMatch) {
      elseBody = jsBranchBody(chunk,
        branch.after + elseMatch[0].length);
    }
    const trimmed = condition.trim();
    const negated = trimmed.startsWith('!') ||
      /!==?/.test(condition) ||
      /(?:===?\s*(?:false|null|undefined)\b|\.\s*to(?:Be|Equal)\s*\(\s*false\s*\))/.test(condition);
    const keeps = negated
      ? bodyBlocks(branch.body, branch.isBlock)
      : elseBody !== null &&
        bodyBlocks(elseBody.body, elseBody.isBlock);
    if (!keeps) {
      const blanked = blankSignalNames(condition);
      for (let i = 0; i < blanked.length; i += 1) {
        chars[condOpen + 1 + i] = blanked[i];
      }
    }
  }
  return chars.join('');
}


// Ignored gate/predicate results never authenticate: a result
// assigned and never checked, a loop/switch that breaks past
// the check, a try/catch that swallows the gate's throw, an
// optional call that may not exist, a || fallback that runs
// the mutation when the gate is falsy, a log-only &&/ternary,
// and a gate that runs only after the mutation. Checked and
// blocking forms (if (!ok) return 403, ok ? pay : 403,
// try/catch that rethrows or returns, gate before mutation)
// still classify.
const BOOLEAN_GATE_NAMES = new Set(['isAdmin', 'isSuperAdmin',
  'isOwner', 'isAuthenticated', 'verifySignature',
  'verifyWebhook', 'validateSignature', 'timingSafeEqual',
  'hasRole', 'hasScope', 'checkScope', 'checkAdmin',
  'checkOwnership']);
function branchMutatesOrBlocks(text) {
  return /\b(?:throw|return)\b/.test(text) ||
    /\bnext\s*\(\s*[^)\s]/.test(text) ||
    /\b(?:abort|exit)\s*\(/.test(text) ||
    inlineFnMutates(text, null);
}
function branchBlocksHard(text) {
  // Throw/abort/exit actually stop the fallthrough mutation;
  // a sent response or next(err) alone does not.
  return /\bthrow\b/.test(text) ||
    /\bprocess\s*\.\s*exit\s*\(/.test(text) ||
    /\babort\s*\(/.test(text);
}
function conditionNegated(condition) {
  const trimmed = condition.trim();
  return trimmed.startsWith('!') || /!==?/.test(condition) ||
    /(?:===?\s*(?:false|null|undefined)\b|\.\s*to(?:Be|Equal)\s*\(\s*false\s*\))/.test(condition) ||
    /\bnot\b/.test(condition);
}
function stripLoopSwitchIgnored(chunk) {
  const chars = [...chunk];
  const blankRange = (from, to) => {
    const blanked = blankSignalNames(chunk.slice(from, to));
    for (let i = 0; i < blanked.length; i += 1) {
      chars[from + i] = blanked[i];
    }
  };
  let match;
  const loopPattern = /\b(?:while|for)\s*\(/g;
  while ((match = loopPattern.exec(chunk)) !== null) {
    const condOpen = match.index + match[0].length - 1;
    const condClose = matchingClose(chunk, condOpen, '(', ')');
    const condition = chunk.slice(condOpen + 1, condClose);
    if (!conditionHasSignal(condition)) continue;
    const branch = jsBranchBody(chunk, condClose + 1);
    const keeps = conditionNegated(condition) &&
      bodyBlocks(branch.body, branch.isBlock);
    if (!keeps) blankRange(condOpen + 1, condClose);
  }
  const switchPattern = /\bswitch\s*\(/g;
  while ((match = switchPattern.exec(chunk)) !== null) {
    const condOpen = match.index + match[0].length - 1;
    const condClose = matchingClose(chunk, condOpen, '(', ')');
    let bodyOpen = condClose + 1;
    while (bodyOpen < chunk.length && /\s/.test(chunk[bodyOpen])) {
      bodyOpen += 1;
    }
    if (chunk[bodyOpen] !== '{') continue;
    const bodyClose = matchingClose(chunk, bodyOpen, '{', '}');
    const condition = chunk.slice(condOpen + 1, condClose);
    const body = chunk.slice(bodyOpen + 1, bodyClose);
    const caseLabels = [...body.matchAll(/\bcase\b[^:]*:/g)];
    const signalInCase = caseLabels.some((label) =>
      conditionHasSignal(label[0]));
    if (!conditionHasSignal(condition) && !signalInCase) continue;
    if (bodyBlocks(body, true)) continue;
    blankRange(condOpen + 1, condClose);
    for (const label of caseLabels) {
      blankRange(bodyOpen + 1 + label.index,
        bodyOpen + 1 + label.index + label[0].length);
    }
  }
  return chars.join('');
}
// A recognisable state-changing call (doPay, db.delete,
// grantAccess), excluding response sends and logging: a
// mutation in a catch/finally/error handler runs exactly
// when the gate failed, however hard it throws afterwards.
function realMutation(text) {
  const calls = [...String(text).matchAll(
    /([A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\(/g)];
  return calls.some((call) => {
    const segments = call[1].replace(/\s+/g, '')
      .replace(/\?\./g, '.').split('.');
    const last = segments[segments.length - 1];
    if (RESPONSE_CALLS.has(last) ||
        ['console', 'logger', 'log', 'next'].includes(segments[0])) {
      return false;
    }
    if (segments.some((segment) =>
        ALL_GATE_NAMES.includes(segment))) return false;
    return callMutates(segments);
  });
}
function stripSwallowedTryCatch(chunk) {
  const chars = [...chunk];
  const pattern = /\btry\s*\{/g;
  let match;
  while ((match = pattern.exec(chunk)) !== null) {
    const bodyOpen = match.index + match[0].length - 1;
    const bodyClose = matchingClose(chunk, bodyOpen, '{', '}');
    const rest = chunk.slice(bodyClose + 1);
    const catchMatch = /^\s*catch\s*(?:\([^)]*\))?\s*\{/.exec(rest);
    let catchBody = null;
    let afterCatch = bodyClose + 1;
    if (catchMatch) {
      const catchOpen = bodyClose + 1 + catchMatch[0].length - 1;
      const catchClose = matchingClose(chunk, catchOpen, '{', '}');
      catchBody = chunk.slice(catchOpen + 1, catchClose);
      afterCatch = catchClose + 1;
    }
    // try { requireAdmin(req); } finally { doPay(); } pays on
    // the rejection path too; a mutation in finally (or in
    // catch, even followed by throw) un-gates the try body.
    const finallyMatch = /^\s*finally\s*\{/
      .exec(chunk.slice(afterCatch));
    let finallyMutates = false;
    if (finallyMatch) {
      const finallyOpen = afterCatch + finallyMatch[0].length - 1;
      const finallyClose = matchingClose(chunk, finallyOpen,
        '{', '}');
      const finallyBody = chunk.slice(
        finallyOpen + 1, finallyClose);
      finallyMutates = realMutation(finallyBody) ||
        bodyBlocks(finallyBody, true);
    }
    if (!catchMatch && !finallyMutates) continue;
    if (catchBody !== null && !finallyMutates &&
        !realMutation(catchBody) &&
        bodyBlocks(catchBody, true)) continue;
    const blanked = blankGateSignal(
      chunk.slice(bodyOpen + 1, bodyClose));
    for (let i = 0; i < blanked.length; i += 1) {
      chars[bodyOpen + 1 + i] = blanked[i];
    }
  }
  return chars.join('');
}
function assignedResultChecked(rest, name, inverted) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const use = new RegExp('(?<![\\w$])' + escaped + '(?![\\w$])');
  if (!use.test(rest)) return false;
  // A check that runs only after a mutation checked too late:
  // const ok = isAdmin(req); doPay(); if (!ok) return 403;
  const mutatedBefore = (offset) => {
    const before = rest.slice(0, offset);
    const calls = [...before.matchAll(
      /([A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\(/g)];
    return calls.some((call) => {
      const segments = call[1].replace(/\s+/g, '')
        .replace(/\?\./g, '.').split('.');
      return !segments.some((segment) =>
        ALL_GATE_NAMES.includes(segment)) &&
        callMutates(segments);
    });
  };
  // Reassignment before the check replaces the gate result:
  // let ok = isAdmin(req); ok = true; if (!ok) return 403;
  // (or ok = checkOther(req)) checks the new value, not the
  // gate. Destructured reassignment and ++/-- count too.
  const invalidatedBefore = (offset) => {
    const before = rest.slice(0, offset);
    const plain = new RegExp(
      '(?<![\\w$.])' + escaped +
      '\\s*(?:\\+\\+|--|(?:\\|\\||&&|\\?\\?|[+\\-*/%&|^])?=(?![=>]))');
    if (plain.test(before)) return true;
    if (/^[A-Za-z_$][\w$]*$/.test(name)) {
      const destructured = new RegExp(
        '[{\\[][^}\\]\\]]*(?<![\\w$])' + escaped +
        '(?![\\w$])[^}\\]\\]]*[}\\]\\]]\\s*=(?![=>])');
      if (destructured.test(before)) return true;
    }
    return false;
  };
  const usableBefore = (offset) =>
    !mutatedBefore(offset) && !invalidatedBefore(offset);
  // return/throw/assert of the result is a check, with the
  // polarity the assignment gave it: const bad = !isAdmin(req);
  // assert(bad) asserts non-admin. console.assert never
  // throws and is not a check at all.
  const directPattern = new RegExp(
    '\\b(return|throw|assert|expect)\\b([^;]*)' +
    '(?<![\\w$])' + escaped + '(?![\\w$])', 'g');
  let directUse;
  while ((directUse = directPattern.exec(rest)) !== null) {
    const before = rest.slice(
      Math.max(0, directUse.index - 12), directUse.index);
    if (/console\s*\.\s*$/.test(before)) continue;
    const negatedUse = /!(?!=)/.test(directUse[2]) ||
      /(?:===?\s*(?:false|null|undefined)\b|\.\s*to(?:Be|Equal)\s*\(\s*false\s*\))/
        .test(rest.slice(directUse.index,
          directUse.index + directUse[0].length + 16));
    if (Boolean(inverted) !== negatedUse &&
        directUse[1] !== 'return') continue;
    if (usableBefore(directUse.index)) return true;
  }
  let match;
  const ifPattern = /\b(?:if|else\s+if)\s*\(/g;
  while ((match = ifPattern.exec(rest)) !== null) {
    const condOpen = match.index + match[0].length - 1;
    const condClose = matchingClose(rest, condOpen, '(', ')');
    const condition = rest.slice(condOpen + 1, condClose);
    if (!use.test(condition)) continue;
    const branch = jsBranchBody(rest, condClose + 1);
    let elseBody = null;
    const elseMatch = /^\s*else\b(?!\s+if\b)/
      .exec(rest.slice(branch.after));
    if (elseMatch) {
      elseBody = jsBranchBody(rest,
        branch.after + elseMatch[0].length);
    }
    // An inverted assignment (const ok = !isAdmin(req) /
    // isAdmin(req) === false) flips the condition polarity:
    // if (!ok) return 403 then blocks admins, not attackers.
    const keeps = (conditionNegated(condition) !==
        Boolean(inverted))
      ? bodyBlocks(branch.body, branch.isBlock)
      : elseBody !== null &&
        bodyBlocks(elseBody.body, elseBody.isBlock);
    if (keeps && usableBefore(match.index)) return true;
  }
  // Ternary / && / || uses judged like direct gate expressions.
  const exprPattern = new RegExp(
    '(!\\s*)?(?<![\\w$])' + escaped +
    '(?![\\w$])\\s*(?:(===?|!==?)\\s*(true|false)\\s*)?' +
    '(\\?\\s*(?![?.])|&&|\\|\\|)', 'g');
  while ((match = exprPattern.exec(rest)) !== null) {
    let negated = Boolean(match[1]) !== Boolean(inverted);
    if (match[2] &&
        ((match[2].startsWith('!') && match[3] === 'true') ||
         (!match[2].startsWith('!') && match[3] === 'false'))) {
      negated = !negated;
    }
    const operator = match[4].trim();
    const rhsStart = match.index + match[0].length;
    const rhsEnd = expressionEnd(rest, rhsStart);
    const rhs = rest.slice(rhsStart, rhsEnd);
    if (operator === '&&') {
      if (negated ? branchBlocksHard(rhs)
        : branchMutatesOrBlocks(rhs)) {
        return usableBefore(match.index);
      }
    } else if (operator === '||') {
      if (branchBlocksHard(rhs)) {
        return usableBefore(match.index);
      }
    } else {
      let depth = 0;
      let colon = -1;
      for (let i = 0; i < rhs.length; i += 1) {
        if ('([{'.includes(rhs[i])) depth += 1;
        else if (')]}'.includes(rhs[i])) depth -= 1;
        else if (rhs[i] === ':' && depth === 0) { colon = i; break; }
      }
      if (colon === -1) continue;
      const a = rhs.slice(0, colon);
      const b = rhs.slice(colon + 1);
      const keeps = negated
        ? bodyBlocks(a, false) ||
          (branchMutatesOrBlocks(b) && !realMutation(a))
        : (branchMutatesOrBlocks(a) && !realMutation(b)) ||
          bodyBlocks(b, false);
      if (keeps) return usableBefore(match.index);
    }
  }
  return false;
}
function stripAssignedIgnored(chunk, isPython) {
  if (isPython) {
    const lines = chunk.split('\n');
    const indentOf = (line) =>
      /^[ \t]*/.exec(line)[0].replace(/\t/g, '    ').length;
    lines.forEach((line, index) => {
      const match = new RegExp(
        '^(\\s*)([A-Za-z_]\\w*)\\s*=\\s*(?:await\\s+)?(?:[\\w.]+\\.)?(' +
        [...BOOLEAN_GATE_NAMES].join('|') + ')\\s*\\(').exec(line);
      if (!match) return;
      const name = match[2];
      let checked = false;
      for (let i = index + 1; i < lines.length && !checked; i += 1) {
        const ifMatch = /^([ \t]*)(?:if|elif)\s+(.+):\s*$/
          .exec(lines[i]);
        if (!ifMatch ||
            !new RegExp('(?<![\\w$])' + name + '(?![\\w$])')
              .test(ifMatch[2])) continue;
        const indent = indentOf(lines[i]);
        const body = [];
        let elseBody = null;
        for (let j = i + 1; j < lines.length; j += 1) {
          if (!lines[j].trim()) continue;
          if (indentOf(lines[j]) === indent &&
              /^\s*else\s*:\s*$/.test(lines[j])) {
            elseBody = [];
            continue;
          }
          if (indentOf(lines[j]) <= indent) break;
          (elseBody || body).push(lines[j]);
        }
        const blocks = (candidate) => candidate &&
          candidate.length &&
          candidate.some((entry) =>
            /^\s*(?:return|raise)\b/.test(entry) ||
            /\babort\s*\(/.test(entry));
        checked = conditionNegated(ifMatch[2])
          ? blocks(body) : blocks(elseBody);
      }
      if (!checked) lines[index] = blankSignalNames(line);
    });
    return lines.join('\n');
  }
  const chars = [...chunk];
  // Every assignment shape that can park a predicate result
  // unchecked: plain (const ok =), destructured
  // (const {ok} = / const [ok] = / ({ok} =) / [ok] =),
  // member/index (req.ok = / a[0] =), and object/array
  // literals (const o = {ok: ...} / const a = [...]).
  // A checked binding (if (!ok) return 403, if (!req.ok)
  // return 403, if (!o.ok) ...) still counts; an inverted
  // binding (const ok = !isAdmin(req), === false) flips
  // the polarity the check must have. Throwing gates are
  // not in BOOLEAN_GATE_NAMES and still count bare.
  const gatePattern = new RegExp(
    '\\b(' + [...BOOLEAN_GATE_NAMES].join('|') + ')\\b', 'g');
  let match;
  while ((match = gatePattern.exec(chunk)) !== null) {
    const gateAt = match.index;
    const call = gateCallAt(chunk, gateAt + match[1].length);
    if (!call) continue;
    const stmtStart = Math.max(
      chunk.lastIndexOf(';', gateAt),
      chunk.lastIndexOf('\n', gateAt));
    const segment = chunk.slice(stmtStart + 1, gateAt);
    const after = chunk.slice(call.closeIndex + 1);
    let inverted = false;
    const tailNegations = /(?:!\s*)+$/.exec(
      segment.replace(/(?:await|void)\s*$/, ''));
    if (tailNegations &&
        (tailNegations[0].match(/!/g) || []).length % 2 === 1) {
      inverted = !inverted;
    }
    if (/(?:===?|!==?)\s*(?:false|true)\s*(?:!\s*)?$/.test(segment) &&
        /(?:===?\s*false|!==?\s*true)\s*(?:!\s*)?$/.test(segment)) {
      inverted = !inverted;
    }
    const comparison = /^\s*(===?|!==?)\s*(true|false)\b/
      .exec(after);
    if (comparison &&
        ((comparison[1].startsWith('!') &&
          comparison[2] === 'true') ||
         (!comparison[1].startsWith('!') &&
          comparison[2] === 'false'))) {
      inverted = !inverted;
    }
    const bound = [];
    let assigned = false;
    const destructure = new RegExp(
      '(?:\\b(?:const|let|var)\\s+|[(,;{]\\s*|^\\s*)' +
      '([{\\[])([^}\\]]*)[}\\]]\\s*=(?![=>])' +
      '\\s*(?:await\\s+)?(?:!\\s*)*(?:\\(\\s*)?' +
      '(?:[{\\[]\\s*(?:[A-Za-z_$][\\w$]*\\s*:\\s*)?)?' +
      '(?:[A-Za-z_$][\\w$]*\\s*(?:\\?\\.)?\\s*\\.\\s*)?$')
      .exec(segment);
    if (destructure) {
      assigned = true;
      const inner = destructure[2];
      if (destructure[1] === '{') {
        for (const part of inner.split(',')) {
          const renamed = /:\s*([A-Za-z_$][\w$]*)\s*(?:=[^,]*)?$/
            .exec(part.trim());
          const plain = /^([A-Za-z_$][\w$]*)\s*(?:=[^,]*)?$/
            .exec(part.trim());
          const nested = /\{\s*([A-Za-z_$][\w$]*)\s*\}/
            .exec(part);
          const name = (renamed && renamed[1]) ||
            (plain && plain[1]) || (nested && nested[1]);
          if (name) bound.push(name);
        }
      } else {
        for (const part of inner.split(',')) {
          const plain = /^\s*(?:\.\.\.)?([A-Za-z_$][\w$]*)\s*(?:=[^,]*)?$/
            .exec(part);
          if (plain) bound.push(plain[1]);
        }
      }
    }
    if (!assigned) {
      const literal = new RegExp(
        '\\b(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=' +
        '(?![=>])\\s*(?:await\\s+)?([{\\[])([^}\\]]*)$')
        .exec(segment);
      if (literal) {
        assigned = true;
        if (literal[2] === '{') {
          const key = /([A-Za-z_$][\w$]*)\s*:\s*(?:await\s+)?(?:!\s*)*(?:[A-Za-z_$][\w$]*\s*(?:\?\.)?\s*\.\s*)?$/
            .exec(literal[3]);
          bound.push(key ? literal[1] + '.' + key[1]
            : literal[1]);
        } else {
          const index = (literal[3].match(/,/g) || []).length;
          bound.push(literal[1] + '[' + index + ']');
        }
      }
    }
    if (!assigned) {
      const member = new RegExp(
        '([A-Za-z_$][\\w$]*(?:\\s*(?:\\?\\.)?\\s*\\.\\s*' +
        '[A-Za-z_$][\\w$]*|\\s*\\[\\s*\\d+\\s*\\])+)\\s*=' +
        '(?![=>])\\s*(?:!\\s*)?(?:await\\s+)?(?:!\\s*)*(?:\\(\\s*)?' +
        '(?:[A-Za-z_$][\\w$]*\\s*(?:\\?\\.)?\\s*\\.\\s*)?$')
        .exec(segment);
      const plain = new RegExp(
        '(?:\\b(?:const|let|var)\\s+|(?<![\\w$.]))' +
        '([A-Za-z_$][\\w$]*)\\s*=(?![=>])\\s*(?:!\\s*)?(?:await\\s+)?' +
        '(?:!\\s*)*(?:\\(\\s*)?' +
        '(?:[A-Za-z_$][\\w$]*\\s*(?:\\?\\.)?\\s*\\.\\s*)?$')
        .exec(segment);
      if (member) {
        assigned = true;
        bound.push(member[1].replace(/\s+/g, '')
          .replace(/\?\./g, '.'));
      } else if (plain) {
        assigned = true;
        bound.push(plain[1]);
      }
    }
    if (!assigned) continue;
    const rest = after;
    if (bound.some((name) =>
        assignedResultChecked(rest, name, inverted))) continue;
    for (let i = 0; i < match[1].length; i += 1) {
      chars[gateAt + i] = ' ';
    }
  }
  return chars.join('');
}
const MUTATION_CALL_TOKENS = new Set(['pay', 'create', 'update',
  'delete', 'remove', 'destroy', 'insert', 'upsert', 'edit',
  'modify', 'save', 'purge', 'export', 'transfer', 'charge',
  'refund', 'withdraw', 'send', 'submit', 'approve', 'reject',
  'cancel', 'revoke', 'grant', 'mint', 'void', 'archive',
  'restore', 'deploy', 'publish', 'execute', 'exec',
  'impersonate', 'escalate', 'claim', 'redeem', 'reset',
  'invoke', 'dispatch', 'trigger', 'payment', 'payout',
  'credit', 'debit', 'deposit', 'write', 'store', 'persist',
  'post', 'set', 'add', 'increment', 'decrement', 'upload',
  'import', 'sync', 'migrate', 'run']);
function callMutates(segments) {
  const last = segments[segments.length - 1];
  if (RESPONSE_CALLS.has(last) &&
      (segments.length === 1 ||
       ['res', 'response', 'reply'].includes(segments[0]))) {
    return true;
  }
  if (['req', 'res', 'request', 'response', 'ctx', 'context',
      'console', 'logger'].includes(segments[0])) return false;
  const tokens = segments.flatMap((segment) =>
    nameTokens(segment).map(singularToken));
  // A strong verb mutates even behind a safe prefix
  // (validateAndPay); a weak/noun token (payment, credit, set)
  // behind a read prefix (getPayment, checkCredit) does not.
  if (tokens.some((token) => HANDLER_VERB_TOKENS.has(token))) {
    return true;
  }
  return tokens.some((token) => MUTATION_CALL_TOKENS.has(token)) &&
    !tokens.some((token) => SAFE_CALL_TOKENS.has(token));
}
function stripGatesAfterMutation(chunk, isPython) {
  const gateNames = [...ALL_GATE_NAMES, ...BOOLEAN_SIGNATURE_NAMES];
  if (isPython) {
    const lines = chunk.split('\n');
    let seenMutation = false;
    return lines.map((line) => {
      // Route decorators (@app.post) register, they do not mutate.
      if (/^\s*@/.test(line)) return line;
      const calls = [...line.matchAll(
        /([A-Za-z_][\w]*(?:\s*\.\s*[A-Za-z_][\w]*)*)\s*\(/g)];
      const hasGate = new RegExp(
        '\\b(?:' + gateNames.join('|') + ')\\b').test(line);
      const out = seenMutation && hasGate
        ? blankSignalNames(line) : line;
      if (calls.some((call) => callMutates(
          call[1].replace(/\s+/g, '').split('.')))) {
        seenMutation = true;
      }
      return out;
    }).join('\n');
  }
  const ranges = jsFunctionRanges(chunk);
  if (!ranges.length) return chunk;
  const chars = [...chunk];
  const pattern = new RegExp(
    '\\b(?:' + gateNames.join('|') + ')\\b', 'g');
  let match;
  while ((match = pattern.exec(chunk)) !== null) {
    const containing = ranges.filter((range) =>
      range.bodyStart < match.index && match.index < range.bodyEnd);
    if (!containing.length) continue;
    const innermost = containing.sort((a, b) =>
      (a.bodyEnd - a.bodyStart) - (b.bodyEnd - b.bodyStart))[0];
    const before = chunk.slice(innermost.bodyStart, match.index);
    const callPattern =
      /([A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\(/g;
    let callMatch;
    let mutated = false;
    while ((callMatch = callPattern.exec(before)) !== null) {
      const at = innermost.bodyStart + callMatch.index;
      // Mutations inside a nested function defined before the
      // gate do not run before it on this path.
      const nested = ranges.some((range) => range !== innermost &&
        range.bodyStart < at && at < range.bodyEnd &&
        innermost.bodyStart < range.exprStart);
      if (nested) continue;
      const segments = callMatch[1].replace(/\s+/g, '')
        .replace(/\?\./g, '.').split('.');
      if (segments.some((segment) =>
          ALL_GATE_NAMES.includes(segment))) continue;
      if (callMutates(segments)) { mutated = true; break; }
    }
    if (mutated) {
      for (let i = 0; i < match[0].length; i += 1) {
        chars[match.index + i] = ' ';
      }
    }
  }
  return chars.join('');
}

// Argument order matters: app.post('/transfer', handler,
// requireAdmin) runs the handler first; a gate registered
// after a terminating handler never gates it. Known middleware
// (cors, validate*, upload.*, ...) before a gate is fine; an
// unknown function argument before a gate is treated as the
// handler (conservative: review-required, never assumed safe).
// One shared known-middleware base for both sites that judge
// "is this argument pure middleware" (gate-after-handler order
// below and mount-handler detection in scanFile), plus each
// site's own additions — the two sets used to diverge silently.
const KNOWN_MIDDLEWARE_BASE = new Set(['cors', 'helmet', 'morgan',
  'compression', 'cookieParser', 'session', 'json', 'urlencoded',
  'static', 'express', 'next']);
const KNOWN_MIDDLEWARE_NAMES = new Set([...KNOWN_MIDDLEWARE_BASE,
  'single', 'array', 'fields', 'any', 'none', 'multer',
  'rateLimit', 'limiter', 'bodyParser']);
const KNOWN_MOUNT_MIDDLEWARE_NAMES = new Set([
  ...KNOWN_MIDDLEWARE_BASE,
  // passport.initialize() idents, plus non-handler idents that
  // ride along in mount arguments.
  'passport', 'initialize', 'require', 'req', 'res', 'request',
  'response']);
// CamelCase/snake token matching, never substring: authorCreate
// is [author, create], not auth middleware; validateAndPay,
// sessionPay, cachePurge, auditExport, parseAndSave and
// uploadAvatar carry a mutation verb and are handlers even
// though a middleware-ish substring rides along. A verb token
// (suffixed or not) makes the argument a handler; known pure
// middleware (validateBody, csrfProtection, auditLogger,
// upload.single, session()) still counts before a gate.
function nameTokens(name) {
  return String(name)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean)
    .map((token) => token.toLowerCase());
}
const MIDDLEWARE_TOKENS = new Set(['middleware', 'guard',
  'validate', 'validator', 'validation', 'sanitize', 'sanitizer',
  'parse', 'parser', 'limit', 'limiter', 'logger', 'logging',
  'log', 'cors', 'helmet', 'session', 'cookie', 'cookies',
  'passport', 'csrf', 'cache', 'caching', 'compress',
  'compression', 'morgan', 'trace', 'tracing', 'metrics',
  'audit', 'auth', 'authentication', 'authorization',
  'authenticator', 'authorizer', 'protection', 'security',
  'headers', 'body', 'json', 'urlencoded', 'static', 'multer',
  'rate', 'throttle', 'timeout', 'request', 'context', 'tenant']);
const HANDLER_VERB_TOKENS = new Set(['pay', 'create', 'update',
  'delete', 'remove', 'destroy', 'insert', 'upsert', 'edit',
  'modify', 'save', 'purge', 'export', 'transfer', 'charge',
  'refund', 'withdraw', 'send', 'submit', 'approve', 'reject',
  'cancel', 'revoke', 'grant', 'mint', 'void', 'archive',
  'restore', 'deploy', 'publish', 'execute', 'exec',
  'impersonate', 'escalate', 'claim', 'redeem', 'reset',
  'invoke', 'dispatch', 'trigger']);
const WEAK_ACTION_TOKENS = new Set(['upload', 'download',
  'import', 'sync', 'run', 'process', 'handle']);
const HANDLER_MARKER_TOKENS = new Set(['handler', 'controller',
  'action', 'endpoint']);
function singularToken(token) {
  return token.endsWith('s') ? token.slice(0, -1) : token;
}
function isMiddlewareName(name) {
  if (KNOWN_MIDDLEWARE_NAMES.has(name)) return true;
  const tokens = nameTokens(name).map(singularToken);
  if (tokens.some((token) => HANDLER_MARKER_TOKENS.has(token))) {
    return false;
  }
  if (tokens.some((token) => HANDLER_VERB_TOKENS.has(token))) {
    return false;
  }
  const hasMiddlewareToken = tokens.some((token) =>
    MIDDLEWARE_TOKENS.has(token));
  if (tokens.some((token) => WEAK_ACTION_TOKENS.has(token)) &&
      !tokens.includes('middleware') && !tokens.includes('guard')) {
    return false;
  }
  return hasMiddlewareToken;
}
function splitTopLevelArgs(text, start, end) {
  const args = [];
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let argStart = start;
  for (let i = start; i < end; i += 1) {
    const char = text[i];
    if (char === '(') paren += 1;
    else if (char === ')') paren -= 1;
    else if (char === '[') bracket += 1;
    else if (char === ']') bracket -= 1;
    else if (char === '{') brace += 1;
    else if (char === '}') brace -= 1;
    else if (char === ',' && !paren && !bracket && !brace) {
      args.push({ start: argStart, end: i });
      argStart = i + 1;
    }
  }
  args.push({ start: argStart, end });
  return args.filter((arg) => text.slice(arg.start, arg.end).trim());
}
function flattenArgs(text, args) {
  const flat = [];
  for (const arg of args) {
    const trimmed = text.slice(arg.start, arg.end).trim();
    const lead = text.slice(arg.start, arg.end).indexOf(trimmed);
    // Array and spread-of-array arguments flatten in order:
    // ...[payHandler, requireAdmin] and [...[payHandler],
    // requireAdmin] run the handler before the gate exactly
    // like the unspread argument list.
    const spreadArray = trimmed.startsWith('...[')
      ? lead + 3 : trimmed.startsWith('[') ? lead : -1;
    if (spreadArray !== -1 &&
        matchingClose(text, arg.start + spreadArray, '[', ']') ===
          arg.start + lead + trimmed.length - 1) {
      flat.push(...flattenArgs(text, splitTopLevelArgs(text,
        arg.start + spreadArray + 1,
        arg.start + lead + trimmed.length - 1)));
    } else {
      flat.push(arg);
    }
  }
  return flat;
}
// An inline next-calling function is middleware only when its
// calls are recognisably pure/read-only (validate, parse, log,
// get/load/find, gate names, next itself). A mutating or
// unknown call — doPay(); next(); — makes it the handler, and
// a gate after it never gated that mutation. Response-sending
// calls (res.json/send/end) are terminating handler behaviour.
const SAFE_CALL_TOKENS = new Set(['validate', 'validator',
  'parse', 'parser', 'sanitize', 'check', 'verify', 'log',
  'logger', 'trace', 'metrics', 'audit', 'is', 'has', 'can',
  'get', 'load', 'fetch', 'find', 'read', 'list', 'lookup',
  'resolve', 'now', 'random', 'uuid', 'generate', 'stringify',
  'session', 'cookie', 'csrf', 'cors', 'helmet', 'cache']);
const RESPONSE_CALLS = new Set(['json', 'send', 'end',
  'sendStatus', 'redirect', 'render', 'download']);
function inlineFnMutates(text, nextName) {
  const callPattern =
    /([A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\(/g;
  let match;
  while ((match = callPattern.exec(text)) !== null) {
    const before = text.slice(Math.max(0, match.index - 12),
      match.index);
    if (/\bnew\s*$/.test(before) ||
        /\bfunction\s*\*?\s*$/.test(before)) continue;
    const segments = match[1].replace(/\s+/g, '')
      .replace(/\?\./g, '.').split('.');
    const last = segments[segments.length - 1];
    if (['if', 'for', 'while', 'switch', 'catch', 'return',
      'function', 'typeof', 'await', 'async'].includes(last)) {
      continue;
    }
    // Arrow parameter list, not a call: (req, res, next) => ...
    const openAt = match.index + match[0].length - 1;
    const closeAt = matchingClose(text, openAt, '(', ')');
    if (/^\s*=>/.test(text.slice(closeAt + 1))) continue;
    if (nextName && segments.length === 1 && last === nextName) {
      continue;
    }
    if (RESPONSE_CALLS.has(last) &&
        (segments.length === 1 ||
         ['res', 'response', 'reply'].includes(segments[0]))) {
      return true;
    }
    if (segments.some((segment) =>
        ALL_GATE_NAMES.includes(segment))) continue;
    if (['console', 'logger', 'log'].includes(segments[0])) continue;
    if (['req', 'request', 'ctx', 'context'].includes(segments[0])) {
      continue;
    }
    if (segments[0] === 'res' || segments[0] === 'response') {
      continue;
    }
    const tokens = segments.flatMap((segment) =>
      nameTokens(segment).map(singularToken));
    if (tokens.some((token) => SAFE_CALL_TOKENS.has(token)) &&
        !tokens.some((token) => HANDLER_VERB_TOKENS.has(token))) {
      continue;
    }
    return true;
  }
  return false;
}
function argHasGateSignal(argText) {
  return ADMIN_SIGNAL.test(argText) || OWNER_SIGNAL.test(argText) ||
    INTERNAL_SIGNAL.test(argText) || AUTH_SIGNAL.test(argText) ||
    SIGNATURE_SIGNAL.test(argText) ||
    new RegExp('\\b(?:' + ALL_GATE_NAMES.join('|') + ')\\b')
      .test(argText);
}
function blankGateSignal(text) {
  return blankSignalNames(text).replace(
    new RegExp('\\b(?:constructEvent|verifySignature|verifyWebhook|' +
      'validateSignature|timingSafeEqual|verifySignatureOrThrow|' +
      'verifyWebhookOrThrow|verifyOrThrow|assertValidSignature|' +
      'requireValidSignature|createHmac)\\b', 'g'),
    (name) => ' '.repeat(name.length));
}
function stripLateGatesInArgs(text, argsStart, argsEnd) {
  const chars = [...text];
  const args = flattenArgs(text,
    splitTopLevelArgs(text, argsStart, argsEnd));
  let seenHandler = false;
  const blankArg = (arg) => {
    const argText = text.slice(arg.start, arg.end);
    if (!argHasGateSignal(argText)) return;
    const blanked = blankGateSignal(argText);
    for (let i = 0; i < blanked.length; i += 1) {
      chars[arg.start + i] = blanked[i];
    }
  };
  for (const arg of args) {
    const argText = text.slice(arg.start, arg.end);
    const trimmed = argText.trim();
    if (/^(['"`])/.test(trimmed) ||
        /^(?:\d|true\b|false\b|null\b|undefined\b)/.test(trimmed)) {
      continue;
    }
    if (trimmed.startsWith('{')) {
      if (seenHandler) blankArg(arg);
      continue;
    }
    const inlineFn = /^(?:async\s+)?function\b/.test(trimmed) ||
      /^(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/
        .test(trimmed);
    if (inlineFn) {
      const params = /^(?:async\s+)?function\s*(?:[A-Za-z_$][\w$]*)?\s*\(([^)]*)\)/
        .exec(trimmed) ||
        /^(?:async\s*)?\(([^)]*)\)\s*=>/.exec(trimmed);
      const names = params
        ? params[1].split(',').map((name) => name.trim()
          .split(/[\s=:]/)[0]).filter(Boolean) : [];
      const nextName = names[2];
      const callsNext = nextName && new RegExp(
        '(?<![\\w$.])' + nextName + '\\s*\\(').test(trimmed);
      if (seenHandler) blankArg(arg);
      // Mutating first and calling next() afterwards does not
      // make a handler into middleware.
      if (!callsNext || inlineFnMutates(trimmed, nextName)) {
        seenHandler = true;
      }
      continue;
    }
    if (argHasGateSignal(argText) || PUBLIC_SIGNAL.test(argText)) {
      if (seenHandler) blankArg(arg);
      continue;
    }
    const callee = /^(?:\.\.\.)?([A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*)/
      .exec(trimmed);
    // A parenthesized/operator argument is not a handler: an
    // optional-auth factory whose name was blanked upstream
    // leaves "({ required: false })" behind, and treating it
    // as the handler would strip a real gate after it.
    if (!callee) continue;
    const segments = callee[1].replace(/\s+/g, '')
      .replace(/\?\./g, '.').split('.');
    const segmentBad = segments.some((segment) =>
      nameTokens(segment).map(singularToken).some((token) =>
        HANDLER_MARKER_TOKENS.has(token) ||
        HANDLER_VERB_TOKENS.has(token)));
    if (!segmentBad &&
        segments.some((segment) => isMiddlewareName(segment))) {
      continue;
    }
    seenHandler = true;
  }
  return chars.join('');
}
function stripGatesAfterHandler(chunk, isPython) {
  if (isPython) return chunk;
  const callPattern = new RegExp(
    '(?:\\.|@)\\s*(?:get|post|put|patch|delete|all|head|' +
    'options|use|tool|registerTool|addTool|route)\\s*\\(', 'i');
  const first = callPattern.exec(chunk);
  if (!first) return chunk;
  const firstBrace = chunk.indexOf('{');
  if (firstBrace !== -1 && first.index > firstBrace) return chunk;
  let out = chunk;
  let searchFrom = first.index;
  for (;;) {
    const match = callPattern.exec(out.slice(searchFrom));
    if (!match) break;
    const open = searchFrom + match.index + match[0].length - 1;
    const close = matchingClose(out, open, '(', ')');
    out = stripLateGatesInArgs(out, open + 1, close);
    const chain = /^\s*\.\s*(?:get|post|put|patch|delete|all|head|options|use)\s*\(/i
      .exec(out.slice(close + 1));
    if (!chain) break;
    searchFrom = close + 1;
  }
  return out;
}

// Gate names assigned a falsy value earlier in the file
// (const requireAuth = false; app.use(requireAuth)) are not
// gates wherever they are later referenced, until reassigned a
// non-falsy value. Conservative: an unrelated object property of
// the same name also negates — review-required, never safe.
//
// The same laundering with a function body: a gate name defined
// or reassigned in-file to a no-op — empty body, unconditional
// next(), or a bare constant/value return, with no rejection
// path (no conditional, throw, response send, or next(err)) —
// is not a gate either, however reassuring the name. An
// imported gate, a wrapper that calls a real check, and a gate
// whose conditional branch rejects all stay gates: their bodies
// contain calls/conditionals this check does not call inert.
const BOOLEAN_GATE_NAME_SET = new Set(['isAdmin', 'isSuperAdmin',
  'isOwner', 'isAuthenticated', 'checkAdmin', 'checkOwnership']);
function gateParamNames(paramsText) {
  return paramsText.split(',')
    .map((part) => (/^\s*(?:\.\.\.)?([A-Za-z_$][\w$]*)/.exec(part) ||
      [])[1])
    .filter(Boolean);
}
function inertGateStatement(statement, name, params) {
  const text = statement.trim();
  if (!text) return true;
  // Logging only: console.log('auth ok'); next(); checks nothing.
  if (/^(?:console|logger|log)\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*\s*\(/.test(text) &&
      text.endsWith(')')) return true;
  const returned = /^return\b\s*([\s\S]*)$/.exec(text);
  const expr = (returned ? returned[1] : text).trim()
    .replace(/^await\s+/, '').replace(/^\(([\s\S]*)\)$/, '$1').trim();
  // Unconditional next() (the next-like parameter, or a bare
  // `next` identifier) with no error argument.
  const nextCall = /^([A-Za-z_$][\w$]*)\s*\(\s*\)$/.exec(expr);
  if (nextCall && (nextCall[1] === 'next' ||
      params.includes(nextCall[1]))) return true;
  if (/^(?:true|false|null|undefined|None|True|False|void\s+0|\d+(?:\.\d+)?)$/
      .test(expr)) return true;
  // A bare value return from middleware-shaped params is
  // ignored by the framework and rejects nobody — unless the
  // name is a boolean predicate, where return req.user?.isAdmin
  // is the check itself. A zero-param factory returning a real
  // gate (const requireAuth = () => realAuth) also stays.
  if (returned && params.length >= 1 &&
      !BOOLEAN_GATE_NAME_SET.has(name) &&
      !/[()?:]|&&|\|\||=>/.test(expr)) return true;
  // Assignment/declaration of a non-call value (req.user = {...})
  // beside next() sets context without checking anything.
  if (/^(?:(?:const|let|var)\s+)?[A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*\s*=(?![=>])[\s\S]*$/
        .test(text) &&
      !/[()]|=>|\?/.test(text.slice(text.indexOf('=') + 1))) {
    return true;
  }
  return false;
}
function gateBodyIsNoop(name, params, body) {
  // Any conditional/rejection machinery means the body may
  // reject: never call it a no-op on name shape alone.
  if (/\b(?:if|else|switch|case|while|for|try|catch|throw|yield)\b/
        .test(body) ||
      /&&|\|\||\?\?|(?:^|[^?])\?(?![?.])/.test(body) ||
      /\b(?:res|response|reply)\s*(?:\?\.)?\s*\.\s*(?:status|send|json|end|sendStatus|redirect|render|download)\b/
        .test(body) ||
      /\bnext\s*\(\s*[^)\s]/.test(body)) return false;
  const statements = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < body.length; i += 1) {
    if ('([{'.includes(body[i])) depth += 1;
    else if (')]}'.includes(body[i])) depth -= 1;
    else if (body[i] === ';' && depth === 0) {
      statements.push(body.slice(start, i));
      start = i + 1;
    }
  }
  statements.push(body.slice(start));
  return statements.every((statement) =>
    inertGateStatement(statement, name, params));
}
// Parse a function/arrow at `start` in masked text. Returns
// {params, body, expression} or null when the value there is
// not a function literal (import, identifier, call, ...).
function parseGateFunction(text, start, name) {
  let rest = text.slice(start);
  const asyncPrefix = /^\s*async\s+(?=[\w$(])/.exec(rest);
  if (asyncPrefix) rest = rest.slice(asyncPrefix[0].length);
  const fn = /^\s*function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\(/.exec(rest);
  let params;
  let afterParams;
  if (fn) {
    const open = fn[0].length - 1;
    const close = matchingClose(rest, open, '(', ')');
    params = gateParamNames(rest.slice(open + 1, close));
    afterParams = rest.slice(close + 1);
  } else {
    const parenArrow = /^\s*\(/.exec(rest);
    if (parenArrow) {
      const open = parenArrow[0].length - 1;
      const close = matchingClose(rest, open, '(', ')');
      const tail = rest.slice(close + 1);
      const arrow = /^\s*(?::[^=;{]{0,80})?=>/.exec(tail);
      if (!arrow) {
        // Parenthesized function literal: ((req,res,next)=>next()).
        return parseGateFunction(rest.slice(open + 1, close), 0, name);
      }
      params = gateParamNames(rest.slice(open + 1, close));
      afterParams = tail.slice(arrow[0].length);
    } else {
      const single = /^\s*([A-Za-z_$][\w$]*)\s*=>/.exec(rest);
      if (!single) return null;
      params = [single[1]];
      afterParams = rest.slice(single[0].length);
    }
  }
  const bodyText = afterParams.replace(/^\s*(?::[^=;{]{0,80})?(?=\{)/, '');
  const trimmed = bodyText.trimStart();
  if (trimmed.startsWith('{')) {
    const open = bodyText.length - trimmed.length;
    const close = matchingClose(bodyText, open, '{', '}');
    return { params, body: bodyText.slice(open + 1, close),
      expression: false };
  }
  if (fn) return null; // function declaration without a body
  const end = expressionEnd(bodyText, 0);
  return { params, body: bodyText.slice(0, end), expression: true };
}
function gateFunctionIsNoop(name, parsed) {
  if (!parsed) return false;
  if (!parsed.expression) {
    return gateBodyIsNoop(name, parsed.params, parsed.body);
  }
  const expr = parsed.body.trim();
  // Factory returning a no-op middleware launders the same way
  // when invoked: const requireAuth = () => (req,res,next)=>next();
  const nested = parseGateFunction(expr, 0, name);
  if (nested) return gateFunctionIsNoop(name, nested);
  if (/^\{\s*\}$/.test(expr)) return true;
  return inertGateStatement('return ' + expr, name, parsed.params);
}
// Binding state of every gate name in `text`, in source order:
// true = bound to a falsy/no-op value (not a gate), false =
// bound to anything else (import/real check: a gate again).
function gateBindingStateBefore(text) {
  const state = new Map();
  const events = [];
  const names = ALL_GATE_NAMES.join('|');
  let match;
  // Assignments/declarations (incl. TS-annotated) and object
  // properties: NAME = <value> / { NAME: <value> }.
  const assignment = new RegExp(
    '\\b(' + names + ')\\s*(?::[^=;{]{0,80})?=(?![=>])', 'g');
  while ((match = assignment.exec(text)) !== null) {
    const before = text.slice(Math.max(0, match.index - 2),
      match.index);
    if (/[=!<>+\-*/%&|^]$/.test(before.trimEnd()) &&
        !/\b(?:const|let|var)$/.test(before.trimEnd())) continue;
    const valueStart = match.index + match[0].length;
    const parsed = parseGateFunction(text, valueStart, match[1]);
    if (parsed) {
      events.push({ index: match.index, name: match[1],
        noop: gateFunctionIsNoop(match[1], parsed) });
      continue;
    }
    const value = text.slice(valueStart, valueStart + 40).trimStart();
    events.push({ index: match.index, name: match[1],
      noop: new RegExp('^' + NEGATED_VALUE + '(?![\\w$])')
        .test(value) });
  }
  const property = new RegExp('\\b(' + names + ')\\s*:(?!=)', 'g');
  while ((match = property.exec(text)) !== null) {
    // Object-literal property only: { requireAuth: false }.
    // A ternary/label/case colon binds nothing.
    const before = text.slice(0, match.index).trimEnd();
    if (!/[{,]$/.test(before)) continue;
    const valueStart = match.index + match[0].length;
    const parsed = parseGateFunction(text, valueStart, match[1]);
    if (parsed) {
      events.push({ index: match.index, name: match[1],
        noop: gateFunctionIsNoop(match[1], parsed) });
      continue;
    }
    const value = text.slice(valueStart, valueStart + 40).trimStart();
    events.push({ index: match.index, name: match[1],
      noop: new RegExp('^' + NEGATED_VALUE + '(?![\\w$])')
        .test(value) });
  }
  // Function declarations (hoisted; also collected whole-file
  // by hoistedNoopGateNames) and object/class method shorthand.
  const declaration = new RegExp(
    '\\b(?:async\\s+)?function\\s*\\*?\\s*(' + names + ')\\s*\\(', 'g');
  while ((match = declaration.exec(text)) !== null) {
    const parsed = parseGateFunction(text,
      match.index + match[0].indexOf('function'), match[1]);
    if (parsed) {
      events.push({ index: match.index, name: match[1],
        noop: gateFunctionIsNoop(match[1], parsed) });
    }
  }
  const method = new RegExp(
    '(?:^|[{\\n;,}]\\s*)(?:(?:public|private|protected|static|async|override)\\s+)*(' +
    names + ')\\s*\\(', 'gm');
  while ((match = method.exec(text)) !== null) {
    const nameAt = match.index + match[0].lastIndexOf(match[1]);
    const open = match.index + match[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    const tail = text.slice(close + 1);
    const brace = /^\s*(?::[^=;{]{0,80})?\{/.exec(tail);
    if (!brace) continue;
    const bodyOpen = close + 1 + brace[0].length - 1;
    const bodyClose = matchingClose(text, bodyOpen, '{', '}');
    events.push({ index: nameAt, name: match[1],
      noop: gateBodyIsNoop(match[1],
        gateParamNames(text.slice(open + 1, close)),
        text.slice(bodyOpen + 1, bodyClose)) });
  }
  // Python: def require_auth(...): pass / return True.
  const pyDef = new RegExp(
    '^[ \\t]*(?:async[ \\t]+)?def[ \\t]+(' + names +
    ')[ \\t]*\\(([^)]*)\\)[ \\t]*(?:->[^:]*)?:[ \\t]*([^\\n]*)', 'gm');
  while ((match = pyDef.exec(text)) !== null) {
    const indent = /^[ \\t]*/.exec(match[0])[0].length;
    const bodyLines = match[3].trim() ? [match[3]] : [];
    if (!bodyLines.length) {
      for (const line of text.slice(match.index + match[0].length)
          .split('\n').slice(1)) {
        if (!line.trim()) continue;
        if (/^[ \t]*/.exec(line)[0].length <= indent) break;
        bodyLines.push(line.trim());
      }
    }
    const noop = bodyLines.length > 0 && bodyLines.every((line) =>
      /^(?:pass|\.\.\.)$/.test(line) ||
      inertGateStatement(line, match[1],
        gateParamNames(match[2])));
    events.push({ index: match.index, name: match[1], noop });
  }
  events.sort((a, b) => a.index - b.index);
  for (const event of events) state.set(event.name, event.noop);
  return state;
}
function negatedGateNamesBefore(text) {
  const negated = new Set();
  for (const [name, noop] of gateBindingStateBefore(text)) {
    if (noop) negated.add(name);
  }
  return negated;
}
// A function declaration hoists over the whole file: a no-op
// `function requireAuth(...)` below the route still replaces
// the gate the route registered, unless an earlier binding
// (import/assignment) already claimed the name.
function hoistedNoopGateNames(text) {
  const state = new Map();
  const declaration = new RegExp(
    '\\b(?:async\\s+)?function\\s*\\*?\\s*(' +
    ALL_GATE_NAMES.join('|') + ')\\s*\\(', 'g');
  let match;
  while ((match = declaration.exec(text)) !== null) {
    const parsed = parseGateFunction(text,
      match.index + match[0].indexOf('function'), match[1]);
    if (parsed) {
      state.set(match[1], gateFunctionIsNoop(match[1], parsed));
    }
  }
  const noop = new Set();
  for (const [name, isNoop] of state) if (isNoop) noop.add(name);
  return noop;
}


function stripGateNames(chunk, names) {
  if (!names || !names.size) return chunk;
  return chunk.replace(
    new RegExp('\\b(?:' + [...names].join('|') + ')\\b', 'g'), ' ');
}
const SENSITIVE = /(balance|export|admin|invoice|ledger|account|download|statement|transaction|profile|settings|token|secret|credential|billing|payment|wallet|user-data|personal|report|users|customers|orders|employees|sessions?)/i;
// Sensitive singular/other reads judged on the route/tool NAME
// tokens (not the chunk, where req.user rides along on plain
// reads): /user/:id, /customer, /salary, /ssn, /kyc and kin are
// inventoried sensitive reads beside any clean route.
const SENSITIVE_NAME_TOKENS = new Set(['user', 'users',
  'customer', 'customers', 'order', 'orders', 'employee',
  'employees', 'patient', 'patients', 'salary', 'salaries',
  'payroll', 'medical', 'bank', 'banking', 'tax', 'ssn',
  'passport', 'passports', 'message', 'messages', 'email',
  'emails', 'contact', 'contacts', 'password', 'passwords',
  'child', 'children', 'location', 'locations', 'kyc',
  'balance', 'invoice', 'ledger', 'account', 'statement',
  'transaction', 'profile', 'settings', 'token', 'secret',
  'credential', 'credentials', 'billing', 'payment', 'wallet',
  'personal', 'report', 'session', 'sessions', 'admin',
  'export', 'download',
  // Debug/config/key/audit surfaces: GET /debug, /.env,
  // /keys, /audit-log and /internal/metrics beside a clean
  // route are sensitive reads, not plain reads.
  'debug', 'debugger', 'env', 'environment', 'key', 'keys',
  'audit', 'internal', 'metric', 'metrics', 'config',
  'configuration', 'secret', 'secrets', 'private', 'backup',
  'database', 'console', 'actuator', 'profiler', 'trace',
  'log', 'logs', 'diagnostic', 'diagnostics',
  // MCP fetch/read tools are SSRF/file-read surfaces:
  // fetch_url and read_file inventory even though neither
  // name carries a write verb.
  'fetch', 'url', 'file', 'files', 'filesystem', 'directory',
  'path',
  // Execution / docs / introspection surfaces: GET /shell,
  // /exec, /swagger, /phpinfo and /graphql beside a clean
  // route are sensitive reads, not plain reads. The same
  // holds for /terminal, /cmd, /run, /eval, /graphiql,
  // /playground and /dump (token match: /runner and
  // /evaluation stay plain reads), and for MCP tools named
  // curl/wget/command/terminal in any compound.
  'shell', 'exec', 'swagger', 'phpinfo', 'graphql', 'openapi',
  'browse', 'browser', 'terminal', 'cmd', 'run', 'eval',
  'graphiql', 'playground', 'dump', 'curl', 'wget',
  'command']);
function sensitiveName(name) {
  // Percent-encoded route segments decode before tokenizing:
  // /%73hell is /shell to any server that decodes the path.
  const decoded = String(name).replace(/%([0-9a-fA-F]{2})/g,
    (match, hex) => String.fromCharCode(parseInt(hex, 16)));
  const tokens = nameTokens(decoded).map(singularToken);
  // Compound MCP read surfaces judged on the token pair, so
  // get_product stays a plain read while http_get, query_db
  // and search_web (SSRF / database / web egress) inventory;
  // a bare read/browse tool is the same surface unnamed.
  // Bare query/search/request and the db_query, fs_read and
  // api_call pairs are the same egress/read surface, while
  // search_products/query_products stay plain reads; the
  // api_docs pair is the docs surface without flagging a
  // plain /docs page.
  if (tokens.length === 1 &&
      ['read', 'query', 'search', 'request'].includes(tokens[0])) {
    return true;
  }
  for (let i = 0; i + 1 < tokens.length; i += 1) {
    const pair = tokens[i] + '_' + tokens[i + 1];
    if (['http_get', 'query_db', 'query_database',
      'search_web', 'browse_web', 'read_file', 'db_query',
      // Pairs are singularized like the tokens: fs_read
      // tokenizes to f+read, api_docs to api+doc.
      'f_read', 'api_call', 'api_doc'].includes(pair)) {
      return true;
    }
  }
  return tokens.some((token) =>
    SENSITIVE_NAME_TOKENS.has(token) ||
    SENSITIVE_NAME_TOKENS.has(token + 's'));
}
const WRITE_WORDS = new Set([
  'create', 'update', 'delete', 'remove', 'add', 'set', 'write', 'purge',
  'transfer', 'pay', 'charge', 'refund', 'upsert', 'insert', 'modify',
  'edit', 'send', 'post', 'submit', 'approve', 'reject', 'cancel',
  'revoke', 'grant', 'save', 'destroy', 'withdraw',
  // Execution / lifecycle verbs: an MCP tool that runs, deploys,
  // imports, syncs, or mints changes state even though its name
  // carries no CRUD verb. Token match only, so runbook_get and
  // address_lookup stay reads.
  'execute', 'run', 'deploy', 'eval', 'publish', 'import', 'sync',
  'migrate', 'archive', 'restore', 'void', 'mint',
  // Impersonation / dispatch / execution / value-claim verbs:
  // impersonate_user, reset_password, invoke_function,
  // dispatch_job, trigger_workflow, upload_file,
  // escalate_privilege, shell_exec, sql_query, claim_reward
  // and redeem_points change state or authority.
  'impersonate', 'reset', 'invoke', 'dispatch', 'trigger',
  'upload', 'escalate', 'exec', 'sql', 'claim', 'redeem',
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
const SECRET_DIR_SEGMENT =
  /^(\.aws|\.ssh|\.gnupg|\.kube|\.docker|\.azure|secrets|credentials|\.password-store|password-store|vault|otp|keychain|truststore|\.env([._-].*)?|id_(rsa|ed25519|ecdsa|dsa)([._-].*)?)$/i;
function underSecretDir(relative) {
  return relative.split('/').slice(0, -1)
    .some((segment) => SECRET_DIR_SEGMENT.test(segment)) &&
    isSecretCitationPath(relative);
}
function collectFiles(root) {
  const files = [];
  const gaps = [];
  const uninspected = [];
  // .mdx/.html/.coffee are not scanned as source, but a route
  // registration hiding in one beside a clean route must not
  // exit 0 uninventoried: candidates are shape-checked in
  // inventoryEntryPoints and named as gaps when route-shaped.
  const routeShapedCandidates = [];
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
        } else if (!isDirLink &&
            (SOURCE_EXT.test(entry.name) ||
             UNINSPECTED_SERVER_EXT.test(entry.name)) &&
            !TEST_FILE.test(entry.name) && !DECL_FILE.test(entry.name)) {
          // A symlinked source file is not followed and must not
          // silently vanish from the inventory.
          gaps.push({ scope: relative, reason: 'symlinked source file not inspected; entry points in it are not inventoried' });
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name.toLowerCase())) {
          // vendored/build/test trees: out of scope by design
        } else if (SECRET_DIR_SEGMENT.test(entry.name) &&
            isSecretCitationPath(relative)) {
          // secrets/, .ssh/ and kin are never read; a handler
          // hiding there is a named gap, not inventoried code
          // and not silently skipped either.
          gaps.push({ scope: relative,
            reason: 'secret path not inspected; entry points ' +
              'under it are not inventoried' });
        } else walk(absolute, depth + 1);
      } else if (entry.isFile() &&
          (SOURCE_EXT.test(entry.name) ||
           UNINSPECTED_SERVER_EXT.test(entry.name) ||
           /\.(mdx|html|coffee)$/i.test(entry.name)) &&
          underSecretDir(relative) &&
          !TEST_FILE.test(entry.name) && !DECL_FILE.test(entry.name)) {
        gaps.push({ scope: relative,
          reason: 'secret path not inspected; entry points ' +
            'in it are not inventoried' });
      } else if (entry.isFile() && SOURCE_EXT.test(entry.name) &&
          !TEST_FILE.test(entry.name) && !DECL_FILE.test(entry.name) &&
          !/(^test_[^/]+|_test)\.py$/i.test(entry.name) &&
          !SECRET_NAME.test(entry.name)) {
        files.push(relative);
      } else if (entry.isFile() &&
          /\.(mdx|html|coffee)$/i.test(entry.name) &&
          !TEST_FILE.test(entry.name) &&
          !SECRET_NAME.test(entry.name)) {
        routeShapedCandidates.push(relative);
      } else if (entry.isFile() &&
          UNINSPECTED_SERVER_EXT.test(entry.name) &&
          !TEST_FILE.test(entry.name) &&
          !OTHER_TEST_FILE.test(entry.name) &&
          !SECRET_NAME.test(entry.name)) {
        uninspected.push(relative);
      }
    }
  };
  walk(root);
  files.sort();
  uninspected.sort();
  routeShapedCandidates.sort();
  return { files, gaps, uninspected, routeShapedCandidates };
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
      if (!['admin', 'false', 'true'].includes(content)) blank(i + 1, j);
      i = j + 1;
    } else {
      i++;
    }
  }
  return chars.join('');
}

function isCommentLine(line) {
  const trimmed = line.trimStart();
  return trimmed.startsWith('//') || trimmed.startsWith('*') ||
    trimmed.startsWith('/*') || trimmed.startsWith('#');
}

// Auth window for one registration: contiguous decorator lines
// above, from the registration's own column (a neighbour earlier
// on the same line is not this entry point's gate), through the
// inline handler, stopping at the next registration and at any
// later file-level gate registration so neither bleeds in.
function windowText(lines, reg, registrations) {
  const index = reg.index;
  let start = index;
  if ((reg.column || 0) === 0 || /^\s*@/.test(lines[index])) {
    while (start > 0 && lines[start - 1].trimStart().startsWith('@')) {
      start -= 1;
    }
  }
  let end = Math.min(lines.length, index + 16);
  let endColumn = null;
  for (const other of registrations) {
    if (other === reg) continue;
    if (other.index > index && other.index < end) {
      end = other.index;
      endColumn = null;
    } else if (other.index === index &&
        (other.column || 0) > (reg.column || 0)) {
      end = index + 1;
      if (endColumn === null || other.column < endColumn) {
        endColumn = other.column;
      }
    }
  }
  for (let i = index + 1; i < end; i += 1) {
    if (/\b[\w$]+\s*(?:\?\.)?\s*\.\s*(?:use|addHook)\s*\(/.test(lines[i])) {
      end = i;
      endColumn = null;
      break;
    }
  }
  const parts = lines.slice(start, end);
  if (start === index && (reg.column || 0) > 0 && parts.length) {
    parts[0] = parts[0].slice(reg.column);
  }
  if (endColumn !== null && parts.length) {
    const last = parts.length - 1;
    const cut = start === index && (reg.column || 0) > 0
      ? endColumn - reg.column : endColumn;
    parts[last] = parts[last].slice(0, Math.max(0, cut));
  }
  let text = parts.join('\n');
  // A gate registered after this entry point on the same line
  // (app.post('/x', h); app.use(requireAuth)) does not cover it.
  const laterGate = /;\s*[\w$]+(?:\s*\.\s*[\w$]+)*\s*(?:\?\.)?\s*\.\s*(?:use|addHook)\s*\(/
    .exec(text);
  if (laterGate && reg.kind !== 'mount') {
    text = text.slice(0, laterGate.index + 1);
  }
  return text;
}

// Parse the scope of a .use(...) gate registration from the raw
// (unmasked) argument text after '(':
//   use(requireAuth)                 -> { scopes: null } unscoped
//   use('/admin', requireAdmin)      -> { scopes: ['/admin'] }
//   use(['/admin'], requireAdmin)    -> { scopes: ['/admin'] }
//   use(adminPath, requireAdmin)     -> { scopes: 'unknown' }
//   use(['/admin', p], requireAdmin) -> { scopes: 'unknown' }
// An unknown scope never covers a route: treating a variable or
// array scope as file-wide marked unrelated routes gated.
function useGateScope(argsText) {
  const text = argsText.trimStart();
  const literal = /^(['"`])(\/[^'"`]*)\1\s*,/.exec(text);
  if (literal) return { scopes: [literal[2]] };
  if (text.startsWith('[')) {
    const close = text.indexOf(']');
    if (close === -1) return { scopes: 'unknown' };
    const inner = text.slice(1, close);
    const scopes = [...inner.matchAll(/(['"`])(\/[^'"`]*)\1/g)]
      .map((match) => match[2]);
    const rest = inner.replace(/(['"`])\/[^'"`]*\1/g, '')
      .replace(/[\s,]/g, '');
    if (!scopes.length || rest) return { scopes: 'unknown' };
    return { scopes };
  }
  // First argument is the gate itself (identifier, member, call,
  // or function): unscoped. A non-gate identifier followed by a
  // gate is a variable scope.
  const firstIdent = /^([A-Za-z_$][\w$]*)\s*(,|\)|$)/.exec(text);
  if (firstIdent && !ALL_GATE_NAMES.includes(firstIdent[1]) &&
      firstIdent[2] === ',') {
    return { scopes: 'unknown' };
  }
  return { scopes: null };
}

function scopeCovers(scopes, routeName) {
  if (scopes === null) return true;
  if (scopes === 'unknown' || !routeName) return false;
  return scopes.some((scope) => routeName === scope ||
    routeName.startsWith(scope.replace(/\/$/, '') + '/'));
}

// Is this gate registration conditional? if (env) app.use(...),
// env && app.use(...), cond ? app.use(...) : ..., or inside an
// if/else/for/while block opened on an earlier line. A
// conditional gate is not a gate on the path.
function gateIsConditional(lines, index, columnInLine) {
  const before = (lines[index] || '').slice(0, columnInLine);
  if (/\bif\s*\(/.test(before) || /&&|\|\|/.test(before) ||
      /(?:^|[^?])\?(?![?.])/.test(before)) return true;
  // Block context: track brace depth; a block opened by a
  // conditional header stays conditional until its closing brace.
  const stack = []; // {conditional, depth}
  let depth = 0;
  for (let i = 0; i < index; i += 1) {
    const line = lines[i];
    const conditionalHeader =
      /\b(?:if|else|for|while|switch|catch)\b[^{;]*\{\s*$/.test(line) ||
      /^\s*(?:if|else\s+if)\s*\(.*\)\s*$/.test(line);
    for (const char of line) {
      if (char === '{') {
        depth += 1;
        stack.push({ conditional: conditionalHeader, depth });
      } else if (char === '}') {
        while (stack.length && stack[stack.length - 1].depth === depth) {
          stack.pop();
        }
        depth = Math.max(0, depth - 1);
      }
    }
    if (/^\s*(?:if|else\s+if)\s*\(.*\)\s*$/.test(line) &&
        i + 1 === index) return true;
  }
  return stack.some((frame) => frame.conditional);
}

// File-level gates registered before a route plausibly cover it
// only when they are on the same receiver — or on the app-like
// receiver that conventionally mounts the route's router
// (app.use(requireAuth) covering router.post is the canonical
// Express shape; otherRouter.use(requireAuth) covering app.post
// is not, and a gate on one named router never covers another).
// The gate must also be unconditional, not negated, and its
// literal scope (if any) must cover the route. Gates after the
// route do not cover it.
function globalAuthBefore(lines, reg) {
  const hoistedNoop = hoistedNoopGateNames(
    maskCommentsAndStrings(lines.join('\n')));
  const index = reg.index;
  const routeName = reg.name;
  if (!reg.receiver) return null;
  const maskedLines = maskCommentsAndStrings(
    lines.slice(0, index).join('\n')).split('\n');
  const candidates = [];
  for (let i = 0; i <= index; i += 1) {
    const rawLine = i === index
      ? lines[i].slice(0, reg.column || 0) : lines[i];
    if (!rawLine) continue;
    const masked = i === index
      ? maskCommentsAndStrings(rawLine) : (maskedLines[i] || '');
    const usePattern =
      /([A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\.\s*(use|addHook)\s*\(/g;
    let match;
    while ((match = usePattern.exec(masked)) !== null) {
      const receiver = match[1].replace(/\s+/g, '').replace(/\?\./g, '.');
      const appLike = (name) =>
        /^(?:app|server|fastify)$/.test(name) || /App$/.test(name);
      const routerLike = (name) =>
        /^(?:router|routes?|api|v\d+|r)$/i.test(name) ||
        /Router$/.test(name);
      const gateLast = receiver.split('.').pop();
      const routeLast = reg.receiver.split('.').pop();
      if (receiver !== reg.receiver &&
          !(appLike(gateLast) && routerLike(routeLast))) continue;
      const argsStart = match.index + match[0].length;
      const argsClose = matchingClose(masked, argsStart - 1, '(', ')');
      const argsMasked = stripLateGatesInArgs(
        masked.slice(argsStart, argsClose), 0,
        argsClose - argsStart);
      const argsRaw = rawLine.slice(argsStart);
      const beforeText = maskCommentsAndStrings(
        lines.slice(0, i).join('\n') + '\n' +
        rawLine.slice(0, match.index));
      const bindingState = gateBindingStateBefore(beforeText);
      const negated = new Set([...bindingState]
        .filter(([, noop]) => noop).map(([name]) => name));
      for (const name of hoistedNoop) {
        if (!bindingState.has(name)) negated.add(name);
      }
      const probe = prepareGateChunk(argsMasked, negated, false);
      const admin = namedSignal(probe, ADMIN_SIGNAL, ADMIN_NAMES);
      const internal = namedSignal(probe, INTERNAL_SIGNAL, INTERNAL_NAMES);
      const auth = namedSignal(probe, AUTH_SIGNAL, AUTH_NAMES);
      if (!admin && !internal && !auth) continue;
      if (gateIsConditional(lines, i, match.index)) continue;
      if (match[2] === 'use') {
        const { scopes } = useGateScope(argsRaw);
        if (!scopeCovers(scopes, routeName)) continue;
      }
      candidates.push({ line: i + 1, admin, internal, auth });
    }
  }
  if (!candidates.length) return null;
  const best = candidates.find((c) => c.admin) ||
    candidates.find((c) => c.internal) || candidates[0];
  return { line: best.line, admin: best.admin, internal: best.internal };
}

// Gate occurrences guarded by && / || / ternary in the chunk
// (process.env.AUTH && requireAuth as middleware) are
// conditional, not gates.
function stripConditionalGateOccurrences(chunk) {
  return chunk.replace(
    new RegExp('\\b(?:' + ALL_GATE_NAMES.join('|') + ')\\b', 'g'),
    (name, offset) => {
      const before = chunk.slice(Math.max(0, offset - 80), offset);
      const statement = before.split(/[;{(]/).pop();
      return /&&|\|\||(?:^|[^?])\?(?![?.])/.test(statement)
        ? ' ' : name;
    });
}

// Gate presence is not gate execution. A gate name in a chunk
// counts only when it plausibly runs on the handler path:
//  - optional-auth factories (authMiddleware({required:false}),
//    requireAuth({optional:true})) do not require auth;
//  - a key-only mention ({requireAuth: true}), a bare reference
//    inside the handler body (const gate = requireAuth;), an
//    or/and expression (requireAuth || handler), a gate inside
//    an uncalled nested function, and code after an unconditional
//    return never execute the gate;
//  - a bare reference in registration position (middleware
//    argument, decorator, Depends(requireAuth), preHandler
//    config) and a call in the handler body do execute it.
// Predicate names (isAdmin, isAuthenticated, isOwner) may be
// booleans, so a bare predicate inside a handler still counts.
const SIGNATURE_NAMES = ['constructEvent', 'verifySignature',
  'verifyWebhook', 'validateSignature', 'timingSafeEqual',
  'verifySignatureOrThrow', 'verifyWebhookOrThrow', 'verifyOrThrow',
  'assertValidSignature', 'requireValidSignature', 'createHmac'];
// Boolean-returning checks whose discarded result gates nothing:
// verifySignature(req); doCredit() credits unverified. Throwing
// forms (constructEvent, *OrThrow, assert*/require*) and
// imperative gates (requireAdmin(req)) still count bare.
const DISCARDED_RESULT_NAMES = new Set(['verifySignature',
  'verifyWebhook', 'validateSignature', 'timingSafeEqual',
  'createHmac', 'isAdmin', 'isSuperAdmin', 'isOwner',
  'isAuthenticated', 'hasRole', 'requireRole']);
function isDiscardedCall(chunk, offset, call) {
  if (!call) return false;
  const beforeAll = chunk.slice(0, offset);
  const stmtStart = Math.max(beforeAll.lastIndexOf(';'),
    beforeAll.lastIndexOf('{'), beforeAll.lastIndexOf('}'),
    beforeAll.lastIndexOf('\n'));
  const before = beforeAll.slice(stmtStart + 1);
  if (!/^\s*(?:else\s+)?\(?\s*(?:await\s+|void\s+)?(?:[A-Za-z_$][\w$]*\s*(?:\?\.)?\s*\.\s*)*$/
      .test(before)) return false;
  let end = call.closeIndex;
  for (;;) {
    const chain = /^\s*(?:\?\.)?\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/
      .exec(chunk.slice(end + 1));
    if (!chain) break;
    if (['catch', 'then', 'finally'].includes(chain[1])) return false;
    const open = end + 1 + chain[0].length - 1;
    end = matchingClose(chunk, open, '(', ')');
  }
  const after = chunk.slice(end + 1);
  return /^\s*(?:[;,}]|$)/.test(after) ||
    /^\s*\)\s*(?:[;}]|$)/.test(after) ||
    /^\s*\n/.test(after);
}
function hasDiscardedGateCall(chunk) {
  const pattern = new RegExp('\\b(?:' +
    [...DISCARDED_RESULT_NAMES].join('|') + ')\\b', 'g');
  let match;
  while ((match = pattern.exec(chunk)) !== null) {
    const call = gateCallAt(chunk, match.index + match[0].length);
    if (isDiscardedCall(chunk, match.index, call)) return true;
  }
  return false;
}
const PREDICATE_NAMES = new Set(['isAdmin', 'isAuthenticated',
  'isOwner', 'isSuperAdmin']);
const OPTIONAL_GATE_ARGS =
  /\b(?:required|mandatory|enforce)\s*[:=]\s*(?:false|False|0|'false'|"false"|`false`)\b|\boptional\s*[:=]\s*(?:true|True|1|'true'|"true"|`true`)\b/;

function matchingClose(chunk, openIndex, open, close) {
  let depth = 0;
  for (let i = openIndex; i < chunk.length; i += 1) {
    if (chunk[i] === open) depth += 1;
    else if (chunk[i] === close) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return chunk.length - 1;
}

function gateCallAt(chunk, end) {
  const rest = chunk.slice(end);
  const open = /^\s*(?:\?\.)?\s*\(/.exec(rest);
  if (!open) return null;
  const openIndex = end + open[0].length - 1;
  const closeIndex = matchingClose(chunk, openIndex, '(', ')');
  return { args: chunk.slice(openIndex + 1, closeIndex), closeIndex };
}

function hasOptionalGate(chunk) {
  const pattern = new RegExp(
    '\\b(?:' + ALL_GATE_NAMES.join('|') + ')\\b', 'g');
  let match;
  while ((match = pattern.exec(chunk)) !== null) {
    const call = gateCallAt(chunk, match.index + match[0].length);
    if (call && OPTIONAL_GATE_ARGS.test(call.args)) return true;
  }
  return false;
}

function arrowParamsStart(chunk, arrowIndex) {
  let i = arrowIndex - 1;
  while (i >= 0 && /\s/.test(chunk[i])) i -= 1;
  if (chunk[i] === ')') {
    let depth = 0;
    for (; i >= 0; i -= 1) {
      if (chunk[i] === ')') depth += 1;
      else if (chunk[i] === '(') {
        depth -= 1;
        if (depth === 0) break;
      }
    }
    const before = chunk.slice(0, Math.max(0, i));
    const asyncMatch = /\basync\s*$/.exec(before);
    return asyncMatch ? i - asyncMatch[0].length : i;
  }
  while (i >= 0 && /[\w$]/.test(chunk[i])) i -= 1;
  return i + 1;
}

function expressionEnd(chunk, start) {
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  for (let i = start; i < chunk.length; i += 1) {
    const char = chunk[i];
    if (char === '(') paren += 1;
    else if (char === '[') bracket += 1;
    else if (char === '{') brace += 1;
    else if (char === ')') { if (!paren) return i; paren -= 1; }
    else if (char === ']') { if (!bracket) return i; bracket -= 1; }
    else if (char === '}') { if (!brace) return i; brace -= 1; }
    else if ((char === ',' || char === ';') &&
        !paren && !bracket && !brace) return i;
  }
  return chunk.length;
}

function jsFunctionRanges(chunk) {
  const ranges = [];
  const addRange = (exprStart, bodyStart, bodyEnd, braceBody, name) => {
    if (ranges.some((range) => range.bodyStart === bodyStart &&
        range.bodyEnd === bodyEnd)) return;
    ranges.push({ exprStart, bodyStart, bodyEnd, braceBody,
      name: name || null, parent: null, uncalled: false });
  };
  let match;
  const functionPattern =
    /\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)?\s*\([^)]*\)\s*\{/g;
  while ((match = functionPattern.exec(chunk)) !== null) {
    const bodyStart = match.index + match[0].length - 1;
    addRange(match.index, bodyStart,
      matchingClose(chunk, bodyStart, '{', '}'), true, match[1]);
  }
  const arrowBrace = /=>\s*\{/g;
  while ((match = arrowBrace.exec(chunk)) !== null) {
    const bodyStart = match.index + match[0].length - 1;
    addRange(arrowParamsStart(chunk, match.index), bodyStart,
      matchingClose(chunk, bodyStart, '{', '}'), true, null);
  }
  const arrowExpr = /=>\s*(?!\{)/g;
  while ((match = arrowExpr.exec(chunk)) !== null) {
    const bodyStart = match.index + match[0].length;
    addRange(arrowParamsStart(chunk, match.index), bodyStart,
      expressionEnd(chunk, bodyStart), false, null);
  }
  const methodPattern =
    /(?:^|[\n{;,])\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{/gm;
  while ((match = methodPattern.exec(chunk)) !== null) {
    if (['if', 'for', 'while', 'switch', 'catch', 'function',
      'return'].includes(match[1])) continue;
    const bodyStart = match.index + match[0].length - 1;
    const nameAt = match[0].indexOf(match[1]);
    addRange(match.index + nameAt, bodyStart,
      matchingClose(chunk, bodyStart, '{', '}'), true, match[1]);
  }
  ranges.sort((a, b) => a.bodyStart - b.bodyStart ||
    b.bodyEnd - a.bodyEnd);
  for (const range of ranges) {
    const parents = ranges.filter((other) => other !== range &&
      other.bodyStart < range.exprStart &&
      range.exprStart < other.bodyEnd);
    range.parent = parents.length
      ? parents.sort((a, b) =>
          (a.bodyEnd - a.bodyStart) - (b.bodyEnd - b.bodyStart))[0]
      : null;
    if (!range.parent) continue;
    const before = chunk.slice(0, range.exprStart);
    const assigned = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?$/
      .exec(before) ||
      /([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?$/.exec(before);
    const boundName = assigned ? assigned[1] : range.name;
    const afterBody = chunk.slice(range.bodyEnd, range.bodyEnd + 8);
    if (/^\s*\)?\s*\(/.test(afterBody) && range.braceBody) {
      continue;
    }
    if (boundName) {
      const outside = chunk.slice(0, range.exprStart) + ' ' +
        chunk.slice(range.bodyEnd);
      const used = new RegExp(
        '(?<![\\w$])' + boundName + '\\s*\\(|[(\\[,]\\s*' +
        boundName + '\\s*[,)\\]]|\\.' + boundName + '\\s*\\(')
        .test(outside);
      range.uncalled = !used;
    } else if (/(?:\(|,)\s*(?:async\s*)?$/.test(before)) {
      range.uncalled = false;
    } else {
      range.uncalled = true;
    }
  }
  return ranges;
}

let rangesCacheText = null;
let rangesCacheValue = null;
function jsFunctionRangesCache(chunk) {
  if (rangesCacheText !== chunk) {
    rangesCacheText = chunk;
    rangesCacheValue = jsFunctionRanges(chunk);
  }
  return rangesCacheValue;
}

function blankAfterReturns(chunk, isPython) {
  const chars = [...chunk];
  const blank = (from, to) => {
    for (let i = from; i < to && i < chars.length; i += 1) {
      if (chars[i] !== '\n') chars[i] = ' ';
    }
  };
  if (isPython) {
    const lines = chunk.split('\n');
    const indentOf = (line) => {
      const match = /^[ \t]*/.exec(line);
      return match[0].replace(/\t/g, '    ').length;
    };
    let offset = 0;
    const offsets = lines.map((line) => {
      const start = offset;
      offset += line.length + 1;
      return start;
    });
    lines.forEach((line, index) => {
      if (!/^\s*return\b/.test(line)) return;
      const returnIndent = indentOf(line);
      for (let next = index + 1; next < lines.length; next += 1) {
        if (!lines[next].trim()) continue;
        if (indentOf(lines[next]) < returnIndent) break;
        blank(offsets[next], offsets[next] + lines[next].length);
      }
    });
    return chars.join('');
  }
  const ranges = jsFunctionRangesCache(chunk);
  for (const range of ranges) {
    if (!range.braceBody) continue;
    let depth = 0;
    let i = range.bodyStart;
    while (i < range.bodyEnd) {
      const nested = ranges.find((other) =>
        other !== range && other.exprStart === i);
      if (nested) { i = nested.bodyEnd + 1; continue; }
      const char = chunk[i];
      if (char === '{') depth += 1;
      else if (char === '}') depth -= 1;
      else if (depth === 1 && chunk.startsWith('return', i) &&
          !/[\w$.]/.test(chunk[i - 1] || '') &&
          !/[\w$]/.test(chunk[i + 6] || '')) {
        let paren = 0;
        let bracket = 0;
        let brace = 0;
        let j = i + 6;
        for (; j < range.bodyEnd; j += 1) {
          const inner = chunk[j];
          if (inner === '(') paren += 1;
          else if (inner === ')') paren -= 1;
          else if (inner === '[') bracket += 1;
          else if (inner === ']') bracket -= 1;
          else if (inner === '{') brace += 1;
          else if (inner === '}') brace -= 1;
          else if (inner === ';' && !paren && !bracket && !brace) {
            j += 1;
            break;
          }
        }
        blank(j, range.bodyEnd);
        break;
      }
      i += 1;
    }
  }
  return chars.join('');
}

function pythonGateContext(chunk, index) {
  const lines = chunk.split('\n');
  let offset = 0;
  let lineIndex = 0;
  for (let i = 0; i < lines.length; i += 1) {
    if (index <= offset + lines[i].length) { lineIndex = i; break; }
    offset += lines[i].length + 1;
    lineIndex = i;
  }
  const indentOf = (line) =>
    /^[ \t]*/.exec(line)[0].replace(/\t/g, '    ').length;
  const line = lines[lineIndex] || '';
  const defs = [];
  lines.forEach((candidate, i) => {
    const def = /^([ \t]*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/
      .exec(candidate);
    if (!def) return;
    const indent = indentOf(candidate);
    let end = lines.length;
    for (let next = i + 1; next < lines.length; next += 1) {
      if (lines[next].trim() && indentOf(lines[next]) <= indent) {
        end = next;
        break;
      }
      }
    defs.push({ name: def[2], indent, start: i, end });
  });
  const containing = defs.filter((def) =>
    def.start < lineIndex && lineIndex < def.end &&
    indentOf(line) > def.indent);
  const nestedUncalled = containing.some((def) => {
    const isNested = defs.some((other) => other !== def &&
      other.start < def.start && def.start < other.end);
    if (!isNested) return false;
    const outside = lines.filter((unused, i) =>
      i < def.start || i >= def.end).join('\n');
    return !new RegExp('(?<![\\w$])' + def.name + '\\s*\\(|[(\\[,]\\s*' +
      def.name + '\\s*[,)\\]]').test(outside);
  });
  const lambdaAssigned =
    /^\s*([A-Za-z_]\w*)\s*=\s*lambda\b/.exec(line);
  let lambdaUncalled = false;
  if (lambdaAssigned && index > offset + line.indexOf('lambda')) {
    const outside = lines.filter((unused, i) => i !== lineIndex)
      .join('\n');
    lambdaUncalled = !new RegExp(
      '(?<![\\w$])' + lambdaAssigned[1] + '\\s*\\(').test(outside);
  }
  return {
    isDecorator: /^\s*@/.test(line),
    insideDef: containing.length > 0,
    uncalled: nestedUncalled || lambdaUncalled,
  };
}

function stripNonExecutingGates(chunk, isPython) {
  const names = [...ALL_GATE_NAMES, ...SIGNATURE_NAMES,
    'hasRole', 'requireRole'];
  const ranges = isPython ? [] : jsFunctionRanges(chunk);
  return chunk.replace(
    new RegExp('\\b(?:' + names.join('|') + ')\\b', 'g'),
    (name, offset) => {
      const end = offset + name.length;
      const before = chunk.slice(Math.max(0, offset - 160), offset);
      const after = chunk.slice(end, end + 200);
      const call = gateCallAt(chunk, end);
      const isCall = Boolean(call) ||
        /^\s*(?:\?\.)?\s*\.\s*(?:call|apply)\s*\(/.test(after);
      if (/^\s*:(?!:)/.test(after)) return ' '.repeat(name.length);
      if (/\bfunction\s*\*?\s*$/.test(before) ||
          /\bdef\s+$/.test(before)) return ' '.repeat(name.length);
      if (call && /^\s*\{/.test(chunk.slice(call.closeIndex + 1)) &&
          /(?:^|[\n{;,])\s*(?:async\s+)?$/.test(before)) {
        return ' '.repeat(name.length);
      }
      if (call && OPTIONAL_GATE_ARGS.test(call.args)) {
        return ' '.repeat(name.length);
      }
      if (DISCARDED_RESULT_NAMES.has(name) &&
          isDiscardedCall(chunk, offset, call)) {
        return ' '.repeat(name.length);
      }
      // Expression bodies start AT the first token
      // (() => requireAdmin(req)): bodyStart === offset for
      // the gate itself, so <= is load-bearing — with <, an
      // arrow gate defined and never invoked classified.
      const containing = ranges.filter((range) =>
        range.bodyStart <= offset && offset < range.bodyEnd);
      const insideFunction = containing.length > 0;
      if (!isPython) {
        // Optional call may not exist: req.requireAdmin?.(),
        // requireAdmin?.(req), req?.requireAdmin(req).
        if (/^\s*\?\.\s*\(/.test(after) ||
            (isCall && /\?\.\s*$/.test(before))) {
          return ' '.repeat(name.length);
        }
        // Swallowed rejection: await requireAdmin(req)
        // .catch(() => {}) — only a handler that throws/aborts
        // keeps the gate; log/return/response handlers fall
        // through to the mutation.
        const catchAt = call ? call.closeIndex + 1 : end;
        const catchMatch = /^\s*(?:\?\.)?\s*\.\s*catch\s*\(/
          .exec(chunk.slice(catchAt));
        if (catchMatch && (call || insideFunction)) {
          const catchOpen = catchAt + catchMatch[0].length - 1;
          const catchClose = matchingClose(chunk, catchOpen,
            '(', ')');
          const handler = chunk.slice(catchOpen + 1, catchClose);
          if (!branchBlocksHard(handler)) {
            return ' '.repeat(name.length);
          }
        }
        // Operator forms: gate || mutation runs the mutation
        // when the gate is falsy; boolean gate && log-only and
        // log-only ternaries check nothing; a gate on the right
        // of || runs only when the left side already failed.
        const exprEnd = call ? call.closeIndex + 1 : end;
        const segment = before.split(/[;{}]/).pop();
        let negated = /!(?!=)/.test(segment);
        const operatorMatch =
          /^\s*(?:(===?|!==?)\s*(true|false)\s*)?(\|\||&&|\?(?![?.]))/
            .exec(chunk.slice(exprEnd));
        if (/(?:\|\||&&)\s*$/.test(before)) {
          return ' '.repeat(name.length);
        }
        if (operatorMatch && (call || BOOLEAN_GATE_NAMES.has(name) ||
            PREDICATE_NAMES.has(name))) {
          const comparison = operatorMatch[1];
          if (comparison &&
              ((comparison.startsWith('!') &&
                operatorMatch[2] === 'true') ||
               (!comparison.startsWith('!') &&
                operatorMatch[2] === 'false'))) {
            negated = !negated;
          }
          const operator = operatorMatch[3];
          const rhsStart = exprEnd + operatorMatch[0].length;
          const rhs = chunk.slice(rhsStart,
            expressionEnd(chunk, rhsStart));
          const booleanGate = BOOLEAN_GATE_NAMES.has(name) ||
            DISCARDED_RESULT_NAMES.has(name);
          if (operator === '||') {
            const keeps = branchBlocksHard(rhs) ||
              (/\breturn\b/.test(segment) &&
               branchMutatesOrBlocks(rhs) &&
               /\b(?:res|response|reply)\b/.test(rhs));
            if (!keeps) return ' '.repeat(name.length);
          } else if (operator === '&&') {
            if (call && !insideFunction) {
              return ' '.repeat(name.length);
            }
            if (negated) {
              if (!branchBlocksHard(rhs)) {
                return ' '.repeat(name.length);
              }
            } else if (booleanGate &&
                !branchMutatesOrBlocks(rhs)) {
              return ' '.repeat(name.length);
            }
          } else if (booleanGate) {
            let depth = 0;
            let colon = -1;
            for (let i = 0; i < rhs.length; i += 1) {
              if ('([{'.includes(rhs[i])) depth += 1;
              else if (')]}'.includes(rhs[i])) depth -= 1;
              else if (rhs[i] === ':' && depth === 0) {
                colon = i;
                break;
              }
            }
            if (colon !== -1) {
              const a = rhs.slice(0, colon);
              const b = rhs.slice(colon + 1);
              const keeps = negated
                ? bodyBlocks(a, false) ||
                  (branchMutatesOrBlocks(b) && !realMutation(a))
                : (branchMutatesOrBlocks(a) && !realMutation(b)) ||
                  bodyBlocks(b, false);
              if (!keeps) return ' '.repeat(name.length);
            }
          }
        }
      }
      if (!isCall && (/^\s*(?:\|\||&&)/.test(after) ||
          /(?:\|\||&&)\s*$/.test(before))) {
        return ' '.repeat(name.length);
      }
      if (call && !insideFunction &&
          /^\s*(?:\|\||&&)/.test(chunk.slice(call.closeIndex + 1))) {
        return ' '.repeat(name.length);
      }
      if (isPython) {
        const context = pythonGateContext(chunk, offset);
        if (context.uncalled) return ' '.repeat(name.length);
        if (context.insideDef && !context.isDecorator && !isCall &&
            !PREDICATE_NAMES.has(name)) {
          return ' '.repeat(name.length);
        }
        return name;
      }
      if (containing.some((range) => range.uncalled)) {
        return ' '.repeat(name.length);
      }
      if (insideFunction && !isCall &&
          !PREDICATE_NAMES.has(name) && !/@\s*$/.test(before)) {
        return ' '.repeat(name.length);
      }
      return name;
    });
}

// Promise-chain and discarded-expression gate forms.
// Predicate-scoped: a boolean result fed to .then/.finally,
// logged, negated, compared, or comma-discarded gates
// nothing, while a throwing gate (requireAdmin) still
// counts through .then(success) — unless an error handler
// or finally mutates, or a catch swallows it into a
// fallthrough mutation. Promise.allSettled/any/race never
// prove the gate passed; Promise.all proves a throwing
// gate, not a predicate's boolean.
function stripPromiseAndDiscarded(chunk) {
  const chars = [...chunk];
  const blankAt = (at, length) => {
    for (let i = 0; i < length; i += 1) chars[at + i] = ' ';
  };
  const splitArgs = (text) => {
    const args = [];
    let paren = 0;
    let bracket = 0;
    let brace = 0;
    let start = 0;
    for (let i = 0; i < text.length; i += 1) {
      const char = text[i];
      if (char === '(') paren += 1;
      else if (char === ')') paren -= 1;
      else if (char === '[') bracket += 1;
      else if (char === ']') bracket -= 1;
      else if (char === '{') brace += 1;
      else if (char === '}') brace -= 1;
      else if (char === ',' && !paren && !bracket && !brace) {
        args.push(text.slice(start, i));
        start = i + 1;
      }
    }
    args.push(text.slice(start));
    return args;
  };
  const callbackParam = (text) => {
    const match = /^\s*(?:async\s*)?(?:\(\s*([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*=>)/.exec(text) ||
      /^\s*(?:async\s+)?function\s*(?:[A-Za-z_$][\w$]*)?\s*\(\s*([A-Za-z_$][\w$]*)/.exec(text);
    return match ? (match[1] || match[2]) : null;
  };
  const chainAfter = (from) => {
    const chain = [];
    let at = from;
    for (;;) {
      const step = /^\s*(?:\?\.)?\s*\.\s*(then|catch|finally)\s*\(/
        .exec(chunk.slice(at));
      if (!step) break;
      const open = at + step[0].length - 1;
      const close = matchingClose(chunk, open, '(', ')');
      chain.push({ kind: step[1],
        args: splitArgs(chunk.slice(open + 1, close)) });
      at = close + 1;
    }
    return { chain, end: at };
  };
  const fallthroughMutates = (from) => {
    const rest = chunk.slice(from);
    const stmtEnd = rest.indexOf(';');
    const tail = stmtEnd === -1 ? rest : rest.slice(stmtEnd + 1);
    return realMutation(tail);
  };
  // Promise combinators first: gates inside them.
  const combinator = /\bPromise\s*\.\s*(allSettled|any|race|all)\s*\(/g;
  let match;
  while ((match = combinator.exec(chunk)) !== null) {
    const open = match.index + match[0].length - 1;
    const close = matchingClose(chunk, open, '(', ')');
    const inner = chunk.slice(open + 1, close);
    const { chain, end } = chainAfter(close + 1);
    const catchSwallows = chain.some((step) =>
      step.kind === 'catch' &&
      (realMutation(step.args[0] || '') ||
        (!branchBlocksHard(step.args[0] || '') &&
          fallthroughMutates(end))));
    const errorMutates = chain.some((step) =>
      (step.kind === 'then' && step.args[1] &&
        realMutation(step.args[1])) ||
      (step.kind === 'finally' &&
        realMutation(step.args[0] || '')));
    // const [ok] = await Promise.all([isAdmin(req)]);
    // if (!ok) return 403; checks the predicate result.
    const stmtStart = Math.max(
      chunk.lastIndexOf(';', match.index),
      chunk.lastIndexOf('\n', match.index));
    const segment = chunk.slice(stmtStart + 1, match.index);
    const boundMatch = /\[\s*([A-Za-z_$][\w$]*)\s*\]\s*=\s*(?:await\s+)?$/
      .exec(segment) ||
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?$/
        .exec(segment);
    const resultChecked = boundMatch &&
      assignedResultChecked(chunk.slice(end), boundMatch[1]);
    const gateNames = [...ALL_GATE_NAMES,
      ...BOOLEAN_SIGNATURE_NAMES, 'hasRole', 'requireRole'];
    const gatePattern = new RegExp(
      '\\b(' + gateNames.join('|') + ')\\b', 'g');
    let gate;
    while ((gate = gatePattern.exec(inner)) !== null) {
      const predicate = BOOLEAN_GATE_NAMES.has(gate[1]) ||
        DISCARDED_RESULT_NAMES.has(gate[1]);
      // Promise.all([requireAdmin(req), doPay()]) runs the
      // mutation in parallel with the gate, not after it.
      const parallelMutates = realMutation(inner);
      const keep = match[1] === 'all' && !catchSwallows &&
        !errorMutates && !parallelMutates &&
        (!predicate || resultChecked);
      if (!keep) blankAt(open + 1 + gate.index, gate[1].length);
    }
  }
  // Direct gate calls: chains and discarded expressions.
  const names = [...ALL_GATE_NAMES, ...SIGNATURE_NAMES,
    'hasRole', 'requireRole'];
  const pattern = new RegExp('\\b(' + names.join('|') + ')\\b', 'g');
  while ((match = pattern.exec(chunk)) !== null) {
    const name = match[1];
    const call = gateCallAt(chunk, match.index + name.length);
    if (!call) continue;
    if (chars[match.index] === ' ') continue; // blanked above
    const predicate = BOOLEAN_GATE_NAMES.has(name) ||
      DISCARDED_RESULT_NAMES.has(name);
    const { chain, end } = chainAfter(call.closeIndex + 1);
    let blank = false;
    if (chain.length) {
      for (const step of chain) {
        if (step.kind === 'finally') {
          if (predicate || realMutation(step.args[0] || '')) {
            blank = true;
          }
        } else if (step.kind === 'catch') {
          if (realMutation(step.args[0] || '') ||
              (!branchBlocksHard(step.args[0] || '') &&
                fallthroughMutates(end))) blank = true;
        } else if (step.kind === 'then') {
          if (step.args[1] && realMutation(step.args[1])) {
            blank = true;
          } else if (step.args[1] &&
              !branchBlocksHard(step.args[1]) &&
              fallthroughMutates(end) &&
              realMutation(step.args[0] || '')) {
            // Mutation only in onOk plus a fallthrough
            // mutation the error path falls into.
            blank = true;
          }
          if (predicate) {
            const param = callbackParam(step.args[0] || '');
            const checked = param &&
              assignedResultChecked(step.args[0], param);
            if (!checked) blank = true;
          }
        }
      }
    } else if (predicate) {
      const stmtStart = Math.max(
        chunk.lastIndexOf(';', match.index),
        chunk.lastIndexOf('{', match.index),
        chunk.lastIndexOf('\n', match.index));
      const segment = chunk.slice(stmtStart + 1, match.index);
      const after = chunk.slice(call.closeIndex + 1);
      const assignedContext = /=(?![=>])[^=]*$/.test(segment) ||
        /\breturn\b[^;]*$/.test(segment) ||
        /\bif\s*\([^)]*$/.test(segment);
      if (!assignedContext) {
        if (/\bconsole\s*\.\s*(?:log|assert|info|warn|error|debug)\s*\([^)]*$/
            .test(segment) ||
            /\b(?:Boolean|String|Number|JSON\s*\.\s*stringify)\s*\([^)]*$/
              .test(segment) ||
            /^\s*(?:!\s*)+$/.test(segment) ||
            /^\s*(?:void\s+)?(?:\(\s*)+$/.test(segment) &&
              /^\s*[,)]/.test(after) ||
            /^\s*[[{]\s*(?:[A-Za-z_$][\w$]*\s*:\s*)?$/
              .test(segment) ||
            /^\s*,\s*/.test(after) ||
            /^\s*(?:===?|!==?)\s*(?:true|false)\s*(?:[;,)]|$)/
              .test(after)) {
          blank = true;
        }
      } else if (/\bconsole\s*\.\s*(?:log|assert|info|warn|error|debug)\s*\([^)]*$/
          .test(segment)) {
        blank = true;
      }
    }
    if (blank) blankAt(match.index, name.length);
  }
  return chars.join('');
}

function prepareGateChunk(chunk, negatedNames, isPython) {
  let prepared = stripIgnoredPredicates(chunk, isPython);
  prepared = stripAssignedIgnored(prepared, isPython);
  if (!isPython) {
    prepared = stripLoopSwitchIgnored(prepared);
    prepared = stripSwallowedTryCatch(prepared);
    prepared = stripPromiseAndDiscarded(prepared);
  }
  prepared = stripGateNames(
    stripConditionalBodies(prepared), negatedNames);
  prepared = blankAfterReturns(prepared, isPython);
  prepared = stripConditionalGateOccurrences(prepared);
  prepared = stripNonExecutingGates(prepared, isPython);
  prepared = stripGatesAfterMutation(prepared, isPython);
  return stripGatesAfterHandler(prepared, isPython);
}

function classify(chunk, context) {
  const evidence = [];
  const prepared = prepareGateChunk(chunk, context.negatedNames,
    Boolean(context.isPython));
  if (hasOptionalGate(chunk)) {
    evidence.push('optional-auth gate visible (required:false / ' +
      'optional:true); it does not require authentication');
  }
  if (stripGatesAfterHandler(chunk, Boolean(context.isPython)) !==
      chunk) {
    evidence.push('gate registered after the handler ignored ' +
      '(argument order: the handler runs first)');
  }
  if (stripIgnoredPredicates(chunk, Boolean(context.isPython)) !==
      chunk) {
    evidence.push('predicate check whose branch does not block ' +
      '(log-only/empty) ignored');
  }
  if (hasDiscardedGateCall(chunk)) {
    evidence.push('discarded verification/predicate result ' +
      'ignored (checked forms still count)');
  }
  const ignoredForms = stripGatesAfterMutation(
    stripNonExecutingGates(
      stripPromiseAndDiscarded(
        stripSwallowedTryCatch(stripLoopSwitchIgnored(
          stripAssignedIgnored(chunk,
            Boolean(context.isPython))))),
      Boolean(context.isPython)),
    Boolean(context.isPython));
  if (!context.isPython && ignoredForms !== chunk) {
    evidence.push('ignored/swallowed/optional/late gate form ' +
      'ignored (assigned-unchecked, || fallback, log-only ' +
      '&&/ternary, loop/switch break, try/catch or .catch ' +
      'swallow, optional call, gate after mutation)');
  }
  if (context.negatedNames && [...context.negatedNames].some((name) =>
      new RegExp('\\b' + name + '\\b').test(chunk))) {
    evidence.push('gate name bound in-file to a falsy/no-op value ' +
      '(empty body, unconditional next(), or bare return with no ' +
      'rejection path) ignored; the name alone is not a gate');
  }
  const admin = namedSignal(prepared, ADMIN_SIGNAL, ADMIN_NAMES);
  const owner = namedSignal(prepared, OWNER_SIGNAL, OWNER_NAMES);
  const internal = namedSignal(prepared, INTERNAL_SIGNAL, INTERNAL_NAMES);
  const auth = namedSignal(prepared, AUTH_SIGNAL, AUTH_NAMES);
  const isPublic = PUBLIC_SIGNAL.test(prepared);
  const signed = context.kind === 'webhook' &&
    SIGNATURE_SIGNAL.test(prepared);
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

// Any receiver may be the router (r, expressApp, v1, myApp):
// a whitelist of receiver names missed exactly the renamed
// routers an audit must inventory. Obvious non-routers (HTTP
// clients, caches, header/config stores) are excluded by name;
// everything else with a method + path literal is inventoried
// and classified, never assumed safe.
const NON_ROUTE_RECEIVERS = new Set([
  'axios', 'http', 'https', 'fetch', 'client', 'httpclient',
  'request', 'got', 'ky', 'superagent', 'xhr', 'res', 'resp',
  'response', 'req', 'headers', 'cache', 'map', 'config',
  'session', 'store', 'cookies', 'cookie', 'params', 'query',
  'localstorage', 'sessionstorage', 'db', 'redis', 'kv',
]);
const ROUTE_METHODS = 'get|post|put|patch|delete|all|head|options';
const ROUTE_CALL = new RegExp(
  '([A-Za-z_$][\\w$]*(?:\\s*(?:\\?\\.)?\\s*\\.\\s*[A-Za-z_$][\\w$]*)*)' +
  '\\s*(?:(?:\\?\\.|\\.)\\s*(' + ROUTE_METHODS + ')' +
  '|(?:\\?\\.)?\\[\\s*[\'"`](' + ROUTE_METHODS + ')[\'"`]\\s*\\])' +
  '\\s*(?:\\?\\.)?\\s*\\(\\s*' +
  '(?:([\'"`])(\\/[^\\\'"`]*)\\4' +
  '|\\[\\s*((?:[\'"`]\\/[^\\\'"`]*[\'"`]\\s*,?\\s*)+)\\])', 'gi');
const ROUTE_CHAIN_START = new RegExp(
  '([A-Za-z_$][\\w$]*(?:\\s*(?:\\?\\.)?\\s*\\.\\s*[A-Za-z_$][\\w$]*)*)' +
  '\\s*(?:\\?\\.)?\\s*\\.\\s*route\\s*\\(\\s*([\'"`])(\\/[^\\\'"`]*)\\2\\s*\\)',
  'gi');
const NEST_ROUTE = /@(Get|Post|Put|Patch|Delete|All)\s*\(\s*(?:(['"`])([^'"`]*)\2)?\s*\)/g;
const NEXT_HANDLER = /\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|\bexport\s+const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*(?::[^=;]+)?=/g;
// Flask/FastAPI decorators in Python sources:
// @app.route('/admin', methods=['POST']), @bp.get('/x'),
// @router.post('/x'). No methods= means GET (Flask default).
const PY_ROUTE = /@([A-Za-z_][\w.]*)\.(route|get|post|put|patch|delete|head|options)\s*\(\s*(['"])(\/[^'"]*)\3([^)]*)\)/g;
const MCP_TOOL = /\b(server|mcp|mcpServer|fastmcp)\s*(?:(?:\?\.|\.)\s*(?:tool|registerTool|addTool)|(?:\?\.)?\[\s*['"`](?:tool|registerTool|addTool)['"`]\s*\])\s*(?:\?\.)?\s*\(\s*(['"`])([^'"`]+)\2/g;
// FastMCP object form: server.addTool({ name: 'delete_user',
// parameters: {...}, execute: async (...) => {...} }).
const MCP_TOOL_OBJECT = /\b(server|mcp|mcpServer|fastmcp)\s*(?:\?\.|\.)\s*(?:addTool|registerTool|tool)\s*\(\s*\{/g;
const JOB_CALL = /\b(?:cron\.schedule|schedule\.scheduleJob|scheduleJob|agenda\.define|queue\.process|worker\.process|boss\.work)\s*\(\s*(?:(['"`])([^'"`]+)\1)?|new\s+(?:CronJob|Worker)\s*\(\s*(['"`])([^'"`]+)\3|@Cron\s*\(\s*(?:(['"`])([^'"`]+)\5|CronExpression\.[A-Z_]+)/g;
const INTERVAL_JOB = /\bsetInterval\s*\(/;
const JOB_FILE = /(cron|job|worker|schedul|queue)/i;

function normalizeReceiver(receiver) {
  return receiver.replace(/\s+/g, '').replace(/\?\./g, '.');
}
function isRouteReceiver(receiver) {
  const last = normalizeReceiver(receiver).split('.').pop().toLowerCase();
  return !NON_ROUTE_RECEIVERS.has(last);
}

function maskPhantomText(text) {
  const chars = [...text];
  const blank = (from, to) => {
    for (let i = from; i < to && i < chars.length; i++) {
      if (chars[i] !== '\n') chars[i] = ' ';
    }
  };
  const codeShaped = (content) =>
    /\b[\w$]+\s*(?:\?\.)?\s*(?:\.|\[)\s*['"]?(?:get|post|put|patch|delete|use|all|route|tool|registerTool|addTool)\b/.test(content) ||
    /@(Get|Post|Put|Patch|Delete|Controller)\s*\(/.test(content) ||
    /@[\w.]+\.(?:route|get|post|put|patch|delete)\s*\(/.test(content) ||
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

// Python text masking, length-preserving: # comments and
// triple-quoted strings (docstrings) are blanked so a
// '# requireAuth' comment or a docstring route example cannot
// classify or register. Single-line strings keep their content
// for route-path detection unless they are code-shaped (a
// string containing "@app.post('/fake')"), or blankStrings is
// set for classification chunks (string contents are not code;
// the literals admin/false/true survive like the JS masker).
function maskPythonText(text, blankStrings) {
  const chars = [...text];
  const blank = (from, to) => {
    for (let i = from; i < to && i < chars.length; i += 1) {
      if (chars[i] !== '\n') chars[i] = ' ';
    }
  };
  const codeShaped = (content) =>
    /@[\w.]+\.(?:route|get|post|put|patch|delete)\s*\(/.test(content) ||
    /\b[\w$]+\s*\.\s*(?:get|post|put|patch|delete|use|all|route|tool)\b/
      .test(content);
  let i = 0;
  while (i < text.length) {
    const char = text[i];
    if (char === '#') {
      const end = text.indexOf('\n', i);
      const stop = end === -1 ? text.length : end;
      blank(i, stop);
      i = stop;
    } else if (char === "'" || char === '"') {
      const prefix = /([A-Za-z]{0,3})$/
        .exec(text.slice(Math.max(0, i - 3), i));
      const raw = prefix && /r/i.test(prefix[1]) &&
        !/[\w]/.test(text[i - prefix[1].length - 1] || '');
      const triple = text.startsWith(char.repeat(3), i);
      if (triple) {
        const close = text.indexOf(char.repeat(3), i + 3);
        const contentEnd = close === -1 ? text.length : close;
        blank(i + 3, contentEnd);
        i = close === -1 ? text.length : close + 3;
      } else {
        let j = i + 1;
        while (j < text.length && text[j] !== char &&
            text[j] !== '\n') {
          if (text[j] === '\\' && !raw) j += 1;
          j += 1;
        }
        const content = text.slice(i + 1, j);
        if ((blankStrings &&
            !['admin', 'false', 'true'].includes(content)) ||
            (!blankStrings && codeShaped(content))) {
          blank(i + 1, j);
        }
        i = j + 1;
      }
    } else {
      i += 1;
    }
  }
  return chars.join('');
}


// Astro endpoints live in frontmatter (--- ... ---) between the
// fences; the template and client <script> below are not server
// entry points. Svelte/Vue components carry code in <script>
// blocks (SSR + client); template/style text is blanked so
// markup cannot register phantom routes. Length- and
// line-preserving, like the other masks. An unclosed fence or
// script block is kept to EOF: inspected, never silently
// dropped.
function componentServerText(relative, text) {
  const chars = [...text];
  for (let i = 0; i < chars.length; i += 1) {
    if (chars[i] !== '\n') chars[i] = ' ';
  }
  const keep = (from, to) => {
    for (let i = from; i < to && i < text.length; i += 1) {
      chars[i] = text[i];
    }
  };
  if (/\.astro$/i.test(relative)) {
    const open = /^---[^\S\n]*\r?\n/.exec(text);
    if (open) {
      const rest = text.slice(open[0].length);
      const close = /^---[^\S\n]*\r?$/m.exec(rest);
      keep(open[0].length,
        close ? open[0].length + close.index : text.length);
    }
    return chars.join('');
  }
  const openPattern = /<script\b[^>]*>/gi;
  let match;
  while ((match = openPattern.exec(text)) !== null) {
    const contentStart = match.index + match[0].length;
    const close = /<\/script\s*>/i.exec(text.slice(contentStart));
    const contentEnd = close ? contentStart + close.index
      : text.length;
    keep(contentStart, contentEnd);
    if (!close) break;
    openPattern.lastIndex = contentEnd + close[0].length;
  }
  return chars.join('');
}


// Framework surfaces beside a clean Express route used to exit
// 0 uninventoried: Remix action/loader, Lambda handler, tRPC
// procedures, WebSocket connection, queue consumers,
// Cloudflare/Bun/Deno fetch/serve, Vercel api/*.js default
// exports, Firebase onRequest, TanStack createServerFn, and
// GraphQL Mutation/Query/Subscription resolvers. Each is
// inventoried and classified like a route (ungated is
// review-required; queue consumers are jobs/internal), never
// silent. Heuristic limits are named in the report limits:
// dynamic/generated registration, SDL type definitions, and
// handlers assembled through variables can still be missed.
function frameworkRegistrations(relative, lines) {
  const text = lines.join('\n');
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') starts.push(i + 1);
  }
  const locate = (offset) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (starts[mid] <= offset) lo = mid; else hi = mid - 1;
    }
    return { index: lo, column: offset - starts[lo] };
  };
  // Template-literal ranges (GraphQL SDL, code samples) are not
  // registrations.
  const templateRanges = [];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] !== '`') continue;
    let j = i + 1;
    while (j < text.length) {
      if (text[j] === '\\') { j += 2; continue; }
      if (text[j] === '$' && text[j + 1] === '{') {
        let depth = 1;
        j += 2;
        while (j < text.length && depth > 0) {
          if (text[j] === '{') depth += 1;
          else if (text[j] === '}') depth -= 1;
          j += 1;
        }
        continue;
      }
      if (text[j] === '`') break;
      j += 1;
    }
    templateRanges.push([i, Math.min(j + 1, text.length)]);
    i = j;
  }
  const inTemplate = (offset) => templateRanges.some(
    ([from, to]) => from < offset && offset < to);
  const registrations = [];
  const add = (offset, kind, method, name, dedupeKey) => {
    if (offset < 0 || inTemplate(offset)) return;
    registrations.push({ ...locate(offset), kind, method, name,
      receiver: null, ...(dedupeKey ? { dedupeKey } : {}) });
  };
  const fileHandlerKey = (method) =>
    'file-handler|' + method + '|' + relative;
  let match;

  // Remix route modules: action mutates, loader reads.
  if (/(^|\/)routes\//.test(relative) &&
      /\.(js|mjs|cjs|jsx|ts|tsx|mts|cts)$/i.test(relative)) {
    const remix =
      /\bexport\s+(?:async\s+function|const|let|var)\s+(action|loader)\b/g;
    while ((match = remix.exec(text)) !== null) {
      add(match.index, 'http-route',
        match[1] === 'action' ? 'POST' : 'GET', relative,
        fileHandlerKey(match[1] === 'action' ? 'POST' : 'GET'));
    }
  }
  // Lambda handlers.
  const lambdaPatterns = [
    /\bexports\s*\.\s*handler\s*=/g,
    /\bmodule\s*\.\s*exports\s*\.\s*handler\s*=/g,
    /\bexport\s+(?:async\s+function|const|let|var)\s+handler\b/g,
    /\bmodule\s*\.\s*exports\s*=\s*\{[^}]*\bhandler\b/g,
  ];
  for (const pattern of lambdaPatterns) {
    while ((match = pattern.exec(text)) !== null) {
      add(match.index, 'http-route', 'ALL', relative,
        fileHandlerKey('ALL'));
    }
  }
  // tRPC procedures: publicProcedure.mutation is ungated until a
  // gate inside proves otherwise; protected/admin procedures
  // classify by their procedure signal in the chunk.
  const trpc =
    /\b(public|protected|admin|authed|authenticated|private)Procedure\b/g;
  while ((match = trpc.exec(text)) !== null) {
    const lookahead = text.slice(match.index, match.index + 600);
    const call = /\.\s*(mutation|query)\s*\(/.exec(lookahead);
    if (!call) continue;
    // A semicolon before .mutation means this procedure value
    // was stored, not chained into a resolver here.
    if (lookahead.slice(0, call.index).includes(';')) continue;
    const before = text.slice(Math.max(0, match.index - 100),
      match.index);
    const key = /([A-Za-z_$][\w$]*)\s*:\s*$/.exec(before);
    add(match.index, 'http-route',
      call[1] === 'mutation' ? 'POST' : 'GET',
      key ? key[1] : match[1] + 'Procedure.' + call[1]);
  }
  // WebSocket connection/upgrade handlers.
  const websocket =
    /([A-Za-z_$][\w$]*)\s*\.\s*on\s*\(\s*(['"`])(connection|upgrade)\2/g;
  while ((match = websocket.exec(text)) !== null) {
    if (!/(ws|socket|websocket|io|server)/i.test(match[1])) {
      continue;
    }
    add(match.index, 'http-route', 'ALL',
      'websocket:' + match[3]);
  }
  // Queue consumers are background jobs (internal), inventoried
  // like cron/queue.process rather than silent.
  const queue =
    /\b([A-Za-z_$][\w$]*)\s*\.\s*consume\s*\(\s*(?:(['"`])([^'"`]+)\2|([A-Za-z_$][\w$]*))/g;
  while ((match = queue.exec(text)) !== null) {
    if (!/(channel|queue|consumer|broker|amqp|mq)/i
        .test(match[1])) continue;
    add(match.index, 'job', undefined,
      match[3] || match[4] || 'queue consumer');
  }
  // Cloudflare/Bun/Deno fetch and serve handlers.
  const fetchExport = /\bexport\s+default\s*\{/g;
  while ((match = fetchExport.exec(text)) !== null) {
    const lookahead = text.slice(match.index, match.index + 400);
    if (/\bfetch\s*(?:\(|:|,|\})/.test(lookahead)) {
      add(match.index, 'http-route', 'ALL', relative,
        fileHandlerKey('ALL'));
    }
  }
  const serve = /\b(?:Bun|Deno)\s*\.\s*serve\s*\(/g;
  while ((match = serve.exec(text)) !== null) {
    add(match.index, 'http-route', 'ALL', relative,
      fileHandlerKey('ALL'));
  }
  const fetchListener =
    /\baddEventListener\s*\(\s*(['"`])fetch\1\s*,/g;
  while ((match = fetchListener.exec(text)) !== null) {
    add(match.index, 'http-route', 'ALL', relative,
      fileHandlerKey('ALL'));
  }
  // Vercel api/*.js default-export handlers (pages/api and
  // app/api shapes dedupe against this by file-handler key).
  if (/(^|\/)api\/[^/]+\.[^.]+$/.test(relative)) {
    const vercel =
      /\bexport\s+default\s+(?:async\s+function|function|\(|[A-Za-z_$][\w$]*\s*(?:;|$))/gm;
    while ((match = vercel.exec(text)) !== null) {
      add(match.index, 'http-route', 'ALL', relative,
        fileHandlerKey('ALL'));
    }
  }
  // Firebase onRequest (v1 functions.https.onRequest and v2
  // bare onRequest from firebase-functions).
  const firebase =
    /(?:\bfunctions\s*\.\s*https\s*\.\s*)?\bonRequest\s*\(/g;
  while ((match = firebase.exec(text)) !== null) {
    const before = text.slice(Math.max(0, match.index - 100),
      match.index);
    const named = /(?:exports\s*\.\s*|(?:const|let|var)\s+)([A-Za-z_$][\w$]*)\s*=\s*$/
      .exec(before);
    add(match.index, 'http-route', 'ALL',
      named ? named[1] : relative);
  }
  // TanStack Start server functions.
  const serverFn = /\bcreateServerFn\s*\(/g;
  while ((match = serverFn.exec(text)) !== null) {
    const lookahead = text.slice(match.index, match.index + 300);
    const methodMatch =
      /\bmethod\s*:\s*(['"`])(GET|POST|PUT|PATCH|DELETE)\1/i
        .exec(lookahead);
    const before = text.slice(Math.max(0, match.index - 100),
      match.index);
    const named = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*$/
      .exec(before);
    add(match.index, 'http-route',
      methodMatch ? methodMatch[2].toUpperCase() : 'ALL',
      named ? named[1] : relative);
  }
  // GraphQL resolver maps: Mutation/Query/Subscription blocks
  // with function-valued top-level keys. SDL inside template
  // literals is skipped above.
  const graphqlBlocks = [
    /\b(Mutation|Query|Subscription)\s*:\s*\{/g,
    /\b(?:const|let|var)\s+(Mutation|Query|Subscription)\s*(?::[^=]+)?=\s*\{/g,
  ];
  for (const pattern of graphqlBlocks) {
    while ((match = pattern.exec(text)) !== null) {
      if (inTemplate(match.index)) continue;
      const bodyOpen = match.index + match[0].length - 1;
      const bodyClose = matchingClose(text, bodyOpen, '{', '}');
      const body = text.slice(bodyOpen + 1, bodyClose);
      const depths = new Array(body.length).fill(0);
      let depth = 0;
      for (let i = 0; i < body.length; i += 1) {
        depths[i] = depth;
        if ('([{'.includes(body[i])) depth += 1;
        else if (')]}'.includes(body[i])) depth -= 1;
      }
      const keyPattern =
        /([A-Za-z_$][\w$]*)\s*(\(|:)/g;
      let keyMatch;
      while ((keyMatch = keyPattern.exec(body)) !== null) {
        if (depths[keyMatch.index] !== 0) continue;
        const key = keyMatch[1];
        if (['async', 'function', 'return', 'if', 'for', 'while']
            .includes(key)) continue;
        const after = body.slice(
          keyMatch.index + keyMatch[0].length);
        const isResolver = keyMatch[2] === '('
          ? /^\s*\((?:[^()]|\([^()]*\))*\)\s*\{/.test(
              body.slice(keyMatch.index + keyMatch[0].length - 1))
          : /^\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>|[a-z_$][\w$]*\s*(?:,|\}|$))/
              .test(after);
        if (!isResolver) continue;
        add(bodyOpen + 1 + keyMatch.index, 'http-route',
          match[1] === 'Mutation' ? 'POST'
            : match[1] === 'Query' ? 'GET' : 'ALL',
          match[1] + '.' + key);
      }
    }
  }
  return registrations;
}

// Dynamic registration shapes beside a clean route used to
// exit 0 uninventoried. Recoverable literal forms —
// app["po"+"st"]('/pay'), (app.post)('/pay'), a destructured
// or aliased post('/pay'), app.post.bind/call/apply and
// Reflect.apply(app.post, ...) with a literal path — are
// inventoried and classified like a direct route call.
// Unrecoverable forms — app[m]('/pay'), spread route args,
// server.tool(name), eval/Function registration — are named
// gaps, never silent.
function dynamicRegistrations(relative, lines) {
  const text = lines.join('\n');
  const code = maskCommentsAndStrings(text);
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') starts.push(i + 1);
  }
  const locate = (offset) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (starts[mid] <= offset) lo = mid; else hi = mid - 1;
    }
    return { index: lo, column: offset - starts[lo] };
  };
  const registrations = [];
  const gaps = [];
  const seenGaps = new Set();
  const gap = (offset, shape) => {
    const at = locate(offset);
    const key = at.index + '|' + shape;
    if (seenGaps.has(key)) return;
    seenGaps.add(key);
    gaps.push({ scope: relative,
      reason: 'dynamic registration (' + shape + ') at line ' +
        (at.index + 1) + '; entry points registered this way ' +
        'are not inventoried — trace them manually' });
  };
  const addRoute = (offset, receiver, method, routePath) => {
    if (!isRouteReceiver(receiver)) return;
    if (!ROUTE_METHODS.split('|').includes(method.toLowerCase())) {
      return;
    }
    registrations.push({ ...locate(offset), kind: 'http-route',
      method: method.toUpperCase(), name: routePath,
      receiver: normalizeReceiver(receiver) });
  };
  const RECEIVER =
    '([A-Za-z_$][\\w$]*(?:\\s*(?:\\?\\.)?\\s*\\.\\s*[A-Za-z_$][\\w$]*)*)';
  let match;
  // app["po" + "st"]('/pay', handler)
  const concatMethod = new RegExp(RECEIVER +
    '\\s*\\[\\s*((?:[\'"`][a-z]+[\'"`]\\s*\\+\\s*)+[\'"`][a-z]+[\'"`])' +
    '\\s*\\]\\s*\\(\\s*([\'"`])(\\/[^\\\'"`]*)\\3', 'gi');
  while ((match = concatMethod.exec(text)) !== null) {
    const method = [...match[2].matchAll(/['"`]([a-z]+)['"`]/gi)]
      .map((part) => part[1]).join('');
    addRoute(match.index, match[1], method, match[4]);
  }
  // (app.post)('/pay', handler) and the comma form
  // (0, app.post)('/pay', handler)
  const parenthesized = new RegExp(
    '\\(\\s*(?:0\\s*,\\s*)?\\(?\\s*' + RECEIVER +
    '\\s*\\.\\s*(' + ROUTE_METHODS + ')\\s*\\)\\s*\\)?\\s*' +
    '\\(\\s*([\'"`])(\\/[^\\\'"`]*)\\3', 'gi');
  while ((match = parenthesized.exec(text)) !== null) {
    addRoute(match.index, match[1], match[2], match[4]);
  }
  // app.post.bind(app)('/pay', handler)
  const bound = new RegExp(RECEIVER + '\\s*\\.\\s*(' +
    ROUTE_METHODS + ')\\s*\\.\\s*bind\\s*\\([^)]*\\)\\s*' +
    '\\(\\s*([\'"`])(\\/[^\\\'"`]*)\\3', 'gi');
  while ((match = bound.exec(text)) !== null) {
    addRoute(match.index, match[1], match[2], match[4]);
  }
  // app.post.call(app, '/pay', handler) /
  // app.post.apply(app, ['/pay', handler])
  const called = new RegExp(RECEIVER + '\\s*\\.\\s*(' +
    ROUTE_METHODS + ')\\s*\\.\\s*(call|apply)\\s*\\(\\s*[^,)]+,\\s*' +
    '(?:\\[\\s*)?([\'"`])(\\/[^\\\'"`]*)\\4', 'gi');
  while ((match = called.exec(text)) !== null) {
    addRoute(match.index, match[1], match[2], match[5]);
  }
  // Reflect.apply(app.post, app, ['/pay', handler])
  const reflected = new RegExp(
    '\\bReflect\\s*\\.\\s*apply\\s*\\(\\s*' + RECEIVER +
    '\\s*(?:\\.\\s*(' + ROUTE_METHODS + ')' +
    '|\\[\\s*[\'"`](' + ROUTE_METHODS + ')[\'"`]\\s*\\])' +
    '\\s*,\\s*[^,)]+,\\s*\\[\\s*([\'"`])(\\/[^\\\'"`]*)\\4', 'gi');
  while ((match = reflected.exec(text)) !== null) {
    addRoute(match.index, match[1], match[2] || match[3], match[5]);
  }
  // Reflect.get(app, 'post')('/pay', handler): the literal
  // method name and path recover like a direct call. A
  // non-literal method or path is a named gap below.
  const reflectGet = new RegExp(
    '\\bReflect\\s*\\.\\s*get\\s*\\(\\s*' + RECEIVER +
    '\\s*,\\s*([\'"`])(' + ROUTE_METHODS + ')\\2\\s*\\)\\s*' +
    '\\(\\s*([\'"`])(\\/[^\\\'"`]*)\\4', 'gi');
  while ((match = reflectGet.exec(text)) !== null) {
    addRoute(match.index, match[1], match[3], match[5]);
  }
  const reflectGetTool = new RegExp(
    '\\bReflect\\s*\\.\\s*get\\s*\\(\\s*' +
    '(server|mcp|mcpServer|fastmcp)\\s*,\\s*([\'"`])' +
    '(?:tool|registerTool|addTool)\\2\\s*\\)\\s*' +
    '\\(\\s*([\'"`])([^\\\'"`]+)\\3', 'g');
  while ((match = reflectGetTool.exec(text)) !== null) {
    registrations.push({ ...locate(match.index),
      kind: 'mcp-tool', name: match[4], receiver: null });
  }
  // Destructured / aliased route methods:
  // const { post, get: fetchRoute } = app; post('/pay', h)
  // const register = app.post; register('/pay', h)
  // const register = app.post.bind(app); register('/pay', h)
  const aliases = new Map();
  const destructure = new RegExp(
    '\\{([^{}]*)\\}\\s*=\\s*' + RECEIVER + '\\b', 'g');
  while ((match = destructure.exec(code)) !== null) {
    if (!isRouteReceiver(match[2]) &&
        !/^(server|mcp|mcpServer|fastmcp)$/.test(match[2])) continue;
    for (const part of match[1].split(',')) {
      const pair = new RegExp(
        '^\\s*(' + ROUTE_METHODS +
        '|tool|registerTool|addTool)\\s*(?::\\s*([A-Za-z_$][\\w$]*))?\\s*$',
        'i').exec(part);
      if (pair) {
        aliases.set(pair[2] || pair[1], pair[1].toLowerCase());
      }
    }
  }
  const assigned = new RegExp(
    '(?<![\\w$.])([A-Za-z_$][\\w$]*)\\s*=\\s*' + RECEIVER +
    '\\s*(?:\\.\\s*(' + ROUTE_METHODS + '|tool|registerTool|addTool)' +
    '|\\[\\s*[\'"`](' + ROUTE_METHODS +
    '|tool|registerTool|addTool)[\'"`]\\s*\\])' +
    '(?:\\s*\\.\\s*bind\\s*\\([^)]*\\))?(?![\\w$])', 'gi');
  while ((match = assigned.exec(code)) !== null) {
    if (isRouteReceiver(match[2]) ||
        /^(server|mcp|mcpServer|fastmcp)$/.test(match[2])) {
      aliases.set(match[1], (match[3] || match[4]).toLowerCase());
    }
  }
  for (const [alias, method] of aliases) {
    const aliasCall = new RegExp(
      '(?<![\\w$.])' + alias +
      '\\s*\\(\\s*([\'"`])([^\\\'"`]+)\\1', 'g');
    while ((match = aliasCall.exec(text)) !== null) {
      if (/^(tool|registertool|addtool)$/.test(method)) {
        registrations.push({ ...locate(match.index),
          kind: 'mcp-tool', name: match[2], receiver: null });
      } else if (match[2].startsWith('/')) {
        addRoute(match.index, 'app', method, match[2]);
      }
    }
    const aliasDynamic = new RegExp(
      '(?<![\\w$.])' + alias + '\\s*\\(\\s*(?:\\.\\.\\.|' +
      '(?![\'"`]))', 'g');
    while ((match = aliasDynamic.exec(code)) !== null) {
      if (!/^\s*\)/.test(code.slice(match.index + match[0].length))) {
        gap(match.index, 'aliased ' + method +
          ' called with a non-literal argument');
      }
    }
  }
  // app[m]('/pay', handler): computed method, not a literal.
  // The loop form app[m](p, handler) is the same gap when
  // the bracket or receiver names a route registration
  // (a generic handlers[action](req) dispatch is not).
  const computed = new RegExp(RECEIVER +
    '\\s*\\[\\s*([^\\]]+)\\]\\s*\\(\\s*([\'"`]\\/|[^\\s)])', 'g');
  while ((match = computed.exec(text)) !== null) {
    const bracket = match[2].trim();
    if (/^['"`](?:get|post|put|patch|delete|all|head|options)['"`]$/i
        .test(bracket)) continue;
    if (/^(?:['"`][a-z]+['"`]\s*\+\s*)+['"`][a-z]+['"`]$/i
        .test(bracket)) continue;
    const literalPath = /^['"`]\//.test(match[3]);
    const routeShaped = literalPath ||
      /^(m|method|verb|httpMethod)$/.test(bracket) ||
      /^(app|router|server|expressApp|myApp)$/i
        .test(normalizeReceiver(match[1]).split('.').pop());
    if (routeShaped && isRouteReceiver(match[1])) {
      gap(match.index, 'computed route method ' +
        match[1] + '[' + bracket.slice(0, 40) + ']');
    }
  }
  // app.post(path, handler): a mutating registration whose
  // path is not a literal (variable, member, call,
  // concatenation, interpolated template, mixed array)
  // cannot be inventoried or classified — named gap, never
  // silent beside a clean route. Literal paths, literal
  // path arrays and spread args (gapped below) are not
  // double-counted; known HTTP-client receivers stay out.
  const mutatingCall = new RegExp(RECEIVER +
    '\\s*(?:\\?\\.)?\\s*\\.\\s*(post|put|patch|delete|all)' +
    '\\s*(?:\\?\\.)?\\s*\\(', 'gi');
  while ((match = mutatingCall.exec(text)) !== null) {
    if (!isRouteReceiver(match[1])) continue;
    const rest = text.slice(match.index + match[0].length);
    const first = rest.trimStart();
    if (!first || first.startsWith(')') ||
        first.startsWith('...')) continue;
    let dynamicPath = false;
    if (/^['"`]/.test(first)) {
      const quote = first[0];
      const end = first.indexOf(quote, 1);
      const literal = end === -1 ? first : first.slice(0, end + 1);
      dynamicPath = literal.includes('${') ||
        /^\s*\+/.test(first.slice(literal.length));
    } else if (first.startsWith('[')) {
      const close = matchingClose(first, 0, '[', ']');
      const inside = first.slice(1, close);
      const residue = inside
        .replace(/(['"`])\/[^'"`]*\1/g, '')
        .replace(/[\s,]/g, '');
      dynamicPath = Boolean(residue);
    } else {
      dynamicPath = true;
    }
    if (dynamicPath) {
      gap(match.index, 'non-literal route path in ' +
        normalizeReceiver(match[1]) + '.' +
        match[2].toLowerCase() + '(...)');
    }
  }
  // (0, app.post)(path, handler): comma form, dynamic path.
  const commaDynamic = new RegExp(
    '\\(\\s*0\\s*,\\s*' + RECEIVER + '\\s*\\.\\s*(?:' +
    ROUTE_METHODS + ')\\s*\\)\\s*\\(\\s*(?![\'"`]\\/)', 'gi');
  while ((match = commaDynamic.exec(text)) !== null) {
    if (isRouteReceiver(match[1]) &&
        !/^\s*\)/.test(text.slice(match.index + match[0].length))) {
      gap(match.index, 'non-literal route path in ' +
        '(0, ' + normalizeReceiver(match[1]) + '.*)(...)');
    }
  }
  // Reflect.get(app, method)('/pay', ...) and
  // Reflect.get(app, 'post')(path, ...): one half literal
  // is not recoverable — named gap.
  const reflectDynamic = new RegExp(
    '\\bReflect\\s*\\.\\s*get\\s*\\(\\s*' + RECEIVER +
    '\\s*,\\s*([^)]*)\\)\\s*\\(\\s*([^\\s)])', 'g');
  while ((match = reflectDynamic.exec(text)) !== null) {
    const methodArg = match[2].trim();
    const literalMethod =
      /^(['"`])(get|post|put|patch|delete|all|head|options|tool|registerTool|addTool)\1$/i
        .exec(methodArg);
    const literalArg = /^['"`]/.test(match[3]);
    if (literalMethod && literalArg) continue;
    const receiverName = normalizeReceiver(match[1])
      .split('.').pop();
    const routeShaped = Boolean(literalMethod) ||
      /^(app|router|server|expressApp|myApp|mcp|mcpServer|fastmcp)$/i
        .test(receiverName);
    if (routeShaped && (isRouteReceiver(match[1]) ||
        /^(server|mcp|mcpServer|fastmcp)$/
          .test(normalizeReceiver(match[1])))) {
      gap(match.index, 'Reflect.get registration with a ' +
        'non-literal method or path');
    }
  }
  // routes.forEach(r => app.post(r.path, handler)): a
  // registration inside a forEach callback is data-driven
  // (count, paths and gates come from the array), so it is
  // a named gap even when one literal call is visible.
  // A forEach that registers nothing stays clean.
  const forEachCall = /\.forEach\s*(?:\?\.)?\s*\(/g;
  while ((match = forEachCall.exec(code)) !== null) {
    const open = match.index + match[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    const body = text.slice(open + 1, close);
    if (new RegExp('[A-Za-z_$][\\w$]*\\s*(?:\\?\\.)?\\s*' +
        '(?:\\.\\s*(?:' + ROUTE_METHODS +
        '|use|tool|registerTool|addTool)\\s*(?:\\?\\.)?\\s*\\(' +
        '|\\[[^\\]]+\\]\\s*\\()').test(body) ||
        /\bReflect\s*\.\s*get\s*\(/.test(body)) {
      gap(match.index, 'registration inside forEach loop');
    }
  }
  // require('./routes')(app): a registrar module invoked
  // with the app/router/server registers routes this file
  // does not name (conditionally, from data, or in a file
  // the scan may not reach) — named gap. A config/middleware
  // factory (require('./config')(app)) and a bare
  // require('./routes') are not registrar invocations.
  const APP_ARG =
    '(?:app|router|server|expressApp|myApp|mcp|mcpServer|fastmcp)';
  const routeSpecifier =
    /(?:route|router|tool|handler|endpoint)/i;
  const registrarCall = new RegExp(
    '(?<![\\w$.])require\\s*\\(\\s*([\'"`])([^\\\'"`]+)\\1\\s*\\)' +
    '\\s*\\(\\s*' + APP_ARG + '\\b', 'g');
  while ((match = registrarCall.exec(text)) !== null) {
    if (routeSpecifier.test(match[2])) {
      gap(match.index, 'registrar invocation require(\'' +
        match[2].slice(0, 60) + '\')(app)');
    }
  }
  const registrarNames = new Set();
  const registrarAssign = new RegExp(
    '(?<![\\w$.])([A-Za-z_$][\\w$]*)\\s*=\\s*require\\s*' +
    '\\(\\s*([\'"`])([^\\\'"`]+)\\2\\s*\\)', 'g');
  while ((match = registrarAssign.exec(text)) !== null) {
    if (routeSpecifier.test(match[3])) {
      registrarNames.add(match[1]);
    }
  }
  const registrarImport =
    /\bimport\s+([A-Za-z_$][\w$]*)\s+from\s+(['"`])([^'"`]+)\2/g;
  while ((match = registrarImport.exec(text)) !== null) {
    if (routeSpecifier.test(match[3])) {
      registrarNames.add(match[1]);
    }
  }
  for (const name of registrarNames) {
    const call = new RegExp(
      '(?<![\\w$.])' + name + '\\s*\\(\\s*' + APP_ARG + '\\b', 'g');
    while ((match = call.exec(text)) !== null) {
      gap(match.index, 'registrar invocation ' + name + '(app)');
    }
  }
  // Spread route/tool args: app.post(...args),
  // app.post('/pay', ...handlers), server.tool(...args).
  const spread = new RegExp(RECEIVER + '\\s*\\.\\s*(?:' +
    ROUTE_METHODS + '|use|tool|registerTool|addTool)' +
    '\\s*\\([^;{]*?\\.\\.\\.', 'gi');
  while ((match = spread.exec(text)) !== null) {
    if (isRouteReceiver(match[1]) ||
        /^(server|mcp|mcpServer|fastmcp)$/.test(match[1])) {
      gap(match.index, 'spread registration arguments');
    }
  }
  // server.tool(name, ...): dynamic MCP tool name (also
  // concatenated / interpolated / object-form name: variable).
  const dynamicTool = new RegExp(
    '\\b(server|mcp|mcpServer|fastmcp)\\s*\\.\\s*' +
    '(?:tool|registerTool|addTool)\\s*\\(\\s*(?![\\s\'"`{])', 'g');
  while ((match = dynamicTool.exec(code)) !== null) {
    gap(match.index, 'dynamic MCP tool name');
  }
  const concatTool = new RegExp(
    '\\b(server|mcp|mcpServer|fastmcp)\\s*\\.\\s*' +
    '(?:tool|registerTool|addTool)\\s*\\(\\s*(?:[\'"`][^\\\'"`]*[\'"`]\\s*\\+|`[^`]*\\$\\{)',
    'g');
  while ((match = concatTool.exec(text)) !== null) {
    gap(match.index, 'dynamic MCP tool name');
  }
  const objectTool = new RegExp(
    '\\b(server|mcp|mcpServer|fastmcp)\\s*\\.\\s*' +
    '(?:tool|registerTool|addTool)\\s*\\(\\s*\\{[^}]{0,400}?' +
    '\\bname\\s*:\\s*(?![\'"`])', 'g');
  while ((match = objectTool.exec(code)) !== null) {
    gap(match.index, 'dynamic MCP tool name');
  }
  // eval/Function registration: code assembled at runtime
  // can register anything; named, never inventoried.
  const dynamicCode =
    /(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(|(?<![\w$.])Function\s*\(/g;
  while ((match = dynamicCode.exec(code)) !== null) {
    if (/\bfunction\s*$/.test(code.slice(0, match.index))) continue;
    gap(match.index, 'eval/Function dynamic code');
  }
  return { registrations, gaps };
}

function scanFile(relative, text) {
  const isPython = /\.py$/i.test(relative);
  const isComponent = /\.(astro|svelte|vue)$/i.test(relative);
  const lines = (isPython ? maskPythonText(text, false)
    : maskPhantomText(isComponent
      ? componentServerText(relative, text) : text)).split('\n');
  const registrations = [];
  const scanGaps = [];
  // Nest @Controller prefixes every route decorator below it in
  // the file (last prefix seen wins). Array prefixes inventory
  // each prefix; a dynamic prefix is named <dynamic> so its
  // routes are never mistaken for conventionally public paths.
  let controllerPrefixes = [''];
  const push = (reg) => registrations.push(reg);

  lines.forEach((line, index) => {
    if (isCommentLine(line)) return;
    const controller = line.match(
      /@Controller\s*\(\s*(?:\[([^\]]*)\]|\{[^}]*\bpath\s*:\s*(?:\[([^\]]*)\]|(['"`])([^'"`]*)\3)|(['"`])([^'"`]*)\5)?/);
    if (controller && !isPython) {
      const arrayText = controller[1] || controller[2];
      if (arrayText !== undefined) {
        const prefixes = [...arrayText.matchAll(/(['"`])([^'"`]*)\1/g)]
          .map((m) => m[2].replace(/^\/+|\/+$/g, ''));
        const rest = arrayText.replace(/(['"`])[^'"`]*\1/g, '')
          .replace(/[\s,]/g, '');
        controllerPrefixes = prefixes.length && !rest
          ? prefixes : ['<dynamic>'];
      } else if (controller[4] !== undefined ||
          controller[6] !== undefined) {
        controllerPrefixes = [(controller[4] || controller[6] || '')
          .replace(/^\/+|\/+$/g, '')];
      } else if (/@Controller\s*\(\s*\)/.test(line)) {
        controllerPrefixes = [''];
      } else {
        controllerPrefixes = ['<dynamic>'];
      }
      return;
    }
    // Formatter style: the call opens on one line and the path,
    // method, or tool name lands on the next (app.post\n('/x'),
    // app\n.post('/x'), app.post(\n'/x')). Probe joined lines,
    // but only registrations starting on this line count, so a
    // following registration is never double-counted.
    const nextLine = lines[index + 1] || '';
    const needsJoin =
      /\.\s*(?:get|post|put|patch|delete|all|head|options|use|tool|registerTool|addTool|route)\s*(?:\(\s*)?$/.test(line) ||
      /\.\s*$/.test(line) ||
      (/^\s*[A-Za-z_$][\w$]*\s*$/.test(line) &&
        /^\s*\./.test(nextLine)) ||
      /@[\w.]+\.(?:route|get|post|put|patch|delete)\s*\(\s*$/.test(line);
    const probe = needsJoin
      ? [line, nextLine, lines[index + 2] || ''].join(' ')
      : line;
    const startsHere = (match) => match.index < line.length ||
      (needsJoin && match.index <= line.length + 1);

    // JS/TS route shapes only (!isPython guards below): in a
    // Python file the same text (@app.post) is the Flask/FastAPI
    // decorator below, and running both parsers inventoried it
    // twice with divergent verdicts.
    let match;
    // Fastify-style route({ method: 'POST', url: '/transfer' })
    // on any receiver; the object may span lines.
    const fastifyPattern =
      /([A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\.\s*route\s*\(\s*\{/g;
    while (!isPython && (match = fastifyPattern.exec(probe)) !== null) {
      if (!startsHere(match) || !isRouteReceiver(match[1])) continue;
      const window = lines.slice(index, index + 10).join(' ');
      const methodMatch = window.match(
        /\bmethod\s*:\s*(?:\[\s*)?(['"`])(GET|POST|PUT|PATCH|DELETE|ALL|HEAD|OPTIONS)\1/i);
      const urlMatch = window.match(
        /\b(?:url|path)\s*:\s*(['"`])(\/[^'"`]*)\1/);
      if (methodMatch && urlMatch) {
        push({ index, column: match.index, kind: 'http-route',
          method: methodMatch[2].toUpperCase(), name: urlMatch[2],
          receiver: normalizeReceiver(match[1]) });
      }
    }
    // Route chains: router.route('/x').get(h).post(h) — every
    // chained method, same line or on following '.' lines.
    ROUTE_CHAIN_START.lastIndex = 0;
    while (!isPython && (match = ROUTE_CHAIN_START.exec(probe)) !== null) {
      if (!startsHere(match) || !isRouteReceiver(match[1])) continue;
      const receiver = normalizeReceiver(match[1]);
      const routePath = match[3];
      const methods = [];
      const rest = probe.slice(match.index + match[0].length);
      const chainPattern = new RegExp(
        '^\\s*(?:\\.\\s*(' + ROUTE_METHODS + ')\\s*\\()', 'i');
      let segment = rest;
      for (;;) {
        const chained = chainPattern.exec(segment);
        if (chained) {
          methods.push(chained[1].toUpperCase());
          // Skip this call's argument list (balanced parens) so
          // a .post inside a handler is not a chained method.
          let depth = 1;
          let i = chained[0].length;
          while (i < segment.length && depth > 0) {
            if (segment[i] === '(') depth += 1;
            else if (segment[i] === ')') depth -= 1;
            i += 1;
          }
          segment = segment.slice(i);
          continue;
        }
        break;
      }
      if (!methods.length) {
        for (let look = index + 1;
            look < Math.min(lines.length, index + 8); look += 1) {
          const cont = new RegExp(
            '^\\s*\\.\\s*(' + ROUTE_METHODS + ')\\s*\\(', 'i')
            .exec(lines[look]);
          if (!cont) break;
          methods.push(cont[1].toUpperCase());
        }
      }
      for (const method of methods) {
        push({ index, column: match.index, kind: 'http-route',
          method, name: routePath, receiver });
      }
    }
    // Direct route calls, every match on the line, array paths
    // inventorying each literal path.
    ROUTE_CALL.lastIndex = 0;
    while (!isPython && (match = ROUTE_CALL.exec(probe)) !== null) {
      if (!startsHere(match) || !isRouteReceiver(match[1])) continue;
      const method = (match[2] || match[3]).toUpperCase();
      const paths = match[5] !== undefined ? [match[5]]
        : [...match[6].matchAll(/(['"`])(\/[^'"`]*)\1/g)]
          .map((m) => m[2]);
      for (const routePath of paths) {
        push({ index, column: match.index, kind: 'http-route',
          method, name: routePath,
          receiver: normalizeReceiver(match[1]) });
      }
    }
    // Mount handlers: app.use('/transfer', handler) is an entry
    // point for every method. A use() whose arguments are only
    // gates (app.use('/admin', requireAdmin)) or a mounted
    // router (app.use('/api', apiRouter)) is not itself a
    // handler; known middleware factories are not handlers.
    const usePattern =
      /([A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\.\s*use\s*\(\s*(?:(['"`])(\/[^'"`]*)\2|\[\s*((?:['"`]\/[^'"`]*['"`]\s*,?\s*)+)\])\s*,([^;]*)/g;
    while (!isPython && (match = usePattern.exec(probe)) !== null) {
      if (!startsHere(match) || !isRouteReceiver(match[1])) continue;
      const argsText = match[5] || '';
      const argIdents = [...argsText.matchAll(
        /([A-Za-z_$][\w$]*)/g)].map((m) => m[1]);
      const handlerish = argIdents.some((name) =>
        !ALL_GATE_NAMES.includes(name) &&
        !KNOWN_MOUNT_MIDDLEWARE_NAMES.has(name) &&
        !isMiddlewareName(name) &&
        !/router$/i.test(name) &&
        !PUBLIC_SIGNAL.test(name)) ||
        /(?:async\s*)?(?:function\s*\(|\([^)]*\)\s*=>)/.test(argsText);
      if (!handlerish) continue;
      const paths = match[3] !== undefined ? [match[3]]
        : [...match[4].matchAll(/(['"`])(\/[^'"`]*)\1/g)]
          .map((m) => m[2]);
      for (const routePath of paths) {
        push({ index, column: match.index, kind: 'http-route',
          method: 'ALL', name: routePath,
          receiver: normalizeReceiver(match[1]) });
      }
    }
    if (isPython) {
      PY_ROUTE.lastIndex = 0;
      while ((match = PY_ROUTE.exec(probe)) !== null) {
        if (!startsHere(match)) continue;
        let methods;
        if (match[2] !== 'route') {
          methods = [match[2].toUpperCase()];
        } else {
          const methodsMatch = /methods\s*=\s*\[([^\]]*)\]/
            .exec(match[5] || '');
          methods = methodsMatch
            ? [...methodsMatch[1].matchAll(
                /['"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"]/gi)]
              .map((m) => m[1].toUpperCase())
            : ['GET'];
          if (!methods.length) methods = ['ALL'];
        }
        for (const method of methods) {
          push({ index, column: match.index, kind: 'http-route',
            method, name: match[4], receiver: null });
        }
      }
    } else {
      NEST_ROUTE.lastIndex = 0;
      while ((match = NEST_ROUTE.exec(line)) !== null) {
        const sub = (match[3] || '').replace(/^\/+|\/+$/g, '');
        for (const prefix of controllerPrefixes) {
          const full = [prefix, sub].filter(Boolean).join('/');
          push({ index, column: match.index, kind: 'http-route',
            method: match[1].toUpperCase(),
            name: full ? '/' + full : '/', receiver: null });
        }
      }
      // Exported method handlers: Next route.ts / app/api,
      // SvelteKit +server.ts, Astro endpoints under pages/ or
      // in .astro frontmatter (export async function POST,
      // export const POST: APIRoute = ...).
      if (/(^|\/)route\.[^.]+$/.test(relative) ||
          /(^|\/)app\/api\//.test(relative) ||
          /(^|\/)\+server\.[^.]+$/.test(relative) ||
          /(^|\/)pages\//.test(relative) ||
          /\.astro$/i.test(relative)) {
        NEXT_HANDLER.lastIndex = 0;
        while ((match = NEXT_HANDLER.exec(line)) !== null) {
          push({ index, column: match.index, kind: 'http-route',
            method: (match[1] || match[2]).toUpperCase(),
            name: relative, receiver: null });
        }
      }
      // SvelteKit server load/actions (+page.server.ts,
      // +layout.server.ts): actions mutate (POST), load is a
      // read inventoried only when sensitive like other GETs.
      if (/(^|\/)\+(?:page|layout)\.server\.[^.]+$/
          .test(relative)) {
        const actions = /\bexport\s+const\s+actions\b/.exec(line);
        if (actions) {
          push({ index, column: actions.index, kind: 'http-route',
            method: 'POST', name: relative, receiver: null });
        }
        const load = /\bexport\s+(?:async\s+)?function\s+load\b|\bexport\s+const\s+load\s*(?::[^=;]+)?=/
          .exec(line);
        if (load) {
          push({ index, column: load.index, kind: 'http-route',
            method: 'GET', name: relative, receiver: null });
        }
      }
      // Next.js pages/api default-export handler: every method.
      if (/(^|\/)pages\/api\//.test(relative) &&
          /\bexport\s+default\b/.test(line) &&
          !registrations.some((r) => r.index === index)) {
        push({ index, column: line.search(/\bexport\b/),
          kind: 'http-route', method: 'ALL', name: relative,
          receiver: null });
      }
      // Nuxt/Nitro handlers: defineEventHandler (and cached/
      // lazy variants) anywhere, plus default-export handlers
      // under server/api or server/routes. A method suffix in
      // the filename (transfer.post.ts) names the method.
      const nuxtMethod = /\.(get|post|put|patch|delete|head|options)\.[^.]+$/i
        .exec(relative);
      const nuxtPattern =
        /\b(?:defineEventHandler|defineCachedEventHandler|defineLazyEventHandler|eventHandler)\s*\(/g;
      let nuxtFound = false;
      while ((match = nuxtPattern.exec(line)) !== null) {
        nuxtFound = true;
        push({ index, column: match.index, kind: 'http-route',
          method: nuxtMethod ? nuxtMethod[1].toUpperCase() : 'ALL',
          name: relative, receiver: null });
      }
      if (!nuxtFound &&
          /(^|\/)server\/(api|routes)\//.test(relative) &&
          /\bexport\s+default\b/.test(line) &&
          !registrations.some((r) => r.index === index)) {
        push({ index, column: line.search(/\bexport\b/),
          kind: 'http-route',
          method: nuxtMethod ? nuxtMethod[1].toUpperCase() : 'ALL',
          name: relative, receiver: null });
      }
    }
    MCP_TOOL.lastIndex = 0;
    while ((match = MCP_TOOL.exec(probe)) !== null) {
      if (!startsHere(match)) continue;
      push({ index, column: match.index, kind: 'mcp-tool',
        name: match[3], receiver: normalizeReceiver(match[1]) });
    }
    MCP_TOOL_OBJECT.lastIndex = 0;
    while ((match = MCP_TOOL_OBJECT.exec(probe)) !== null) {
      if (!startsHere(match)) continue;
      const window = lines.slice(index, index + 12).join(' ');
      const nameMatch = window.match(
        /\bname\s*:\s*(['"`])([^'"`]+)\1/);
      if (nameMatch &&
          !registrations.some((r) => r.index === index &&
            r.column === match.index && r.name === nameMatch[2])) {
        push({ index, column: match.index, kind: 'mcp-tool',
          name: nameMatch[2], receiver: normalizeReceiver(match[1]) });
      }
    }
    JOB_CALL.lastIndex = 0;
    while ((match = JOB_CALL.exec(line)) !== null) {
      push({ index, column: match.index, kind: 'job',
        name: match[2] || match[4] || match[6] || 'scheduled job',
        receiver: null });
    }
    if (JOB_FILE.test(relative) && INTERVAL_JOB.test(line)) {
      push({ index, column: line.search(INTERVAL_JOB), kind: 'job',
        name: 'setInterval in ' + relative, receiver: null });
    }
  });
  if (!isPython) {
    registrations.push(...frameworkRegistrations(relative, lines));
  } else if (/(^|\/)views(\/|\.py$)/.test(relative)) {
    // Django views.py: a view function taking request (or a
    // class-based view method) is an entry point even with
    // no decorator — routing lives in urls.py, so a bare
    // def pay(request) beside a clean Flask route used to
    // vanish. Helpers without request stay out; decorator
    // lines above ride along in the window for classify.
    lines.forEach((line, index) => {
      const view = /^([ \t]*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(\s*(?:self\s*,\s*)?request\b/
        .exec(line);
      if (view) {
        const method = ['get', 'post', 'put', 'patch', 'delete',
          'head', 'options'].includes(view[2].toLowerCase())
          ? view[2].toUpperCase() : 'ALL';
        registrations.push({ index, column: 0,
          kind: 'http-route', method, name: view[2],
          receiver: null });
      }
    });
  }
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
        registrations.push({ index, column: match.index,
          kind: 'mcp-tool', name: match[2], receiver: null });
      }
    });
  }
  if (!isPython) {
    const dynamic = dynamicRegistrations(relative, lines);
    registrations.push(...dynamic.registrations);
    scanGaps.push(...dynamic.gaps);
  }
  registrations.sort((a, b) => a.index - b.index ||
    (a.column || 0) - (b.column || 0));
  const deduped = [];
  const seenRegistrations = new Set();
  for (const reg of registrations) {
    const key = reg.dedupeKey || [reg.index, reg.column || 0,
      reg.kind, reg.method || '', reg.name].join('|');
    if (seenRegistrations.has(key)) continue;
    // A file-handler surface (Lambda/Vercel/fetch/Remix) and an
    // existing file-handler registration (Next pages/api, Nuxt
    // server/api) for the same method+file are one surface.
    const signature = [reg.kind, reg.method || '', reg.name]
      .join('|');
    if (reg.dedupeKey && deduped.some((kept) =>
        [kept.kind, kept.method || '', kept.name].join('|') ===
          signature)) continue;
    if (!reg.dedupeKey && deduped.some((kept) => kept.dedupeKey &&
        [kept.kind, kept.method || '', kept.name].join('|') ===
          signature)) continue;
    seenRegistrations.add(key);
    deduped.push(reg);
  }
  registrations.length = 0;
  registrations.push(...deduped);

  const entries = [];
  const hoistedNoop = isPython ? new Set()
    : hoistedNoopGateNames(maskCommentsAndStrings(text));
  for (const reg of registrations) {
    const chunk = isPython
      ? maskPythonText(windowText(lines, reg, registrations), true)
      : maskCommentsAndStrings(
          windowText(lines, reg, registrations));
    const isWebhook = /webhook/i.test(reg.name || '') ||
      (reg.kind === 'http-route' &&
        /webhook/i.test(maskCommentsAndStrings(lines[reg.index])));
    const kind = isWebhook && reg.kind === 'http-route' ? 'webhook' : reg.kind;
    let stateChanging = false;
    let sensitiveRead = false;
    // A recognisable mutation in the handler/tool body is
    // state-changing whatever the name/method says: a
    // neutral-named MCP tool whose body calls db.delete(),
    // and a GET route that deletes, both inventory.
    const bodyMutates = realMutation(chunk) ||
      /\bfetch\s*\([^)]*method\s*:\s*['"]?(?:POST|PUT|PATCH|DELETE)/i
        .test(chunk);
    if (kind === 'http-route' || kind === 'webhook') {
      stateChanging = !['GET', 'HEAD', 'OPTIONS'].includes(reg.method) ||
        bodyMutates;
      sensitiveRead = !stateChanging &&
        (SENSITIVE.test(reg.name + ' ' + chunk) ||
         sensitiveName(reg.name));
      if (!stateChanging && !sensitiveRead) continue; // plain reads: out of scope
    } else if (kind === 'mcp-tool') {
      // A write-named tool cannot hide behind its own
      // readOnlyHint: true annotation — the annotation is
      // self-declared, the name is the evidence. Only a tool with
      // no write verb and no destructive hint is a read.
      stateChanging = isWriteName(reg.name) || bodyMutates ||
        /destructiveHint\s*:\s*true/.test(chunk) ||
        /readOnlyHint\s*:\s*false/.test(chunk);
      sensitiveRead = !stateChanging &&
        (SENSITIVE.test(reg.name + ' ' + chunk) ||
         sensitiveName(reg.name));
      if (!stateChanging && !sensitiveRead) continue;
    } else if (kind === 'job') {
      stateChanging = true; // jobs exist to change state; assume so
    }
    const globalAuth = kind === 'job' ? null
      : globalAuthBefore(lines, reg);
    const bindingState = gateBindingStateBefore(
      maskCommentsAndStrings(
        lines.slice(0, reg.index).join('\n') + '\n' +
        lines[reg.index].slice(0, reg.column || 0)));
    const negatedNames = new Set([...bindingState]
      .filter(([, noop]) => noop).map(([name]) => name));
    for (const name of hoistedNoop) {
      if (!bindingState.has(name)) negatedNames.add(name);
    }
    const verdict = classify(chunk,
      { kind, name: reg.name, globalAuth, negatedNames,
        isPython });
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
  // Non-enumerable: scanFile still returns a plain entries
  // array for callers; inventory reads the gaps off it.
  Object.defineProperty(entries, 'gaps', { value: scanGaps });
  return entries;
}

function inventoryEntryPoints(root) {
  const { files, gaps, uninspected, routeShapedCandidates } =
    collectFiles(root);
  for (const relative of routeShapedCandidates || []) {
    let text = '';
    try {
      const stat = fs.lstatSync(path.join(root, relative));
      if (!stat.isFile() || stat.size > MAX_FILE_BYTES) {
        gaps.push({ scope: relative,
          reason: 'uninspected file; route registrations in ' +
            'it are not inventoried' });
        continue;
      }
      text = fs.readFileSync(path.join(root, relative), 'utf8');
    } catch (error) {
      gaps.push({ scope: relative,
        reason: 'unreadable: ' + error.message });
      continue;
    }
    const routeShaped =
      /\b[\w$]+\s*(?:\?\.)?\s*\.\s*(?:get|post|put|patch|delete|all|use|route)\s*\(?\s*['"`]\//.test(text) ||
      /\b(?:server|mcp|mcpServer|fastmcp)\s*\.\s*(?:tool|registerTool|addTool)\s*\(/.test(text) ||
      /\bexport\s+(?:async\s+function|const)\s+(?:GET|POST|PUT|PATCH|DELETE)\b/.test(text);
    if (routeShaped) {
      gaps.push({ scope: relative,
        reason: 'route registration in a file type this ' +
          'scanner does not parse (.mdx/.html/.coffee); ' +
          'entry points in it are not inventoried — trace ' +
          'its handlers manually' });
    }
  }
  for (const relative of uninspected.slice(0, 100)) {
    const ext = relative.slice(relative.lastIndexOf('.'));
    gaps.push({ scope: relative,
      reason: 'uninspected server-language file (' + ext +
        '); entry points in it are not inventoried — only ' +
        'JS/TS and Python are scanned, so trace its handlers ' +
        'manually' });
  }
  if (uninspected.length > 100) {
    gaps.push({ scope: '.',
      reason: uninspected.length + ' uninspected server-language ' +
        'files in total (first 100 named above, e.g. ' +
        uninspected[100] + '); their entry points are not ' +
        'inventoried' });
  }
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
    const scanned = scanFile(relative, text);
    gaps.push(...(scanned.gaps || []));
    entryPoints.push(...scanned);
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
      'Route calls are detected on any receiver (renamed routers included) with a literal path or array of literal paths, chained route() methods, mount handlers via use(path, handler), Flask/FastAPI decorators in Python files, and FastMCP addTool({name}) objects; dynamic paths, computed methods, project-specific wrappers, and routes registered through variables or loops can be missed.',
      'Fastify route({method, url}) objects are detected only with literal method/url in a bounded window; dynamic route objects can be missed.',
      'Nest @Controller() literal and array prefixes are resolved from the last prefix seen in the file (each array prefix inventoried); dynamic prefixes are named <dynamic>, and multiple controllers per file and controller-level guards in another file are not resolved.',
      'A file-level gate counts only on the same receiver as the route (or the app-like receiver conventionally mounting its router), unconditionally, with a literal scope covering the route; a gate on a differently-named router does not classify the route, and mounting itself is not traced.',
      'Negated ({requireLogin: false}), same-file no-op (const requireAuth = (req,res,next) => next(), empty body, bare return true, reassigned after import), dead (if (false) {...}), and conditional (if (env) app.use(...)) gates never classify a route as gated; imported gates, wrappers calling a real check, and conditional-rejection gates do. Gate enforcement inside handler helpers in another file is not visible.',
      'A gate registered after the handler (app.post(path, handler, requireAdmin)), a predicate whose branch does not block (if (!isAdmin(req)) { console.log(...) } doPay()), and a discarded verification result (verifySignature(req); doCredit()) never classify an entry point as gated; checked forms (gate before handler, blocking branch, if (!verifySignature(req)) return 401, await verifyOrThrow) do.',
      'Ignored gate forms never classify as gated: assigned-then-unchecked results (const ok = isAdmin(req); doPay()), if (verifySignature(req)) {} with no blocking else, verifySignature(req) || doCredit(), requireAdmin(req) || doPay(), log-only ternary/&& checks, while/switch checks that break past the gate, try/catch and .catch(() => {}) that swallow the gate, optional calls (req.requireAdmin?.()), middleware-substring handler names (validateAndPay, sessionPay, authorCreate, uploadAvatar, cachePurge, auditExport, parseAndSave — camelCase tokens, verb token means handler), inline next-calling functions that mutate first, spread handler arrays (...[payHandler, requireAdmin]), and gates that run only after a recognisable mutation call (await doPay(); requireAdmin(req)). Mutation recognition is name-token based, so an opaquely named mutation before a gate can still be missed.',
      'Sensitive reads match name tokens including singular/other forms (/user/:id, /customer, /order, /employee, /patients, /salary, /payroll, /medical, /bank, /tax, /ssn, /passport, /messages, /emails, /contacts, /password, /children, /location, /kyc, /debug, /.env, /keys, /audit-log, /internal/metrics); MCP write tools include impersonate/reset/invoke/dispatch/trigger/upload/escalate/exec/sql/claim/redeem verbs, fetch/read tools (fetch_url, read_file) inventory as sensitive, and a recognisable body mutation (db.delete()) makes a neutral-named tool or a GET route state-changing. Plain non-sensitive reads remain out of scope.',
      'Ignored/inverted gate forms never classify as gated: no-return res.sendStatus/json/next(err) fallthrough (including if/else sendStatus without return), destructured/member/object/array-assigned predicate results left unchecked, predicate .then/.finally, mutation in try-finally or catch (even with throw), .then(onOk, onErr) with a mutating error handler, .then().catch(mutate), Promise.allSettled/any/race and Promise.all().catch(swallow), a gate defined and never invoked, reassignment of the checked result (ok = true / ok = checkOther(req)), inverted assignments (const ok = !isAdmin(req) / === false checked as !ok), console.assert, and discarded console.log/!gate/gate === true/comma expressions. Predicate-scoped: throwing gates (requireAdmin) still count bare and through .then(success); checked controls (if (!ok) return 403) still classify.',
      'Django views.py view functions taking request inventory even without a decorator (routing lives in urls.py); route registrations in .mdx/.html/.coffee files are named gaps beside clean routes, never silent.',
      'Sensitive reads include GET /shell, /exec, /swagger, /phpinfo, /graphql, /terminal, /cmd, /run, /eval, /api-docs, /graphiql, /playground, /dump and percent-encoded forms (/%73hell); MCP http_get/query_db/search_web/browse/read and curl/wget/db_query/query/search/command/terminal/fs_read/request/api_call tools inventory as sensitive (search_products/query_products stay plain reads). Dynamic registration beside a clean route is never silent: app.post(path, handler) with a non-literal path, app[m](p, handler), registration inside routes.forEach(...), require(\'./routes\')(app) registrar invocations, spread route args, server.tool(name) and eval/Function registration are named gaps, while app["po"+"st"], (app.post)(), (0, app.post)(), destructured/aliased post, and bind/call/Reflect.apply/Reflect.get(app, \'post\') with a literal path inventory like direct calls. Secret paths (secrets/, .ssh/, shared isSecretCitationPath) are not read and are named gaps.',
      'Framework surfaces are inventoried beside routes: Remix action/loader in routes/, Lambda exports.handler/export handler, tRPC public/protected/admin/authed/authenticated/privateProcedure mutation/query, WebSocket connection/upgrade handlers, queue channel/queue consume (job/internal), Cloudflare export-default fetch and addEventListener(fetch), Bun.serve/Deno.serve, Vercel api/*.js default exports, Firebase onRequest, TanStack createServerFn, and GraphQL Mutation/Query/Subscription resolver maps. Dynamic/generated registration, SDL type definitions, resolvers/procedures assembled through variables or spread, and framework wrappers with other names can still be missed — trace the surface by hand when a framework is present but no such entry point appears.',
      'Gate presence is not execution: optional-auth factories (authMiddleware({required:false}), requireAuth({optional:true})), key-only mentions ({requireAuth: true}), bare references inside a handler, or/and expressions (requireAuth || handler), gates in uncalled nested functions, and gates after an unconditional return never classify a route as gated.',
      'JS/TS, Python, Astro frontmatter, and Svelte/Vue <script> blocks are scanned (Flask/FastAPI decorators in Python; Nuxt/Nitro defineEventHandler and server/api|routes default exports, Next route/app-api and pages/api handlers, SvelteKit +server exports and +page.server load/actions, and Astro endpoint exports in JS/TS). Server-language files in other languages (Go, Ruby, PHP, Java, Rust, ...) are named gaps, not inventoried; Django/Rails/Spring-style routing in scanned languages can still be missed.',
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
    // A symlinked --root is refused (64), like stack-classify
    // and skill-audit: following it inventories a tree the
    // caller did not name, and every checker must agree on
    // what was inspected. Pass the real path instead.
    const stat = fs.lstatSync(root);
    if (stat.isSymbolicLink()) {
      throw new Error('--root is a symlink; refusing to follow ' +
        'it (pass the real directory): ' + root);
    }
    if (!stat.isDirectory()) {
      throw new Error('--root is not a directory: ' + root);
    }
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
