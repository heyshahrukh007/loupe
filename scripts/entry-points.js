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
  DECL_FILE, isSecretCitationPath, symlinkedRoot,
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

// Gate names bound in-file to a falsy/no-op value earlier in
// the file (const requireAuth = false; app.use(requireAuth))
// are not gates wherever they are later referenced, until
// rebound to a real value. The same laundering with a function
// body: a gate defined or reassigned in-file to a no-op —
// empty body, unconditional next() in any respelling
// (next?.(), next.call(null), queueMicrotask(next),
// if (true) next(), req ? next() : next()), a bare constant
// return, a wrapper whose only check is a known no-op/
// predicate whose result is discarded or swallowed by
// try/catch, or a factory returning a no-op middleware — is
// not a gate either, however reassuring the name. Aliasing
// launders the same way and is tracked through bindings:
// const noop = (r,s,n) => n(); const requireAuth = noop;
// chains, let+assign, destructuring, auth.requireAuth member
// bindings, noop.bind(null), and DEV ? noop : real all carry
// the no-op to the gate name. An unrelated object property or
// method (const stub = { requireAuth(req,res,next){next()} })
// negates only stub.requireAuth, never a bare imported
// requireAuth. An imported gate, a wrapper that calls a real
// (unknown or throwing) check, a predicate returning the
// check itself (verifyToken = (req) =>
// req.headers.authorization) used in a blocking branch, and a
// gate whose conditional branch rejects all stay gates.
const BOOLEAN_GATE_NAME_SET = new Set(['isAdmin', 'isSuperAdmin',
  'isOwner', 'isAuthenticated', 'checkAdmin', 'checkOwnership']);
const PREDICATE_LIKE_NAME =
  /^(?:is|has|can|check|verify|validate|assert)[A-Z_$]/;
function gateParamNames(paramsText) {
  return gateParams(paramsText).params;
}
// Parameter names with their default expressions:
// function f(cb = next) { cb(); } invokes next when
// called with no argument, and f(cb = verify) checks
// first; the default is part of the binding, exactly
// like a destructuring default. A destructured or
// rest parameter carries no plain default here.
function gateParams(paramsText) {
  const params = [];
  const defaults = [];
  for (const part of splitTopLevel(String(paramsText || ''),
      ',')) {
    const text = part.trim();
    if (!text) continue;
    const named =
      /^(?:\.\.\.)?([A-Za-z_$][\w$]*)\s*(?::[^=]+)?(?:=\s*([\s\S]+))?$/
        .exec(text);
    if (named) {
      params.push(named[1]);
      defaults.push(named[2] ? named[2].trim() : null);
      continue;
    }
    const first = /^\s*(?:\.\.\.)?[^A-Za-z_$]*([A-Za-z_$][\w$]*)/
      .exec(text);
    if (first) {
      params.push(first[1]);
      defaults.push(null);
    }
  }
  return { params, defaults };
}
// Parameter names bound to next by a call's arguments
// or, for an omitted/undefined argument, by the
// parameter's default: ((cb = next) => cb())() and
// ((cb) => cb())(next) invoke next alike.
function paramNextAliases(parsed, args, params, getInfo) {
  const names = nextNames(params);
  return (parsed.params || []).filter((param, at) => {
    let arg = args ? args[at] : null;
    if (!arg || arg === 'undefined') {
      arg = parsed.defaults ? parsed.defaults[at] : null;
    }
    return Boolean(arg) &&
      (names.has(stripOuterParens(arg.trim())) ||
        maySelectedNextValue(arg, params, getInfo));
  });
}
// Bounded memo for the top-level splitters: the same
// long binding value is split many times while it is
// judged (comma, ternary, logical, promise chain), and
// each split is a full scan. Results are copied out so
// callers may mutate their array. Verdicts unchanged.
const splitCache = new Map();
function splitMemo(key, compute) {
  if (key.length < 64) return compute();
  const hit = splitCache.get(key);
  if (hit !== undefined) {
    return hit === null ? null
      : Array.isArray(hit) ? hit.slice() : hit;
  }
  const result = compute();
  if (splitCache.size >= 2000) splitCache.clear();
  splitCache.set(key,
    Array.isArray(result) ? result.slice() : result);
  return result;
}
function splitTopLevel(text, separator) {
  return splitMemo('t\0' + separator + '\0' + text,
    () => splitTopLevelInner(text, separator));
}
function splitTopLevelInner(text, separator) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    if ('([{'.includes(text[i])) depth += 1;
    else if (')]}'.includes(text[i])) depth -= 1;
    else if (text[i] === separator && depth === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}
function stripOuterParens(expr) {
  let text = expr.trim();
  while (text.startsWith('(') &&
      matchingClose(text, 0, '(', ')') === text.length - 1) {
    text = text.slice(1, -1).trim();
  }
  return text;
}
// { value } for a literal constant, null otherwise. Strings
// are masked to '' (content blanked) except 'false'/'true'/
// 'admin', which the mask keeps.
// Trailing member call parsed from the end:
// base.method(args) / base?.method?.(args) with method
// in `methods`, returning [base, method, args] or null.
// The anchored lazy regexes this replaces
// (/^([\s\S]+?)\.(at|pop|...)\(...\)$/) rescanned
// long binding values quadratically — scanning this
// repo's own entry-points.js timed out in them.
function trailingMemberCall(text, methods) {
  const trimmed = String(text).trim();
  if (!trimmed.endsWith(')')) return null;
  let depth = 0;
  let open = -1;
  for (let i = trimmed.length - 1; i >= 0; i -= 1) {
    if (trimmed[i] === ')') depth += 1;
    else if (trimmed[i] === '(') {
      depth -= 1;
      if (depth === 0) { open = i; break; }
    }
  }
  if (open <= 0) return null;
  let head = trimmed.slice(0, open).trimEnd();
  if (head.endsWith('?.')) head = head.slice(0, -2).trimEnd();
  const method = /([A-Za-z_$][\w$]*)$/.exec(head);
  if (!method || !methods.includes(method[1])) return null;
  let at = head.length - method[1].length;
  while (at > 0 && /\s/.test(head[at - 1])) at -= 1;
  if (at <= 0 || head[at - 1] !== '.') return null;
  let baseEnd = at - 1;
  if (baseEnd > 0 && head[baseEnd - 1] === '?') baseEnd -= 1;
  if (baseEnd <= 0) return null;
  return [head.slice(0, baseEnd), method[1],
    trimmed.slice(open + 1, -1)];
}
// Trailing member read base.name parsed from the end,
// returning [base, name] or null (same reason).
function trailingMemberRead(text) {
  const trimmed = String(text).trim();
  const tail = /([A-Za-z_$][\w$]*)$/.exec(trimmed);
  if (!tail) return null;
  let at = trimmed.length - tail[1].length;
  while (at > 0 && /\s/.test(trimmed[at - 1])) at -= 1;
  if (at <= 0 || trimmed[at - 1] !== '.') return null;
  let baseEnd = at - 1;
  if (baseEnd > 0 && trimmed[baseEnd - 1] === '?') {
    baseEnd -= 1;
  }
  if (baseEnd <= 0) return null;
  return [trimmed.slice(0, baseEnd), tail[1]];
}
function constantValue(expr) {
  const text = stripOuterParens(expr);
  if (text === 'true' || text === 'True') return { value: true };
  if (text === 'false' || text === 'False' || text === "'false'" ||
      text === '"false"' || text === '`false`') return { value: false };
  if (text === 'null' || text === 'None') return { value: null };
  if (text === 'undefined' || text === 'void 0') {
    return { value: undefined };
  }
  if (/^\d+(?:\.\d+)?$/.test(text)) return { value: Number(text) };
  if (text === "''" || text === '""' || text === '``') {
    return { value: '' };
  }
  // A preserved identifier-shaped string (switch/case and
  // emitter event names survive masking) is its content:
  // switch('x') { case 'x': next() } matches, case 'y'
  // does not. 'false'/'true' strings handled above stay
  // non-boolean here, so switch(true) never matches 'true'.
  const quoted = /^(['"`])([A-Za-z_$][\w$-]*)\1$/.exec(text);
  if (quoted) return { value: quoted[2] };
  return null;
}
const REAL_INFO = Object.freeze({ noop: false, kind: 'real' });
// A response-only helper (deny(res) { res.status(401)
// .send(); }): calling it sends a rejection but does not
// exit the caller, so deny(); next(); still proceeds.
const RESPONSE_INFO = Object.freeze(
  { noop: false, kind: 'response' });
function noopInfo(constant, proceeds) {
  // proceeds: calling this value unconditionally calls
  // next() (a helper h = () => next()), as opposed to a
  // merely inert no-op (h = () => {}). The distinction
  // matters after a fallthrough 401: h(); proceeds to the
  // handler, an empty helper does not.
  return proceeds
    ? { noop: true, kind: 'noop', constant, proceeds: true }
    : { noop: true, kind: 'noop', constant };
}

// Analysis budget: gate-body predicates are mutually
// recursive over source text, so deeply nested if/try
// statements and long logical/ternary chains can make
// them exponential (or overflow the stack) on hostile
// input. A per-top-level-evaluation step budget plus a
// recursion-depth cap and a chain-operator cap bound
// that work; exceeding any of them throws
// AnalysisBudgetError, which gate-value evaluation
// converts to a no-op (review-required) and scanFile
// records as a named gap. Fail-closed: a budget breach
// never classifies authenticated and never crashes.
class AnalysisBudgetError extends Error {
  constructor() {
    super('entry-point analysis budget exceeded');
    this.name = 'AnalysisBudgetError';
  }
}
const ANALYSIS_STEP_LIMIT = 200000;
const ANALYSIS_DEPTH_LIMIT = 256;
const ANALYSIS_CHAIN_LIMIT = 256;
let analysisDepth = 0;
let analysisSteps = 0;
let analysisBudgetExceeded = false;
let analysisMaxSteps = 0;
let analysisMaxDepth = 0;
function analysisGuard(compute) {
  if (analysisDepth === 0) analysisSteps = 0;
  analysisSteps += 1;
  analysisDepth += 1;
  if (analysisSteps > analysisMaxSteps) {
    analysisMaxSteps = analysisSteps;
  }
  if (analysisDepth > analysisMaxDepth) {
    analysisMaxDepth = analysisDepth;
  }
  try {
    if (analysisSteps > ANALYSIS_STEP_LIMIT ||
        analysisDepth > ANALYSIS_DEPTH_LIMIT) {
      analysisBudgetExceeded = true;
      throw new AnalysisBudgetError();
    }
    return compute();
  } finally {
    analysisDepth -= 1;
  }
}
const chainBudgetCache = new Map();
function assertChainBudget(text) {
  const value = String(text || '');
  if (value.length < 1024) return;
  const cached = chainBudgetCache.get(value);
  if (cached !== undefined) {
    if (cached) {
      analysisBudgetExceeded = true;
      throw new AnalysisBudgetError();
    }
    return;
  }
  const operators =
    (value.match(/&&|\|\||\?\?/g) || []).length +
    (value.match(/\?(?![.?])/g) || []).length +
    // A long concatenation / additive chain and a long
    // template-interpolation run are the same hostile
    // shape as a long logical chain: thousands of
    // operands the recursive predicates would rescan.
    // Fail closed with the same named budget gap.
    (value.match(/(?<![+\-])\+(?![+=])/g) || []).length +
    (value.match(/\$\{/g) || []).length;
  // Deep bracket nesting (2000 parentheses around a
  // call) is likewise past the recursion-depth budget
  // however it is spelled; name the same gap instead
  // of silently failing closed.
  let depth = 0;
  let maxDepth = 0;
  // Long literals and long member chains are the same
  // hostile shape with no operators to count: a string /
  // template / regex literal of thousands of characters
  // (masked to a quoted run of spaces, or a slash pair
  // around one) and an x.y.y.y... chain of thousands of
  // reads make the recursive predicates rescan the whole
  // text per spelling. Cap literal span, member-chain
  // length, division-chain length, and any single token
  // run; past the cap fail closed with the named budget
  // gap instead of rescanning for seconds.
  let memberReads = 0;
  let divisions = 0;
  // A long array/object literal ([1, 1, ... x5000],
  // ({ a: 1, ... x10000 })) carries no operators, no
  // member reads, and no long token, yet the recursive
  // predicates rescan every element/property. Its
  // commas are the operand count: cap them like any
  // other chain so it fails closed with the named
  // budget gap instead of classifying authenticated.
  let commas = 0;
  let tokenRun = 0;
  let maxTokenRun = 0;
  let longLiteral = false;
  for (let i = 0; i < value.length; i += 1) {
    const char = value[i];
    if ('([{'.includes(char)) {
      depth += 1;
      if (depth > maxDepth) maxDepth = depth;
    } else if (')]}'.includes(char)) depth -= 1;
    if (char === '.') {
      const nextCode = value.charCodeAt(i + 1);
      if ((nextCode >= 65 && nextCode <= 90) ||
          (nextCode >= 97 && nextCode <= 122) ||
          nextCode === 95 || nextCode === 36) {
        memberReads += 1;
      }
    }
    if (char === '/' && value[i + 1] !== '/' &&
        value[i + 1] !== '*') divisions += 1;
    if (char === ',') commas += 1;
    const code = value.charCodeAt(i);
    if ((code >= 48 && code <= 57) ||
        (code >= 65 && code <= 90) ||
        (code >= 97 && code <= 122) ||
        code === 95 || code === 36) {
      tokenRun += 1;
      if (tokenRun > maxTokenRun) maxTokenRun = tokenRun;
    } else tokenRun = 0;
    if (!longLiteral &&
        (char === "'" || char === '"' || char === '`' ||
          char === '/')) {
      // Span to the matching delimiter on this line
      // (templates may span lines); a span past the cap
      // is a long literal whatever its content was.
      let j = i + 1;
      while (j < value.length && value[j] !== char &&
          (char === '`' || value[j] !== '\n')) j += 1;
      if (value[j] === char && j - i > 2048 &&
          (char !== '/' ||
            /^[\s\w$.*+?()[\]{}|^\-]*$/
              .test(value.slice(i + 1, j)))) {
        longLiteral = true;
      }
      if (char !== '/' && value[j] === char) i = j;
    }
  }
  const exceeded = operators > ANALYSIS_CHAIN_LIMIT ||
    maxDepth > ANALYSIS_DEPTH_LIMIT || longLiteral ||
    memberReads > ANALYSIS_CHAIN_LIMIT ||
    divisions > ANALYSIS_CHAIN_LIMIT ||
    commas > 512 ||
    maxTokenRun > 2048;
  if (chainBudgetCache.size >= 512) {
    chainBudgetCache.clear();
  }
  chainBudgetCache.set(value, exceeded);
  if (exceeded) {
    analysisBudgetExceeded = true;
    throw new AnalysisBudgetError();
  }
}
// A budget-hostile line (long literal, long member
// chain, long token) shrunk to a scannable shape: the
// registration regexes are quadratic over such a line,
// so the literal/chain interior is collapsed before
// they run. The route registrations elsewhere on the
// line survive; classification still fails closed to
// review-required with the named budget gap, because
// the caller records the budget breach first.
function shrinkBudgetHostileLine(line) {
  let out = '';
  let i = 0;
  while (i < line.length) {
    const char = line[i];
    if (char === "'" || char === '"' || char === '`' ||
        char === '/') {
      let j = i + 1;
      while (j < line.length && line[j] !== char &&
          (char === '`' || line[j] !== '\n')) {
        if (line[j] === '\\') j += 1;
        j += 1;
      }
      if (line[j] === char && j - i > 2048) {
        out += char + char;
        i = j + 1;
        continue;
      }
    }
    out += char;
    i += 1;
  }
  // A long array/object literal collapses to its empty
  // spelling: [1, 1, ... x5000] -> [], ({ a: 1, ...
  // x10000 }) -> ({}), so the registration regexes and
  // binding analysis stay fast and the route elsewhere
  // on the line survives.
  let collapsed = '';
  let at = 0;
  while (at < out.length) {
    const char = out[at];
    if (char === '[' || char === '{') {
      const close = matchingClose(out, at, char,
        char === '[' ? ']' : '}');
      if (close !== -1 && close - at > 2048) {
        let commas = 0;
        for (let k = at; k <= close; k += 1) {
          if (out[k] === ',') commas += 1;
        }
        if (commas > 512) {
          collapsed += char + (char === '[' ? ']' : '}');
          at = close + 1;
          continue;
        }
      }
    }
    collapsed += char;
    at += 1;
  }
  return collapsed
    .replace(/(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*){257,}/g,
      '.y')
    .replace(/[\w$]{2049,}/g, 'x');
}
function isAnalysisBudgetError(error) {
  return error instanceof AnalysisBudgetError;
}
// Does a function body unconditionally call next()? The
// proceeding statement must be reached through only inert
// or fallthrough statements (a check/return/throw before
// it, or a conditional next(), does not proceed). Local
// helper definitions inside the body resolve too.
function functionBodyProceeds(parsed, params, getInfo) {
  return analysisGuard(() =>
    functionBodyProceedsInner(parsed, params, getInfo));
}
function functionBodyProceedsInner(parsed, params, getInfo) {
  const getter = getInfo || (() => null);
  if (!parsed) return false;
  if (parsed.expression) {
    return isNextCall(parsed.body, params, getter) ||
      statementProceeds(parsed.body, 'requireAuth', params,
        getter);
  }
  const statements = gateBodyStatements(parsed.body);
  // Local next aliases by declaration or assignment,
  // including decided selections and destructuring
  // (collectNextAliases).
  const aliasNames = collectNextAliases(statements, params);
  if (aliasNames.length) {
    params = [...(params || [])];
    while (params.length < 2) params.push('req');
    params.push(...aliasNames);
  }
  const locals = new Map();
  const containers = newContainers();
  const localGetInfo = (key, forFunctionBody) =>
    locals.get(key) || getter(key, forFunctionBody);
  const localDefinitions = new Set();
  for (const statement of statements) {
    const text = statement.trim();
    const declaration =
      /^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([\s\S]*)$/
        .exec(text);
    const functionDeclaration =
      /^(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/
        .exec(text);
    if (declaration && !(params || []).includes(declaration[1])) {
      locals.set(declaration[1], evaluateGateValue(
        declaration[1], declaration[2], localGetInfo));
      if (selectedNextValue(declaration[2], params,
          localGetInfo)) {
        locals.set(declaration[1],
          noopInfo(undefined, true));
      }
      registerContainerLocal(declaration[1], declaration[2],
        locals, params, localGetInfo, containers);
      registerLocalBinding(declaration[1], declaration[2],
        locals, params, localGetInfo);
      localDefinitions.add(statement);
    } else if (functionDeclaration) {
      const inner = parseGateFunction(text, 0,
        functionDeclaration[1]);
      if (inner) {
        locals.set(functionDeclaration[1],
          classifyGateFunction(functionDeclaration[1], inner,
            localGetInfo));
        localDefinitions.add(statement);
      }
    } else if ((() => {
        const kind = registerDestructuredLocals(text,
          locals, params, localGetInfo) ||
          registerClassDeclaration(text, locals, params,
            localGetInfo) ||
          registerLocalAssignment(text, locals, params,
            localGetInfo);
        if (kind === 'definition') {
          localDefinitions.add(statement);
        }
        return kind;
      })()) {
      // Registered above; only a definition statement
      // is skipped, a checking one is judged below.
    } else if (registerContainerStatement(text, locals,
        params, localGetInfo, containers)) {
      localDefinitions.add(statement);
    } else if (registerMemberDefinitionStatement(text,
        locals, params, localGetInfo) === 'definition') {
      localDefinitions.add(statement);
    }
  }
  for (const statement of statements) {
    if (localDefinitions.has(statement)) continue;
    const text = statement.trim();
    if (!text) continue;
    if (isNextCall(text.replace(/^return\b\s*/, ''), params,
        localGetInfo) ||
        statementProceeds(statement, 'requireAuth', params,
          localGetInfo) ||
        statementDenyProceeds(statement, 'requireAuth',
          params, localGetInfo)) return true;
    if (inertGateStatement(statement, 'requireAuth', params,
        localGetInfo) ||
        fallthroughStatement(statement, 'requireAuth',
          params, localGetInfo)) continue;
    return false;
  }
  return false;
}
// A call to a known helper that proceeds: h() where
// h = () => next() (closure), o.h() where the member
// proceeds, or h(next) where h = (n) => n() invokes its
// parameter. An empty/conditional helper does not proceed.
function helperCallProceeds(text, params, getInfo) {
  if (!getInfo) return false;
  const stripped = stripOuterParens(String(text).trim()
    .replace(/^return\b\s*/, '')
    .replace(/^(?:await|void)\s+/, ''));
  const call =
    /^([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)?)\s*(?:\?\.)?\s*\(/
      .exec(stripped);
  if (!call) return false;
  const open = call[0].length - 1;
  if (matchingClose(stripped, open, '(', ')') !==
      stripped.length - 1) return false;
  const info = getInfo(
    call[1].replace(/\s+/g, '').replace(/\?\./g, '.'), true);
  if (!info) return false;
  if (info.proceeds) return true;
  if (info.invokesParam !== undefined) {
    const args = splitTopLevel(
      stripped.slice(open + 1, -1), ',')
      .map((arg) => stripOuterParens(arg.trim()));
    let arg = args[info.invokesParam];
    if (!arg || arg === 'undefined') {
      arg = info.paramDefault || null;
    }
    return Boolean(arg) &&
      (nextNames(params).has(arg) ||
        maySelectedNextValue(arg, params, getInfo) ||
        isNextCall(arg + '()', params, getInfo));
  }
  return false;
}
// Promise-chain settlement: 'resolves' (definitely),
// 'rejects' (definitely), 'never' (never settles), or
// 'unknown' (may resolve or reject). This decides which
// next-callbacks proceed: .then(next) only on a definite
// resolve (verify().then(next) is a real gate),
// .catch(() => next()) on a possible rejection (the
// denied path reaches the handler), .finally(next) on
// any settlement (Promise.all([verify()]).finally(next)
// proceeds whatever the check said). A catch on a
// definitely-resolving promise never fires and stays a
// real gate, as does a then on a rejecting/never one.
function splitPromiseChain(text) {
  return splitMemo('p\0' + text,
    () => splitPromiseChainInner(text));
}
function splitPromiseChainInner(text) {
  const stripped = stripOuterParens(String(text).trim()
    .replace(/^(?:await|void)\s+/, ''));
  let depth = 0;
  for (let i = 0; i < stripped.length; i += 1) {
    const char = stripped[i];
    if ('([{'.includes(char)) depth += 1;
    else if (')]}'.includes(char)) depth -= 1;
    else if (depth === 0 && char === '.') {
      const head = /^\.(then|catch|finally)\s*\(/
        .exec(stripped.slice(i)) ||
        /^\?\.(then|catch|finally)\s*(?:\?\.)?\s*\(/
          .exec(stripped.slice(i));
      if (!head) continue;
      const base = stripped.slice(0, i).trim();
      if (!base) return null;
      const methods = [];
      let rest = stripped.slice(i);
      while (rest) {
        const method =
          /^(?:\?\.|\.)\s*(then|catch|finally)\s*(?:\?\.)?\s*\(/
            .exec(rest);
        if (!method) return null;
        const open = method[0].length - 1;
        const close = matchingClose(rest, open, '(', ')');
        if (close === -1) return null;
        methods.push({ name: method[1],
          argsText: rest.slice(open + 1, close) });
        rest = rest.slice(close + 1).trim();
      }
      return { base, methods };
    }
  }
  return null;
}
function promiseBaseSettlement(base) {
  const text = stripOuterParens(String(base).trim()
    .replace(/^(?:await|void)\s+/, ''));
  const combinator =
    /^Promise\s*\.\s*(resolve|reject|all|allSettled|any|race)\s*\(/
      .exec(text);
  if (combinator) {
    const open = combinator[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close !== text.length - 1) return 'unknown';
    const arg = text.slice(open + 1, close).trim();
    if (combinator[1] === 'resolve') {
      if (!arg) return 'resolves';
      const inner = promiseChainSettlement(arg);
      return inner === 'unknown' &&
          !/^[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*$/
            .test(stripOuterParens(arg))
        ? 'unknown' : inner === 'never' ? 'resolves' : inner;
    }
    if (combinator[1] === 'reject') return 'rejects';
    const elements = arg.startsWith('[') &&
        matchingClose(arg, 0, '[', ']') === arg.length - 1
      ? splitTopLevel(arg.slice(1, -1), ',')
          .map((element) => element.trim()).filter(Boolean)
      : null;
    if (combinator[1] === 'allSettled') return 'resolves';
    if (!elements) return 'unknown';
    const settlements = elements.map((element) => {
      const inner = promiseChainSettlement(element);
      // A non-promise element (constant, identifier,
      // member, literal) is wrapped as a resolved value.
      return inner === 'never' ? 'resolves' : inner;
    });
    if (combinator[1] === 'all') {
      if (settlements.includes('rejects')) return 'rejects';
      return settlements.every((entry) =>
        entry === 'resolves') ? 'resolves' : 'unknown';
    }
    if (combinator[1] === 'any') {
      if (!settlements.length) return 'rejects';
      if (settlements.includes('resolves')) return 'resolves';
      return settlements.every((entry) =>
        entry === 'rejects') ? 'rejects' : 'unknown';
    }
    // race: an empty race never settles. A definitely
    // resolving element (Promise.resolve(), a resolved
    // chain) wins over a pending check beside it, so
    // race([verify(req), Promise.resolve()]).then(next)
    // proceeds on the denied path exactly like
    // Promise.resolve().then(next); a definitely
    // rejecting element before any resolving one rejects
    // the race (its reaction is queued first), and a
    // rejecting element after a resolving one never
    // lands. Unknown elements alone stay unknown: their
    // resolution is the check itself.
    if (!settlements.length) return 'never';
    const firstResolve = settlements.indexOf('resolves');
    const firstReject = settlements.indexOf('rejects');
    if (firstResolve !== -1 &&
        (firstReject === -1 || firstResolve < firstReject)) {
      return 'resolves';
    }
    if (firstReject !== -1) return 'rejects';
    if (settlements.every((entry) => entry === 'never')) {
      return 'never';
    }
    return 'unknown';
  }
  const executorHead = /^new\s+Promise\s*\(/.exec(text);
  if (executorHead) {
    const open = executorHead[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close !== text.length - 1) return 'unknown';
    const parsed = parseGateFunction(
      text.slice(open + 1, close).trim(), 0, 'requireAuth');
    if (!parsed) return 'unknown';
    const [resolveName, rejectName] = parsed.params;
    const callsName = (chunk, name) => Boolean(name) &&
      new RegExp('^' + name +
        '\\s*(?:\\?\\.)?\\s*\\([\\s\\S]*\\)$')
        .test(stripOuterParens(chunk.trim()
          .replace(/^return\b\s*/, '')));
    const scheduledCall = (chunk, name) => Boolean(name) &&
      new RegExp('^(?:(?:globalThis|window|global)\\s*\\.\\s*)?' +
        '(?:queueMicrotask|setImmediate|setTimeout|setInterval|' +
        'requestAnimationFrame|process\\s*\\.\\s*nextTick)' +
        '\\s*\\(\\s*(?:' + name + '\\b|\\(?\\s*\\)?\\s*=>\\s*' +
        '\\{?\\s*(?:return\\s+)?' + name + '\\s*\\()')
        .test(chunk.trim());
    const chunks = parsed.expression
      ? [parsed.body]
      : gateBodyStatements(parsed.body);
    for (const chunk of chunks) {
      const stmt = chunk.trim();
      if (!stmt) continue;
      if (callsName(stmt, resolveName) ||
          scheduledCall(stmt, resolveName)) return 'resolves';
      if (callsName(stmt, rejectName) ||
          scheduledCall(stmt, rejectName) ||
          /^throw\b/.test(stmt)) return 'rejects';
      // A conditional/returning statement before any
      // settle call means settlement is not unconditional.
      if (/^(?:if|for|while|switch|try|return)\b/.test(stmt)) {
        return 'never';
      }
    }
    return 'never';
  }
  if (constantValue(text) || text.startsWith('[') ||
      text.startsWith('{')) return 'never';
  return 'unknown';
}
function promiseCallbackThrows(callback) {
  const arg = stripOuterParens(String(callback || '').trim());
  const parsed = parseGateFunction(arg, 0, 'requireAuth');
  if (!parsed) return false;
  return parsed.expression
    ? /^throw\b/.test(parsed.body.trim())
    : gateBodyStatements(parsed.body).some((stmt) =>
        /^throw\b/.test(stmt.trim()));
}
function promiseChainSettlement(text) {
  const chain = splitPromiseChain(text);
  if (!chain) return promiseBaseSettlement(text);
  let settlement = promiseBaseSettlement(chain.base);
  for (const method of chain.methods) {
    const args = splitTopLevel(method.argsText, ',')
      .map((arg) => arg.trim()).filter(Boolean);
    const callback = args[0];
    const hasCallback = Boolean(callback) &&
      !/^(?:null|undefined)$/.test(callback);
    if (!hasCallback) continue;
    const isFunction = Boolean(
      parseGateFunction(callback, 0, 'requireAuth'));
    const throws = promiseCallbackThrows(callback);
    if (method.name === 'catch') {
      // A catch converts a rejection into a resolution
      // (unless it throws); a resolution passes through.
      if (throws) {
        settlement = settlement === 'resolves'
          ? 'resolves' : settlement === 'rejects'
            ? 'rejects' : 'unknown';
      } else if (isFunction || settlement !== 'never') {
        settlement = settlement === 'never'
          ? 'never' : 'resolves';
      }
    } else if (method.name === 'then') {
      if (throws) {
        settlement = settlement === 'resolves'
          ? 'rejects' : settlement === 'rejects'
            ? 'rejects' : 'unknown';
      } else if (!isFunction &&
          !/^[A-Za-z_$][\w$]*$/.test(callback)) {
        settlement = settlement === 'never'
          ? 'never' : 'unknown';
      }
      // A plain function callback preserves settlement:
      // resolve runs it and resolves, reject skips it.
    }
    // finally preserves settlement unless it throws.
    if (method.name === 'finally' && throws &&
        settlement !== 'never') {
      settlement = 'rejects';
    }
  }
  return settlement;
}
function promiseChainProceeds(text, callbackProceeds) {
  const chain = splitPromiseChain(text);
  if (!chain) return false;
  let settlement = promiseBaseSettlement(chain.base);
  for (let at = 0; at < chain.methods.length; at += 1) {
    const method = chain.methods[at];
    const args = splitTopLevel(method.argsText, ',')
      .map((arg) => arg.trim());
    const callback = args[0] || '';
    if (method.name === 'then' &&
        settlement === 'resolves' &&
        callbackProceeds(callback, 'then')) return true;
    if (method.name === 'then' && args[1] &&
        (settlement === 'rejects' ||
          settlement === 'unknown') &&
        callbackProceeds(args[1], 'catch')) return true;
    if (method.name === 'catch' &&
        (settlement === 'rejects' ||
          settlement === 'unknown') &&
        callbackProceeds(callback, 'catch')) return true;
    if (method.name === 'finally' &&
        settlement !== 'never' &&
        callbackProceeds(callback, 'finally')) return true;
    settlement = promiseChainSettlement(
      chain.base + chain.methods.slice(0, at + 1)
        .map((entry) => '.' + entry.name + '(' +
          entry.argsText + ')').join(''));
  }
  return false;
}
function nextNames(params) {
  const names = new Set(['next']);
  // params[2] is the next callback; any further names are
  // local aliases of it (const n = next) collected by
  // gateBodyIsNoop.
  if (params) for (const param of params.slice(2)) names.add(param);
  return names;
}
// Container/scheduler locals: const a = [next]; a[0](),
// const arr = []; arr.push(next); arr[0](),
// const a = []; a.unshift(next); a[0](),
// const o = Object.assign({}, { f: next }); o.f(),
// const a = Object.values({ f: next }); a[0](),
// const m = new Map(); m.set('f', next); m.get('f')(),
// const s = new Set([next]); [...s][0](),
// const t = setTimeout; t(next, 0). Each registers a
// proceeding local under the exact access spelling the
// call site uses; assigning anything else over that
// access un-registers it. `containers` tracks known
// array lengths / set sizes so push/add indexes are
// exact (an unknown container's [0] is never claimed).
const SCHEDULER_NAMES =
  /^(?:(?:globalThis|window|global|self)\s*(?:\?\.|\.)\s*)?(?:setTimeout|setInterval|setImmediate|queueMicrotask|requestAnimationFrame|requestIdleCallback)$/;
function newContainers() {
  return { arrays: new Map(), setSizes: new Map() };
}
function containerKey(raw) {
  return String(raw || '').trim()
    .replace(/^(['"`])\s*([\s\S]*?)\s*\1$/, '$2').trim();
}
// Last assignment wins: rebinding a name drops every
// container registration the previous binding made
// (a = [verify, next]; a = [verify]; a[1]() calls
// undefined, and a = verify un-aliases a[0] too).
// Callers evaluate the new binding's entries first, so
// a self-referential rhs (a = [a[1]]) still reads the
// old container before it is cleared.
function clearContainerKeys(name, locals, containers) {
  for (const key of [...locals.keys()]) {
    if (key.startsWith(name + '.') ||
        key.startsWith(name + '[')) locals.delete(key);
  }
  containers.arrays.delete(name);
  containers.setSizes.delete(name);
}
function registerContainerLocal(name, rhsText, locals,
    params, getInfo, containers) {
  const rhs = stripOuterParens(String(rhsText).trim());
  if (SCHEDULER_NAMES.test(rhs)) {
    clearContainerKeys(name, locals, containers);
    locals.set(name, { noop: true, kind: 'noop',
      scheduler: true });
    return true;
  }
  // Array-shaped binding: const a = [next],
  // const a = Object.values({ f: next }),
  // const a = Array.of(next), const a = [...other].
  // Every index registers (or un-registers) exactly, and
  // the known length rides along for at(-1)/pop reads.
  const elements = arrayElementsOfExpr(rhs, params, getInfo);
  if (elements) {
    const proceeds = elements.map((entry) =>
      containerEntryProceeds(entry, params, getInfo));
    clearContainerKeys(name, locals, containers);
    containers.arrays.set(name, elements.length);
    locals.set(name + '.length',
      { noop: false, kind: 'constant',
        constant: elements.length });
    proceeds.forEach((entryProceeds, at) => {
      if (entryProceeds) {
        locals.set(name + '[' + at + ']',
          noopInfo(undefined, true));
      }
    });
    return true;
  }
  // Object-shaped binding: const o = { f: next },
  // const o = Object.assign({}, { f: next }),
  // const o = Object.fromEntries([['f', next]]).
  const members = objectPropertiesOfExpr(rhs, params, getInfo);
  if (members) {
    const proceeds = [...members].map(([member, entry]) =>
      [member, containerEntryProceeds(entry, params, getInfo)]);
    clearContainerKeys(name, locals, containers);
    for (const [member, entryProceeds] of proceeds) {
      if (entryProceeds) {
        locals.set(name + '.' + member,
          noopInfo(undefined, true));
      }
    }
    return true;
  }
  const mapNew = /^new\s+Map\s*\(/.exec(rhs);
  if (mapNew) {
    const open = mapNew[0].length - 1;
    const close = matchingClose(rhs, open, '(', ')');
    const inner = close === -1 ? ''
      : rhs.slice(open + 1, close).trim();
    const entries = [];
    if (inner.startsWith('[')) {
      for (const entry of splitTopLevel(
          inner.slice(1, -1), ',')) {
        const pair = entry.trim();
        if (!pair.startsWith('[')) continue;
        const parts = splitTopLevel(pair.slice(1, -1), ',');
        if (parts.length < 2) continue;
        entries.push([name + '.get(' +
          containerKey(parts[0]) + ')',
          selectedNextValue(parts[1], params, getInfo)]);
      }
    }
    clearContainerKeys(name, locals, containers);
    for (const [key, entryProceeds] of entries) {
      if (entryProceeds) {
        locals.set(key, noopInfo(undefined, true));
      }
    }
    return true;
  }
  const setNew = /^new\s+Set\s*\(/.exec(rhs);
  if (setNew) {
    const open = setNew[0].length - 1;
    const close = matchingClose(rhs, open, '(', ')');
    const inner = close === -1 ? ''
      : rhs.slice(open + 1, close).trim();
    let setElements = [];
    if (inner.startsWith('[') &&
        matchingClose(inner, 0, '[', ']') ===
          inner.length - 1) {
      setElements = splitTopLevel(inner.slice(1, -1), ',')
        .map((element) => element.trim()).filter(Boolean);
    }
    const firstProceeds = Boolean(setElements.length &&
      selectedNextValue(setElements[0], params, getInfo));
    clearContainerKeys(name, locals, containers);
    containers.setSizes.set(name, setElements.length);
    if (firstProceeds) {
      locals.set(name + '[0]', noopInfo(undefined, true));
    }
    return true;
  }
  // Not a container/scheduler binding: the name no
  // longer holds the previous container either.
  clearContainerKeys(name, locals, containers);
  return false;
}
// A container mutation/binding statement that checks
// nothing (arr.push(next), m.set('f', next),
// s.add(next), a[0] = next, t = setTimeout,
// n = m.get('f') where that access proceeds). Returns
// true when the statement is such a binding; a value
// that is an unknown call (arr.push(verify(req))) may
// throw and is not claimed.
function registerContainerStatement(text, locals, params,
    getInfo, containers) {
  const statement = String(text).trim();
  const plainValue = (value) =>
    selectedNextValue(value, params, getInfo) ||
    !/[()]|=>/.test(stripOuterParens(value.trim()));
  // arr.push(next) appends at the known length;
  // arr.unshift(next) prepends, shifting every known
  // index up: const a = [verify]; a.unshift(next);
  // a[0]() calls next and a[1] is still verify.
  const push = /^([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*(push|unshift)\s*(?:\?\.)?\s*\(([\s\S]*)\)$/
    .exec(statement);
  if (push && containers.arrays.has(push[1])) {
    const values = splitTopLevel(push[3], ',')
      .map((value) => value.trim()).filter(Boolean);
    if (!values.every(plainValue)) return false;
    const length = containers.arrays.get(push[1]);
    const proceedsAt = (at) => {
      const info = locals.get(push[1] + '[' + at + ']');
      return Boolean(info && info.proceeds);
    };
    const existing = [];
    for (let at = 0; at < length; at += 1) {
      existing.push(proceedsAt(at));
    }
    const inserted = values.map((value) =>
      selectedNextValue(value, params, getInfo));
    const next_ = push[2] === 'push'
      ? [...existing, ...inserted]
      : [...inserted, ...existing];
    next_.forEach((proceeds, at) => {
      const key = push[1] + '[' + at + ']';
      if (proceeds) {
        locals.set(key, noopInfo(undefined, true));
      } else locals.delete(key);
    });
    containers.arrays.set(push[1], next_.length);
    locals.set(push[1] + '.length',
      { noop: false, kind: 'constant',
        constant: next_.length });
    return true;
  }
  const setCall = /^([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*set\s*(?:\?\.)?\s*\(([\s\S]*)\)$/
    .exec(statement);
  // Reflect.set(target, key, value) defines a member,
  // not a Map entry; registerMemberDefinitionStatement
  // owns it.
  if (setCall && setCall[1] !== 'Reflect') {
    const args = splitTopLevel(setCall[2], ',')
      .map((arg) => arg.trim());
    if (args.length >= 2 && plainValue(args[1])) {
      const key = setCall[1] + '.get(' +
        containerKey(args[0]) + ')';
      if (selectedNextValue(args[1], params, getInfo)) {
        locals.set(key, noopInfo(undefined, true));
      } else locals.delete(key);
      return true;
    }
    return false;
  }
  const addCall = /^([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*add\s*(?:\?\.)?\s*\(([\s\S]*)\)$/
    .exec(statement);
  if (addCall && containers.setSizes.has(addCall[1]) &&
      plainValue(addCall[2])) {
    const size = containers.setSizes.get(addCall[1]);
    if (size === 0 &&
        selectedNextValue(addCall[2], params, getInfo)) {
      locals.set(addCall[1] + '[0]',
        noopInfo(undefined, true));
    }
    containers.setSizes.set(addCall[1], size + 1);
    return true;
  }
  const indexAssign =
    /^([A-Za-z_$][\w$]*)\s*\[\s*(\d+)\s*\]\s*=(?![=>])\s*([\s\S]+)$/
      .exec(statement);
  if (indexAssign && plainValue(indexAssign[3])) {
    const key = indexAssign[1] + '[' + indexAssign[2] + ']';
    if (selectedNextValue(indexAssign[3], params, getInfo)) {
      locals.set(key, noopInfo(undefined, true));
    } else locals.delete(key);
    if (containers.arrays.has(indexAssign[1])) {
      const length = Math.max(
        containers.arrays.get(indexAssign[1]),
        Number(indexAssign[2]) + 1);
      containers.arrays.set(indexAssign[1], length);
      locals.set(indexAssign[1] + '.length',
        { noop: false, kind: 'constant', constant: length });
    }
    return true;
  }
  // Member assignment of a plain/selected value:
  // o.f = next; o.f = [next].at(0); o['f'] = verify
  // un-registers the member.
  const memberAssign =
    /^([A-Za-z_$][\w$]*)\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\s*\[\s*(['"`])([A-Za-z_$][\w$]*)\3\s*\])\s*=(?![=>])\s*([\s\S]+)$/
      .exec(statement);
  if (memberAssign && plainValue(memberAssign[5])) {
    const key = memberAssign[1] + '.' +
      (memberAssign[2] || memberAssign[4]);
    if (selectedNextValue(memberAssign[5], params, getInfo)) {
      locals.set(key, noopInfo(undefined, true));
    } else locals.delete(key);
    return true;
  }
  const assign =
    /^(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=(?![=>])\s*([\s\S]+)$/
      .exec(statement);
  if (assign) {
    const rhs = stripOuterParens(assign[2].trim());
    if (SCHEDULER_NAMES.test(rhs)) {
      clearContainerKeys(assign[1], locals, containers);
      locals.set(assign[1], { noop: true, kind: 'noop',
        scheduler: true });
      return true;
    }
    // n = a[0] / n = m.get('f') / n = [...s][0] where
    // that access is a registered proceeding local.
    const access =
      /^([A-Za-z_$][\w$]*)\s*\[\s*(\d+)\s*\]$/.exec(rhs) ||
      /^\[\s*\.\.\.\s*([A-Za-z_$][\w$]*)\s*\]\s*\[\s*(\d+)\s*\]$/
        .exec(rhs);
    const getAccess =
      /^([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*get\s*\(\s*([\s\S]*)\)$/
        .exec(rhs);
    const key = access
      ? access[1] + '[' + access[2] + ']'
      : getAccess
        ? getAccess[1] + '.get(' +
            containerKey(getAccess[2]) + ')'
        : null;
    if (key && locals.get(key) && locals.get(key).proceeds) {
      clearContainerKeys(assign[1], locals, containers);
      locals.set(assign[1], noopInfo(undefined, true));
      return true;
    }
    // n = [next].at(0) / n = o[k] / n = (() => next)()
    // binds next itself; o = Object.assign({}, { f:
    // next }) / a = Object.values({ f: next }) binds a
    // plain container whose reads register exactly.
    if (selectedNextValue(rhs, params, getInfo)) {
      clearContainerKeys(assign[1], locals, containers);
      locals.set(assign[1], noopInfo(undefined, true));
      return true;
    }
    if (plainContainerBinding(rhs, params, getInfo) &&
        registerContainerLocal(assign[1], rhs, locals,
          params, getInfo, containers)) {
      return true;
    }
    // Last assignment wins: let n; n = next; n = verify;
    // n() calls verify, not next, so a reassignment
    // that binds neither next, a scheduler, nor a plain
    // container un-aliases the name (and its container
    // reads: a = [next]; a = verify; a[0]() is no
    // longer next). Return false so the statement
    // itself is still judged: n = verify(req) may
    // check or throw before n() runs.
    locals.delete(assign[1]);
    clearContainerKeys(assign[1], locals, containers);
  }
  return false;
}
// Does this callback value, when invoked with no (or a
// benign) argument, unconditionally call next()? next
// itself, next.bind(null), a known proceeding helper, or
// a function literal whose body proceeds. A callback
// that checks first (() => req.user ? next() :
// res.status(401).send()) does not proceed.
function callbackProceedsNext(callback, params, getInfo) {
  return analysisGuard(() =>
    callbackProceedsNextInner(callback, params, getInfo));
}
function callbackProceedsNextInner(callback, params, getInfo) {
  const names = nextNames(params);
  const arg = stripOuterParens(String(callback).trim());
  if (names.has(arg)) return true;
  if (selectedNextValue(arg, params, getInfo)) return true;
  if (isNextCall(arg + '()', params, getInfo)) return true;
  if (getInfo && /^[A-Za-z_$][\w$]*$/.test(arg)) {
    const info = getInfo(arg, true);
    if (info && info.proceeds) return true;
  }
  const parsed = parseGateFunction(arg, 0, 'requireAuth');
  if (!parsed) return false;
  return functionBodyProceeds(parsed, params, getInfo);
}

// A class definition runs its static blocks and static
// field initializers immediately: class A { static {
// next(); } } proceeds exactly like a bare next(), and
// class A { static x = next(); } likewise. A checked
// static block (static { if (req.user) next(); }) and
// ordinary methods/constructors do not run at
// definition time.
function classStaticProceeds(text, params, getInfo) {
  const value = stripOuterParens(String(text).trim()
    .replace(/^new\s+/, ''));
  if (!/^class\b/.test(value)) return false;
  let parenDepth = 0;
  let bodyOpen = -1;
  for (let i = 0; i < value.length; i += 1) {
    if ('(['.includes(value[i])) parenDepth += 1;
    else if (')]'.includes(value[i])) parenDepth -= 1;
    else if (value[i] === '{' && parenDepth === 0) {
      bodyOpen = i;
      break;
    }
  }
  if (bodyOpen === -1) return false;
  const bodyClose = matchingClose(value, bodyOpen, '{', '}');
  if (bodyClose === -1) return false;
  const body = value.slice(bodyOpen + 1, bodyClose);
  let depth = 0;
  for (let i = 0; i < body.length; i += 1) {
    const char = body[i];
    if (char === '{') { depth += 1; continue; }
    if (char === '}') { depth -= 1; continue; }
    if (depth !== 0 || !body.startsWith('static', i) ||
        /[\w$]/.test(body[i - 1] || '') ||
        /[\w$]/.test(body[i + 6] || '')) continue;
    const rest = body.slice(i + 6);
    const block = /^\s*\{/.exec(rest);
    if (block) {
      const open = block[0].length - 1;
      const close = matchingClose(rest, open, '{', '}');
      if (close !== -1 &&
          branchProceeds(rest.slice(open + 1, close),
            'requireAuth', params, getInfo)) return true;
      i += 6 + (close === -1 ? rest.length : close);
      continue;
    }
    const field =
      /^\s+(?:#[A-Za-z_$][\w$]*|[A-Za-z_$][\w$]*)\s*=(?![=>])\s*([\s\S]*?)(?:;|\n|$)/.exec(rest);
    if (field &&
        (isNextCall(field[1], params, getInfo) ||
          statementProceeds(field[1], 'requireAuth', params,
            getInfo))) return true;
  }
  return false;
}
// An evaluated subexpression that calls next():
// [next()].length, ({ x: next() }),
// await Promise.resolve(next()), verify(next()),
// next() + verify(), [next()][next()] all evaluate the
// next() call before anything can check its result.
// Function/class definitions, short-circuit branches
// and ternary branches are not evaluated
// unconditionally and do not count through here.
function evaluatedProceeds(expr, params, getInfo) {
  const text = stripOuterParens(String(expr).trim()
    .replace(/^(?:await|void)\s+/, ''));
  if (!text || !text.includes('(')) return false;
  const names = [...nextNames(params)];
  if (!names.some((name) =>
      new RegExp('\\b' + name + '\\b').test(text))) {
    return false;
  }
  if (/^class\b/.test(text)) {
    return classStaticProceeds(text, params, getInfo);
  }
  if (parseGateFunction(text, 0, 'requireAuth')) {
    return false;
  }
  const sub = (part) => Boolean(part) &&
    isNextCall(String(part).trim(), params, getInfo);
  const ternary = splitTernary(text);
  if (ternary) {
    if (sub(ternary[0])) return true;
    const truth = deniedTruthiness(ternary[0], params,
      getInfo);
    if (truth === true) return sub(ternary[1]);
    if (truth === false) return sub(ternary[2]);
    return sub(ternary[1]) && sub(ternary[2]);
  }
  const logical = splitTopLevelOperator(text,
    ['??', '&&', '||']);
  if (logical) {
    if (sub(logical[0])) return true;
    if (logical[2] === '??') {
      return knownNullish(logical[0]) === true &&
        sub(logical[1]);
    }
    const truth = deniedTruthiness(logical[0], params,
      getInfo);
    return ((logical[2] === '&&' && truth === true) ||
      (logical[2] === '||' && truth === false)) &&
      sub(logical[1]);
  }
  const comma = splitTopLevel(text, ',');
  if (comma.length > 1 && !text.startsWith('[') &&
      !text.startsWith('{')) {
    // A checking operand before the proceeding one
    // guards it: (verify(), next()) evaluates next
    // only after the check, exactly like
    // verify(); next(); (next(), verify()) does not.
    return comma.some((part, at) => sub(part) &&
      !commaPrefixChecks(comma.slice(0, at), params,
        getInfo));
  }
  const assignment =
    /^(?:(?:const|let|var)\s+)?[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*\s*=(?![=>])\s*([\s\S]+)$/
      .exec(text);
  if (assignment &&
      !parseGateFunction(
        stripOuterParens(assignment[1].trim()), 0,
        'requireAuth')) {
    return sub(assignment[1]);
  }
  const unary = /^(?:[!+~-]|typeof\s+|void\s+|delete\s+)\s*([\s\S]+)$/
    .exec(text);
  if (unary && !splitTernary(unary[1]) &&
      !splitTopLevelOperator(unary[1],
        ['??', '&&', '||', '===', '!==', '==', '!=',
          '>=', '<=', '+', '-', '*', '/', '%', '<', '>']) &&
      sub(unary[1])) return true;
  if (text.startsWith('[')) {
    const close = matchingClose(text, 0, '[', ']');
    if (close !== -1) {
      const elements = splitTopLevel(
        text.slice(1, close), ',')
        .map((element) => element.trim()).filter(Boolean);
      if (elements.some((element) =>
          sub(element.replace(/^\.\.\./, '')))) return true;
      const suffix = text.slice(close + 1).trim();
      return Boolean(suffix) &&
        evaluatedProceeds('x' + suffix, params, getInfo);
    }
  }
  if (text.startsWith('{')) {
    const close = matchingClose(text, 0, '{', '}');
    if (close !== -1) {
      const properties = objectLiteralProperties(
        text.slice(0, close + 1)) || [];
      if (properties.some((property) =>
          !property.getter && !property.parsed &&
          property.valueText && sub(property.valueText))) {
        return true;
      }
      if (properties.some((property) =>
          property.spread && sub(property.spread))) {
        return true;
      }
      const suffix = text.slice(close + 1).trim();
      return Boolean(suffix) &&
        evaluatedProceeds('x' + suffix, params, getInfo);
    }
  }
  if (text.endsWith(')')) {
    let depth = 0;
    let open = -1;
    for (let i = text.length - 1; i >= 0; i -= 1) {
      if (text[i] === ')') depth += 1;
      else if (text[i] === '(') {
        depth -= 1;
        if (depth === 0) { open = i; break; }
      }
    }
    if (open > 0) {
      const callee = text.slice(0, open).trim()
        .replace(/\?\.\s*$/, '');
      const args = splitTopLevel(
        text.slice(open + 1, -1), ',')
        .map((arg) => arg.trim()).filter(Boolean);
      if (args.some((arg) =>
          !parseGateFunction(stripOuterParens(arg), 0,
            'requireAuth') && sub(arg))) return true;
      if (callee && !parseGateFunction(callee, 0,
            'requireAuth') &&
          !/^[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*$/
            .test(callee) &&
          sub(callee)) return true;
    }
  }
  if (text.endsWith(']')) {
    let depth = 0;
    let open = -1;
    for (let i = text.length - 1; i >= 0; i -= 1) {
      if (text[i] === ']') depth += 1;
      else if (text[i] === '[') {
        depth -= 1;
        if (depth === 0) { open = i; break; }
      }
    }
    if (open > 0) {
      if (sub(text.slice(open + 1, -1))) return true;
      const base = text.slice(0, open).trim()
        .replace(/\?\.\s*$/, '');
      if (base && sub(base)) return true;
    }
  }
  const memberRead = trailingMemberRead(text);
  if (memberRead && sub(memberRead[0])) return true;
  const binary = splitTopLevelOperator(text,
    ['===', '!==', '==', '!=', '>=', '<=', '**', '<<',
      '>>>', '>>', 'instanceof', 'in', '+', '-', '*', '/',
      '%', '&', '|', '^', '<', '>']);
  if (binary && binary[0].trim() && binary[1].trim() &&
      !/=$/.test(binary[0].trim())) {
    return sub(binary[0]) || sub(binary[1]);
  }
  return false;
}
function isNextCall(expr, params, getInfo) {
  return analysisGuard(() =>
    isNextCallInner(expr, params, getInfo));
}
function isNextCallInner(expr, params, getInfo) {
  assertChainBudget(expr);
  const text = stripOuterParens(expr)
    .replace(/^(?:await|void)\s+/, '');
  const names = nextNames(params);
  // !next() / +next() / !function () { next(); }() still
  // invoke their operand unconditionally, as do the word
  // unaries: typeof next(), void next(), delete next()
  // evaluate the call before discarding its result.
  const unary = /^(?:[!+~-]|typeof\s+|void\s+|delete\s+)\s*([\s\S]+)$/
    .exec(text);
  // The unary binds tighter than a following logical/
  // binary operator: !req.user || next() is
  // (!req.user) || next(), a checked mirror, not
  // !(req.user || next()).
  if (unary && !splitTernary(unary[1]) &&
      !splitTopLevelOperator(unary[1],
        ['??', '&&', '||', '===', '!==', '==', '!=',
          '>=', '<=', '+', '-', '*', '/', '%', '<', '>']) &&
      isNextCall(unary[1], params, getInfo)) {
    return true;
  }
  // yield next() / throw next() evaluate their operand
  // before suspending/throwing: next has already run.
  // throw verify() evaluates only the check.
  const yielded = /^(?:yield\*?|throw)\s+([\s\S]+)$/
    .exec(text);
  if (yielded) {
    return isNextCall(yielded[1], params, getInfo) ||
      statementProceeds(yielded[1], 'requireAuth', params,
        getInfo);
  }
  // Template interpolation runs its code: `${next()}`
  // (and the tagged spelling) invokes next.
  if (text.includes('${')) {
    let at = 0;
    while (at < text.length) {
      const dollar = text.indexOf('${', at);
      if (dollar === -1) break;
      let depth = 1;
      let end = dollar + 2;
      while (end < text.length && depth > 0) {
        if (text[end] === '{') depth += 1;
        else if (text[end] === '}') depth -= 1;
        end += 1;
      }
      const inner = text.slice(dollar + 2, end - 1);
      if (isNextCall(inner, params, getInfo) ||
          statementProceeds(inner, 'requireAuth', params,
            getInfo)) return true;
      at = end;
    }
  }
  // Indirect code execution runs the code it names:
  // (0, eval)("next()"), eval?.("next()"),
  // Function?.("next()")(), Reflect.construct(Function,
  // ["next()"])(), Function.call(null, "next()")(),
  // eval.call(null, "next()"),
  // (() => {}).constructor("next()")(),
  // next.constructor("next()")(), async/generator
  // constructor chains, and
  // require("vm").runInThisContext("next()") all
  // proceed exactly like eval("next()").
  if (/\b(?:eval|Function|constructor|runInThisContext|runInNewContext|runInContext|compileFunction|Script|Reflect)\b/
        .test(text) &&
      codeExecutorProceeds(text, params, getInfo)) {
    return true;
  }
  // eval('next()') runs the code it names, exactly like
  // the bare call; eval('verify()') runs only the check.
  // An alias runs it too: const E = eval; E('next()');
  // globalThis["eval"]('next()') likewise.
  const evalOpen = text.indexOf('(');
  if (evalOpen > 0 && evalOpen <= 128 &&
      evalCalleeKind(text.slice(0, evalOpen)
        .replace(/\?\.\s*$/, ''), getInfo) === 'eval') {
    const evalArg = /^\s*(['"`])([\s\S]*)\1\s*\)$/
      .exec(text.slice(evalOpen + 1));
    if (evalArg) {
      return isNextCall(evalArg[2], params, getInfo) ||
        statementProceeds(evalArg[2], 'requireAuth',
          params, getInfo);
    }
  }
  // new (class { constructor() { next(); } }) runs the
  // constructor now; a checking constructor does not
  // proceed. The unparenthesized new class spelling and
  // a named class expression are the same construction.
  if (/^new\s*\(?\s*class\b/.test(text)) {
    const classAt = text.indexOf('class');
    const bodyOpen = text.indexOf('{', classAt);
    const bodyClose = bodyOpen === -1 ? -1
      : matchingClose(text, bodyOpen, '{', '}');
    if (bodyClose !== -1) {
      const methods = parseClassMethods(
        text.slice(bodyOpen + 1, bodyClose));
      const ctor = methods.find(
        (method) => method.name === 'constructor');
      if (ctor && ctor.parsed &&
          functionBodyProceeds(ctor.parsed, params,
            getInfo)) return true;
      if (classStaticProceeds(text, params, getInfo)) {
        return true;
      }
    }
  }
  // new A() runs the known local class's constructor
  // now: class A { constructor() { next(); } } new A();
  // proceeds exactly like the class-expression
  // spelling; a checking constructor does not.
  const construction =
    /^new\s+([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\([\s\S]*\)$/
      .exec(text);
  if (construction && getInfo) {
    const chain = construction[1].replace(/\s+/g, '')
      .replace(/\?\./g, '.');
    const ctor = constructorInfo(chain, getInfo);
    if (ctor && ctor.proceeds) return true;
  }
  const direct = /^([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\(\s*(?:\.\.\.\s*\[\s*\]\s*)?\)$/
    .exec(text);
  if (direct && names.has(direct[1])) return true;
  // (next)() invokes next exactly like next().
  const parenCallee =
    /^\(+\s*([A-Za-z_$][\w$]*)\s*\)+\s*(?:\?\.)?\s*\(\s*\)$/
      .exec(text);
  if (parenCallee && names.has(parenCallee[1])) return true;
  if (getInfo) {
    // Registered container accesses: a[0](), [...s][0](),
    // m.get('f')(), o['f']() where that access holds
    // next; and a scheduler alias t(next, 0) where
    // const t = setTimeout.
    const indexed =
      /^([A-Za-z_$][\w$]*)\s*\[\s*(\d+)\s*\]\s*(?:\?\.)?\s*\(\s*\)$/
        .exec(text) ||
      /^\[\s*\.\.\.\s*([A-Za-z_$][\w$]*)\s*\]\s*\[\s*(\d+)\s*\]\s*(?:\?\.)?\s*\(\s*\)$/
        .exec(text);
    if (indexed) {
      const info = getInfo(
        indexed[1] + '[' + indexed[2] + ']', true);
      if (info && info.proceeds) return true;
    }
    const getCall =
      /^([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*get\s*\(\s*([\s\S]*)\)\s*(?:\?\.)?\s*\(\s*\)$/
        .exec(text);
    if (getCall) {
      const info = getInfo(getCall[1] + '.get(' +
        containerKey(getCall[2]) + ')', true);
      if (info && info.proceeds) return true;
    }
    const memberCall =
      /^([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\[\s*(['"`])([A-Za-z_$][\w$]*)\2\s*\]\s*(?:\?\.)?\s*\(\s*\)$/
        .exec(text);
    if (memberCall) {
      const info = getInfo(
        memberCall[1] + '.' + memberCall[3], true);
      if (info && info.proceeds) return true;
    }
    // o[k]() with k bound to a string constant naming a
    // member that holds next: const o = { f: next };
    // const k = 'f'; o[k]() calls next.
    const boundKeyCall =
      /^([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*(?:\?\.)?\s*\(\s*\)$/
        .exec(text);
    if (boundKeyCall) {
      const keyInfo = getInfo(boundKeyCall[2], true);
      const key = keyInfo &&
        (keyInfo.stringValue ||
          (typeof keyInfo.constant === 'string'
            ? keyInfo.constant : null));
      if (key) {
        const info = getInfo(
          boundKeyCall[1] + '.' + key, true);
        if (info && info.proceeds) return true;
      }
    }
    const schedulerAlias =
      /^([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\(([\s\S]*)\)$/
        .exec(text);
    if (schedulerAlias) {
      const info = getInfo(schedulerAlias[1], true);
      const open = text.indexOf('(');
      const first = splitTopLevel(schedulerAlias[2],
        ',')[0].trim();
      const code = /^(['"`])([\s\S]*)\1$/.exec(
        stripOuterParens(first));
      if (info && info.scheduler && open !== -1 &&
          matchingClose(text, open, '(', ')') ===
            text.length - 1 &&
          (callbackProceedsNext(first, params, getInfo) ||
            (code &&
              (isNextCall(code[2].trim(), params,
                  getInfo) ||
                statementProceeds(code[2].trim(),
                  'requireAuth', params, getInfo))))) {
        return true;
      }
    }
  }
  // next.call(null) / next.apply(null, []) /
  // next.call(null, ...[]) invoke next with no error,
  // as do the optional-chain spellings next?.call(null)
  // and next.call?.(null): next is always present, so
  // the ?. never short-circuits.
  // next.call.call(next) invokes Function.prototype.call
  // with next as its this: next() with no argument.
  const callCall =
    /^([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*call\s*(?:\?\.|\.)\s*call\s*(?:\?\.)?\s*\(\s*([A-Za-z_$][\w$]*)\s*\)$/
      .exec(text);
  if (callCall && names.has(callCall[1]) &&
      names.has(callCall[2])) return true;
  // A value that is next, however read back, invoked
  // through .call/.apply: [next][0].call(null),
  // o.f.apply(null, []), m.get('f').call(null).
  const viaCall = trailingMemberCall(text, ['call', 'apply']);
  if (viaCall &&
      (names.has(stripOuterParens(viaCall[0].trim())) ||
        selectedNextValue(viaCall[0], params, getInfo))) {
    const args = splitTopLevel(viaCall[2], ',')
      .map((arg) => arg.trim()).filter(Boolean);
    const noError = viaCall[1] === 'apply'
      ? args.length <= 1 ||
        /^\[\s*\]$/.test(args[1] || '') ||
        /^(?:null|undefined)$/.test(args[1] || '')
      : args.length <= 1 ||
        /^\.\.\.\s*\[\s*\]$/.test(args[1] || '');
    if (noError) return true;
  }
  // Computed call/apply: next['call'](null),
  // next?.["call"]?.(null), [next][0]['apply'](null, []).
  if (text.endsWith(')')) {
    let depth = 0;
    let callOpen = -1;
    for (let i = text.length - 1; i >= 0; i -= 1) {
      if (text[i] === ')') depth += 1;
      else if (text[i] === '(') {
        depth -= 1;
        if (depth === 0) { callOpen = i; break; }
      }
    }
    if (callOpen > 0) {
      const callee = text.slice(0, callOpen).trim()
        .replace(/\?\.\s*$/, '');
      if (callee.endsWith(']')) {
        let bracketDepth = 0;
        let bracketOpen = -1;
        for (let i = callee.length - 1; i >= 0; i -= 1) {
          if (callee[i] === ']') bracketDepth += 1;
          else if (callee[i] === '[') {
            bracketDepth -= 1;
            if (bracketDepth === 0) {
              bracketOpen = i;
              break;
            }
          }
        }
        if (bracketOpen > 0) {
          const method = stringLiteralName(
            callee.slice(bracketOpen + 1, -1));
          const base = callee.slice(0, bracketOpen).trim()
            .replace(/\?\.\s*$/, '');
          const args = splitTopLevel(
            text.slice(callOpen + 1, -1), ',')
            .map((arg) => arg.trim()).filter(Boolean);
          if ((method === 'call' || method === 'apply') &&
              (names.has(stripOuterParens(base)) ||
                selectedNextValue(base, params, getInfo))) {
            const noError = method === 'apply'
              ? args.length <= 1 ||
                /^\[\s*\]$/.test(args[1] || '') ||
                /^(?:null|undefined)$/.test(args[1] || '')
              : args.length <= 1 ||
                /^\.\.\.\s*\[\s*\]$/.test(args[1] || '');
            if (noError) return true;
          }
        }
      }
    }
  }
  // Reflect.construct(next, []) / Reflect.apply(next,
  // null, []) invoke next with no error argument; a
  // bound alias (const fn = next; Reflect.construct(fn,
  // [])) is the same value.
  const reflectInvoke =
    /^Reflect\s*\.\s*(apply|construct)\s*\(/.exec(text);
  if (reflectInvoke) {
    const open = reflectInvoke[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close === text.length - 1) {
      const args = splitTopLevel(
        text.slice(open + 1, close), ',')
        .map((arg) => arg.trim()).filter(Boolean);
      const target = args[0] || '';
      const argList = reflectInvoke[1] === 'apply'
        ? args[2] : args[1];
      const ctor = reflectInvoke[1] === 'construct'
        ? constructorInfo(
            normalizeMemberChain(target), getInfo) : null;
      if (ctor && ctor.proceeds) return true;
      if ((names.has(stripOuterParens(target)) ||
            selectedNextValue(target, params, getInfo) ||
            callbackProceedsNext(target, params, getInfo)) &&
          (!argList || /^\[\s*\]$/.test(argList) ||
            /^(?:null|undefined)$/.test(argList))) {
        return true;
      }
    }
  }
  // Function.prototype.call.call(next) invokes
  // Function.prototype.call with next as its this and
  // no further argument: next(). The apply spellings
  // with an empty argument list are the same call.
  const prototypeCall =
    /^Function\s*\.\s*prototype\s*\.\s*(call|apply)\s*(?:\?\.|\.)\s*(call|apply)\s*(?:\?\.)?\s*\(/
      .exec(text);
  if (prototypeCall) {
    const open = prototypeCall[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close === text.length - 1) {
      const args = splitTopLevel(
        text.slice(open + 1, -1), ',')
        .map((arg) => arg.trim()).filter(Boolean);
      const target = args[0] || '';
      let rest = args.slice(1);
      if (prototypeCall[2] === 'apply') {
        const list = stripOuterParens(rest[0] || '');
        rest = list.startsWith('[') &&
            matchingClose(list, 0, '[', ']') ===
              list.length - 1
          ? splitTopLevel(list.slice(1, -1), ',')
              .map((arg) => arg.trim()).filter(Boolean)
          : ['<dynamic>'];
      }
      const noError = prototypeCall[1] === 'call'
        ? rest.length <= 1 ||
          /^\.\.\.\s*\[\s*\]$/.test(rest[1] || '')
        : rest.length <= 1 ||
          /^\[\s*\]$/.test(rest[1] || '') ||
          /^(?:null|undefined)$/.test(rest[1] || '');
      if (noError &&
          (names.has(stripOuterParens(target)) ||
            selectedNextValue(target, params, getInfo))) {
        return true;
      }
    }
  }
  // new Function('next', 'next()')(next) builds a
  // function whose parameter is bound to next at the
  // invocation, so its body calls next. A body naming
  // a parameter bound to anything else
  // (new Function('verify', 'verify()')(verify)) does
  // not proceed.
  // The Function constructor however spelled:
  // Function('next()')(), globalThis.Function(...)(),
  // globalThis["Function"](...)(), and through an
  // alias (const F = Function; F('next()')();
  // const { Function: F } = globalThis; F(...)()).
  const functionOpen = text.indexOf('(');
  if (functionOpen > 0 && functionOpen <= 128 &&
      evalCalleeKind(text.slice(0, functionOpen)
        .replace(/\?\.\s*$/, ''), getInfo) ===
        'function') {
    const open = functionOpen;
    const close = matchingClose(text, open, '(', ')');
    const rest = close === -1 ? ''
      : text.slice(close + 1).trim();
    const invoke = /^(?:\?\.)?\s*\(/.exec(rest);
    if (invoke) {
      const invokeOpen = invoke[0].length - 1;
      const invokeClose = matchingClose(rest, invokeOpen,
        '(', ')');
      if (invokeClose === rest.length - 1) {
        const ctorArgs = splitTopLevel(
          text.slice(open + 1, close), ',')
          .map((arg) => arg.trim()).filter(Boolean);
        const literal = (arg) => {
          const match = /^(['"`])([\s\S]*)\1$/.exec(
            stripOuterParens(arg || ''));
          return match ? match[2].trim() : null;
        };
        const body = literal(ctorArgs[ctorArgs.length - 1]);
        const paramNames = ctorArgs.slice(0, -1)
          .map(literal);
        const invokeArgs = splitTopLevel(
          rest.slice(invokeOpen + 1, invokeClose), ',')
          .map((arg) => arg.trim());
        if (body && paramNames.every(Boolean)) {
          const effective = [...(params || [])];
          while (effective.length < 2) effective.push('req');
          paramNames.forEach((param, at) => {
            const arg = invokeArgs[at] || '';
            if (names.has(stripOuterParens(arg)) ||
                selectedNextValue(arg, params, getInfo) ||
                callbackProceedsNext(arg, params, getInfo)) {
              effective.push(param);
            }
          });
          const bodyText = body.replace(/^return\b\s*/, '');
          if (isNextCall(bodyText, effective, getInfo) ||
              statementProceeds(bodyText, 'requireAuth',
                effective, getInfo)) return true;
        }
      }
    }
  }
  // Invoking a value that is next itself proceeds,
  // however the value was read back: [next].at(0)(),
  // Object.values({ f: next })[0](),
  // Object.assign({}, { f: next }).f(), o[k]() with k
  // bound to 'f', (() => next)()(). An error argument
  // is error handling, not a proceed, exactly like
  // next(err).
  if (text.endsWith(')')) {
    let depth = 0;
    let open = -1;
    for (let i = text.length - 1; i >= 0; i -= 1) {
      if (text[i] === ')') depth += 1;
      else if (text[i] === '(') {
        depth -= 1;
        if (depth === 0) { open = i; break; }
      }
    }
    if (open > 0) {
      const args = text.slice(open + 1, -1).trim();
      const callee = text.slice(0, open)
        .replace(/\?\.\s*$/, '').trim();
      if ((!args || /^\.\.\.\s*\[\s*\]$/.test(args)) &&
          callee &&
          // A callee carrying a top-level comma is a
          // comma sequence whose last operand is a call
          // (verify(), next(), verify()), not an
          // invocation of the sequence; the comma
          // handling judges it operand by operand.
          splitTopLevel(callee, ',').length === 1 &&
          selectedNextValue(callee, params, getInfo)) {
        // (verify(), next)() checks first, exactly like
        // verify(); next(); (send(), next)() does not.
        const calleeParts = splitTopLevel(
          stripOuterParens(callee), ',');
        if (calleeParts.length > 1 &&
            commaPrefixChecks(calleeParts.slice(0, -1),
              params, getInfo)) {
          return false;
        }
        return true;
      }
    }
  }
  // Deferred next: setTimeout / nextTick / queueMicrotask /
  // Promise.then with next itself, next.bind(null), or a
  // callback whose body proceeds unconditionally
  // (() => next(), function () { next(); }). A callback
  // that checks first (() => req.user ? next() :
  // res.status(401).send()) does not proceed either way.
  const callbackProceeds = (callback) =>
    callbackProceedsNext(callback, params, getInfo);
  // Deferred next: setTimeout / setInterval /
  // requestAnimationFrame / nextTick / queueMicrotask
  // with next itself or a proceeding callback. An
  // interval/rAF callback runs (repeatedly / next frame)
  // exactly like a timeout for reaching the handler.
  const scheduled =
    /^(?:(?:globalThis|window|global|self)\s*(?:\?\.|\.)\s*)?(?:queueMicrotask|setImmediate|setTimeout|setInterval|requestAnimationFrame|requestIdleCallback|process\s*\.\s*nextTick)\s*(?:\?\.)?\s*\(([\s\S]*)\)$/
      .exec(text);
  if (scheduled) {
    const first = splitTopLevel(scheduled[1], ',')[0]
      .trim();
    if (callbackProceeds(first)) return true;
    // setTimeout("next()", 0) evaluates the string as
    // code when the timer fires, exactly like eval;
    // setTimeout("verify()", 0) runs only the check.
    const code = /^(['"`])([\s\S]*)\1$/.exec(
      stripOuterParens(first));
    if (code &&
        (isNextCall(code[2].trim(), params, getInfo) ||
          statementProceeds(code[2].trim(), 'requireAuth',
            params, getInfo))) {
      return true;
    }
  }
  // Object-literal member next: ({ n: next }).n(),
  // ({ next }).next(), ({ n: () => next() }).n(), and the
  // computed ({ n: next })['n']() spelling (the mask keeps
  // identifier-shaped property strings). The member value
  // is next itself (or a proceeding function), so calling
  // it proceeds; a member holding anything else
  // (({ n: verify }).n()) does not.
  if (text.startsWith('(') && text[1] === '{') {
    const objectClose = matchingClose(text, 1, '{', '}');
    const rest = objectClose === -1 ? ''
      : text.slice(objectClose + 1).trim();
    const member =
      /^\)\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|\s*(?:\?\.)?\s*\[\s*(['"`])([A-Za-z_$][\w$]*)\2\s*\])\s*(?:\?\.)?\s*\(\s*\)$/
        .exec(rest);
    if (member) {
      const property = member[1] || member[3];
      const properties = objectLiteralProperties(
        text.slice(1, objectClose + 1)) || [];
      const found = properties.find((entry) =>
        entry.name === property);
      if (found) {
        if (found.parsed) {
          return functionBodyProceeds(found.parsed, params,
            getInfo);
        }
        if (found.valueText &&
            callbackProceeds(found.valueText)) return true;
      }
    }
  }
  // Promise chains: Promise.all([]).then(next),
  // Promise.all([verify(req)]).finally(() => next()),
  // verify(req).catch(() => next()),
  // Promise.resolve().finally(next). Settlement decides
  // (see promiseBaseSettlement): a then-next needs a
  // definite resolve, a catch-next a possible rejection
  // (bare next there receives the error, so .catch(next)
  // is error handling, not a proceed), a finally-next
  // any settlement.
  if (promiseChainProceeds(text, (callback, method) => {
    const arg = stripOuterParens(String(callback).trim());
    if (names.has(arg)) return method !== 'catch';
    return callbackProceeds(callback);
  })) return true;
  // Promise.resolve(next).then(f => f()): the resolved
  // value is next itself (or a proceeding function), and
  // the then-callback invokes its parameter
  // unconditionally, so the handler runs after a
  // fallthrough 401. A callback that checks first
  // (f => { if (req.user) f(); }) does not proceed.
  const resolvedValue =
    /^Promise\s*\.\s*resolve\s*\(([\s\S]*)\)\s*(?:\?\.|\.)\s*then\s*\(([\s\S]*)\)$/
      .exec(text);
  if (resolvedValue) {
    // Split resolve arg / then args at the top level: the
    // greedy groups above can overrun nested parens, so
    // re-derive both from matching closes.
    const resolveOpen = text.indexOf('(');
    const resolveClose = matchingClose(text, resolveOpen,
      '(', ')');
    const thenRest = resolveClose === -1 ? ''
      : text.slice(resolveClose + 1).trim();
    const thenHead = /^(?:\?\.|\.)\s*then\s*\(/.exec(thenRest);
    if (thenHead) {
      const thenOpen = thenHead[0].length - 1;
      const thenClose = matchingClose(thenRest, thenOpen,
        '(', ')');
      const tail = thenClose === -1 ? 'x'
        : thenRest.slice(thenClose + 1).trim();
      if (thenClose !== -1 && (tail === '' ||
          /^(?:\?\.|\.)\s*(?:catch|finally)\s*\([\s\S]*\)$/
            .test(tail))) {
        const value = stripOuterParens(
          text.slice(resolveOpen + 1, resolveClose).trim());
        const callback = splitTopLevel(
          thenRest.slice(thenOpen + 1, thenClose), ',')[0];
        const parsed = callback &&
          parseGateFunction(stripOuterParens(callback.trim()),
            0, 'requireAuth');
        if (parsed && parsed.params.length &&
            callbackProceedsNext(value, params, getInfo)) {
          const effective = [...(params || [])];
          while (effective.length < 2) effective.push('req');
          effective.push(parsed.params[0]);
          if (functionBodyProceeds(parsed, effective,
              getInfo)) return true;
        }
      }
    }
  }
  // [1].forEach(() => next()) / [1].map(next) and the
  // other iterating methods (filter/some/every/find/
  // flatMap/reduce with an initial value, ...): iterating
  // a non-empty array literal invokes the callback, so
  // an unconditional next() inside proceeds. An empty
  // array never invokes it, a one-element reduce with
  // no initial value never invokes it either, and a
  // conditional callback checks first; those stay real.
  // The same holds for Array.of(1).forEach(cb),
  // Array.from([1], cb),
  // new Set([1]).forEach(cb), new Map([[1, 1]]).forEach(cb)
  // and Object.keys/values/entries({ a: 1 }).forEach(cb).
  const iterateMethods =
    'forEach|map|filter|some|every|find|findIndex|' +
    'findLast|findLastIndex|flatMap|reduce|reduceRight';
  const elementBoundCallback = (callback, entries,
      paramAt) => {
    if (!callback || !entries || !entries.length) {
      return false;
    }
    const parsed = parseGateFunction(
      stripOuterParens(String(callback).trim()), 0,
      'requireAuth');
    const param = parsed && parsed.params[paramAt || 0];
    if (!param) return false;
    if (!entries.some((entry) =>
        containerEntryProceeds(entry, params, getInfo))) {
      return false;
    }
    const effective = [...(params || [])];
    while (effective.length < 2) effective.push('req');
    effective.push(param);
    return functionBodyProceeds(parsed, effective, getInfo);
  };
  const iterateCall = (receiverElements, rest, entries) => {
    const method = new RegExp(
      '^(?:\\?\\.|\\.)\\s*(' + iterateMethods +
      ')\\s*(?:\\?\\.)?\\s*\\(').exec(rest);
    if (!receiverElements || !method) return false;
    const open = method[0].length - 1;
    const close = matchingClose(rest, open, '(', ')');
    if (close !== rest.length - 1) return false;
    const args = splitTopLevel(rest.slice(open + 1, close), ',')
      .map((arg) => arg.trim()).filter(Boolean);
    const isReduce = method[1] === 'reduce' ||
      method[1] === 'reduceRight';
    if (isReduce && receiverElements < 2 && args.length < 2) {
      return false;
    }
    return callbackProceeds(args[0]) ||
      elementBoundCallback(args[0], entries,
        isReduce ? 1 : 0);
  };
  if (text.startsWith('[')) {
    const arrayClose = matchingClose(text, 0, '[', ']');
    if (arrayClose !== -1) {
      const elements = splitTopLevel(
        text.slice(1, arrayClose), ',')
        .map((element) => element.trim()).filter(Boolean);
      if (elements.length &&
          iterateCall(elements.length,
            text.slice(arrayClose + 1).trim(),
            elements.map((valueText) => ({ valueText })))) {
        return true;
      }
    }
  }
  // Array.of(1).forEach(cb) iterates its arguments like
  // [1].forEach(cb); Array.of() iterates nothing.
  const arrayOf = /^Array\s*\.\s*of\s*\(/.exec(text);
  if (arrayOf) {
    const open = arrayOf[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close !== -1) {
      const elements = splitTopLevel(
        text.slice(open + 1, close), ',')
        .map((element) => element.trim()).filter(Boolean);
      if (elements.length &&
          iterateCall(elements.length,
            text.slice(close + 1).trim(),
            elements.map((valueText) => ({ valueText })))) {
        return true;
      }
    }
  }
  const arrayFrom = /^Array\s*\.\s*from\s*\(/.exec(text);
  if (arrayFrom) {
    const open = arrayFrom[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close === text.length - 1) {
      const args = splitTopLevel(text.slice(open + 1, close), ',')
        .map((arg) => arg.trim()).filter(Boolean);
      const source = stripOuterParens(args[0] || '');
      const nonEmpty = (source.startsWith('[') &&
          splitTopLevel(source.slice(1, -1), ',')
            .map((element) => element.trim())
            .filter(Boolean).length > 0) ||
        /^(['"`]) +\1$/.test(source) ||
        /^new\s+(?:Set|Map)\s*\(\s*\[\s*[^\]]/.test(source);
      if (nonEmpty && args[1] &&
          (callbackProceeds(args[1]) ||
            elementBoundCallback(args[1],
              arrayElementsOfExpr(source, params, getInfo),
              0))) {
        return true;
      }
    }
  }
  const collectionNew =
    /^new\s+(?:Set|Map)\s*\(\s*\[/.exec(text);
  if (collectionNew) {
    const open = text.indexOf('(', collectionNew[0].length - 4);
    const close = matchingClose(text, open, '(', ')');
    if (close !== -1) {
      const inner = text.slice(open + 1, close).trim();
      const elements = inner.startsWith('[')
        ? splitTopLevel(inner.slice(1, -1), ',')
            .map((element) => element.trim()).filter(Boolean)
        : [];
      if (elements.length &&
          iterateCall(elements.length,
            text.slice(close + 1).trim(),
            elements.map((valueText) => ({ valueText })))) {
        return true;
      }
    }
  }
  const objectKeys =
    /^Object\s*\.\s*(keys|values|entries)\s*\(/.exec(text);
  if (objectKeys) {
    const open = objectKeys[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close !== -1) {
      const inner = stripOuterParens(
        text.slice(open + 1, close).trim());
      const members = objectPropertiesOfExpr(inner, params,
        getInfo);
      const count = members ? members.size : 0;
      const rest = text.slice(close + 1).trim();
      if (count && iterateCall(count, rest)) return true;
      // Object.keys({ f: next }).forEach(k =>
      // ({ f: next })[k]()) binds k to each key in
      // turn; Object.values(...).forEach(f => f())
      // binds f to each value. A callback that proceeds
      // for a bound key/value proceeds.
      const method = new RegExp(
        '^(?:\\?\\.|\\.)\\s*(' + iterateMethods +
        ')\\s*(?:\\?\\.)?\\s*\\(').exec(rest);
      if (members && method) {
        const argsOpen = method[0].length - 1;
        const argsClose = matchingClose(rest, argsOpen,
          '(', ')');
        const callback = argsClose === rest.length - 1
          ? splitTopLevel(
              rest.slice(argsOpen + 1, argsClose), ',')[0]
          : null;
        const parsed = callback && parseGateFunction(
          stripOuterParens(callback.trim()), 0, 'requireAuth');
        const param = parsed && parsed.params[0];
        if (param) {
          for (const [key, entry] of members) {
            if (objectKeys[1] === 'values' ||
                objectKeys[1] === 'entries') {
              if (containerEntryProceeds(entry, params,
                    getInfo)) {
                const effective = [...(params || [])];
                while (effective.length < 2) {
                  effective.push('req');
                }
                effective.push(param);
                if (functionBodyProceeds(parsed, effective,
                      getInfo)) return true;
              }
              continue;
            }
            const boundGetInfo = (name, forFunctionBody) =>
              name === param
                ? { noop: false, kind: 'string',
                    stringValue: key, constant: key }
                : getInfo(name, forFunctionBody);
            if (functionBodyProceeds(parsed, params,
                  boundGetInfo)) return true;
          }
        }
      }
    }
  }
  // Callback APIs that always invoke their callback:
  // fs.readFile('x', () => next()) / fs.stat('x', next)
  // run next when the operation completes, and
  // emitter.on('x', next) / ee.once('x', () => next())
  // register next as a listener the emit reaches. After
  // a fallthrough 401 either proceeds to the handler; a
  // conditional callback checks first and stays real.
  const callbackApi =
    /^([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\(([\s\S]*)\)$/
      .exec(text);
  if (callbackApi) {
    const callee = callbackApi[1].replace(/\s+/g, '')
      .replace(/\?\./g, '.');
    const open = text.indexOf('(', callbackApi[1].length - 1);
    const close = open === -1 ? -1
      : matchingClose(text, open, '(', ')');
    if (close === text.length - 1) {
      const args = splitTopLevel(
        text.slice(open + 1, close), ',')
        .map((arg) => arg.trim()).filter(Boolean);
      const last = args[args.length - 1];
      const isFs = /^(?:fs|fsPromises|nodeFs)(?:\.[A-Za-z_$][\w$]*)+$/
        .test(callee) && !/Sync$/.test(callee) &&
        !callee.split('.').includes('promises');
      const isEmitter =
        /(?:^|\.)(?:on|once|addListener|prependListener|prependOnceListener)$/
          .test(callee) && args.length >= 2;
      if ((isFs || isEmitter) && last &&
          callbackProceeds(last)) return true;
    }
  }
  // require('fs').readFile('x', () => next()): the
  // chained require names the same callback API. The
  // module string is masked, so the fs method name is
  // the signal; a Sync method has no callback.
  const requireFs =
    /^require\s*\(\s*(['"`])[\s\S]*?\1\s*\)\s*(?:\?\.|\.)\s*(readFile|writeFile|appendFile|stat|lstat|readdir|access|mkdir|rmdir|unlink|rename|copyFile|open|read|write|close|exists|realpath|chmod|chown|truncate|watchFile)\s*(?:\?\.)?\s*\(([\s\S]*)\)$/
      .exec(text);
  if (requireFs) {
    const args = splitTopLevel(requireFs[3], ',')
      .map((arg) => arg.trim()).filter(Boolean);
    const last = args[args.length - 1];
    if (last && callbackProceeds(last)) return true;
  }
  const promisedCallback =
    /^Promise\s*\.\s*resolve\s*\([\s\S]*\)\s*\.\s*then\s*\(([\s\S]*)\)$/
      .exec(text);
  if (promisedCallback &&
      callbackProceeds(
        splitTopLevel(promisedCallback[1], ',')[0])) {
    return true;
  }
  // new Promise(r => r()).then(next): an executor that
  // resolves unconditionally (directly, in a block, or via
  // a scheduler) runs the .then callback exactly like
  // Promise.resolve().then(next). A rejecting executor, a
  // conditional resolve, or one that never resolves does
  // not proceed, so those stay real gates.
  const newPromise = /^new\s+Promise\s*\(/.exec(text);
  if (newPromise) {
    const open = newPromise[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    // The executor runs now: new Promise(r => r(next()))
    // evaluates next() whether or not anyone thens it,
    // as does an executor body that calls next itself.
    // r(next) / r(verify()) evaluate no next call.
    if (close !== -1) {
      const executor = parseGateFunction(
        text.slice(open + 1, close).trim(), 0, 'requireAuth');
      if (executor &&
          functionBodyProceeds(executor, params, getInfo)) {
        return true;
      }
      const resolveName = executor && executor.params[0];
      if (resolveName) {
        const body = executor.expression
          ? [executor.body]
          : gateBodyStatements(executor.body);
        for (const stmt of body) {
          const callText = stripOuterParens(stmt.trim()
            .replace(/^return\b\s*/, ''));
          if (!callText.startsWith(resolveName)) continue;
          const tail = callText.slice(resolveName.length)
            .trim().replace(/^\?\./, '').trim();
          if (!tail.startsWith('(') ||
              matchingClose(tail, 0, '(', ')') !==
                tail.length - 1) continue;
          if (splitTopLevel(tail.slice(1, -1), ',')
              .some((arg) =>
                isNextCall(arg, params, getInfo) ||
                statementProceeds(arg, 'requireAuth', params,
                  getInfo))) return true;
        }
      }
    }
    const rest = close === -1 ? '' : text.slice(close + 1).trim();
    const thenMatch = /^(?:\?\.|\.)\s*then\s*\(/.exec(rest);
    if (thenMatch) {
      const thenOpen = thenMatch[0].length - 1;
      const thenClose = matchingClose(rest, thenOpen, '(', ')');
      const tail = thenClose === -1 ? 'x'
        : rest.slice(thenClose + 1).trim();
      if (thenClose !== -1 && (tail === '' ||
          /^(?:\?\.|\.)\s*(?:catch|finally)\s*\([\s\S]*\)$/
            .test(tail))) {
        const parsed = parseGateFunction(
          text.slice(open + 1, close).trim(), 0, 'requireAuth');
        const resolveName = parsed && parsed.params[0];
        if (resolveName) {
          const resolveCall = new RegExp(
            '^' + resolveName + '\\s*(?:\\?\\.)?\\s*\\([\\s\\S]*\\)$');
          const scheduledResolve = (chunk) => new RegExp(
            '^(?:(?:globalThis|window|global)\\s*\\.\\s*)?' +
            '(?:queueMicrotask|setImmediate|setTimeout|' +
            'process\\s*\\.\\s*nextTick)\\s*\\(\\s*(?:' +
            resolveName + '\\b|\\(?\\s*\\)?\\s*=>\\s*\\{?\\s*' +
            '(?:return\\s+)?' + resolveName + '\\s*\\()')
            .test(chunk);
          let resolves = false;
          if (parsed.expression) {
            const body = stripOuterParens(parsed.body.trim());
            resolves = resolveCall.test(body) ||
              scheduledResolve(body);
          } else {
            for (const stmt of gateBodyStatements(parsed.body)) {
              const chunk = stripOuterParens(
                stmt.trim().replace(/^return\b\s*/, ''));
              if (!chunk) continue;
              if (resolveCall.test(chunk) ||
                  scheduledResolve(chunk)) {
                resolves = true;
                break;
              }
              // A conditional/throwing/returning statement
              // before any resolve means the resolve may
              // never run: not an unconditional proceed.
              if (/^(?:if|for|while|switch|try|throw|return)\b/
                  .test(stmt.trim())) break;
            }
          }
          if (resolves && callbackProceeds(splitTopLevel(
              rest.slice(thenOpen + 1, thenClose), ',')[0])) {
            return true;
          }
        }
      }
    }
  }
  // Bare function IIFE: function () { next(); }() (the
  // !function () { next(); }() spelling reaches here
  // through the unary strip above).
  const fnIife =
    /^(?:async\s+)?function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\(/
      .exec(text);
  if (fnIife) {
    const parsed = parseGateFunction(text, 0, 'requireAuth');
    if (parsed && !parsed.expression) {
      const bodyOpen = text.indexOf('{', fnIife[0].length);
      const bodyClose = bodyOpen === -1 ? -1
        : matchingClose(text, bodyOpen, '{', '}');
      const rest = bodyClose === -1 ? ''
        : text.slice(bodyClose + 1).trim();
      const invoke = /^(?:\?\.)?\s*\(/.exec(rest);
      if (invoke) {
        const argsOpen = invoke[0].length - 1;
        const argsClose = matchingClose(rest, argsOpen,
          '(', ')');
        const tail = argsClose === -1 ? 'x'
          : rest.slice(argsClose + 1).trim();
        if (argsClose !== -1 && tail === '') {
          const args = splitTopLevel(
            rest.slice(argsOpen + 1, argsClose), ',')
            .map((arg) => arg.trim());
          const aliases = paramNextAliases(parsed, args,
            params, getInfo);
          const effective = [...(params || [])];
          while (effective.length < 2) effective.push('req');
          effective.push(...aliases);
          if (functionBodyProceeds(parsed, effective,
              getInfo)) return true;
        }
      }
    }
  }
  // Immediately-invoked function: (async () => { next(); })()
  // (and the plain/expression spellings) runs its body now,
  // so an unconditional next() inside proceeds exactly like
  // a bare next() after a fallthrough 401. A conditional or
  // empty body does not proceed. Arguments that pass next
  // itself ((n) => n())(next) alias it inside.
  if (text.startsWith('(')) {
    const fnClose = matchingClose(text, 0, '(', ')');
    const rest = fnClose === -1 ? ''
      : text.slice(fnClose + 1).trim();
    const invoke = /^(?:\?\.)?\s*\(/.exec(rest);
    if (invoke) {
      const argsOpen = invoke[0].length - 1;
      const argsClose = matchingClose(rest, argsOpen, '(', ')');
      const tail = argsClose === -1 ? 'x'
        : rest.slice(argsClose + 1).trim();
      const parsed = parseGateFunction(
        text.slice(1, fnClose).trim(), 0, 'requireAuth');
      if (parsed && argsClose !== -1 && (tail === '' ||
          /^(?:\?\.|\.)\s*(?:catch|finally)\s*\([\s\S]*\)$/
            .test(tail))) {
        const args = splitTopLevel(
          rest.slice(argsOpen + 1, argsClose), ',')
          .map((arg) => arg.trim());
        const aliases = paramNextAliases(parsed, args,
          params, getInfo);
        const effective = [...(params || [])];
        while (effective.length < 2) effective.push('req');
        effective.push(...aliases);
        if (parsed.expression) {
          if (isNextCall(parsed.body, effective) ||
              statementProceeds(parsed.body, 'requireAuth',
                effective, () => null)) return true;
        } else {
          const callsNext = [...nextNames(effective)].some(
            (name) => new RegExp(
              '\\b' + name + '\\s*(?:\\?\\.)?\\s*\\(')
              .test(parsed.body));
          if (callsNext && gateBodyIsNoop('requireAuth',
              effective, parsed.body, () => null)) return true;
        }
      }
    }
  }
  // Respellings that still invoke next unconditionally:
  // Reflect.apply(next, null, []), (0, next)(),
  // next.bind(null)(), Promise.resolve().then(next).
  const reflect = /^Reflect\s*\.\s*apply\s*\(\s*([A-Za-z_$][\w$]*)\s*,/
    .exec(text);
  if (reflect && names.has(reflect[1])) return true;
  const comma = /^\(\s*[^,()]+,\s*([A-Za-z_$][\w$]*)\s*\)\s*\(\s*\)$/
    .exec(text);
  if (comma && names.has(comma[1])) return true;
  const bound = /^([A-Za-z_$][\w$]*)\s*(?:\?\.\s*|\.\s*)bind\s*(?:\?\.)?\s*\([\s\S]*\)\s*(?:\?\.)?\s*\(\s*\)$/
    .exec(text);
  if (bound && names.has(bound[1])) return true;
  const promised = /^Promise\s*\.\s*resolve\s*\(\s*\)\s*\.\s*then\s*\(\s*([A-Za-z_$][\w$]*)\s*\)$/
    .exec(text);
  if (promised && names.has(promised[1])) return true;
  // [next].forEach(f => f()) / [next].map(f => f()) and
  // [next][0]() invoke next unconditionally.
  const each = /^\[\s*([A-Za-z_$][\w$]*)\s*\]\s*(?:\?\.)?\s*\.\s*(?:forEach|map|filter|some|every|find|flatMap)\s*\(\s*\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>\s*\{?\s*(?:return\s+)?([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\(\s*\)\s*;?\s*\}?\s*\)$/
    .exec(text);
  if (each && names.has(each[1]) && each[2] === each[3]) {
    return true;
  }
  const indexedNext = /^\[\s*([A-Za-z_$][\w$]*)\s*\]\s*\[\s*0\s*\]\s*(?:\?\.)?\s*\(\s*\)$/
    .exec(text);
  if (indexedNext && names.has(indexedNext[1])) return true;
  if (/^class\b/.test(text) &&
      classStaticProceeds(text, params, getInfo)) {
    return true;
  }
  return evaluatedProceeds(text, params, getInfo);
}
// Info for the callee of a call expression, or null when the
// expression is not a plain identifier/member call.
function calleeInfo(expr, getInfo) {
  const match = /^([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*(?:\?\.)?\s*\(/
    .exec(stripOuterParens(expr).replace(/^await\s+/, ''));
  if (!match) return null;
  return getInfo(match[1].replace(/\s+/g, ''), true) || REAL_INFO;
}
// Split on every top-level occurrence of one logical
// operator (|| or &&), or null when there is none. A
// top-level ternary/comma changes what the operator
// binds, so those expressions are not split here.
function splitTopLevelLogical(text, operator) {
  if (splitTernary(text) ||
      splitTopLevel(text, ',').length > 1) return null;
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if ('([{'.includes(char)) depth += 1;
    else if (')]}'.includes(char)) depth -= 1;
    else if (depth === 0 && text.startsWith(operator, i) &&
        text[i + 2] !== operator[0]) {
      parts.push(text.slice(start, i));
      i += 1;
      start = i + 1;
    }
  }
  if (!parts.length) return null;
  parts.push(text.slice(start));
  return parts;
}
function knownTruthiness(condition, params, getInfo) {
  return analysisGuard(() =>
    knownTruthinessInner(condition, params, getInfo));
}
function knownTruthinessInner(condition, params, getInfo) {
  const text = stripOuterParens(condition).trim();
  const constant = constantValue(text);
  if (constant) return Boolean(constant.value);
  // Masked non-empty string: 'x' blanks to ' ' (spaces
  // between quotes, length > 2) and is truthy; '' is
  // falsy above. [] / {} literals are truthy, NaN falsy,
  // Infinity truthy: 'x' && next(), [] && next() and
  // NaN || next() all invoke next unconditionally. The
  // same holds for the other always-truthy values: a
  // regex literal (/x/ && next()), a Symbol()
  // (Symbol() && next()), a non-zero BigInt (1n &&
  // next(); 0n || next() selects next the other way),
  // a constructed object, a function/class value, and
  // the Object/Array factories that return one.
  if (/^(['"`]) +\1$/.test(text)) return true;
  if (text === 'NaN') return false;
  if (text === 'Infinity' || text === '-Infinity') return true;
  if (/^-\d+(?:\.\d+)?$/.test(text)) {
    return Number(text) !== 0;
  }
  const bigint = /^(-?)(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|\d[\d_]*)n$/
    .exec(text);
  if (bigint) return !/^[0_]+n$/.test(text.replace(/^-/, ''));
  if (/^\/(?:\\.|[^\/\n\[]|\[(?:\\.|[^\]])*\])+\/[a-z]*$/
      .test(text)) return true;
  const wholeCall = (head) => {
    const open = head[0].length - 1;
    return matchingClose(text, open, '(', ')') ===
      text.length - 1;
  };
  const symbolCall = /^Symbol\s*(?:\.\s*for\s*)?\(/.exec(text);
  if (symbolCall && wholeCall(symbolCall)) return true;
  const newCall = /^new\s+[A-Za-z_$][\w$.]*\s*\(/.exec(text);
  if (newCall && wholeCall(newCall)) return true;
  const factoryCall =
    /^(?:Object\s*\.\s*(?:assign|create|values|keys|entries|fromEntries|freeze|seal)|Array\s*\.\s*(?:of|from)|Promise\s*\.\s*(?:resolve|reject|all|allSettled|any|race))\s*\(/
      .exec(text);
  if (factoryCall && wholeCall(factoryCall)) return true;
  if (/^(?:async\s+)?function\b/.test(text) ||
      /^class\b/.test(text) ||
      /^[A-Za-z_$][\w$]*\s*=>/.test(text) ||
      (text.startsWith('(') &&
        parseGateFunction(text, 0, 'requireAuth'))) {
    return true;
  }
  // Logical composition: a decided operand decides the
  // whole condition whatever the other side says, so
  // if (req.user || true) next() and
  // if (true || req.user) next() proceed on the denied
  // path exactly like if (true) next(), while
  // if (req.user || false) / if (req.user && true) stay
  // checked (the unknown side still decides) and
  // if (req.user && false) never runs its branch.
  const orParts = splitTopLevelLogical(text, '||');
  if (orParts) {
    const truths = orParts.map((part) =>
      knownTruthiness(part, params, getInfo));
    if (truths.includes(true)) return true;
    if (truths.every((truth) => truth === false)) {
      return false;
    }
    return null;
  }
  const andParts = splitTopLevelLogical(text, '&&');
  if (andParts) {
    const truths = andParts.map((part) =>
      knownTruthiness(part, params, getInfo));
    if (truths.includes(false)) return false;
    if (truths.every((truth) => truth === true)) {
      return true;
    }
    return null;
  }
  if ((text.startsWith('[') &&
        matchingClose(text, 0, '[', ']') === text.length - 1) ||
      (text.startsWith('{') &&
        matchingClose(text, 0, '{', '}') === text.length - 1)) {
    return true;
  }
  // Bitwise-not of a numeric literal decides like the
  // number it produces: ~0 is -1 (truthy), ~-1 is 0.
  const bitwiseNot = /^~\s*\(?\s*(-?\d+)\s*\)?$/.exec(text);
  if (bitwiseNot) return (~Number(bitwiseNot[1])) !== 0;
  // Function-value facts about the next callback (always
  // present, always a function): typeof next ===
  // 'function', 'call' in next, next.length >= 0 are
  // decided whatever the request carries, so a next()
  // gated only by one of them proceeds unconditionally.
  // The mirror spellings decide the other way.
  const names = nextNames(params || []);
  const typeOf = /^typeof\s+([A-Za-z_$][\w$]*)\s*(===|!==|==|!=)\s*(['"`])([A-Za-z]+)\3$/
    .exec(text);
  if (typeOf && names.has(typeOf[1])) {
    const equal = typeOf[4] === 'function';
    return typeOf[2].startsWith('!') ? !equal : equal;
  }
  const inNext = /^(['"`])([A-Za-z_$][\w$]*)\1\s+in\s+([A-Za-z_$][\w$]*)$/
    .exec(text);
  if (inNext && names.has(inNext[3])) {
    return ['call', 'apply', 'bind', 'length', 'name',
      'prototype', 'constructor', 'toString'].includes(inNext[2]);
  }
  const lengthCompare = splitTopLevelOperator(text,
    ['>=', '<=', '>', '<']);
  if (lengthCompare) {
    const side = (part) => {
      const trimmed = stripOuterParens(part.trim());
      const lengthOf = /^([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*length$/
        .exec(trimmed);
      if (lengthOf && names.has(lengthOf[1])) {
        return { min: 0, max: Infinity };
      }
      return /^-?\d+(?:\.\d+)?$/.test(trimmed)
        ? { min: Number(trimmed), max: Number(trimmed) }
        : null;
    };
    const left = side(lengthCompare[0]);
    const right = side(lengthCompare[1]);
    if (left && right) {
      const op = lengthCompare[2];
      if (op === '>=') {
        if (left.min >= right.max) return true;
        if (left.max < right.min) return false;
      } else if (op === '>') {
        if (left.min > right.max) return true;
        if (left.max <= right.min) return false;
      } else if (op === '<=') {
        if (left.max <= right.min) return true;
        if (left.min > right.max) return false;
      } else if (op === '<') {
        if (left.max < right.min) return true;
        if (left.min >= right.max) return false;
      }
      return null;
    }
  }
  if (/^!/.test(text)) {
    const inner = knownTruthiness(text.slice(1), params, getInfo);
    return inner === null ? null : !inner;
  }
  // A bare req/res/next parameter is always present.
  if (/^[A-Za-z_$][\w$]*$/.test(text) && params.includes(text)) {
    return true;
  }
  // A bound constant flag: const DENY = false; if (DENY)
  // 401; next(); never rejects.
  if (/^[A-Za-z_$][\w$]*$/.test(text)) {
    const info = getInfo(text, true);
    if (info && 'constant' in info &&
        info.constant !== undefined) {
      return Boolean(info.constant);
    }
  }
  const call = /^([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*(?:\?\.)?\s*\([\s\S]*\)$/
    .exec(text);
  if (call) {
    const info = getInfo(call[1].replace(/\s+/g, ''), true);
    if (info && 'constant' in info &&
        info.constant !== undefined) {
      return Boolean(info.constant);
    }
  }
  const compared = /(?:===|!==|==|!=)\s*(?:true|false)$/
        .test(text)
    ? /^([\s\S]+?)\s*(===|!==|==|!=)\s*(true|false)$/
        .exec(text)
    : null;
  if (compared) {
    const inner = knownTruthiness(compared[1], params, getInfo);
    if (inner !== null) {
      const equal = inner === (compared[3] === 'true');
      return compared[2].startsWith('!') ? !equal : equal;
    }
  }
  // JSON.parse of a literal decides like the value it
  // produces: JSON.parse(\'{}\') && next() and
  // JSON.parse('[]') && next() invoke next, while
  // JSON.parse('null') && next() never does.
  const jsonParse =
    /^JSON\s*\.\s*parse\s*\(\s*(['"`])([\s\S]*)\1\s*\)$/
      .exec(text);
  if (jsonParse && jsonParse[2].trim()) {
    try {
      return Boolean(JSON.parse(jsonParse[2]));
    } catch (_) {
      return null;
    }
  }
  // Literal equality decides: if (1 === 1) next() and
  // if ('a' === 'a') next() run their branch, the
  // unequal spellings never do.
  const literalEquality = splitTopLevelOperator(text,
    ['===', '!==', '==', '!=']);
  if (literalEquality) {
    const literalValue = (side) => {
      const value = stripOuterParens(side.trim());
      if (value === 'NaN') return { value: NaN };
      if (value === 'Infinity') return { value: Infinity };
      if (value === '-Infinity') {
        return { value: -Infinity };
      }
      if (/^-?\d+(?:\.\d+)?$/.test(value)) {
        return { value: Number(value) };
      }
      const constant = constantValue(value);
      return constant || null;
    };
    const left = literalValue(literalEquality[0]);
    const right = literalValue(literalEquality[1]);
    if (left && right) {
      const strict = literalEquality[2].length === 3;
      // eslint-disable-next-line eqeqeq
      const equal = strict
        ? left.value === right.value
        : left.value == right.value;
      return literalEquality[2].startsWith('!')
        ? !equal : equal;
    }
  }
  // Self-comparison never rejects: if (req.user !== req.user)
  // return 401; next(); is a dead branch.
  const self = splitTopLevelOperator(text,
    ['===', '!==', '==', '!=']);
  if (self) {
    const normalize = (side) => stripOuterParens(side.trim())
      .replace(/\s+/g, '').replace(/\?\./g, '.');
    const left = normalize(self[0]);
    if (left && left === normalize(self[1]) &&
        /^[A-Za-z_$][\w$.]*$/.test(left)) {
      return !self[2].startsWith('!');
    }
  }
  return null;
}
// Truthiness on the denied path: the request carries no
// authenticated principal, so an auth-presence atom
// (req.user, req.session, session, userId, ...) is falsy
// there. A next() reached exactly when that atom is
// falsy — req.user || next(), !req.user && next(),
// req.user ? verify() : next(), if (user) verify();
// else next() — proceeds to the handler for the very
// request the gate was meant to reject, exactly like an
// unconditional next() after a fallthrough 401. The
// checked mirrors (req.user && next(),
// req.user ? next() : verify()) stay real: on the
// denied path they never call next.
const AUTH_PRESENCE_NAMES = new Set(['user', 'session',
  'auth', 'userId', 'currentUser', 'authUser', 'principal']);
// An auth-presence read, however the member is spelled:
// req.user, req?.user, req["user"], req?.['user'],
// req["us" + "er"], req[k] with k bound to 'user',
// ctx.session.user, an optional subfield of the
// principal (req.user?.id, req.session?.user?.id —
// undefined exactly when the principal is absent), and
// a reflective read of it (Reflect.get(req, "user")).
// The principal segment names the auth presence; a
// non-optional subfield (req.user.id) throws on the
// denied path instead of reading falsy, so only the
// optional spelling counts past the principal.
function authPresenceAtom(text, getInfo) {
  if (String(text).length > 512) return false;
  const atom = stripOuterParens(String(text).trim()
    .replace(/^await\s+/, ''));
  if (/^(?:user|session|userId|currentUser|authUser|principal)$/
      .test(atom)) return true;
  if (/^(?:auth|getServerSession)\s*\(\s*\)$/.test(atom)) {
    return true;
  }
  // Presence probes name the same atom: "user" in req,
  // Object.hasOwn(req, "user"), req.hasOwnProperty(
  // "user") and Reflect.has(req, "user") are truthy
  // exactly when the principal is present, so their
  // negation proceeds on the denied path like
  // !req.user does.
  const inProbe =
    /^(['"`])([A-Za-z_$][\w$]*)\1\s+in\s+[\s\S]+$/
      .exec(atom);
  if (inProbe) {
    return AUTH_PRESENCE_NAMES.has(inProbe[2]);
  }
  const hasProbe =
    /^(?:Object\s*(?:\?\.|\.)\s*hasOwn|Reflect\s*(?:\?\.|\.)\s*has|[\s\S]*?(?:\?\.|\.)\s*hasOwnProperty)\s*(?:\?\.)?\s*\(/.exec(atom);
  if (hasProbe) {
    const open = hasProbe[0].length - 1;
    const close = matchingClose(atom, open, '(', ')');
    if (close === atom.length - 1) {
      const args = splitTopLevel(atom.slice(open + 1, close),
        ',').map((arg) => arg.trim());
      const keyArg = /hasOwnProperty/.test(hasProbe[0])
        ? args[0] : args[1];
      const key = keyArg
        ? resolveKeyToken(keyArg, getInfo || (() => null))
        : null;
      return Boolean(key && AUTH_PRESENCE_NAMES.has(key));
    }
    return false;
  }
  const reflective =
    /^Reflect\s*(?:\?\.|\.)\s*get\s*(?:\?\.)?\s*\(/.exec(atom);
  if (reflective) {
    const open = reflective[0].length - 1;
    const close = matchingClose(atom, open, '(', ')');
    if (close === atom.length - 1) {
      const args = splitTopLevel(atom.slice(open + 1, close), ',')
        .map((arg) => arg.trim());
      const key = args[1]
        ? resolveKeyToken(args[1], getInfo || (() => null))
        : null;
      return Boolean(key && AUTH_PRESENCE_NAMES.has(key));
    }
    return false;
  }
  const head = /^[A-Za-z_$][\w$]*/.exec(atom);
  if (!head) return false;
  let rest = atom.slice(head[0].length);
  const segments = [];
  while (rest.trim()) {
    const member =
      /^\s*(\?\.|\.)\s*([A-Za-z_$][\w$]*)/.exec(rest);
    if (member) {
      segments.push({ name: member[2],
        optional: member[1] === '?.' });
      rest = rest.slice(member[0].length);
      continue;
    }
    const computedHead = /^\s*(\?\.)?\s*\[/.exec(rest);
    if (computedHead) {
      const open = computedHead[0].length - 1;
      const close = matchingClose(rest, open, '[', ']');
      if (close === -1) return false;
      const key = resolveKeyToken(
        rest.slice(open + 1, close),
        getInfo || (() => null));
      if (!key || key.startsWith('id:')) return false;
      segments.push({ name: key,
        optional: computedHead[1] === '?.' });
      rest = rest.slice(close + 1);
      continue;
    }
    return false;
  }
  if (!segments.length) return false;
  const last = segments[segments.length - 1];
  if (AUTH_PRESENCE_NAMES.has(last.name)) return true;
  // A credential header is an auth-presence atom like
  // the principal itself: req.headers.authorization
  // (and the cookie/x-api-key kin) is absent exactly
  // on the unauthenticated request, so
  // if (!req.headers.authorization) next() proceeds
  // for the request the gate was meant to reject.
  if (['authorization', 'cookie', 'x-api-key',
      'x-auth-token'].includes(last.name) &&
      segments.some((segment) =>
        segment.name === 'headers')) return true;
  // Any subfield of the principal is an auth-presence
  // atom: req.user.id / req.session.user.id read falsy
  // (or throw) when the principal is absent or carries
  // no id, so if (!req.user.id) next() proceeds for
  // the unauthenticated shape exactly like
  // if (!req.user) next(); the checked mirror
  // if (req.user.id) next() never runs there.
  return segments.some((segment) =>
    AUTH_PRESENCE_NAMES.has(segment.name));
}
function deniedTruthiness(condition, params, getInfo) {
  return analysisGuard(() =>
    deniedTruthinessInner(condition, params, getInfo));
}
function authPresenceKind(expr, getInfo) {
  const text = stripOuterParens(String(expr).trim()
    .replace(/^await\s+/, ''));
  if (authPresenceAtom(text, getInfo)) return 'present';
  if (/^[A-Za-z_$][\w$]*$/.test(text) && getInfo) {
    const info = getInfo(text, true);
    if (info && info.authPresence) return info.authPresence;
  }
  return null;
}
function deniedTruthinessInner(condition, params, getInfo) {
  const text = stripOuterParens(String(condition).trim());
  const known = knownTruthiness(text, params, getInfo);
  if (known !== null) return known;
  // A bound auth-presence alias (const ok = req.user;
  // if (!ok) next()) is falsy on the denied path
  // exactly like req.user itself; the negated binding
  // (const ok = !req.user; if (ok) next()) is truthy.
  const presence = authPresenceKind(text, getInfo);
  if (presence) return presence === 'absent';
  // typeof on the denied path: the principal is
  // undefined there, so
  // if (typeof req.user === \'undefined\') next()
  // proceeds for the rejected request, while
  // typeof req.user !== 'undefined' is the checked
  // mirror.
  const typeofCompared = splitTopLevelOperator(text,
    ['===', '!==', '==', '!=']);
  if (typeofCompared) {
    const typeofSide = (side) => {
      const match = /^typeof\s+([\s\S]+)$/
        .exec(stripOuterParens(side.trim()));
      return match &&
        authPresenceKind(match[1], getInfo) === 'present';
    };
    const stringSide = (side) => {
      const match = /^(['"`])([A-Za-z]+)\1$/
        .exec(stripOuterParens(side.trim()));
      return match ? match[2] : null;
    };
    const typeName = typeofSide(typeofCompared[0])
      ? stringSide(typeofCompared[1])
      : typeofSide(typeofCompared[1])
        ? stringSide(typeofCompared[0]) : null;
    if (typeName) {
      const equal = typeName === 'undefined';
      return typeofCompared[2].startsWith('!')
        ? !equal : equal;
    }
  }
  if (/^!/.test(text) && !/^!=/.test(text)) {
    const inner = deniedTruthiness(text.slice(1), params,
      getInfo);
    return inner === null ? null : !inner;
  }
  if (authPresenceAtom(text)) return false;
  const compared = splitTopLevelOperator(text,
    ['===', '!==', '==', '!=']);
  if (compared) {
    const nullishSide = (part) =>
      /^(?:null|undefined|void\s+0|false)$/
        .test(stripOuterParens(part.trim()));
    if ((authPresenceKind(compared[0], getInfo) ===
            'present' &&
          nullishSide(compared[1])) ||
        (authPresenceKind(compared[1], getInfo) ===
            'present' &&
          nullishSide(compared[0]))) {
      return compared[2].startsWith('!') ? false : true;
    }
  }
  const orParts = splitTopLevelLogical(text, '||');
  if (orParts) {
    const truths = orParts.map((part) =>
      deniedTruthiness(part, params, getInfo));
    if (truths.includes(true)) return true;
    if (truths.every((truth) => truth === false)) {
      return false;
    }
    return null;
  }
  const andParts = splitTopLevelLogical(text, '&&');
  if (andParts) {
    const truths = andParts.map((part) =>
      deniedTruthiness(part, params, getInfo));
    if (truths.includes(false)) return false;
    if (truths.every((truth) => truth === true)) {
      return true;
    }
    return null;
  }
  return null;
}
// An effect-free predicate whose value does not depend
// on auth presence: "x" in y, x instanceof y,
// a === b over plain reads. Beside next() it checks
// nothing (the in/instanceof beside-next rule), and as
// a logical/ternary condition it may select the
// proceeding branch on the denied path exactly like a
// decided condition: ("x" in y) || next() and
// !("x" in y) && next() cannot prove the gate blocks.
// A bare read (ok && next()) or an auth atom
// (req.user && next()) is not this shape: its value
// may carry the check itself.
function effectFreeNonAuthPredicate(expr, params, getInfo) {
  const text = stripOuterParens(String(expr).trim());
  if (!text || text.length > 512) return false;
  if (/\b(?:user|session|auth|userId|currentUser|authUser|principal|authorization)\b/
      .test(text)) return false;
  if (deniedTruthiness(text, params, getInfo) !== null) {
    return false;
  }
  if (!effectFreeExpression(text, params, getInfo)) {
    return false;
  }
  return /(?:^|[^\w$.])(?:in|instanceof)(?![\w$])/
      .test(text) ||
    Boolean(splitTopLevelOperator(text,
      ['===', '!==', '==', '!=', '>=', '<=', '>', '<']));
}
// Nullish-ness of a literal: null / undefined / void 0
// select the right side of ??; any other literal (0, '',
// false, NaN, [], 'x') does not.
function knownNullish(expr) {
  const text = stripOuterParens(String(expr)).trim();
  if (text === 'null' || text === 'undefined' ||
      text === 'void 0' || text === 'None') return true;
  if (constantValue(text) || text === 'NaN' ||
      text === 'Infinity' || /^(['"`])[\s\S]*\1$/.test(text) ||
      /^[-\d]/.test(text) || text.startsWith('[') ||
      text.startsWith('{') ||
      /^\/(?:\\.|[^\/\n\[]|\[(?:\\.|[^\]])*\])+\/[a-z]*$/
        .test(text) ||
      /^(?:Symbol\s*(?:\.\s*for\s*)?\(|new\s+[A-Za-z_$][\w$.]*\s*\(|(?:async\s+)?function\b|class\b)/
        .test(text)) return false;
  return null;
}
// Container reads of a known container expression: the
// value read back is the value that went in, however it
// is read — [next].at(0) / .pop() / .shift(),
// Object.values({ f: next })[0],
// Object.assign({}, { f: next }).f, o[k] with a bound
// string key k, Array.of(next)[0]. An entry carries its
// source text (or a method body, or a known-proceeds
// flag from a registered local access).
function containerEntryProceeds(entry, params, getInfo) {
  if (!entry) return false;
  if (entry.proceeds) return true;
  if (entry.parsed) {
    return functionBodyProceeds(entry.parsed, params, getInfo);
  }
  return Boolean(entry.valueText) &&
    selectedNextValue(entry.valueText, params, getInfo);
}
function iifeReturnedValue(expr, params, getInfo) {
  const text = stripOuterParens(String(expr).trim()
    .replace(/^await\s+/, ''));
  let parsed = null;
  let argsText = null;
  if (text.startsWith('(')) {
    const close = matchingClose(text, 0, '(', ')');
    if (close === -1) return null;
    const rest = text.slice(close + 1).trim();
    const invoke = /^(?:\?\.)?\s*\(/.exec(rest);
    if (!invoke) return null;
    const open = invoke[0].length - 1;
    const argsClose = matchingClose(rest, open, '(', ')');
    if (argsClose === -1 ||
        rest.slice(argsClose + 1).trim()) return null;
    parsed = parseGateFunction(
      text.slice(1, close).trim(), 0, 'requireAuth');
    argsText = rest.slice(open + 1, argsClose);
  } else if (/^(?:async\s+)?function\b/.test(text)) {
    parsed = parseGateFunction(text, 0, 'requireAuth');
    if (!parsed || parsed.expression) return null;
    const bodyOpen = text.indexOf('{');
    const bodyClose = bodyOpen === -1 ? -1
      : matchingClose(text, bodyOpen, '{', '}');
    if (bodyClose === -1) return null;
    const rest = text.slice(bodyClose + 1).trim();
    const invoke = /^(?:\?\.)?\s*\(/.exec(rest);
    if (!invoke) return null;
    const open = invoke[0].length - 1;
    const argsClose = matchingClose(rest, open, '(', ')');
    if (argsClose === -1 ||
        rest.slice(argsClose + 1).trim()) return null;
    argsText = rest.slice(open + 1, argsClose);
  } else return null;
  if (!parsed) return null;
  let returned = null;
  if (parsed.expression) {
    returned = parsed.body.trim();
  } else {
    const statements = gateBodyStatements(parsed.body)
      .map((stmt) => stmt.trim()).filter(Boolean);
    const last = statements[statements.length - 1] || '';
    const ret = /^return\b\s*([\s\S]*)$/.exec(last);
    if (!ret) return null;
    const before = statements.slice(0, -1);
    if (!before.every((stmt) =>
        /^(?:const|let|var|function)\b/.test(stmt) ||
        inertGateStatement(stmt, 'requireAuth', params,
          getInfo))) return null;
    returned = ret[1].trim();
  }
  // ((f) => f)(next) returns the argument it was given.
  const args = splitTopLevel(argsText || '', ',')
    .map((arg) => arg.trim());
  const paramAt = parsed.params.indexOf(
    stripOuterParens(returned));
  if (paramAt !== -1 && args[paramAt]) return args[paramAt];
  return returned;
}
function objectPropertiesOfExpr(expr, params, getInfo) {
  return analysisGuard(() =>
    objectPropertiesOfExprInner(expr, params, getInfo));
}
function objectPropertiesOfExprInner(expr, params, getInfo) {
  const getter = getInfo || (() => null);
  const text = stripOuterParens(String(expr).trim()
    .replace(/^await\s+/, ''));
  if (text.startsWith('{') &&
      matchingClose(text, 0, '{', '}') === text.length - 1) {
    const members = new Map();
    for (const property of objectLiteralProperties(text) || []) {
      if (property.spread) {
        const spread = objectPropertiesOfExpr(
          property.spread, params, getter);
        if (spread) {
          for (const [key, entry] of spread) {
            members.set(key, entry);
          }
        } else members.clear();
        continue;
      }
      members.set(property.name, property);
    }
    return members;
  }
  const objectCall =
    /^Object\s*\.\s*(assign|fromEntries|create)\s*\(/.exec(text);
  if (objectCall) {
    const open = objectCall[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close !== text.length - 1) {
      const read = containerReadEntry(text, params, getter);
      return read && read.valueText
        ? objectPropertiesOfExpr(read.valueText, params, getter)
        : null;
    }
    const args = splitTopLevel(text.slice(open + 1, close), ',')
      .map((arg) => arg.trim()).filter(Boolean);
    if (objectCall[1] === 'create') {
      return /^(?:null|undefined)$/.test(args[0] || '')
        ? new Map() : null;
    }
    if (objectCall[1] === 'fromEntries') {
      const entries = arrayElementsOfExpr(args[0] || '',
        params, getter);
      if (!entries) return null;
      const members = new Map();
      for (const entry of entries) {
        const pair = entry.valueText
          ? arrayElementsOfExpr(entry.valueText, params, getter)
          : null;
        if (!pair || pair.length < 2) continue;
        const key = pair[0].valueText
          ? stringLiteralName(pair[0].valueText) : null;
        if (key) members.set(key, pair[1]);
      }
      return members;
    }
    const members = new Map();
    for (const arg of args) {
      const source = objectPropertiesOfExpr(arg, params,
        getter);
      if (!source) {
        // An unknown source may override every member
        // set so far; later explicit sources still win.
        members.clear();
        continue;
      }
      for (const [key, entry] of source) {
        members.set(key, entry);
      }
    }
    return members;
  }
  if (/^[A-Za-z_$][\w$]*$/.test(text)) {
    const info = getter(text, false);
    if (info && info.properties instanceof Map) {
      const members = new Map();
      for (const [key, member] of info.properties) {
        const registered = getter(text + '.' + key, false);
        members.set(key, {
          proceeds: Boolean(
            (registered && registered.proceeds) ||
            (member && member.proceeds)),
          valueText: null,
        });
      }
      return members;
    }
    return null;
  }
  // Proxy.revocable(next, {}) is { proxy, revoke }:
  // the proxy member forwards to next exactly like
  // new Proxy(next, {}) does, through an alias
  // (const r = Proxy.revocable(next, {}); r.proxy())
  // or destructuring (const { proxy: p } = ...; p()).
  const revocable = revocableParts(text);
  if (revocable) {
    return new Map([
      ['proxy', {
        proceeds: proxyCallProceeds(revocable.target,
          revocable.handler, params, getter),
        valueText: null,
      }],
      ['revoke', { valueText: '() => {}' }],
    ]);
  }
  // A class expression's static members, and a
  // constructed class expression's instance members,
  // read back like object members.
  const classExpr = classParts(text);
  const constructed = /^new\s+([\s\S]+)$/.exec(text);
  const instanceCandidate = constructed
    ? classParts(stripOuterParens(constructed[1].trim()))
    : null;
  const instanceParts = instanceCandidate &&
      (!instanceCandidate.rest ||
        /^\([\s\S]*\)$/.test(instanceCandidate.rest))
    ? instanceCandidate : null;
  const memberSource = classExpr && !classExpr.rest
    ? [classExpr, true]
    : instanceParts ? [instanceParts, false] : null;
  if (memberSource) {
    const members = new Map();
    for (const member of
        classMembers(memberSource[0].body)) {
      if (!member.name ||
          member.isStatic !== memberSource[1]) continue;
      members.set(member.name, {
        proceeds: classMemberProceeds(member, params,
          getter),
        parsed: member.parsed || null,
        valueText: member.valueText || null,
      });
    }
    return members;
  }
  const read = containerReadEntry(text, params, getter);
  if (read && read.valueText) {
    return objectPropertiesOfExpr(read.valueText, params,
      getter);
  }
  const returned = iifeReturnedValue(text, params, getter);
  if (returned) {
    return objectPropertiesOfExpr(returned, params, getter);
  }
  return null;
}
// Elements of a mapped container: [next].map(x => x)
// keeps each element, [verify].map(() => next) maps
// every slot to next, [next].map(f => f) likewise. A
// callback whose body is neither its parameter nor a
// plain value expression is unknown, not clean.
function mapContainerElements(elements, callbackText,
    params, getInfo) {
  const callback = callbackText &&
    parseGateFunction(stripOuterParens(
      String(callbackText).trim()), 0, 'requireAuth');
  if (!callback) return null;
  const body = stripOuterParens(
    callback.body.trim().replace(/^return\b\s*/, '')
      .replace(/;$/, '').trim());
  if (callback.params[0] && body === callback.params[0]) {
    return elements;
  }
  // A body wrapping its parameter keeps the element
  // inside the wrapper: [next].flatMap(x => [x])[0]
  // and [next].map(x => [x])[0][0] read next back.
  // Substitute each element for the parameter and
  // judge the resulting value per slot.
  if (callback.params[0] &&
      new RegExp('\\b' + callback.params[0] + '\\b')
        .test(body)) {
    const substituted = [];
    for (const entry of elements) {
      const value = entry.valueText ||
        (entry.proceeds ? 'next' : null);
      if (!value) return null;
      substituted.push({ valueText: body.replace(
        new RegExp('\\b' + callback.params[0] + '\\b', 'g'),
        '(' + value + ')') });
    }
    return substituted;
  }
  if (/[()]|=>/.test(body) &&
      !selectedNextValue(body, params, getInfo)) {
    return null;
  }
  return elements.map(() => ({ valueText: body }));
}
function arrayElementsOfExpr(expr, params, getInfo) {
  return analysisGuard(() =>
    arrayElementsOfExprInner(expr, params, getInfo));
}
function arrayElementsOfExprInner(expr, params, getInfo) {
  const getter = getInfo || (() => null);
  const text = stripOuterParens(String(expr).trim()
    .replace(/^await\s+/, ''));
  if (text.startsWith('[') &&
      matchingClose(text, 0, '[', ']') === text.length - 1) {
    const elements = [];
    for (const part of splitTopLevel(text.slice(1, -1), ',')) {
      const element = part.trim();
      if (!element) continue;
      if (element.startsWith('...')) {
        const spread = arrayElementsOfExpr(
          element.slice(3).trim(), params, getter);
        if (spread) elements.push(...spread);
        else elements.push({ valueText: null });
        continue;
      }
      elements.push({ valueText: element });
    }
    return elements;
  }
  const factory =
    /^(?:Array\s*\.\s*(of|from)|Object\s*\.\s*(values|entries|keys))\s*\(/
      .exec(text);
  if (factory) {
    const open = factory[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close !== text.length - 1) {
      const read = containerReadEntry(text, params, getter);
      return read && read.valueText
        ? arrayElementsOfExpr(read.valueText, params, getter)
        : null;
    }
    const args = splitTopLevel(text.slice(open + 1, close), ',')
      .map((arg) => arg.trim()).filter(Boolean);
    if (factory[1] === 'of') {
      return args.map((arg) => ({ valueText: arg }));
    }
    if (factory[1] === 'from') {
      if (args.length > 1) return null;
      return arrayElementsOfExpr(args[0] || '', params, getter);
    }
    const members = objectPropertiesOfExpr(args[0] || '',
      params, getter);
    if (!members) return null;
    if (factory[2] === 'values') return [...members.values()];
    if (factory[2] === 'keys') {
      return [...members.keys()].map((key) => ({
        valueText: "'" + key + "'" }));
    }
    return [...members].map(([key, entry]) => ({
      valueText: entry.valueText
        ? "['" + key + "', " + entry.valueText + ']'
        : null,
      proceeds: false,
    }));
  }
  // Element-preserving reads: [next].slice() /
  // [next].concat([]) / [next].flat(),
  // new Set([next]).values(), Object.freeze([next])
  // hold the same elements as their receiver. The
  // copying methods hold them too, in the order they
  // define: toReversed/reverse mirror the receiver,
  // with(i, v) replaces one slot, toSpliced splices a
  // copy, fill(v) fills every slot with v, and
  // toSorted/sort keep every element (order unknown
  // past one element, so any slot may be the
  // proceeding one). [next].toReversed()[0](),
  // [next].with(0, next)[0]() and kin proceed exactly
  // like [next].slice()[0](); a verify element stays
  // a verify element through every one of them.
  const preserving = trailingMemberCall(text,
    ['slice', 'concat', 'flat', 'values', 'keys',
      'toReversed', 'reverse', 'toSorted', 'sort',
      'with', 'toSpliced', 'fill', 'copyWithin',
      'filter', 'map', 'flatMap', 'splice']);
  if (preserving) {
    const base = stripOuterParens(preserving[0].trim());
    const baseElements = arrayElementsOfExpr(base, params,
      getter);
    if (baseElements) {
      const method = preserving[1];
      const methodArgs = splitTopLevel(preserving[2], ',')
        .map((arg) => arg.trim()).filter(Boolean);
      const intArg = (arg, fallback) =>
        /^-?\d+$/.test(arg || '') ? Number(arg) : fallback;
      if (method === 'toReversed' || method === 'reverse') {
        return [...baseElements].reverse();
      }
      if (method === 'toSorted' || method === 'sort') {
        if (baseElements.length <= 1) return baseElements;
        const anyProceeds = baseElements.some((entry) =>
          containerEntryProceeds(entry, params, getter));
        return baseElements.map(() => anyProceeds
          ? { proceeds: true, valueText: null }
          : { proceeds: false, valueText: null });
      }
      if (method === 'with') {
        const at = intArg(methodArgs[0], null);
        if (at === null || methodArgs.length < 2) {
          return null;
        }
        const copy = [...baseElements];
        const index = at < 0 ? copy.length + at : at;
        if (index < 0 || index >= copy.length) return null;
        copy[index] = { valueText: methodArgs[1] };
        return copy;
      }
      if (method === 'toSpliced') {
        const copy = [...baseElements];
        const start = intArg(methodArgs[0], 0);
        const items = methodArgs.slice(2)
          .map((arg) => ({ valueText: arg }));
        if (methodArgs.length < 2) {
          // toSpliced(0) with no delete count spelled
          // out is read as the copying form here.
          return copy;
        } else {
          copy.splice(start,
            intArg(methodArgs[1], copy.length), ...items);
        }
        return copy;
      }
      if (method === 'fill') {
        if (!methodArgs.length) return null;
        const start = intArg(methodArgs[1], 0);
        const end = intArg(methodArgs[2],
          baseElements.length);
        return baseElements.map((entry, at) => {
          const from = start < 0
            ? baseElements.length + start : start;
          const to = end < 0
            ? baseElements.length + end : end;
          return at >= from && at < to
            ? { valueText: methodArgs[0] } : entry;
        });
      }
      if (method === 'copyWithin') {
        const copy = [...baseElements];
        const target = intArg(methodArgs[0], 0);
        const start = intArg(methodArgs[1], 0);
        const end = intArg(methodArgs[2], copy.length);
        const norm = (value) => value < 0
          ? Math.max(copy.length + value, 0)
          : Math.min(value, copy.length);
        let to = norm(target);
        let from = norm(start);
        const stop = norm(end);
        while (from < stop && to < copy.length) {
          copy[to] = baseElements[from];
          to += 1;
          from += 1;
        }
        return copy;
      }
      if (method === 'flat' || method === 'flatMap') {
        // [[next]].flat()[0] is next: flatten nested
        // array elements one level (flatMap first maps
        // each element through its callback, below).
        let mapped = baseElements;
        if (method === 'flatMap') {
          mapped = mapContainerElements(baseElements,
            methodArgs[0], params, getter);
          if (!mapped) return null;
        }
        const depth = method === 'flat'
          ? intArg(methodArgs[0], 1) : 1;
        let flattened = mapped;
        for (let level = 0; level < Math.min(depth, 8);
            level += 1) {
          flattened = flattened.flatMap((entry) => {
            const nested = entry.valueText
              ? arrayElementsOfExpr(entry.valueText,
                  params, getter)
              : null;
            return nested || [entry];
          });
        }
        return flattened;
      }
      if (method === 'filter') {
        // [next].filter(() => true)[0] keeps next; a
        // callback returning its parameter keeps every
        // truthy element (next is one); a callback
        // returning false keeps nothing. Any other
        // callback decides per element in ways this
        // analysis does not model: unknown, not clean.
        const callback = methodArgs[0] &&
          parseGateFunction(stripOuterParens(
            methodArgs[0].trim()), 0, 'requireAuth');
        if (!callback) return null;
        const body = stripOuterParens(
          callback.body.trim().replace(/^return\b\s*/, '')
            .replace(/;$/, '').trim());
        if (body === 'true') return baseElements;
        if (body === 'false') return [];
        if (callback.params[0] && body === callback.params[0]) {
          return baseElements.filter((entry) =>
            entry.proceeds ||
            (entry.valueText &&
              knownTruthiness(entry.valueText, params,
                getter) !== false));
        }
        return null;
      }
      if (method === 'map') {
        // [next].map(x => x)[0] is next; a callback
        // returning a constant maps every slot to it.
        return mapContainerElements(baseElements,
          methodArgs[0], params, getter);
      }
      if (method === 'splice') {
        // [next].splice(0)[0] is the removed element:
        // splice returns the deleted slice, like
        // toSpliced's complement.
        const start = intArg(methodArgs[0], 0);
        const from = start < 0
          ? Math.max(baseElements.length + start, 0)
          : Math.min(start, baseElements.length);
        const count = methodArgs.length < 2
          ? baseElements.length - from
          : Math.max(intArg(methodArgs[1], 0), 0);
        return baseElements.slice(from, from + count);
      }
      if (preserving[1] === 'concat') {
        const extra = splitTopLevel(preserving[2], ',')
          .map((arg) => arg.trim()).filter(Boolean)
          .flatMap((arg) =>
            arrayElementsOfExpr(arg, params, getter) ||
            [{ valueText: arg }]);
        return [...baseElements, ...extra];
      }
      if (preserving[1] === 'slice' &&
          preserving[2].trim()) {
        const bounds = splitTopLevel(preserving[2], ',')
          .map((arg) => arg.trim());
        const start = /^-?\d+$/.test(bounds[0] || '')
          ? Number(bounds[0]) : 0;
        const end = /^-?\d+$/.test(bounds[1] || '')
          ? Number(bounds[1]) : undefined;
        return baseElements.slice(start, end);
      }
      return baseElements;
    }
  }
  const frozenArray =
    /^Object\s*\.\s*(?:freeze|seal|preventExtensions)\s*\(/
      .exec(text);
  if (frozenArray) {
    const open = frozenArray[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close === text.length - 1) {
      return arrayElementsOfExpr(
        splitTopLevel(text.slice(open + 1, close), ',')[0],
        params, getter);
    }
  }
  const setNew = /^new\s+Set\s*\(/.exec(text);
  if (setNew) {
    const open = setNew[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close !== text.length - 1) return null;
    const inner = text.slice(open + 1, close).trim();
    return inner
      ? arrayElementsOfExpr(inner, params, getter) : [];
  }
  if (/^[A-Za-z_$][\w$]*$/.test(text)) {
    const lengthInfo = getter(text + '.length', false);
    const length = lengthInfo &&
        typeof lengthInfo.constant === 'number'
      ? lengthInfo.constant : null;
    if (length === null) return null;
    const elements = [];
    for (let at = 0; at < length; at += 1) {
      const registered = getter(text + '[' + at + ']', false);
      elements.push({
        proceeds: Boolean(registered && registered.proceeds),
        valueText: null,
      });
    }
    return elements;
  }
  const read = containerReadEntry(text, params, getter);
  if (read && read.valueText) {
    return arrayElementsOfExpr(read.valueText, params, getter);
  }
  const returned = iifeReturnedValue(text, params, getter);
  if (returned) {
    return arrayElementsOfExpr(returned, params, getter);
  }
  return null;
}
// The entry a container read names, or null:
// [next][0], Object.values({ f: next })[0],
// Object.assign({}, { f: next }).f, o[k], a.pop().
// Entries of a new Map([[key, value], ...]) literal as
// [key, entry] pairs, or null when not that shape.
function mapLiteralEntries(expr, params, getInfo) {
  const text = stripOuterParens(String(expr).trim());
  const head = /^new\s+(?:Map|WeakMap)\s*\(/.exec(text);
  if (!head) return null;
  const open = head[0].length - 1;
  const close = matchingClose(text, open, '(', ')');
  if (close !== text.length - 1) return null;
  const inner = stripOuterParens(
    text.slice(open + 1, close).trim());
  if (!inner.startsWith('[') ||
      matchingClose(inner, 0, '[', ']') !==
        inner.length - 1) return null;
  const entries = [];
  for (const part of splitTopLevel(inner.slice(1, -1), ',')) {
    const pair = stripOuterParens(part.trim());
    if (!pair.startsWith('[')) continue;
    const pieces = splitTopLevel(pair.slice(1,
      matchingClose(pair, 0, '[', ']')), ',');
    if (pieces.length < 2) continue;
    const key = resolveKeyToken(pieces[0], getInfo);
    if (key) {
      entries.push([key,
        { valueText: pieces.slice(1).join(',').trim() }]);
    }
  }
  return entries;
}
function containerReadEntry(expr, params, getInfo) {
  return analysisGuard(() =>
    containerReadEntryInner(expr, params, getInfo));
}
function containerReadEntryInner(expr, params, getInfo) {
  const getter = getInfo || (() => null);
  const text = stripOuterParens(String(expr).trim()
    .replace(/^await\s+/, ''));
  const elementMethod = trailingMemberCall(text,
    ['at', 'pop', 'shift']);
  if (elementMethod && !/[()]/.test(elementMethod[2])) {
    const elements = arrayElementsOfExpr(
      stripOuterParens(elementMethod[0].trim()), params,
      getter);
    if (!elements || !elements.length) return null;
    let at = null;
    if (elementMethod[1] === 'pop') at = elements.length - 1;
    else if (elementMethod[1] === 'shift') at = 0;
    else if (/^-?\d+$/.test(elementMethod[2].trim())) {
      const index = Number(elementMethod[2].trim());
      at = index < 0 ? elements.length + index : index;
    }
    return at === null ? null : elements[at] || null;
  }
  // [next].find(() => true) / .findLast(() => true)
  // read the element the predicate accepts, exactly
  // like [next][0]; a predicate returning its
  // parameter accepts the first truthy element (next
  // is one), a false predicate accepts none, and an
  // undecided predicate may accept the proceeding
  // element, which cannot prove the gate blocks.
  const findMethod = trailingMemberCall(text,
    ['find', 'findLast']);
  if (findMethod) {
    const elements = arrayElementsOfExpr(
      stripOuterParens(findMethod[0].trim()), params,
      getter);
    if (!elements || !elements.length) return null;
    const ordered = findMethod[1] === 'findLast'
      ? [...elements].reverse() : elements;
    const callback = parseGateFunction(
      stripOuterParens(splitTopLevel(findMethod[2], ',')[0]
        .trim()), 0, 'requireAuth');
    if (!callback) {
      return ordered.find((entry) =>
        containerEntryProceeds(entry, params, getter)) ||
        null;
    }
    const body = stripOuterParens(
      callback.body.trim().replace(/^return\b\s*/, '')
        .replace(/;$/, '').trim());
    const truth = knownTruthiness(body, params, getter);
    if (truth === true) return ordered[0];
    if (truth === false) return null;
    if (callback.params[0] && body === callback.params[0]) {
      return ordered.find((entry) =>
        containerEntryProceeds(entry, params, getter) ||
        (entry.valueText &&
          knownTruthiness(entry.valueText, params,
            getter) !== false)) || null;
    }
    return ordered.find((entry) =>
      containerEntryProceeds(entry, params, getter)) ||
      null;
  }
  if (text.endsWith(']')) {
    let depth = 0;
    let open = -1;
    for (let i = text.length - 1; i >= 0; i -= 1) {
      if (text[i] === ']') depth += 1;
      else if (text[i] === '[') {
        depth -= 1;
        if (depth === 0) { open = i; break; }
      }
    }
    if (open <= 0) return null;
    const base = stripOuterParens(
      text.slice(0, open).replace(/\?\.\s*$/, '').trim());
    const keyText = text.slice(open + 1, -1).trim();
    if (/^-?\d+$/.test(keyText)) {
      const elements = arrayElementsOfExpr(base, params,
        getter);
      if (!elements) return null;
      const index = Number(keyText);
      return elements[
        index < 0 ? elements.length + index : index] || null;
    }
    const key = resolveKeyToken(keyText, getter);
    if (!key || key.startsWith('id:')) return null;
    const members = objectPropertiesOfExpr(base, params,
      getter);
    return members && members.has(key)
      ? members.get(key) : null;
  }
  // new Map([['f', next]]).get('f') reads the entry it
  // stored, exactly like a bound Map local's get.
  const mapGet = trailingMemberCall(text, ['get']);
  if (mapGet) {
    const entries = mapLiteralEntries(mapGet[0], params,
      getter);
    const key = resolveKeyToken(mapGet[2], getter);
    if (entries && key) {
      const found = entries.find(([entryKey]) =>
        entryKey === key);
      if (found) return found[1];
    }
  }
  const memberRead = trailingMemberRead(text);
  if (memberRead) {
    const members = objectPropertiesOfExpr(
      stripOuterParens(memberRead[0].trim()), params, getter);
    return members && members.has(memberRead[1])
      ? members.get(memberRead[1]) : null;
  }
  return null;
}
// A container binding whose entries are all plain values
// (next, a literal, a function definition, a nested
// plain container) checks nothing when it is bound:
// const o = Object.assign({}, { f: next });
// const a = Object.values({ f: next });. An entry that
// is an unknown call (const o = { f: verify(req) })
// may throw and is not plain.
function plainContainerBinding(expr, params, getInfo) {
  const getter = getInfo || (() => null);
  const plainEntry = (entry) => {
    if (!entry) return false;
    if (entry.parsed || entry.proceeds) return true;
    const value = stripOuterParens(
      String(entry.valueText || '').trim());
    if (!value) return false;
    return selectedNextValue(value, params, getter) ||
      Boolean(parseGateFunction(value, 0, 'requireAuth')) ||
      plainContainerBinding(value, params, getter) ||
      !/[()]|=>/.test(value);
  };
  const elements = arrayElementsOfExpr(expr, params, getter);
  if (elements) return elements.every(plainEntry);
  const members = objectPropertiesOfExpr(expr, params, getter);
  if (members) return [...members.values()].every(plainEntry);
  return false;
}
// Does this expression evaluate to next itself (or a
// proceeding callback)? Selection spellings count when
// the selection is decided: true ? next : verify,
// null ?? next, [] && next, NaN || next, [next][0],
// [next].at(0) / .pop() / .shift(),
// Object.values({ f: next })[0],
// Object.assign({}, { f: next }).f, o[k] with k bound
// to 'f', (() => next)(), ({ f: next }).f, (next),
// next.bind(null). An undecided
// selection (req.user ? next : verify) is not next.
function selectedNextValue(expr, params, getInfo) {
  return analysisGuard(() =>
    selectedNextValueInner(expr, params, getInfo));
}
function selectedNextValueInner(expr, params, getInfo) {
  const getter = getInfo || (() => null);
  const text = stripOuterParens(String(expr).trim()
    .replace(/^await\s+/, ''));
  if (nextNames(params).has(text)) return true;
  const bound = /^([A-Za-z_$][\w$]*)\s*(?:\?\.\s*|\.\s*)bind\s*(?:\?\.)?\s*\([\s\S]*\)$/
    .exec(text);
  if (bound && nextNames(params).has(bound[1])) return true;
  // Identity wrappers around next itself:
  // Object.freeze(next) / Object.seal(next) return next,
  // new Proxy(next, {}) with no apply trap forwards
  // calls to next, and eval('next') reads next back.
  const identityWrapper =
    /^Object\s*\.\s*(?:freeze|seal|preventExtensions)\s*\(/
      .exec(text);
  if (identityWrapper) {
    const open = identityWrapper[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close === text.length - 1) {
      return selectedNextValue(
        splitTopLevel(text.slice(open + 1, close), ',')[0],
        params, getter);
    }
  }
  const proxyWrapper = /^new\s+Proxy\s*\(/.exec(text);
  if (proxyWrapper) {
    const open = proxyWrapper[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close === text.length - 1) {
      const args = splitTopLevel(
        text.slice(open + 1, close), ',')
        .map((arg) => arg.trim());
      // No apply trap forwards to the target; a trap
      // that calls its target parameter forwards too
      // (new Proxy(next, { apply(t) { return t(); } })).
      return proxyCallProceeds(args[0], args[1], params,
        getter);
    }
  }
  const evalOpen = text.indexOf('(');
  if (evalOpen > 0 && evalOpen <= 128 &&
      evalCalleeKind(text.slice(0, evalOpen)
        .replace(/\?\.\s*$/, ''), getter) === 'eval') {
    const evalArg =
      /^\s*(['"`])([A-Za-z_$][\w$]*)\1\s*\)$/
        .exec(text.slice(evalOpen + 1));
    if (evalArg) return nextNames(params).has(evalArg[2]);
  }
  // Iterator read: new Set([next]).values().next().value
  // (and the array/Map values spellings) is the first
  // element the iterator yields.
  const iteratorValue = trailingMemberRead(text);
  if (iteratorValue && iteratorValue[1] === 'value') {
    const nextCall = trailingMemberCall(
      stripOuterParens(iteratorValue[0].trim()), ['next']);
    if (nextCall && !nextCall[2].trim()) {
      const elements = arrayElementsOfExpr(
        stripOuterParens(nextCall[0].trim()), params,
        getter);
      if (elements && elements.length) {
        return containerEntryProceeds(elements[0], params,
          getter);
      }
    }
  }
  // An assignment expression evaluates to its right
  // side: (x = next)(), [x = next][0]() and
  // o.f = next invoked in place proceed exactly like
  // next itself; (x = verify)() does not.
  const equalsAt = text.indexOf('=');
  const assignmentValue = equalsAt > 0 && equalsAt <= 256 &&
      !/[=!<>+\-*/%&|^]$/.test(text.slice(0, equalsAt)
        .trimEnd())
    ? splitTopLevelOperator(text, ['=']) : null;
  if (assignmentValue &&
      /^[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*|\s*(?:\?\.)?\s*\[[^\]]*\])*$/
        .test(assignmentValue[0].trim()) &&
      !/^[=>]/.test(assignmentValue[1].trim())) {
    return selectedNextValue(assignmentValue[1], params,
      getter);
  }
  const ternary = splitTernary(text);
  if (ternary) {
    const truth = knownTruthiness(ternary[0], params, getter);
    if (truth === true) {
      return selectedNextValue(ternary[1], params, getter);
    }
    if (truth === false) {
      return selectedNextValue(ternary[2], params, getter);
    }
    return selectedNextValue(ternary[1], params, getter) &&
      selectedNextValue(ternary[2], params, getter);
  }
  const logical = splitTopLevelOperator(text,
    ['??', '&&', '||']);
  if (logical) {
    if (logical[2] === '??') {
      const nullish = knownNullish(logical[0]);
      if (nullish === true) {
        return selectedNextValue(logical[1], params, getter);
      }
      if (nullish === false) {
        return selectedNextValue(logical[0], params, getter);
      }
      return false;
    }
    const truth = knownTruthiness(logical[0], params, getter);
    if (logical[2] === '&&' && truth === true) {
      return selectedNextValue(logical[1], params, getter);
    }
    if (logical[2] === '||' && truth === false) {
      return selectedNextValue(logical[1], params, getter);
    }
    if (truth !== null) {
      return selectedNextValue(logical[0], params, getter);
    }
    return false;
  }
  const comma = splitTopLevel(text, ',');
  if (comma.length > 1 && !text.startsWith('[') &&
      !text.startsWith('{')) {
    return selectedNextValue(comma[comma.length - 1],
      params, getter);
  }
  // An immediately-invoked function returning next (or a
  // proceeding callback) is that value:
  // const n = (() => next)(); n(); and
  // const n = (function () { return next; })(); n();
  const returned = iifeReturnedValue(text, params, getter);
  if (returned) {
    if (selectedNextValue(returned, params, getter)) {
      return true;
    }
    const returnedFn = parseGateFunction(
      stripOuterParens(returned.trim()), 0, 'requireAuth');
    if (returnedFn &&
        functionBodyProceeds(returnedFn, params, getter)) {
      return true;
    }
  }
  // A registered local access holding next: a[0],
  // o.f, o[k] with k bound to 'f', m.get('f'), or a
  // proceeding helper name itself.
  if (/^[A-Za-z_$][\w$]*$/.test(text)) {
    const info = getter(text, true);
    if (info && info.proceeds) return true;
  }
  const memberAccess =
    /^([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*(#?[A-Za-z_$][\w$]*)$/
      .exec(text);
  if (memberAccess) {
    const info = getter(
      memberAccess[1] + '.' + memberAccess[2], true);
    if (info && info.proceeds) return true;
  }
  const indexAccess =
    /^([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\[\s*([\s\S]*)\]$/
      .exec(text);
  if (indexAccess) {
    const keyText = indexAccess[2].trim();
    const key = /^\d+$/.test(keyText) ? null
      : resolveKeyToken(keyText, getter);
    const accessKey = /^\d+$/.test(keyText)
      ? indexAccess[1] + '[' + keyText + ']'
      : key && !key.startsWith('id:')
        ? indexAccess[1] + '.' + key : null;
    if (accessKey) {
      const info = getter(accessKey, true);
      if (info && info.proceeds) return true;
    }
  }
  const getAccess =
    /^([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*get\s*\(\s*([\s\S]*)\)$/
      .exec(text);
  if (getAccess) {
    const info = getter(getAccess[1] + '.get(' +
      containerKey(getAccess[2]) + ')', true);
    if (info && info.proceeds) return true;
  }
  // A bound proceeding value: o.f.bind(null),
  // [next][0].bind(null), next?.bind(null).
  const boundMember = trailingMemberCall(text, ['bind']);
  if (boundMember &&
      selectedNextValue(boundMember[0], params, getter)) {
    return true;
  }
  // Container element reads: [next].at(0) / .pop() /
  // .shift(), [verify, next].at(-1), a.at(0) / a.pop()
  // on a known array local, Object.values({ f: next })
  // [0], Array.of(next)[0]. at/pop/shift read the
  // element they name; an empty container reads nothing.
  const elementMethod = trailingMemberCall(text,
    ['at', 'pop', 'shift']);
  if (elementMethod && !/[()]/.test(elementMethod[2])) {
    const base = stripOuterParens(elementMethod[0].trim());
    let elements = arrayElementsOfExpr(base, params, getter);
    if (!elements && /^[A-Za-z_$][\w$]*$/.test(base) &&
        elementMethod[1] !== 'pop') {
      // a.shift() / a.at(0) read a[0] whatever the length.
      const at = elementMethod[1] === 'shift' ? 0
        : /^-?\d+$/.test(elementMethod[2].trim())
          ? Number(elementMethod[2].trim()) : null;
      if (at === 0) {
        const info = getter(base + '[0]', true);
        if (info && info.proceeds) return true;
      }
    }
    if (elements && elements.length) {
      let at = null;
      if (elementMethod[1] === 'pop') at = elements.length - 1;
      else if (elementMethod[1] === 'shift') at = 0;
      else if (/^-?\d+$/.test(elementMethod[2].trim())) {
        const index = Number(elementMethod[2].trim());
        at = index < 0 ? elements.length + index : index;
      }
      if (at !== null && elements[at]) {
        return containerEntryProceeds(elements[at], params,
          getter);
      }
    }
  }
  // Indexed container read: [next][0],
  // Object.values({ f: next })[0], o[k] / o['f'] on a
  // known object expression, Object.entries({ f: next })
  // [0][1].
  if (text.endsWith(']')) {
    let depth = 0;
    let open = -1;
    for (let i = text.length - 1; i >= 0; i -= 1) {
      if (text[i] === ']') depth += 1;
      else if (text[i] === '[') {
        depth -= 1;
        if (depth === 0) { open = i; break; }
      }
    }
    if (open > 0) {
      const base = stripOuterParens(
        text.slice(0, open).replace(/\?\.\s*$/, '').trim());
      const keyText = text.slice(open + 1, -1).trim();
      if (/^-?\d+$/.test(keyText)) {
        const elements = arrayElementsOfExpr(base, params,
          getter);
        if (elements) {
          const index = Number(keyText);
          const element = elements[
            index < 0 ? elements.length + index : index];
          return containerEntryProceeds(element, params,
            getter);
        }
      } else {
        const key = resolveKeyToken(keyText, getter);
        if (key && !key.startsWith('id:')) {
          if (classMemberReadProceeds(base, key, params,
              getter)) return true;
          const revocable = revocableParts(base);
          if (revocable && key === 'proxy') {
            return proxyCallProceeds(revocable.target,
              revocable.handler, params, getter);
          }
          const members = objectPropertiesOfExpr(base,
            params, getter);
          if (members && members.has(key)) {
            return containerEntryProceeds(members.get(key),
              params, getter);
          }
        }
      }
    }
  }
  // Member container read: ({ f: next }).f,
  // Object.assign({}, { f: next }).f, o.f on a known
  // object expression.
  const memberRead = trailingMemberRead(text);
  if (memberRead) {
    const base = stripOuterParens(memberRead[0].trim());
    // Class member read: A.m, new A().m, a getter or
    // field holding next; and the revocable proxy
    // read Proxy.revocable(next, {}).proxy.
    if (classMemberReadProceeds(base, memberRead[1],
        params, getter)) return true;
    const revocable = revocableParts(base);
    if (revocable && memberRead[1] === 'proxy') {
      return proxyCallProceeds(revocable.target,
        revocable.handler, params, getter);
    }
    const members = objectPropertiesOfExpr(base, params,
      getter);
    if (members && members.has(memberRead[1])) {
      return containerEntryProceeds(
        members.get(memberRead[1]), params, getter);
    }
  }
  const readEntry = containerReadEntry(text, params, getter);
  if (readEntry) {
    return containerEntryProceeds(readEntry, params, getter);
  }
  const parsedFn = parseGateFunction(text, 0, 'requireAuth');
  return Boolean(parsedFn) &&
    functionBodyProceeds(parsedFn, params, getter);
}

// A comma prefix that checks: (verify(), next)() runs
// the check before next exactly like verify(); next(),
// so it is a checked mirror, while (send(), next)()
// and (x = 1, next)() check nothing. A prefix operand
// checks when it is neither inert, fallthrough, nor
// effect-free.
function commaPrefixChecks(parts, params, getInfo) {
  return parts.some((part) => {
    const text = String(part).trim();
    if (!text || /^(?:return|throw)\b/.test(text)) {
      return false;
    }
    if (isResponseSend(text) ||
        isNextErrorCall(text, params)) return false;
    // Fast path: a plain unknown call checks (it may
    // throw/reject), exactly like the same call as a
    // preceding statement; only a known no-op /
    // predicate / response callee is inert here.
    const plainCall =
      /^([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\([\s\S]*\)$/
        .exec(text);
    if (plainCall &&
        !/^(?:console|logger|log|Boolean)\b/
          .test(plainCall[1])) {
      const info = getInfo
        ? getInfo(plainCall[1].replace(/\s+/g, '')
            .replace(/\?\./g, '.'), true)
        : null;
      if (!info || (info.kind !== 'noop' &&
          info.kind !== 'predicate' &&
          info.kind !== 'response' && !info.proceeds)) {
        return true;
      }
      return false;
    }
    return !inertGateStatement(text, 'requireAuth',
        params, getInfo) &&
      !fallthroughStatement(text, 'requireAuth',
        params, getInfo) &&
      !effectFreeExpression(text, params, getInfo);
  });
}
// May this expression evaluate to next (or a proceeding
// callback) on the denied path? An undecided selection
// that may pick next — (a ? next : verify)(),
// (a || next)(), (x ??= next)() — cannot prove the
// gate blocks, exactly like a definite next. A
// selection decided by auth presence is judged on the
// denied path: (req.user ? next : verify)() never
// picks next there and stays a real gate, while
// (req.user || next)() picks it exactly there.
function maySelectedNextValue(expr, params, getInfo) {
  return analysisGuard(() =>
    maySelectedNextValueInner(expr, params, getInfo));
}
function maySelectedNextValueInner(expr, params, getInfo) {
  const getter = getInfo || (() => null);
  const text = stripOuterParens(String(expr).trim()
    .replace(/^await\s+/, ''));
  if (!text) return false;
  const commaParts = text.includes(',')
    ? splitTopLevel(text, ',') : [text];
  if (commaParts.length > 1 && !text.startsWith('[') &&
      !text.startsWith('{')) {
    return !commaPrefixChecks(commaParts.slice(0, -1),
        params, getter) &&
      maySelectedNextValue(commaParts[commaParts.length - 1],
        params, getter);
  }
  const logicalAssignment =
    /^([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*|\s*(?:\?\.)?\s*\[[^\]]*\])*)\s*(\?\?=|\|\|=|&&=)\s*([\s\S]+)$/
      .exec(text);
  if (logicalAssignment) {
    return maySelectedNextValue(logicalAssignment[3],
        params, getter) ||
      maySelectedNextValue(logicalAssignment[1], params,
        getter);
  }
  if (selectedNextValue(text, params, getter)) return true;
  const ternary = splitTernary(text);
  if (ternary) {
    const truth = deniedTruthiness(ternary[0], params,
      getter);
    if (truth === true) {
      return maySelectedNextValue(ternary[1], params,
        getter);
    }
    if (truth === false) {
      return maySelectedNextValue(ternary[2], params,
        getter);
    }
    return maySelectedNextValue(ternary[1], params,
        getter) ||
      maySelectedNextValue(ternary[2], params, getter);
  }
  const logical = splitTopLevelOperator(text,
    ['??', '&&', '||']);
  if (logical) {
    const truth = deniedTruthiness(logical[0], params,
      getter);
    if (logical[2] === '&&' && truth === false) {
      return maySelectedNextValue(logical[0], params,
        getter);
    }
    if (logical[2] === '||' && truth === true) {
      return maySelectedNextValue(logical[0], params,
        getter);
    }
    if (logical[2] === '??' &&
        knownNullish(logical[0]) === false) {
      return maySelectedNextValue(logical[0], params,
        getter);
    }
    return maySelectedNextValue(logical[0], params,
        getter) ||
      maySelectedNextValue(logical[1], params, getter);
  }
  const assignment =
    /^([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*|\s*(?:\?\.)?\s*\[[^\]]*\])*)\s*(\?\?=|\|\|=|&&=|=(?![=>]))\s*([\s\S]+)$/
      .exec(text);
  if (assignment) {
    return maySelectedNextValue(assignment[3], params,
        getter) ||
      (assignment[2] !== '=' &&
        maySelectedNextValue(assignment[1], params,
          getter));
  }
  const comma = splitTopLevel(text, ',');
  if (comma.length > 1 && !text.startsWith('[') &&
      !text.startsWith('{')) {
    return !commaPrefixChecks(comma.slice(0, -1),
        params, getter) &&
      maySelectedNextValue(comma[comma.length - 1],
        params, getter);
  }
  const boundMember = trailingMemberCall(text,
    ['bind', 'call', 'apply']);
  if (boundMember &&
      maySelectedNextValue(boundMember[0], params,
        getter)) {
    return true;
  }
  // Unknown-index/key container read: [verify, next][k]()
  // or o[k]() may read the proceeding entry.
  if (text.endsWith(']')) {
    let depth = 0;
    let open = -1;
    for (let i = text.length - 1; i >= 0; i -= 1) {
      if (text[i] === ']') depth += 1;
      else if (text[i] === '[') {
        depth -= 1;
        if (depth === 0) { open = i; break; }
      }
    }
    if (open > 0) {
      const keyText = text.slice(open + 1, -1).trim();
      // A known index/key was already judged definite
      // above ([next, verify].toReversed()[0] reads
      // verify); only an unknown read may pick next.
      if (/^-?\d+$/.test(keyText) ||
          stringLiteralName(keyText)) return false;
      const base = stripOuterParens(
        text.slice(0, open).replace(/\?\.\s*$/, '')
          .trim());
      const elements = arrayElementsOfExpr(base, params,
        getter);
      if (elements && elements.some((entry) =>
          containerEntryProceeds(entry, params, getter) ||
          (entry.valueText &&
            maySelectedNextValue(entry.valueText, params,
              getter)))) return true;
      const members = objectPropertiesOfExpr(base, params,
        getter);
      if (members && [...members.values()].some((entry) =>
          containerEntryProceeds(entry, params, getter) ||
          (entry.valueText &&
            maySelectedNextValue(entry.valueText, params,
              getter)))) return true;
    }
  }
  const returned = iifeReturnedValue(text, params, getter);
  if (returned &&
      maySelectedNextValue(returned, params, getter)) {
    return true;
  }
  return false;
}
// May this statement call next() on the denied path
// through only inert/fallthrough predecessors? The
// may counterpart of statementProceeds for the gate
// body's fallthrough scan: an undecided selection
// invoked in place, a denied-branch next, or a comma
// sequence whose proceeding operand is not preceded
// by a check. A checked predecessor (verify(),
// if (req.user)) keeps it a real gate.
function statementMayProceed(statement, name, params,
    getInfo) {
  return analysisGuard(() =>
    statementMayProceedInner(statement, name, params,
      getInfo));
}
function statementMayProceedInner(statement, name,
    params, getInfo) {
  const getter = getInfo || (() => null);
  const text = String(statement).trim()
    .replace(/^return\b\s*/, '');
  if (!text) return false;
  // Only an invoked selection counts here: a
  // conditional next() branch (a ? verify() : next(),
  // a && next()) is the established checked shape,
  // while (a ? next : verify)() selects a function
  // that may be next and invokes it unconditionally.
  if (/^(?:if|for|while|switch|try|class|function)\b/
      .test(text)) return false;
  const stripped = stripOuterParens(text);
  const comma = splitTopLevel(stripped, ',');
  if (comma.length > 1 && !stripped.startsWith('[') &&
      !stripped.startsWith('{')) {
    for (let at = 0; at < comma.length; at += 1) {
      if (statementProceeds(comma[at], name, params,
            getter) ||
          statementMayProceed(comma[at], name, params,
            getter)) {
        return !commaPrefixChecks(comma.slice(0, at),
          params, getter);
      }
    }
    return false;
  }
  // A proceeding branch selected by an effect-free
  // non-auth predicate may run on the denied path:
  // ("x" in y) || next(), !("x" in y) && next(), and
  // the ternary spelling check nothing first, exactly
  // like the bare in/instanceof statement beside
  // next(). An auth-presence condition
  // (req.user && next()) is decided on the denied
  // path and stays a real gate.
  const mayBranch = (branch) =>
    statementProceeds(branch, name, params, getter) ||
    statementMayProceed(branch, name, params, getter);
  const logical = splitTopLevelOperator(stripped,
    ['??', '&&', '||']);
  if (logical) {
    if (mayBranch(logical[0])) return true;
    return mayBranch(logical[1]) &&
      effectFreeNonAuthPredicate(logical[0], params,
        getter);
  }
  const ternary = splitTernary(stripped);
  if (ternary) {
    return (mayBranch(ternary[1]) ||
        mayBranch(ternary[2])) &&
      effectFreeNonAuthPredicate(ternary[0], params,
        getter);
  }
  // Invoking a value that may be next: the outer call's
  // callee may select next, with no error argument
  // (an error argument is error handling, like
  // next(err)).
  if (stripped.endsWith(')')) {
    let depth = 0;
    let open = -1;
    for (let i = stripped.length - 1; i >= 0; i -= 1) {
      if (stripped[i] === ')') depth += 1;
      else if (stripped[i] === '(') {
        depth -= 1;
        if (depth === 0) { open = i; break; }
      }
    }
    if (open > 0) {
      const args = stripped.slice(open + 1, -1).trim();
      const callee = stripped.slice(0, open)
        .replace(/\?\.\s*$/, '').trim();
      const viaCall = trailingMemberCall(stripped,
        ['call', 'apply']);
      if (viaCall &&
          maySelectedNextValue(viaCall[0], params,
            getter)) {
        const callArgs = splitTopLevel(viaCall[2], ',')
          .map((arg) => arg.trim()).filter(Boolean);
        const noError = viaCall[1] === 'apply'
          ? callArgs.length <= 1 ||
            /^\[\s*\]$/.test(callArgs[1] || '')
          : callArgs.length <= 1;
        if (noError) return true;
      }
      if ((!args || /^\.\.\.\s*\[\s*\]$/.test(args)) &&
          callee &&
          // A plain callee was already judged definite
          // by statementProceeds/isNextCall; only a
          // selection/container/assignment callee can
          // newly may-proceed here.
          (/^[(\[{]/.test(callee) ||
            /\[|\.\s*(?:bind|call|apply)\b/
              .test(callee)) &&
          maySelectedNextValue(callee, params, getter)) {
        return true;
      }
    }
  }
  return false;
}
// Local next aliases from a statement list: const n = next,
// let n; n = next, const n = true ? next : verify,
// const n = [next][0], const { f: n } = { f: next },
// const [n] = [next]. A later plain assignment of
// anything else un-aliases (n = next; n = verify; n()).
function collectNextAliases(statements, params) {
  return analysisGuard(() =>
    collectNextAliasesInner(statements, params));
}
function collectNextAliasesInner(statements, params) {
  const aliases = [];
  const nextSet = nextNames(params);
  const effective = () => {
    const out = [...(params || [])];
    while (out.length < 2) out.push('req');
    out.push(...aliases);
    return out;
  };
  const add = (name) => {
    if (name && !nextNames(params).has(name) &&
        !aliases.includes(name)) aliases.push(name);
    if (name) nextSet.add(name);
  };
  // Destructured aliases however nested, with defaults:
  // const [[a]] = [[next]], const { x: { y } } =
  // { x: { y: next } }, let [a = next] = [] and
  // let { f = next } = {} alias next exactly like the
  // flat spellings. A rest binding holds a container,
  // not next itself, so it is not an alias here.
  const collectPattern = (pattern, entry) => {
    if (!pattern) return;
    let held = entry;
    if (pattern.defaultText &&
        (!held || held.missing ||
          (held.valueText &&
            stripOuterParens(held.valueText.trim()) ===
              'undefined'))) {
      held = { valueText: pattern.defaultText };
    }
    if (pattern.kind === 'name') {
      if (held && containerEntryProceeds(held,
          effective(), () => null)) add(pattern.name);
      return;
    }
    if (pattern.kind === 'array') {
      const elements = held && held.valueText
        ? arrayElementsOfExpr(held.valueText, effective(),
            () => null)
        : null;
      pattern.items.forEach((item, at) => {
        if (item) {
          collectPattern(item, elements
            ? elements[at] || { missing: true }
            : { unknown: true });
        }
      });
      return;
    }
    const members = held && held.valueText
      ? objectPropertiesOfExpr(held.valueText, effective(),
          () => null)
      : null;
    for (const { key, pattern: sub } of pattern.props) {
      collectPattern(sub, members
        ? members.get(key) || { missing: true }
        : { unknown: true });
    }
  };
  for (const statement of statements) {
    const text = statement.trim();
    const declaration =
      /^(?:const|let|var)\s+([\s\S]+)$/.exec(text);
    const declarators = declaration
      ? splitTopLevel(declaration[1], ',') : [text];
    let destructured = false;
    for (const declarator of declarators) {
      const assignment = splitTopLevelOperator(
        stripOuterParens(declarator.trim()), ['=']);
      if (!assignment ||
          /[=!<>]$/.test(assignment[0].trim()) ||
          /^[=>]/.test(assignment[1].trim())) continue;
      const pattern = parseBindingPattern(assignment[0]);
      if (!pattern || pattern.kind === 'name') continue;
      destructured = true;
      collectPattern(pattern,
        { valueText: stripOuterParens(
            assignment[1].trim()) });
    }
    if (destructured) continue;
    const alias =
      /^(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?:\?\?|\|\||&&)?=(?![=>])\s*([\s\S]+)$/
        .exec(text);
    if (!alias) continue;
    if (maySelectedNextValue(alias[2], effective(),
        () => null)) {
      if (alias[1] !== alias[2].trim()) add(alias[1]);
    } else if (aliases.includes(alias[1]) &&
        !/^(?:const|let|var)\b/.test(text)) {
      aliases.splice(aliases.indexOf(alias[1]), 1);
      nextSet.delete(alias[1]);
    }
  }
  return aliases;
}
function branchStatements(text) {
  const trimmed = text.trim();
  const body = trimmed.startsWith('{') &&
      matchingClose(trimmed, 0, '{', '}') === trimmed.length - 1
    ? trimmed.slice(1, -1) : trimmed;
  return gateBodyStatements(body);
}
function inertIfStatement(text, name, params, getInfo) {
  return analysisGuard(() =>
    inertIfStatementInner(text, name, params, getInfo));
}
function inertIfStatementInner(text, name, params, getInfo) {
  const head = /^if\s*\(/.exec(text);
  if (!head) return false;
  const open = head[0].length - 1;
  const close = matchingClose(text, open, '(', ')');
  const condition = text.slice(open + 1, close);
  let rest = text.slice(close + 1).trim();
  let thenText;
  let elseText = null;
  if (rest.startsWith('{')) {
    const end = matchingClose(rest, 0, '{', '}');
    thenText = rest.slice(0, end + 1);
    rest = rest.slice(end + 1).trim();
  } else {
    const elseAt = /\belse\b/.exec(rest);
    thenText = elseAt ? rest.slice(0, elseAt.index) : rest;
    rest = elseAt ? rest.slice(elseAt.index) : '';
  }
  if (/^else\b/.test(rest)) {
    elseText = rest.replace(/^else\s*/, '');
    if (/^if\b/.test(elseText)) {
      const truth = knownTruthiness(condition, params, getInfo);
      const thenInert = branchStatements(thenText).every((stmt) =>
        inertGateStatement(stmt, name, params, getInfo));
      return truth === true ? thenInert
        : truth === false
          ? inertIfStatement(elseText, name, params, getInfo)
          : thenInert &&
            inertIfStatement(elseText, name, params, getInfo);
    }
  }
  const thenInert = branchStatements(thenText).every((stmt) =>
    inertGateStatement(stmt, name, params, getInfo));
  const elseInert = elseText === null ? null
    : branchStatements(elseText).every((stmt) =>
      inertGateStatement(stmt, name, params, getInfo));
  const truth = knownTruthiness(condition, params, getInfo);
  if (truth === true) return thenInert;
  if (truth === false) return elseInert !== false;
  return thenInert && elseInert === true;
}
function inertTryStatement(text, name, params, getInfo) {
  return analysisGuard(() =>
    inertTryStatementInner(text, name, params, getInfo));
}
function inertTryStatementInner(text, name, params, getInfo) {
  const head = /^try\s*\{/.exec(text);
  if (!head) return false;
  const open = head[0].length - 1;
  const close = matchingClose(text, open, '{', '}');
  const tryBody = text.slice(open + 1, close);
  let rest = text.slice(close + 1).trim();
  let catchBody = null;
  let finallyBody = null;
  const catchHead = /^catch\s*(?:\([^)]*\))?\s*\{/.exec(rest);
  if (catchHead) {
    const catchOpen = catchHead[0].length - 1;
    const catchClose = matchingClose(rest, catchOpen, '{', '}');
    catchBody = rest.slice(catchOpen + 1, catchClose);
    rest = rest.slice(catchClose + 1).trim();
  }
  const finallyHead = /^finally\s*\{/.exec(rest);
  if (finallyHead) {
    const finallyOpen = finallyHead[0].length - 1;
    const finallyClose = matchingClose(rest, finallyOpen, '{', '}');
    finallyBody = rest.slice(finallyOpen + 1, finallyClose);
    rest = rest.slice(finallyClose + 1).trim();
  }
  if (rest) return false;
  const inertBody = (body) => body === null ||
    branchStatements('{' + body + '}').every((stmt) =>
      inertGateStatement(stmt, name, params, getInfo));
  if (!inertBody(catchBody) || !inertBody(finallyBody)) return false;
  // try { check } catch {} finally { next() } (and the
  // no-catch spelling) invokes next on every path, including
  // a throwing check: the finally next() proceeds to the
  // handler whatever the check did.
  if (finallyBody !== null &&
      branchStatements('{' + finallyBody + '}').some((stmt) =>
        isNextCall(stmt.trim(), params))) {
    return !/\b(?:return|throw)\b/.test(finallyBody);
  }
  if (catchBody === null) {
    // try/finally propagates a throw: inert only if the try
    // body itself is inert.
    return branchStatements('{' + tryBody + '}').every((stmt) =>
      inertGateStatement(stmt, name, params, getInfo));
  }
  // A swallowed check gates nothing: whatever the try body
  // called, a non-rejecting catch lets execution continue to
  // the unconditional next() after it. A return/throw/response
  // inside the try still exits, so those stay real.
  return !/\b(?:return|throw|break|continue)\b/.test(tryBody) &&
    !/\b(?:res|response|reply)\s*(?:\?\.)?\s*\./.test(tryBody) &&
    !/\bnext\s*\(\s*[^)\s]/.test(tryBody);
}
// A class expression/declaration split into its name,
// extends expression, and body text, or null. The body
// brace is the first top-level brace after the head;
// an extends expression may carry parens/brackets.
function classParts(text) {
  const trimmed = String(text).trim();
  if (!trimmed.startsWith('class') &&
      !trimmed.startsWith('(')) return null;
  if (trimmed.startsWith('(')) {
    const close = matchingClose(trimmed, 0, '(', ')');
    if (close === -1) return null;
    const inner = classParts(trimmed.slice(1, close));
    if (!inner || inner.rest) return null;
    return { ...inner,
      rest: trimmed.slice(close + 1).trim() };
  }
  const value = trimmed;
  const head = /^class(?:\s+([A-Za-z_$][\w$]*))?(?:\s+extends\s+([\s\S]*?))?\s*\{/
    .exec(value);
  if (!head) return null;
  // The extends capture is lazy, so it stops at the
  // first brace; a brace inside the extends expression
  // (class A extends mixin({}) {}) makes the body
  // close unbalanced, which the caller treats as no
  // class rather than a wrong member set.
  let depth = 0;
  let bodyOpen = -1;
  for (let i = 5; i < value.length; i += 1) {
    const char = value[i];
    if ('(['.includes(char)) depth += 1;
    else if (')]'.includes(char)) depth -= 1;
    else if (char === '{' && depth === 0) {
      bodyOpen = i;
      break;
    }
  }
  if (bodyOpen === -1) return null;
  const bodyClose = matchingClose(value, bodyOpen, '{', '}');
  if (bodyClose === -1) return null;
  const headText = value.slice(0, bodyOpen);
  const nameMatch = /^class\s+([A-Za-z_$][\w$]*)/.exec(headText);
  const extendsMatch = /\bextends\s+([\s\S]+)$/.exec(headText);
  return {
    name: nameMatch ? nameMatch[1] : null,
    extendsText: extendsMatch ? extendsMatch[1].trim() : null,
    body: value.slice(bodyOpen + 1, bodyClose),
    rest: value.slice(bodyClose + 1).trim(),
  };
}
// Members of a class body at depth 1: methods (static,
// async, generator, getter/setter, computed-string and
// private names), fields with their initializer text,
// and static blocks. A method carries its parsed body;
// a field carries its value text; neither runs at
// definition time except static blocks and static
// field initializers.
const classMembersCache = new Map();
function classMembers(body) {
  const cached = classMembersCache.get(body);
  if (cached) return cached;
  const members = classMembersInner(body);
  if (body.length <= 8192) {
    if (classMembersCache.size >= 128) {
      classMembersCache.clear();
    }
    classMembersCache.set(body, members);
  }
  return members;
}
function classMembersInner(body) {
  const members = [];
  let i = 0;
  const skipSpace = () => {
    while (i < body.length && /[\s;]/.test(body[i])) i += 1;
  };
  while (i < body.length) {
    skipSpace();
    if (i >= body.length) break;
    const rest = body.slice(i);
    const staticBlock = /^static\s*\{/.exec(rest);
    if (staticBlock) {
      const open = staticBlock[0].length - 1;
      const close = matchingClose(rest, open, '{', '}');
      if (close === -1) break;
      members.push({ name: null, isStatic: true,
        staticBlock: rest.slice(open + 1, close) });
      i += close + 1;
      continue;
    }
    const head = /^(static\s+)?(async\s+)?(\*\s*)?(get\s+|set\s+)?(#?[A-Za-z_$][\w$]*|\[\s*(['"`])([A-Za-z_$][\w$]*)\6\s*\]|(['"`])([A-Za-z_$][\w$]*)\8)\s*/
      .exec(rest);
    if (!head || ['if', 'for', 'while', 'switch', 'catch']
        .includes(head[5])) {
      // Unrecognised member shape: skip one token so
      // the scan always makes progress.
      const token = /^[^\s;{]+/.exec(rest);
      i += token ? token[0].length : 1;
      continue;
    }
    const name = head[7] || head[9] || head[5];
    const member = {
      name,
      isStatic: Boolean(head[1]),
      getter: Boolean(head[4]) && head[4].startsWith('get'),
      setter: Boolean(head[4]) && head[4].startsWith('set'),
    };
    const tail = rest.slice(head[0].length);
    if (tail.startsWith('(')) {
      const close = matchingClose(tail, 0, '(', ')');
      if (close === -1) break;
      const after = tail.slice(close + 1);
      const braceAt = after.search(/\S/);
      if (braceAt === -1 || after[braceAt] !== '{') {
        i += head[0].length + close + 1;
        continue;
      }
      const bodyClose = matchingClose(after, braceAt,
        '{', '}');
      if (bodyClose === -1) break;
      member.parsed = {
        ...gateParams(tail.slice(1, close)),
        body: after.slice(braceAt + 1, bodyClose),
        expression: false,
      };
      members.push(member);
      i += head[0].length + close + 1 + bodyClose + 1;
      continue;
    }
    if (tail.startsWith('=') && !tail.startsWith('=>')) {
      // Field initializer: up to a top-level semicolon
      // or a newline that ends the value (a following
      // member starts on the next line).
      let depth = 0;
      let end = 1;
      while (end < tail.length) {
        const char = tail[end];
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) {
          if (depth === 0) break;
          depth -= 1;
        } else if (depth === 0 && char === ';') break;
        else if (depth === 0 && char === '\n' &&
            !/[+\-*/%&|^?:.,(\[]\s*$/.test(
              tail.slice(1, end))) break;
        end += 1;
      }
      member.valueText = tail.slice(1, end).trim();
      members.push(member);
      i += head[0].length + end + 1;
      continue;
    }
    // Bare field declaration: m; / m\n
    member.valueText = null;
    members.push(member);
    i += head[0].length;
  }
  return members;
}
// Does invoking/reading this class member proceed to
// next()? A method whose body proceeds, a getter that
// returns next (or a proceeding function), and a field
// holding next (or a proceeding function) all do; a
// checking method/getter/field does not.
function classMemberProceeds(member, params, getInfo) {
  if (!member || member.staticBlock !== undefined) {
    return false;
  }
  if (member.parsed) {
    if (functionBodyProceeds(member.parsed, params,
        getInfo)) return true;
    if (member.getter) {
      const returned = /^\s*return\b\s*([\s\S]*?);?\s*$/
        .exec(member.parsed.body);
      return Boolean(returned) &&
        (selectedNextValue(returned[1], params, getInfo) ||
          callbackProceedsNext(returned[1], params,
            getInfo));
    }
    return false;
  }
  if (member.valueText) {
    return selectedNextValue(member.valueText, params,
        getInfo) ||
      callbackProceedsNext(member.valueText, params,
        getInfo);
  }
  return false;
}
function classMemberInfo(member, params, getInfo) {
  if (classMemberProceeds(member, params, getInfo)) {
    return noopInfo(undefined, true);
  }
  if (member.parsed) {
    return classifyGateFunction(member.name, member.parsed,
      getInfo);
  }
  if (member.valueText) {
    return evaluateGateValue(member.name, member.valueText,
      getInfo);
  }
  return REAL_INFO;
}
// Register a local class binding: static members under
// Name.member, instance members under
// Name.prototype.member, so A.m(), new A().m(), and an
// instance local's a.m() resolve exactly.
function registerClassLocal(name, classText, locals,
    params, getInfo) {
  const parts = classParts(classText);
  if (!parts || parts.rest) return false;
  const statics = new Map();
  const instances = new Map();
  // Inheritance: class B extends A {} carries A's
  // static and instance members until B overrides
  // them, so new B().m() resolves exactly like
  // new A().m() when A.m calls next.
  const extendsName = parts.extendsText &&
    /^[A-Za-z_$][\w$]*$/.test(parts.extendsText.trim())
    ? parts.extendsText.trim() : null;
  const baseInfo = extendsName
    ? locals.get(extendsName) ||
      (getInfo && getInfo(extendsName, false))
    : null;
  if (baseInfo) {
    if (baseInfo.properties instanceof Map) {
      for (const [member, info] of baseInfo.properties) {
        statics.set(member, info);
      }
    }
    if (baseInfo.instanceProperties instanceof Map) {
      for (const [member, info] of
          baseInfo.instanceProperties) {
        instances.set(member, info);
      }
    }
  }
  const members = classMembers(parts.body)
    .filter((member) => member.name);
  const memo = new Map();
  const busyKeys = {};
  const memberInfo = (member) => {
    const key = (member.isStatic ? 's:' : 'i:') +
      member.name;
    if (memo.has(key)) return memo.get(key);
    if (busyKeys[key]) return REAL_INFO;
    busyKeys[key] = true;
    // Sibling resolution: a method calling this.other()
    // or this.#other() (private), or super.other(),
    // resolves to that member's info, so a public
    // go() delegating to a private #m() that calls
    // next proceeds exactly like #m itself.
    const siblingGetInfo = (lookup, forFunctionBody) => {
      const thisMatch =
        /^(?:this|super)\s*\.\s*(#?[A-Za-z_$][\w$]*)$/
          .exec(String(lookup));
      if (thisMatch) {
        const wanted = thisMatch[1];
        const sibling = members.find((entry) =>
          entry.name === wanted &&
          entry.isStatic === member.isStatic) ||
          members.find((entry) => entry.name === wanted);
        if (sibling) return memberInfo(sibling);
        if (String(lookup).startsWith('super')) {
          return instances.get(wanted) ||
            statics.get(wanted) || null;
        }
        return instances.get(wanted) ||
          statics.get(wanted) || null;
      }
      return getInfo ? getInfo(lookup, forFunctionBody)
        : null;
    };
    const info = classMemberInfo(member, params,
      siblingGetInfo);
    delete busyKeys[key];
    memo.set(key, info);
    return info;
  };
  for (const member of members) {
    const info = memberInfo(member);
    if (member.isStatic) statics.set(member.name, info);
    else instances.set(member.name, info);
  }
  for (const [member, info] of statics) {
    locals.set(name + '.' + member, info);
  }
  for (const [member, info] of instances) {
    locals.set(name + '.prototype.' + member, info);
  }
  locals.set(name, { noop: false, kind: 'object',
    properties: statics, instanceProperties: instances,
    fallbacks: extendsName ? [extendsName] : [] });
  return true;
}
function registerInstanceLocal(name, className, locals) {
  const classInfo = locals.get(className);
  if (!classInfo || !(classInfo.instanceProperties
      instanceof Map)) return false;
  for (const [member, info] of
      classInfo.instanceProperties) {
    locals.set(name + '.' + member, info);
  }
  locals.set(name, { noop: false, kind: 'object',
    properties: classInfo.instanceProperties,
    fallbacks: [] });
  return true;
}
// The interpolations of a template literal text, or
// null when the text is not a single template literal
// (optionally tagged by a plain member chain: a tagged
// template statement checks nothing by itself, exactly
// like the bare literal beside next()).
function templateInterpolations(text) {
  const value = String(text).trim();
  const start = value.indexOf('`');
  if (start === -1) return null;
  const tag = value.slice(0, start).trim();
  if (tag &&
      !/^[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*$/
        .test(tag)) return null;
  const parts = [];
  let i = start + 1;
  while (i < value.length) {
    if (value[i] === '\\') { i += 2; continue; }
    if (value[i] === '`') {
      return value.slice(i + 1).trim() ? null : parts;
    }
    if (value[i] === '$' && value[i + 1] === '{') {
      let depth = 1;
      let end = i + 2;
      while (end < value.length && depth > 0) {
        if (value[end] === '{') depth += 1;
        else if (value[end] === '}') depth -= 1;
        end += 1;
      }
      if (depth !== 0) return null;
      parts.push(value.slice(i + 2, end - 1));
      i = end;
      continue;
    }
    i += 1;
  }
  return null;
}
// An expression with no call and no effect: a literal
// (string/template/regex/number/object/array), a bare
// reference or member read, a function/class
// definition, or a unary/binary/logical/ternary/comma
// combination of those. Beside an unconditional
// next() it checks nothing, exactly like 123; or
// true; — "hello";, `hi ${x}`;, /re/;, ({});, [];
// and x.y; never credit a gate the way verify();
// does. A call, constructor, assignment, update,
// delete, or yield anywhere evaluated makes it not
// effect-free: verify();, [verify()];, x = verify();
// and `${verify()}`; stay real.
function effectFreeExpression(expr, params, getInfo) {
  return analysisGuard(() =>
    effectFreeExpressionInner(expr, params, getInfo));
}
function effectFreeExpressionInner(expr, params, getInfo) {
  const getter = getInfo || (() => null);
  if (String(expr).length > 4096) return false;
  const text = stripOuterParens(String(expr).trim()
    .replace(/^await\s+/, ''));
  if (!text) return false;
  if (constantValue(text)) return true;
  if (/^(['"])[\s\S]*\1$/.test(text) ||
      /^-?(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?n?$/
        .test(text) ||
      /^-?0[xX][0-9a-fA-F_]+n?$/.test(text) ||
      /^\/(?:\\.|[^\/\n[]|\[(?:\\.|[^\]])*])+\/[a-z]*$/
        .test(text)) return true;
  const interpolations = templateInterpolations(text);
  if (interpolations) {
    return interpolations.every((part) =>
      effectFreeExpression(part, params, getter));
  }
  // Function/arrow definition: the body does not run.
  if (parseGateFunction(text, 0, 'requireAuth')) return true;
  const parts = classParts(text);
  if (parts && !parts.rest) {
    if (parts.extendsText &&
        !effectFreeExpression(parts.extendsText, params,
          getter)) return false;
    // Static blocks and static field initializers run
    // at definition time; methods and instance fields
    // do not.
    return classMembers(parts.body).every((member) => {
      if (member.staticBlock !== undefined) {
        return branchStatements(
          '{' + member.staticBlock + '}').every((stmt) => {
          const decl =
            /^(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*([\s\S]+)$/
              .exec(stmt.trim());
          return effectFreeExpression(
            decl ? decl[1] : stmt, params, getter);
        });
      }
      if (member.isStatic && member.valueText) {
        return effectFreeExpression(member.valueText,
          params, getter);
      }
      return true;
    });
  }
  if (text.startsWith('[') &&
      matchingClose(text, 0, '[', ']') === text.length - 1) {
    return splitTopLevel(text.slice(1, -1), ',')
      .map((element) => element.trim()).filter(Boolean)
      .every((element) => effectFreeExpression(
        element.replace(/^\.\.\./, ''), params, getter));
  }
  if (text.startsWith('{') &&
      matchingClose(text, 0, '{', '}') === text.length - 1) {
    const properties = objectLiteralProperties(text);
    if (!properties) return false;
    return properties.every((property) => {
      if (property.spread) {
        return effectFreeExpression(property.spread,
          params, getter);
      }
      if (property.parsed || property.getter) return true;
      return Boolean(property.valueText) &&
        effectFreeExpression(property.valueText, params,
          getter);
    });
  }
  // Assignment/update/delete/yield/new evaluate an
  // effect or a constructor: never effect-free here
  // (the assignment statement handling judges a plain
  // binding separately).
  if (/^(?:new|delete|yield)\b/.test(text) ||
      /\+\+|--/.test(text)) return false;
  // A call anywhere still evaluated (outside a
  // function/class/container definition, handled
  // above) is an effect: reject before the operator
  // splits rescan a long call expression.
  if (/(?:[A-Za-z_$][\w$]*|\]|\))\s*(?:\?\.)?\s*\(/
        .test(text.replace(
          /\b(?:typeof|void|if|for|while|switch|catch|function|class|return|await|instanceof|in|of)\s*\(/g,
          '('))) return false;
  const assignment = splitTopLevelOperator(text, ['=']);
  if (assignment &&
      !/[=!<>]$/.test(assignment[0].trim()) &&
      !/^[=>]/.test(assignment[1].trim())) return false;
  const ternary = splitTernary(text);
  if (ternary) {
    return ternary.every((part) =>
      effectFreeExpression(part, params, getter));
  }
  const logical = splitTopLevelOperator(text,
    ['??', '&&', '||']);
  if (logical) {
    return effectFreeExpression(logical[0], params,
        getter) &&
      effectFreeExpression(logical[1], params, getter);
  }
  const comma = splitTopLevel(text, ',');
  if (comma.length > 1) {
    return comma.every((part) =>
      effectFreeExpression(part, params, getter));
  }
  // Word binary operators read like the symbolic ones:
  // "x" in y and x instanceof y evaluate only their
  // operands, so beside next() they check nothing,
  // exactly like x === y. A call operand
  // (verify() in y) is still an effect.
  {
    let depth = 0;
    for (let i = 0; i < text.length; i += 1) {
      const char = text[i];
      if ('([{'.includes(char)) depth += 1;
      else if (')]}'.includes(char)) depth -= 1;
      else if (depth === 0) {
        const word = /^(instanceof|in)(?![\w$])/
          .exec(text.slice(i));
        if (word && i > 0 &&
            !/[\w$.]/.test(text[i - 1])) {
          return effectFreeExpression(
              text.slice(0, i), params, getter) &&
            effectFreeExpression(
              text.slice(i + word[1].length), params,
              getter);
        }
      }
    }
  }
  const binary = splitTopLevelOperator(text,
    ['===', '!==', '==', '!=', '>=', '<=', '**', '<<',
      '>>>', '>>', '+', '-', '*', '/', '%', '&', '|',
      '^', '<', '>']);
  if (binary && binary[0].trim() && binary[1].trim()) {
    return effectFreeExpression(binary[0], params,
        getter) &&
      effectFreeExpression(binary[1], params, getter);
  }
  const unary = /^(?:[!+~-]|typeof\s+|void\s+)\s*([\s\S]+)$/
    .exec(text);
  if (unary) {
    return effectFreeExpression(unary[1], params, getter);
  }
  // Bare reference / member / computed read chain:
  // x, x.y, x?.y, x[0], x['y'], x[k], this.#y,
  // import.meta.url. A call suffix (x(), x?.()) or a
  // computed key with a call is not a plain read.
  const chainHead =
    /^(?:[A-Za-z_$][\w$]*|this|super|import(?:\s*\.\s*meta)?)/
      .exec(text);
  if (chainHead) {
    let rest = text.slice(chainHead[0].length);
    let ok = true;
    while (rest.trim()) {
      const member =
        /^\s*(?:\?\.|\.)\s*#?[A-Za-z_$][\w$]*/.exec(rest);
      if (member) {
        rest = rest.slice(member[0].length);
        continue;
      }
      const computed = /^\s*(?:\?\.)?\s*\[/.exec(rest);
      if (computed) {
        const open = computed[0].length - 1;
        const close = matchingClose(rest, open, '[', ']');
        if (close === -1 ||
            !effectFreeExpression(
              rest.slice(open + 1, close), params,
              getter)) {
          ok = false;
          break;
        }
        rest = rest.slice(close + 1);
        continue;
      }
      ok = false;
      break;
    }
    if (ok) return true;
  }
  return false;
}
// Destructured local bindings: const { user: u } = req
// carries the auth-presence of the named member,
// const { proxy: p } = Proxy.revocable(next, {})
// carries the proceeding proxy, const { Function: F }
// = globalThis carries the Function constructor, and
// const { m } = { m: () => next() } carries the
// member value. Returns 'definition' when the binding
// statement itself checks nothing, 'registered' when
// the names registered but the statement may check
// (a call on the right side), or null.
// A binding pattern however nested: a name, an array
// pattern, or an object pattern, each with an optional
// default and rest element. let [[a]] = [[next]],
// let { x: { y } } = { x: { y: next } },
// let [a = next] = [], let { f = next } = {} and
// const [...r] = [next] bind the same values as their
// flat spellings; the pattern tree is judged against
// the value tree entry by entry.
function parseBindingPattern(text) {
  let value = stripOuterParens(String(text).trim());
  let defaultText = null;
  const equals = splitTopLevelOperator(value, ['=']);
  if (equals && !/[=!<>]$/.test(equals[0].trim()) &&
      !/^[=>]/.test(equals[1].trim())) {
    value = equals[0].trim();
    defaultText = equals[1].trim();
  }
  if (/^[A-Za-z_$][\w$]*$/.test(value)) {
    return { kind: 'name', name: value, defaultText };
  }
  if (value.startsWith('[') &&
      matchingClose(value, 0, '[', ']') ===
        value.length - 1) {
    const items = [];
    let rest = null;
    for (const part of splitTopLevel(
        value.slice(1, -1), ',')) {
      const entry = part.trim();
      if (!entry) { items.push(null); continue; }
      if (entry.startsWith('...')) {
        rest = parseBindingPattern(entry.slice(3));
        continue;
      }
      items.push(parseBindingPattern(entry));
    }
    return { kind: 'array', items, rest, defaultText };
  }
  if (value.startsWith('{') &&
      matchingClose(value, 0, '{', '}') ===
        value.length - 1) {
    const props = [];
    let rest = null;
    for (const part of splitTopLevel(
        value.slice(1, -1), ',')) {
      const entry = part.trim();
      if (!entry) continue;
      if (entry.startsWith('...')) {
        rest = parseBindingPattern(entry.slice(3));
        continue;
      }
      const pair =
        /^(?:(['"`])([A-Za-z_$][\w$]*)\1|([A-Za-z_$][\w$]*)|\[\s*(['"`])([A-Za-z_$][\w$]*)\4\s*\])\s*(?::\s*([\s\S]+)|=\s*([\s\S]+))?$/
          .exec(entry);
      if (!pair) continue;
      const key = pair[2] || pair[3] || pair[5];
      props.push({ key,
        pattern: parseBindingPattern(pair[6] ||
          (pair[7] ? key + '=' + pair[7] : key)) });
    }
    return { kind: 'object', props, rest, defaultText };
  }
  return null;
}
function registerDestructuredLocals(statement, locals,
    params, getInfo) {
  let trimmed = String(statement).trim();
  if (trimmed.startsWith('(') &&
      matchingClose(trimmed, 0, '(', ')') ===
        trimmed.length - 1) {
    trimmed = trimmed.slice(1, -1).trim();
  }
  const declaration =
    /^(?:const|let|var)\s+([\s\S]+)$/.exec(trimmed);
  const declarators = declaration
    ? splitTopLevel(declaration[1], ',')
    : [trimmed];
  let matched = false;
  let definition = true;
  const registerAccesses = (name, entry) => {
    if (!entry || !entry.valueText) return;
    const elements = arrayElementsOfExpr(entry.valueText,
      params, getInfo);
    if (elements) {
      locals.set(name + '.length',
        { noop: false, kind: 'constant',
          constant: elements.length });
      elements.forEach((element, at) => {
        if (containerEntryProceeds(element, params,
            getInfo)) {
          locals.set(name + '[' + at + ']',
            noopInfo(undefined, true));
        }
      });
      return;
    }
    const members = objectPropertiesOfExpr(entry.valueText,
      params, getInfo);
    if (members) {
      for (const [key, member] of members) {
        if (containerEntryProceeds(member, params,
            getInfo)) {
          locals.set(name + '.' + key,
            noopInfo(undefined, true));
        }
      }
    }
  };
  const entryInfo = (name, entry) => {
    if (!entry || entry.missing || entry.unknown) {
      return REAL_INFO;
    }
    if (entry.proceeds) return noopInfo(undefined, true);
    if (entry.parsed) {
      return classifyGateFunction(name, entry.parsed,
        getInfo);
    }
    if (entry.valueText) {
      if (containerEntryProceeds(entry, params, getInfo)) {
        return noopInfo(undefined, true);
      }
      if (registerLocalBinding(name, entry.valueText,
          locals, params, getInfo)) {
        return locals.get(name) || REAL_INFO;
      }
      return evaluateGateValue(name, entry.valueText,
        getInfo);
    }
    return REAL_INFO;
  };
  const bind = (pattern, entry, context) => {
    if (!pattern) return;
    let held = entry;
    if (pattern.defaultText &&
        (!held || held.missing ||
          (held.valueText &&
            stripOuterParens(held.valueText.trim()) ===
              'undefined'))) {
      held = { valueText: pattern.defaultText };
    }
    if (pattern.kind === 'name') {
      if (held && held.unknown && pattern.defaultText &&
          maySelectedNextValue(pattern.defaultText, params,
            getInfo)) {
        // An unknown value may be undefined, in which
        // case the default binds: let [a = next] =
        // unknown(); a() may invoke next.
        locals.set(pattern.name, noopInfo(undefined, true));
        return;
      }
      locals.set(pattern.name,
        entryInfo(pattern.name, held));
      registerAccesses(pattern.name, held);
      return;
    }
    if (pattern.kind === 'array') {
      const elements = held && held.valueText
        ? arrayElementsOfExpr(held.valueText, params,
            getInfo)
        : null;
      pattern.items.forEach((item, at) => {
        if (!item) return;
        bind(item, elements
          ? elements[at] || { missing: true }
          : { unknown: true }, null);
      });
      if (pattern.rest) {
        const remaining = elements
          ? elements.slice(pattern.items.length) : null;
        if (pattern.rest.kind === 'name' && remaining) {
          locals.set(pattern.rest.name,
            { noop: false, kind: 'array',
              elements: remaining.map((element) =>
                entryInfo(pattern.rest.name, element)) });
          locals.set(pattern.rest.name + '.length',
            { noop: false, kind: 'constant',
              constant: remaining.length });
          remaining.forEach((element, at) => {
            if (containerEntryProceeds(element, params,
                getInfo)) {
              locals.set(
                pattern.rest.name + '[' + at + ']',
                noopInfo(undefined, true));
            }
          });
        } else {
          bind(pattern.rest, remaining
            ? { valueText: '[' + remaining.map(
                (element) => element.valueText || 'undefined')
                .join(',') + ']' }
            : { unknown: true }, null);
        }
      }
      return;
    }
    // Object pattern.
    const members = held && held.valueText
      ? objectPropertiesOfExpr(held.valueText, params,
          getInfo)
      : null;
    const seen = new Set();
    for (const { key, pattern: sub } of pattern.props) {
      seen.add(key);
      const member = members && members.get(key);
      if (member) {
        bind(sub, member, null);
        continue;
      }
      if (members) {
        bind(sub, { missing: true }, null);
        continue;
      }
      // Unknown source object: the established special
      // bindings still carry (auth presence, the
      // Function/eval globals, the vm module's code
      // runners, a member of a known local).
      const rhs = context && context.rhs;
      if (sub.kind === 'name' && rhs) {
        if (AUTH_PRESENCE_NAMES.has(key) &&
            effectFreeExpression(rhs, params, getInfo) &&
            !rhs.startsWith('{') && !rhs.startsWith('[')) {
          locals.set(sub.name, { noop: false, kind: 'real',
            authPresence: 'present' });
          continue;
        }
        if (/^(?:globalThis|window|global|self)$/
            .test(rhs) && key === 'Function') {
          locals.set(sub.name,
            { noop: false, kind: 'functionCtor' });
          continue;
        }
        if (/^(?:globalThis|window|global|self)$/
            .test(rhs) && key === 'eval') {
          locals.set(sub.name,
            { noop: false, kind: 'evalFn' });
          continue;
        }
        if (/^(?:require|import)\s*(?:\?\.)?\s*\(\s*(['"`])(?:node:)?vm\1\s*\)$/
            .test(rhs) &&
            ['runInThisContext', 'runInNewContext',
              'runInContext', 'compileFunction', 'Script']
              .includes(key)) {
          locals.set(sub.name, { noop: false,
            kind: 'vmRun', vmMethod: key });
          continue;
        }
        if (/^[A-Za-z_$][\w$]*$/.test(rhs)) {
          locals.set(sub.name,
            getInfo(rhs + '.' + key, false) || REAL_INFO);
          continue;
        }
      }
      bind(sub, { unknown: true }, null);
    }
    if (pattern.rest && pattern.rest.kind === 'name') {
      if (members) {
        const remaining = [...members]
          .filter(([key]) => !seen.has(key));
        locals.set(pattern.rest.name,
          { noop: false, kind: 'object',
            properties: new Map(remaining.map(
              ([key, member]) => [key,
                entryInfo(key, member)])),
            fallbacks: [] });
        for (const [key, member] of remaining) {
          if (containerEntryProceeds(member, params,
              getInfo)) {
            locals.set(pattern.rest.name + '.' + key,
              noopInfo(undefined, true));
          }
        }
      } else {
        locals.set(pattern.rest.name, REAL_INFO);
      }
    }
  };
  for (const declarator of declarators) {
    const assignment = splitTopLevelOperator(
      declarator.trim(), ['=']);
    if (!assignment ||
        /[=!<>]$/.test(assignment[0].trim()) ||
        /^[=>]/.test(assignment[1].trim())) {
      if (declaration) continue;
      return null;
    }
    const pattern = parseBindingPattern(assignment[0]);
    if (!pattern || pattern.kind === 'name') {
      if (declaration) continue;
      return null;
    }
    matched = true;
    const rhs = stripOuterParens(assignment[1].trim());
    bind(pattern, { valueText: rhs }, { rhs });
    if (!effectFreeExpression(rhs, params, getInfo) &&
        !plainContainerBinding(rhs, params, getInfo) &&
        !/^(?:require|import)\s*(?:\?\.)?\s*\(/.test(rhs)) {
      definition = false;
    }
  }
  if (!matched) return null;
  return definition ? 'definition' : 'registered';
}
function instanceDefinitionSafe(className, locals) {
  const classInfo = locals.get(className);
  if (!classInfo || !(classInfo.instanceProperties
      instanceof Map)) return false;
  const ctor = classInfo.instanceProperties.get(
    'constructor');
  // A proceeding constructor runs at construction:
  // const a = new A(); with constructor() { next(); }
  // proceeds at the binding, not at a later a.m().
  return !ctor || (ctor.noop && !ctor.proceeds);
}
// A local binding of a class or a class instance:
// const A = class { m() { next(); } }; new A().m();
// const a = new A(); a.m(); let A; A = class {...};
// A.m();. Returns 'definition' when the binding
// statement itself checks nothing (a plain class
// definition, or constructing a class whose
// constructor checks nothing), 'registered' when it
// may check, or null when it is neither shape.
function registerLocalBinding(name, rhsText, locals,
    params, getInfo) {
  const rhs = stripOuterParens(String(rhsText).trim());
  if (registerClassLocal(name, rhs, locals, params,
      getInfo)) {
    return effectFreeExpression(rhs, params, getInfo)
      ? 'definition' : 'registered';
  }
  const instance =
    /^new\s+([A-Za-z_$][\w$]*)\s*\(/.exec(rhs);
  if (instance &&
      registerInstanceLocal(name, instance[1], locals)) {
    return instanceDefinitionSafe(instance[1], locals)
      ? 'definition' : 'registered';
  }
  return null;
}
function registerLocalAssignment(statement, locals,
    params, getInfo) {
  const match =
    /^([A-Za-z_$][\w$]*)\s*(?:\?\?|\|\||&&)?=(?![=>])\s*([\s\S]+)$/
      .exec(String(statement).trim());
  if (!match) return null;
  const bound = registerLocalBinding(match[1], match[2],
    locals, params, getInfo);
  if (bound) return bound;
  // A logical/plain assignment of a value that may be
  // next (x ??= next, x = a ? next : verify) binds a
  // proceeding alias; the assignment itself checks
  // nothing when its right side is plain.
  if (maySelectedNextValue(match[2], params, getInfo)) {
    locals.set(match[1], noopInfo(undefined, true));
    return effectFreeExpression(match[2], params,
        getInfo) ||
        plainContainerBinding(match[2], params, getInfo) ||
        selectedNextValue(match[2], params, getInfo)
      ? 'definition' : 'registered';
  }
  return null;
}
function registerClassDeclaration(statement, locals,
    params, getInfo) {
  const match = /^class\s+([A-Za-z_$][\w$]*)/.exec(
    String(statement).trim());
  if (!match) return null;
  if (!registerClassLocal(match[1], statement, locals,
      params, getInfo)) return null;
  return effectFreeExpression(statement, params, getInfo)
    ? 'definition' : 'registered';
}
// Does calling a Proxy of `targetText` with this
// handler proceed? No apply trap forwards to the
// target; an apply trap proceeds when its body calls
// the target parameter (bound to next exactly when
// the target is next) or calls next itself:
// new Proxy(next, { apply(t) { return t(); } })()
// and the Proxy.revocable(next, handler).proxy
// spelling proceed, while a trap around verify, or a
// trap that never calls through, does not.
function proxyCallProceeds(targetText, handlerText,
    params, getInfo) {
  const handler = stripOuterParens(
    String(handlerText || '{}').trim());
  const properties = handler.startsWith('{')
    ? objectLiteralProperties(handler) : null;
  const trap = properties
    ? properties.find((property) =>
        property.name === 'apply') : null;
  if (!trap) {
    if (properties || !handlerText ||
        handler === '{}' || handler === 'undefined' ||
        handler === 'null') {
      return selectedNextValue(targetText, params,
        getInfo);
    }
    // An unknown handler may intercept: only a known
    // forwarding trap (below) or no trap proceeds.
    if (/^[A-Za-z_$][\w$]*$/.test(handler) && getInfo) {
      const info = getInfo(handler + '.apply', true);
      if (info && info.proceeds) return true;
    }
    return false;
  }
  const parsed = trap.parsed ||
    (trap.valueText
      ? parseGateFunction(
          stripOuterParens(trap.valueText.trim()), 0,
          'apply')
      : null);
  if (!parsed) {
    if (trap.valueText && getInfo &&
        /^[A-Za-z_$][\w$]*$/.test(
          stripOuterParens(trap.valueText.trim()))) {
      const info = getInfo(
        stripOuterParens(trap.valueText.trim()), true);
      return Boolean(info && info.proceeds);
    }
    return false;
  }
  const effective = [...(params || [])];
  while (effective.length < 2) effective.push('req');
  if (parsed.params[0] &&
      selectedNextValue(targetText, params, getInfo)) {
    effective.push(parsed.params[0]);
  }
  return functionBodyProceeds(parsed, effective, getInfo);
}
// Proxy.revocable(target, handler) split into its
// arguments, or null.
function revocableParts(text) {
  const raw = String(text);
  if (raw.length > 8192 || !raw.includes('Proxy')) {
    return null;
  }
  const value = stripOuterParens(raw.trim());
  const head = /^Proxy\s*(?:\?\.|\.)\s*revocable\s*(?:\?\.)?\s*\(/
    .exec(value) ||
    /^Proxy\s*(?:\?\.)?\s*\[\s*(['"`])revocable\1\s*\]\s*(?:\?\.)?\s*\(/
      .exec(value);
  if (!head) return null;
  const open = head[0].length - 1;
  const close = matchingClose(value, open, '(', ')');
  if (close !== value.length - 1) return null;
  const args = splitTopLevel(value.slice(open + 1, close),
    ',').map((arg) => arg.trim());
  return { target: args[0] || '', handler: args[1] || '{}' };
}
// The kind of a Function/eval callee however spelled:
// Function, eval, globalThis.Function,
// window["eval"], (0, eval), or an alias bound to one
// (const F = Function; const E = eval;
// const { Function: F } = globalThis;). Returns
// 'function', 'eval', or null.
function evalCalleeKind(calleeText, getInfo) {
  if (String(calleeText).length > 256) return null;
  let callee = stripOuterParens(String(calleeText).trim()
    .replace(/^new\s+/, ''));
  const comma = /^0\s*,\s*([\s\S]+)$/.exec(callee);
  if (comma) callee = stripOuterParens(comma[1].trim());
  if (callee === 'Function') return 'function';
  if (callee === 'eval') return 'eval';
  const globalMember =
    /^(?:globalThis|window|global|self)\s*(?:(?:\?\.|\.)\s*(Function|eval)|(?:\?\.)?\s*\[\s*(['"`])(Function|eval)\2\s*\])$/
      .exec(callee);
  if (globalMember) {
    return (globalMember[1] || globalMember[3]) === 'eval'
      ? 'eval' : 'function';
  }
  if (getInfo &&
      /^[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)?$/
        .test(callee)) {
    const info = getInfo(
      callee.replace(/\s+/g, '').replace(/\?\./g, '.'),
      true);
    if (info && info.kind === 'functionCtor') {
      return 'function';
    }
    if (info && info.kind === 'evalFn') return 'eval';
  }
  return null;
}

// Indirect code execution: does this expression run a
// code string that calls next()? Covers eval/Function
// however reached (comma operator, optional chain,
// .call/.apply, Reflect.apply/construct), a function
// value's .constructor (arrow/async/generator/next
// itself, and constructor chains), and the vm
// module's run/compile entry points. A code string
// that only checks (eval("verify()")) does not
// proceed, and neither does an Object constructor
// (({}).constructor("next()") builds a wrapper).
function codeExecutorProceeds(text, params, getInfo) {
  const value = String(text).trim();
  if (value.length > 8192) return false;
  const names = nextNames(params || []);
  const literal = (arg) => {
    const match = /^(['"`])([\s\S]*)\1$/
      .exec(stripOuterParens(String(arg || '').trim()));
    return match ? match[2].trim() : null;
  };
  const codeProceeds = (code, effective) =>
    Boolean(code) &&
    (isNextCall(code.replace(/^return\b\s*/, ''),
        effective || params, getInfo) ||
      statementProceeds(code, 'requireAuth',
        effective || params, getInfo));
  const functionCodeProceeds = (ctorArgs, invokeArgs) => {
    const code = literal(ctorArgs[ctorArgs.length - 1]);
    if (!code) return false;
    const paramNames = ctorArgs.slice(0, -1).map(literal);
    if (!paramNames.every(Boolean)) return false;
    const effective = [...(params || [])];
    while (effective.length < 2) effective.push('req');
    paramNames.forEach((param, at) => {
      const arg = (invokeArgs || [])[at] || '';
      if (names.has(stripOuterParens(arg.trim())) ||
          maySelectedNextValue(arg, params, getInfo)) {
        effective.push(param);
      }
    });
    return codeProceeds(code, effective);
  };
  const splitArgs = (argsText) =>
    splitTopLevel(argsText, ',')
      .map((arg) => arg.trim()).filter(Boolean);
  const invokeArgsOf = (rest) => {
    const invoke = /^\s*(?:\?\.)?\s*\(/.exec(rest);
    if (!invoke) return null;
    const open = invoke[0].length - 1;
    const close = matchingClose(rest, open, '(', ')');
    if (close !== rest.length - 1) return null;
    return splitArgs(rest.slice(open + 1, close));
  };
  const functionValued = (base) => {
    const stripped = stripOuterParens(
      String(base).trim().replace(/\?\.\s*$/, ''));
    // Reflect.getPrototypeOf(() => {}).constructor and
    // Object.getPrototypeOf(async () => {}).constructor
    // read the Function/AsyncFunction constructor off
    // the prototype chain, exactly like the direct
    // (() => {}).constructor spelling. An ordinary
    // object's prototype (({}).constructor) is not a
    // function value and stays a wrapper.
    const proto =
      /^(?:Object|Reflect)\s*(?:\?\.|\.)\s*getPrototypeOf\s*(?:\?\.)?\s*\(([\s\S]*)\)$/
        .exec(stripped);
    if (proto) return functionValued(proto[1]);
    return names.has(stripped) ||
      Boolean(parseGateFunction(stripped, 0,
        'requireAuth')) ||
      /^class\b/.test(stripped) ||
      /\.\s*constructor$/.test(stripped) ||
      evalCalleeKind(stripped, getInfo) === 'function';
  };
  // vm entry points, however the module was reached.
  const vmRun =
    /\.\s*(runInThisContext|runInNewContext|runInContext|compileFunction)\s*(?:\?\.)?\s*\(/.exec(value);
  if (vmRun) {
    const open = vmRun.index + vmRun[0].length - 1;
    const close = matchingClose(value, open, '(', ')');
    if (close !== -1) {
      const args = splitArgs(value.slice(open + 1, close));
      const rest = value.slice(close + 1).trim();
      if (vmRun[1] === 'compileFunction') {
        const invokeArgs = invokeArgsOf(rest);
        if (invokeArgs &&
            functionCodeProceeds(args, invokeArgs)) {
          return true;
        }
      } else if (!rest || /^[)\]};]+$/.test(rest) ||
          /^\s*(?:\?\.|\.)/.test(rest)) {
        // import("vm").then(m => m.runInThisContext(
        // "next()")) ends in the .then call's closing
        // paren; the code still runs.
        if (codeProceeds(literal(args[0]))) return true;
        // new vm.Script("next()").runInThisContext()
        const script =
          /\bScript\s*\(\s*(['"`])([\s\S]*?)\1\s*\)/
            .exec(value.slice(0, vmRun.index));
        if (script && codeProceeds(script[2].trim())) {
          return true;
        }
      }
    }
  }
  // Reflect.apply/construct of an executor.
  const reflect =
    /^Reflect\s*(?:\?\.|\.)\s*(apply|construct)\s*(?:\?\.)?\s*\(/.exec(value);
  if (reflect) {
    const open = reflect[0].length - 1;
    const close = matchingClose(value, open, '(', ')');
    if (close !== -1) {
      const args = splitArgs(value.slice(open + 1, close));
      const rest = value.slice(close + 1).trim();
      const target = stripOuterParens((args[0] || '')
        .trim().replace(/\?\.\s*$/, ''));
      const listText = reflect[1] === 'apply'
        ? args[2] : args[1];
      const list = listText &&
        stripOuterParens(listText.trim()).startsWith('[')
        ? splitArgs(stripOuterParens(listText.trim())
            .slice(1, -1))
        : null;
      const kind = evalCalleeKind(target, getInfo);
      if (list && kind === 'eval' && !rest) {
        return codeProceeds(literal(list[0]));
      }
      if (list && kind === 'function') {
        const invokeArgs = invokeArgsOf(rest);
        if (invokeArgs) {
          return functionCodeProceeds(list, invokeArgs);
        }
      }
      const ctorBase =
        /^(.*)\s*(?:\?\.|\.)\s*constructor$/
          .exec(target);
      if (list && ctorBase &&
          functionValued(ctorBase[1])) {
        const invokeArgs = invokeArgsOf(rest);
        if (invokeArgs) {
          return functionCodeProceeds(list, invokeArgs);
        }
      }
    }
  }
  // Direct / .call / .apply executor invocation: scan
  // call openings from the left; the callee before the
  // opening names the executor.
  for (let open = value.indexOf('('); open !== -1;
      open = value.indexOf('(', open + 1)) {
    const callee = value.slice(0, open).trim()
      .replace(/\?\.\s*$/, '');
    if (!callee || callee.length > 512) continue;
    const close = matchingClose(value, open, '(', ')');
    if (close === -1) continue;
    const rest = value.slice(close + 1).trim();
    const args = splitArgs(value.slice(open + 1, close));
    const via = /^(.*)\s*(?:\?\.|\.)\s*(call|apply|bind)$/
      .exec(callee);
    if (via) {
      const base = stripOuterParens(via[1].trim()
        .replace(/\?\.\s*$/, ''));
      const kind = evalCalleeKind(base, getInfo);
      const ctorBase =
        /^(.*)\s*(?:\?\.|\.)\s*constructor$/
          .exec(base);
      const isCtor = ctorBase &&
        functionValued(ctorBase[1]);
      if (!kind && !isCtor) continue;
      const list = via[2] === 'apply'
        ? (args[1] &&
            stripOuterParens(args[1].trim())
              .startsWith('[')
            ? splitArgs(stripOuterParens(args[1].trim())
                .slice(1, -1))
            : null)
        : args.slice(1);
      if (!list) continue;
      if (via[2] === 'bind') {
        // Function.bind(null, "next()")()() binds the
        // code, constructs the function on the first
        // invocation, and runs it on the second;
        // eval.bind(null, "next()")() runs the bound
        // code on the first. Bound arguments precede
        // invocation arguments either way.
        const invokes = [];
        let tail = rest;
        while (tail) {
          const invoke = /^\s*(?:\?\.)?\s*\(/.exec(tail);
          if (!invoke) break;
          const invokeOpen = invoke[0].length - 1;
          const invokeClose = matchingClose(tail,
            invokeOpen, '(', ')');
          if (invokeClose === -1) break;
          invokes.push(splitArgs(
            tail.slice(invokeOpen + 1, invokeClose)));
          tail = tail.slice(invokeClose + 1).trim();
        }
        if (tail || !invokes.length) continue;
        if (kind === 'eval') {
          if (codeProceeds(literal(
              [...list, ...invokes[0]][0]))) return true;
          continue;
        }
        if (invokes.length >= 2 &&
            functionCodeProceeds(
              [...list, ...invokes[0]], invokes[1])) {
          return true;
        }
        continue;
      }
      if (kind === 'eval') {
        if (!rest) return codeProceeds(literal(list[0]));
        continue;
      }
      const invokeArgs = invokeArgsOf(rest);
      if (invokeArgs &&
          functionCodeProceeds(list, invokeArgs)) {
        return true;
      }
      continue;
    }
    // A destructured/bound vm runner invoked by name:
    // const { runInThisContext } = require("vm");
    // runInThisContext("next()");
    if (/^[A-Za-z_$][\w$]*$/.test(callee) && getInfo) {
      const info = getInfo(callee, true);
      if (info && info.kind === 'vmRun') {
        if (info.vmMethod === 'compileFunction' ||
            info.vmMethod === 'Script') {
          const invokeArgs = invokeArgsOf(rest);
          if (invokeArgs &&
              functionCodeProceeds(args, invokeArgs)) {
            return true;
          }
        } else if (!rest || /^[)\]};]+$/.test(rest)) {
          if (codeProceeds(literal(args[0]))) return true;
        }
        continue;
      }
    }
    const kind = evalCalleeKind(callee, getInfo);
    if (kind === 'eval') {
      if (!rest) return codeProceeds(literal(args[0]));
      continue;
    }
    if (kind === 'function') {
      const invokeArgs = invokeArgsOf(rest);
      if (invokeArgs &&
          functionCodeProceeds(args, invokeArgs)) {
        return true;
      }
      continue;
    }
    const ctorBase =
      /^(.*)\s*(?:\?\.|\.)\s*constructor$/
        .exec(callee);
    if (ctorBase && functionValued(ctorBase[1])) {
      const invokeArgs = invokeArgsOf(rest);
      if (invokeArgs &&
          functionCodeProceeds(args, invokeArgs)) {
        return true;
      }
    }
  }
  return false;
}
// Does reading `member` off this base yield a
// proceeding value? A static member of a class
// expression, an instance member of a constructed
// class expression or a known local class, or a
// registered member access (A.m, a.m).
function classMemberReadProceeds(baseText, member,
    params, getInfo) {
  const base = stripOuterParens(String(baseText).trim()
    .replace(/\?\.\s*$/, ''));
  const parts = classParts(base);
  if (parts && !parts.rest) {
    const found = classMembers(parts.body).find(
      (entry) => entry.name === member && entry.isStatic);
    if (found) {
      return classMemberProceeds(found, params, getInfo);
    }
    // Inherited static: (class B extends A {}).m reads
    // A's static member.
    const extendsName = parts.extendsText &&
      /^[A-Za-z_$][\w$]*$/.test(parts.extendsText.trim())
      ? parts.extendsText.trim() : null;
    if (extendsName && getInfo) {
      const info = getInfo(extendsName + '.' + member,
        true);
      return Boolean(info && info.proceeds);
    }
    return false;
  }
  const constructed = /^new\s+([\s\S]+)$/.exec(base);
  if (constructed) {
    const inner = stripOuterParens(constructed[1].trim());
    const innerParts = classParts(inner);
    if (innerParts &&
        (!innerParts.rest ||
          /^\([\s\S]*\)$/.test(innerParts.rest))) {
      const found = classMembers(innerParts.body).find(
        (entry) => entry.name === member &&
          !entry.isStatic);
      if (found) {
        return classMemberProceeds(found, params, getInfo);
      }
      const extendsName = innerParts.extendsText &&
        /^[A-Za-z_$][\w$]*$/
          .test(innerParts.extendsText.trim())
        ? innerParts.extendsText.trim() : null;
      if (extendsName && getInfo) {
        const info = getInfo(
          extendsName + '.prototype.' + member, true);
        if (info && info.proceeds) return true;
        const classInfo = getInfo(extendsName, false);
        const held = classInfo &&
          classInfo.instanceProperties instanceof Map
          ? classInfo.instanceProperties.get(member) : null;
        return Boolean(held && held.proceeds);
      }
      return false;
    }
    const named =
      /^([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\([\s\S]*\)$/
        .exec(inner);
    if (named && getInfo) {
      const info = getInfo(
        named[1] + '.prototype.' + member, true);
      if (info && info.proceeds) return true;
      const classInfo = getInfo(named[1], false);
      const held = classInfo &&
        classInfo.instanceProperties instanceof Map
        ? classInfo.instanceProperties.get(member) : null;
      return Boolean(held && held.proceeds);
    }
    return false;
  }
  if (/^[A-Za-z_$][\w$]*$/.test(base) && getInfo) {
    const info = getInfo(base + '.' + member, true);
    return Boolean(info && info.proceeds);
  }
  return false;
}
// A class definition whose evaluated parts (extends,
// static blocks, static field initializers) are all
// inert checks nothing beside next(): class A {
// static { x = 1; } } next(); proceeds, while a
// static verify() still credits.
function classDefinitionInert(text, params, getInfo) {
  const parts = classParts(text);
  if (!parts || parts.rest) return false;
  if (parts.extendsText &&
      !effectFreeExpression(parts.extendsText, params,
        getInfo)) return false;
  return classMembers(parts.body).every((member) => {
    if (member.staticBlock !== undefined) {
      return branchStatements(
        '{' + member.staticBlock + '}').every((stmt) =>
        inertGateStatement(stmt, 'requireAuth', params,
          getInfo));
    }
    if (member.isStatic && member.valueText) {
      return effectFreeExpression(member.valueText,
          params, getInfo) ||
        inertGateStatement(member.valueText,
          'requireAuth', params, getInfo);
    }
    return true;
  });
}
function inertGateStatement(statement, name, params, getInfo) {
  return analysisGuard(() =>
    inertGateStatementInner(statement, name, params, getInfo));
}
function inertGateStatementInner(statement, name, params, getInfo) {
  assertChainBudget(statement);
  const text = statement.trim();
  if (!text) return true;
  // Labelled / bare-block / do-while spellings judge their
  // inner statements: out: { next(); }, { next(); },
  // do { next(); } while (false); all proceed.
  const labelled = /^[A-Za-z_$][\w$]*\s*:\s*([\s\S]+)$/
    .exec(text);
  if (labelled && !/^\?/.test(labelled[1].trim())) {
    return inertGateStatement(labelled[1], name, params,
      getInfo);
  }
  if (text.startsWith('{') &&
      matchingClose(text, 0, '{', '}') === text.length - 1) {
    return branchStatements(text).every((stmt) =>
      inertGateStatement(stmt, name, params, getInfo));
  }
  const doWhile = /^do\s*\{/.exec(text);
  if (doWhile) {
    const open = doWhile[0].length - 1;
    const close = matchingClose(text, open, '{', '}');
    if (/^\s*while\s*\([\s\S]*\)\s*;?$/
        .test(text.slice(close + 1))) {
      return branchStatements(text.slice(open, close + 1))
        .every((stmt) =>
          inertGateStatement(stmt, name, params, getInfo));
    }
  }
  const doBareInert =
    /^do\s+([\s\S]+?)\s*while\s*\([\s\S]*\)\s*;?$/
      .exec(text);
  if (doBareInert) {
    return inertGateStatement(doBareInert[1], name, params,
      getInfo);
  }
  // A bare declaration (let n; n = next; n();) checks
  // nothing by itself.
  if (/^(?:let|var)\s+[A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)*$/
      .test(text)) return true;
  if (/^break(?:\s+[A-Za-z_$][\w$]*)?$/.test(text) ||
      /^continue(?:\s+[A-Za-z_$][\w$]*)?$/.test(text)) {
    return true;
  }
  if (/^(?:console|logger|log)\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*\s*\(/
        .test(text) && text.endsWith(')')) return true;
  if (/^if\b/.test(text)) {
    return inertIfStatement(text, name, params, getInfo);
  }
  if (/^(?:switch|while|for|try)\b/.test(text) &&
      statementProceeds(text, name, params, getInfo)) {
    // A construct that itself proceeds (try { next(); }
    // catch {}, switch(1) { case 1: next(); },
    // while(true) { next(); break; }, true && next()
    // is handled below) does not block the handler.
    return true;
  }
  if (/^switch\b/.test(text)) {
    // switch (1) { default: next() } and any switch whose
    // every branch is inert proceeds either way.
    const open = text.indexOf('{');
    if (open === -1) return false;
    const close = matchingClose(text, open, '{', '}');
    const inner = text.slice(open + 1, close);
    const branches = inner.split(
      /\b(?:case\s+[^:]+|default)\s*:/).slice(1);
    if (!branches.length) return false;
    return branches.every((branch) =>
      branchStatements(branch.replace(/\bbreak\s*;?/g, ''))
        .every((stmt) =>
          inertGateStatement(stmt, name, params, getInfo)));
  }
  if (/^try\b/.test(text)) {
    if (inertTryStatement(text, name, params, getInfo)) return true;
    // try{...}catch{}next() arrives as one statement (the
    // semicolons sit inside braces): judge the try construct
    // and the trailing statement separately.
    const head = /^try\s*\{/.exec(text);
    if (!head) return false;
    let end = matchingClose(text, head[0].length - 1, '{', '}') + 1;
    let rest = text.slice(end).trimStart();
    const catchHead = /^catch\s*(?:\([^)]*\))?\s*\{/.exec(rest);
    if (catchHead) {
      end = text.length - rest.length +
        matchingClose(rest, catchHead[0].length - 1, '{', '}') + 1;
      rest = text.slice(end).trimStart();
    }
    const finallyHead = /^finally\s*\{/.exec(rest);
    if (finallyHead) {
      end = text.length - rest.length +
        matchingClose(rest, finallyHead[0].length - 1, '{', '}') + 1;
      rest = text.slice(end).trimStart();
    }
    return inertTryStatement(text.slice(0, end), name, params,
        getInfo) &&
      inertGateStatement(rest, name, params, getInfo);
  }
  const returned = /^return\b\s*([\s\S]*)$/.exec(text);
  const expr = stripOuterParens(
    (returned ? returned[1] : text).trim()
      .replace(/^await\s+/, ''));
  if (isNextCall(expr, params, getInfo)) return true;
  // A comma sequence containing a proceeding operand
  // (next(), verify() / verify(), next()) checks
  // nothing: every operand runs, every result but the
  // last is discarded.
  const inertComma = splitTopLevel(expr, ',');
  if (inertComma.length > 1 && !expr.startsWith('[') &&
      !expr.startsWith('{') &&
      inertComma.some((part) =>
        statementProceeds(part, name, params, getInfo))) {
    return true;
  }
  if (constantValue(expr)) return true;
  // A literal/template/regex/object/array expression
  // statement, a bare reference/member read, or a
  // function/class definition beside next() checks
  // nothing: "hello"; next();, `hi`; next();,
  // /re/; next();, ({}); next();, []; next(); and
  // x.y; next(); proceed exactly like 123; next();.
  // A declaration/assignment binding an effect-free
  // value (const u = req?.user; const { user: u } =
  // req; const F = Function;) likewise checks nothing
  // by itself; the use of the bound name decides.
  if (!returned && (effectFreeExpression(expr, params,
        getInfo) ||
      classDefinitionInert(expr, params, getInfo))) {
    return true;
  }
  if (!returned && text.length <= 8192) {
    const binding =
      /^(?:(?:const|let|var)\s+)?(?:[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*|\s*(?:\?\.)?\s*\[[^\]]*\])*|\{[^}]*\}|\[[^\]]*\])\s*(?:\+\+|--|[-+*/%&|^]=|\*\*=|<<=|>>>=|>>=|&&=|\|\|=|\?\?=|=(?![=>]))\s*([\s\S]+)$/
        .exec(text);
    if (binding &&
        (effectFreeExpression(binding[1], params,
           getInfo) ||
         classDefinitionInert(binding[1], params,
           getInfo))) {
      return true;
    }
    const declaration =
      /^(?:const|let|var)\s+([\s\S]+)$/.exec(text);
    if (declaration &&
        splitTopLevel(declaration[1], ',').every((part) => {
          const init = splitTopLevelOperator(part, ['=']);
          return !init ||
            effectFreeExpression(init[1], params, getInfo);
        })) return true;
  }
  // An awaited (or discarded) definitely-resolving
  // promise checks nothing beside a following next():
  // await Promise.resolve(); next(),
  // await Promise.all([]); next(),
  // await Promise.allSettled([verify(req)]); next(), and
  // await verify(req).catch(() => {}); next() (the catch
  // swallows the rejection) all fall through to next().
  // await verify(req); next() and await tick(); next()
  // stay real: an unknown awaited call may reject.
  if (promiseChainSettlement(expr) === 'resolves') {
    return true;
  }
  // Scheduling alone does not block the next statement:
  // setTimeout(() => {}, 0); next() and
  // requestAnimationFrame(() => {}); next() proceed
  // immediately (a proceeding callback is isNextCall
  // above).
  if (/^(?:(?:globalThis|window|global|self)\s*(?:\?\.|\.)\s*)?(?:queueMicrotask|setImmediate|setTimeout|setInterval|requestAnimationFrame|requestIdleCallback)\s*(?:\?\.)?\s*\(/
        .test(expr)) return true;
  // true && next() / false || next() proceed either way
  // (statementProceeds decides); false && next() /
  // true || next() never invoke next and check nothing.
  const inertLogical = splitTopLevelOperator(expr,
    ['??', '&&', '||']);
  if (inertLogical && inertLogical[2] === '??') {
    const nullish = knownNullish(inertLogical[0]);
    if (nullish === true) {
      return inertGateStatement(inertLogical[1], name,
        params, getInfo);
    }
    if (nullish === false) return true;
  } else if (inertLogical) {
    const truth = knownTruthiness(inertLogical[0], params,
      getInfo);
    if ((inertLogical[2] === '&&' && truth === true) ||
        (inertLogical[2] === '||' && truth === false)) {
      return inertGateStatement(inertLogical[1], name,
        params, getInfo);
    }
    if ((inertLogical[2] === '&&' && truth === false) ||
        (inertLogical[2] === '||' && truth === true)) {
      return true;
    }
  }
  // Ternary whose branches are both inert (req ? next() :
  // next()) proceeds either way. A declaration/assignment
  // head (const n = true ? next : verify) is judged by
  // the assignment handling below, not as a ternary
  // expression statement.
  const ternary = /^(?:(?:const|let|var)\s+)?[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*\s*=(?![=>])/
      .test(text) ? null : splitTernary(expr);
  if (ternary) {
    const truth = knownTruthiness(ternary[0], params, getInfo);
    const branchInert = (branch) =>
      inertGateStatement(
        (returned ? 'return ' : '') + branch, name, params, getInfo);
    if (truth === true) return branchInert(ternary[1]);
    if (truth === false) return branchInert(ternary[2]);
    return branchInert(ternary[1]) && branchInert(ternary[2]);
  }
  // Discarded call to a known no-op/predicate checks nothing:
  // verifyToken(req); next(); with verifyToken = () => true
  // (or a predicate returning the header) never rejects. A
  // returned predicate call is the check itself, not inert.
  // Discarded pure conversion: Boolean(req.user); next();
  // checks nothing (the Python bool(session) spelling too).
  if (!returned && /^Boolean\s*\(/.test(expr)) return true;
  // Constructing a known local class whose constructor
  // is absent or a plain no-op checks nothing beside
  // next(); a checking constructor stays real, and a
  // proceeding one is isNextCall above.
  const construction =
    /^new\s+([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\([\s\S]*\)$/
      .exec(expr);
  if (construction && getInfo) {
    const chain = construction[1].replace(/\s+/g, '')
      .replace(/\?\./g, '.');
    if (knownClassInfo(chain, getInfo)) {
      const ctor = constructorInfo(chain, getInfo);
      return !ctor || (ctor.noop && !ctor.proceeds);
    }
  }
  const callee = calleeInfo(expr, getInfo);
  // A helper invoking its parameter with a checking
  // default checks when called with no argument:
  // function f(cb = verify) { cb(); } f(); next();
  // is a checked mirror, not an inert call. A next
  // default proceeds instead (helperCallProceeds).
  if (callee && callee.invokesParam !== undefined &&
      callee.paramDefault) {
    const open = expr.indexOf('(');
    const args = open === -1 ? []
      : splitTopLevel(expr.slice(open + 1,
          matchingClose(expr, open, '(', ')')), ',')
        .map((arg) => arg.trim()).filter(Boolean);
    const arg = args[callee.invokesParam];
    if (!arg || arg === 'undefined') {
      const fallback = stripOuterParens(
        callee.paramDefault.trim());
      if (!selectedNextValue(fallback, params, getInfo) &&
          !constantValue(fallback)) {
        const parsedFn = parseGateFunction(fallback, 0,
          'requireAuth');
        if (parsedFn) {
          if (!classifyGateFunction('requireAuth',
              parsedFn, getInfo).noop) return false;
        } else if (/^[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)?$/
            .test(fallback)) {
          const info = getInfo(
            fallback.replace(/\s+/g, '')
              .replace(/\?\./g, '.'), true);
          if (!info || (info.kind !== 'noop' &&
              info.kind !== 'predicate' &&
              info.kind !== 'response')) return false;
        } else if (/\(/.test(fallback)) {
          return false;
        }
      }
    }
  }
  if (callee && (callee.kind === 'noop' ||
      (!returned && callee.kind === 'predicate'))) return true;
  // Discarded predicate respellings: !verifyToken(req);
  // verifyToken(req) === true; void verifyToken(req);
  // beside next() check nothing.
  if (!returned) {
    const stripped = stripOuterParens(expr
      .replace(/^(?:!+|void\s+|await\s+)/, ''));
    const innerCallee = calleeInfo(stripped, getInfo);
    if (innerCallee && innerCallee.kind !== 'real') return true;
    const compared = splitTopLevelOperator(stripped,
      ['===', '!==', '==', '!=']);
    if (compared) {
      const leftCallee = calleeInfo(
        stripOuterParens(compared[0].trim()
          .replace(/^!+/, '')), getInfo);
      if (leftCallee && leftCallee.kind !== 'real') return true;
    }
  }
  // Assignment/declaration of a non-call value (req.user =
  // {...}) beside next() sets context without checking; an
  // assigned known no-op/predicate result left unchecked
  // (const ok = verifyToken(req); next();) checks nothing.
  const assignment =
    /^(?:(?:const|let|var)\s+)?[A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*\s*=(?![=>])([\s\S]*)$/
      .exec(text);
  if (assignment) {
    const rhs = stripOuterParens(assignment[1].trim()
      .replace(/^await\s+/, ''));
    if (!/[()]|=>|\?/.test(rhs)) return true;
    const rhsCallee = calleeInfo(rhs, getInfo);
    if (rhsCallee && rhsCallee.kind !== 'real') return true;
    if (constantValue(rhs) ||
        isNextCall(rhs, params, getInfo) ||
        // n = next / n = next.bind(null) /
        // n = true ? next : verify / n = [next][0]:
        // binding next checks nothing; the call after
        // it proceeds.
        callbackProceedsNext(rhs, params, getInfo) ||
        selectedNextValue(rhs, params, getInfo) ||
        // Container/scheduler bindings check nothing:
        // const a = [next]; const m = new Map();
        // const s = new Set([next]); const t = setTimeout;
        // const o = Object.assign({}, { f: next });
        // const a = Object.values({ f: next });
        plainContainerBinding(rhs, params, getInfo) ||
        /^new\s+(?:Map|Set|WeakMap|WeakSet)\s*\([\s\S]*\)$/
          .test(rhs) ||
        /^(?:(?:globalThis|window|global|self)\s*(?:\?\.|\.)\s*)?(?:setTimeout|setInterval|setImmediate|queueMicrotask|requestAnimationFrame|requestIdleCallback)$/
          .test(rhs) ||
        promiseChainSettlement(rhs) === 'resolves') {
      return true;
    }
  }
  // Destructuring a non-call value checks nothing:
  // const { f: n } = { f: next }; n(); and
  // const [n] = [next]; n(); proceed at the call.
  const destructured =
    /^(?:const|let|var)\s*(?:\{[^}]*\}|\[[^\]]*\])\s*=\s*([\s\S]+)$/
      .exec(text);
  if (destructured) {
    const rhs = stripOuterParens(destructured[1].trim());
    if (!/[()]/.test(rhs) || rhs.startsWith('[') ||
        rhs.startsWith('{') ||
        plainContainerBinding(rhs, params, getInfo)) {
      return true;
    }
    const rhsCallee = calleeInfo(rhs, getInfo);
    if (rhsCallee && rhsCallee.kind !== 'real') return true;
  }
  // A bare value return from middleware-shaped params is
  // ignored by the framework and rejects nobody — unless the
  // function is predicate-shaped (single param or predicate
  // name), where return req.headers.authorization is the
  // check itself.
  if (returned && params.length >= 2 &&
      !BOOLEAN_GATE_NAME_SET.has(name) &&
      !PREDICATE_LIKE_NAME.test(name) &&
      !/[()?:]|&&|\|\||=>/.test(expr)) return true;
  return false;
}
function splitTernary(expr) {
  return splitMemo('?\0' + expr,
    () => splitTernaryInner(expr));
}
function splitTernaryInner(expr) {
  let depth = 0;
  let question = -1;
  for (let i = 0; i < expr.length; i += 1) {
    const char = expr[i];
    if ('([{'.includes(char)) depth += 1;
    else if (')]}'.includes(char)) depth -= 1;
    else if (depth === 0 && char === '?' &&
        expr[i + 1] !== '.' && expr[i + 1] !== '?') {
      question = i;
      break;
    }
  }
  if (question === -1) return null;
  depth = 0;
  let nested = 0;
  for (let i = question + 1; i < expr.length; i += 1) {
    const char = expr[i];
    if ('([{'.includes(char)) depth += 1;
    else if (')]}'.includes(char)) depth -= 1;
    else if (depth === 0 && char === '?' &&
        expr[i + 1] !== '.' && expr[i + 1] !== '?') nested += 1;
    else if (depth === 0 && char === ':') {
      if (nested === 0) {
        return [expr.slice(0, question),
          expr.slice(question + 1, i), expr.slice(i + 1)];
      }
      nested -= 1;
    }
  }
  return null;
}
function splitTopLevelOperator(expr, operators) {
  return splitMemo('o\0' + operators.join(',') + '\0' + expr,
    () => splitTopLevelOperatorInner(expr, operators));
}
function splitTopLevelOperatorInner(expr, operators) {
  let depth = 0;
  for (let i = 0; i < expr.length; i += 1) {
    const char = expr[i];
    if ('([{'.includes(char)) depth += 1;
    else if (')]}'.includes(char)) depth -= 1;
    else if (depth === 0) {
      for (const operator of operators) {
        if (expr.startsWith(operator, i)) {
          return [expr.slice(0, i),
            expr.slice(i + operator.length), operator];
        }
      }
    }
  }
  return null;
}
// A rejection response that does not exit: res.status(401)
// .send() / res.sendStatus(401) as a bare statement, or as
// the whole then-branch of an if with no else. It sends the
// 401 and execution falls through, so an unconditional
// next() after it still reaches the handler — the missing
// return is the bug. With a return/throw in the branch, or
// next() in an else, the gate really blocks. A response
// with no following next() also blocks (always-401), so
// this only counts beside an unconditional next().
function isResponseSend(text) {
  const trimmed = text.trim().replace(/^await\s+/, '');
  return /^(?:res|response|reply|ctx\s*(?:\?\.)?\s*\.\s*res)\b[\s\S]*?(?:\?\.)?\s*\.\s*(?:send|json|end|sendStatus|sendFile|redirect|render|writeHead|write)\s*\(/
    .test(trimmed) &&
    !/\b(?:return|throw)\b/.test(trimmed);
}
function isNextErrorCall(text, params) {
  const match = /^([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\(\s*(\S[\s\S]*)\)$/
    .exec(stripOuterParens(text.trim()));
  return Boolean(match && nextNames(params).has(match[1]) &&
    match[2].trim());
}
function parseIfStatement(text) {
  const head = /^if\s*\(/.exec(text);
  if (!head) return null;
  const open = head[0].length - 1;
  const close = matchingClose(text, open, '(', ')');
  if (close === -1) return null;
  const condition = text.slice(open + 1, close);
  let rest = text.slice(close + 1).trim();
  let thenText;
  if (rest.startsWith('{')) {
    const end = matchingClose(rest, 0, '{', '}');
    if (end === -1) return null;
    thenText = rest.slice(1, end);
    rest = rest.slice(end + 1).trim();
  } else {
    // Unbraced then-branch: up to a top-level else, if any.
    let depth = 0;
    let elseAt = -1;
    for (let i = 0; i < rest.length; i += 1) {
      if ('([{'.includes(rest[i])) depth += 1;
      else if (')]}'.includes(rest[i])) depth -= 1;
      else if (depth === 0 && rest.startsWith('else', i) &&
          !/[\w$]/.test(rest[i - 1] || '') &&
          !/[\w$]/.test(rest[i + 4] || '')) {
        elseAt = i;
        break;
      }
    }
    if (elseAt === -1) {
      thenText = rest;
      rest = '';
    } else {
      thenText = rest.slice(0, elseAt);
      rest = rest.slice(elseAt).trim();
    }
  }
  let elseText = null;
  if (/^else\b/.test(rest)) {
    elseText = rest.replace(/^else\s*/, '');
    rest = '';
  }
  if (rest) return null;
  return { condition, thenText, elseText };
}
function branchTextStatements(branchText) {
  const trimmed = branchText.trim();
  const inner = trimmed.startsWith('{') &&
      matchingClose(trimmed, 0, '{', '}') === trimmed.length - 1
    ? trimmed.slice(1, -1) : trimmed;
  return branchStatements('{' + inner + '}')
    .map((stmt) => stmt.trim()).filter(Boolean);
}
function branchEvery(branchText, name, params, getInfo, predicate) {
  const statements = branchTextStatements(branchText)
    .map((stmt) => stmt.trim()).filter(Boolean);
  return statements.every((stmt) =>
    predicate(stmt, name, params, getInfo));
}
function branchFallthrough(branchText, name, params, getInfo) {
  return branchEvery(branchText, name, params, getInfo,
    (stmt) => !/^(?:return|throw)\b/.test(stmt) &&
      (/^break(?:\s+[A-Za-z_$][\w$]*)?$/.test(stmt) ||
      /^continue(?:\s+[A-Za-z_$][\w$]*)?$/.test(stmt) ||
      inertGateStatement(stmt, name, params, getInfo) ||
      fallthroughStatement(stmt, name, params, getInfo)));
}
// A branch that may send a rejection and then fall through
// (no return/throw exit): if (!req.user) { send(); } else
// { return; } next(); reaches next() on the denied path,
// while if (!req.user) { send(); return; } next(); and
// if (!req.user) { return send(); } else { next(); } do not.
function branchDenyFallthrough(branchText, name, params,
    getInfo) {
  const statements = branchTextStatements(branchText);
  return statements.length > 0 &&
    branchFallthrough(branchText, name, params, getInfo) &&
    statements.some((stmt) =>
      fallthroughStatement(stmt, name, params, getInfo) &&
      !statementProceeds(stmt, name, params, getInfo));
}
function branchProceeds(branchText, name, params, getInfo) {
  return analysisGuard(() =>
    branchProceedsInner(branchText, name, params, getInfo));
}
function branchProceedsInner(branchText, name, params, getInfo) {
  const statements = branchTextStatements(branchText);
  return statements.length > 0 &&
    statements.every((stmt) =>
      inertGateStatement(stmt, name, params, getInfo) ||
      fallthroughStatement(stmt, name, params, getInfo)) &&
    statements.some((stmt) =>
      statementProceeds(stmt, name, params, getInfo));
}
// A statement that calls next() (no error) on every path:
// next() itself, a comma expression containing it beside a
// send ((res.status(401).send(), next())), a ternary or
// if/else whose every branch proceeds, a switch with a
// default whose every branch proceeds. The handler runs
// whatever the check said, so the gate is a no-op even with
// no trailing next().
function statementProceeds(statement, name, params, getInfo) {
  return analysisGuard(() =>
    statementProceedsInner(statement, name, params, getInfo));
}
function statementProceedsInner(statement, name, params, getInfo) {
  assertChainBudget(statement);
  const text = statement.trim().replace(/^return\b\s*/, '');
  if (!text) return false;
  if (/^class\b/.test(text) &&
      classStaticProceeds(text, params, getInfo)) {
    return true;
  }
  if (isNextCall(text, params, getInfo)) return true;
  // Helper call that proceeds: h() with h = () => next(),
  // o.h() with a proceeding member, h(next) with
  // h = (n) => n().
  if (helperCallProceeds(text, params, getInfo)) return true;
  // An assignment evaluates its right side now:
  // const x = req.user || next() calls next on the
  // denied path exactly like the bare expression. A
  // function-valued right side only binds it.
  const assignmentProceeds =
    /^(?:(?:const|let|var)\s+)?[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*\s*=(?![=>])\s*([\s\S]+)$/
      .exec(text);
  if (assignmentProceeds &&
      !parseGateFunction(
        stripOuterParens(assignmentProceeds[1].trim()), 0,
        'requireAuth') &&
      statementProceeds(assignmentProceeds[1], name, params,
        getInfo)) return true;
  // with ({ f: next }) f() reads f off the object:
  // members holding next alias it inside the body, a
  // member holding anything else does not.
  const withHead = /^with\s*\(/.exec(text);
  if (withHead) {
    const open = withHead[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close !== -1) {
      const members = objectPropertiesOfExpr(
        text.slice(open + 1, close), params, getInfo);
      const aliases = members
        ? [...members].filter(([, entry]) =>
            containerEntryProceeds(entry, params, getInfo))
            .map(([member]) => member)
        : [];
      const effective = [...(params || [])];
      while (effective.length < 2) effective.push('req');
      effective.push(...aliases);
      if (branchProceeds(text.slice(close + 1), name,
          effective, getInfo)) return true;
    }
  }
  // Construct-headed statements first: an unbraced comma
  // then-branch (if (!req.user) res.status(401).send(),
  // next(); else next();) belongs to the if, not to a
  // top-level comma expression.
  const labelledProceeds =
    /^[A-Za-z_$][\w$]*\s*:\s*([\s\S]+)$/.exec(text);
  if (labelledProceeds) {
    return statementProceeds(labelledProceeds[1], name, params,
      getInfo);
  }
  if (text.startsWith('{') &&
      matchingClose(text, 0, '{', '}') === text.length - 1) {
    return branchProceeds(text, name, params, getInfo);
  }
  const doProceeds = /^do\s*\{/.exec(text);
  if (doProceeds) {
    const open = doProceeds[0].length - 1;
    const close = matchingClose(text, open, '{', '}');
    return branchProceeds(text.slice(open, close + 1), name,
      params, getInfo);
  }
  // do next() while (false): the body runs once whatever
  // the condition says.
  const doBare = /^do\s+([\s\S]+?)\s*while\s*\([\s\S]*\)\s*;?$/
    .exec(text);
  if (doBare) {
    return statementProceeds(doBare[1], name, params,
      getInfo);
  }
  if (/^(?:if|switch)\b/.test(text)) {
    // Fall through to the if/switch handling below, skipping
    // the comma/ternary/logical splits that would misread
    // an unbraced branch.
  } else {
  const comma = splitTopLevel(stripOuterParens(text), ',');
  if (comma.length > 1 && !text.startsWith('[') &&
      !text.startsWith('{')) {
    // A comma sequence evaluates every operand and
    // discards all but the last value: next(), verify()
    // and verify(), next() both call next with its
    // result unchecked, exactly like the send-then-next
    // comma ((res.status(401).send(), next())). Only a
    // return/throw operand exits before it.
    // (verify(), next)() is the checked mirror of
    // verify(); next(): a checking operand before the
    // proceeding one guards it. (next(), verify()) and
    // (send(), next()) check nothing first.
    return comma.some((part, at) =>
        statementProceeds(part, name, params, getInfo) &&
        !commaPrefixChecks(comma.slice(0, at), params,
          getInfo)) &&
      comma.every((part) =>
        !/^\s*(?:return|throw)\b/.test(part));
  }
  const ternary = splitTernary(stripOuterParens(text));
  if (ternary) {
    // Denied-path truthiness: req.user ? verify() :
    // next() proceeds for the rejected request.
    const truth = deniedTruthiness(ternary[0], params, getInfo);
    const branch = (side) =>
      statementProceeds(side, name, params, getInfo);
    if (truth === true) return branch(ternary[1]);
    if (truth === false) return branch(ternary[2]);
    return branch(ternary[1]) && branch(ternary[2]);
  }
  const logical = splitTopLevelOperator(stripOuterParens(text),
    ['??', '&&', '||']);
  if (logical && logical[2] === '??') {
    // null ?? next() / undefined ?? next() invoke next;
    // 0 ?? next() / '' ?? next() never do (nullish, not
    // falsy, selects the right side).
    const nullish = knownNullish(logical[0]);
    if (nullish === true) {
      return statementProceeds(logical[1], name, params,
        getInfo);
    }
    if (nullish === false) {
      return statementProceeds(logical[0], name, params,
        getInfo);
    }
    return statementProceeds(logical[0], name, params,
      getInfo);
  }
  if (logical && logical[2] === '&&' &&
      isResponseSend(logical[0])) {
    // res.status(401).send() && next(): the send returns the
    // response object (truthy), so next() still runs.
    return statementProceeds(logical[1], name, params, getInfo);
  }
  if (logical) {
    // true && next() / false || next() / 1 && next() /
    // !false && next() invoke next unconditionally; the
    // mirror forms (false && next(), true || next())
    // never invoke it, and a checked condition
    // (req.user && next()) is a real gate. A proceeding
    // left side (next() && ...) already ran.
    // Denied-path truthiness: req.user || next() and
    // !req.user && next() proceed for the rejected
    // request; req.user && next() never does.
    const truth = deniedTruthiness(logical[0], params, getInfo);
    if (logical[2] === '&&' && truth === true) {
      return statementProceeds(logical[1], name, params,
        getInfo);
    }
    if (logical[2] === '||' && truth === false) {
      return statementProceeds(logical[1], name, params,
        getInfo);
    }
    if (statementProceeds(logical[0], name, params, getInfo)) {
      return true;
    }
  }
  }
  const parsedIf = parseIfStatement(text);
  if (parsedIf) {
    // Denied-path truthiness: if (user) verify(); else
    // next() proceeds for the rejected request, while
    // if (user) next() (no else) never does there.
    const truth = deniedTruthiness(parsedIf.condition, params,
      getInfo);
    const thenProceeds = branchProceeds(parsedIf.thenText,
      name, params, getInfo);
    if (truth === true) return thenProceeds;
    if (parsedIf.elseText === null) return false;
    const elseProceeds = /^if\b/.test(parsedIf.elseText)
      ? statementProceeds(parsedIf.elseText, name, params,
          getInfo)
      : branchProceeds(parsedIf.elseText, name, params, getInfo);
    if (truth === false) return elseProceeds;
    return thenProceeds && elseProceeds;
  }
  if (/^switch\b/.test(text)) {
    const head = /^switch\s*\(/.exec(text);
    const parenOpen = head ? head[0].length - 1 : -1;
    const parenClose = parenOpen === -1 ? -1
      : matchingClose(text, parenOpen, '(', ')');
    const open = parenClose === -1 ? -1
      : text.indexOf('{', parenClose);
    if (open === -1) return false;
    const close = matchingClose(text, open, '{', '}');
    const inner = text.slice(open + 1, close);
    const labels = [...inner.matchAll(
      /\b(?:case\s+([^:]+)|default)\s*:/g)];
    if (!labels.length) return false;
    const branches = labels.map((label, at) => ({
      label: label[1] === undefined ? null : label[1].trim(),
      body: inner.slice(label.index + label[0].length,
        at + 1 < labels.length
          ? labels[at + 1].index : inner.length),
    }));
    const branchRuns = (branch) =>
      branchProceeds(branch.body.replace(/\bbreak\b;?/g, ' '),
        name, params, getInfo);
    // A constant discriminant selects its matching case
    // (switch(1) { case 1: next(); break; default: break; },
    // switch(true) { case true: next(); },
    // switch('x') { case 'x': next(); }): that branch,
    // plus any empty-label fallthrough into it, is the
    // only path. A non-matching constant with a default
    // runs the default; with no default it runs nothing.
    const discriminant = constantValue(
      text.slice(parenOpen + 1, parenClose));
    if (discriminant) {
      let at = branches.findIndex((branch) => {
        if (branch.label === null) return false;
        const labelValue = constantValue(branch.label);
        return labelValue &&
          labelValue.value === discriminant.value;
      });
      if (at === -1) {
        at = branches.findIndex(
          (branch) => branch.label === null);
      }
      if (at === -1) return false;
      // Empty branches fall through into the next one.
      while (at < branches.length &&
          !branches[at].body.replace(/\bbreak\b;?/g, '')
            .trim()) {
        at += 1;
      }
      if (at >= branches.length) return false;
      if (branchRuns(branches[at])) return true;
      // A branch with no break falls into the next
      // branch, carrying execution with it.
      if (!/\b(?:break|return|throw|continue)\b/
            .test(branches[at].body) &&
          at + 1 < branches.length) {
        return branchRuns(branches[at + 1]);
      }
      return false;
    }
    if (!branches.some((branch) => branch.label === null)) {
      return false;
    }
    return branches.every(branchRuns);
  }
  if (/^try\b/.test(text)) {
    // try { next(); } catch {} / try { next(); } finally {}
    // invoke next on the try path itself; a catch/finally
    // cannot un-call it. A proceeding finally
    // (try { check(); } finally { next(); }) runs on
    // every path too. try { verify(req); } catch { next(); }
    // only proceeds when the check throws, so it stays
    // a real gate.
    const head = /^try\s*\{/.exec(text);
    if (!head) return false;
    const tryOpen = head[0].length - 1;
    const tryClose = matchingClose(text, tryOpen, '{', '}');
    if (tryClose === -1) return false;
    const tryBody = text.slice(tryOpen + 1, tryClose);
    let rest = text.slice(tryClose + 1).trim();
    let catchBody = null;
    let finallyBody = null;
    const catchHead = /^catch\s*(?:\([^)]*\))?\s*\{/
      .exec(rest);
    if (catchHead) {
      const catchOpen = catchHead[0].length - 1;
      const catchClose = matchingClose(rest, catchOpen,
        '{', '}');
      if (catchClose === -1) return false;
      catchBody = rest.slice(catchOpen + 1, catchClose);
      rest = rest.slice(catchClose + 1).trim();
    }
    const finallyHead = /^finally\s*\{/.exec(rest);
    if (finallyHead) {
      const finallyOpen = finallyHead[0].length - 1;
      const finallyClose = matchingClose(rest, finallyOpen,
        '{', '}');
      if (finallyClose === -1) return false;
      finallyBody = rest.slice(finallyOpen + 1, finallyClose);
      rest = rest.slice(finallyClose + 1).trim();
    }
    if (rest) return false;
    if (branchProceeds(tryBody, name, params, getInfo) ||
        (finallyBody !== null &&
          branchProceeds(finallyBody, name, params,
            getInfo))) return true;
    // try { throw 0; } catch { next(); } always lands in
    // the catch: a proceeding catch proceeds. A catch
    // after a check that may not throw
    // (try { verify(req); } catch { next(); }) stays a
    // real gate.
    return catchBody !== null &&
      branchProceeds(catchBody, name, params, getInfo) &&
      branchTextStatements(tryBody).length > 0 &&
      branchTextStatements(tryBody).every((stmt) =>
        inertGateStatement(stmt, name, params, getInfo) ||
        /^throw\b/.test(stmt)) &&
      branchTextStatements(tryBody).some((stmt) =>
        /^throw\b/.test(stmt));
  }
  if (/^(?:while|for)\b/.test(text)) {
    // while(true) { next(); break; } / while(1) next(); /
    // for(;;) { next(); break; } / for(const x of [1])
    // next(); / for(const f of [next]) f(); run their
    // body at least once unconditionally. A checked
    // condition (while(req.user) ...) or an empty
    // iterable (for(const x of []) ...) may never run
    // it and stays a real gate.
    const head = /^(while|for)\s*\(/.exec(text);
    if (!head) return false;
    const parenOpen = head[0].length - 1;
    const parenClose = matchingClose(text, parenOpen,
      '(', ')');
    if (parenClose === -1) return false;
    const header = text.slice(parenOpen + 1, parenClose);
    const body = text.slice(parenClose + 1).trim();
    if (!body) return false;
    let effective = params;
    let runs = false;
    if (head[1] === 'while') {
      runs = knownTruthiness(header, params, getInfo) === true;
    } else {
      const ofMatch =
        /^(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s+(of|in)\s+([\s\S]+)$/
          .exec(header.trim());
      if (ofMatch) {
        const iterable = stripOuterParens(ofMatch[3].trim());
        if (iterable.startsWith('[') &&
            matchingClose(iterable, 0, '[', ']') ===
              iterable.length - 1) {
          const elements = splitTopLevel(
            iterable.slice(1, -1), ',')
            .map((element) => element.trim()).filter(Boolean);
          runs = elements.length > 0;
          if (runs && elements.every((element) =>
              nextNames(params).has(
                stripOuterParens(element)))) {
            effective = [...(params || [])];
            while (effective.length < 2) effective.push('req');
            effective.push(ofMatch[1]);
          }
        } else if (ofMatch[2] === 'in' &&
            iterable.startsWith('{') &&
            matchingClose(iterable, 0, '{', '}') ===
              iterable.length - 1) {
          // for (const k in { a: 1 }) next(); iterates the
          // object's keys; {} iterates nothing.
          runs = Boolean(iterable.slice(1, -1).trim());
        } else if (/^new\s+(?:Set|Map)\s*\(\s*\[/.test(
              iterable) ||
            /^Object\s*\.\s*(?:keys|values|entries)\s*\(\s*\{[^}]/.test(
              iterable) ||
            /^(['"`]) +\1$/.test(iterable)) {
          runs = true;
          // for (const f of new Set([next])) f() binds f
          // to next; for (const f of Object.values(
          // { f: next })) f() likewise. A set/values of
          // anything else binds that instead.
          const elements = arrayElementsOfExpr(iterable,
            params, getInfo);
          if (elements && elements.length &&
              elements.every((entry) =>
                containerEntryProceeds(entry, params,
                  getInfo))) {
            effective = [...(params || [])];
            while (effective.length < 2) effective.push('req');
            effective.push(ofMatch[1]);
          }
        }
      } else {
        const parts = splitTopLevel(header, ';');
        if (parts.length === 3) {
          // A loop initializer binds like a declaration:
          // for (let cb = next;;) { cb(); break; }
          // invokes next in the body.
          const initAliases = collectNextAliases(
            [parts[0]], params);
          if (initAliases.length) {
            effective = [...(params || [])];
            while (effective.length < 2) {
              effective.push('req');
            }
            effective.push(...initAliases);
          }
          runs = !parts[1].trim() ||
            knownTruthiness(parts[1], params, getInfo) === true;
          if (!runs) {
            // for (let i = 0; i < 1; i++) next(); runs its
            // body: a numeric initializer compared against
            // a numeric bound decides the first iteration.
            const init =
              /^(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*(-?\d+(?:\.\d+)?)$/
                .exec(parts[0].trim());
            const cond = init &&
              /^([A-Za-z_$][\w$]*|-?\d+(?:\.\d+)?)\s*(<=|>=|<|>|===|!==|==|!=)\s*([A-Za-z_$][\w$]*|-?\d+(?:\.\d+)?)$/
                .exec(parts[1].trim());
            if (init && cond) {
              const value = (side) => side === init[1]
                ? Number(init[2])
                : /^-?\d/.test(side) ? Number(side) : null;
              const left = value(cond[1]);
              const right = value(cond[3]);
              if (left !== null && right !== null &&
                  (cond[1] === init[1] ||
                    cond[3] === init[1])) {
                runs = {
                  '<': left < right, '<=': left <= right,
                  '>': left > right, '>=': left >= right,
                  '===': left === right,
                  '==': left === right,
                  '!==': left !== right,
                  '!=': left !== right,
                }[cond[2]];
              }
            }
          }
        }
      }
    }
    return runs && branchProceeds(body, name, effective,
      getInfo);
  }
  return false;
}
// A statement that may reject (send a 401, call next(err),
// call a response-only deny()) but does not exit: execution
// falls through to whatever follows, so an unconditional
// next() after it still reaches the handler. Spellings:
// else-if chains, !req.user ? send : null, !req.user &&
// send, req.user || send, switch branches that send and
// break, writeHead(401) beside end(), a nested/top-level
// deny() whose body only sends, and next(err) without a
// return. A return/throw in any branch exits and is not
// fallthrough (return next(err) and throw stay real), and
// with no following next() a fallthrough send still blocks
// (req.user ? next() : send stays real), so this only
// counts beside an unconditional next() or a proceeds
// statement.
function fallthroughStatement(statement, name, params, getInfo) {
  return analysisGuard(() =>
    fallthroughStatementInner(statement, name, params, getInfo));
}
function fallthroughStatementInner(statement, name, params, getInfo) {
  assertChainBudget(statement);
  const text = statement.trim();
  if (!text || /^(?:return|throw)\b/.test(text)) return false;
  if (isResponseSend(text) || isNextErrorCall(text, params)) {
    return true;
  }
  const callee = calleeInfo(text, getInfo);
  if (callee && callee.kind === 'response') return true;
  if (statementProceeds(text, name, params, getInfo)) return true;
  // Labelled, bare-block and do-while fallthrough:
  // out: { res.status(401).send(); break out; } next();,
  // do { res.status(401).send(); } while (false); next();
  // send and then fall through to whatever follows.
  const labelledFall =
    /^[A-Za-z_$][\w$]*\s*:\s*([\s\S]+)$/.exec(text);
  if (labelledFall) {
    return fallthroughStatement(labelledFall[1], name, params,
      getInfo);
  }
  if (text.startsWith('{') &&
      matchingClose(text, 0, '{', '}') === text.length - 1) {
    return branchFallthrough(text, name, params, getInfo);
  }
  const doFall = /^do\s*\{/.exec(text);
  if (doFall) {
    const open = doFall[0].length - 1;
    const close = matchingClose(text, open, '{', '}');
    return branchFallthrough(text.slice(open, close + 1),
      name, params, getInfo);
  }
  const comma = splitTopLevel(stripOuterParens(text), ',');
  if (comma.length > 1 && !text.startsWith('[') &&
      !text.startsWith('{')) {
    return comma.every((part) =>
      inertGateStatement(part, name, params, getInfo) ||
      fallthroughStatement(part, name, params, getInfo)) &&
      comma.some((part) =>
        fallthroughStatement(part, name, params, getInfo));
  }
  const ternary = splitTernary(stripOuterParens(text));
  if (ternary) {
    // A proceeding branch under an effect-free
    // non-auth predicate is a may-proceed, not a
    // fallthrough send: ("x" in y) ? next() : send()
    // may reach the handler on the denied path.
    if ((statementProceeds(ternary[1], name, params,
          getInfo) ||
        statementProceeds(ternary[2], name, params,
          getInfo)) &&
        effectFreeNonAuthPredicate(ternary[0], params,
          getInfo)) return false;
    const truth = knownTruthiness(ternary[0], params, getInfo);
    const sideOk = (side) =>
      inertGateStatement(side, name, params, getInfo) ||
      fallthroughStatement(side, name, params, getInfo);
    const sideFall = (side) =>
      fallthroughStatement(side, name, params, getInfo);
    if (truth === true) return sideFall(ternary[1]);
    if (truth === false) return sideFall(ternary[2]);
    return sideOk(ternary[1]) && sideOk(ternary[2]) &&
      (sideFall(ternary[1]) || sideFall(ternary[2]));
  }
  const logical = splitTopLevelOperator(stripOuterParens(text),
    ['&&', '||']);
  if (logical) {
    if (statementProceeds(logical[1], name, params,
          getInfo) &&
        effectFreeNonAuthPredicate(logical[0], params,
          getInfo)) return false;
    const sideOk = (side) =>
      !/^(?:return|throw)\b/.test(side.trim()) &&
      (inertGateStatement(side, name, params, getInfo) ||
       fallthroughStatement(side, name, params, getInfo) ||
       // A bare condition (req.user, !req.user, check(req))
       // decides whether the other side runs; it does not
       // exit by itself.
       !/\b(?:return|throw)\b/.test(side));
    return sideOk(logical[0]) && sideOk(logical[1]) &&
      (fallthroughStatement(logical[0], name, params, getInfo) ||
       fallthroughStatement(logical[1], name, params, getInfo));
  }
  const parsedIf = parseIfStatement(text);
  if (parsedIf) {
    if (branchDenyFallthrough(parsedIf.thenText, name, params,
        getInfo)) return true;
    if (parsedIf.elseText === null) return false;
    if (/^if\b/.test(parsedIf.elseText)) {
      return fallthroughStatement(parsedIf.elseText, name,
        params, getInfo);
    }
    return branchDenyFallthrough(parsedIf.elseText, name,
      params, getInfo);
  }
  if (/^switch\b/.test(text)) {
    const open = text.indexOf('{');
    if (open === -1) return false;
    const close = matchingClose(text, open, '{', '}');
    const inner = text.slice(open + 1, close);
    const branches = inner.split(
      /\b(?:case\s+[^:]+|default)\s*:/).slice(1);
    return branches.length > 0 && branches.every((branch) =>
      branchFallthrough(branch, name, params, getInfo));
  }
  if (/^(?:while|for)\b/.test(text)) {
    const open = text.indexOf('{');
    if (open === -1) return false;
    const close = matchingClose(text, open, '{', '}');
    return branchFallthrough(text.slice(open + 1, close),
      name, params, getInfo);
  }
  if (/^try\b/.test(text)) {
    // try { abort-like } catch { send/pass } falls through
    // when the catch does not exit; try/finally propagates,
    // so it falls through only when the try body does.
    const head = /^try\s*\{/.exec(text);
    if (!head) return false;
    const tryOpen = head[0].length - 1;
    const tryClose = matchingClose(text, tryOpen, '{', '}');
    const tryBody = text.slice(tryOpen + 1, tryClose);
    let rest = text.slice(tryClose + 1).trim();
    let catchBody = null;
    let finallyBody = null;
    const catchHead = /^catch\s*(?:\([^)]*\))?\s*\{/.exec(rest);
    if (catchHead) {
      const catchOpen = catchHead[0].length - 1;
      const catchClose = matchingClose(rest, catchOpen, '{', '}');
      catchBody = rest.slice(catchOpen + 1, catchClose);
      rest = rest.slice(catchClose + 1).trim();
    }
    const finallyHead = /^finally\s*\{/.exec(rest);
    if (finallyHead) {
      const finallyOpen = finallyHead[0].length - 1;
      const finallyClose = matchingClose(rest, finallyOpen,
        '{', '}');
      finallyBody = rest.slice(finallyOpen + 1, finallyClose);
      rest = rest.slice(finallyClose + 1).trim();
    }
    if (rest) return false;
    const finallyOk = finallyBody === null ||
      branchFallthrough(finallyBody, name, params, getInfo);
    if (!finallyOk) return false;
    if (catchBody !== null) {
      return !/\breturn\b/.test(tryBody) &&
        branchFallthrough(catchBody, name, params, getInfo);
    }
    return branchFallthrough(tryBody, name, params, getInfo);
  }
  return false;
}
// A statement/branch that both rejects and proceeds on the
// same path: if (!req.user) { send(); next(); },
// !req.user && (send(), next()), a switch case that sends
// and falls through into default: next(), a labelled block
// that sends, breaks out, and then calls next(). The
// denied request reaches the handler even with no trailing
// next() and no else branch. A send in one branch and
// next() in the other (else / ternary) is a real gate and
// does not count; a return/throw between them exits.
function branchDenyProceeds(branchText, name, params, getInfo) {
  return analysisGuard(() =>
    branchDenyProceedsInner(branchText, name, params, getInfo));
}
function branchDenyProceedsInner(branchText, name, params, getInfo) {
  const statements = branchTextStatements(branchText);
  let sawDeny = false;
  let sawProceed = false;
  for (const stmt of statements) {
    if (statementDenyProceeds(stmt, name, params, getInfo)) {
      return true;
    }
    if (/^(?:return|throw)\b/.test(stmt)) {
      // return next() proceeds; return send() exits. Either
      // way nothing after it in this branch runs.
      if (sawDeny &&
          statementProceeds(stmt, name, params, getInfo)) {
        return true;
      }
      sawDeny = false;
      sawProceed = false;
      continue;
    }
    if (statementProceeds(stmt, name, params, getInfo) ||
        isNextCall(stmt.replace(/^return\b\s*/, ''), params)) {
      if (sawDeny) return true;
      sawProceed = true;
      continue;
    }
    if (fallthroughStatement(stmt, name, params, getInfo)) {
      if (sawProceed) return true;
      sawDeny = true;
      continue;
    }
    if (!inertGateStatement(stmt, name, params, getInfo)) {
      sawDeny = false;
      sawProceed = false;
    }
  }
  return false;
}
function statementDenyProceeds(statement, name, params, getInfo) {
  return analysisGuard(() =>
    statementDenyProceedsInner(statement, name, params, getInfo));
}
function statementDenyProceedsInner(statement, name, params, getInfo) {
  const text = statement.trim().replace(/^return\b\s*/, '');
  if (!text) return false;
  const labelled =
    /^[A-Za-z_$][\w$]*\s*:\s*([\s\S]+)$/.exec(text);
  if (labelled) {
    return statementDenyProceeds(labelled[1], name, params,
      getInfo);
  }
  if (text.startsWith('{') &&
      matchingClose(text, 0, '{', '}') === text.length - 1) {
    return branchDenyProceeds(text, name, params, getInfo);
  }
  const doHead = /^do\s*\{/.exec(text);
  if (doHead) {
    const open = doHead[0].length - 1;
    const close = matchingClose(text, open, '{', '}');
    return branchDenyProceeds(text.slice(open, close + 1),
      name, params, getInfo);
  }
  const parsedIf = parseIfStatement(text);
  if (parsedIf) {
    if (branchDenyProceeds(parsedIf.thenText, name, params,
        getInfo)) return true;
    if (parsedIf.elseText === null) return false;
    return /^if\b/.test(parsedIf.elseText)
      ? statementDenyProceeds(parsedIf.elseText, name, params,
          getInfo)
      : branchDenyProceeds(parsedIf.elseText, name, params,
          getInfo);
  }
  if (/^switch\b/.test(text)) {
    const open = text.indexOf('{');
    if (open === -1) return false;
    const close = matchingClose(text, open, '{', '}');
    const inner = text.slice(open + 1, close);
    const branches = inner.split(
      /\b(?:case\s+[^:]+|default)\s*:/).slice(1);
    let chainDeny = false;
    for (const branch of branches) {
      if (branchDenyProceeds(branch, name, params, getInfo)) {
        return true;
      }
      const statements = branchTextStatements(branch);
      const proceeds = statements.some((stmt) =>
        statementProceeds(stmt, name, params, getInfo));
      if (chainDeny && proceeds) return true;
      const exits = statements.some((stmt) =>
        /^(?:break|return|throw|continue)\b/.test(stmt));
      const denies = statements.some((stmt) =>
        fallthroughStatement(stmt, name, params, getInfo) &&
        !statementProceeds(stmt, name, params, getInfo));
      // A case with no break/return falls into the next
      // branch, carrying its rejection with it.
      chainDeny = exits ? false : chainDeny || denies;
    }
    return false;
  }
  if (/^try\b/.test(text)) {
    const head = /^try\s*\{/.exec(text);
    if (!head) return false;
    const tryOpen = head[0].length - 1;
    const tryClose = matchingClose(text, tryOpen, '{', '}');
    const tryBody = text.slice(tryOpen + 1, tryClose);
    let rest = text.slice(tryClose + 1).trim();
    let catchBody = null;
    let finallyBody = null;
    const catchHead = /^catch\s*(?:\([^)]*\))?\s*\{/.exec(rest);
    if (catchHead) {
      const catchOpen = catchHead[0].length - 1;
      const catchClose = matchingClose(rest, catchOpen, '{', '}');
      catchBody = rest.slice(catchOpen + 1, catchClose);
      rest = rest.slice(catchClose + 1).trim();
    }
    const finallyHead = /^finally\s*\{/.exec(rest);
    if (finallyHead) {
      const finallyOpen = finallyHead[0].length - 1;
      const finallyClose = matchingClose(rest,
        finallyOpen, '{', '}');
      finallyBody = rest.slice(finallyOpen + 1, finallyClose);
    }
    if (branchDenyProceeds(tryBody, name, params, getInfo) ||
        (catchBody !== null &&
          branchDenyProceeds(catchBody, name, params,
            getInfo)) ||
        (finallyBody !== null &&
          branchDenyProceeds(finallyBody, name, params,
            getInfo))) return true;
    // try { send(); } finally { next(); } proceeds after
    // the rejection whatever the try did.
    return finallyBody !== null &&
      branchDenyFallthrough(tryBody, name, params, getInfo) &&
      branchProceeds(finallyBody, name, params, getInfo);
  }
  const comma = splitTopLevel(stripOuterParens(text), ',');
  if (comma.length > 1 && !text.startsWith('[') &&
      !text.startsWith('{')) {
    const denies = comma.some((part) =>
      fallthroughStatement(part, name, params, getInfo) &&
      !statementProceeds(part, name, params, getInfo));
    const proceeds = comma.some((part) =>
      statementProceeds(part, name, params, getInfo));
    if (denies && proceeds) return true;
    return comma.some((part) =>
      statementDenyProceeds(part, name, params, getInfo));
  }
  const ternary = splitTernary(stripOuterParens(text));
  if (ternary) {
    return statementDenyProceeds(ternary[1], name, params,
        getInfo) ||
      statementDenyProceeds(ternary[2], name, params,
        getInfo);
  }
  const logical = splitTopLevelOperator(stripOuterParens(text),
    ['&&', '||']);
  if (logical) {
    if (statementDenyProceeds(logical[0], name, params,
          getInfo) ||
        statementDenyProceeds(logical[1], name, params,
          getInfo)) return true;
    // send() && next(): the send returns the response
    // (truthy), so next() still runs.
    return fallthroughStatement(logical[0], name, params,
        getInfo) &&
      statementProceeds(logical[1], name, params, getInfo);
  }
  return false;
}

// Member definition registration, however spelled:
// o.f = next, o.f ??= next / ||= next / &&= next (the
// logical spellings assign exactly when the current
// value allows it, so an unknown or allowing current
// value may bind next), Object.assign(o, { f: next }),
// Object.defineProperty(A.prototype, "m",
// { value: () => next() }), Reflect.set(A.prototype,
// "m", () => next()), and the defineProperties kin.
// The member then proceeds like ({ f: next }).f();
// assigning anything else over it un-aliases it when
// the assignment definitely replaces the value.
function memberOwnerMaps(chain, locals, getInfo) {
  const maps = [];
  const prototypeAt = chain.lastIndexOf('.prototype');
  if (prototypeAt > 0 &&
      prototypeAt + '.prototype'.length === chain.length) {
    const classInfo = locals.get(chain.slice(0, prototypeAt)) ||
      (getInfo && getInfo(chain.slice(0, prototypeAt), false));
    if (classInfo &&
        classInfo.instanceProperties instanceof Map) {
      maps.push(classInfo.instanceProperties);
    }
  } else {
    const ownerInfo = locals.get(chain) ||
      (getInfo && getInfo(chain, false));
    if (ownerInfo && ownerInfo.properties instanceof Map) {
      maps.push(ownerInfo.properties);
    }
    if (ownerInfo &&
        ownerInfo.instanceProperties instanceof Map &&
        !chain.includes('.')) {
      // A static member assignment A.m = next.
      maps.push(ownerInfo.properties instanceof Map
        ? ownerInfo.properties : new Map());
    }
  }
  return maps;
}
function setMemberProceeds(chain, member, locals, getInfo) {
  const info = noopInfo(undefined, true);
  locals.set(chain + '.' + member, info);
  for (const map of memberOwnerMaps(chain, locals, getInfo)) {
    map.set(member, info);
  }
}
function clearMemberProceeds(chain, member, locals, getInfo) {
  locals.delete(chain + '.' + member);
  for (const map of memberOwnerMaps(chain, locals, getInfo)) {
    map.delete(member);
  }
}
function knownValueState(info, valueText, params, getInfo) {
  if (info) {
    if (info.constant !== undefined) {
      return { truthy: Boolean(info.constant),
        nullish: info.constant === null ||
          info.constant === undefined };
    }
    if (info.stringValue !== undefined) {
      return { truthy: Boolean(info.stringValue),
        nullish: false };
    }
    if (info.proceeds || info.kind === 'noop' ||
        info.kind === 'predicate' ||
        info.kind === 'response' ||
        info.kind === 'functionCtor' ||
        info.kind === 'evalFn' || info.kind === 'vmRun' ||
        info.scheduler) {
      return { truthy: true, nullish: false };
    }
  }
  if (valueText) {
    const constant = constantValue(valueText);
    if (constant) {
      return { truthy: Boolean(constant.value),
        nullish: constant.value === null ||
          constant.value === undefined };
    }
    const truth = knownTruthiness(valueText, params, getInfo);
    const nullish = knownNullish(valueText);
    if (truth !== null || nullish !== null) {
      return { truthy: truth, nullish };
    }
  }
  return null;
}
function registerMemberAccess(chain, member, entry, op,
    locals, params, getInfo) {
  const key = chain + '.' + member;
  const existing = locals.get(key) ||
    (getInfo && getInfo(key, true));
  let existingValue = null;
  const members = objectPropertiesOfExpr(chain, params,
    getInfo);
  if (members && members.has(member)) {
    existingValue = members.get(member).valueText;
  }
  const state = knownValueState(existing, existingValue,
    params, getInfo);
  const mayAssign = op === '=' || !state ||
    (op === '??=' && state.nullish !== false) ||
    (op === '||=' && state.truthy !== true) ||
    (op === '&&=' && state.truthy !== false);
  const definitelyAssigns = op === '=' || (state &&
    ((op === '??=' && state.nullish === true) ||
      (op === '||=' && state.truthy === false) ||
      (op === '&&=' && state.truthy === true)));
  const proceeds = Boolean(entry) &&
    (entry.proceeds ||
      (entry.parsed &&
        functionBodyProceeds(entry.parsed, params, getInfo)) ||
      (entry.valueText &&
        (nextNames(params).has(
            stripOuterParens(entry.valueText.trim())) ||
          callbackProceedsNext(entry.valueText, params,
            getInfo) ||
          maySelectedNextValue(entry.valueText, params,
            getInfo))));
  if (proceeds && mayAssign) {
    setMemberProceeds(chain, member, locals, getInfo);
    return true;
  }
  if (definitelyAssigns) {
    clearMemberProceeds(chain, member, locals, getInfo);
  }
  return false;
}
function normalizeMemberChain(text) {
  const chain = stripOuterParens(String(text || '').trim())
    .replace(/\s+/g, '').replace(/\?\./g, '.')
    .replace(/\[(?:['"`])([A-Za-z_$][\w$]*)(?:['"`])\]/g,
      '.$1');
  return /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/
      .test(chain) ? chain : null;
}
function registerMemberDefinitionStatement(text, locals,
    params, getInfo) {
  const statement = String(text).trim();
  const plainEntry = (entry) => !entry ||
    entry.proceeds || entry.parsed ||
    (entry.valueText &&
      (effectFreeExpression(entry.valueText, params,
          getInfo) ||
        plainContainerBinding(entry.valueText, params,
          getInfo) ||
        selectedNextValue(entry.valueText, params,
          getInfo) ||
        callbackProceedsNext(entry.valueText, params,
          getInfo)));
  const memberAssign =
    /^([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*?)\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\s*\[\s*(['"`])([A-Za-z_$][\w$]*)\3\s*\])\s*(\?\?=|\|\|=|&&=|=(?![=>]))\s*([\s\S]+)$/
      .exec(statement);
  if (memberAssign) {
    const chain = normalizeMemberChain(memberAssign[1]);
    if (!chain) return null;
    const entry = { valueText: memberAssign[6] };
    registerMemberAccess(chain,
      memberAssign[2] || memberAssign[4], entry,
      memberAssign[5], locals, params, getInfo);
    return plainEntry(entry) ? 'definition' : 'registered';
  }
  const callHead =
    /^(Object\s*(?:\?\.|\.)\s*(assign|defineProperty|defineProperties)|Reflect\s*(?:\?\.|\.)\s*(set|defineProperty))\s*(?:\?\.)?\s*\(/
      .exec(statement);
  if (!callHead) return null;
  const open = callHead[0].length - 1;
  const close = matchingClose(statement, open, '(', ')');
  if (close !== statement.length - 1) return null;
  const args = splitTopLevel(
    statement.slice(open + 1, close), ',')
    .map((arg) => arg.trim()).filter(Boolean);
  const chain = normalizeMemberChain(args[0] || '');
  if (!chain) return null;
  const method = callHead[2] || callHead[3];
  const descriptorEntry = (descriptorText) => {
    const members = objectPropertiesOfExpr(descriptorText,
      params, getInfo);
    if (!members) return null;
    if (members.has('value')) return members.get('value');
    if (members.has('get')) {
      const getter = members.get('get');
      if (getter.parsed) {
        const returned =
          /^\s*return\b\s*([\s\S]*?);?\s*$/
            .exec(getter.parsed.body);
        if (returned &&
            (selectedNextValue(returned[1], params,
                getInfo) ||
              callbackProceedsNext(returned[1], params,
                getInfo))) {
          return { proceeds: true };
        }
        return { parsed: getter.parsed };
      }
      if (getter.valueText) {
        const parsed = parseGateFunction(
          stripOuterParens(getter.valueText.trim()), 0,
          'get');
        if (parsed) {
          const returned = parsed.expression
            ? parsed.body
            : (/^\s*return\b\s*([\s\S]*?);?\s*$/
                .exec(parsed.body) || [])[1];
          if (returned &&
              (selectedNextValue(returned, params,
                  getInfo) ||
                callbackProceedsNext(returned, params,
                  getInfo))) {
            return { proceeds: true };
          }
          return { parsed };
        }
      }
    }
    return { valueText: 'undefined' };
  };
  let definition = true;
  if (method === 'assign') {
    for (const source of args.slice(1)) {
      const members = objectPropertiesOfExpr(source, params,
        getInfo);
      if (!members) { definition = false; continue; }
      for (const [member, entry] of members) {
        registerMemberAccess(chain, member, entry, '=',
          locals, params, getInfo);
        if (!plainEntry(entry)) definition = false;
      }
    }
    return definition ? 'definition' : 'registered';
  }
  if (method === 'defineProperties') {
    const members = objectPropertiesOfExpr(args[1] || '',
      params, getInfo);
    if (!members) return 'registered';
    for (const [member, descriptor] of members) {
      const entry = descriptor.valueText
        ? descriptorEntry(descriptor.valueText) : null;
      if (entry) {
        registerMemberAccess(chain, member, entry, '=',
          locals, params, getInfo);
        if (!plainEntry(entry)) definition = false;
      }
    }
    return definition ? 'definition' : 'registered';
  }
  const key = args[1]
    ? resolveKeyToken(args[1], getInfo) : null;
  if (!key || key.startsWith('id:')) return 'registered';
  if (method === 'set') {
    const entry = { valueText: args[2] || '' };
    registerMemberAccess(chain, key, entry, '=', locals,
      params, getInfo);
    return plainEntry(entry) ? 'definition' : 'registered';
  }
  const entry = descriptorEntry(args[2] || '');
  if (!entry) return 'registered';
  registerMemberAccess(chain, key, entry, '=', locals,
    params, getInfo);
  return plainEntry(entry) ? 'definition' : 'registered';
}
// The constructor info of a known local class, or null:
// new A() runs it now, so a proceeding constructor
// proceeds at construction and a checking one gates.
function constructorInfo(chain, getInfo) {
  if (!getInfo || !chain) return null;
  const direct = getInfo(chain + '.prototype.constructor',
    true);
  if (direct) return direct;
  const classInfo = getInfo(chain, false);
  if (classInfo &&
      classInfo.instanceProperties instanceof Map) {
    return classInfo.instanceProperties.get('constructor') ||
      null;
  }
  return null;
}
function knownClassInfo(chain, getInfo) {
  if (!getInfo || !chain) return null;
  const classInfo = getInfo(chain, false);
  return classInfo &&
      classInfo.instanceProperties instanceof Map
    ? classInfo : null;
}

function gateBodyStatements(body) {
  const statements = splitTopLevel(
    body.replace(/;\s*else\b/g, ' else'), ';');
  // if (!req.user) { res.status(401).send(); } next(); has
  // no semicolon between the construct and next(): split a
  // statement at the brace that closes an if/try/switch/
  // loop construct when another statement follows it.
  const splitConstruct = (statement) => {
    const text = statement.trim();
    if (!/^(?:if|try|switch|for|while|do)\b/.test(text) &&
        !/^(?:async\s+)?function\b/.test(text) &&
        !/^class\b/.test(text) &&
        !text.startsWith('{') &&
        !/^[A-Za-z_$][\w$]*\s*:/.test(text)) {
      return [statement];
    }
    let depth = 0;
    let parenDepth = 0;
    let seenBrace = false;
    for (let i = 0; i < text.length; i += 1) {
      if (text[i] === '(') parenDepth += 1;
      else if (text[i] === ')') parenDepth -= 1;
      else if (text[i] === '{' && parenDepth === 0) {
        depth += 1; seenBrace = true;
      } else if (text[i] === '}' && parenDepth === 0) {
        depth -= 1;
        if (seenBrace && depth === 0) {
          const rest = text.slice(i + 1).trim();
          // A while tail continues only a do statement:
          // if (!req.user) { send(); } while (true) {
          // next(); break; } is two statements, and
          // merging them hid the unconditional next().
          if (!rest || /^[&|?.:,\])]/.test(rest) ||
              /^(?:else|catch|finally)\b/
                .test(rest) ||
              (/^while\b/.test(rest) &&
                /^do\b/.test(text))) continue;
          return [text.slice(0, i + 1),
            ...splitConstruct(rest)];
        }
      }
    }
    return [statement];
  };
  const split = statements.flatMap(splitConstruct);
  // do next(); while (false); splits at the semicolon
  // into a do fragment and a while tail: rejoin them so
  // the do body is judged as running once.
  const merged = [];
  for (let i = 0; i < split.length; i += 1) {
    if (/^do\b/.test(split[i].trim()) &&
        !/\bwhile\s*\(/.test(split[i]) &&
        i + 1 < split.length &&
        /^while\s*\(/.test(split[i + 1].trim())) {
      merged.push(split[i].trim() + ' ' + split[i + 1].trim());
      i += 1;
    } else merged.push(split[i]);
  }
  return merged;
}
function gateBodyIsNoop(name, params, body, getInfo) {
  return analysisGuard(() =>
    gateBodyIsNoopInner(name, params, body, getInfo));
}
function gateBodyIsNoopInner(name, params, body, getInfo) {
  const statements = gateBodyStatements(body);
  // Local next aliases: const n = next; n();
  // const n = true ? next : verify; n();
  // const { f: n } = { f: next }; n(); and the
  // assignment spelling let n; n = next; n();
  // (collectNextAliases; a later assignment of anything
  // else un-aliases).
  const aliases = collectNextAliases(statements, params);
  const nextSet = nextNames(params);
  for (const alias of aliases) nextSet.add(alias);
  const effective = aliases.length
    ? [...params, ...Array(Math.max(0, 2 - params.length))
        .fill('req'), ...aliases]
    : params;
  // Local helper definitions (const deny = () => {
  // res.status(401).send(); }; if (!req.user) deny(); next();)
  // resolve through a local scope: the definition itself
  // checks nothing, and a response-only deny() call is a
  // fallthrough send, not an exit.
  const locals = new Map();
  const containers = newContainers();
  const localGetInfo = (key, forFunctionBody) =>
    locals.get(key) || getInfo(key, forFunctionBody);
  const localDefinitions = new Set();
  for (const statement of statements) {
    const text = statement.trim();
    const declaration =
      /^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([\s\S]*)$/
        .exec(text);
    const functionDeclaration =
      /^(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/.exec(text);
    if (declaration && !effective.includes(declaration[1])) {
      const info = evaluateGateValue(declaration[1],
        declaration[2], localGetInfo);
      locals.set(declaration[1], info);
      if (selectedNextValue(declaration[2], effective,
          localGetInfo)) {
        locals.set(declaration[1],
          noopInfo(undefined, true));
      }
      // Local object holding next: const o = { n: next };
      // o.n(); proceeds exactly like ({ n: next }).n().
      const rhsObject = stripOuterParens(declaration[2].trim());
      if (rhsObject.startsWith('{')) {
        for (const property of
            objectLiteralProperties(rhsObject) || []) {
          const proceeds = property.parsed
            ? functionBodyProceeds(property.parsed, effective,
                localGetInfo)
            : Boolean(property.valueText) &&
              (nextSet.has(stripOuterParens(
                  property.valueText.trim())) ||
                isNextCall(
                  stripOuterParens(property.valueText.trim()) +
                    '()', effective, localGetInfo));
          if (proceeds) {
            locals.set(declaration[1] + '.' + property.name,
              noopInfo(undefined, true));
          }
        }
      }
      if (info.kind === 'response' || info.noop ||
          info.kind === 'predicate' ||
          info.kind === 'constant' || info.authPresence ||
          // Binding a required module checks nothing by
          // itself (const vm = require("vm"); the use
          // of the bound name decides, exactly like a
          // Function/eval alias binding).
          /^(?:require|import)\s*(?:\?\.)?\s*\(/
            .test(declaration[2].trim()) ||
          selectedNextValue(declaration[2], effective,
            localGetInfo) ||
          parseGateFunction(declaration[2].trim(), 0,
            declaration[1])) {
        localDefinitions.add(statement);
      }
      registerContainerLocal(declaration[1], declaration[2],
        locals, effective, localGetInfo, containers);
      if (registerLocalBinding(declaration[1],
          declaration[2], locals, effective,
          localGetInfo) === 'definition') {
        localDefinitions.add(statement);
      }
    } else if (functionDeclaration) {
      const parsed = parseGateFunction(text, 0,
        functionDeclaration[1]);
      if (parsed) {
        locals.set(functionDeclaration[1],
          classifyGateFunction(functionDeclaration[1], parsed,
            localGetInfo));
        localDefinitions.add(statement);
      }
    } else if ((() => {
        const kind = registerDestructuredLocals(text,
          locals, effective, localGetInfo) ||
          registerClassDeclaration(text, locals,
            effective, localGetInfo) ||
          registerLocalAssignment(text, locals,
            effective, localGetInfo);
        if (kind === 'definition') {
          localDefinitions.add(statement);
        }
        return kind;
      })()) {
      // Registered above; a definition statement is
      // skipped, a checking one is judged below.
    } else if (registerContainerStatement(text, locals,
        effective, localGetInfo, containers)) {
      localDefinitions.add(statement);
    } else {
      const kind = registerMemberDefinitionStatement(text,
        locals, effective, localGetInfo);
      if (kind === 'definition') {
        localDefinitions.add(statement);
      }
    }
  }
  // An unconditional next() reached through only inert or
  // fallthrough statements proceeds to the handler; a check
  // after it (next(); if (!req.user) return 401;) gates
  // nothing. A fallthrough 401 in any spelling (else-if,
  // ternary, &&/||, switch, deny(), writeHead+end,
  // next(err) without return) proceeds too, and a statement
  // that itself proceeds on every path ((send, next()),
  // if/else both next()) is a no-op with no trailing next().
  let sawFallthroughResponse = false;
  for (const statement of statements) {
    if (localDefinitions.has(statement)) continue;
    const text = statement.trim()
      .replace(/^return\b\s*/, '');
    if (isNextCall(text, effective, localGetInfo)) return true;
    if (statementProceeds(statement, name, effective,
        localGetInfo)) return true;
    if (statementDenyProceeds(statement, name, effective,
        localGetInfo)) return true;
    if (inertGateStatement(statement, name, effective,
        localGetInfo)) continue;
    if (fallthroughStatement(statement, name, effective,
        localGetInfo)) {
      sawFallthroughResponse = true;
      continue;
    }
    // A statement that may call next on the denied
    // path (an undecided selection invoked in place)
    // cannot prove the gate blocks.
    if (statementMayProceed(statement, name, effective,
        localGetInfo)) return true;
    return false;
  }
  // A response send with no unconditional next() after it
  // blocks the request; it is not a no-op gate.
  return !sawFallthroughResponse;
}
// Parse a function/arrow at `start` in masked text. Returns
// {params, body, expression} or null when the value there is
// not a function literal (import, identifier, call, ...).
function parseGateFunction(text, start, name) {
  let rest = text.slice(start);
  const asyncPrefix =
    /^\s*async(?=\s*(?:\(|function\b|[A-Za-z_$][\w$]*\s*=>))\s*/
      .exec(rest);
  if (asyncPrefix) rest = rest.slice(asyncPrefix[0].length);
  const fn = /^\s*function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\(/.exec(rest);
  let params;
  let defaults = [];
  let afterParams;
  if (fn) {
    const open = fn[0].length - 1;
    const close = matchingClose(rest, open, '(', ')');
    ({ params, defaults } =
      gateParams(rest.slice(open + 1, close)));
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
      ({ params, defaults } =
        gateParams(rest.slice(open + 1, close)));
      afterParams = tail.slice(arrow[0].length);
    } else {
      const single = /^\s*([A-Za-z_$][\w$]*)\s*=>/.exec(rest);
      if (!single) return null;
      params = [single[1]];
      defaults = [null];
      afterParams = rest.slice(single[0].length);
    }
  }
  const bodyText = afterParams.replace(/^\s*(?::[^=;{]{0,80})?(?=\{)/, '');
  const trimmed = bodyText.trimStart();
  if (trimmed.startsWith('{')) {
    const open = bodyText.length - trimmed.length;
    const close = matchingClose(bodyText, open, '{', '}');
    return { params, defaults,
      body: bodyText.slice(open + 1, close),
      expression: false };
  }
  if (fn) return null; // function declaration without a body
  const end = expressionEnd(bodyText, 0);
  return { params, defaults,
    body: bodyText.slice(0, end), expression: true };
}
function factoryAuthShaped(name, parsed) {
  return /auth|login|session|token|guard/i.test(name) ||
    /\breq\s*\.\s*(?:user|session|headers)\b|authorization|\b40[13]\b|unauthorized|forbidden/i
      .test(parsed.body);
}
// Classify a function literal bound to `name`: no-op (never
// rejects), predicate (returns the check, never rejects), or
// real (may reject/throw, or unknown). A factory returning a
// middleware carries factoryNoop/factoryReal (+factoryAuth
// when the returned middleware is auth-shaped, so an anonymous
// makeAuth() registration still classifies authenticated).
// Dependency-tracked memo for gate-value evaluation:
// the same gate body / binding value is judged again
// for every registration after it (binding analysis of
// each prefix), which made repeated units quadratic
// and a whole-repo scan time out. An entry is reused
// only when every getInfo lookup it made still answers
// with an identical info signature, so verdicts do not
// change; results are cloned out because callers may
// mutate container infos (push/add on elements).
const gateEvalCache = new Map();
function infoSignature(info, depth, seen) {
  if (!info) return 'null';
  if (depth > 3) return 'deep';
  if (seen.has(info)) return 'cycle';
  seen.add(info);
  const parts = [info.noop ? 1 : 0, info.kind || '',
    typeof info.constant,
    info.constant === undefined ? '' : String(info.constant),
    info.factoryNoop ? 1 : 0, info.factoryAuth ? 1 : 0,
    info.factoryReal ? 1 : 0, info.proceeds ? 1 : 0,
    info.scheduler ? 1 : 0,
    info.invokesParam === undefined ? '' : info.invokesParam,
    info.paramDefault || '', info.vmMethod || '',
    info.stringValue || '', info.getterKind || '',
    info.budgetExceeded ? 1 : 0, info.authPresence || '',
    info.getterKey || ''];
  if (Array.isArray(info.elements)) {
    parts.push('[' + info.elements.map((entry) =>
      infoSignature(entry, depth + 1, seen)).join(',') + ']');
  }
  for (const field of ['properties', 'entries']) {
    if (info[field] instanceof Map) {
      parts.push(field + '{' + [...info[field]].map(
        ([key, entry]) => key + '=' +
          infoSignature(entry, depth + 1, seen)).join(',') +
        '}');
    }
  }
  if (info.yielded) {
    parts.push('y:' + infoSignature(info.yielded,
      depth + 1, seen));
  }
  if (Array.isArray(info.fallbacks)) {
    parts.push('f:' + info.fallbacks.join(','));
  }
  seen.delete(info);
  return parts.join('|');
}
function cloneInfo(info, seen) {
  if (!info || typeof info !== 'object') return info;
  const memo = seen || new Map();
  if (memo.has(info)) return memo.get(info);
  const copy = { ...info };
  memo.set(info, copy);
  if (Array.isArray(info.elements)) {
    copy.elements = info.elements.map((entry) =>
      cloneInfo(entry, memo));
  }
  for (const field of ['properties', 'entries']) {
    if (info[field] instanceof Map) {
      copy[field] = new Map([...info[field]].map(
        ([key, entry]) => [key, cloneInfo(entry, memo)]));
    }
  }
  if (info.yielded) copy.yielded = cloneInfo(info.yielded, memo);
  if (Array.isArray(info.fallbacks)) {
    copy.fallbacks = info.fallbacks.slice();
  }
  return copy;
}
function cachedGateEval(key, getInfo, compute) {
  const getter = getInfo || (() => null);
  if (key.length > 16384) return compute(getter);
  const entries = gateEvalCache.get(key);
  if (entries) {
    for (const entry of entries) {
      let matches = true;
      for (const [depKey, signature] of entry.deps) {
        const at = depKey.lastIndexOf('\0');
        const info = getter(depKey.slice(0, at),
          depKey.slice(at + 1) === '1');
        if (infoSignature(info, 0, new Set()) !== signature) {
          matches = false;
          break;
        }
      }
      if (matches) {
        if (entry.budget) {
          analysisBudgetExceeded = true;
          throw new AnalysisBudgetError();
        }
        return cloneInfo(entry.result);
      }
    }
  }
  const deps = new Map();
  const recording = (name, forFunctionBody) => {
    const info = getter(name, forFunctionBody);
    const depKey = name + '\0' + (forFunctionBody ? '1' : '0');
    if (!deps.has(depKey)) {
      deps.set(depKey, infoSignature(info, 0, new Set()));
    }
    return info;
  };
  let result;
  try {
    result = compute(recording);
  } catch (error) {
    if (isAnalysisBudgetError(error) &&
        deps.size <= 64) {
      if (gateEvalCache.size >= 5000) gateEvalCache.clear();
      const list = gateEvalCache.get(key) || [];
      list.push({ deps, budget: true });
      gateEvalCache.set(key, list.slice(-4));
    }
    throw error;
  }
  const signatureSize = [...deps.values()]
    .reduce((sum, value) => sum + value.length, 0);
  if (deps.size <= 64 && signatureSize <= 8192) {
    if (gateEvalCache.size >= 5000) gateEvalCache.clear();
    const list = gateEvalCache.get(key) || [];
    list.push({ deps, result: cloneInfo(result) });
    gateEvalCache.set(key, list.slice(-4));
  }
  return result;
}
function classifyGateFunction(name, parsed, getInfo) {
  if (!parsed) return REAL_INFO;
  try {
    return cachedGateEval(
    'c\0' + name + '\0' + (parsed.params || []).join(',') +
      '\0' + (parsed.defaults || []).join(',') +
      '\0' + (parsed.expression ? 'e' : 'b') + '\0' +
      parsed.body,
    getInfo,
    (getter) => classifyGateFunctionInner(name, parsed,
      getter));
  } catch (error) {
    if (!isAnalysisBudgetError(error)) throw error;
    return { noop: true, kind: 'noop',
      budgetExceeded: true };
  }
}
function classifyGateFunctionInner(name, parsed, getInfo) {
  if (!parsed) return REAL_INFO;
  const factoryFrom = (innerParsed, getter) => {
    const inner = classifyGateFunction(name, innerParsed,
      getter || getInfo);
    return {
      noop: inner.noop,
      kind: inner.noop ? 'noop' : 'real',
      constant: inner.constant,
      factoryNoop: inner.noop,
      factoryConstant: inner.constant,
      factoryPredicate: inner.kind === 'predicate',
      factoryReal: !inner.noop && inner.kind !== 'predicate',
      factoryAuth: !inner.noop && inner.kind !== 'predicate' &&
        factoryAuthShaped(name, innerParsed),
    };
  };
  const yieldMatch = !parsed.expression &&
    gateBodyStatements(parsed.body)
      .map((stmt) => /^yield\*?\s+([\s\S]+)$/
        .exec(stmt.trim()))
      .find(Boolean);
  // yield next() evaluates the call before suspending:
  // it proceeds like the bare call, not a generator
  // yielding a value. Only a non-proceeding yield is
  // the generator spelling.
  if (yieldMatch &&
      !isNextCall(yieldMatch[1].trim(), parsed.params,
        getInfo) &&
      !statementProceeds(yieldMatch[1].trim(), name,
        parsed.params, getInfo)) {
    return { noop: false, kind: 'generator',
      yielded: evaluateGateValue(name,
        yieldMatch[1].trim(), getInfo) };
  }
  // Helper that invokes its parameter: h = (n) => n(),
  // function h(cb) { cb(); }. Calling it with next
  // (h(next)) proceeds; calling it with anything else is
  // judged at the call site (helperCallProceeds). A check
  // or conditional before the invocation means it does
  // not unconditionally invoke, so it stays real/predicate.
  if (parsed.params.length >= 1 && parsed.params.length <= 2) {
    const paramCall = (chunk) => {
      const call = /^([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\(\s*\)$/
        .exec(stripOuterParens(chunk.trim()
          .replace(/^return\b\s*/, '')
          .replace(/^(?:await|void)\s+/, '')));
      return call && parsed.params.includes(call[1])
        ? parsed.params.indexOf(call[1]) : undefined;
    };
    let invokesParam;
    if (parsed.expression) {
      invokesParam = paramCall(parsed.body);
    } else {
      for (const statement of gateBodyStatements(parsed.body)) {
        const text = statement.trim();
        if (!text) continue;
        const found = paramCall(text);
        if (found !== undefined) { invokesParam = found; break; }
        if (/^(?:const|let|var|async\s+function|function)\b/
              .test(text) ||
            inertGateStatement(statement, name, parsed.params,
              getInfo) ||
            fallthroughStatement(statement, name,
              parsed.params, getInfo)) continue;
        break;
      }
    }
    if (invokesParam !== undefined) {
      return { noop: true, kind: 'noop', invokesParam,
        paramDefault: parsed.defaults
          ? parsed.defaults[invokesParam] || null : null };
    }
  }
  if (parsed.expression) {
    const expr = stripOuterParens(parsed.body.trim());
    const nested = parseGateFunction(expr, 0, name);
    if (nested) return factoryFrom(nested);
    if (/^\{\s*\}$/.test(expr)) return noopInfo(undefined);
    if (isResponseSend(expr)) return RESPONSE_INFO;
    const constant = constantValue(expr);
    if (constant) return noopInfo(constant.value);
    if (isNextCall(expr, parsed.params, getInfo) ||
        statementProceeds(expr, name, parsed.params, getInfo)) {
      return noopInfo(undefined, true);
    }
    const alias = /^([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)$/
      .exec(expr);
    if (alias && parsed.params.includes(alias[1])) {
      // Identity decorator: (f) => f checks nothing.
      return noopInfo(undefined);
    }
    if (alias) {
      // Factory returning a bound value: () => noop launders,
      // () => realAuth stays a gate.
      const target = getInfo(alias[1].replace(/\s+/g, ''), true);
      if (target && target.noop) {
        return { noop: true, kind: 'noop', factoryNoop: true,
          factoryReal: false };
      }
      if (target && target.kind === 'predicate') {
        return { noop: false, kind: 'predicate' };
      }
      return REAL_INFO;
    }
    const callee = calleeInfo(expr, getInfo);
    if (callee && callee.kind === 'noop') {
      return noopInfo(callee.constant, callee.proceeds);
    }
    if (callee && callee.kind === 'predicate') {
      return { noop: false, kind: 'predicate' };
    }
    // Factory returning a selection: () => DEV ? noop :
    // realAuth, () => null ?? noop, () => (0, noop).
    if (splitTernary(expr) ||
        splitTopLevelOperator(expr, ['??', '||', '&&']) ||
        splitTopLevel(expr, ',').length > 1) {
      const selected = evaluateGateValue(name, expr, getInfo);
      if (selected.noop) {
        return { noop: true, kind: 'noop', factoryNoop: true,
          factoryReal: false,
          factoryConstant: selected.constant };
      }
      if (selected.kind === 'predicate') {
        return { noop: false, kind: 'predicate' };
      }
    }
    if (inertGateStatement('return ' + expr, name,
        parsed.params, getInfo)) return noopInfo(undefined);
    // Returning a check-shaped value (member, comparison,
    // logical, unknown call) with no rejection machinery is a
    // predicate: it gates only where its result is checked.
    // A middleware-shaped body (res/next params) returning an
    // unknown call may reject through it: real, not predicate.
    if (parsed.params.length <= 1 ||
        PREDICATE_LIKE_NAME.test(name) ||
        BOOLEAN_GATE_NAME_SET.has(name)) {
      return { noop: false, kind: 'predicate' };
    }
    return REAL_INFO;
  }
  const statements = gateBodyStatements(parsed.body)
    .map((statement) => statement.trim()).filter(Boolean);
  const returns = statements
    .filter((statement) => /^return\b/.test(statement));
  const others = statements
    .filter((statement) => !/^return\b/.test(statement));
  // Response-only helper: every statement sends/inert, at
  // least one sends, and nothing references next (in any
  // spelling: next(), Reflect.apply(next, ...),
  // [next].forEach(...)) or throws. deny(res) {
  // res.status(401).send(); } and the return-send spelling
  // classify response, so a caller that falls through to
  // next() after deny() is a no-op; a body that itself
  // proceeds to the handler is a no-op gate, not a deny.
  const referencesNext = [...nextNames(parsed.params)]
    .some((nextName) =>
      new RegExp('\\b' + nextName + '\\b').test(parsed.body));
  const sendsResponse =
    /\b(?:res|response|reply)\b[\s\S]*?\.\s*(?:send|json|end|sendStatus|sendFile|redirect|render|writeHead|write)\s*\(/
      .test(parsed.body) ||
    statements.some((statement) => {
      const callee = calleeInfo(
        statement.replace(/^return\b\s*/, ''), getInfo);
      return callee && callee.kind === 'response';
    });
  // A proceeding statement (h() with h = () => next()
  // defined elsewhere, Promise.all([]).then(next)) is a
  // no-op gate, not a response-only helper, even when the
  // body never spells next literally.
  const proceeds = statements.some((statement) =>
    statementProceeds(statement, name, parsed.params,
      getInfo));
  if (!referencesNext && !proceeds && sendsResponse &&
      !/\bthrow\b/.test(parsed.body) &&
      statements.length > 0 &&
      statements.every((statement) =>
        isResponseSend(statement.replace(/^return\b\s*/, '')) ||
        inertGateStatement(statement, name, parsed.params,
          getInfo) ||
        fallthroughStatement(statement, name, parsed.params,
          getInfo))) {
    return RESPONSE_INFO;
  }
  // Local bindings before the return (var mw = (req,res,
  // next) => next(); return mw;) resolve through a local
  // scope layered over the file bindings.
  const locals = new Map();
  const localGetInfo = (key, forFunctionBody) =>
    locals.get(key) || getInfo(key, forFunctionBody);
  let localsOk = true;
  for (const statement of others) {
    const declaration =
      /^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([\s\S]*)$/
        .exec(statement);
    const assignmentLocal =
      /^([A-Za-z_$][\w$]*)\s*=(?![=>])\s*([\s\S]*)$/
        .exec(statement);
    const localFunction =
      /^(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/
        .exec(statement);
    if (localFunction) {
      const innerParsed = parseGateFunction(statement, 0,
        localFunction[1]);
      if (innerParsed) {
        locals.set(localFunction[1],
          classifyGateFunction(localFunction[1], innerParsed,
            localGetInfo));
        continue;
      }
    }
    const localMutate =
      /^([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\.\s*(set|add|setdefault)\s*\(([\s\S]*)\)$/
        .exec(statement.trim());
    if (localMutate && locals.has(localMutate[1])) {
      const target = locals.get(localMutate[1]);
      const args = splitTopLevel(localMutate[3], ',');
      if (localMutate[2] === 'add' &&
          Array.isArray(target.elements) && args[0]) {
        target.elements.push(evaluateGateValue(
          localMutate[1], args[0], localGetInfo));
      } else if (args.length >= 2) {
        const key = resolveKeyToken(args[0], localGetInfo);
        if (key && target.entries instanceof Map &&
            (localMutate[2] !== 'setdefault' ||
              !target.entries.has(key))) {
          target.entries.set(key, evaluateGateValue(
            localMutate[1], args[1], localGetInfo));
        } else if (key &&
            target.properties instanceof Map &&
            (localMutate[2] !== 'setdefault' ||
              !target.properties.has(key))) {
          target.properties.set(key, evaluateGateValue(
            key, args[1], localGetInfo));
        }
      }
      continue;
    }
    const local = declaration || assignmentLocal;
    if (local && !parsed.params.includes(local[1])) {
      // const g = f; return g; is the identity decorator
      // through a local alias of the parameter.
      locals.set(local[1],
        parsed.params.includes(local[2].trim())
          ? noopInfo(undefined)
          : evaluateGateValue(local[1], local[2], localGetInfo));
    } else if (!inertGateStatement(statement, name,
        parsed.params, localGetInfo)) {
      localsOk = false;
    }
  }
  if (returns.length === 1 && localsOk) {
    const expr = stripOuterParens(
      returns[0].replace(/^return\b\s*/, '').trim());
    const nested = parseGateFunction(expr, 0, name);
    if (nested) return factoryFrom(nested, localGetInfo);
    const constant = constantValue(expr);
    if (constant) return noopInfo(constant.value);
    if (isNextCall(expr, parsed.params, localGetInfo) ||
        statementProceeds(expr, name, parsed.params,
          localGetInfo)) {
      return noopInfo(undefined, true);
    }
    const alias = /^([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)$/
      .exec(expr);
    if (alias && parsed.params.includes(alias[1])) {
      // Identity decorator: function login_required(f) {
      // return f; } checks nothing.
      return noopInfo(undefined);
    }
    if (alias) {
      const target = localGetInfo(alias[1].replace(/\s+/g, ''), true);
      if (target && target.noop) {
        return { noop: true, kind: 'noop', factoryNoop: true,
          factoryReal: false };
      }
      if (target && target.kind === 'predicate') {
        return { noop: false, kind: 'predicate' };
      }
      // Returning an unknown bound middleware is a factory
      // whose product cannot be proven either way.
      return REAL_INFO;
    }
    const callee = calleeInfo(expr, localGetInfo);
    if (callee && callee.kind === 'noop') {
      return noopInfo(callee.constant, callee.proceeds);
    }
    if (callee && callee.kind === 'predicate') {
      return { noop: false, kind: 'predicate' };
    }
    if (splitTernary(expr) ||
        splitTopLevelOperator(expr, ['??', '||', '&&']) ||
        splitTopLevel(expr, ',').length > 1 ||
        /\[\s*\d+\s*\]$/.test(expr)) {
      const selected = evaluateGateValue(name, expr,
        localGetInfo);
      if (selected.noop) {
        return { noop: true, kind: 'noop', factoryNoop: true,
          factoryReal: false,
          factoryConstant: selected.constant };
      }
      if (selected.kind === 'predicate') {
        return { noop: false, kind: 'predicate' };
      }
    }
    const produced = evaluateGateValue(name, expr, localGetInfo);
    if (produced.noop) {
      return { noop: true, kind: 'noop', factoryNoop: true,
        factoryReal: false };
    }
    if (parsed.params.length <= 1 ||
        PREDICATE_LIKE_NAME.test(name) ||
        BOOLEAN_GATE_NAME_SET.has(name)) {
      return { noop: false, kind: 'predicate' };
    }
    if (inertGateStatement(returns[0], name, parsed.params,
        getInfo)) return noopInfo(undefined);
    return REAL_INFO;
  }
  if (gateBodyIsNoop(name, parsed.params, parsed.body, getInfo)) {
    return noopInfo(undefined,
      functionBodyProceeds(parsed, parsed.params, getInfo));
  }
  return REAL_INFO;
}
function gateFunctionIsNoop(name, parsed, getInfo) {
  return classifyGateFunction(name, parsed,
    getInfo || (() => null)).noop;
}
// A property name spelled as a string literal or a
// concatenation of them: "requireAuth", "require" + "Auth".
// The mask keeps identifier-shaped property strings, so the
// fragments survive to be joined here.
function stringLiteralName(text) {
  const parts = splitTopLevel(String(text).trim(), '+');
  let name = '';
  for (const part of parts) {
    const literal = /^\s*(['"`])([A-Za-z_$][\w$]*)\1\s*$/
      .exec(part);
    if (!literal) return null;
    name += literal[2];
  }
  return name || null;
}
// Container laundering helpers: a value read back out of
// an array/object/Map/Set/dict/generator is the value that
// went in, so a known no-op stays a no-op and a real
// require('./a') / imported gate wrapped the same way
// stays real. Object info carries its member infos plus
// fallback prefixes (spread identifier, vars(A), a base
// class) whose members resolve through getInfo.
function resolveKeyToken(arg, getInfo) {
  const text = String(arg || '').trim();
  const literal = stringLiteralName(text);
  if (literal) return literal;
  if (/^[A-Za-z_$][\w$]*$/.test(text)) {
    const info = getInfo(text, false);
    if (info && info.kind === 'string' && info.stringValue) {
      return info.stringValue;
    }
    // An unknown identifier key (WeakMap object key, Map
    // variable key) matches itself on the read side.
    return 'id:' + text;
  }
  if (/^-?\d+$/.test(text)) return text;
  return null;
}
function objectInfoFromProperties(properties, name, getInfo) {
  const members = new Map();
  const fallbacks = [];
  for (const property of properties || []) {
    if (property.spread) {
      fallbacks.push(property.spread);
      continue;
    }
    members.set(property.name, property.parsed
      ? classifyGateFunction(property.name, property.parsed,
          getInfo)
      : evaluateGateValue(property.name, property.valueText,
          getInfo));
  }
  return { noop: false, kind: 'object', properties: members,
    fallbacks };
}
function objectMemberInfo(info, property, getInfo) {
  if (!info) return null;
  if (info.properties instanceof Map &&
      info.properties.has(property)) {
    return info.properties.get(property);
  }
  if (info.entries instanceof Map &&
      info.entries.has(property)) {
    return info.entries.get(property);
  }
  for (const fallback of info.fallbacks || []) {
    const member = getInfo(
      fallback ? fallback + '.' + property : property, false);
    if (member) return member;
  }
  return null;
}
function iterableElementInfos(text, name, getInfo) {
  const trimmed = stripOuterParens(String(text).trim());
  if ((trimmed.startsWith('[') &&
        matchingClose(trimmed, 0, '[', ']') ===
          trimmed.length - 1) ||
      (trimmed.startsWith('(') &&
        matchingClose(trimmed, 0, '(', ')') ===
          trimmed.length - 1)) {
    const elements = [];
    for (const part of splitTopLevel(
        trimmed.slice(1, -1), ',')) {
      const element = part.trim();
      if (!element) continue;
      if (element.startsWith('...') || element.startsWith('*')) {
        const spread = iterableElementInfos(
          element.replace(/^(?:\.\.\.|\*)\s*/, ''), name,
          getInfo);
        if (spread) elements.push(...spread);
        else elements.push(REAL_INFO);
        continue;
      }
      elements.push(evaluateGateValue(name, element, getInfo));
    }
    return elements;
  }
  const info = evaluateGateValue(name, trimmed, getInfo);
  if (info && Array.isArray(info.elements)) return info.elements;
  if (info && info.properties instanceof Map) {
    return [...info.properties.values()];
  }
  if (info && info.entries instanceof Map) {
    return [...info.entries.values()];
  }
  if (info && info.yielded) return [info.yielded];
  return null;
}
function proxyApplyTrapInfo(handlerText, getInfo) {
  // Returns true when an apply trap intercepts calls
  // without provably forwarding to the target: the real
  // gate behind new Proxy(require('./a'), { apply: () => {} })
  // never runs. A trap that forwards (Reflect.apply(t, ...)
  // / t(...args)) with no next()-style bypass stays real.
  const handler = stripOuterParens(String(handlerText || '')
    .trim());
  let trap = null;
  if (handler.startsWith('{')) {
    const properties = objectLiteralProperties(handler);
    trap = (properties || []).find(
      (property) => property.name === 'apply') || null;
    if (!trap) return false;
  } else if (/^[A-Za-z_$][\w$]*$/.test(handler)) {
    const member = getInfo(handler + '.apply', false);
    if (!member) return false;
    return Boolean(member.noop ||
      member.kind === 'predicate');
  } else {
    return false;
  }
  const trapIntercepts = (parsed) => {
    const body = parsed.body;
    const target = parsed.params[0];
    const forwards = target && (
      new RegExp('\\bReflect\\s*\\.\\s*apply\\s*\\(\\s*' +
        target + '\\b').test(body) ||
      new RegExp('\\b' + target +
        '\\s*(?:\\?\\.)?\\s*(?:\\(\\s*\\.\\.\\.|\\.\\s*(?:apply|call)\\s*\\()')
        .test(body));
    const bypasses =
      /\bargs\s*(?:\[\s*2\s*\]|\.\s*at\s*\(\s*2\s*\))\s*\(/
        .test(body) ||
      (parsed.params[2] &&
        new RegExp('\\b' + parsed.params[2] +
          '\\s*\\[\\s*2\\s*\\]\\s*\\(').test(body));
    return !forwards || bypasses;
  };
  if (trap.parsed) return trapIntercepts(trap.parsed);
  const parsed = parseGateFunction(
    String(trap.valueText).trim(), 0, 'apply');
  if (parsed) return trapIntercepts(parsed);
  const info = evaluateGateValue('apply', trap.valueText,
    getInfo);
  if (info.noop || info.kind === 'predicate') return true;
  return false;
}
// Evaluate a bound value: function literal, alias chain,
// member binding, .bind, ternary/logical selection, factory
// call, falsy constant, or unknown (real).
function evaluateGateValue(name, valueText, getInfo) {
  try {
    return cachedGateEval(
    'v\0' + name + '\0' + String(valueText),
    getInfo,
    (getter) => evaluateGateValueInner(name, valueText,
      getter));
  } catch (error) {
    if (!isAnalysisBudgetError(error)) throw error;
    return { noop: true, kind: 'noop',
      budgetExceeded: true };
  }
}
function evaluateGateValueInner(name, valueText, getInfo) {
  const text = stripOuterParens(String(valueText).trim()
    .replace(/^await\s+/, ''));
  if (!text) return REAL_INFO;
  // A bound Function/eval alias carries its kind:
  // const F = Function; F("next()")(); and
  // const E = globalThis.eval; E("next()"); run the
  // code they name exactly like the direct spellings.
  const evalKind = evalCalleeKind(text, getInfo);
  if (evalKind) {
    return { noop: false,
      kind: evalKind === 'eval' ? 'evalFn' : 'functionCtor' };
  }
  // A bound vm code runner carries its kind:
  // const r = require("vm").runInThisContext;
  // r("next()"); runs the code it names exactly like
  // the destructured spelling.
  const vmMember =
    /^(?:require|import)\s*(?:\?\.)?\s*\(\s*(['"`])(?:node:)?vm\1\s*\)\s*(?:\?\.|\.)\s*(runInThisContext|runInNewContext|runInContext|compileFunction|Script)$/
      .exec(text);
  if (vmMember) {
    return { noop: false, kind: 'vmRun',
      vmMethod: vmMember[2] };
  }
  // A bound revocable pair carries its proxy member:
  // const r = Proxy.revocable(noop, {}); r.proxy is
  // the no-op, and a real target stays real.
  const revocable = revocableParts(text);
  if (revocable) {
    const targetInfo = evaluateGateValue(name,
      revocable.target, getInfo);
    const handler = stripOuterParens(
      revocable.handler.trim());
    const trap = handler.startsWith('{')
      ? (objectLiteralProperties(handler) || []).find(
          (property) => property.name === 'apply')
      : null;
    const intercepts = Boolean(trap) &&
      proxyApplyTrapInfo(revocable.handler, getInfo);
    return { noop: false, kind: 'object',
      properties: new Map([
        ['proxy', intercepts
          ? noopInfo(undefined) : targetInfo],
        ['revoke', noopInfo(undefined)],
      ]),
      fallbacks: [] };
  }
  // A bound string constant names a key: const k =
  // 'requireAuth'; auth[k] / getattr(A, k) / m.get(k).
  // Checked before the generic constant below:
  // constantValue now also reports a preserved quoted
  // identifier ('login_required') as a string constant
  // for switch/case matching, and taking that branch
  // first dropped the stringValue resolveKeyToken needs
  // to read getattr(A, k) as A.login_required. The
  // quoted 'false' boolean-string is excluded: it stays
  // the falsy constant constantValue reports.
  const stringConstant = stringLiteralName(text);
  if (stringConstant && !/^(['"`])false\1$/.test(text)) {
    return { noop: false, kind: 'string',
      stringValue: stringConstant, constant: stringConstant };
  }
  const constant = constantValue(text);
  if (constant) {
    // kind 'constant' even when falsy/undefined, so logical
    // evaluation can tell a literal undefined/null (which
    // ?? falls through) from a no-op function (which it
    // does not: noop ?? realAuth is noop).
    return constant.value
      ? { noop: false, kind: 'constant', constant: constant.value }
      : { noop: true, kind: 'constant', constant: constant.value };
  }
  // A bound auth-presence value (const ok = req.user,
  // const ok = !!req.user, const ok = req.user != null,
  // const ok = typeof req.user !== 'undefined', and
  // the negated spellings) carries its denied-path
  // truthiness to later checks on the alias.
  const presenceKind = (() => {
    if (authPresenceAtom(text, getInfo)) return 'present';
    const negated = /^!+\s*([\s\S]+)$/.exec(text);
    if (negated) {
      const inner = stripOuterParens(negated[1].trim());
      if (authPresenceAtom(inner, getInfo)) {
        return (text.match(/^!+/)[0].length % 2 === 1)
          ? 'absent' : 'present';
      }
    }
    const booleanCall = /^Boolean\s*\(([\s\S]*)\)$/
      .exec(text);
    if (booleanCall &&
        authPresenceAtom(booleanCall[1].trim(), getInfo)) {
      return 'present';
    }
    const compared = splitTopLevelOperator(text,
      ['===', '!==', '==', '!=']);
    if (compared) {
      const nullish = (side) =>
        /^(?:null|undefined|void\s+0)$/
          .test(stripOuterParens(side.trim()));
      if ((authPresenceAtom(compared[0], getInfo) &&
            nullish(compared[1])) ||
          (authPresenceAtom(compared[1], getInfo) &&
            nullish(compared[0]))) {
        return compared[2].startsWith('!')
          ? 'present' : 'absent';
      }
      const typeofSide = (side) => {
        const match = /^typeof\s+([\s\S]+)$/
          .exec(stripOuterParens(side.trim()));
        return match && authPresenceAtom(match[1], getInfo);
      };
      const stringSide = (side) => {
        const match = /^(['"`])([A-Za-z]+)\1$/
          .exec(stripOuterParens(side.trim()));
        return match ? match[2] : null;
      };
      const typeName = typeofSide(compared[0])
        ? stringSide(compared[1])
        : typeofSide(compared[1])
          ? stringSide(compared[0]) : null;
      if (typeName === 'undefined') {
        return compared[2].startsWith('!')
          ? 'present' : 'absent';
      }
      if (typeName) {
        return compared[2].startsWith('!')
          ? 'absent' : 'present';
      }
    }
    return null;
  })();
  if (presenceKind) {
    return { noop: false, kind: 'real',
      authPresence: presenceKind };
  }
  // Object/dict literal: { requireAuth: noop },
  // { 'login_required': noop }, { ...{ requireAuth: noop } }
  // carry their member infos for a later member read.
  if (text.startsWith('{') &&
      matchingClose(text, 0, '{', '}') === text.length - 1 &&
      !/\bfor\b[\s\S]*\bin\b/.test(text)) {
    return objectInfoFromProperties(
      objectLiteralProperties(text), name, getInfo);
  }
  // Comma expression: (0, noop) is noop.
  const commaParts = splitTopLevel(text, ',');
  if (commaParts.length > 1 &&
      !text.startsWith('[') && !text.startsWith('{')) {
    return evaluateGateValue(name,
      commaParts[commaParts.length - 1], getInfo);
  }
  // Array literal / index access: const arr = [noop];
  // const requireAuth = arr[0]; [noop][0].
  if (text.startsWith('[') &&
      matchingClose(text, 0, '[', ']') === text.length - 1) {
    return { noop: false, kind: 'array',
      elements: iterableElementInfos(text, name, getInfo) ||
        [] };
  }
  const indexed = /^([\s\S]+)\[\s*(-?\d+)\s*\]$/.exec(text);
  if (indexed) {
    const base = stripOuterParens(indexed[1].trim());
    const baseInfo = /^[A-Za-z_$][\w$]*$/.test(base)
      ? getInfo(base, false)
      : evaluateGateValue(name, base, getInfo);
    const elements = baseInfo && Array.isArray(baseInfo.elements)
      ? baseInfo.elements
      : baseInfo && baseInfo.properties instanceof Map
        ? [...baseInfo.properties.values()]
        : baseInfo && baseInfo.entries instanceof Map
          ? [...baseInfo.entries.values()] : null;
    if (elements) {
      const at = Number(indexed[2]);
      return elements[at < 0 ? elements.length + at : at] ||
        REAL_INFO;
    }
    return REAL_INFO;
  }
  // Computed member access: auth["requireAuth"],
  // auth["require" + "Auth"], auth[k] with a bound string
  // key, A.__dict__['login_required'] and
  // vars(A)['login_required'] read the member they name.
  // Trailing computed member, parsed from the end: the
  // anchored lazy regex this replaces rescanned long
  // binding values quadratically (a whole-file scan of
  // this repo timed out in it).
  let computed = null;
  if (text.endsWith(']')) {
    let depth = 0;
    let open = -1;
    for (let i = text.length - 1; i >= 0; i -= 1) {
      if (text[i] === ']') depth += 1;
      else if (text[i] === '[') {
        depth -= 1;
        if (depth === 0) { open = i; break; }
      }
    }
    if (open > 0) {
      computed = [text,
        text.slice(0, open).replace(/\?\.\s*$/, ''),
        text.slice(open + 1, -1)];
    }
  }
  if (computed && !splitTernary(text)) {
    const property = resolveKeyToken(computed[2], getInfo);
    const base = stripOuterParens(computed[1].trim());
    if (property && !property.startsWith('id:')) {
      const dictBase =
        /^([A-Za-z_$][\w$]*)\s*\.\s*__dict__$/.exec(base);
      if (dictBase) {
        return getInfo(dictBase[1] + '.' + property, false) ||
          REAL_INFO;
      }
      if (/^[A-Za-z_$][\w$]*$/.test(base)) {
        const member = getInfo(base + '.' + property, false);
        if (member) return member;
        const baseInfo = getInfo(base, false);
        return objectMemberInfo(baseInfo, property, getInfo) ||
          REAL_INFO;
      }
      const baseInfo = evaluateGateValue(name, base, getInfo);
      return objectMemberInfo(baseInfo, property, getInfo) ||
        REAL_INFO;
    }
  }
  // Reflect.get(auth, "requireAuth") /
  // Reflect.get({ requireAuth: noop }, 'requireAuth') /
  // Reflect.get(auth, k) reads the same member.
  const reflectGet =
    /^Reflect\s*\.\s*get\s*\(([\s\S]*)\)$/.exec(text);
  if (reflectGet) {
    const args = splitTopLevel(reflectGet[1], ',');
    const target = stripOuterParens((args[0] || '').trim());
    const property = args[1]
      ? resolveKeyToken(args[1], getInfo) : null;
    if (property && !property.startsWith('id:')) {
      if (/^[A-Za-z_$][\w$]*$/.test(target)) {
        const member = getInfo(target + '.' + property, false);
        if (member) return member;
      }
      const targetInfo = evaluateGateValue(name, target,
        getInfo);
      return objectMemberInfo(targetInfo, property, getInfo) ||
        REAL_INFO;
    }
    return REAL_INFO;
  }
  // functools.partial(deco) / partial(deco) is deco with
  // bound arguments: a partial of an identity decorator is
  // still an identity decorator.
  const partial =
    /^(?:functools\s*\.\s*)?partial\s*\(([\s\S]*)\)$/.exec(text);
  if (partial) {
    const first = splitTopLevel(partial[1], ',')[0];
    const inner = evaluateGateValue(name, first, getInfo);
    if (inner.noop) {
      return { noop: true, kind: 'noop', factoryNoop: true,
        factoryReal: false };
    }
    return inner.kind === 'predicate' ? inner : REAL_INFO;
  }
  // Object.freeze(noop) / seal / preventExtensions return
  // the value itself.
  const frozen =
    /^Object\s*\.\s*(?:freeze|seal|preventExtensions)\s*\(([\s\S]*)\)$/
      .exec(text);
  if (frozen) {
    return evaluateGateValue(name,
      splitTopLevel(frozen[1], ',')[0], getInfo);
  }
  // Binding laundering through containers and identity
  // factories: the value that comes out is the value that
  // went in, so a known no-op stays a no-op and a real
  // require('./a') wrapped the same way stays real.
  // new Map([['requireAuth', noop]]).get('requireAuth')
  const mapGet = /^new\s+(?:Map|WeakMap)\s*\(([\s\S]*)\)\s*(?:\?\.)?\s*\.\s*get\s*\(([\s\S]*)\)$/
    .exec(text);
  if (mapGet) {
    const wanted = resolveKeyToken(
      splitTopLevel(mapGet[2], ',')[0] || '', getInfo);
    const entriesText = stripOuterParens(mapGet[1].trim());
    const inner = entriesText.startsWith('[') &&
        matchingClose(entriesText, 0, '[', ']') ===
          entriesText.length - 1
      ? entriesText.slice(1, -1) : '';
    for (const entry of splitTopLevel(inner, ',')) {
      const pair = stripOuterParens(entry.trim());
      if (!pair.startsWith('[')) continue;
      const parts = splitTopLevel(pair.slice(1,
        matchingClose(pair, 0, '[', ']')), ',');
      if (parts.length >= 2 &&
          resolveKeyToken(parts[0], getInfo) === wanted) {
        return evaluateGateValue(name, parts.slice(1).join(','),
          getInfo);
      }
    }
    return REAL_INFO;
  }
  const setLiteral = /^new\s+Set\s*\(([\s\S]*)\)$/.exec(text);
  if (setLiteral &&
      matchingClose(text, text.indexOf('('), '(', ')') ===
        text.length - 1) {
    const elements = setLiteral[1].trim()
      ? iterableElementInfos(setLiteral[1], name, getInfo)
      : [];
    return { noop: false, kind: 'set',
      elements: elements || [] };
  }
  const mapLiteral =
    /^new\s+(?:Map|WeakMap)\s*\(([\s\S]*)\)$/.exec(text);
  if (mapLiteral &&
      matchingClose(text, text.indexOf('('), '(', ')') ===
        text.length - 1) {
    const entries = new Map();
    const entriesText = stripOuterParens(mapLiteral[1].trim());
    const inner = entriesText.startsWith('[') &&
        matchingClose(entriesText, 0, '[', ']') ===
          entriesText.length - 1
      ? entriesText.slice(1, -1) : '';
    for (const entry of splitTopLevel(inner, ',')) {
      const pair = stripOuterParens(entry.trim());
      if (!pair.startsWith('[')) continue;
      const parts = splitTopLevel(pair.slice(1,
        matchingClose(pair, 0, '[', ']')), ',');
      const key = parts.length >= 2
        ? resolveKeyToken(parts[0], getInfo) : null;
      if (key) {
        entries.set(key, evaluateGateValue(name,
          parts.slice(1).join(','), getInfo));
      }
    }
    return { noop: false, kind: 'map', entries };
  }
  // vars()['noop'] / globals()['noop'] / locals().get('noop')
  // / vars(A)['login_required'] / vars(A).get('login_required')
  const namespaceGet =
    /^(?:vars|globals|locals)\s*\(\s*([A-Za-z_]\w*)?\s*\)\s*(?:\[([\s\S]*)\]|\.\s*get\s*\(([\s\S]*)\))$/
      .exec(text);
  if (namespaceGet) {
    const property = resolveKeyToken(
      namespaceGet[2] || namespaceGet[3] || '', getInfo);
    if (property && !property.startsWith('id:')) {
      return getInfo(namespaceGet[1]
        ? namespaceGet[1] + '.' + property : property,
        false) || REAL_INFO;
    }
    return REAL_INFO;
  }
  const namespaceObject =
    /^(?:vars|globals|locals)\s*\(\s*([A-Za-z_]\w*)?\s*\)$/
      .exec(text);
  if (namespaceObject) {
    return { noop: false, kind: 'object',
      properties: new Map(),
      fallbacks: [namespaceObject[1] || ''] };
  }
  const dictObject =
    /^([A-Za-z_$][\w$]*)\s*\.\s*__dict__$/.exec(text);
  if (dictObject) {
    return { noop: false, kind: 'object',
      properties: new Map(), fallbacks: [dictObject[1]] };
  }
  // getattr(auth, 'requireAuth') reads the named member;
  // a no-op default launders when the member is unknown.
  const getattrCall = /^getattr\s*\(([\s\S]*)\)$/.exec(text);
  if (getattrCall) {
    const args = splitTopLevel(getattrCall[1], ',');
    const target = stripOuterParens((args[0] || '').trim());
    const property = args[1]
      ? resolveKeyToken(args[1], getInfo) : null;
    if (property && !property.startsWith('id:')) {
      const targetName =
        /^([A-Za-z_$][\w$]*)(?:\s*\(\s*\))?$/.exec(target);
      const member = targetName
        ? getInfo(targetName[1] + '.' + property, false)
        : objectMemberInfo(
            evaluateGateValue(name, target, getInfo),
            property, getInfo);
      if (member) return member;
      if (args[2]) {
        const fallback = evaluateGateValue(name, args[2], getInfo);
        if (fallback.noop) return fallback;
      }
      return REAL_INFO;
    }
    return REAL_INFO;
  }
  // d.get('x') / d.pop('x') / d.setdefault('x', noop) /
  // m.get(k) / wm.get(k): a dict/Map/WeakMap read of a
  // known member/entry is that value; setdefault of a
  // missing key is its default.
  const memberGet =
    /^([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\.\s*(get|pop|setdefault)\s*\(([\s\S]*)\)$/
      .exec(text);
  if (memberGet) {
    const args = splitTopLevel(memberGet[3], ',');
    const property = args[0]
      ? resolveKeyToken(args[0], getInfo) : null;
    if (property) {
      const base = getInfo(memberGet[1], false);
      const known = base && base.entries instanceof Map &&
          base.entries.has(property)
        ? base.entries.get(property)
        : base && base.properties instanceof Map &&
            base.properties.has(property)
          ? base.properties.get(property)
          : !property.startsWith('id:')
            ? getInfo(memberGet[1] + '.' + property, false)
            : null;
      if (known) return known;
      if (args[1]) {
        const fallback = evaluateGateValue(name, args[1],
          getInfo);
        if (memberGet[2] === 'setdefault' || fallback.noop) {
          return fallback;
        }
      }
      return REAL_INFO;
    }
  }
  // Container reads: [noop].at(0) / .pop(), Object.assign /
  // Object.values, Array.from / list(d.values()), spread
  // arrays, Set values().next().value, generator
  // next().value, itemgetter/attrgetter, reduce(lambda),
  // property(noop), type('A', (), {...}), dict(x=noop),
  // and a member read off any of those objects. The value
  // read back is the value that went in.
  if (!splitTernary(text) &&
      !splitTopLevelOperator(text, ['??', '||', '&&'])) {
    // A container base must be a balanced expression:
    // next(iter(d.values())) and an IIFE returning
    // wm.get(k) must not match a method call that starts
    // inside the outer expression.
    const balancedBase = (base) => {
      let depth = 0;
      for (const char of base) {
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) {
          depth -= 1;
          if (depth < 0) return false;
        }
      }
      return depth === 0;
    };
    const objectCall =
      /^Object\s*\.\s*(assign|values|entries|keys|fromEntries)\s*\(([\s\S]*)\)$/
        .exec(text);
    if (objectCall) {
      const args = splitTopLevel(objectCall[2], ',');
      if (objectCall[1] === 'assign') {
        const members = new Map();
        const fallbacks = [];
        for (const arg of args) {
          const trimmed = stripOuterParens(arg.trim());
          if (/^[A-Za-z_$][\w$]*$/.test(trimmed)) {
            const info = getInfo(trimmed, false);
            if (info && info.properties instanceof Map) {
              for (const [key, value] of info.properties) {
                members.set(key, value);
              }
            } else fallbacks.push(trimmed);
            continue;
          }
          const info = evaluateGateValue(name, trimmed, getInfo);
          if (info && info.properties instanceof Map) {
            for (const [key, value] of info.properties) {
              members.set(key, value);
            }
            fallbacks.push(...(info.fallbacks || []));
          }
        }
        return { noop: false, kind: 'object',
          properties: members, fallbacks };
      }
      if (objectCall[1] === 'fromEntries') {
        const members = new Map();
        const entriesText = stripOuterParens(
          (args[0] || '').trim());
        const inner = entriesText.startsWith('[')
          ? entriesText.slice(1, -1) : '';
        for (const entry of splitTopLevel(inner, ',')) {
          const pair = stripOuterParens(entry.trim());
          if (!pair.startsWith('[')) continue;
          const parts = splitTopLevel(pair.slice(1,
            matchingClose(pair, 0, '[', ']')), ',');
          const key = parts.length >= 2
            ? resolveKeyToken(parts[0], getInfo) : null;
          if (key) {
            members.set(key, evaluateGateValue(name,
              parts.slice(1).join(','), getInfo));
          }
        }
        return { noop: false, kind: 'object',
          properties: members, fallbacks: [] };
      }
      const target = stripOuterParens((args[0] || '').trim());
      const targetInfo = /^[A-Za-z_$][\w$]*$/.test(target)
        ? getInfo(target, false)
        : evaluateGateValue(name, target, getInfo);
      const members = targetInfo &&
          targetInfo.properties instanceof Map
        ? [...targetInfo.properties]
        : targetInfo && targetInfo.entries instanceof Map
          ? [...targetInfo.entries] : null;
      if (members) {
        const elements = objectCall[1] === 'values'
          ? members.map(([, value]) => value)
          : objectCall[1] === 'keys'
            ? members.map(([key]) => ({ noop: false,
                kind: 'string', stringValue: key,
                constant: key }))
            : members.map(([key, value]) => ({
                noop: false, kind: 'array',
                elements: [{ noop: false, kind: 'string',
                  stringValue: key, constant: key }, value] }));
        return { noop: false, kind: 'array', elements };
      }
      return REAL_INFO;
    }
    const listCall =
      /^(?:Array\s*\.\s*from|list|tuple|set|frozenset|iter)\s*\(([\s\S]*)\)$/
        .exec(text);
    if (listCall) {
      const first = splitTopLevel(listCall[1], ',')[0];
      const elements = first && first.trim()
        ? iterableElementInfos(first, name, getInfo) : [];
      return { noop: false, kind: 'array',
        elements: elements || [] };
    }
    const dictCall = /^dict\s*\(([\s\S]*)\)$/.exec(text);
    if (dictCall) {
      const members = new Map();
      const fallbacks = [];
      for (const arg of splitTopLevel(dictCall[1], ',')) {
        const trimmed = arg.trim();
        if (!trimmed) continue;
        const kwarg = /^([A-Za-z_]\w*)\s*=(?!=)\s*([\s\S]*)$/
          .exec(trimmed);
        if (kwarg) {
          members.set(kwarg[1], evaluateGateValue(name,
            kwarg[2], getInfo));
          continue;
        }
        const info = evaluateGateValue(name, trimmed, getInfo);
        if (info && info.properties instanceof Map) {
          for (const [key, value] of info.properties) {
            members.set(key, value);
          }
          fallbacks.push(...(info.fallbacks || []));
        }
      }
      return { noop: false, kind: 'object',
        properties: members, fallbacks };
    }
    const typeCall = /^type\s*\(([\s\S]*)\)$/.exec(text);
    if (typeCall) {
      const args = splitTopLevel(typeCall[1], ',');
      if (args.length >= 3) {
        const info = evaluateGateValue(name, args[2], getInfo);
        const bases = stripOuterParens((args[1] || '').trim());
        const fallbacks = bases.startsWith('(')
          ? splitTopLevel(bases.slice(1, -1), ',')
              .map((base) => base.trim())
              .filter((base) =>
                /^[A-Za-z_$][\w$]*$/.test(base))
          : [];
        return { noop: false, kind: 'object',
          properties: info && info.properties instanceof Map
            ? info.properties : new Map(),
          fallbacks: [...fallbacks,
            ...((info && info.fallbacks) || [])] };
      }
      return REAL_INFO;
    }
    const propertyCall = /^property\s*\(([\s\S]*)\)$/.exec(text);
    if (propertyCall) {
      const first = splitTopLevel(propertyCall[1], ',')[0];
      const inner = evaluateGateValue(name, first, getInfo);
      // property(lambda self: noop) / property(getter)
      // answers an instance read with the no-op; a getter
      // returning a real gate stays real.
      if (inner.noop || inner.factoryNoop) {
        return noopInfo(undefined);
      }
      return REAL_INFO;
    }
    const getterCall =
      /^(?:operator\s*\.\s*)?(itemgetter|attrgetter)\s*\(([\s\S]*?)\)\s*\(([\s\S]*)\)$/
        .exec(text);
    const getterMake =
      /^(?:operator\s*\.\s*)?(itemgetter|attrgetter)\s*\(([\s\S]*)\)$/
        .exec(text);
    if (getterCall || getterMake) {
      const kind = (getterCall || getterMake)[1];
      const keyArg = splitTopLevel(
        (getterCall || getterMake)[2], ',')[0];
      const key = resolveKeyToken(keyArg, getInfo);
      if (!getterCall) {
        return { noop: false, kind: 'getter',
          getterKind: kind, getterKey: key };
      }
      const target = stripOuterParens(getterCall[3].trim());
      if (kind === 'attrgetter' && key &&
          !key.startsWith('id:')) {
        const targetName =
          /^([A-Za-z_$][\w$]*)(?:\s*\(\s*\))?$/.exec(target);
        if (targetName) {
          return getInfo(targetName[1] + '.' + key, false) ||
            REAL_INFO;
        }
      }
      const targetInfo = /^[A-Za-z_$][\w$]*$/.test(target)
        ? getInfo(target, false)
        : evaluateGateValue(name, target, getInfo);
      if (targetInfo && Array.isArray(targetInfo.elements) &&
          /^-?\d+$/.test(key || '')) {
        return targetInfo.elements[Number(key)] || REAL_INFO;
      }
      return objectMemberInfo(targetInfo, key, getInfo) ||
        REAL_INFO;
    }
    const reduceCall =
      /^(?:functools\s*\.\s*)?reduce\s*\(([\s\S]*)\)$/
        .exec(text);
    if (reduceCall) {
      let args = splitTopLevel(reduceCall[1], ',');
      // reduce(lambda a, b: b, [noop]): the lambda
      // parameter comma is not an argument separator.
      if (/^\s*lambda\b/.test(args[0] || '') &&
          !args[0].includes(':')) {
        let at = 1;
        while (at < args.length && !args[at].includes(':')) {
          at += 1;
        }
        if (at < args.length) {
          args = [args.slice(0, at + 1).join(','),
            ...args.slice(at + 1)];
        }
      }
      const elements = args[1]
        ? iterableElementInfos(args[1], name, getInfo) : null;
      if (elements) {
        const sequence = args[2]
          ? [evaluateGateValue(name, args[2], getInfo),
              ...elements] : elements;
        const fnText = stripOuterParens((args[0] || '').trim());
        const lambda = /^lambda(?:\s+([^:]*))?:([\s\S]*)$/
          .exec(fnText);
        const arrow = parseGateFunction(fnText, 0, name);
        const params = lambda
          ? gateParamNames(lambda[1] || '')
          : arrow ? arrow.params : [];
        const body = lambda ? lambda[2].trim()
          : arrow ? arrow.body.trim()
              .replace(/^return\b\s*/, '').replace(/;$/, '')
              .trim() : '';
        if (sequence.length && params[1] && body === params[1]) {
          return sequence[sequence.length - 1];
        }
        if (sequence.length && params[0] && body === params[0]) {
          return sequence[0];
        }
        const produced = evaluateGateValue(name, body, getInfo);
        if (produced.noop) return produced;
      }
      return REAL_INFO;
    }
    const nextValue = /\.\s*value$/.test(text) &&
        text.includes('.next')
      ? /^([\s\S]+?)\s*(?:\?\.)?\s*\.\s*next\s*\(\s*\)\s*(?:\?\.)?\s*\.\s*value$/
          .exec(text)
      : null;
    if (nextValue && balancedBase(nextValue[1])) {
      const base = stripOuterParens(nextValue[1].trim());
      const baseInfo = /^[A-Za-z_$][\w$]*$/.test(base)
        ? getInfo(base, false)
        : evaluateGateValue(name, base, getInfo);
      const elements = baseInfo &&
          Array.isArray(baseInfo.elements)
        ? baseInfo.elements
        : baseInfo && baseInfo.yielded
          ? [baseInfo.yielded] : null;
      if (elements && elements.length) return elements[0];
      return REAL_INFO;
    }
    const pyNext =
      /^next\s*\(([\s\S]*)\)$/.exec(text);
    if (pyNext && !/^iter\s*\(/.test(pyNext[1].trim())) {
      const arg = splitTopLevel(pyNext[1], ',')[0];
      const info = evaluateGateValue(name, arg, getInfo);
      const elements = info && Array.isArray(info.elements)
        ? info.elements
        : info && info.yielded ? [info.yielded] : null;
      if (elements && elements.length) return elements[0];
      if (splitTopLevel(pyNext[1], ',')[1]) {
        return evaluateGateValue(name,
          splitTopLevel(pyNext[1], ',')[1], getInfo);
      }
      return REAL_INFO;
    }
    // Trailing container-method call, parsed from the
    // end (matching paren, method name, dot, base): the
    // anchored lazy regex rescanned long values
    // quadratically.
    const containerCall = trailingMemberCall(text,
      ['at', 'pop', 'shift', 'values', 'keys', 'items',
        'get', 'setdefault', 'reduce', '__next__']);
    const containerMethod = containerCall
      ? [text, containerCall[0], containerCall[1],
          containerCall[2]]
      : null;
    if (containerMethod && balancedBase(containerMethod[1])) {
      const base = stripOuterParens(containerMethod[1].trim());
      const method = containerMethod[2];
      const args = splitTopLevel(containerMethod[3], ',')
        .filter((arg) => arg.trim());
      const baseInfo = /^[A-Za-z_$][\w$]*$/.test(base)
        ? getInfo(base, false)
        : evaluateGateValue(name, base, getInfo);
      const elements = baseInfo &&
          Array.isArray(baseInfo.elements)
        ? baseInfo.elements
        : baseInfo && baseInfo.yielded
          ? [baseInfo.yielded] : null;
      if (method === '__next__') {
        return elements && elements.length
          ? elements[0] : REAL_INFO;
      }
      if (method === 'values' || method === 'keys' ||
          method === 'items') {
        const members = baseInfo &&
            baseInfo.properties instanceof Map
          ? [...baseInfo.properties]
          : baseInfo && baseInfo.entries instanceof Map
            ? [...baseInfo.entries]
            : elements
              ? elements.map((value, index) =>
                  [String(index), value]) : null;
        if (members) {
          return { noop: false, kind: 'array',
            elements: method === 'values'
              ? members.map(([, value]) => value)
              : method === 'keys'
                ? members.map(([key]) => ({ noop: false,
                    kind: 'string', stringValue: key,
                    constant: key }))
                : members.map(([key, value]) => ({
                    noop: false, kind: 'array',
                    elements: [{ noop: false, kind: 'string',
                      stringValue: key, constant: key },
                      value] })) };
        }
        // d.values() where members live as d.* bindings:
        // a gate member binding is the value that runs.
        if (/^[A-Za-z_$][\w$]*$/.test(base)) {
          for (const gateName of ALL_GATE_NAMES) {
            const member = getInfo(base + '.' + gateName,
              false);
            if (member && member.noop) {
              return { noop: false, kind: 'array',
                elements: [member] };
            }
          }
        }
        return REAL_INFO;
      }
      if (method === 'at' || method === 'shift' ||
          (method === 'pop' && elements &&
            (!args.length || /^-?\d+$/.test(args[0].trim())))) {
        if (!elements || !elements.length) return REAL_INFO;
        if (method === 'shift') return elements[0];
        if (method === 'pop' && !args.length) {
          return elements[elements.length - 1];
        }
        const at = Number(args[0]);
        return elements[at < 0 ? elements.length + at : at] ||
          REAL_INFO;
      }
      if (method === 'get' || method === 'pop' ||
          method === 'setdefault') {
        const property = args[0]
          ? resolveKeyToken(args[0], getInfo) : null;
        if (property) {
          const known = objectMemberInfo(baseInfo, property,
            getInfo) ||
            (/^[A-Za-z_$][\w$]*$/.test(base) &&
              !property.startsWith('id:')
              ? getInfo(base + '.' + property, false) : null);
          if (known) return known;
          if (args[1]) {
            const fallback = evaluateGateValue(name, args[1],
              getInfo);
            if (method === 'setdefault' || fallback.noop) {
              return fallback;
            }
          }
        }
        return REAL_INFO;
      }
      if (method === 'reduce' && elements) {
        const fnText = stripOuterParens((args[0] || '').trim());
        const arrow = parseGateFunction(fnText, 0, name);
        const body = arrow ? arrow.body.trim()
          .replace(/^return\b\s*/, '').replace(/;$/, '')
          .trim() : '';
        const sequence = args[1]
          ? [evaluateGateValue(name, args[1], getInfo),
              ...elements] : elements;
        if (sequence.length && arrow && arrow.params[1] &&
            body === arrow.params[1]) {
          return sequence[sequence.length - 1];
        }
        if (sequence.length && arrow && arrow.params[0] &&
            body === arrow.params[0]) return sequence[0];
        return REAL_INFO;
      }
    }
    // Trailing member read, parsed from the end for the
    // same quadratic-rescan reason as above.
    const memberTail = trailingMemberRead(text);
    const memberRead = memberTail
      ? [text, memberTail[0], memberTail[1]] : null;
    if (memberRead && balancedBase(memberRead[1])) {
      const base = stripOuterParens(memberRead[1].trim());
      const property = memberRead[2];
      if (property === '__func__' ||
          property === '__wrapped__') {
        return evaluateGateValue(name, base, getInfo);
      }
      const instance =
        /^(?:new\s+)?([A-Za-z_$][\w$]*)\s*\(\s*\)$/.exec(base);
      if (instance) {
        return getInfo(instance[1] + '.' + property, false) ||
          REAL_INFO;
      }
      if (/^[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*$/
          .test(base)) {
        const chain = base.replace(/\s+/g, '');
        const member = getInfo(chain + '.' + property, false);
        if (member) return member;
        const baseInfo = getInfo(chain, false);
        return objectMemberInfo(baseInfo, property, getInfo) ||
          REAL_INFO;
      }
      const baseInfo = evaluateGateValue(name, base, getInfo);
      return objectMemberInfo(baseInfo, property, getInfo) ||
        REAL_INFO;
    }
    const knownCall =
      /^([A-Za-z_$][\w$]*)\s*\(([\s\S]*)\)$/.exec(text);
    if (knownCall) {
      const callee = getInfo(knownCall[1], false);
      if (callee && callee.kind === 'getter') {
        const target = stripOuterParens(
          splitTopLevel(knownCall[2], ',')[0].trim());
        if (callee.getterKind === 'attrgetter' &&
            callee.getterKey &&
            !callee.getterKey.startsWith('id:')) {
          const targetName =
            /^([A-Za-z_$][\w$]*)(?:\s*\(\s*\))?$/.exec(target);
          if (targetName) {
            return getInfo(targetName[1] + '.' +
              callee.getterKey, false) || REAL_INFO;
          }
        }
        const targetInfo = /^[A-Za-z_$][\w$]*$/.test(target)
          ? getInfo(target, false)
          : evaluateGateValue(name, target, getInfo);
        if (targetInfo && Array.isArray(targetInfo.elements) &&
            /^-?\d+$/.test(callee.getterKey || '')) {
          return targetInfo.elements[Number(callee.getterKey)] ||
            REAL_INFO;
        }
        return objectMemberInfo(targetInfo, callee.getterKey,
          getInfo) || REAL_INFO;
      }
      if (callee && callee.kind === 'generator') {
        return { noop: false, kind: 'iterator',
          elements: callee.yielded ? [callee.yielded] : [] };
      }
      if (/^[A-Z]/.test(knownCall[1]) &&
          ALL_GATE_NAMES.some((gateName) =>
            getInfo(knownCall[1] + '.' + gateName, false))) {
        return { noop: false, kind: 'object',
          properties: new Map(), fallbacks: [knownCall[1]] };
      }
    }
    const generatorIife =
      /^\(\s*(function\s*\*[\s\S]*)\)\s*\(\s*\)$/.exec(text);
    if (generatorIife) {
      const parsedGen = parseGateFunction(generatorIife[1],
        0, name);
      if (parsedGen) {
        const info = classifyGateFunction(name, parsedGen,
          getInfo);
        if (info.kind === 'generator') {
          return { noop: false, kind: 'iterator',
            elements: info.yielded ? [info.yielded] : [] };
        }
      }
    }
  }
  // Identity factories: eval('(f) => f')(noop),
  // eval('lambda f: f'), new Function('f', 'return f')(noop),
  // Reflect.apply(noop.bind, null, [null]) (a bound no-op),
  // await Promise.resolve(noop), new Proxy(noop, {}),
  // copy.copy(noop), wraps(noop)(noop) (wraps returns its
  // wrapper argument), next(iter([noop])), and
  // staticmethod(noop) all carry the wrapped value through.
  const identityCall =
    /^(?:\(?\s*(?:0\s*,\s*)?eval\s*\)?|(?:globalThis|window|global)\s*\.\s*eval|(?:new\s+)?Function)\s*(?:\?\.)?\s*\([\s\S]*\)\s*\(([\s\S]*)\)$/
      .exec(text);
  if (identityCall && identityCall[1].trim()) {
    return evaluateGateValue(name,
      splitTopLevel(identityCall[1], ',')[0], getInfo);
  }
  const evalCall =
    /^(?:\(?\s*(?:0\s*,\s*)?eval\s*\)?|(?:globalThis|window|global)\s*\.\s*eval)\s*(?:\?\.)?\s*\(([\s\S]*)\)$/
      .exec(text);
  if (evalCall) {
    const arg = stripOuterParens(evalCall[1].trim());
    const literal = /^['"`]([\s\S]*)['"`]$/.exec(arg);
    const content = literal ? literal[1].trim() : '';
    if (/^lambda\s+([A-Za-z_]\w*)\s*:\s*\1$/.test(content) ||
        /^\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>\s*\1$/
          .test(content)) {
      return noopInfo(undefined);
    }
    if (/^[A-Za-z_$][\w$]*$/.test(content)) {
      return getInfo(content, false) || REAL_INFO;
    }
    if (/^[A-Za-z_$][\w$]*$/.test(arg)) {
      return getInfo(arg, false) || REAL_INFO;
    }
    return REAL_INFO;
  }
  const functionFactory =
    /^(?:new\s+)?Function\s*\(([\s\S]*)\)$/.exec(text);
  if (functionFactory) {
    const args = splitTopLevel(functionFactory[1], ',');
    const bodyArg = /^['"`]([\s\S]*)['"`]$/
      .exec((args[args.length - 1] || '').trim());
    const content = bodyArg ? bodyArg[1].trim() : '';
    const returned = /^return\s+([\s\S]+)$/.exec(content);
    if (returned) {
      const inner = evaluateGateValue(name, returned[1], getInfo);
      if (inner.noop) {
        return { noop: true, kind: 'noop', factoryNoop: true,
          factoryReal: false };
      }
    }
    return REAL_INFO;
  }
  const reflectApply =
    /^Reflect\s*\.\s*apply\s*\(([\s\S]*)\)$/.exec(text);
  if (reflectApply) {
    const first = splitTopLevel(reflectApply[1], ',')[0].trim();
    const boundCall = trailingMemberCall(first, ['bind']);
    const bound = boundCall ? [first, boundCall[0]]
      : (() => {
          const read = trailingMemberRead(first);
          return read && read[1] === 'bind'
            ? [first, read[0]] : null;
        })();
    return evaluateGateValue(name, bound ? bound[1] : first,
      getInfo);
  }
  const promiseResolve =
    /^Promise\s*\.\s*resolve\s*\(([\s\S]*)\)(?:\s*\.\s*then\s*\(([\s\S]*)\))?$/
      .exec(text);
  if (promiseResolve) {
    if (promiseResolve[2] !== undefined) {
      const thenInfo = evaluateGateValue(name,
        promiseResolve[2], getInfo);
      if (thenInfo.factoryNoop) return noopInfo(undefined);
      const thenParsed = parseGateFunction(
        promiseResolve[2].trim(), 0, name);
      if (thenParsed &&
          classifyGateFunction(name, thenParsed, getInfo).noop &&
          promiseResolve[1].trim()) {
        return evaluateGateValue(name, promiseResolve[1],
          getInfo);
      }
      return REAL_INFO;
    }
    return promiseResolve[1].trim()
      ? evaluateGateValue(name, promiseResolve[1], getInfo)
      : REAL_INFO;
  }
  const proxyValue = /^new\s+Proxy\s*\(([\s\S]*)\)$/.exec(text);
  if (proxyValue) {
    const args = splitTopLevel(proxyValue[1], ',');
    // An apply trap that does not forward intercepts the
    // real gate: new Proxy(require('./a'), { apply: () => {} })
    // never runs the target. An empty/forwarding handler
    // carries the target through.
    if (args[1] && proxyApplyTrapInfo(args[1], getInfo)) {
      return noopInfo(undefined);
    }
    return evaluateGateValue(name, args[0], getInfo);
  }
  const wrappedValue =
    /^(?:staticmethod|classmethod|copy\s*\.\s*(?:copy|deepcopy)|deepcopy)\s*\(([\s\S]*)\)$/
      .exec(text);
  if (wrappedValue) {
    return evaluateGateValue(name,
      splitTopLevel(wrappedValue[1], ',')[0], getInfo);
  }
  const wrapsCall =
    /^(?:functools\s*\.\s*)?wraps\s*\([\s\S]*\)\s*\(([\s\S]*)\)$/
      .exec(text);
  if (wrapsCall) {
    return evaluateGateValue(name,
      splitTopLevel(wrapsCall[1], ',')[0], getInfo);
  }
  const updateWrapper =
    /^(?:functools\s*\.\s*)?update_wrapper\s*\(([\s\S]*)\)$/
      .exec(text);
  if (updateWrapper) {
    return evaluateGateValue(name,
      splitTopLevel(updateWrapper[1], ',')[0], getInfo);
  }
  const nextIter =
    /^next\s*\(\s*iter\s*\(([\s\S]*)\)\s*(?:,[\s\S]*)?\)$/
      .exec(text);
  if (nextIter) {
    const elements = iterableElementInfos(nextIter[1], name,
      getInfo);
    if (elements && elements.length) return elements[0];
    return REAL_INFO;
  }
  const parsed = parseGateFunction(text, 0, name);
  if (parsed) return classifyGateFunction(name, parsed, getInfo);
  const lambda = /^lambda(?:\s+([^:]*))?:([\s\S]*)$/.exec(text);
  if (lambda) {
    const params = gateParamNames(lambda[1] || '');
    const expr = stripOuterParens(lambda[2].trim());
    const lambdaConstant = constantValue(expr);
    if (lambdaConstant) return noopInfo(lambdaConstant.value);
    if (params.includes(expr) ||
        params.includes(expr.split('(')[0].trim())) {
      return noopInfo(undefined);
    }
    // Lambda factory identity: lambda: lambda f: f, and a
    // lambda returning a known no-op, produce a no-op gate.
    const target = evaluateGateValue(name, expr, getInfo);
    if (target.noop) {
      return { noop: true, kind: 'noop', factoryNoop: true,
        factoryReal: false };
    }
    return { noop: false, kind: 'predicate' };
  }
  // Python conditional expression: noop if True else real
  // (a known condition decides; an unknown one may run
  // either branch, so a no-op branch launders the gate).
  const pyTernary = text.includes(' if ') &&
        text.includes(' else ')
    ? /^([\s\S]+?)\s+if\s+([\s\S]+?)\s+else\s+([\s\S]+)$/
        .exec(text)
    : null;
  if (pyTernary && !/^(?:if|elif|while|for)\b/.test(text)) {
    const condition = constantValue(
      stripOuterParens(pyTernary[2].trim()));
    if (condition) {
      return evaluateGateValue(name,
        condition.value ? pyTernary[1] : pyTernary[3], getInfo);
    }
    const branches = [evaluateGateValue(name, pyTernary[1],
      getInfo), evaluateGateValue(name, pyTernary[3], getInfo)];
    if (branches.some((branch) => branch.noop)) {
      return noopInfo(undefined);
    }
    return REAL_INFO;
  }
  const ternary = splitTernary(text);
  if (ternary) {
    const branches = [evaluateGateValue(name, ternary[1], getInfo),
      evaluateGateValue(name, ternary[2], getInfo)];
    // Either branch may be the one that runs: a no-op branch
    // launders the gate (DEV ? noop : real).
    if (branches.some((branch) => branch.noop)) {
      return noopInfo(undefined);
    }
    if (branches.every((branch) => branch.kind === 'predicate')) {
      return { noop: false, kind: 'predicate' };
    }
    return REAL_INFO;
  }
  // JS logical and Python or/and share the shape: a known
  // left side decides (null ?? realAuth, false || realAuth,
  // True and noop, noop or real, noop ?? require('./a') —
  // a no-op function is truthy and non-nullish, so the
  // right side never runs). Otherwise either side may be
  // the gate that runs, so a no-op side launders it.
  let logical = splitTopLevelOperator(text, ['??', '||', '&&']);
  if (!logical) {
    const pyLogical = /\s(?:or|and)\s/.test(text)
      ? /^([\s\S]+?)\s+(or|and)\s+([\s\S]+)$/.exec(text)
      : null;
    const pyLeftDepth = pyLogical
      ? [...pyLogical[1]].reduce((depth, char) =>
          depth + ('([{'.includes(char) ? 1
            : ')]}'.includes(char) ? -1 : 0), 0) : -1;
    if (pyLogical && pyLeftDepth === 0 &&
        !/^(?:if|elif|while|for|return)\b/.test(text)) {
      logical = [pyLogical[1], pyLogical[3],
        pyLogical[2] === 'or' ? '||' : '&&'];
    }
  }
  if (logical) {
    const [left, right] = [evaluateGateValue(name, logical[0],
      getInfo), evaluateGateValue(name, logical[1], getInfo)];
    const operator = logical[2];
    if (left.kind === 'constant') {
      if (operator === '??') {
        return left.constant === null ||
          left.constant === undefined ? right : left;
      }
      if (operator === '||') return left.constant ? left : right;
      return left.constant ? right : left;
    }
    if (left.noop && left.constant === undefined) {
      // Known no-op function on the left: ?? and || keep it,
      // && moves to the right side.
      return operator === '&&' ? right : left;
    }
    if (left.noop || right.noop) return noopInfo(undefined);
    if (left.kind === 'predicate' &&
        right.kind === 'predicate') {
      return { noop: false, kind: 'predicate' };
    }
    return REAL_INFO;
  }
  // noop.bind(null), noop?.bind(null), noop.bind?.(null) and
  // noop?.bind?.(null) all carry the no-op.
  const bind = /^([A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)?)\s*(?:\?\.\s*|\.\s*)bind\s*(?:\?\.)?\s*\(/
    .exec(text);
  if (bind) {
    return getInfo(bind[1].replace(/\s+/g, '')
      .replace(/\?\./g, '.'), false) || REAL_INFO;
  }
  const alias = /^([A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)?)$/
    .exec(text);
  if (alias) {
    return getInfo(alias[1].replace(/\s+/g, '')
      .replace(/\?\./g, '.'), false) || REAL_INFO;
  }
  const assignment = splitTopLevelOperator(text, ['=']);
  if (assignment && /^[A-Za-z_$][\w$.]*$/.test(assignment[0].trim())) {
    return evaluateGateValue(name, assignment[1], getInfo);
  }
  const callee = calleeInfo(text, getInfo);
  if (callee) {
    if (callee.factoryNoop) {
      return noopInfo(callee.factoryConstant);
    }
    if (callee.factoryPredicate) {
      return { noop: false, kind: 'predicate' };
    }
    if (callee.factoryReal) return REAL_INFO;
    const bareName = name.split('.').pop();
    if (ALL_GATE_NAMES.includes(bareName) &&
        callee.kind !== 'real') return noopInfo(callee.constant);
    return REAL_INFO;
  }
  return REAL_INFO;
}
// Object-literal properties: { requireAuth: noop,
// requireAuth(req,res,next){next()}, get requireAuth(){...} }.
// Only the member binding (auth.requireAuth) is negated by
// these, never the bare name.
function objectLiteralProperties(text) {
  const trimmed = stripOuterParens(text);
  if (!trimmed.startsWith('{')) return null;
  const close = matchingClose(trimmed, 0, '{', '}');
  const inner = trimmed.slice(1, close);
  const properties = [];
  for (const part of splitTopLevel(inner, ',')) {
    const prop = part.trim();
    if (!prop) continue;
    if (prop.startsWith('...')) {
      // Spread laundering: const auth = { ...{ requireAuth:
      // noop } } and { ...base } carry the member bindings.
      const spread = prop.slice(3).trim();
      if (spread.startsWith('{')) {
        properties.push(...(objectLiteralProperties(spread) ||
          []));
      } else if (/^[A-Za-z_$][\w$]*$/.test(spread)) {
        properties.push({ spread });
      }
      continue;
    }
    const getter = /^get\s+([A-Za-z_$][\w$]*)\s*\(\s*\)\s*\{/.exec(prop);
    if (getter) {
      const open = getter[0].length - 1;
      const body = prop.slice(open + 1,
        matchingClose(prop, open, '{', '}'));
      const returned = /^\s*return\b\s*([\s\S]*?);?\s*$/.exec(body);
      properties.push({ name: getter[1], getter: true,
        valueText: returned ? returned[1] : '' });
      continue;
    }
    const method = /^(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(/.exec(prop);
    if (method && !/^(?:if|for|while|switch|catch)$/.test(method[1])) {
      const open = method[0].length - 1;
      const paramsClose = matchingClose(prop, open, '(', ')');
      const tail = prop.slice(paramsClose + 1).trim();
      if (tail.startsWith('{')) {
        properties.push({ name: method[1], parsed: {
          ...gateParams(prop.slice(open + 1, paramsClose)),
          body: tail.slice(1, matchingClose(tail, 0, '{', '}')),
          expression: false } });
        continue;
      }
    }
    const pair = /^(?:['"`]([A-Za-z_$][\w$]*)['"`]|([A-Za-z_$][\w$]*)|\[\s*['"`]([A-Za-z_$][\w$]*)['"`]\s*\])\s*:\s*([\s\S]*)$/.exec(prop);
    if (pair) {
      properties.push({ name: pair[1] || pair[2] || pair[3],
        valueText: pair[4] });
      continue;
    }
    if (/^[A-Za-z_$][\w$]*$/.test(prop)) {
      properties.push({ name: prop, valueText: prop });
    }
  }
  return properties;
}
function pyBodyInert(bodyLines, params, getInfo) {
  if (!bodyLines.length) return false;
  const lines = bodyLines.filter((line) =>
    !/^@(?:functools\.)?wraps\s*\(/.test(line.text));
  if (!lines.length) return false;
  const directIndent = Math.min(...lines.map((line) => line.indent));
  // Local aliases of a parameter: g = f; return g is the
  // identity decorator spelled through a local.
  const aliases = new Set(params);
  for (const line of lines) {
    const alias = /^([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)$/
      .exec(line.text);
    if (alias && aliases.has(alias[2])) aliases.add(alias[1]);
  }
  const discardedKnown = (text) => {
    const call = /^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*\(/.exec(text);
    if (!call || /^(?:abort|raise)$/.test(call[1])) return false;
    if (!getInfo) return false;
    const info = getInfo(call[1], true);
    return Boolean(info && info.kind !== 'real');
  };
  const inertDirect = (text) =>
    /^(?:pass|\.\.\.)$/.test(text) ||
    /^return\s+(?:True|False|None|true|false|null|\d+)$/
      .test(text) ||
    [...aliases].some((param) =>
      new RegExp('^return\\s+' + param + '(?:\\s*\\(|$)')
        .test(text)) ||
    // assert True asserts nothing; assert session.get(...)
    // is a real (if crude) check and stays real below.
    // assert session.get('user') or True asserts nothing
    // either: the or-True side always passes.
    /^assert\s+(?:True|1)(?:\s*,.*)?$/.test(text) ||
    /^assert\b[\s\S]*\bor\s+(?:True|1)\s*(?:,.*)?$/
      .test(text) ||
    /^assert\s+(?:True|1)\s+or\b/.test(text) ||
    // abort(401) if False else None never aborts; the
    // conditional form with a real check (abort(401) if
    // not session.get('user') else None) stays real below.
    /^abort\s*\([^)]*\)\s+if\s+(?:False|0|None)\s+else\b/
      .test(text) ||
    // Discarded response construction: make_response('no',
    // 401) built and dropped rejects nobody; returning it
    // (return make_response(...)) stays real below.
    /^(?:make_response|jsonify|Response|JsonResponse|HttpResponse)\s*\(/
      .test(text) ||
    // Discarded pure conversion: bool(session.get('user'))
    // then return f(...) checks nothing.
    /^bool\s*\(/.test(text) ||
    // Discarded known check: check() then return f(...) —
    // the result gates nothing.
    discardedKnown(text) ||
    // Assignment of a non-call / known value sets context.
    /^[A-Za-z_][\w.]*\s*=[^=]/.test(text) &&
      !/\babort\s*\(/.test(text);
  const blockAfter = (i) => {
    const block = [];
    let j = i + 1;
    // Inline suite: if cond: pass on the header line itself.
    const inline = /:\s*(\S.*)$/.exec(lines[i].text);
    if (inline && !/:\s*$/.test(lines[i].text)) {
      block.push({ indent: directIndent + 1,
        text: inline[1].trim() });
    }
    while (j < lines.length &&
        lines[j].indent > directIndent) {
      block.push(lines[j]);
      j += 1;
    }
    return { block, next: j };
  };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.indent !== directIndent) continue;
    if (/^try\s*:/.test(line.text)) {
      // try: abort(401) except: pass swallows the rejection
      // and falls through to return f(...). An except that
      // re-raises/aborts/returns a response is not inert
      // and stays real; try/finally without except
      // propagates, so only an inert try body is inert.
      const segments = [];
      let at = i;
      while (at < lines.length) {
        const header = lines[at].text;
        if (at > i && (lines[at].indent !== directIndent ||
            !/^(?:except|else|finally)\b/.test(header))) break;
        const part = blockAfter(at);
        segments.push({ header, block: part.block });
        at = part.next;
        if (at >= lines.length ||
            lines[at].indent !== directIndent ||
            !/^(?:except|else|finally)\b/.test(lines[at].text)) {
          break;
        }
      }
      const trySegment = segments[0];
      const exceptSegments = segments.filter((segment) =>
        /^except\b/.test(segment.header));
      const finallySegment = segments.find((segment) =>
        /^finally\b/.test(segment.header));
      const elseSegment = segments.find((segment) =>
        /^else\b/.test(segment.header));
      const segmentInert = (segment) => !segment ||
        (segment.block.length > 0 &&
          pyBodyInert(segment.block, params, getInfo));
      const tryReturnsBlocking = trySegment.block.some(
        (entry) => /^return\b/.test(entry.text) &&
          ![...aliases].some((param) =>
            new RegExp('^return\\s+' + param + '(?:\\s*\\(|$)')
              .test(entry.text)));
      // try: abort(401) finally: return f(...) — the
      // finally return suppresses the abort exception and
      // runs the handler. A finally that only passes
      // propagates and stays real.
      const finallyReturnsHandler = finallySegment &&
        finallySegment.block.some((entry) =>
          [...aliases].some((param) =>
            new RegExp('^return\\s+' + param +
              '(?:\\s*\\(|$)').test(entry.text)) ||
          /^return\s+(?:True|False|None|\d+)$/
            .test(entry.text));
      const inert = finallyReturnsHandler
        ? segmentInert(finallySegment)
        : segmentInert(finallySegment) &&
          segmentInert(elseSegment) &&
          (exceptSegments.length
            ? !tryReturnsBlocking &&
              exceptSegments.every(segmentInert)
            : segmentInert(trySegment));
      if (!inert) return false;
      i = at - 1;
      continue;
    }
    if (/^while\b/.test(line.text) &&
        /\bnot\b|session|user/.test(line.text)) {
      // while not session.get('user'): abort(401); break
      // (either order) — the loop is the only check and
      // its break lets execution fall through to the
      // handler return. A while-abort with no break, and
      // an if-abort, stay real.
      const { block, next } = blockAfter(i);
      const texts = block.map((entry) => entry.text);
      if (texts.some((text) => /\babort\s*\(/.test(text)) &&
          texts.some((text) => /^break$/.test(text))) {
        i = next - 1;
        continue;
      }
    }
    if (/^while\s+(?:False|0|None)\s*:/.test(line.text) ||
        /^for\s+.+\s+in\s+(?:\[\s*\]|\(\s*\)|range\(\s*0\s*\))\s*:/
          .test(line.text)) {
      // Dead loop: while False: abort(401) never runs.
      const { next } = blockAfter(i);
      i = next - 1;
      continue;
    }
    if (/^if\b/.test(line.text)) {
      const { block, next } = blockAfter(i);
      let elseBlock = null;
      let after = next;
      if (after < lines.length &&
          lines[after].indent === directIndent &&
          /^(?:else|elif)\b/.test(lines[after].text)) {
        const elsePart = blockAfter(after);
        elseBlock = elsePart.block;
        after = elsePart.next;
        // An elif chain is judged as a nested if in the else.
        if (/^elif\b/.test(lines[next].text)) {
          elseBlock = [{ indent: directIndent + 1,
            text: lines[next].text.replace(/^elif\b/, 'if') },
            ...elseBlock.map((entry) => ({
              indent: entry.indent + 1, text: entry.text }))];
        }
      }
      const ifTrue = /^if\s+(?:True|1)\s*:/.test(line.text);
      const ifFalse = /^if\s+(?:False|0|None)\s*:/.test(line.text);
      const thenInert = block.length > 0 &&
        pyBodyInert(block, params, getInfo);
      const elseInert = elseBlock === null ? null
        : elseBlock.length > 0 &&
          pyBodyInert(elseBlock, params, getInfo);
      if (ifTrue) {
        // if True: return f(...) — everything after is dead
        // code, including a following abort(401).
        if (block.some((entry) => /^return\b/.test(entry.text))) {
          return thenInert;
        }
        if (!thenInert) return false;
      } else if (ifFalse) {
        // if False: the then-block is dead; judge else/rest.
        if (elseInert === false) return false;
        if (elseBlock && elseBlock.some((entry) =>
            /^return\b/.test(entry.text))) return elseInert;
      } else {
        // if not session: pass / return f(...) — a branch
        // that only passes (or returns the handler) rejects
        // nobody, whatever the condition. A branch with
        // abort/raise is not inert and stays real; an else
        // that aborts likewise. The rest is judged too, so
        // if session: return f(...) followed by abort(401)
        // stays real through the abort line.
        if (!thenInert || elseInert === false) return false;
      }
      i = after - 1;
      continue;
    }
    if (inertDirect(line.text)) {
      // An unconditional return of the handler (or a
      // constant) before the check makes the check dead
      // code: return f(*a, **k); if not user: abort(401).
      if (/^return\b/.test(line.text)) return true;
      continue;
    }
    if (/^(?:elif|else|while|for|try|except|finally|raise|assert|with)\b/
        .test(line.text) || /\babort\s*\(/.test(line.text)) {
      return false;
    }
    return false;
  }
  return true;
}
function classifyPythonFunction(name, params, bodyLines, getInfo) {
  // bodyLines: [{indent, text}] with blank lines removed.
  if (!bodyLines.length) return REAL_INFO;
  const lines = bodyLines.filter((line) =>
    !/^@(?:functools\.)?wraps\s*\(/.test(line.text));
  const directIndent = Math.min(...lines.map((line) => line.indent));
  // Nested defs (wrapper or decorator-factory inner) with
  // their bodies, in source order.
  const nested = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].indent !== directIndent) continue;
    const def = /^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:->[^:]*)?:\s*(.*)$/
      .exec(lines[i].text);
    if (!def) continue;
    const body = def[3].trim()
      ? [{ indent: directIndent + 1, text: def[3].trim() }] : [];
    let j = i + 1;
    while (j < lines.length && lines[j].indent > directIndent) {
      body.push(lines[j]);
      j += 1;
    }
    nested.push({ name: def[1],
      params: gateParamNames(def[2]), body, at: i });
  }
  const direct = lines.filter((line) =>
    line.indent === directIndent);
  const yieldLine = direct
    .map((line) => /^yield\s+([\s\S]+)$/.exec(line.text))
    .find(Boolean);
  if (yieldLine) {
    return { noop: false, kind: 'generator',
      yielded: evaluateGateValue(name, yieldLine[1], getInfo) };
  }
  if (nested.length) {
    for (const inner of nested) {
      const returnsInner = direct.some((line) =>
        new RegExp('^return\\s+' + inner.name + '$')
          .test(line.text));
      if (!returnsInner) continue;
      const others = direct.filter((line) =>
        !/^(?:async\s+)?def\s+/.test(line.text) &&
        !new RegExp('^return\\s+' + inner.name + '$')
          .test(line.text));
      const othersInert = others.every((line) =>
        /^(?:pass|\.\.\.)$/.test(line.text) ||
        /^[A-Za-z_]\w*\s*=[^=]/.test(line.text));
      if (!othersInert) return REAL_INFO;
      // Pass-through wrapper, identity decorator, or
      // decorator factory returning either: the inner
      // function checks nothing, however it is spelled
      // (functools.wraps, if True return + dead abort,
      // discarded known check then return).
      const innerInfo = classifyPythonFunction(inner.name,
        inner.params, inner.body, getInfo);
      if (innerInfo.noop ||
          pyBodyInert(inner.body, inner.params.concat(params), getInfo)) {
        return { noop: true, kind: 'noop', factoryNoop: true,
          factoryReal: false };
      }
      return REAL_INFO;
    }
    return REAL_INFO;
  }
  if (pyBodyInert(lines, params, getInfo)) {
    const returned = direct
      .map((line) => /^return\s+(\S+)$/.exec(line.text))
      .filter(Boolean).map((match) => match[1]);
    const constant = returned.length === 1
      ? constantValue(returned[0]) : null;
    return noopInfo(constant ? constant.value : undefined);
  }
  if (direct.some((line) =>
      /^(?:if|elif|else|while|for|try|raise|assert)\b/.test(line.text) ||
      /\babort\s*\(/.test(line.text))) return REAL_INFO;
  const returns = direct.filter((line) => /^return\b/.test(line.text));
  if (returns.length === 1 &&
      direct.every((line) =>
        /^(?:pass|\.\.\.)$/.test(line.text) ||
        /^return\b/.test(line.text) ||
        /^[A-Za-z_]\w*\s*=[^=]/.test(line.text))) {
    // Factory returns: return lambda f: f, return
    // partial(deco), return noop — the produced gate is
    // the no-op it returns.
    const produced = evaluateGateValue(name,
      returns[0].text.replace(/^return\s+/, ''), getInfo);
    if (produced.noop) {
      return { noop: true, kind: 'noop', factoryNoop: true,
        factoryReal: false };
    }
    return { noop: false, kind: 'predicate' };
  }
  return REAL_INFO;
}
// Class decorator: class login_required: __call__ returns
// self.f(...) (pass-through), or __call__(f) returns f
// (factory identity). A conditional abort/session check in
// __call__ stays real.
function classifyPythonClass(name, bodyLines, getInfo) {
  if (!bodyLines.length) return REAL_INFO;
  const directIndent = Math.min(...bodyLines.map((line) =>
    line.indent));
  for (let i = 0; i < bodyLines.length; i += 1) {
    if (bodyLines[i].indent !== directIndent) continue;
    const def = /^(?:async\s+)?def\s+__call__\s*\(([^)]*)\)\s*(?:->[^:]*)?:\s*(.*)$/
      .exec(bodyLines[i].text);
    if (!def) continue;
    const params = gateParamNames(def[1]);
    const body = def[2].trim()
      ? [{ indent: directIndent + 1, text: def[2].trim() }] : [];
    let j = i + 1;
    while (j < bodyLines.length &&
        bodyLines[j].indent > directIndent) {
      body.push(bodyLines[j]);
      j += 1;
    }
    const restParams = params.slice(1);
    const passThrough = body.length > 0 && body.every((line) => {
      const text = line.text;
      return /^(?:pass|\.\.\.)$/.test(text) ||
        /^return\s+self\.[A-Za-z_]\w*\s*\(/.test(text) ||
        restParams.some((param) =>
          new RegExp('^return\\s+' + param + '(?:\\s*\\(|$)')
            .test(text)) ||
        /^[A-Za-z_][\w.]*\s*=[^=]/.test(text);
    });
    if (passThrough ||
        pyBodyInert(body, restParams, getInfo)) {
      return { noop: true, kind: 'noop', factoryNoop: true,
        factoryReal: false };
    }
    return REAL_INFO;
  }
  return REAL_INFO;
}
// Bound values can span lines (function bodies, ternaries);
// a plain value ends at the newline unless the line clearly
// continues (trailing operator, or a leading ./operator on
// the next line). Without this, Python login_required = noop
// would swallow the following decorator lines as its value.
function trimBoundValue(valueText) {
  const lines = String(valueText).split('\n');
  let kept = lines[0];
  for (let i = 1; i < lines.length; i += 1) {
    const prev = kept.trimEnd();
    const next = lines[i].trimStart();
    const continues =
      /(?:[?:+\-*/%&|^=<>,.(\[]|=>|\|\||&&)$/.test(prev) ||
      /^(?:\.|\?|:|\|\||&&|=>)/.test(next) ||
      /^[([{]/.test(prev.trimStart()) ||
      /\b(?:function|async)\b[^}]*$/.test(prev) &&
        !prev.includes('}');
    if (!continues) break;
    kept += '\n' + lines[i];
  }
  return kept;
}
// Binding analysis of every identifier/member in `text`, in
// source order. Returns { state: Map key -> info, negated:
// Set of gate keys bound to a no-op, factoryAuth: Set of keys
// whose call produces a real auth middleware }.
// Class methods at brace depth 1 of a class body:
// static requireAuth(req,res,next){next()} binds
// Auth.requireAuth; an instance method binds through
// const auth = new Auth(); auth.requireAuth.
function parseClassMethods(body) {
  const methods = [];
  let depth = 1;
  let i = 0;
  while (i < body.length) {
    const char = body[i];
    if (char === '{') { depth += 1; i += 1; continue; }
    if (char === '}') { depth -= 1; i += 1; continue; }
    if (depth !== 1 || !/[A-Za-z_$]/.test(char)) { i += 1; continue; }
    const rest = body.slice(i);
    const head = /^(static\s+)?(?:async\s+)?(?:get\s+)?([A-Za-z_$][\w$]*)\s*\(/
      .exec(rest);
    if (!head || ['if', 'for', 'while', 'switch', 'catch']
        .includes(head[2])) {
      i += 1;
      continue;
    }
    const open = head[0].length - 1;
    const close = matchingClose(rest, open, '(', ')');
    const tail = rest.slice(close + 1);
    const braceAt = tail.search(/\S/);
    if (braceAt === -1 || tail[braceAt] !== '{') {
      i += head[0].length;
      continue;
    }
    const bodyOpen = close + 1 + braceAt;
    const bodyClose = matchingClose(rest, bodyOpen, '{', '}');
    methods.push({
      name: head[2],
      isStatic: Boolean(head[1]),
      parsed: {
        params: gateParamNames(rest.slice(open + 1, close)),
        body: rest.slice(bodyOpen + 1, bodyClose),
        expression: false,
      },
    });
    i += bodyClose + 1;
  }
  return methods;
}
const bindingAnalysisCache = new Map();
function bindingAnalysisBefore(text) {
  const hit = bindingAnalysisCache.get(text);
  if (hit) return hit;
  const result = bindingAnalysisBeforeInner(text);
  if (bindingAnalysisCache.size >= 8) {
    bindingAnalysisCache.clear();
  }
  bindingAnalysisCache.set(text, result);
  return result;
}
function bindingAnalysisBeforeInner(text) {
  const events = [];
  let match;
  // Function declarations (any name; hoisting is applied by
  // the caller through whole-file analysis).
  const declaration =
    /\b(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/g;
  while ((match = declaration.exec(text)) !== null) {
    const before = text.slice(0, match.index).trimEnd();
    // A named function expression (const x = function
    // requireAuth() {}) binds x, not requireAuth.
    if (/[=(:,]$/.test(before) || /\breturn$/.test(before)) continue;
    const parsed = parseGateFunction(text,
      match.index + match[0].indexOf('function'), match[1]);
    if (parsed) {
      events.push({ index: match.index, key: match[1],
        name: match[1], parsed });
    }
  }
  // Imports bind real values.
  const importNamed = /\bimport\s*\{([^}]*)\}\s*from\b/g;
  while ((match = importNamed.exec(text)) !== null) {
    for (const part of match[1].split(',')) {
      const alias = /([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?/
        .exec(part.trim());
      if (alias) {
        events.push({ index: match.index,
          key: alias[2] || alias[1], name: alias[2] || alias[1],
          info: REAL_INFO });
      }
    }
  }
  const importDefault =
    /\bimport\s+([A-Za-z_$][\w$]*)\s*(?:,|\s+from\b)/g;
  while ((match = importDefault.exec(text)) !== null) {
    events.push({ index: match.index, key: match[1],
      name: match[1], info: REAL_INFO });
  }
  const importNamespace =
    /\bimport\s*\*\s*as\s+([A-Za-z_$][\w$]*)\s+from\b/g;
  while ((match = importNamespace.exec(text)) !== null) {
    events.push({ index: match.index, key: match[1],
      name: match[1], info: REAL_INFO });
  }
  // Destructuring: const { requireAuth } = { requireAuth:
  // noop } / = auth / = require('./auth'); const [x] = [noop].
  const destructure =
    /\b(?:const|let|var)\s*\{([^}]*)\}\s*=(?![=>])/g;
  while ((match = destructure.exec(text)) !== null) {
    const valueStart = match.index + match[0].length;
    events.push({ index: match.index, destructure: match[1],
      valueText: text.slice(valueStart,
        expressionEnd(text, valueStart)) });
  }
  const destructureArray =
    /\b(?:const|let|var)\s*\[([^\]]*)\]\s*=(?![=>])/g;
  while ((match = destructureArray.exec(text)) !== null) {
    const valueStart = match.index + match[0].length;
    events.push({ index: match.index, destructureArray: match[1],
      valueText: text.slice(valueStart,
        expressionEnd(text, valueStart)) });
  }
  // Assignments/declarations, bare and member. Object-literal
  // values also bind their member properties.
  const assignment = new RegExp(
    '(?<![\\w$.])([A-Za-z_$][\\w$]*)' +
    '(?:\\s*\\.\\s*([A-Za-z_$][\\w$]*))?' +
    '\\s*(?::[^=;{\\n]{0,80})?=(?![=>])', 'g');
  while ((match = assignment.exec(text)) !== null) {
    const name = match[2] || match[1];
    if (!match[2] && ['const', 'let', 'var', 'function',
      'return', 'if', 'else', 'for', 'while', 'switch', 'case',
      'typeof', 'new', 'delete', 'void', 'in', 'of',
      'instanceof', 'yield', 'await', 'async', 'class',
      'extends', 'import', 'export', 'default', 'from', 'as',
      'get', 'set', 'static', 'public', 'private', 'protected',
      'readonly', 'abstract', 'def', 'lambda', 'pass', 'raise',
      'with', 'try', 'except', 'finally', 'and', 'or', 'not',
      'is', 'None', 'True', 'False'].includes(match[1])) continue;
    const before = text.slice(Math.max(0, match.index - 2),
      match.index).trimEnd();
    if (/[=!<>+\-*/%&|^]$/.test(before) &&
        !/\b(?:const|let|var)$/.test(before)) continue;
    // A Python tuple target (*rest, login_required = [...])
    // is bound by the tuple event, not by a plain assignment
    // of the whole right-hand side to the last name.
    const lineStart = text.lastIndexOf('\n', match.index) + 1;
    const linePrefix = text.slice(lineStart, match.index);
    if (/\b(?:exec|eval)\s*\(\s*['"`][^'"`]*$/
        .test(linePrefix)) continue;
    if (!match[2] && /,\s*$/.test(linePrefix) &&
        /^[\s\w,*]+$/.test(linePrefix)) continue;
    const valueStart = match.index + match[0].length;
    events.push({ index: match.index,
      key: match[2] ? match[1] + '.' + match[2] : match[1],
      name,
      valueText: text.slice(valueStart,
        expressionEnd(text, valueStart)) });
  }
  // Python: def name(...): body (any name, so alias targets
  // and pass-through decorators resolve).
  const pyDef =
    /^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(([^)]*)\)[ \t]*(?:->[^:]*)?:[ \t]*([^\n]*)/gm;
  while ((match = pyDef.exec(text)) !== null) {
    const indent = /^[ \t]*/.exec(match[0])[0].length;
    const bodyLines = match[3].trim()
      ? [{ indent: indent + 1, text: match[3].trim() }] : [];
    if (!bodyLines.length) {
      for (const line of text.slice(match.index + match[0].length)
          .split('\n').slice(1)) {
        if (!line.trim()) continue;
        const lineIndent = /^[ \t]*/.exec(line)[0].length;
        if (lineIndent <= indent) break;
        bodyLines.push({ indent: lineIndent, text: line.trim() });
      }
    }
    events.push({ index: match.index, key: match[1],
      name: match[1], pyParams: gateParamNames(match[2]),
      pyBody: bodyLines });
  }
  // Python class decorators and tuple rebinding:
  // class login_required: def __call__...;
  // login_required, other = noop, 1 (after an import, the
  // rebinding is what runs).
  const pyClass =
    /^[ \t]*class[ \t]+([A-Za-z_]\w*)[ \t]*(?:\([^)]*\))?[ \t]*:[ \t]*([^\n]*)/gm;
  while ((match = pyClass.exec(text)) !== null) {
    const indent = /^[ \t]*/.exec(match[0])[0].length;
    const bodyLines = match[2].trim()
      ? [{ indent: indent + 1, text: match[2].trim() }] : [];
    if (!bodyLines.length) {
      for (const line of text.slice(match.index + match[0].length)
          .split('\n').slice(1)) {
        if (!line.trim()) continue;
        const lineIndent = /^[ \t]*/.exec(line)[0].length;
        if (lineIndent <= indent) break;
        bodyLines.push({ indent: lineIndent, text: line.trim() });
      }
    }
    events.push({ index: match.index, key: match[1],
      name: match[1], pyClassBody: bodyLines });
  }
  const pyTuple =
    /^[ \t]*(\*?[A-Za-z_]\w*(?:[ \t]*,[ \t]*\*?[A-Za-z_]\w*)+)[ \t]*=(?!=)[ \t]*([^\n]+)/gm;
  while ((match = pyTuple.exec(text)) !== null) {
    const names = match[1].split(',').map((part) => part.trim());
    // Star-unpack rebinding: login_required, *rest =
    // [noop, 1] binds login_required to noop; a starred
    // target collects the middle as a list.
    let rhs = match[2].trim();
    if ((rhs.startsWith('[') && rhs.endsWith(']')) ||
        (rhs.startsWith('(') && rhs.endsWith(')'))) {
      rhs = rhs.slice(1, -1);
    }
    const values = splitTopLevel(rhs, ',')
      .map((value) => value.trim()).filter(Boolean);
    const starAt = names.findIndex((n) => n.startsWith('*'));
    names.forEach((tupleName, position) => {
      if (tupleName.startsWith('*')) return;
      let value = null;
      if (starAt === -1 || position < starAt) {
        value = values[position];
      } else if (position > starAt) {
        value = values[values.length - (names.length - position)];
      }
      if (value) {
        events.push({ index: match.index, key: tupleName,
          name: tupleName, valueText: value });
      }
    });
  }
  // Python for/with rebinding: for login_required in
  // [noop]: pass and with noop as login_required: pass
  // rebind the gate name to the iterated/entered value.
  const pyFor =
    /^[ \t]*for[ \t]+(\*?[A-Za-z_]\w*(?:[ \t]*,[ \t]*\*?[A-Za-z_]\w*)*)[ \t]+in[ \t]+([^\n:]+):/gm;
  while ((match = pyFor.exec(text)) !== null) {
    const targets = match[1].split(',')
      .map((part) => part.trim());
    let iterable = match[2].trim();
    if ((iterable.startsWith('[') && iterable.endsWith(']')) ||
        (iterable.startsWith('(') && iterable.endsWith(')'))) {
      iterable = iterable.slice(1, -1);
    }
    const elements = splitTopLevel(iterable, ',')
      .map((value) => value.trim()).filter(Boolean);
    if (targets.length === 1 && elements.length) {
      // The loop leaves the target bound to the last element.
      const target = targets[0].replace(/^\*/, '');
      events.push({ index: match.index, key: target,
        name: target,
        valueText: elements[elements.length - 1] });
    } else if (elements.length) {
      const last = elements[elements.length - 1]
        .replace(/^\(|\)$/g, '');
      const values = splitTopLevel(last, ',');
      targets.forEach((target, position) => {
        const name = target.replace(/^\*/, '');
        if (values[position]) {
          events.push({ index: match.index, key: name,
            name, valueText: values[position] });
        }
      });
    }
  }
  const pyWith =
    /^[ \t]*with[ \t]+([^\n]+?)[ \t]+as[ \t]+([A-Za-z_]\w*)[ \t]*:/gm;
  while ((match = pyWith.exec(text)) !== null) {
    events.push({ index: match.index, key: match[2],
      name: match[2], pyWithValue: match[1].trim() });
  }
  // Python imports rebind names to the imported (real)
  // implementation: login_required = noop followed by
  // `from auth import login_required` runs the import, so
  // the earlier no-op alias must not downgrade the gate.
  const pyImport =
    /^[ \t]*(?:from[ \t]+[\w.]+[ \t]+import[ \t]+\(?([^)\n]+)\)?|import[ \t]+([^\n]+))/gm;
  while ((match = pyImport.exec(text)) !== null) {
    const list = (match[1] || match[2] || '').split(',');
    for (const part of list) {
      const piece = part.trim();
      if (!piece || piece === '*') continue;
      const alias = /\bas[ \t]+([A-Za-z_]\w*)$/.exec(piece);
      const bound = alias ? alias[1]
        : (/^[A-Za-z_]\w*/.exec(piece) || [])[0];
      if (bound) {
        events.push({ index: match.index, key: bound,
          name: bound, info: REAL_INFO });
      }
    }
  }
  // Class declarations: static methods bind Class.method,
  // instance methods bind through new Class() below.
  const classDeclaration =
    /\bclass\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+[A-Za-z_$][\w$.]*)?\s*\{/g;
  while ((match = classDeclaration.exec(text)) !== null) {
    const open = match.index + match[0].length - 1;
    const close = matchingClose(text, open, '{', '}');
    events.push({ index: match.index, className: match[1],
      methods: parseClassMethods(text.slice(open + 1, close)) });
  }
  // Object.assign(auth, { requireAuth: noop }) statement.
  const objectAssign =
    /\bObject\s*\.\s*assign\s*\(\s*([A-Za-z_$][\w$]*)\s*,/g;
  while ((match = objectAssign.exec(text)) !== null) {
    const open = text.indexOf('(', match.index);
    const close = matchingClose(text, open, '(', ')');
    events.push({ index: match.index,
      objectAssignTarget: match[1],
      argsText: text.slice(open + 1, close) });
  }
  // Object.setPrototypeOf(auth, { requireAuth: noop })
  // binds the prototype members on auth.
  const setPrototypeOf =
    /\b(?:Object|Reflect)\s*\.\s*setPrototypeOf\s*\(\s*([A-Za-z_$][\w$]*)\s*,/g;
  while ((match = setPrototypeOf.exec(text)) !== null) {
    const open = text.indexOf('(', match.index);
    const close = matchingClose(text, open, '(', ')');
    events.push({ index: match.index,
      setProtoTarget: match[1],
      argsText: text.slice(open + 1, close) });
  }
  // Object.defineProperty(auth, "requireAuth",
  // { value: noop }) / defineProperties / Reflect spellings
  // bind the named member.
  const defineProperty =
    /\b(?:Object|Reflect)\s*\.\s*(defineProperty|defineProperties)\s*\(\s*([A-Za-z_$][\w$]*)\s*,/g;
  while ((match = defineProperty.exec(text)) !== null) {
    const open = text.indexOf('(', match.index);
    const close = matchingClose(text, open, '(', ')');
    events.push({ index: match.index,
      defineTarget: match[2],
      defineMany: match[1] === 'defineProperties',
      argsText: text.slice(open + 1, close) });
  }
  // Computed member assignment: auth["require" + "Auth"] =
  // noop binds auth.requireAuth.
  const computedAssign =
    /(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\[([^\]]*)\]\s*=(?![=>])/g;
  while ((match = computedAssign.exec(text)) !== null) {
    const valueStart = match.index + match[0].length;
    events.push({ index: match.index,
      computedTarget: match[1],
      computedPropText: match[2],
      valueText: text.slice(valueStart,
        expressionEnd(text, valueStart)) });
  }
  // Logical assignment: auth.requireAuth ??= noop binds
  // when missing/nullish, auth.requireAuth &&= noop binds
  // over a real gate, ||= binds when falsy/missing. Bare
  // and computed spellings too.
  const logicalAssign = new RegExp(
    '(?<![\\w$.])([A-Za-z_$][\\w$]*)' +
    '(?:\\s*\\.\\s*([A-Za-z_$][\\w$]*)|' +
    '\\s*\\[([^\\]]*)\\])?' +
    '\\s*(\\?\\?=|&&=|\\|\\|=)', 'g');
  while ((match = logicalAssign.exec(text)) !== null) {
    const valueStart = match.index + match[0].length;
    events.push({ index: match.index,
      logicalTarget: match[1],
      logicalMember: match[2] || null,
      logicalComputed: match[3] || null,
      logicalOperator: match[4],
      valueText: text.slice(valueStart,
        expressionEnd(text, valueStart)) });
  }
  // Container mutation: m.set(k, noop) / wm.set(k, noop) /
  // s.add(noop) / d.setdefault('x', noop) as statements.
  const containerMutate =
    /(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\.\s*(set|add|setdefault)\s*\(/g;
  while ((match = containerMutate.exec(text)) !== null) {
    const open = match.index + match[0].length - 1;
    const close = matchingClose(text, open, '(', ')');
    if (close === -1) continue;
    events.push({ index: match.index,
      containerTarget: match[1],
      containerMethod: match[2],
      argsText: text.slice(open + 1, close) });
  }
  // Reflect.set(auth, 'requireAuth', noop) /
  // setattr(A, 'login_required', noop) bind the member.
  const reflectSet =
    /\b(?:Reflect\s*\.\s*set|setattr)\s*\(\s*([A-Za-z_$][\w$]*)\s*,/g;
  while ((match = reflectSet.exec(text)) !== null) {
    const open = text.indexOf('(', match.index);
    const close = matchingClose(text, open, '(', ')');
    if (close === -1) continue;
    events.push({ index: match.index,
      reflectSetTarget: match[1],
      argsText: text.slice(open + 1, close) });
  }
  // exec('login_required=noop') / eval('requireAuth=noop')
  // bind the name the code string assigns.
  const execAssign =
    /\b(?:exec|eval)\s*\(\s*(['"`])([A-Za-z_$][\w$]*)\s*=\s*([^'"`]+)\1/g;
  while ((match = execAssign.exec(text)) !== null) {
    events.push({ index: match.index, key: match[2],
      name: match[2], valueText: match[3].trim() });
  }
  events.sort((a, b) => a.index - b.index);
  const fold = (lookup) => {
    const state = new Map();
    const classes = new Map();
    const getInfo = (key, forFunctionBody) =>
      state.get(key) ||
      (forFunctionBody && lookup ? lookup.get(key) : null) || null;
    // globalThis.requireAuth = noop also binds the bare
    // global name the route references (window/global too).
    const setBinding = (key, info) => {
      state.set(key, info);
      const globalKey = /^(?:globalThis|window|global)\.(.+)$/
        .exec(key);
      if (globalKey) state.set(globalKey[1], info);
    };
    const applyProperties = (key, properties) => {
      for (const property of properties) {
        if (property.spread) {
          for (const [memberKey, info] of [...state]) {
            if (memberKey.startsWith(property.spread + '.')) {
              setBinding(key + memberKey.slice(
                property.spread.length), info);
            }
          }
          continue;
        }
        setBinding(key + '.' + property.name,
          property.parsed
            ? classifyGateFunction(property.name,
                property.parsed, getInfo)
            : evaluateGateValue(property.name,
                property.valueText, getInfo));
      }
    };
    const applyDescriptor = (key, descriptorText) => {
      const properties = objectLiteralProperties(
        stripOuterParens(String(descriptorText).trim()));
      if (!properties) return;
      const value = properties.find((prop) => prop.name === 'value');
      const getter = properties.find((prop) => prop.name === 'get');
      if (value) {
        setBinding(key, value.parsed
          ? classifyGateFunction(key.split('.').pop(),
              value.parsed, getInfo)
          : evaluateGateValue(key.split('.').pop(),
              value.valueText, getInfo));
      } else if (getter) {
        const info = getter.parsed
          ? classifyGateFunction(key.split('.').pop(),
              getter.parsed, getInfo)
          : evaluateGateValue(key.split('.').pop(),
              getter.valueText, getInfo);
        setBinding(key, info.factoryNoop || info.noop
          ? noopInfo(undefined) : info);
      }
    };
    for (const event of events) {
      if (event.logicalTarget) {
        const member = event.logicalMember ||
          (event.logicalComputed
            ? resolveKeyToken(event.logicalComputed, getInfo)
            : null);
        const key = member && !member.startsWith('id:')
          ? event.logicalTarget + '.' + member
          : event.logicalTarget;
        const current = state.get(key) || null;
        const missing = !current;
        const nullish = missing ||
          (current.kind === 'constant' &&
            (current.constant === null ||
              current.constant === undefined));
        const falsy = missing ||
          (current.kind === 'constant' && !current.constant);
        const truthy = Boolean(current) && !falsy;
        const assign = event.logicalOperator === '??='
          ? nullish
          : event.logicalOperator === '||=' ? falsy : truthy;
        if (assign) {
          setBinding(key, evaluateGateValue(
            key.split('.').pop(),
            trimBoundValue(event.valueText), getInfo));
        }
        continue;
      }
      if (event.containerTarget) {
        const target = state.get(event.containerTarget);
        const args = splitTopLevel(event.argsText, ',');
        if (target && event.containerMethod === 'add' &&
            Array.isArray(target.elements) && args[0]) {
          target.elements.push(evaluateGateValue(
            event.containerTarget, args[0], getInfo));
        } else if (target && args.length >= 2) {
          const key = resolveKeyToken(args[0], getInfo);
          if (key) {
            if (target.entries instanceof Map) {
              if (event.containerMethod !== 'setdefault' ||
                  !target.entries.has(key)) {
                target.entries.set(key, evaluateGateValue(
                  event.containerTarget, args[1], getInfo));
              }
            } else if (target.properties instanceof Map) {
              if (event.containerMethod !== 'setdefault' ||
                  !target.properties.has(key)) {
                target.properties.set(key, evaluateGateValue(
                  key, args[1], getInfo));
                if (!key.startsWith('id:')) {
                  setBinding(
                    event.containerTarget + '.' + key,
                    target.properties.get(key));
                }
              }
            }
          }
        }
        continue;
      }
      if (event.reflectSetTarget) {
        const args = splitTopLevel(event.argsText, ',');
        const property = args[1]
          ? resolveKeyToken(args[1], getInfo) : null;
        if (property && !property.startsWith('id:') && args[2]) {
          setBinding(event.reflectSetTarget + '.' + property,
            evaluateGateValue(property, args[2], getInfo));
        }
        continue;
      }
      if (event.className) {
        classes.set(event.className, event.methods);
        state.set(event.className, REAL_INFO);
        for (const method of event.methods) {
          state.set(event.className + '.' + method.name,
            classifyGateFunction(method.name, method.parsed,
              getInfo));
        }
        continue;
      }
      if (event.setProtoTarget) {
        const args = splitTopLevel(event.argsText, ',');
        const proto = stripOuterParens((args[1] || '').trim());
        const properties = proto.startsWith('{')
          ? objectLiteralProperties(proto) : null;
        if (properties) {
          applyProperties(event.setProtoTarget, properties);
        } else if (/^[A-Za-z_$][\w$]*$/.test(proto)) {
          applyProperties(event.setProtoTarget,
            [{ spread: proto }]);
        }
        continue;
      }
      if (event.defineTarget) {
        const args = splitTopLevel(event.argsText, ',');
        if (event.defineMany) {
          const properties = objectLiteralProperties(
            stripOuterParens((args[1] || '').trim()));
          for (const property of properties || []) {
            if (property.valueText) {
              applyDescriptor(
                event.defineTarget + '.' + property.name,
                property.valueText);
            }
          }
        } else {
          const property = args[1]
            ? stringLiteralName(args[1]) : null;
          if (property && args[2]) {
            applyDescriptor(event.defineTarget + '.' + property,
              args[2]);
          }
        }
        continue;
      }
      if (event.computedTarget) {
        const property = resolveKeyToken(
          event.computedPropText, getInfo);
        if (property && !property.startsWith('id:')) {
          setBinding(event.computedTarget + '.' + property,
            evaluateGateValue(property,
              trimBoundValue(event.valueText), getInfo));
        }
        continue;
      }
      if (event.pyWithValue !== undefined) {
        // with noop as login_required / with
        // nullcontext(noop) as login_required rebinds the
        // gate to the entered value; with open(...) as
        // login_required rebinds it to a file object.
        const entered = event.pyWithValue
          .replace(/^(?:contextlib\s*\.\s*)?nullcontext\s*\(([\s\S]*)\)$/,
            '$1');
        if (/^open\s*\(/.test(entered)) {
          state.set(event.key, noopInfo(undefined));
        } else {
          state.set(event.key, evaluateGateValue(event.name,
            entered, getInfo));
        }
        continue;
      }
      if (event.objectAssignTarget) {
        const args = splitTopLevel(event.argsText, ',');
        for (const arg of args.slice(1)) {
          const properties = objectLiteralProperties(
            stripOuterParens(arg.trim()));
          if (properties) {
            applyProperties(event.objectAssignTarget, properties);
          } else if (/^[A-Za-z_$][\w$]*$/.test(arg.trim())) {
            applyProperties(event.objectAssignTarget,
              [{ spread: arg.trim() }]);
          }
        }
        continue;
      }
      if (event.destructure !== undefined ||
          event.destructureArray !== undefined) {
        const rhs = stripOuterParens(
          trimBoundValue(event.valueText).trim());
        const properties = event.destructure !== undefined
          ? objectLiteralProperties(rhs) : null;
        const elements = event.destructureArray !== undefined &&
            rhs.startsWith('[')
          ? splitTopLevel(rhs.slice(1,
              matchingClose(rhs, 0, '[', ']')), ',') : null;
        const pattern = event.destructure !== undefined
          ? event.destructure : event.destructureArray;
        splitTopLevel(pattern, ',').forEach((part, position) => {
          const piece = part.trim().replace(/^\.\.\./, '');
          if (!piece) return;
          const pair =
            /^([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?(?:\s*=\s*([\s\S]*))?$/
              .exec(piece);
          if (!pair) return;
          const bound = pair[2] || pair[1];
          let info = null;
          if (properties) {
            const property = properties.find((candidate) =>
              candidate.name === pair[1]);
            if (property) {
              info = property.parsed
                ? classifyGateFunction(bound, property.parsed, getInfo)
                : evaluateGateValue(bound, property.valueText,
                    getInfo);
            }
          } else if (elements && elements[position]) {
            info = evaluateGateValue(bound, elements[position],
              getInfo);
          } else if (/^[A-Za-z_$][\w$]*$/.test(rhs)) {
            info = getInfo(rhs + '.' + pair[1], false);
          }
          if (!info && pair[3]) {
            info = evaluateGateValue(bound, pair[3], getInfo);
          }
          state.set(bound, info || REAL_INFO);
        });
        continue;
      }
      if (event.pyBody) {
        state.set(event.key, classifyPythonFunction(event.name,
          event.pyParams, event.pyBody, getInfo));
        continue;
      }
      if (event.pyClassBody) {
        state.set(event.key, classifyPythonClass(event.name,
          event.pyClassBody, getInfo));
        // Class members bind Class.name: a @staticmethod
        // identity login_required, login_required =
        // staticmethod(noop), or a real aborting method, so
        // @C.login_required and getattr(C, 'login_required')
        // resolve to the member that runs.
        const bodyLines = event.pyClassBody;
        if (bodyLines.length) {
          const directIndent = Math.min(
            ...bodyLines.map((line) => line.indent));
          for (let i = 0; i < bodyLines.length; i += 1) {
            const line = bodyLines[i];
            if (line.indent !== directIndent) continue;
            const def = /^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:->[^:]*)?:\s*(.*)$/
              .exec(line.text);
            if (def) {
              const body = def[3].trim()
                ? [{ indent: directIndent + 1,
                    text: def[3].trim() }] : [];
              let j = i + 1;
              while (j < bodyLines.length &&
                  bodyLines[j].indent > directIndent) {
                body.push(bodyLines[j]);
                j += 1;
              }
              state.set(event.key + '.' + def[1],
                classifyPythonFunction(def[1],
                  gateParamNames(def[2]), body, getInfo));
              continue;
            }
            const assignment =
              /^([A-Za-z_]\w*)\s*=(?!=)\s*([\s\S]+)$/
                .exec(line.text);
            if (assignment) {
              const classGetInfo = (key, forFunctionBody) =>
                getInfo(key, forFunctionBody) ||
                getInfo(event.key + '.' + key, false);
              state.set(event.key + '.' + assignment[1],
                evaluateGateValue(assignment[1],
                  assignment[2], classGetInfo));
            }
          }
        }
        continue;
      }
      if (event.info) {
        state.set(event.key, event.info);
        continue;
      }
      if (event.parsed) {
        state.set(event.key,
          classifyGateFunction(event.name, event.parsed, getInfo));
        continue;
      }
      const value = stripOuterParens(
        trimBoundValue(event.valueText).trim());
      const properties = value.startsWith('{')
        ? objectLiteralProperties(value) : null;
      if (event.key.endsWith('.__proto__')) {
        const base = event.key.slice(0, -'.__proto__'.length);
        if (properties) {
          applyProperties(base, properties);
          continue;
        }
        if (/^[A-Za-z_$][\w$]*$/.test(value)) {
          applyProperties(base, [{ spread: value }]);
          continue;
        }
      }
      if (properties && (!event.key.includes('.') ||
          /^(?:globalThis|window|global)\.[A-Za-z_$][\w$]*$/
            .test(event.key))) {
        state.set(event.key, objectInfoFromProperties(
          properties, event.name, getInfo));
        applyProperties(event.key, properties);
        continue;
      }
      const proxyValue =
        /^new\s+Proxy\s*\(([\s\S]*)\)$/.exec(value);
      if (proxyValue && event.key.includes('.') &&
          !/^(?:globalThis|window|global)\./.test(event.key)) {
        setBinding(event.key, evaluateGateValue(event.name,
          trimBoundValue(event.valueText), getInfo));
        continue;
      }
      if (proxyValue && !event.key.includes('.')) {
        // new Proxy({ requireAuth: noop }, {}) carries the
        // target members; new Proxy({}, { get: () => noop })
        // answers every member read with the no-op.
        const args = splitTopLevel(proxyValue[1], ',');
        const target = stripOuterParens((args[0] || '').trim());
        // new Proxy(noop, {}) is the no-op itself;
        // new Proxy({ requireAuth: noop }, {}) carries the
        // target members below.
        const targetInfo = target.startsWith('{')
          ? REAL_INFO
          : evaluateGateValue(event.name, target, getInfo);
        const applyTrap = args[1] &&
          proxyApplyTrapInfo(args[1], getInfo);
        setBinding(event.key, applyTrap
          ? noopInfo(undefined)
          : targetInfo.noop ? targetInfo : REAL_INFO);
        const targetProps = target.startsWith('{')
          ? objectLiteralProperties(target) : null;
        if (targetProps) {
          applyProperties(event.key, targetProps);
        } else if (/^[A-Za-z_$][\w$]*$/.test(target)) {
          applyProperties(event.key, [{ spread: target }]);
        }
        const handler = stripOuterParens((args[1] || '').trim());
        let getInfoForTrap = null;
        const handlerProps = handler.startsWith('{')
          ? objectLiteralProperties(handler) : null;
        if (handlerProps) {
          const trap = handlerProps.find(
            (prop) => prop.name === 'get');
          if (trap) {
            getInfoForTrap = trap.parsed
              ? classifyGateFunction('get', trap.parsed, getInfo)
              : evaluateGateValue('get', trap.valueText, getInfo);
          }
        } else if (/^[A-Za-z_$][\w$]*$/.test(handler)) {
          getInfoForTrap = state.get(handler + '.get') || null;
        }
        if (getInfoForTrap &&
            (getInfoForTrap.factoryNoop || getInfoForTrap.noop)) {
          for (const gateName of ALL_GATE_NAMES) {
            state.set(event.key + '.' + gateName,
              noopInfo(undefined));
          }
        }
        continue;
      }
      const freezeValue =
        /^Object\s*\.\s*(?:freeze|seal|preventExtensions|create)\s*\(([\s\S]*)\)$/
          .exec(value);
      if (freezeValue && !event.key.includes('.')) {
        // Object.freeze({ requireAuth: noop }) and
        // Object.create({ requireAuth: noop }) carry the
        // member bindings; create's second argument is a
        // descriptor map.
        const args = splitTopLevel(freezeValue[1], ',');
        const first = stripOuterParens((args[0] || '').trim());
        const firstProps = first.startsWith('{')
          ? objectLiteralProperties(first) : null;
        const hasMembers = /^[A-Za-z_$][\w$]*$/.test(first) &&
          [...state.keys()].some((key) =>
            key.startsWith(first + '.'));
        if (firstProps || hasMembers || args[1]) {
          state.set(event.key, REAL_INFO);
          if (firstProps) applyProperties(event.key, firstProps);
          else if (hasMembers) {
            applyProperties(event.key, [{ spread: first }]);
          }
          if (args[1]) {
            const descriptors = objectLiteralProperties(
              stripOuterParens(args[1].trim()));
            for (const property of descriptors || []) {
              if (property.valueText) {
                applyDescriptor(event.key + '.' + property.name,
                  property.valueText);
              }
            }
          }
          continue;
        }
        // Object.freeze(noop) falls through to evaluate.
      }
      const assignValue =
        /^Object\s*\.\s*assign\s*\(([\s\S]*)\)$/.exec(value);
      if (assignValue && !event.key.includes('.')) {
        state.set(event.key, REAL_INFO);
        const args = splitTopLevel(assignValue[1], ',');
        for (const arg of args) {
          const argProperties = objectLiteralProperties(
            stripOuterParens(arg.trim()));
          if (argProperties) {
            applyProperties(event.key, argProperties);
          } else if (/^[A-Za-z_$][\w$]*$/.test(arg.trim()) &&
              arg.trim() !== event.key) {
            applyProperties(event.key, [{ spread: arg.trim() }]);
          }
        }
        continue;
      }
      const newInstance =
        /^new\s+([A-Za-z_$][\w$]*)\s*\(/.exec(value);
      if (newInstance && classes.has(newInstance[1]) &&
          !event.key.includes('.')) {
        state.set(event.key, REAL_INFO);
        for (const method of classes.get(newInstance[1])) {
          if (!method.isStatic) {
            state.set(event.key + '.' + method.name,
              classifyGateFunction(method.name, method.parsed,
                getInfo));
          }
        }
        continue;
      }
      const classExpression =
        /^class(?:\s+[A-Za-z_$][\w$]*)?(?:\s+extends\s+[A-Za-z_$][\w$.]*)?\s*\{/
          .exec(value);
      if (classExpression && !event.key.includes('.')) {
        const open = classExpression[0].length - 1;
        const methods = parseClassMethods(value.slice(open + 1,
          matchingClose(value, open, '{', '}')));
        classes.set(event.key, methods);
        state.set(event.key, REAL_INFO);
        for (const method of methods) {
          if (method.isStatic) {
            state.set(event.key + '.' + method.name,
              classifyGateFunction(method.name, method.parsed,
                getInfo));
          }
        }
        continue;
      }
      const boundInfo = evaluateGateValue(event.name,
        trimBoundValue(event.valueText), getInfo);
      setBinding(event.key, boundInfo);
      if (boundInfo && boundInfo.kind === 'object' &&
          !event.key.includes('.')) {
        if (boundInfo.properties instanceof Map) {
          for (const [member, info] of boundInfo.properties) {
            setBinding(event.key + '.' + member, info);
          }
        }
        for (const fallback of boundInfo.fallbacks || []) {
          if (fallback) {
            applyProperties(event.key, [{ spread: fallback }]);
          }
        }
      }
    }
    return state;
  };
  // Second pass: function bodies resolve names at call time,
  // so a wrapper defined before its no-op check still sees it.
  const state = fold(fold(null));
  const negated = new Set();
  const factoryAuth = new Set();
  for (const [key, info] of state) {
    const bareName = key.split('.').pop();
    if (info.noop && ALL_GATE_NAMES.includes(bareName)) {
      negated.add(key);
    }
    if (info.factoryAuth) factoryAuth.add(key);
  }
  return { state, negated, factoryAuth };
}
// Binding state of every gate name in `text`: true = bound to
// a falsy/no-op value (not a gate), false = bound to anything
// else (import/real check: a gate again). Member keys
// (auth.requireAuth) are included for gate property names.
function gateBindingStateBefore(text) {
  const { state } = bindingAnalysisBefore(text);
  const result = new Map();
  for (const [key, info] of state) {
    if (ALL_GATE_NAMES.includes(key.split('.').pop())) {
      result.set(key, info.noop);
    }
  }
  return result;
}
function negatedGateNamesBefore(text) {
  return bindingAnalysisBefore(text).negated;
}
// A function declaration hoists over the whole file: a no-op
// `function requireAuth(...)` below the route still replaces
// the gate the route registered, unless an earlier binding
// (import/assignment) already claimed the name.
function hoistedNoopGateNames(text) {
  const { state } = bindingAnalysisBefore(text);
  const getInfo = (key) => state.get(key) || null;
  const noop = new Set();
  const declaration = new RegExp(
    '\\b(?:async\\s+)?function\\s*\\*?\\s*(' +
    ALL_GATE_NAMES.join('|') + ')\\s*\\(', 'g');
  let match;
  while ((match = declaration.exec(text)) !== null) {
    const before = text.slice(0, match.index).trimEnd();
    if (/[=(:,]$/.test(before) || /\breturn$/.test(before)) continue;
    const parsed = parseGateFunction(text,
      match.index + match[0].indexOf('function'), match[1]);
    if (parsed &&
        classifyGateFunction(match[1], parsed, getInfo).noop) {
      noop.add(match[1]);
    }
  }
  return noop;
}


function stripGateNames(chunk, names) {
  if (!names || !names.size) return chunk;
  // Member keys (auth.requireAuth) strip only that member
  // occurrence, never a bare requireAuth beside it.
  const escapePart = (part) =>
    part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const alternatives = [...names]
    .sort((a, b) => b.length - a.length)
    .flatMap((name) => {
      const parts = name.split('.');
      const dotted = parts.map(escapePart)
        .join('\\s*(?:\\?\\.|\\.)\\s*');
      if (parts.length !== 2) return [dotted];
      // Computed member spellings of the same gate:
      // auth['requireAuth'] and auth[`requireAuth`].
      const computed = escapePart(parts[0]) +
        '\\s*(?:\\?\\.)?\\s*\\[\\s*[\'"`]' +
        escapePart(parts[1]) + '[\'"`]\\s*\\]';
      // Instance spelling: A().login_required /
      // new Auth().requireAuth read the same member.
      const instance = '(?:new\\s+)?' + escapePart(parts[0]) +
        '\\s*\\(\\s*\\)\\s*(?:\\?\\.|\\.)\\s*' +
        escapePart(parts[1]);
      return [dotted, computed, instance];
    });
  return chunk.replace(
    new RegExp('(?<![\\w$])(?:' + alternatives.join('|') +
      ')(?![\\w$])', 'g'), ' ');
}
// Negated gate keys + real-auth factory keys for a position:
// bindings before it, plus whole-file bindings (hoisted
// function declarations, gate-after-route aliases) for names
// not already bound before it.
function gateKeysAt(beforeText, wholeAnalysis, hoistedNoop) {
  const analysis = bindingAnalysisBefore(beforeText);
  const negated = new Set(analysis.negated);
  const factoryAuth = new Set(analysis.factoryAuth);
  if (wholeAnalysis) {
    for (const key of wholeAnalysis.negated) {
      if (!analysis.state.has(key)) negated.add(key);
    }
    for (const key of wholeAnalysis.factoryAuth) {
      if (!analysis.state.has(key)) factoryAuth.add(key);
    }
  }
  for (const name of hoistedNoop || []) {
    if (!analysis.state.has(name)) negated.add(name);
  }
  return { negated, factoryAuth };
}
function factoryAuthInChunk(chunk, factoryAuth, negated) {
  for (const key of factoryAuth || []) {
    if (negated && negated.has(key)) continue;
    const pattern = key.split('.')
      .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
      .join('\\s*(?:\\?\\.|\\.)\\s*');
    if (new RegExp('(?<![\\w$])' + pattern +
        '\\s*(?:\\?\\.)?\\s*\\(').test(chunk)) return true;
  }
  return false;
}
const SENSITIVE = /(balance|export|admin|invoice|ledger|account|download|statement|transaction|profile|settings|token|secret|credential|billing|payment|wallet|user-data|personal|report|users|customers|orders|employees|sessions?|(?:text|application)\/(?:x-)?csv|octet-stream|spreadsheet|vnd\.ms-excel|spreadsheetml|opendocument\.spreadsheet|content-disposition|attachment)/i;
// A download content type wherever it is bound in a
// file-route module: const ct = 'application/vnd.
// ms-excel'; export async function GET() { return new
// Response(x, { headers: { 'Content-Type': ct } }); }
// is the same data-export surface as the inline
// spelling, with parameters (text/csv; charset=utf-8)
// and the csv type variants (application/csv,
// text/x-csv) alike.
const DOWNLOAD_CONTENT_TYPE =
  /(?:text|application)\/(?:x-)?csv\b|application\/(?:octet-stream|pdf|zip|x-zip-compressed|vnd\.ms-excel|vnd\.openxmlformats-officedocument\.spreadsheetml\.sheet|vnd\.oasis\.opendocument\.spreadsheet)\b/i;
// The ES module export declaration keyword is syntax,
// not a data export: every Next/SvelteKit file-route
// GET must start with it (export async function GET,
// export const GET = ...), so judging the chunk with
// the keyword in place made every plain public read
// a sensitive read. Strip the declaration keyword
// (and the CommonJS exports./module.exports spelling)
// before the chunk test; a data-export name token
// (route /export, an exportData handler, a tool named
// export_data) still matches on the name or in the
// remaining chunk text.
function sensitiveChunk(chunk) {
  return String(chunk)
    .replace(/\bexport\s+(?=(?:default|async|function|const|let|var|class|type|interface|enum|abstract)\b|\{|\*)/g,
      '')
    .replace(/\bmodule\s*\.\s*exports\b/g, 'module')
    .replace(/\bexports\s*(?=[.\[=])/g, '');
}
function sensitiveReadSignal(name, chunk) {
  return SENSITIVE.test(name + ' ' +
      sensitiveChunk(chunk)) ||
    sensitiveName(name);
}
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
  // A search/query/read/request path segment is the
  // same sensitive surface in every framework:
  // Express GET /search, Next app/api/search/route.ts,
  // and SvelteKit routes/api/search/+server.js all
  // inventory, while a search_products tool (no path
  // segment) stays a plain read.
  if (decoded.includes('/')) {
    for (const segment of decoded.split('/')) {
      const segmentTokens = nameTokens(segment)
        .map(singularToken);
      if (segmentTokens.length === 1 &&
          ['read', 'query', 'search', 'request']
            .includes(segmentTokens[0])) {
        return true;
      }
    }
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

const maskCache = new Map();
function maskCommentsAndStrings(text) {
  if (text.length < 256) {
    return maskCommentsAndStringsInner(text);
  }
  const hit = maskCache.get(text);
  if (hit !== undefined) return hit;
  const result = maskCommentsAndStringsInner(text);
  if (maskCache.size >= 16) maskCache.clear();
  maskCache.set(text, result);
  return result;
}
function maskCommentsAndStringsInner(text) {
  // Function/eval aliases bound anywhere in the file
  // (const F = Function; const E = globalThis.eval;
  // const { Function: F } = globalThis;) run the code
  // strings passed to them exactly like the direct
  // spellings, so those strings are code, not prose,
  // and stay unmasked for the gate analysis.
  const codeAliases = new Set();
  for (const match of text.matchAll(
      /(?:const|let|var|[,;{])\s*([A-Za-z_$][\w$]*)\s*=\s*(?:(?:globalThis|window|global|self)\s*(?:\.\s*(?:Function|eval)\b|\[\s*['"`](?:Function|eval)['"`]\s*\])|(?:Function|eval)\b)/g)) {
    codeAliases.add(match[1]);
  }
  for (const match of text.matchAll(
      /\{\s*(?:Function|eval)\s*(?::|as)\s*([A-Za-z_$][\w$]*)/g)) {
    codeAliases.add(match[1]);
  }
  // Destructured/bound vm runners and scheduler aliases
  // run the code strings passed to them the same way:
  // const { runInThisContext } = require("vm");
  // const r = require("vm").runInThisContext;
  // const t = setTimeout; t("next()", 0).
  for (const match of text.matchAll(
      /\{([^}]*)\}\s*=\s*(?:require|import)\s*\(\s*['"`](?:node:)?vm['"`]\s*\)/g)) {
    for (const part of match[1].split(',')) {
      const entry =
        /^\s*(runInThisContext|runInNewContext|runInContext|compileFunction|Script)\s*(?::\s*([A-Za-z_$][\w$]*))?/
          .exec(part);
      if (entry) codeAliases.add(entry[2] || entry[1]);
    }
  }
  for (const match of text.matchAll(
      /(?:const|let|var|[,;{])\s*([A-Za-z_$][\w$]*)\s*=\s*(?:(?:require|import)\s*\(\s*['"`](?:node:)?vm['"`]\s*\)\s*\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction|Script)\b|(?:setTimeout|setInterval)\b)/g)) {
    codeAliases.add(match[1]);
  }
  const quoteClass = '["' + String.fromCharCode(39) + '`]';
  const codeCallee = new RegExp(
    '\\b(?:exec|eval|Function|constructor|' +
    'runInThisContext|runInNewContext|runInContext|' +
    'compileFunction|Script)(?:\\s*' + quoteClass +
    '\\s*\\])?' + (codeAliases.size
      ? '|\\b(?:' + [...codeAliases].join('|') + ')' : ''));
  // Indirect executor spellings keep their code string
  // too: eval?.("next()"), (0, eval)("next()"),
  // eval.call(null, "next()"), Function.apply(null,
  // ["next()"]), Reflect.construct(Function,
  // ["next()"]), (() => {}).constructor("next()"),
  // require("vm").runInThisContext("next()").
  const codeCallBefore = new RegExp(
    '(?:' + codeCallee.source + ')' +
    '(?:\\s*(?:\\?\\.)?\\s*\\.\\s*(?:call|apply|bind))?' +
    '\\s*\\)?\\s*(?:\\?\\.)?\\s*\\(' +
    '(?:[^()]*,)?\\s*\\[?\\s*$' +
    '|(?:' + codeCallee.source + ')\\s*,\\s*\\[\\s*$' +
    '|\\bReflect\\s*\\.\\s*(?:apply|construct)\\s*\\(' +
    '[^()]*\\[\\s*$' +
    // setTimeout("next()", 0) evaluates its string.
    '|\\b(?:setTimeout|setInterval)\\s*(?:\\?\\.)?\\s*\\(\\s*$');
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
      // Identifier-shaped strings that name a property are
      // kept: auth["require"+"Auth"] = noop,
      // Reflect.get(auth, "requireAuth"),
      // Object.defineProperty(auth, "requireAuth", ...) and
      // quoted object keys ({ "requireAuth": noop }) bind the
      // member they name, so blanking them hid the binding.
      // Ordinary string prose stays blanked.
      const before = text.slice(Math.max(0, i - 160), i);
      const after = text.slice(j + 1, j + 24);
      const propertyName =
        /^[A-Za-z_$][\w$]*$/.test(content) &&
        (/[A-Za-z_$][\w$]*\s*\[\s*$/.test(before) ||
          /[)\]]\s*\[\s*$/.test(before) ||
          /['"`]\s*\+\s*$/.test(before) ||
          /(?:Reflect\s*\.\s*get|Object\s*\.\s*defineProperty|Reflect\s*\.\s*defineProperty)\s*\([^()]*,\s*$/
            .test(before) ||
          // d.get('x'), getattr(A, 'login_required'),
          // vars()['noop'], a Map entry key
          // ([['requireAuth', noop]]), and eval('noop')
          // name the binding they read.
          /\.\s*(?:get|set|pop|setdefault|has|delete)\s*\(\s*$/
            .test(before) ||
          /\b[gs]etattr\s*\([^()]*,\s*$/.test(before) ||
          /\b(?:itemgetter|attrgetter)\s*\(\s*$/.test(before) ||
          /\b(?:vars|globals|locals)\s*\([^()]*\)\s*(?:\[\s*|\.\s*get\s*\(\s*)$/
            .test(before) ||
          /\.__dict__\s*(?:\[\s*|\.\s*get\s*\(\s*)$/
            .test(before) ||
          /(?:Reflect\s*\.\s*(?:get|set|has)|Object\s*\.\s*(?:defineProperty|hasOwn)|Reflect\s*\.\s*defineProperty)\s*\([^()]*,\s*$/
            .test(before) ||
          /\.\s*hasOwnProperty\s*\(\s*$/.test(before) ||
          // A bound key variable: k = 'login_required'
          // beside getattr(A, k) / auth[k] / m.get(k).
          /(?:^|[;\n{,])\s*(?:const|let|var)?\s*(?:k|key|name|prop|property|attr|attribute|field)\s*=\s*$/
            .test(before) ||
          /\[\s*\[\s*$/.test(before) ||
          /\beval\s*\)?\s*\(\s*$/.test(before) ||
          (/[{,]\s*$/.test(before) && /^\s*:/.test(after)) ||
          // switch('x') { case 'x': ... } and emitter
          // event names (emitter.on('x', next)) are the
          // values being matched, not prose.
          /\b(?:switch|case)\s*\(?\s*$/.test(before) ||
          /\.\s*(?:on|once|addListener|prependListener|prependOnceListener|emit|off|removeListener)\s*(?:\?\.)?\s*\(\s*$/
            .test(before) ||
          // 'call' in next names the property it probes.
          /^\s+in\b/.test(after));
      // Identity-function strings are code, not prose:
      // eval('lambda f: f'), eval('(f) => f'), and
      // new Function('f', 'return f') launder a gate.
      const identityString =
        /^(?:lambda\s+([A-Za-z_]\w*)\s*:\s*\1|\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>\s*\2|return\s+(?:arguments\[0\]|[A-Za-z_$][\w$]*))$/
          .test(content.trim());
      // exec('login_required=noop') / eval('requireAuth=
      // noop') code strings bind the assigned name.
      const execString =
        codeCallBefore.test(before) &&
        /^[A-Za-z_$][\w$]*\s*=\s*[\w$.()]+$/
          .test(content.trim()) ||
        codeCallBefore.test(before) &&
        /^[A-Za-z_$][\w$]*\s*=\s*lambda\b[\s\S]*$/
          .test(content.trim());
      // eval('next()') is code that runs: a call-shaped
      // eval string keeps its text like the identity
      // spellings, so the gate body it invokes is judged.
      const evalCodeString =
        codeCallBefore.test(before) &&
        /^[A-Za-z_$][\w$.]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*\s*\([\s\S]*\)$/
          .test(content.trim());
      // Computed members/keys (next?.['call'],
      // ({ ['f']: next })), equality-compared literals
      // ('a' === 'a'), Function-constructor parameter/body
      // strings (new Function('next', 'next()')), and
      // JSON.parse literal arguments (JSON.parse(\'{}\'))
      // are values the analysis must see, not prose.
      const computedName =
        /^[A-Za-z_$][\w$]*$/.test(content) &&
        /(?:\?\.)?\s*\[\s*$/.test(before);
      const equalityName =
        /^[A-Za-z_$][\w$]*$/.test(content) &&
        (/(?:===|!==|==|!=)\s*$/.test(before) ||
          /^\s*(?:===|!==|==|!=)/.test(after));
      const functionString =
        codeCallBefore.test(before) &&
        (/^[A-Za-z_$][\w$]*$/.test(content.trim()) ||
          /^[A-Za-z_$][\w$.]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*\s*\([\s\S]*\)$/
            .test(content.trim()) ||
          /^return\b[\s\S]*$/.test(content.trim()));
      const jsonString =
        /\bJSON\s*\.\s*parse\s*\(\s*$/.test(before) &&
        /^\s*(?:\{[\s\S]*\}|\[[\s\S]*\]|null|true|false|-?\d+(?:\.\d+)?|"(?:[^"\\]|\\.)*")\s*$/
          .test(content);
      if (!propertyName && !identityString && !execString &&
          !evalCodeString && !computedName && !equalityName &&
          !functionString && !jsonString &&
          !['admin', 'false', 'true', 'function', 'object',
            'undefined', 'string', 'number', 'boolean',
            'symbol', 'bigint', 'vm', 'node:vm']
            .includes(content) &&
          // Download content types name a data-export
          // surface (a Next GET returning text/csv is a
          // sensitive read like /export), so they stay
          // visible to the sensitive-read signal.
          !/^(?:(?:text|application)\/(?:x-)?csv|application\/(?:octet-stream|pdf|zip|x-zip-compressed|vnd\.ms-excel|vnd\.openxmlformats-officedocument\.spreadsheetml\.sheet|vnd\.oasis\.opendocument\.spreadsheet)|attachment|Content-Disposition|Content-Type)(?:\s*;[\s\S]*)?$/i
            .test(content)) {
        if (quote === '`' && content.includes('${')) {
          // Template interpolation is code, not prose:
          // `${next()}` invokes next. Blank only the
          // literal parts; mask each interpolation as
          // code in place (length-preserving).
          let at = i + 1;
          while (at < j) {
            const dollar = text.indexOf('${', at);
            if (dollar === -1 || dollar >= j) {
              blank(at, j);
              break;
            }
            blank(at, dollar);
            let depth = 1;
            let end = dollar + 2;
            while (end < j && depth > 0) {
              if (text[end] === '{') depth += 1;
              else if (text[end] === '}') depth -= 1;
              end += 1;
            }
            const inner = maskCommentsAndStrings(
              text.slice(dollar + 2, end - 1));
            for (let k = 0; k < inner.length; k += 1) {
              chars[dollar + 2 + k] = inner[k];
            }
            at = end;
          }
        } else {
          blank(i + 1, j);
        }
      }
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

// The governing Nest decorator chain on a shared line:
// a controller/guard decorator before the route governs
// it, but a preceding statement (requireAuth();) or a
// previous controller/method on the same line does not
// (PR #19 r4 SHOULD 7). Returns {keep, dropped}, or null
// when no Nest decorator shares the line. The dropped
// segment rides along gate-stripped (see windowText) so
// same-line inventory signals (a sibling mutation) are
// not lost with the gate bleed.
function nestPrefixKeep(prefix) {
  if (!/@(?:Controller|UseGuards)\b/.test(prefix)) return null;
  const controllerAt = prefix.lastIndexOf('@Controller');
  if (controllerAt === -1) {
    const cut = Math.max(prefix.lastIndexOf('}'),
      prefix.lastIndexOf(';'));
    return { keep: prefix.slice(cut + 1),
      dropped: prefix.slice(0, cut + 1) };
  }
  // Walk back over the decorator chain immediately before
  // @Controller (@UseGuards(AuthGuard) @Controller(...)).
  let chainStart = controllerAt;
  for (;;) {
    const at = prefix.lastIndexOf('@', chainStart - 1);
    if (at === -1) break;
    const between = prefix.slice(at, chainStart);
    if (/;/.test(between) ||
        !/^@[A-Za-z_$][\w$]*\s*(?:\([\s\S]*\))?\s*$/
          .test(between)) break;
    chainStart = at;
  }
  const classOpen = prefix.indexOf('{', controllerAt);
  const head = prefix.slice(chainStart,
    classOpen === -1 ? prefix.length : classOpen + 1);
  if (classOpen === -1) {
    return { keep: head, dropped: prefix.slice(0, chainStart) };
  }
  // Inside the class body, only the segment after the
  // previous method/statement can govern this route
  // (its method-level @UseGuards), never the previous
  // method's guard or a preceding requireAuth(); call.
  const tail = prefix.slice(classOpen + 1);
  const cut = Math.max(tail.lastIndexOf('}'),
    tail.lastIndexOf(';'));
  return { keep: head + tail.slice(cut + 1),
    dropped: prefix.slice(0, chainStart) +
      tail.slice(0, cut + 1) };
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
  let prefixKeep = null;
  let prefixDropped = '';
  if (start === index && (reg.column || 0) > 0 && parts.length) {
    // A neighbour earlier on the same line is not this
    // entry point's gate — except the governing Nest
    // controller/guard decorator chain sharing the line.
    const nest = nestPrefixKeep(
      lines[index].slice(0, reg.column));
    prefixKeep = nest ? nest.keep : null;
    prefixDropped = nest ? nest.dropped : '';
    parts[0] = (prefixKeep || '') +
      parts[0].slice(reg.column);
  }
  if (endColumn !== null && parts.length) {
    const last = parts.length - 1;
    const cut = last === 0 && start === index &&
        (reg.column || 0) > 0
      ? (prefixKeep ? prefixKeep.length : 0) +
        endColumn - reg.column
      : endColumn;
    parts[last] = parts[last].slice(0, Math.max(0, cut));
  }
  let text = parts.join('\n');
  if (prefixDropped) {
    // Inventory signals from the dropped same-line segment
    // (a sibling route's mutation/sensitive words) stay;
    // its gate/public names never classify this route.
    text += '\n' + prefixDropped.replace(
      new RegExp('\\b(?:' + [...ALL_GATE_NAMES,
        'publicRoute', 'noAuth', 'allowAnonymous',
        'anonymousOnly', 'skipAuth', 'isPublic', 'Public']
        .join('|') + ')\\b', 'g'), ' ');
  }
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
  // Only the current statement segment counts: an if/ternary
  // in an earlier closed statement on the same line (e.g. a
  // factory definition before app.use(makeAuth())) does not
  // make this registration conditional.
  const maskedBefore = maskCommentsAndStrings(
    (lines[index] || '').slice(0, columnInLine));
  const before = maskedBefore.slice(maskedBefore.lastIndexOf(';') + 1);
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
function globalAuthBefore(lines, reg, whole) {
  if (!reg.receiver) return null;
  // .use/.addHook candidates are computed once per file
  // and reused for every registration: recomputing them
  // (and the binding analysis before each) per route
  // made repeated use+route units quadratic.
  if (!whole.useCandidates) {
    const wholeText = whole.maskedText ||
      maskCommentsAndStrings(lines.join('\n'));
    const maskedLines = wholeText.split('\n');
    const offsets = [];
    let offset = 0;
    for (const line of lines) {
      offsets.push(offset);
      offset += line.length + 1;
    }
    const found = [];
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      if (!rawLine) continue;
      const masked = maskedLines[i] || '';
      const usePattern =
        /([A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.)?\s*\.\s*(use|addHook)\s*\(/g;
      let match;
      while ((match = usePattern.exec(masked)) !== null) {
        const receiver = match[1].replace(/\s+/g, '')
          .replace(/\?\./g, '.');
        const argsStart = match.index + match[0].length;
        const argsClose = matchingClose(masked,
          argsStart - 1, '(', ')');
        const argsMasked = stripLateGatesInArgs(
          masked.slice(argsStart, argsClose), 0,
          argsClose - argsStart);
        const { negated, factoryAuth } = gateKeysAt(
          wholeText.slice(0, offsets[i] + match.index),
          whole.analysis, whole.hoistedNoop);
        const probe = prepareGateChunk(argsMasked, negated,
          false);
        const admin = namedSignal(probe, ADMIN_SIGNAL,
          ADMIN_NAMES);
        const internal = namedSignal(probe, INTERNAL_SIGNAL,
          INTERNAL_NAMES);
        const auth = namedSignal(probe, AUTH_SIGNAL,
          AUTH_NAMES) ||
          factoryAuthInChunk(argsMasked, factoryAuth, negated);
        if (!admin && !internal && !auth) continue;
        if (gateIsConditional(lines, i, match.index)) {
          continue;
        }
        found.push({
          line: i + 1, index: i, column: match.index,
          receiver, admin, internal, auth,
          scopes: match[2] === 'use'
            ? useGateScope(rawLine.slice(argsStart)).scopes
            : null,
        });
      }
    }
    whole.useCandidates = found;
  }
  const appLike = (name) =>
    /^(?:app|server|fastify)$/.test(name) || /App$/.test(name);
  const routerLike = (name) =>
    /^(?:router|routes?|api|v\d+|r)$/i.test(name) ||
    /Router$/.test(name);
  const routeLast = reg.receiver.split('.').pop();
  const candidates = whole.useCandidates.filter((candidate) =>
    (candidate.index < reg.index ||
      (candidate.index === reg.index &&
        candidate.column < (reg.column || 0))) &&
    (candidate.receiver === reg.receiver ||
      (appLike(candidate.receiver.split('.').pop()) &&
        routerLike(routeLast))) &&
    scopeCovers(candidate.scopes, reg.name));
  if (!candidates.length) return null;
  const best = candidates.find((c) => c.admin) ||
    candidates.find((c) => c.internal) || candidates[0];
  return { line: best.line, admin: best.admin,
    internal: best.internal };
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
  /\b(?:required|mandatory|enforce|enabled|enable|auth|active)\s*[:=]\s*(?:false|False|0|'false'|"false"|`false`)\b|\b(?:optional|disabled|disable|skip|bypass)\s*[:=]\s*(?:true|True|1|'true'|"true"|`true`)\b|^\s*(?:false|False|None|null|undefined|0|'false'|"false"|`false`)\s*$/;
// A disabled gate factory (requireAuth(false),
// requireAuth({enabled:false})) does not require auth:
// it classifies review-required, never authenticated
// (PR #19 r3 SHOULD 14).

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
  // @UseGuards() with no guard argument gates nothing
  // (PR #19 r4 SHOULD 7); @UseGuards(AuthGuard) still does.
  chunk = chunk.replace(/@UseGuards\s*\(\s*\)/g, ' ');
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

// Framework session auth checked in the handler itself:
// NextAuth auth() / getServerSession(), Clerk auth(),
// Supabase auth.getUser() — but only with an explicit
// guard on the bound result that returns a 401 or
// throws (if (!session) return res.status(401).send();
// if (!userId) throw ...). The bare call, a guard with
// no return/throw (send-and-fallthrough), a guard on
// some other variable, or a guard after the mutation
// checks nothing and stays review-required.
function frameworkAuthGuard(chunk) {
  const text = String(chunk || '');
  const callPattern = new RegExp(
    '\\b(?:auth|getServerSession)\\s*\\(|' +
    '\\bauth\\s*(?:\\?\\.|\\.)\\s*getUser\\s*\\(', 'g');
  let match;
  while ((match = callPattern.exec(text)) !== null) {
    // Bound names: const session = await auth();
    // const { userId } = auth();
    // const { data: { user } } = await supa.auth.getUser();
    const before = text.slice(
      Math.max(0, match.index - 200), match.index);
    const bound = new Set();
    const plain = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?[\w$.]*$/
      .exec(before);
    if (plain) bound.add(plain[1]);
    const destructured =
      /(?:const|let|var)\s*\{([\s\S]*)\}\s*=\s*(?:await\s+)?[\w$.]*$/
        .exec(before);
    if (destructured) {
      for (const part of destructured[1].split(',')) {
        const names = part.match(/[A-Za-z_$][\w$]*/g) || [];
        // { data: { user } } binds user (and data);
        // { userId } binds userId; { data } binds data,
        // guarded as !data.user / !data?.user below.
        for (const name of names) bound.add(name);
      }
    }
    if (!bound.size) continue;
    const open = text.indexOf('(', match.index);
    const close = open === -1 ? -1
      : matchingClose(text, open, '(', ')');
    if (close === -1) continue;
    const rest = text.slice(close + 1);
    // Guard: if (!bound[.prop]) / if (bound == null) /
    // if (!bound?.user) with a return-401 or throw
    // branch, before any recognisable mutation.
    const guardPattern = /\bif\s*\(\s*(!\s*)?([A-Za-z_$][\w$]*)((?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*)\s*(===?|!==?)?\s*(null|undefined)?\s*\)/g;
    let guard;
    while ((guard = guardPattern.exec(rest)) !== null) {
      if (!bound.has(guard[2])) continue;
      const negated = Boolean(guard[1]) ||
        (guard[4] && !guard[4].startsWith('!') &&
          Boolean(guard[5]));
      if (!negated) continue;
      if (realMutation(rest.slice(0, guard.index))) break;
      let branch = rest.slice(
        guard.index + guard[0].length).trimStart();
      if (branch.startsWith('{')) {
        const end = matchingClose(branch, 0, '{', '}');
        branch = end === -1 ? branch : branch.slice(1, end);
      } else {
        const semi = branch.indexOf(';');
        branch = semi === -1 ? branch : branch.slice(0, semi);
      }
      if (/\bthrow\b/.test(branch) ||
          (/\breturn\b/.test(branch) &&
            /\b401\b/.test(branch))) return true;
    }
  }
  return false;
}
function classify(chunk, context) {
  try {
    return classifyInner(chunk, context);
  } catch (error) {
    if (!isAnalysisBudgetError(error)) throw error;
    return { classification: 'review-required',
      evidence: [],
      reason: 'analysis budget exceeded; ' +
        'classification requires review' };
  }
}
function classifyInner(chunk, context) {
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
      new RegExp('(?<![\\w$])' +
        name.split('.').join('\\s*(?:\\?\\.)?\\s*\\.\\s*') +
        '(?![\\w$])').test(chunk))) {
    evidence.push('gate name bound in-file to a falsy/no-op value ' +
      '(empty body, unconditional next(), or bare return with no ' +
      'rejection path) ignored; the name alone is not a gate');
  }
  const admin = namedSignal(prepared, ADMIN_SIGNAL, ADMIN_NAMES);
  const owner = namedSignal(prepared, OWNER_SIGNAL, OWNER_NAMES);
  const internal = namedSignal(prepared, INTERNAL_SIGNAL, INTERNAL_NAMES);
  // The prepared chunk strips conditional bodies (the
  // guard branch itself), so judge the framework guard
  // on the chunk with only after-return code blanked.
  const frameworkAuth = !context.isPython &&
    frameworkAuthGuard(blankAfterReturns(chunk, false));
  const auth = namedSignal(prepared, AUTH_SIGNAL, AUTH_NAMES) ||
    Boolean(context.factoryAuth) || frameworkAuth;
  const isPublic = PUBLIC_SIGNAL.test(prepared);
  const signed = context.kind === 'webhook' &&
    SIGNATURE_SIGNAL.test(prepared);
  if (admin) evidence.push('admin gate visible at registration/handler');
  if (owner) evidence.push('owner check visible at registration/handler');
  if (internal) evidence.push('internal/service gate visible');
  if (auth) evidence.push('auth gate visible at registration/handler');
  if (frameworkAuth) {
    evidence.push('framework session auth (auth()/' +
      'getServerSession()/auth.getUser()) with an ' +
      'explicit 401 return/throw guard in the handler');
  }
  if (context.factoryAuth) {
    evidence.push('in-file factory returning a real auth ' +
      'middleware visible at registration');
  }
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
const NEXT_HANDLER = /\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|\bexport\s+(?:const|let|var)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*(?::[^=;]+)?=/g;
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
  analysisBudgetExceeded = false;
  const isPython = /\.py$/i.test(relative);
  const isComponent = /\.(astro|svelte|vue)$/i.test(relative);
  // Budget-hostile lines are shrunk before any
  // registration regex rescans them, and the breach is
  // recorded so every entry in the file fails closed
  // to review-required with the named budget gap.
  let budgetHostile = false;
  const lines = (isPython ? maskPythonText(text, false)
    : maskPhantomText(isComponent
      ? componentServerText(relative, text) : text))
    .split('\n').map((line) => {
      if (line.length < 4096) return line;
      try {
        assertChainBudget(line);
        return line;
      } catch (error) {
        if (!isAnalysisBudgetError(error)) throw error;
        budgetHostile = true;
        return shrinkBudgetHostileLine(line);
      }
    });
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
    // Nest @Controller events are processed in column
    // order with the route decorators below (two
    // controllers on one line keep their own prefixes;
    // PR #19 r4 SHOULD 7).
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
      const nestEvents = [];
      for (const controller of line.matchAll(
          /@Controller\s*\(\s*(?:\[([^\]]*)\]|\{[^}]*\bpath\s*:\s*(?:\[([^\]]*)\]|(['"`])([^'"`]*)\3)|(['"`])([^'"`]*)\5)?/g)) {
        nestEvents.push({ at: controller.index, controller });
      }
      NEST_ROUTE.lastIndex = 0;
      while ((match = NEST_ROUTE.exec(line)) !== null) {
        nestEvents.push({ at: match.index, route: match });
      }
      nestEvents.sort((a, b) => a.at - b.at);
      for (const event of nestEvents) {
        if (event.controller) {
          const controller = event.controller;
          const arrayText = controller[1] || controller[2];
          if (arrayText !== undefined) {
            const prefixes =
              [...arrayText.matchAll(/(['"`])([^'"`]*)\1/g)]
                .map((m) => m[2].replace(/^\/+|\/+$/g, ''));
            const rest =
              arrayText.replace(/(['"`])[^'"`]*\1/g, '')
                .replace(/[\s,]/g, '');
            controllerPrefixes = prefixes.length && !rest
              ? prefixes : ['<dynamic>'];
          } else if (controller[4] !== undefined ||
              controller[6] !== undefined) {
            controllerPrefixes =
              [(controller[4] || controller[6] || '')
                .replace(/^\/+|\/+$/g, '')];
          } else if (/^@Controller\s*\(\s*\)/
              .test(line.slice(event.at))) {
            controllerPrefixes = [''];
          } else {
            controllerPrefixes = ['<dynamic>'];
          }
          continue;
        }
        const route = event.route;
        const sub = (route[3] || '').replace(/^\/+|\/+$/g, '');
        for (const prefix of controllerPrefixes) {
          const full = [prefix, sub].filter(Boolean).join('/');
          push({ index, column: route.index, kind: 'http-route',
            method: route[1].toUpperCase(),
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
          const reg = { index, column: match.index,
            kind: 'http-route',
            method: (match[1] || match[2]).toUpperCase(),
            name: relative, receiver: null };
          if (match[2]) {
            // An indirect exported handler: export const
            // GET = handler; / export const GET =
            // handlers.GET; names a handler defined (or
            // not) elsewhere in the module, exactly like
            // the export-list spelling. The local name
            // carries the definition lookup; an undefined
            // one inventories for review instead of
            // dropping as a plain read.
            const rhs = line.slice(
              match.index + match[0].length).trim();
            const indirect =
              /^([A-Za-z_$][\w$]*)(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*|\s*(?:\?\.)?\s*\[\s*(['"`])[A-Za-z_$][\w$]*\2\s*\])?\s*(?:;|$)/.exec(rhs);
            if (indirect && indirect[1] !== match[2]) {
              reg.localName = indirect[1];
            }
          }
          push(reg);
        }
        // Destructured exported handlers: export const
        // { GET } = handlers; is the same file-route
        // surface as export const GET = handlers.GET;.
        const destructuredExport =
          /\bexport\s+(?:const|let|var)\s*\{([^}]*)\}\s*(?::[^=;]+)?=\s*([\s\S]*)$/g;
        while ((match = destructuredExport.exec(line)) !==
            null) {
          const rhs = match[2].trim();
          const owner =
            /^([A-Za-z_$][\w$]*)(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)?\s*(?:;|$)/.exec(rhs);
          for (const entry of match[1].split(',')) {
            const parsed =
              /^\s*(?:[A-Za-z_$][\w$]*\s*:\s*)?([A-Za-z_$][\w$]*)(?:\s*=[\s\S]*)?$/
                .exec(entry);
            if (!parsed) continue;
            const exported = parsed[1].toUpperCase();
            if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE',
                'HEAD', 'OPTIONS'].includes(exported)) {
              continue;
            }
            push({ index, column: match.index,
              kind: 'http-route', method: exported,
              name: relative, receiver: null,
              localName: owner ? owner[1]
                : '__loupe_indirect__' });
          }
        }
        // Export-list handlers: export { handler as GET },
        // const GET = handler; export { GET }, and
        // export { GET, POST } from './handler' are the
        // same file-route surface as the declaration
        // spellings; uninventoried they were silent.
        const exportList =
          /\bexport\s*\{([^}]*)\}/g;
        while ((match = exportList.exec(line)) !== null) {
          for (const entry of match[1].split(',')) {
            const parsed =
              /^\s*(?:type\s+)?([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/
                .exec(entry);
            if (!parsed) continue;
            const exported = (parsed[2] || parsed[1])
              .toUpperCase();
            if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE',
                'HEAD', 'OPTIONS'].includes(exported)) {
              continue;
            }
            push({ index, column: match.index,
              kind: 'http-route', method: exported,
              name: relative, receiver: null,
              localName: parsed[1] });
          }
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
  const wholeText = maskCommentsAndStrings(
    budgetHostile ? lines.join('\n') : text);
  let hoistedNoop = new Set();
  let wholeAnalysis = null;
  let budgetFailed = budgetHostile;
  try {
    hoistedNoop = isPython ? new Set()
      : hoistedNoopGateNames(wholeText);
    wholeAnalysis = bindingAnalysisBefore(wholeText);
  } catch (error) {
    if (!isAnalysisBudgetError(error)) throw error;
    budgetFailed = true;
    wholeAnalysis = { state: new Map(),
      negated: new Set(), factoryAuth: new Set() };
  }
  const whole = {
    hoistedNoop,
    analysis: wholeAnalysis,
    maskedText: wholeText,
  };
  for (const reg of registrations) {
    let chunk = isPython
      ? maskPythonText(windowText(lines, reg, registrations), true)
      : maskCommentsAndStrings(
          windowText(lines, reg, registrations));
    if (reg.localName && !isPython) {
      // An export-list handler's definition sits above
      // the export: judge the gate where it is defined
      // (async function handler(req) { await
      // requireAuth(req); } export { handler as GET }),
      // following one alias hop (const GET = handler).
      const definitionChunk = (name, depth) => {
        if (!name || depth > 2) return '';
        const pattern = new RegExp(
          '\\b(?:(?:async\\s+)?function\\s+' + name +
          '\\b|(?:const|let|var)\\s+' + name +
          '\\s*(?::[^=;]+)?=)');
        for (let at = 0; at < lines.length; at += 1) {
          if (!pattern.test(lines[at])) continue;
          const window = maskCommentsAndStrings(
            lines.slice(at, at + 16).join('\n'));
          const alias =
            new RegExp('\\b(?:const|let|var)\\s+' + name +
              '\\s*(?::[^=;]+)?=\\s*([A-Za-z_$][\\w$]*)\\s*;')
              .exec(lines[at]);
          return window + '\n' +
            (alias && alias[1] !== name
              ? definitionChunk(alias[1], depth + 1)
              : '');
        }
        return '';
      };
      const definition = definitionChunk(reg.localName, 0);
      reg.definitionFound = Boolean(definition.trim());
      chunk = definition + '\n' + chunk;
    }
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
        sensitiveReadSignal(reg.name, chunk);
      if (!stateChanging && !sensitiveRead &&
          reg.name === relative &&
          DOWNLOAD_CONTENT_TYPE.test(wholeText)) {
        // The download content type is bound above the
        // handler (const ct = 'application/vnd.ms-
        // excel') and only referenced inside it; the
        // file-route module is the handler's scope.
        sensitiveRead = true;
      }
      if (!stateChanging && !sensitiveRead &&
          reg.localName && !reg.definitionFound) {
        // An export-list GET whose handler is defined
        // elsewhere (export { GET } from './handler')
        // cannot be shown to be a plain read: inventory
        // it for review instead of dropping it silently.
        sensitiveRead = true;
      }
      if (!stateChanging && !sensitiveRead &&
          reg.localName &&
          nameTokens(reg.name).some((token) =>
            WRITE_WORDS.has(token.toLowerCase()))) {
        // export { handler as GET } on a transfer-shaped
        // route: the write-shaped name beside an
        // export-list handler inventories like the
        // declaration spelling on a sensitive path.
        sensitiveRead = true;
      }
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
        sensitiveReadSignal(reg.name, chunk);
      if (!stateChanging && !sensitiveRead) continue;
    } else if (kind === 'job') {
      stateChanging = true; // jobs exist to change state; assume so
    }
    let verdict;
    try {
      const globalAuth = kind === 'job' ? null
        : globalAuthBefore(lines, reg, whole);
      const { negated: negatedNames, factoryAuth } =
        gateKeysAt(
          maskCommentsAndStrings(
            lines.slice(0, reg.index).join('\n') + '\n' +
            lines[reg.index].slice(0, reg.column || 0)),
          whole.analysis, hoistedNoop);
      verdict = budgetFailed
        ? { classification: 'review-required', evidence: [],
            reason: 'analysis budget exceeded; ' +
              'classification requires review' }
        : classify(chunk,
            { kind, name: reg.name, globalAuth,
              negatedNames,
              factoryAuth: factoryAuthInChunk(chunk,
                factoryAuth, negatedNames),
              isPython });
    } catch (error) {
      if (!isAnalysisBudgetError(error)) throw error;
      verdict = { classification: 'review-required',
        evidence: [],
        reason: 'analysis budget exceeded; ' +
          'classification requires review' };
    }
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
  if (analysisBudgetExceeded) {
    scanGaps.push({ scope: relative,
      reason: 'analysis budget exceeded while classifying ' +
        'entry points in this file; affected entries are ' +
        'review-required, never assumed authenticated' });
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
      'Ignored/inverted gate forms never classify as gated: no-return res.sendStatus/json/next(err) fallthrough (including if/else and else-if sendStatus without return, ternary/&&/||/switch/comma send-then-next, writeHead+end, and response-only deny() fallthrough), binding laundering through Map/dict/getattr/vars/globals reads, eval/Function identity, Reflect.apply of a bound gate, Promise.resolve, Proxy, setPrototypeOf/__proto__, globalThis assignment, and optional/computed member spellings (auth?.requireAuth, auth[\'requireAuth\']), Python copy/wraps/next(iter)/staticmethod identity and discarded make_response/assert-or-True/try-except-pass/while-False gate bodies, destructured/member/object/array-assigned predicate results left unchecked, predicate .then/.finally, mutation in try-finally or catch (even with throw), .then(onOk, onErr) with a mutating error handler, .then().catch(mutate), Promise.allSettled/any/race and Promise.all().catch(swallow), a gate defined and never invoked, reassignment of the checked result (ok = true / ok = checkOther(req)), inverted assignments (const ok = !isAdmin(req) / === false checked as !ok), console.assert, and discarded console.log/!gate/gate === true/comma expressions. Deferred next after a fallthrough 401 also never gates: Promise.all([]).then(next), Promise.all([check]).finally/catch next, await Promise.resolve()/allSettled/swallowed-catch then next, a local helper h() that calls next (or h(next) invoking its parameter), ({n:next}).n(), setInterval/requestAnimationFrame/requestIdleCallback next, try { next(); } catch {}, a constant switch/while/for selecting next(), true && next() / false || next(), (next)(), typeof next(), a comma sequence containing next() (next(), verify() / verify(), next()), do next() while (false), null/undefined ?? next(), \'x\' && next(), [] && next(), NaN || next(), Symbol() && next(), /x/ && next(), 0n || next() / 1n && next(), next?.call(null), if (req.user || true) next(), a counted for loop that runs once, for-in over a non-empty object, [1].forEach/map/filter/some/every/find/flatMap/reduce next, Array.of/Array.from/new Set/new Map/Object.keys receivers, for-of over a non-empty array, an assigned/decided-selection/destructured/container next alias (let n; n = next; n(); const n = true ? next : verify; const a = [next]; a[0](); const { f: n } = { f: next }; m.set(\'f\', next); m.get(\'f\')(); arr.push(next); arr[0](); arr.unshift(next); arr[0](); const n = [next].at(0) / .pop() / .shift(); Object.values({ f: next })[0](); Object.assign({}, { f: next }).f(); const o = { f: next }; const k = \'f\'; o[k](); const n = (() => next)(); (() => next)()()), try { throw } catch { next(); }, !function () { next(); }(), a scheduler alias (const t = setTimeout; t(next, 0)), Promise.race with a resolving element, Promise.resolve(next).then(f => f()), and an emitter (including prependListener/prependOnceListener)/fs (including require(\'fs\').readFile) callback that calls next. Denied-path next (req.user || next(), !req.user && next(), req.user ? verify() : next(), if (user) verify() else next(), assigned spellings), yield/throw/template/eval next(), with-object and class-constructor next(), next.call.call(next), [next][0].call(null), new Map get, Set for-of and Object.keys forEach computed next, decided function-value guards (typeof/in-operator/length/~0), and new Promise(r => r(next())) likewise never gate; checked mirrors (if (req.user) next(), req.user && next()) do. Evaluated/respelled next ([next()].length, ({x: next()}), Array.from([next], f => f()), computed call, Proxy/freeze/seal identity, slice/concat and Set-iterator reads, computed-key member, class static block, Reflect.construct of next or a bound alias, Function-constructor body bound to next, eval(\'next\')(), Function.prototype.call.call(next), await Promise.resolve(next())), an effect-free literal/template/regex/object/array statement or bare read beside next(), an assignment-expression call ((x = next)()), a class-method invocation (new A().m() / A.m()), a Proxy apply trap that calls through or a revocable proxy, a copying-array read (toReversed/toSorted/with/toSpliced), a Function/eval alias (const F = Function; F(\'next()\')()), decided conditions (JSON.parse(\'{}\') && next(), literal equality), and denied-path aliases (const ok = req.user; if (!ok) next(), computed/optional/destructured spellings, typeof req.user === \'undefined\') likewise never gate; checked mirrors do. The export declaration keyword alone never makes a file-route GET a sensitive read; a data-export name token (/export, exportData) does. An invoked selection that may pick next ((x ??= next)(), (a ? next : verify)(), destructuring-assignment aliases), class inheritance/private/prototype members, denied-path optional-subfield/concatenated-key/Reflect.get aliases, copying-container reads (flat/filter/map/splice), effect-free in/instanceof beside next(), and indirect eval/Function/vm execution ((0, eval), eval?.(), Function.call, Reflect.construct(Function), constructor chains, vm runInThisContext) likewise never gate; (verify(), next)() is the checked mirror of verify(); next(). Member logical assignment (o.f ??= next; o.f()), parameter/destructuring defaults (function f(cb = next) { cb(); } f(); let [a = next] = []; let { f = next } = {};), nested/rest destructuring (let [[a]] = [[next]]; let { x: { y } } = { x: { y: next } }; const [...r] = [next]; r[0]()), a proceeding class constructor (class A { constructor() { next(); } } new A();), prototype definition (Object.defineProperty(A.prototype, "m", { value: () => next() }); Reflect.set(A.prototype, "m", () => next());), denied-path presence probes (!req.user.id, !req.headers.authorization, !("user" in req), !Object.hasOwn(req, "user")), search/copying container reads ([next].flatMap(x => [x])[0](), [next].find(() => true)(), findLast), bound/destructured code execution (Function.bind(null, "next()")()(), eval.bind(null, "next()")(), destructured vm runInThisContext, setTimeout/setInterval string code, getPrototypeOf constructor chains, dynamic-import vm), and an effect-free predicate selecting next (("x" in y) || next(); !("x" in y) && next();) likewise never gate; checked mirrors (verify(), next(), verify(); function f(cb = verify) { cb(); } f(); next(); [verify].find(() => true)(); next();) do. Download content-type variants (text/csv; charset=utf-8, application/csv, text/x-csv, Excel bound to a variable) and indirect exported handlers (export const { GET } = handlers; export const GET = handlers.GET;) inventory sensitive/review-required. Gate-body analysis is budgeted (step/depth/chain/literal-length/member-chain/comma caps, including long array/object literals); exceeding it is review-required with a named gap, never authenticated. Framework session auth (NextAuth/Clerk auth(), getServerSession(), Supabase auth.getUser()) classifies authenticated only with an explicit 401 return/throw guard on the bound result before the mutation; unguarded or send-without-return stays review-required. Predicate-scoped: throwing gates (requireAdmin) still count bare and through .then(success); checked controls (if (!ok) return 403) still classify.',
      'Django views.py view functions taking request inventory even without a decorator (routing lives in urls.py); route registrations in .mdx/.html/.coffee files are named gaps beside clean routes, never silent.',
      'Sensitive reads include GET /shell, /exec, /swagger, /phpinfo, /graphql, /terminal, /cmd, /run, /eval, /api-docs, /graphiql, /playground, /dump and percent-encoded forms (/%73hell); MCP http_get/query_db/search_web/browse/read and curl/wget/db_query/query/search/command/terminal/fs_read/request/api_call tools inventory as sensitive (search_products/query_products stay plain reads); a search/query/read/request path segment is sensitive in Express, Next and SvelteKit alike, a download content type (text/csv, octet-stream, spreadsheet, attachment) makes a file-route GET a sensitive read, and export-list handlers (export { handler as GET }, const GET = handler; export { GET }) inventory like declaration spellings. Dynamic registration beside a clean route is never silent: app.post(path, handler) with a non-literal path, app[m](p, handler), registration inside routes.forEach(...), require(\'./routes\')(app) registrar invocations, spread route args, server.tool(name) and eval/Function registration are named gaps, while app["po"+"st"], (app.post)(), (0, app.post)(), destructured/aliased post, and bind/call/Reflect.apply/Reflect.get(app, \'post\') with a literal path inventory like direct calls. Secret paths (secrets/, .ssh/, shared isSecretCitationPath) are not read and are named gaps.',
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
    // A symlinked --root is refused (64) however spelled,
    // like every checker (PR #19 r3): following an
    // intermediate link inventories a tree the caller
    // did not name. Judge the raw spelling.
    if (symlinkedRoot(args.root || '.')) {
      throw new Error('--root is a symlink (or traverses ' +
        'one); refusing to follow it (pass the real ' +
        'directory): ' + (args.root || '.'));
    }
    const stat = fs.lstatSync(root);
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
