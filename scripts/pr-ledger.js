#!/usr/bin/env node
'use strict';

// PR-drive ledger: cross-round memory for the loupe-pr drive loop.
//
//   node scripts/pr-ledger.js validate <ledger.json>
//   node scripts/pr-ledger.js check <ledger.json> --root <repo> --base <ref>
//   node scripts/pr-ledger.js --self-test
//
// A drive loop that re-derives its state from chat every round will
// re-file rejected findings, oscillate, and quietly widen its scope.
// The ledger (.loupe/pr-ledger.json in the reviewed repo — private,
// gitignored, never committed or quoted in PR comments) is the single
// cross-round record: stable entry ids, status open / fixed /
// rejected (with reason) / deferred (with reason + revisit trigger),
// append-only per-round history, the declared scope globs, and the
// blocking count of every round. A rejected entry may only be
// re-opened with new evidence recorded on the transition.
//
// check is the mechanical gate before a round is reported:
//   - oscillation detectors: blocking count non-decreasing across the
//     last 3 rounds, the same entry open for 3 rounds, an entry fixed
//     twice — each means stop and escalate to the human, not round N+1;
//   - scope guard: git diff against --base (plus untracked files)
//     must stay inside the declared scope globs;
//   - convergence: converged only when the latest round reports zero
//     blocking, no entry is open, no detector fired, scope is
//     clean, and pr.baseRef plus the latest round's headSha are
//     recorded (without them the --base cross-check has nothing
//     to check against: --base HEAD diffs the head against
//     itself and converges over an empty scope). Missing either
//     is an incomplete gap, never converged. Hitting maxRounds
//     without that is capped, NOT converged,
//     and is reported as such — never as clean.
//
// Exit codes (shared Loupe checker contract): 0 converged/clean,
// 1 gate (oscillation, scope violation, open blocking, capped),
// 10 incomplete (no rounds recorded, scope not checked, deferrals or
// fix-pin waivers outstanding, open non-blocking entries),
// 64 invalid usage/input. Zero rounds inspected is incomplete, never
// clean. See docs/variant-sweep-pr-drive.md.

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const {
  FINGERPRINT_ID, validateVariantFields,
} = require('./findings');
const {
  CONTROL_OR_BIDI, isPlainObject, isRepoRelativePath,
  unknownKeyErrors: unknownKeyErrorsRaw,
  cliGate, isMatchAllPattern, parseJsonStrict,
} = require('./lib');

// Unknown field names are attacker-controlled text and may be
// secret-shaped; report them by count, never echoed (the lib
// helper names each key, so wrap it here until lib redacts).
function unknownKeyErrors(record, allowedInput, label) {
  const raw = unknownKeyErrorsRaw(record, allowedInput, label);
  if (!raw.length) return raw;
  const allowed = allowedInput instanceof Set
    ? allowedInput : new Set(allowedInput);
  return [label + ': ' + raw.length + ' unknown field(s) ' +
    '(names redacted; allowed: ' + [...allowed].join(', ') + ')'];
}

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

const CONTROL_OR_BIDI_GLOBAL = new RegExp(CONTROL_OR_BIDI.source, 'gu');
function cleanName(value) {
  return String(value).replace(CONTROL_OR_BIDI_GLOBAL, '\ufffd');
}

const STATUSES = new Set(['open', 'fixed', 'rejected', 'deferred']);
const SEVERITIES = new Set([
  'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO',
  'blocker', 'major', 'minor', 'note', 'Must', 'Should', 'Nice',
]);
const ENTRY_ID = /^[a-z0-9][a-z0-9._/-]{0,127}$/;
const MAX_ENTRIES = 10000;
const MAX_ROUNDS = 1000;
const MAX_FILE_BYTES = 10 * 1024 * 1024;
// Allowed status transitions. Rejected may only return via open with
// new evidence; fixed may only return via open (a regression), never
// silently become rejected. Same-status repeats record "still so in
// round N".
const TRANSITIONS = {
  open: new Set(['open', 'fixed', 'rejected', 'deferred']),
  fixed: new Set(['fixed', 'open']),
  rejected: new Set(['rejected', 'open']),
  deferred: new Set(['deferred', 'open', 'fixed', 'rejected']),
};

function checkString(errors, value, label, max = 10000) {
  if (typeof value !== 'string' || !value.trim()) {
    errors.push(label + ' must be a non-empty string');
  } else if (value.length > max) {
    errors.push(label + ' exceeds ' + max + ' characters');
  } else if (CONTROL_OR_BIDI.test(value)) {
    errors.push(label + ' must not contain control or bidi characters');
  }
}

// A scope glob may negate: "!src/secret.js" excludes that
// path from an otherwise in-scope tree (a changed secret
// file is then a scope violation, never silently in
// scope). The negated pattern is judged like a positive
// one; a lone "!" or "!!" negates nothing and is invalid.
function isScopeGlob(value) {
  if (typeof value !== 'string' || !value || value.length > 500) return false;
  if (value.startsWith('!')) {
    return value.length > 1 && !value.startsWith('!!') &&
      isScopeGlob(value.slice(1));
  }
  // Bound glob->regex complexity like boundaries: few ** segments,
  // and few single stars overall/per segment — *a repeated 30 times
  // in one segment compiles to nested [^/]* backtracking (ReDoS)
  // against a long non-matching path. Conservative rejection: a
  // scope glob needing more stars is rewritten narrower.
  if ((value.match(/\*\*/g) || []).length > 4) return false;
  if ((value.match(/\*/g) || []).length > 8) return false;
  if (value.split('/').some((part) =>
    (part.match(/\*/g) || []).length > 2)) return false;
  if (/[\0-\x20\x7f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\\]/.test(value)) {
    return false;
  }
  if (value.startsWith('/') || value.endsWith('/')) return false;
  // ** must be a whole segment: "src/**b" would silently match across
  // directories in a way the author did not declare.
  return value.split('/').every((part) => part && part !== '.' &&
    part !== '..' && (!part.includes('**') || part === '**'));
}

// Zero-dependency glob: ** crosses directories, * and ? stay inside one
// path segment. A pattern without "/" matches a root-level path only;
// write **/*.md to mean Markdown anywhere. Exactness beats convenience
// here — this is a scope guard, not a search box.
function globToRegExp(glob) {
  let source = '^';
  for (let i = 0; i < glob.length; i += 1) {
    const char = glob[i];
    if (char === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          source += '(?:.*/)?';
          i += 2;
        } else {
          source += '.*';
          i += 1;
        }
      } else {
        source += '[^/]*';
      }
    } else if (char === '?') {
      source += '[^/]';
    } else {
      source += char.replace(/[.+^${}()|[\]]/g, '\\$&');
    }
  }
  return new RegExp(source + '$');
}

// Compiled once per glob, not once per file: 200 globs x 20000
// files recompiling was ~11s of pure regex construction.
const globCache = new Map();
function compiledGlob(glob) {
  if (!globCache.has(glob)) {
    if (globCache.size >= 1000) globCache.clear();
    globCache.set(glob, globToRegExp(glob));
  }
  return globCache.get(glob);
}
function matchGlob(glob, file) {
  return compiledGlob(glob).test(file);
}
// A changed file must be one canonical repository-relative
// spelling: "src/../etc/passwd" textually matches "src/**"
// while naming a file outside the scope, and "src/./a.js",
// "src//a.js", "./src/a.js", an absolute path, a backslash
// traversal, or a percent-encoded separator/dot
// ("src/%2e%2e/etc") is likewise not the in-scope file it
// spells. Such entries are scope violations, never clean.
// Ordinary filename characters (space, #, %, :, ?) stay
// literal and recordable.
function isCanonicalChangedFile(file) {
  if (typeof file !== 'string' || !file || file.length > 1024) {
    return false;
  }
  if (CONTROL_OR_BIDI.test(file) || file.includes('\\')) return false;
  if (/%(?:2e|2f|5c|00)/i.test(file)) return false;
  if (file.startsWith('/') || file.endsWith('/')) return false;
  return file.split('/').every((part) =>
    part && part !== '.' && part !== '..');
}
// Declared scope is judged again here, not only in
// validateLedger: analyzeLedger called directly with an
// invalid scope ("!!src/**", "! src/secret.js", a lone "!",
// duplicates, no positive glob) must never converge — a
// spaced/double negation silently excludes nothing, so the
// secret file it meant to exclude would read in scope.
function isValidScopeGlobs(globs) {
  return Array.isArray(globs) && globs.length >= 1 &&
    globs.length <= 200 &&
    globs.every((glob) => isScopeGlob(glob)) &&
    globs.some((glob) => !glob.startsWith('!')) &&
    new Set(globs).size === globs.length;
}
// In scope means some positive glob matches and no
// negation glob excludes the file.
function scopeMatches(globs, file) {
  let positive = false;
  for (const glob of globs) {
    if (glob.startsWith('!')) {
      if (compiledGlob(glob.slice(1)).test(file)) return false;
    } else if (compiledGlob(glob).test(file)) {
      positive = true;
    }
  }
  return positive;
}
// pr.baseRef must name the base branch, never the head
// itself: "HEAD" (or @, refs/heads/HEAD, origin/HEAD,
// HEAD~1) diffs the head against itself and converges
// over an empty scope, so it is invalid recorded state,
// not a base.
function isHeadRef(value) {
  if (typeof value !== 'string') return false;
  const text = value.trim();
  return /^(?:@|HEAD(?:[~^]\d*)?|refs\/heads\/HEAD|origin\/HEAD|refs\/remotes\/[^/]+\/HEAD)$/
    .test(text);
}

function validateEntry(entry, index, maxRound) {
  const label = 'entries[' + index + ']';
  if (!isPlainObject(entry)) return [label + ' must be an object'];
  const errors = unknownKeyErrors(entry, new Set([
    'id', 'title', 'blocking', 'severity', 'status', 'fingerprint',
    'file', 'reason', 'revisitWhen', 'firstSeenRound', 'lastSeenRound',
    'history', 'fixPin', 'fixPinWaiver', 'variantOf', 'family',
    'variant_query',
  ]), label);
  if (typeof entry.id !== 'string' || !ENTRY_ID.test(entry.id) ||
      entry.id.split('/').some((part) => !part || part === '.' || part === '..')) {
    errors.push(label + ': id must be a stable slug (lowercase letters, ' +
      'digits, ".", "_", "-", "/"; derive it once, never renumber)');
  }
  checkString(errors, entry.title, label + ': title', 1000);
  if (typeof entry.blocking !== 'boolean') {
    errors.push(label + ': blocking must be true or false');
  } else if (!entry.blocking &&
      ['CRITICAL', 'HIGH', 'Must', 'blocker', 'major']
        .includes(entry.severity)) {
    errors.push(label + ': a ' + entry.severity + ' entry cannot be ' +
      'blocking: false; severity that high blocks by definition');
  }
  if (entry.severity !== undefined && !SEVERITIES.has(entry.severity)) {
    errors.push(label + ': severity must be one of ' + [...SEVERITIES].join(', '));
  }
  if (!STATUSES.has(entry.status)) {
    errors.push(label + ': status must be one of ' + [...STATUSES].join(', '));
  }
  if (entry.fingerprint !== undefined &&
      (typeof entry.fingerprint !== 'string' ||
       !FINGERPRINT_ID.test(entry.fingerprint))) {
    errors.push(label + ': fingerprint must be a loupe-<16 hex> fingerprint');
  }
  if (entry.file !== undefined && !isRepoRelativePath(entry.file)) {
    errors.push(label + ': file must be a canonical repository-relative path');
  }
  if (['rejected', 'deferred'].includes(entry.status)) {
    checkString(errors, entry.reason, label + ': reason (required when ' +
      entry.status + ')');
  } else if (entry.reason !== undefined) {
    checkString(errors, entry.reason, label + ': reason');
  }
  if (entry.status === 'deferred') {
    checkString(errors, entry.revisitWhen,
      label + ': revisitWhen (a deferral without a trigger is a burial)');
  } else if (entry.revisitWhen !== undefined) {
    checkString(errors, entry.revisitWhen, label + ': revisitWhen');
  }
  for (const field of ['firstSeenRound', 'lastSeenRound']) {
    if (!Number.isInteger(entry[field]) || entry[field] < 1 ||
        entry[field] > maxRound) {
      errors.push(label + ': ' + field + ' must be a recorded round ' +
        '(1-' + maxRound + ')');
    }
  }
  if (Number.isInteger(entry.firstSeenRound) &&
      Number.isInteger(entry.lastSeenRound) &&
      entry.lastSeenRound < entry.firstSeenRound) {
    errors.push(label + ': lastSeenRound must be >= firstSeenRound');
  }
  // History is the audit trail the detectors read: append-only,
  // round-ordered, and consistent with the entry's current status.
  if (!Array.isArray(entry.history) || !entry.history.length ||
      entry.history.length > MAX_ROUNDS) {
    errors.push(label + ': history must be a non-empty array of ' +
      '{round, status} transitions');
  } else {
    let previous = null;
    entry.history.forEach((step, stepIndex) => {
      const stepLabel = label + '.history[' + stepIndex + ']';
      if (!isPlainObject(step)) {
        errors.push(stepLabel + ' must be an object');
        return;
      }
      errors.push(...unknownKeyErrors(step, new Set(
        ['round', 'status', 'note', 'newEvidence']), stepLabel));
      if (!Number.isInteger(step.round) || step.round < 1 ||
          step.round > maxRound) {
        errors.push(stepLabel + ': round must be a recorded round (1-' +
          maxRound + ')');
      }
      if (!STATUSES.has(step.status)) {
        errors.push(stepLabel + ': status must be one of ' +
          [...STATUSES].join(', '));
      }
      if (step.note !== undefined) checkString(errors, step.note, stepLabel + ': note');
      if (step.newEvidence !== undefined) {
        checkString(errors, step.newEvidence, stepLabel + ': newEvidence');
      }
      if (previous) {
        if (Number.isInteger(step.round) && Number.isInteger(previous.round) &&
            step.round < previous.round) {
          errors.push(stepLabel + ': history rounds must not go backwards');
        }
        if (STATUSES.has(previous.status) && STATUSES.has(step.status) &&
            !TRANSITIONS[previous.status].has(step.status)) {
          errors.push(stepLabel + ': transition ' + previous.status +
            ' -> ' + step.status + ' is not allowed (re-open first)');
        }
        if (previous.status === 'rejected' && step.status === 'open' &&
            (typeof step.newEvidence !== 'string' || !step.newEvidence.trim())) {
          errors.push(stepLabel + ': a rejected entry may not be ' +
            're-filed without newEvidence naming what changed');
        }
        if (previous.status === 'fixed' && step.status === 'open' &&
            (typeof step.note !== 'string' || !step.note.trim())) {
          errors.push(stepLabel + ': re-opening a fixed entry (a ' +
            'regression) requires a note saying what came back');
        }
      }
      previous = step;
    });
    const first = entry.history[0];
    const last = entry.history[entry.history.length - 1];
    // An entry born fixed/rejected/deferred has no open round
    // recorded: the finding was never on the books as open, so
    // its disposition is unauditable (a fix/rejection invented
    // at write time converges exactly like a real one).
    if (isPlainObject(first) && STATUSES.has(first.status) &&
        first.status !== 'open') {
      errors.push(label + ': history must start open; an entry ' +
        'born ' + first.status + ' records no open round — record ' +
        'the round it was found open, then its disposition');
    }
    if (isPlainObject(first) && first.round !== entry.firstSeenRound) {
      errors.push(label + ': firstSeenRound must equal the first history round');
    }
    if (isPlainObject(last)) {
      if (last.status !== entry.status) {
        errors.push(label + ': status must equal the last history status');
      }
      if (Number.isInteger(last.round) &&
          Number.isInteger(entry.lastSeenRound) &&
          entry.lastSeenRound < last.round) {
        errors.push(label + ': lastSeenRound must be >= the last history round');
      }
    }
  }
  // Fix pin: a fix is only proven when a test fails on the pre-fix
  // code and passes after. A waiver is possible (docs/config-only
  // fixes) but explicit, and check reports it as incomplete.
  const everFixed = Array.isArray(entry.history) &&
    entry.history.some((step) => isPlainObject(step) && step.status === 'fixed');
  if (entry.fixPin !== undefined && entry.fixPinWaiver !== undefined) {
    errors.push(label + ': fixPin and fixPinWaiver are mutually exclusive');
  }
  if (entry.fixPin !== undefined) {
    if (!isPlainObject(entry.fixPin)) {
      errors.push(label + ': fixPin must be an object {test, failsOnPreFix}');
    } else {
      errors.push(...unknownKeyErrors(entry.fixPin, new Set(
        ['test', 'failsOnPreFix', 'command']), label + '.fixPin'));
      checkString(errors, entry.fixPin.test, label + ': fixPin.test', 1000);
      if (entry.fixPin.failsOnPreFix !== true) {
        errors.push(label + ': fixPin.failsOnPreFix must be true — run ' +
          'the test against the pre-fix code and record that it failed ' +
          'for the right reason before claiming the fix');
      }
      if (entry.fixPin.command !== undefined) {
        checkString(errors, entry.fixPin.command, label + ': fixPin.command', 1000);
      }
    }
  }
  if (entry.fixPinWaiver !== undefined) {
    checkString(errors, entry.fixPinWaiver, label + ': fixPinWaiver');
  }
  if (everFixed && entry.fixPin === undefined &&
      entry.fixPinWaiver === undefined) {
    errors.push(label + ': a fixed entry requires a fixPin (test that ' +
      'fails on pre-fix code) or an explicit fixPinWaiver');
  }
  errors.push(...validateVariantFields(entry, label, entry.fingerprint || null));
  return errors;
}

function validateLedger(doc) {
  if (!isPlainObject(doc)) return ['ledger document must be a JSON object'];
  const errors = unknownKeyErrors(doc, new Set([
    'version', 'maxRounds', 'pr', 'scope', 'rounds', 'entries',
  ]), 'ledger document');
  if (doc.version !== 1) errors.push('version must be 1');
  if (doc.maxRounds !== undefined &&
      (!Number.isInteger(doc.maxRounds) || doc.maxRounds < 1 ||
       doc.maxRounds > 50)) {
    errors.push('maxRounds must be an integer 1-50');
  }
  if (doc.pr !== undefined) {
    if (!isPlainObject(doc.pr)) {
      errors.push('pr must be an object');
    } else {
      errors.push(...unknownKeyErrors(doc.pr, new Set(
        ['number', 'url', 'baseRef', 'headRef']), 'pr'));
      if (doc.pr.number !== undefined &&
          (!Number.isInteger(doc.pr.number) || doc.pr.number < 1)) {
        errors.push('pr.number must be a positive integer');
      }
      for (const field of ['url', 'baseRef', 'headRef']) {
        if (doc.pr[field] !== undefined) {
          checkString(errors, doc.pr[field], 'pr.' + field, 1000);
        }
      }
      if (isHeadRef(doc.pr.baseRef)) {
        errors.push('pr.baseRef must name the base branch, not ' +
          'HEAD; checking against HEAD diffs the head against ' +
          'itself and empties the scope guard');
      }
    }
  }
  if (doc.scope !== undefined) {
    if (!isPlainObject(doc.scope) || !Array.isArray(doc.scope.globs) ||
        !doc.scope.globs.length || doc.scope.globs.length > 200 ||
        doc.scope.globs.some((glob) => !isScopeGlob(glob)) ||
        !doc.scope.globs.some((glob) =>
          typeof glob === 'string' && !glob.startsWith('!')) ||
        new Set(doc.scope.globs).size !== doc.scope.globs.length) {
      errors.push('scope.globs must be 1-200 unique repository-relative ' +
        'globs (** crosses directories, * stays in one segment, ' +
        '!pattern excludes; at least one positive glob)');
    }
    errors.push(...unknownKeyErrors(doc.scope, new Set(['globs', 'note']),
      'scope'));
    if (isPlainObject(doc.scope) && doc.scope.note !== undefined) {
      checkString(errors, doc.scope.note, 'scope.note');
    }
  }
  if (!Array.isArray(doc.rounds) || doc.rounds.length > MAX_ROUNDS) {
    errors.push('rounds must be an array of {round, blocking} records');
    return errors;
  }
  doc.rounds.forEach((round, index) => {
    const label = 'rounds[' + index + ']';
    if (!isPlainObject(round)) {
      errors.push(label + ' must be an object');
      return;
    }
    errors.push(...unknownKeyErrors(round, new Set(
      ['round', 'blocking', 'headSha']), label));
    if (round.round !== index + 1) {
      errors.push(label + ': round must be ' + (index + 1) +
        ' (rounds are sequential from 1, never renumbered)');
    }
    if (!Number.isInteger(round.blocking) || round.blocking < 0 ||
        round.blocking > MAX_ENTRIES) {
      errors.push(label + ': blocking must be a non-negative integer ' +
        '(blocking findings open at the end of the round)');
    }
    if (round.headSha !== undefined &&
        (typeof round.headSha !== 'string' ||
         !/^[0-9a-f]{7,64}$/.test(round.headSha))) {
      errors.push(label + ': headSha must be a hex commit id');
    }
  });
  if (!Array.isArray(doc.entries) || doc.entries.length > MAX_ENTRIES) {
    errors.push('entries must be an array of at most ' + MAX_ENTRIES);
    return errors;
  }
  const seenIds = new Set();
  const seenFingerprints = new Set();
  doc.entries.forEach((entry, index) => {
    errors.push(...validateEntry(entry, index, doc.rounds.length));
    if (!isPlainObject(entry)) return;
    if (typeof entry.id === 'string') {
      if (seenIds.has(entry.id)) errors.push('entries[' + index + ']: duplicate id');
      seenIds.add(entry.id);
    }
    if (typeof entry.fingerprint === 'string') {
      if (seenFingerprints.has(entry.fingerprint)) {
        errors.push('entries[' + index + ']: duplicate fingerprint');
      }
      seenFingerprints.add(entry.fingerprint);
    }
  });
  return errors;
}

function fixedTransitions(entry) {
  let count = 0;
  let previous = null;
  for (const step of entry.history) {
    if (step.status === 'fixed' && previous !== 'fixed') count += 1;
    previous = step.status;
  }
  return count;
}

// Pure analysis; the CLI supplies changedFiles from git (null when the
// scope guard was not run, which is itself incomplete).
function analyzeLedger(doc, options = {}) {
  const changedFiles = options.changedFiles === undefined
    ? null : options.changedFiles;
  const maxRounds = doc.maxRounds === undefined ? 10 : doc.maxRounds;
  const rounds = doc.rounds;
  const currentRound = rounds.length;
  const latestBlocking = currentRound ? rounds[currentRound - 1].blocking : null;
  const escalations = [];
  if (currentRound >= 3) {
    const [a, b, c] = rounds.slice(-3).map((round) => round.blocking);
    if (c > 0 && a <= b && b <= c) {
      escalations.push({
        detector: 'blocking-non-decreasing-3-rounds',
        detail: 'blocking count ' + a + ' -> ' + b + ' -> ' + c +
          ' across rounds ' + (currentRound - 2) + '-' + currentRound +
          '; the loop is not converging — escalate to the human',
      });
    }
  }
  for (const entry of doc.entries) {
    if (entry.status === 'open' &&
        currentRound - entry.firstSeenRound + 1 >= 3) {
      escalations.push({
        detector: 'open-3-rounds',
        entry: entry.id,
        detail: entry.id + ' has been open since round ' +
          entry.firstSeenRound + ' (now round ' + currentRound +
          '); fix it, reject it with a reason, defer it with a ' +
          'trigger, or escalate — do not carry it silently',
      });
    }
    if (fixedTransitions(entry) >= 2) {
      escalations.push({
        detector: 'fixed-twice',
        entry: entry.id,
        detail: entry.id + ' was fixed, came back, and was fixed ' +
          'again; the root cause or the fix pin is wrong — escalate ' +
          'and sweep variants before another round',
      });
    }
  }
  const scopeGlobs = doc.scope ? doc.scope.globs : null;
  const validScope = isValidScopeGlobs(scopeGlobs);
  const scopeViolations = Array.isArray(changedFiles) && validScope
    ? changedFiles.filter((file) =>
        !isCanonicalChangedFile(file) ||
        !scopeMatches(scopeGlobs, file))
      .map(cleanName).sort()
    : Array.isArray(changedFiles)
      ? changedFiles.filter((file) => !isCanonicalChangedFile(file))
        .map(cleanName).sort()
      : [];
  const hiddenFiles = (options.hiddenFiles || []).map(cleanName).sort();
  const ignoredAll = (options.ignoredFiles || []).map(cleanName).sort();
  const ignoredFiles = ignoredAll.slice(0, 100);
  const dirtySubmodules = (options.dirtySubmodules || [])
    .map(cleanName).sort();
  const openBlocking = doc.entries
    .filter((entry) => entry.status === 'open' && entry.blocking)
    .map((entry) => entry.id);
  const openNonBlocking = doc.entries
    .filter((entry) => entry.status === 'open' && !entry.blocking)
    .map((entry) => entry.id);
  const deferred = doc.entries
    .filter((entry) => entry.status === 'deferred').map((entry) => entry.id);
  const waivers = doc.entries
    .filter((entry) => entry.fixPinWaiver !== undefined &&
      entry.history.some((step) => step.status === 'fixed'))
    .map((entry) => entry.id);
  const gaps = [];
  // Broad = matches everything, lib semantics: every segment
  // wild (*, **, ?*, *?, **/?*, **/*? ...), any brace
  // alternative. A scope guard that cannot fail is not a guard.
  const broadScope = validScope
    ? scopeGlobs.filter((glob) => !glob.startsWith('!') &&
        isMatchAllPattern(glob))
    : [];
  if (scopeGlobs && !validScope) {
    gaps.push('declared scope globs are invalid (1-200 unique ' +
      'repository-relative globs, at least one positive, ' +
      '!pattern excludes with no space or doubled "!"); an ' +
      'invalid scope guard cannot pass');
  }
  if (broadScope.length) {
    gaps.push('scope glob "' + broadScope.join('", "') + '" matches ' +
      'everything; a scope guard that cannot fail is not a guard — ' +
      'declare the actual scope');
  }
  if (!currentRound) gaps.push('no rounds recorded — nothing inspected');
  const hasBaseRef = Boolean(doc.pr &&
    typeof doc.pr.baseRef === 'string' && doc.pr.baseRef.trim() &&
    !isHeadRef(doc.pr.baseRef));
  const hasHeadSha = currentRound > 0 &&
    typeof rounds[currentRound - 1].headSha === 'string' &&
    /^[0-9a-f]{7,64}$/.test(rounds[currentRound - 1].headSha);
  if (!hasBaseRef) {
    gaps.push('pr.baseRef not recorded (or recorded as HEAD) — ' +
      'the --base cross-check ' +
      'has nothing to check against, so an empty-scope --base ' +
      'HEAD cannot be told from a real base; record pr.baseRef ' +
      'before claiming convergence');
  }
  if (currentRound > 0 && !hasHeadSha) {
    gaps.push('latest round headSha not recorded — the ledger ' +
      'cannot be tied to the head being checked; record ' +
      'rounds[' + (currentRound - 1) + '].headSha before ' +
      'claiming convergence');
  }
  if (changedFiles === null) {
    gaps.push('scope guard not run (pass --root and --base)');
  } else if (!scopeGlobs) {
    gaps.push('no declared scope globs — scope guard cannot pass');
  }
  if (changedFiles !== null && !Array.isArray(changedFiles)) {
    gaps.push('changedFiles is not a list — scope guard cannot pass');
  }
  if (hiddenFiles.length) {
    gaps.push('skip-worktree/assume-unchanged file(s) hide ' +
      'working-tree modifications from the scope guard: ' +
      hiddenFiles.slice(0, 20).join(', ') +
      (hiddenFiles.length > 20
        ? ' (+' + (hiddenFiles.length - 20) + ' more)' : '') +
      '; clear the bit (git update-index --no-skip-worktree / ' +
      '--no-assume-unchanged) and re-run — convergence cannot ' +
      'be claimed over files git was told not to look at');
  }
  if (ignoredAll.length) {
    gaps.push('gitignored file(s) present that the scope guard ' +
      'cannot see in git diff, so it cannot tell pre-existing ' +
      'from modified during the drive: ' +
      ignoredAll.slice(0, 20).join(', ') +
      (ignoredAll.length > 20
        ? ' (+' + (ignoredAll.length - 20) + ' more)' : '') +
      '; convergence cannot be claimed over uninspected ' +
      'ignored content (only inert files inside dependency/' +
      'build artifact trees are excluded; source/secret/' +
      'executable-shaped files are named wherever they hide)');
  }
  if (dirtySubmodules.length) {
    gaps.push('submodule(s) with internal changes or ' +
      'uninitialized/unreadable worktrees the scope guard ' +
      'cannot inspect: ' + dirtySubmodules.slice(0, 20).join(', ') +
      (dirtySubmodules.length > 20
        ? ' (+' + (dirtySubmodules.length - 20) + ' more)' : '') +
      '; clean or commit inside the submodule and re-run');
  }
  if (options.ledgerTracked) {
    escalations.push({
      detector: 'ledger-tracked',
      detail: 'the ledger is tracked by git; it lists unfixed defects ' +
        'and rejected findings — keep it private under .loupe/',
    });
  }
  const converged = currentRound > 0 && latestBlocking === 0 &&
    !openBlocking.length && !openNonBlocking.length &&
    !escalations.length && !scopeViolations.length &&
    !hiddenFiles.length && !ignoredAll.length &&
    !dirtySubmodules.length && hasBaseRef && hasHeadSha &&
    Array.isArray(changedFiles) && validScope && !broadScope.length;
  const capped = !converged && currentRound >= maxRounds;
  const partial = Boolean(deferred.length || waivers.length || gaps.length ||
    openNonBlocking.length || ignoredAll.length ||
    dirtySubmodules.length);
  let exitCode = 0;
  if (escalations.length || scopeViolations.length ||
      openBlocking.length || capped ||
      (latestBlocking !== null && latestBlocking > 0)) {
    exitCode = 1;
  } else if (!converged || partial) {
    exitCode = 10;
  }
  return {
    converged,
    capped,
    header: converged
      ? (partial
          ? 'rounds complete but NOT fully converged — deferrals/' +
            'waivers outstanding, name them; never report as clean'
          : 'converged — latest round zero blocking, no open entries, ' +
            'scope clean')
      : capped
        ? 'capped at ' + maxRounds + ' rounds, NOT converged — list ' +
          'what remains and ask the human; never report as clean'
        : 'NOT converged',
    rounds: currentRound,
    maxRounds,
    latestBlocking,
    escalations,
    scopeViolations,
    hiddenFiles,
    ignoredFiles,
    ignoredCount: ignoredAll.length,
    dirtySubmodules,
    changedFiles: changedFiles ? changedFiles.length : null,
    openBlocking,
    openNonBlocking,
    deferred,
    fixPinWaivers: waivers,
    gaps,
    exitCode,
  };
}

function loadLedger(file) {
  let raw;
  try {
    const stat = fs.lstatSync(file);
    if (!stat.isFile()) return { doc: null, errors: ['not a regular file'] };
    if (stat.size > MAX_FILE_BYTES) {
      return { doc: null, errors: ['file exceeds ' + MAX_FILE_BYTES + ' bytes'] };
    }
    raw = fs.readFileSync(file, 'utf8');
  } catch (error) {
    return { doc: null, errors: [error.message] };
  }
  let doc;
  try {
    doc = parseJsonStrict(raw);
  } catch (error) {
    return { doc: null, errors: [error.message] };
  }
  return { doc, errors: validateLedger(doc) };
}

// The reviewed repo's .git/config is attacker-controlled input:
// core.fsmonitor / core.hooksPath in a crafted config execute on
// stock git diff/ls-files, and filter.<driver>.clean executes
// when git diff hashes a worktree file that .gitattributes
// assigns to that driver. Neutralize the dangerous config keys
// on every invocation and scrub environment that could redirect
// git at another repo/index/config. System config is ignored;
// the user's global config is left alone (their environment) —
// except filter drivers, which are enumerated from the merged
// config (local + global + includes) and overridden to `cat`
// for every invocation, so no config-defined command runs.
// Reading config does not execute filters; the enumerated
// values (the commands) are parsed for keys only, never logged.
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
// `git config --null --get-regexp` emits "key\nvalue\0" entries.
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
    // A driver name that cannot be spelled safely in a -c key
    // cannot be overridden reliably: fail closed rather than
    // run git with a live filter command.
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
    // Exit 1 is "no matches". Anything else (not a repo,
    // malformed config, oversized config) fails closed: git
    // must not touch the worktree with unenumerated filters.
    if (error.status !== 1) {
      throw new Error('could not enumerate git filter drivers ' +
        'for --root; refusing to run git against an ' +
        'uninspected config');
    }
  }
  return [...GIT_SAFE_CONFIG, ...filterOverrideArgs(drivers)];
}
function gitText(root, args) {
  return execFileSync('git', [...gitSafeArgs(root), '-C', root, ...args],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env: gitEnv() });
}
// execFileSync error messages embed the full command line
// (filter driver names included); never surface them raw.
function safeErrorMessage(error) {
  const message = String((error && error.message) || error);
  return message.startsWith('Command failed')
    ? 'git command failed' : message;
}
function gitFiles(root, args) {
  return gitText(root, args).split('\0').filter(Boolean);
}

// --root must be the repository toplevel: from a subdirectory,
// git diff/ls-files only see that subtree, so untracked or
// changed files elsewhere are invisible and the guard converges
// over a partial view.
function assertRepoToplevel(root) {
  // A final-component symlinked --root is refused (64 via the
  // CLI catch), like the other checkers: the realpath compare
  // below would happily converge over a tree the caller did
  // not name. Intermediate components stay allowed.
  try {
    if (fs.lstatSync(path.resolve(root)).isSymbolicLink()) {
      throw new Error('--root is a symlink; refusing to follow ' +
        'it (pass the real directory): ' + root);
    }
  } catch (error) {
    if (/symlink/.test(error.message)) throw error;
    // Missing root: the git check below reports it.
  }
  let top;
  try {
    top = gitText(root, ['rev-parse', '--show-toplevel']).trim();
  } catch (error) {
    throw new Error('--root is not inside a git repository: ' +
      safeErrorMessage(error));
  }
  const real = (value) => {
    try { return fs.realpathSync(value); } catch (_) {
      return path.resolve(value);
    }
  };
  if (real(top) !== real(root)) {
    throw new Error('--root must be the repository toplevel (' +
      top + '), not a subdirectory; files outside the ' +
      'subdirectory would be invisible to the scope guard');
  }
  return top;
}

// skip-worktree (S) and assume-unchanged (lowercase flag in
// ls-files -v) files: git diff does not report their
// modifications, so the scope guard cannot see them.
function hiddenIndexFiles(root) {
  const entries = gitFiles(root, ['ls-files', '-v', '-z']);
  const hidden = [];
  for (const entry of entries) {
    const flag = entry[0];
    if (flag === 'S' || (flag >= 'a' && flag <= 'z')) {
      hidden.push(entry.slice(2));
    }
  }
  return hidden.sort();
}

// Changed = committed on the branch, staged, unstaged, and untracked
// (residue included — a stray scratch file is a scope violation until
// it is declared or deleted). The gitignored ledger never appears.
function changedFilesSince(root, base) {
  assertRepoToplevel(root);
  // --name-status so a rename contributes BOTH paths: renaming a file
  // out of scope (or into it) must not escape the scope guard.
  const raw = gitFiles(root, ['diff', '--name-status', '-z',
    '--no-textconv', '--no-ext-diff', base, '--']);
  const diff = [];
  for (let i = 0; i < raw.length; i++) {
    const status = raw[i];
    if (/^[RC]/.test(status)) {
      if (raw[i + 1]) diff.push(raw[i + 1]);
      if (raw[i + 2]) diff.push(raw[i + 2]);
      i += 2;
    } else if (raw[i + 1]) {
      diff.push(raw[i + 1]);
      i += 1;
    }
  }
  const untracked = gitFiles(root,
    ['ls-files', '--others', '--exclude-standard', '-z']);
  return [...new Set([...diff, ...untracked])].sort();
}

// Gitignored content is invisible to git diff: a modified
// ignored file inside (or outside) the declared scope escapes
// the guard entirely. The guard cannot tell a pre-existing
// ignored file from one modified during the drive, so ignored
// files present are named as a gap — except inert files inside
// dependency/build artifact trees (node_modules, dist, ...),
// regenerated output whose presence in every normal repo must
// not make convergence permanently impossible, and .loupe/
// drive state. The exception is per-file, never per-tree:
// source/secret/executable-shaped files inside an artifact
// tree (bin/deploy.js, dist/.env, src/out/handler.js,
// .vscode/tasks.json) are still named, because a segment match
// anywhere in the path hid exactly the files a drive must not
// converge over. Everything else ignored (a stray .env,
// src/generated.js, debug.log, a bare file named out) is
// named: uninspected is incomplete, never clean.
const IGNORED_ARTIFACT_DIRS = new Set([
  'node_modules', 'vendor', 'dist', 'build', 'coverage', '.next',
  '.turbo', '.cache', '__pycache__', '.venv', 'venv', 'target',
  '.loupe', '.git',
  // IDE state, tool caches, and build-output trees present in
  // ordinary repos: naming them made convergence permanently
  // incomplete wherever an editor or a second toolchain had
  // run. Source-shaped names stay named (.env, debug.log,
  // ignored src/*.js, dirty submodules are still gaps).
  '.idea', '.vscode', '.vs', '.fleet', '.settings',
  '.terraform', '.terragrunt-cache', '.gradle', '.pytest_cache',
  '.mypy_cache', '.ruff_cache', '.tox', '.nox', '.svelte-kit',
  '.nuxt', '.angular', '.expo', '.parcel-cache', '.dart_tool',
  '.stack-work', '.zig-cache', '.cxx', '.externalNativeBuild',
  '.vercel', '.netlify', '.serverless', '.aws-sam', 'cdk.out',
  '.direnv', '.devenv', '.nyc_output', 'htmlcov', 'out', 'bin',
  'obj', 'bazel-out', 'Pods', 'DerivedData', 'TestResults',
  'storybook-static',
]);
// OS/editor droppings, by basename anywhere in the tree.
const IGNORED_ARTIFACT_FILES = new Set([
  '.ds_store', 'thumbs.db', 'ehthumbs.db', 'desktop.ini',
  '.directory',
]);
// Dependency trees: source files there are installed packages,
// expected and inert for scope purposes; only secret-shaped
// or executable-config files inside them are named. Every
// other artifact tree (build output, IDE state, caches) also
// names source/script/native-executable-shaped files.
const IGNORED_DEPENDENCY_DIRS = new Set([
  'node_modules', 'vendor', 'Pods', '.venv', 'venv',
]);
const IGNORED_SOURCE_EXTS = new Set([
  'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'mts', 'cts', 'py',
  'rb', 'php', 'pl', 'pm', 'go', 'rs', 'java', 'kt', 'kts',
  'scala', 'cs', 'fs', 'swift', 'c', 'h', 'cpp', 'cxx', 'cc',
  'hpp', 'sh', 'bash', 'zsh', 'ksh', 'ps1', 'psm1', 'bat',
  'cmd', 'com', 'exe', 'dll', 'so', 'dylib',
  // Executable / code-carrying shapes that converged unseen
  // inside artifact trees: native addons and wasm, jars,
  // notebooks, component/template source, workflow/config
  // YAML, scriptable SVG, and HTML outside canonical build
  // output (coverage/index.html).
  'wasm', 'node', 'jar', 'war', 'ear', 'class', 'dex', 'apk',
  'ipa', 'msi', 'dmg', 'deb', 'rpm', 'ipynb', 'vue', 'svelte',
  'astro', 'ejs', 'hbs', 'mustache', 'njk', 'liquid', 'svg',
  'html', 'htm', 'yml', 'yaml',
  // Windows/Linux executable and launcher shapes that
  // converged as inert data in dist/ (dist/app.scr,
  // dist/app.hta, dist/app.desktop, dist/app.appimage):
  // screensavers, HTML applications, script hosts,
  // shortcuts, registry/installer scripts, control-panel
  // applets, and native/AppImage/run binaries.
  'scr', 'hta', 'vbs', 'vbe', 'wsf', 'wsh', 'jse', 'lnk',
  'desktop', 'reg', 'inf', 'cpl', 'msc', 'scf', 'pif',
  'gadget', 'appimage', 'elf', 'run',
]);
const IGNORED_CONFIG_BASES = new Set([
  'dockerfile', 'containerfile', 'makefile', 'jenkinsfile',
  'devcontainer.json', 'tasks.json', 'launch.json',
  'run.xml',
]);
function ignoredSecretShaped(base, parts) {
  // .env.example/.sample/.template are inert templates, not
  // secrets; every other .env* is named wherever it hides.
  if (/\.(example|sample|template)$/.test(base)) return false;
  if (parts && base === 'config.json' &&
      parts.some((part) => part.toLowerCase() === '.docker')) {
    return true;
  }
  const ext = base.includes('.')
    ? base.slice(base.lastIndexOf('.') + 1) : '';
  const dataExt = ['', 'txt', 'json', 'dat', 'yml', 'yaml',
    'ini', 'cfg', 'conf', 'xml', 'env', 'asc', 'gpg', 'pgp',
    'keytab'].includes(ext);
  return base === '.env' || base.startsWith('.env.') ||
    base === '.envrc' || ext === 'env' ||
    /\.(pem|key|p12|pfx|keystore|asc|gpg|pgp|keytab)$/
      .test(base) ||
    /^id_(rsa|ed25519|ecdsa|dsa)(\.|$)/.test(base) ||
    base === 'credentials' || base.startsWith('credentials.') ||
    base === '.git-credentials' ||
    ['.npmrc', '.pypirc', '.netrc', 'kubeconfig',
      '.kubeconfig'].includes(base) ||
    /^service-account([._-]|$)/.test(base) ||
    /(^|[._-])secrets?([._-]|$)/.test(base) ||
    (dataExt &&
      /(^|[._-])(tokens?|passwords?|passwd|auth|wallet|private[-_]?key|api[-_]?keys?|bearer|sessions?|cookies?|jwt|credentials?)([._-]|$)/
        .test(base));
}
// Canonical build output converges. The canonical set is a
// name grammar, not a prefix: an exact canonical stem
// (bundle/index/main/app/vendor/runtime/polyfills/chunk,
// worker/service-worker/sw, the index/404/about pages,
// favicon/logo/icon), a canonical stem with a hash suffix
// (main.deadbeef.js, index-D8xK2pQa.js, chunk-abc123.js,
// Astro's hoisted.abc123.js, webpack's runtime~main.js and
// numeric 123.deadbeef.js chunks), manifest/package JSON,
// and state.bin. A canonical prefix with an arbitrary word
// suffix (index-evil.js, app-backdoor.js,
// bundle-malicious.js, vendor-evil.js, chunk-evil.js,
// evil.deadbeef.js) is not canonical output, and a stem
// carrying a suspicious token (evil/backdoor/malicious/
// malware/trojan/payload/exploit/shellcode/rootkit/miner/
// keylogger/spyware/virus/botnet) is named in every tree,
// including build/ (build/evil.js, build/payload.js and
// their .js.map source maps, build/backdoor.html) where
// other script/html output
// converges (build/anything.js). bin/ converges only for
// the extensionless app binary: bin/index and bin/main are
// entry-point source stems, not binaries. Canonical output
// under src/ (src/dist/bundle.js) is source-tree content,
// not build output, and is named. Non-canonical JSON/bin
// data in a build tree (dist/anything.json, anything-manifest.json,
// arbitrary .js.map source maps,
// dist/anything.bin) is named: only manifest/package JSON
// and state.bin are generated metadata.
const CANONICAL_STEMS = new Set([
  'bundle', 'index', 'main', 'app', 'vendor', 'runtime',
  'polyfills', 'chunk', 'worker', 'service-worker',
  'serviceworker', 'sw', '404', 'about', 'favicon', 'logo',
  'icon',
]);
const SUSPICIOUS_STEM_TOKENS = new Set([
  'evil', 'backdoor', 'malicious', 'malware', 'trojan',
  'payload', 'exploit', 'shellcode', 'rootkit', 'miner',
  'keylogger', 'spyware', 'virus', 'botnet',
]);
function suspiciousStemToken(token) {
  // Exact token, digit-suffixed token (backdoor1,
  // malware2024), and a short alphanumeric mutation of a
  // token (evill, malwarex, backdoor1a) are the same
  // suspicious stem wearing a suffix: index-evill-<hash>.js
  // and build/malwarex.js are named like their exact forms.
  // The mutation suffix is one character (evill,
  // malwarex), a digit-bearing pair (backdoor1a), or a
  // plural, so ordinary words that merely start with a
  // token (mineral, exploitation) are not renamed
  // suspicious by prefix.
  const bare = token.replace(/\d+$/, '');
  if (SUSPICIOUS_STEM_TOKENS.has(bare)) return true;
  for (const suspicious of SUSPICIOUS_STEM_TOKENS) {
    if (!token.startsWith(suspicious)) continue;
    const suffix = token.slice(suspicious.length);
    if (/^[a-z0-9]$/.test(suffix) || suffix === 'es' ||
        /^(?=.*\d)[a-z0-9]{2}$/.test(suffix)) return true;
  }
  return false;
}
function canonicalBuildOutput(tree, base) {
  const noMap = base.endsWith('.map')
    ? base.slice(0, -'.map'.length) : base;
  const ext = noMap.includes('.')
    ? noMap.slice(noMap.lastIndexOf('.') + 1) : '';
  const stem = ext ? noMap.slice(0, -(ext.length + 1)) : noMap;
  if (stem.split(/[-._~]/).some(suspiciousStemToken)) {
    return false;
  }
  const hashSuffix = (value) =>
    /^[a-f0-9]{6,}$/i.test(value) ||
    (/^[A-Za-z0-9_-]{8,}$/.test(value) && /\d/.test(value));
  const suffixed = /^(.+?)[-.~]([A-Za-z0-9_-]+)$/.exec(stem);
  const canonicalName = CANONICAL_STEMS.has(stem) ||
    (suffixed && CANONICAL_STEMS.has(suffixed[1]) &&
      (hashSuffix(suffixed[2]) ||
        CANONICAL_STEMS.has(suffixed[2]))) ||
    /^hoisted\.[a-f0-9]{6,}$/i.test(stem) ||
    /^\d+\.[a-f0-9]{6,}$/i.test(stem);
  if (tree === 'bin') {
    return !base.includes('.') && stem === 'app';
  }
  if (!['dist', 'build', '.next', 'out'].includes(tree)) {
    return false;
  }
  if (ext === 'svg') {
    return ['favicon', 'logo', 'icon'].includes(stem) ||
      (suffixed && ['favicon', 'logo', 'icon']
        .includes(suffixed[1]) && hashSuffix(suffixed[2]));
  }
  if (ext === 'json') {
    // Only the named generated manifests converge: a generic
    // *-manifest suffix (anything-manifest.json) is arbitrary
    // JSON wearing a manifest costume. The precache manifest
    // keeps its exact stem, bare or hash-suffixed.
    return stem === 'manifest' || stem === 'package' ||
      stem === 'asset-manifest' ||
      stem === 'precache-manifest' ||
      /^precache-manifest[-.][a-f0-9]{6,}$/i.test(stem);
  }
  if (ext === 'bin') return stem === 'state';
  if (!['js', 'mjs', 'cjs', 'css', 'html', 'htm', '']
      .includes(ext)) return false;
  if (tree === 'build' || tree === '.next') return true;
  return canonicalName;
}
function ignoredFiles(root) {
  // No --directory collapse: a collapsed tree entry hides its
  // contents, so bin/deploy.js and dist/.env converged unseen.
  // Enumerate the ignored files and judge each one's shape.
  const entries = gitFiles(root, ['ls-files', '--others',
    '--ignored', '--exclude-standard', '-z']);
  return entries.filter((entry) => {
    const parts = entry.split('/').filter(Boolean);
    const base = (parts[parts.length - 1] || '').toLowerCase();
    if (IGNORED_ARTIFACT_FILES.has(base)) return false;
    // The artifact segment must be a directory component: a
    // bare file named out/dist/bin is a file, not a tree, and
    // is named like any other ignored file.
    const artifactAt = parts.findIndex((part, index) =>
      index < parts.length - 1 && IGNORED_ARTIFACT_DIRS.has(part));
    if (artifactAt === -1) return true;
    const tree = parts[artifactAt];
    // Secret shape is judged before every exemption,
    // including .loupe/.git and dependency trees:
    // .loupe/.env, node_modules/pkg/.envrc, token.txt,
    // auth.json, kubeconfig, wallet.dat, key.asc and kin
    // are named wherever they hide.
    if (ignoredSecretShaped(base, parts)) return true;
    // Every ignored file is lstat-checked: a symlink inside
    // an artifact tree (dist/link.bin -> /etc/passwd,
    // dist/alias.bin -> ../src/a.js) hides its target's
    // content from the scope guard and is named. The one
    // canonical exception is a node_modules/.bin shim whose
    // target resolves inside node_modules (npm/pnpm layout).
    let stat = null;
    try {
      stat = fs.lstatSync(path.join(root, entry));
    } catch (_) {
      return true;
    }
    if (stat.isSymbolicLink()) {
      const binShim = tree === 'node_modules' &&
        parts[artifactAt + 1] === '.bin';
      if (!binShim) return true;
      try {
        const target = fs.realpathSync(path.join(root, entry));
        const modulesRoot = fs.realpathSync(path.join(root,
          ...parts.slice(0, artifactAt + 1)));
        if (target !== modulesRoot &&
            !target.startsWith(modulesRoot + path.sep)) {
          return true;
        }
      } catch (_) {
        return true;
      }
      return false;
    }
    // Executable IDE/run config: tasks/launch/devcontainer
    // and run configurations run commands.
    if (IGNORED_CONFIG_BASES.has(base) ||
        base.endsWith('.code-workspace') ||
        base.endsWith('.run.xml') ||
        parts.some((part) => part === 'runConfigurations')) {
      return true;
    }
    if (tree === '.git') {
      // Drive/VCS state converges, except executable hooks.
      return parts[artifactAt + 1] === 'hooks' &&
        !base.endsWith('.sample') &&
        (stat.mode & 0o111) !== 0;
    }
    if (IGNORED_DEPENDENCY_DIRS.has(tree)) return false;
    // Canonical build output (dist/bundle.js, index.html,
    // build/*.js, .next/server/*.js, bin/app) converges;
    // .loupe drive state converges only when it is not
    // source-shaped (.loupe/evil.js is named). Output
    // nested under src/ (src/dist/bundle.js) is source-tree
    // content and gets no canonical exception.
    const underSrc = artifactAt > 0 &&
      parts[artifactAt - 1] === 'src';
    if (!underSrc && canonicalBuildOutput(tree, base)) {
      return false;
    }
    const ext = base.includes('.')
      ? base.slice(base.lastIndexOf('.') + 1) : '';
    // A source map converges only when the file it maps is
    // canonical build output (bundle.js.map,
    // index-abc12345.js.map): an arbitrary map
    // (anything.js.map, evil.js.map, index-evil.js.map)
    // carries embedded source and is named, not converged
    // as inert data.
    if (base.endsWith('.map') &&
        ['dist', 'build', '.next', 'out', 'bin'].includes(tree)) {
      return true;
    }
    if (IGNORED_SOURCE_EXTS.has(ext)) return true;
    // Non-canonical data in a build tree is named, not
    // converged as inert: dist/anything.json/.bin.
    if (!underSrc &&
        ['dist', 'build', '.next', 'out'].includes(tree) &&
        ['json', 'bin'].includes(ext)) return true;
    if (tree === '.loupe') return false;
    // Extensionless executable in a build tree (bin/deploy):
    // shape by mode, since the name carries no extension.
    if (!base.includes('.') && stat.isFile() &&
        (stat.mode & 0o111) !== 0) return true;
    return false;
  }).sort();
}

// A dirty submodule's internal changes are invisible to the
// superproject diff beyond the gitlink path itself: if that
// path sits inside the declared scope, convergence would claim
// over uninspected content. Name dirty, uninitialized, or
// unreadable submodules as a gap. The submodule status runs
// with the same filter neutralization as every other git call.
// The same invisible-content rules apply inside the
// submodule as in the superproject: gitignored content and
// skip-worktree/assume-unchanged (hidden-index) files inside
// a submodule are invisible to its status exactly as they
// are at the top level, so a clean-looking submodule
// carrying either is named too, recursively for nested
// submodules (a cycle or excessive nesting is
// uninspectable and named, never clean).
function dirtySubmodules(root) {
  const seen = new Set();
  const inspect = (repoRoot, depth) => {
    const entries = gitFiles(repoRoot,
      ['ls-files', '-s', '-z']);
    const paths = new Set();
    for (const entry of entries) {
      const match = /^160000 [0-9a-f]+ \d+\t(.+)$/
        .exec(entry);
      if (match) paths.add(match[1]);
    }
    const dirty = [];
    for (const relative of [...paths].sort()) {
      const subRoot = path.join(repoRoot, relative);
      try {
        if (!fs.statSync(subRoot).isDirectory()) {
          dirty.push(relative);
          continue;
        }
        const real = fs.realpathSync(subRoot);
        if (seen.has(real) || depth >= 8) {
          dirty.push(relative);
          continue;
        }
        seen.add(real);
        const status = gitText(subRoot,
          ['status', '--porcelain=v1', '-z',
            '--untracked-files=normal']);
        if (status.split('\0').filter(Boolean).length ||
            hiddenIndexFiles(subRoot).length ||
            ignoredFiles(subRoot).length ||
            inspect(subRoot, depth + 1).length) {
          dirty.push(relative);
        }
      } catch (_) {
        dirty.push(relative);
      }
    }
    return dirty;
  };
  try {
    seen.add(fs.realpathSync(root));
  } catch (_) {
    // The inspect below reports the unreadable root.
  }
  return inspect(root, 0);
}

function scopeState(root, base) {
  return {
    changedFiles: changedFilesSince(root, base),
    hiddenFiles: hiddenIndexFiles(root),
    ignoredFiles: ignoredFiles(root),
    dirtySubmodules: dirtySubmodules(root),
  };
}

function ledgerIsTracked(root, file) {
  const relative = path.relative(path.resolve(root), path.resolve(file));
  if (!relative || relative.startsWith('..' + path.sep) ||
      relative === '..' || path.isAbsolute(relative)) return false;
  const tracked = gitFiles(root,
    ['ls-files', '-z', '--', relative.split(path.sep).join('/')]);
  return tracked.length > 0;
}

// --base is cross-checked against the ledger: a drive that
// records pr.baseRef "main" but checks --base HEAD diffs the
// head against itself, empties the scope, and converges over
// changes nobody scoped. The base must name the recorded base
// ref (origin/main for main, or the remote recorded in
// pr.baseRef itself) or resolve to the same commit.
// refs/remotes/<anyone-else>/main never name-matches "main":
// stripping any remote let a foreign remote's branch pose as
// the recorded base without even a commit check.
// the latest recorded round headSha must be HEAD, or the
// ledger describes a different head than the one being checked.
function parseRefName(ref) {
  const text = String(ref).trim();
  let match = /^refs\/heads\/(.+)$/.exec(text);
  if (match) return { remote: null, branch: match[1], explicit: false };
  match = /^refs\/remotes\/([^/]+)\/(.+)$/.exec(text);
  if (match) {
    return { remote: match[1], branch: match[2], explicit: true };
  }
  match = /^origin\/(.+)$/.exec(text);
  if (match) return { remote: 'origin', branch: match[1], explicit: false };
  return { remote: null, branch: text, explicit: false };
}
// Only origin — or the remote recorded in pr.baseRef — may be
// stripped to the bare branch name. Any other remote stays in
// the normalized form, so it cannot equal the bare baseRef.
function normalizeRefName(ref, recordedRemote) {
  const parsed = parseRefName(ref);
  if (parsed.remote === null) return parsed.branch;
  if (parsed.remote === 'origin' ||
      (recordedRemote && parsed.remote === recordedRemote)) {
    return parsed.branch;
  }
  return 'refs/remotes/' + parsed.remote + '/' + parsed.branch;
}
function recordedRemoteOf(baseRef) {
  const parsed = parseRefName(baseRef);
  if (parsed.remote) return parsed.remote;
  // A slashed recorded branch (feature/main) is a branch
  // name, not a remote: its first segment is never inferred
  // as the recorded remote, so refs/remotes/feature/main
  // does not match it. Only an explicit recorded remote
  // (refs/remotes/<remote>/... or origin/...) counts.
  return null;
}
function refNameMatches(base, baseRef) {
  const a = parseRefName(base);
  const b = parseRefName(baseRef);
  if (a.branch === b.branch) {
    if (a.remote === b.remote) return true;
    // Bare branch <-> origin branch is the canonical equivalence.
    if ((a.remote === null && b.remote === 'origin') ||
        (b.remote === null && a.remote === 'origin')) return true;
    return false;
  }
  // Explicit recorded remote only: baseRef
  // refs/remotes/upstream/main may be checked as the short
  // upstream/main. The reverse — a slashed recorded branch
  // (feature/main) matched by refs/remotes/feature/main —
  // never matches: the first segment of a branch name is
  // not a recorded remote unless recorded explicitly.
  if (b.remote && b.explicit && a.remote === null &&
      a.branch === b.remote + '/' + b.branch) return true;
  return false;
}
function resolveCommit(root, ref) {
  try {
    return gitText(root,
      ['rev-parse', '--verify', ref + '^{commit}']).trim();
  } catch (_) {
    return null;
  }
}
function validateBaseAgainstLedger(root, base, doc) {
  const baseRef = doc.pr && doc.pr.baseRef;
  if (isHeadRef(baseRef)) {
    throw new Error('ledger pr.baseRef is HEAD; record the base ' +
      'branch instead — checking against HEAD diffs the head ' +
      'against itself and empties the scope guard');
  }
  if (baseRef) {
    const recordedRemote = recordedRemoteOf(baseRef);
    const nameMatches = refNameMatches(base, baseRef);
    // An explicit foreign remote (refs/remotes/evil/main against
    // a recorded "main") does not match even by commit equality:
    // provenance is the point of the cross-check, and only
    // origin or the recorded remote may stand in for baseRef.
    const parsedBase = parseRefName(base);
    const foreignRemote = parsedBase.explicit &&
      parsedBase.remote !== 'origin' &&
      parsedBase.remote !== recordedRemote;
    if (!nameMatches) {
      const baseCommit = foreignRemote
        ? null : resolveCommit(root, base);
      const refCommit = resolveCommit(root, baseRef) ||
        resolveCommit(root,
          'origin/' + normalizeRefName(baseRef, recordedRemote));
      if (!baseCommit || !refCommit || baseCommit !== refCommit) {
        throw new Error('--base ' + base + ' does not match the ' +
          'ledger pr.baseRef ' + baseRef + '; checking against a ' +
          'different base empties or widens the scope guard');
      }
    }
  }
  const roundsWithHead = (doc.rounds || [])
    .filter((round) => round.headSha);
  if (roundsWithHead.length) {
    const recorded = roundsWithHead[roundsWithHead.length - 1].headSha;
    const head = resolveCommit(root, 'HEAD');
    if (!head || !head.startsWith(recorded)) {
      throw new Error('ledger latest round headSha ' + recorded +
        ' does not match HEAD ' + (head || '(unresolvable)') +
        '; record a new round for this head before checking ' +
        'convergence');
    }
  }
}

const BASE_REF = /^[A-Za-z0-9][A-Za-z0-9._/-]*([~^][0-9]*)?$/;

function selfTest() {
  const entry = (overrides = {}) => ({
    id: 'authz-invoice-owner', title: 'Invoice read lacks owner check',
    blocking: true, status: 'fixed', firstSeenRound: 1, lastSeenRound: 1,
    history: [{ round: 1, status: 'open' }, { round: 1, status: 'fixed' }],
    fixPin: { test: 'tests/invoice.test.js', failsOnPreFix: true },
    ...overrides,
  });
  const ledger = (overrides = {}) => ({
    version: 1, scope: { globs: ['src/**', 'tests/**'] },
    pr: { number: 42, baseRef: 'main', headRef: 'fix/invoices' },
    rounds: [{ round: 1, blocking: 0, headSha: '0123abc' }],
    entries: [entry()],
    ...overrides,
  });
  const rejected = entry({
    status: 'rejected', reason: 'control exists at src/guard.js:12',
    history: [{ round: 1, status: 'open' }, { round: 1, status: 'rejected' }],
    fixPin: undefined,
  });
  const checks = [
    ['accepts a converged ledger',
      validateLedger(ledger()).length === 0 &&
      analyzeLedger(ledger(), { changedFiles: ['src/a.js'] }).exitCode === 0],
    ['rejected re-file without new evidence is invalid',
      validateLedger(ledger({ entries: [{ ...rejected, status: 'open',
        history: [...rejected.history, { round: 1, status: 'open' }] }] }))
        .length > 0],
    ['fixed without a fix pin is invalid',
      validateLedger(ledger({ entries: [entry({ fixPin: undefined })] }))
        .length > 0],
    ['blocking non-decreasing 3 rounds escalates',
      analyzeLedger(ledger({ rounds: [
        { round: 1, blocking: 2 }, { round: 2, blocking: 2 },
        { round: 3, blocking: 3 }],
        entries: [entry({ status: 'open', lastSeenRound: 3, fixPin: undefined,
          history: [{ round: 1, status: 'open' }] })] }),
        { changedFiles: [] }).escalations
        .some((item) => item.detector === 'blocking-non-decreasing-3-rounds')],
    ['scope guard catches out-of-scope files',
      analyzeLedger(ledger(), { changedFiles: ['src/a.js', 'infra/x.tf'] })
        .scopeViolations.join() === 'infra/x.tf'],
    ['glob ** crosses, * does not',
      matchGlob('src/**', 'src/a/b.js') && !matchGlob('src/*.js', 'src/a/b.js') &&
      matchGlob('**/*.md', 'docs/x.md') && !matchGlob('*.md', 'docs/x.md')],
    ['capped is NOT converged',
      analyzeLedger(ledger({ maxRounds: 1,
        rounds: [{ round: 1, blocking: 1 }],
        entries: [entry({ status: 'open', fixPin: undefined,
          history: [{ round: 1, status: 'open' }] })] }),
        { changedFiles: [] }).header.includes('NOT converged')],
    ['zero rounds is incomplete, not clean',
      analyzeLedger(ledger({ rounds: [], entries: [] }),
        { changedFiles: [] }).exitCode === 10],
    ['born-fixed and born-rejected entries are invalid',
      validateLedger(ledger({ entries: [entry({
        history: [{ round: 1, status: 'fixed' }] })] })).length > 0 &&
      validateLedger(ledger({ entries: [entry({
        status: 'rejected', reason: 'no', fixPin: undefined,
        history: [{ round: 1, status: 'rejected' }] })] })).length > 0],
    ['ignored files and dirty submodules block convergence',
      (() => {
        const result = analyzeLedger(ledger(),
          { changedFiles: [], ignoredFiles: ['src/gen.js'],
            dirtySubmodules: ['vendor/sub'] });
        return !result.converged && result.exitCode === 10 &&
          result.gaps.some((gap) => gap.includes('src/gen.js')) &&
          result.gaps.some((gap) => gap.includes('vendor/sub'));
      })()],
    ['missing baseRef/headSha never converges',
      (() => {
        const result = analyzeLedger(
          ledger({ pr: undefined,
            rounds: [{ round: 1, blocking: 0 }] }),
          { changedFiles: [] });
        return !result.converged && result.exitCode === 10 &&
          result.gaps.some((gap) => gap.includes('pr.baseRef')) &&
          result.gaps.some((gap) => gap.includes('headSha'));
      })()],
  ];
  const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length) {
    console.error('pr-ledger self-test FAILED: ' + failed.join('; '));
    return 1;
  }
  console.log('pr-ledger self-test: ok (' + checks.length + ' checks)');
  return 0;
}

const USAGE = 'usage: node scripts/pr-ledger.js validate|check ' +
  '<ledger.json> [--root <repo> --base <ref>] | --self-test';

function main(argv) {
  if (hasUnknownFlag(argv.slice(2), ['--root', '--base'])) {
    console.error(USAGE);
    return 64;
  }
  const gated = cliGate(argv.slice(2),
    { valueFlags: ['--root', '--base'] }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  const command = gated.args[0];
  let file = null;
  let root = null;
  let base = null;
  for (let i = 1; i < gated.args.length; i += 1) {
    const arg = gated.args[i];
    if (arg === '--root') root = gated.args[++i];
    else if (arg === '--base') base = gated.args[++i];
    else if (!arg.startsWith('--') && !file) file = arg;
    else {
      console.error(USAGE);
      return 64;
    }
  }
  if (!['validate', 'check'].includes(command) || !file ||
      (command === 'validate' && (root || base)) ||
      Boolean(root) !== Boolean(base)) {
    console.error(USAGE);
    return 64;
  }
  const { doc, errors } = loadLedger(file);
  if (errors.length) {
    for (const error of errors.slice(0, 50)) console.error(file + ': ' + error);
    return 64;
  }
  if (command === 'validate') {
    // Zero rounds inspected is incomplete, never clean: a
    // ledger with no rounds has inspected nothing, and
    // "ledger valid" exit 0 read as a clean bill.
    if (!doc.rounds.length) {
      console.error(file + ': ledger incomplete — zero rounds ' +
        'recorded, nothing inspected');
      return 10;
    }
    console.log(file + ': ledger valid (' + doc.entries.length +
      ' entries, ' + doc.rounds.length + ' rounds)');
    return 0;
  }
  let changedFiles = null;
  let hiddenFiles = [];
  let ignored = [];
  let dirtySubs = [];
  let ledgerTracked = false;
  if (root && base) {
    if (!BASE_REF.test(base) || base.includes('..') || base.includes('//') ||
        base.endsWith('/') || base.endsWith('.lock')) {
      console.error('invalid --base ref (value redacted)');
      return 64;
    }
    try {
      const stat = fs.statSync(root);
      if (!stat.isDirectory()) throw new Error('--root is not a directory');
      validateBaseAgainstLedger(root, base, doc);
      ({ changedFiles, hiddenFiles, ignoredFiles: ignored,
        dirtySubmodules: dirtySubs } = scopeState(root, base));
      // The ledger itself is private drive state, not a scope change
      // (it is gitignored in a set-up repo, but the guard must not
      // flag its own record when it is not). A *tracked* ledger still
      // escalates below. Other .loupe/ files are not exempt: if they
      // are not gitignored they are residue to name.
      const ledgerRelative = path.relative(
        path.resolve(root), path.resolve(file)).split(path.sep).join('/');
      changedFiles = changedFiles.filter((changed) => changed !== ledgerRelative);
      ignored = ignored.filter((name) => name !== ledgerRelative);
      ledgerTracked = ledgerIsTracked(root, file);
    } catch (error) {
      console.error('scope guard failed: ' + safeErrorMessage(error));
      return 64;
    }
  }
  const result = analyzeLedger(doc,
    { changedFiles, hiddenFiles, ignoredFiles: ignored,
      dirtySubmodules: dirtySubs, ledgerTracked });
  console.log(JSON.stringify(result, null, 2));
  return result.exitCode;
}

module.exports = {
  STATUSES,
  validateLedger,
  analyzeLedger,
  matchGlob,
  isScopeGlob,
  scopeMatches,
  isHeadRef,
  loadLedger,
  changedFilesSince,
  validateBaseAgainstLedger,
  normalizeRefName,
  scopeState,
  hiddenIndexFiles,
  ignoredFiles,
  dirtySubmodules,
  parseFilterDrivers,
  filterOverrideArgs,
  assertRepoToplevel,
  main,
};

if (require.main === module) process.exitCode = main(process.argv);
