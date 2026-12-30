#!/usr/bin/env node
'use strict';

// Design baseline + decision records: the backlog half of design
// findings (see scripts/design-findings.js and docs/design-findings.md).
//
//   node scripts/design.js baseline create --root <repo>
//        --findings <findings.json> [--out .loupe/baseline.design.json]
//   node scripts/design.js baseline check --root <repo>
//        --findings <findings.json> [--baseline .loupe/baseline.design.json]
//        [--fail-on-new] [--now <ISO date>]
//   node scripts/design.js decisions validate --root <repo>
//        [--dir .loupe/decisions] [--debt .loupe/decisions/debt.json]
//   node scripts/design.js --self-test
//
// The design baseline is a backlog, not amnesty: known findings are
// counted, not re-reported, and only new or worsened confirmed
// blocker/major findings gate. An accepted trade-off must link a real
// ADR in .loupe/decisions/ (MADR-minimal, validated here); when its
// expiry passes it returns to open — acceptance never silently renews.
// The baseline lists unfixed design defects: keep .loupe/ private and
// gitignored, and never trust a baseline supplied by the change under
// review (tracked baselines are refused, same as scripts/baseline.js).
//
// Exit codes (shared Loupe checker contract): 0 clean, 1 gate tripped
// (--fail-on-new with new/worsened gating findings), 10 incomplete
// (needs-evidence findings, expired acceptances, zero decision records
// inspected, design baseline from a document with no design findings),
// 64 invalid usage/input.

const fs = require('node:fs');
const path = require('node:path');
const { loadFindings, gapsOf, isIncomplete, parseJsonStrict } =
  require('./findings');
const { reviewedPathProblems } = require('./coverage-ledger');
const {
  CONTROL_OR_BIDI, isPlainObject,
  unknownKeyErrors: unknownKeyErrorsRaw, pickFields,
  writeGuarded, cliGate, isPlaceholderText, foldConfusables,
  assertNotBackdated, expiryWithinHorizon, symlinkedRoot,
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

const { stripCommentsAndFences } = require('./design-notes');
const {
  DESIGN_SEVERITY_RANK, CONFIDENCE_RANK, REVERSIBILITY_RANK, BLAST_RANK,
  isIsoDate, validateDesignFinding, designFingerprint, designVerdictOf,
  isExpiredAcceptance, effectiveStatus, isGatingDesignFinding,
} = require('./design-findings');
const {
  inside, assertNoSymlinkDirs, isTracked, isIgnored,
} = require('./baseline');

const MAX_FILE_BYTES = 10 * 1024 * 1024;
const ADR_STATUSES = new Set(
  ['proposed', 'accepted', 'rejected', 'deprecated', 'superseded']);
const DEBT_STATUSES = new Set(['open', 'paid', 'accepted', 'dropped']);
const DEBT_PRINCIPALS = new Set(['S', 'M', 'L']);
const DEBT_FREQUENCIES = new Set(
  ['daily', 'weekly', 'monthly', 'per-release', 'per-change', 'rare']);


function designFindingsOf(doc) {
  return (doc && Array.isArray(doc.findings) ? doc.findings : [])
    .filter((finding) => finding && finding.kind === 'design');
}

// Only decided findings enter the backlog: confirmed open defects,
// accepted trade-offs, and recorded debt. Needs-evidence hypotheses
// must not become "known" before evidence exists; refuted/resolved
// findings are done and drop out.
function isBaselinable(finding, now) {
  const status = effectiveStatus(finding, now);
  return (status === 'open' && designVerdictOf(finding) === 'confirmed') ||
    status === 'accepted-tradeoff' || status === 'deferred-debt';
}

function createDesignBaseline(doc, options = {}) {
  const now = options.now || new Date();
  return {
    version: 1,
    kind: 'design-baseline',
    generatedAt: options.generatedAt || now.toISOString(),
    findings: designFindingsOf(doc)
      .filter((finding) => isBaselinable(finding, now))
      .map((finding) => ({
        id: designFingerprint(finding),
        findingId: finding.id,
        ruleId: finding.ruleId,
        axis: finding.axis,
        severity: finding.severity,
        confidence: finding.confidence,
        verdict: designVerdictOf(finding),
        // Expired acceptance is recorded as what it now is: open.
        status: effectiveStatus(finding, now),
        title: finding.title,
        flow: finding.flow,
        component: finding.component,
        invariant: finding.invariant,
        consequence: finding.consequence,
        smallestFix: finding.smallestFix,
        evidenceKind: pickFields(finding.evidenceKind,
          ['state', 'source', 'strength']),
        reversibility: finding.reversibility,
        blastRadius: finding.blastRadius,
        ...(finding.gate ? { gate: finding.gate } : {}),
        ...(finding.decisionRef ? { decisionRef: finding.decisionRef } : {}),
        ...(finding.revisitWhen ? { revisitWhen: finding.revisitWhen } : {}),
        ...(finding.expiresAt ? { expiresAt: finding.expiresAt } : {}),
      })),
  };
}

function validateDesignBaseline(baseline, options = {}) {
  if (!isPlainObject(baseline)) {
    return ['design baseline must be a JSON object'];
  }
  const errors = unknownKeyErrors(baseline, new Set([
    'version', 'kind', 'generatedAt', 'findings',
  ]), 'design baseline');
  if (baseline.version !== 1) errors.push('design baseline version must be 1');
  if (baseline.kind !== 'design-baseline') {
    errors.push('design baseline kind must be "design-baseline"');
  }
  if (!isIsoDate(baseline.generatedAt)) {
    errors.push('design baseline generatedAt must be an ISO date-time');
  }
  if (!Array.isArray(baseline.findings)) {
    errors.push('design baseline findings must be an array');
    return errors;
  }
  if (baseline.findings.length > 10000) {
    errors.push('design baseline findings exceeds 10000 entries');
  }
  const seen = new Set();
  baseline.findings.forEach((record, index) => {
    const label = 'design baseline findings[' + index + ']';
    if (!isPlainObject(record)) {
      errors.push(label + ' must be an object');
      return;
    }
    errors.push(...unknownKeyErrors(record, new Set([
      'id', 'findingId', 'ruleId', 'axis', 'severity', 'confidence',
      'verdict', 'status', 'title', 'flow', 'component', 'invariant',
      'consequence', 'smallestFix', 'evidenceKind', 'reversibility',
      'blastRadius', 'gate', 'decisionRef', 'revisitWhen', 'expiresAt',
    ]), label));
    // Reuse the finding validator on the stored record (id is the
    // fingerprint here; findingId carries the original id).
    const { findingId, ...rest } = record;
    const probe = { ...rest, kind: 'design', id: findingId || 'x' };
    for (const error of validateDesignFinding(probe, index, options)) {
      errors.push(error.replace('findings[' + index + ']',
        'design baseline findings[' + index + ']'));
    }
    if (!['open', 'accepted-tradeoff', 'deferred-debt'].includes(record.status)) {
      errors.push(label + ': status must be open, accepted-tradeoff, ' +
        'or deferred-debt in a baseline');
    }
    // The stored id must be the fingerprint of the stored identity
    // fields, so a hand-crafted record cannot suppress another finding.
    if (record.id !== designFingerprint(record)) {
      errors.push(label + ': id does not match its fingerprint');
    }
    if (seen.has(record.id)) errors.push(label + ': duplicate id');
    seen.add(record.id);
  });
  return errors;
}

function worsenedReasons(prior, finding, now) {
  const reasons = [];
  if (DESIGN_SEVERITY_RANK[finding.severity] >
      DESIGN_SEVERITY_RANK[prior.severity]) reasons.push('severity raised');
  if (CONFIDENCE_RANK[finding.confidence] >
      CONFIDENCE_RANK[prior.confidence]) reasons.push('confidence raised');
  if (BLAST_RANK[finding.blastRadius] > BLAST_RANK[prior.blastRadius]) {
    reasons.push('blast radius widened');
  }
  if (REVERSIBILITY_RANK[finding.reversibility] >
      REVERSIBILITY_RANK[prior.reversibility]) {
    reasons.push('reversibility worsened');
  }
  if ((finding.gate || null) !== (prior.gate || null)) {
    reasons.push('non-compensable gate changed');
  }
  if (finding.axis !== prior.axis) reasons.push('axis reclassified');
  const status = effectiveStatus(finding, now);
  if (status === 'open' && prior.status !== 'open') {
    reasons.push(isExpiredAcceptance(finding, now)
      ? 'acceptance expired, returned to open'
      : 'previously ' + prior.status + ', now open');
  }
  if (designVerdictOf(finding) === 'confirmed' &&
      ['tradeoff-accepted', 'debt-recorded'].includes(prior.verdict)) {
    reasons.push('verifier now confirms what was accepted/recorded');
  }
  // Any expiry extension is silent renewal — accepted-tradeoff or
  // deferred-debt, same ADR or not: it un-knows the finding until a
  // human re-decides with the extension visible.
  if (isIsoDate(finding.expiresAt) && isIsoDate(prior.expiresAt) &&
      Date.parse(finding.expiresAt) > Date.parse(prior.expiresAt) &&
      ['accepted-tradeoff', 'deferred-debt'].includes(prior.status)) {
    reasons.push('acceptance expiry extended (silent renewal)');
  }
  // Any acceptance-status change vs the baseline un-knows: flipping
  // accepted -> deferred (or open -> accepted) is a new decision that
  // must be seen, not absorbed as known.
  const acceptance = ['accepted-tradeoff', 'deferred-debt'];
  if (status !== prior.status &&
      (acceptance.includes(status) || acceptance.includes(prior.status)) &&
      !(status === 'open' && isExpiredAcceptance(finding, now))) {
    reasons.push('acceptance status changed from ' + prior.status +
      ' to ' + status);
  }
  if (status === 'accepted-tradeoff' &&
      finding.decisionRef !== prior.decisionRef) {
    reasons.push('decision record changed');
  }
  return reasons;
}

function summarize(finding, now, extra = {}) {
  return {
    id: designFingerprint(finding),
    findingId: finding.id,
    ruleId: finding.ruleId,
    axis: finding.axis,
    severity: finding.severity,
    status: effectiveStatus(finding, now),
    verdict: designVerdictOf(finding),
    title: finding.title,
    component: finding.component,
    flow: finding.flow,
    ...(finding.gate ? { gate: finding.gate } : {}),
    ...(finding.decisionRef ? { decisionRef: finding.decisionRef } : {}),
    ...extra,
  };
}

// known: baselined and not worsened (counted, not re-reported, never
// gating). new/worsened: reported; only confirmed blocker/major among
// them gates. resolved: baselined but absent, refuted, or resolved now.
function compareDesignBaseline(baseline, doc, options = {}) {
  const now = options.now || new Date();
  const prior = new Map(baseline.findings.map((record) => [record.id, record]));
  const result = {
    known: [], new: [], worsened: [], resolved: [],
    needsEvidence: [], expiredAcceptances: [], gating: [],
  };
  const present = new Set();
  for (const finding of designFindingsOf(doc)) {
    const id = designFingerprint(finding);
    present.add(id);
    if (isExpiredAcceptance(finding, now)) {
      result.expiredAcceptances.push(id);
    }
    if (finding.status === 'needs-evidence' ||
        designVerdictOf(finding) === 'needs-evidence') {
      result.needsEvidence.push(summarize(finding, now));
      continue;
    }
    if (['refuted', 'resolved'].includes(finding.status) ||
        designVerdictOf(finding) === 'refuted') {
      if (prior.has(id)) result.resolved.push(id);
      continue;
    }
    const record = prior.get(id);
    if (!record) {
      const entry = summarize(finding, now);
      result.new.push(entry);
      if (isGatingDesignFinding(finding, now)) result.gating.push(entry);
      continue;
    }
    const reasons = worsenedReasons(record, finding, now);
    if (!reasons.length) {
      result.known.push(id);
    } else {
      const entry = summarize(finding, now, { reasons });
      result.worsened.push(entry);
      if (isGatingDesignFinding(finding, now)) result.gating.push(entry);
    }
  }
  for (const record of baseline.findings) {
    if (!present.has(record.id) && !result.resolved.includes(record.id)) {
      result.resolved.push(record.id);
    }
  }
  return result;
}

// --- Decision records: ADR-lite + decision-debt register ---

// Walk every component from root to target (inclusive): an
// intermediate symlink (.loupe -> outside) must not redirect
// policy records outside the repo while the final dir looks real.
// Returns an error string or null. A target outside root is
// the caller's explicit choice, but it is still judged as
// spelled with the symlinkedRoot component walk: an
// intermediate link on the way there (link/decisions, where
// the final dir looks real) redirects policy exactly like
// an in-repo link does (PR #19 r4 MUST 3).
function symlinkComponentError(root, target, label) {
  const resolvedRoot = path.resolve(root);
  const resolvedTarget = path.resolve(target);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  if (rel.startsWith('..' + path.sep) || rel === '..' ||
      path.isAbsolute(rel)) {
    return symlinkedRoot(target)
      ? label + ': path traverses a symlink; policy paths ' +
        'must not redirect through an intermediate link ' +
        '(pass the real directory)'
      : null;
  }
  let current = resolvedRoot;
  for (const part of rel.split(path.sep).filter(Boolean)) {
    current = path.join(current, part);
    let stat;
    try { stat = fs.lstatSync(current); } catch (_) { return null; }
    if (stat.isSymbolicLink()) {
      return label + ': ' + path.relative(resolvedRoot, current) +
        ' is a symlink; policy paths must not redirect outside ' +
        'the repository';
    }
  }
  return null;
}

// stripCommentsAndFences is shared with design-notes: an
// unclosed HTML comment swallows the rest of the file, so ADR
// sections inside <!-- ... (never closed) are not content.
// Sections collapsed inside <details> (closed or unclosed) are
// likewise not content: a decision record states its sections
// in the open, not behind a disclosure toggle.
function stripDetailsHidden(text) {
  let out = '';
  let rest = String(text);
  for (;;) {
    const start = rest.search(/<details\b/i);
    if (start === -1) return out + rest;
    out += rest.slice(0, start);
    const tail = rest.slice(start);
    const end = tail.search(/<\/details\s*>/i);
    if (end === -1) return out;
    const closeEnd = tail.indexOf('>', end) + 1;
    rest = tail.slice(closeEnd);
  }
}

// Placeholder-only or deferral-only text names no decision,
// trigger, or cost: TBD sections, "See discussion", "Coming
// soon", "when needed", "someday", "eventually", "if
// required", "as needed", "when appropriate", lorem ipsum, a
// bare "never". Bounded like the shared definition: long
// prose merely mentioning a draft or a discussion stays real.
function isPlaceholderOrDeferral(value) {
  const lines = String(value || '').split('\n')
    .map((line) => line.trim()).filter(Boolean);
  const DEFERRALS = [
    ['see', 'discussion'], ['see', 'the', 'discussion'],
    ['coming', 'soon'], ['in', 'discussion'], ['draft'],
    ['see', 'ticket'], ['see', 'the', 'ticket'],
    ['when', 'needed'], ['someday'], ['eventually'],
    ['if', 'required'], ['as', 'needed'],
    ['when', 'appropriate'],
  ];
  return lines.length > 0 && lines.every((line) => {
    // A hedged acceptance sentence is a hedged decision
    // statement (judged by the naming check, which
    // rejects it), not a placeholder-only section:
    // "Pending confirmation, this accepts finding D-1"
    // and "This accepts finding D-1 for now / pending
    // review / subject to review" state a position,
    // however hedged, so the error is does-not-name,
    // consistently with temporary/reservations
    // acceptance. An acceptance beside a bare TBD with
    // no hedge stays placeholder-only.
    if (/\baccept(?:s|ing|ed)?\s+(?:the\s+)?findings?\b/i
          .test(line) &&
        /\b(?:pending|for now|subject to|until|temporary|provisional|tentative|interim|workaround|in the meantime|meanwhile|experimentally|ostensibly|in theory|by default|in practice|de facto|reservations?|caveats?)\b/i
          .test(line)) return false;
    // A bare ISO date is a real (if thin) revisit trigger,
    // not placeholder text: the shared placeholder rule
    // rejects all-digit tokens as evidence reasons
    // ("12345"), but a debt/ADR trigger naming a date
    // records when to revisit. It stays too thin to
    // unlock the 5-year backstop (isLongHorizonTrigger).
    if (isIsoDate(line)) return false;
    if (isPlaceholderText(line)) return true;
    const tokens = foldConfusables(line).toLowerCase()
      .split(/[^a-z0-9]+/).filter(Boolean);
    if ((tokens[0] === 'lorem' && tokens[1] === 'ipsum') ||
        (tokens.length === 1 && tokens[0] === 'never')) {
      return true;
    }
    return DEFERRALS.some((phrase) =>
      tokens.length <= phrase.length + 2 &&
      tokens.some((token, at) =>
        phrase.every((word, offset) =>
          tokens[at + offset] === word)));
  });
}

// A debt title/interest/trigger must name something: at
// least two alphanumeric characters (short real names pass:
// a title "API", a trigger "Q3", interest "5h"), not a
// repeated single character, and not placeholder or
// deferral vocabulary ("x", "TODO", "someday", "when
// needed" record no debt).
// CJK placeholder/deferral phrases: 待定事项 (matters to be
// determined), 占位符 (placeholder), 待办事项 (todo items)
// and kin name no event, however many characters they carry.
const CJK_STUB_PHRASES = [
  '待办事项以后再写', '待定事项以后再写', '敬请期待',
  '以后再写', '占位符文本', '占位符', '待办事项清单',
  '待办事项', '待定事项', '未定事项', '待确定事项',
  '待定', '占位', '待办', '暂定', '未定', '待确定',
];
function stripCjkStubs(value) {
  let rest = String(value || '');
  for (const phrase of CJK_STUB_PHRASES) {
    rest = rest.split(phrase).join(' ');
  }
  return rest;
}
function isSubstantiveText(value) {
  if (typeof value !== 'string') return false;
  const compact = value.replace(/[^\p{L}\p{N}]/gu, '');
  if (compact.length < 2 || /^(.)\1+$/u.test(compact)) {
    return false;
  }
  if (!isPlaceholderOrDeferral(value)) return true;
  // The shared placeholder check tokenizes on [a-z0-9], so
  // a CJK trigger names nothing to it and reads as
  // placeholder. Two or more CJK characters outside CJK
  // stub phrases (待定 to-be-determined, 占位符 placeholder,
  // 待办 todo) are a real name, unless a Latin placeholder
  // word rides along.
  const rest = stripCjkStubs(value);
  const cjk = rest.match(
    /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/gu);
  const latinPlaceholder = value.toLowerCase()
    .split(/[^a-z]+/)
    .some((token) => ['todo', 'tbd', 'lorem', 'placeholder',
      'someday'].includes(token));
  return Boolean(cjk && cjk.length >= 2 && !latinPlaceholder);
}

// Unlocking the 5-year dueDate backstop needs more than a
// substantive field: the trigger must name an event with
// real substance, not a two-character garnish ("ef", "xy")
// or a short real name ("API", "Q3", "5h" pass as fields
// but keep the 2-year horizon). The bar is shape, not
// semantics: at least two distinct words totalling eight
// or more alphanumeric characters with one word of four
// or more letters ("platform migration", "second writer",
// "api launch"), a single word of twelve or more letters
// ("decommissioning"), or four or more CJK characters
// (a two-word event in a script without spaces). A
// repeated word ("banana banana") and a bare date
// ("2029-01-01") name no event and do not unlock.
function isLongHorizonTrigger(value) {
  if (!isSubstantiveText(value)) return false;
  // Count CJK substance outside stub phrases: 待定事项 is
  // four characters of placeholder and must not unlock the
  // 5-year horizon on length alone (平台迁移 still does).
  const cjk = stripCjkStubs(value).match(
    /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/gu);
  if (cjk && cjk.length >= 4) return true;
  const words = value.toLowerCase()
    .split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const letters = words.filter((word) => /\p{L}/u.test(word));
  if (words.length === 1) {
    return letters.length === 1 && words[0].length >= 12;
  }
  const total = words.reduce((sum, word) => sum + word.length, 0);
  return new Set(words).size >= 2 && total >= 8 &&
    letters.some((word) => word.replace(/[^\p{L}]/gu, '')
      .length >= 4);
}

function parseAdr(fileName, text) {
  const errors = [];
  const label = fileName;
  if (CONTROL_OR_BIDI.test(text.replace(/[\n\r\t]/g, ''))) {
    errors.push(label + ': contains control or bidi characters');
  }
  const nameMatch = /^(\d{4})-[a-z0-9][a-z0-9-]*\.md$/.exec(fileName);
  if (!nameMatch) {
    errors.push(label + ': filename must look like 0007-short-title.md');
    return { errors, adr: null };
  }
  const number = Number(nameMatch[1]);
  const id = 'ADR-' + String(number).padStart(4, '0');
  const lines = stripCommentsAndFences(stripDetailsHidden(text))
    .split(/\r?\n/);
  const titleMatch = /^#\s+(ADR-\d{1,6}):\s+(.+)$/.exec(lines[0] || '');
  if (!titleMatch || Number(titleMatch[1].slice(4)) !== number ||
      !titleMatch[2].trim()) {
    errors.push(label + ': first line must be "# ' + id + ': <title>"');
  }
  const fields = {};
  const sections = {};
  const findingsLines = [];
  let section = null;
  for (const line of lines.slice(1)) {
    const heading = /^##\s+(.+?)\s*$/.exec(line);
    if (heading) {
      section = heading[1].toLowerCase();
      if (sections[section]) {
        errors.push(label + ': duplicate ## ' + heading[1] + ' section');
      }
      sections[section] = sections[section] || [];
      continue;
    }
    // Findings naming is accepted in the spellings authors
    // actually write, in the header or a section: a plain,
    // bulleted, or bold "Findings:" label whose ids may be
    // backticked, bracketed, or followed by a parenthetical
    // note ("Findings: D-1 (dual-write)"). Prose acceptance
    // ("This accepts finding D-1") is collected below. A
    // bare mention without a label or acceptance verb names
    // nothing. An indented code block (4+ spaces or a tab)
    // is an example, not a naming: "    Findings: D-1"
    // names nothing, while up to three spaces of list
    // indentation still does.
    const findingsLabel =
      /^ {0,3}(?:[-*+]\s+)?(?:\*\*Findings(?::\*\*|\*\*:)|Findings:)\s*(.*?)\s*$/i
        .exec(line);
    if (findingsLabel) {
      if (findingsLines.length) {
        errors.push(label + ': duplicate field "Findings"; ' +
          'one value per field');
      } else findingsLines.push(findingsLabel[1]);
      continue;
    }
    if (section) sections[section].push(line);
    else {
      const field = /^([A-Za-z][A-Za-z-]*):\s*(.*?)\s*$/.exec(line);
      if (field) {
        const key = field[1].toLowerCase();
        if (key in fields) {
          // Duplicate Status/Date/... must not last-win.
          errors.push(label + ': duplicate field "' + field[1] +
            '"; one value per field');
          continue;
        }
        fields[key] = field[2];
      }
    }
  }
  // Placeholder-only content is not a decision (see
  // isPlaceholderOrDeferral): TBD/deferral sections, a
  // TBD Confirmation/Revisit trigger, or a future Date
  // make the ADR invalid, never an accepted record.
  const isPlaceholder = isPlaceholderOrDeferral;
  const status = (fields.status || '').toLowerCase();
  if (!ADR_STATUSES.has(status)) {
    errors.push(label + ': Status must be one of ' +
      [...ADR_STATUSES].join(', '));
  }
  if (!isIsoDate(fields.date)) {
    errors.push(label + ': Date must be an ISO date');
  } else if (Date.parse(fields.date + 'T00:00:00Z') >
      Date.now() + 24 * 60 * 60 * 1000) {
    errors.push(label + ': Date is in the future; an ADR cannot ' +
      'be dated after it is read');
  }
  for (const required of ['context', 'decision', 'consequences']) {
    if (!sections[required] || !sections[required].join('\n').trim()) {
      errors.push(label + ': missing or empty ## ' +
        required[0].toUpperCase() + required.slice(1) + ' section');
    } else if (isPlaceholder(sections[required].join('\n'))) {
      errors.push(label + ': ## ' +
        required[0].toUpperCase() + required.slice(1) +
        ' section is placeholder-only (TBD); a decision record ' +
        'must state the actual ' + required);
    }
  }
  // An accepted ADR states how we will know the decision still holds
  // (confirmation) and what would make us revisit it. ADRs supersede,
  // never expire — the revisit trigger is the expiry mechanism.
  if (status === 'accepted') {
    if (!sections.confirmation ||
        !sections.confirmation.join('\n').trim()) {
      errors.push(label + ': accepted ADR needs a non-empty ' +
        '## Confirmation section (how the decision is checked)');
    } else if (isPlaceholder(sections.confirmation.join('\n'))) {
      errors.push(label + ': ## Confirmation section is ' +
        'placeholder-only (TBD); an accepted ADR must state ' +
        'how the decision is checked');
    }
    if (!fields['revisit-when']) {
      errors.push(label + ': accepted ADR needs a Revisit-when trigger');
    } else if (isPlaceholder(fields['revisit-when'])) {
      errors.push(label + ': Revisit-when is placeholder-only ' +
        '(TBD); an accepted ADR needs a real revisit trigger');
    }
  }
  const refs = {};
  for (const key of ['supersedes', 'superseded-by']) {
    if (fields[key] !== undefined) {
      if (!/^ADR-\d{1,6}$/.test(fields[key])) {
        errors.push(label + ': ' + key + ' must look like ADR-0007');
      } else {
        // Normalize like the title check and decisionLinkErrors:
        // ADR-2 and ADR-0002 are the same record, so the
        // reciprocal Supersedes/Superseded-by pair must resolve
        // instead of reporting a phantom missing declaration.
        refs[key] = 'ADR-' +
          String(Number(fields[key].slice(4))).padStart(4, '0');
      }
    }
  }
  if (status === 'superseded' && !refs['superseded-by']) {
    errors.push(label + ': superseded ADR must name Superseded-by');
  }
  const findingIds = [];
  const addFindingId = (raw) => {
    const findingId = String(raw).trim()
      .replace(/^[`[(]+/, '').replace(/[`\]).;:]+$/, '');
    if (!findingId) return;
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$/.test(findingId)) {
      errors.push(label + ': bad finding id in Findings: ' + findingId);
      return;
    }
    if (!findingIds.includes(findingId)) findingIds.push(findingId);
  };
  for (const value of findingsLines) {
    // Ids are comma/semicolon separated; a parenthetical
    // note after an id ("D-1 (dual-write)") is annotation,
    // not part of the id, while a negating parenthetical
    // ("D-1 (not covered)") negates the id before it.
    // Negation scopes to its clause (PR #19 r3/r4):
    // "not D-1, D-2" and "not D-1 and D-2" name D-2 (not
    // scopes one id), while "neither D-1, D-2" and
    // "neither D-1 nor D-2" name nothing (neither scopes
    // the whole list, across commas). "excludes D-1" and
    // "other than D-1" name nothing (the verb is not an
    // id), and postposed "D-1 excluded" / "D-1 is not
    // covered" negates the clause's ids. "none"/"n/a" is
    // an empty list, not an id.
    const prepared = value.replace(/\(([^)]*)\)/g,
      (whole, inner) =>
        /\b(?:not|never|no)\b[^)]*\b(?:covered|included)\b|\b(?:excluded|uncovered|omitted)\b/i
          .test(inner) ? ' __postneg__ ' : ' ');
    let neitherScope = false;
    for (const clause of prepared.split(/[,;]/)) {
      let weakNeg = false;
      let strongNeg = neitherScope;
      const clauseAdded = [];
      const tokens = clause.split(/\s+/).map((part) =>
        part.trim().replace(/^[`[(]+/, '')
          .replace(/[`\]).;:]+$/, '')).filter(Boolean);
      for (let at = 0; at < tokens.length; at += 1) {
        const token = tokens[at];
        const lower = token.toLowerCase();
        if (lower === '__postneg__' ||
            ['excluded', 'uncovered', 'omitted'].includes(lower) ||
            (lower === 'covered' || lower === 'included') &&
              weakNeg) {
          // Postposed negation removes this clause's ids
          // (an id also named in an earlier clause stays).
          for (const id of clauseAdded) {
            const kept = findingIds.indexOf(id);
            if (kept !== -1) findingIds.splice(kept, 1);
          }
          clauseAdded.length = 0;
          strongNeg = true;
          weakNeg = false;
          continue;
        }
        if (lower === 'but') {
          weakNeg = false;
          strongNeg = false;
          neitherScope = false;
          continue;
        }
        if (lower === 'neither' || lower === 'nor') {
          neitherScope = true;
          strongNeg = true;
          continue;
        }
        if (['not', 'no', 'never'].includes(lower)) {
          weakNeg = true;
          continue;
        }
        if (['excluding', 'except', 'without', 'unrelated',
          'excludes', 'exclude'].includes(lower)) {
          strongNeg = true;
          continue;
        }
        if (lower === 'other' &&
            (tokens[at + 1] || '').toLowerCase() === 'than') {
          strongNeg = true;
          at += 1;
          continue;
        }
        if (/^(?:n\/a|na|none)$/i.test(token)) {
          strongNeg = true;
          continue;
        }
        if (['and', 'or'].includes(lower)) {
          // A conjunction ends a weak not-scope ("not D-1
          // and D-2" names D-2); strong scopes and the
          // neither list run across it.
          weakNeg = false;
          continue;
        }
        if (['to', 'than', 'is', 'are', 'was', 'were', 'be',
          'been', 'covered', 'included', 'only'].includes(lower)) {
          continue;
        }
        if (/^(?:non|not)-/i.test(token)) {
          strongNeg = true;
          continue;
        }
        if (!weakNeg && !strongNeg) {
          const before = findingIds.length;
          addFindingId(token);
          if (findingIds.length > before) {
            clauseAdded.push(
              findingIds[findingIds.length - 1]);
          }
        }
      }
    }
  }
  // Prose acceptance: "This accepts finding D-1" (also
  // "accepting findings D-1 and D-2"). A questioned
  // acceptance ("Should we accept finding D-1? No."), a
  // denied claim ("the claim that this accepts finding
  // D-1 is false", "it is false that this accepts..."),
  // and a future/hypothetical one ("we will/would accept
  // finding D-1") name nothing: only a present/past
  // acceptance in a declarative sentence counts. Nobody/
  // no-one/hardly subjects, if/hypothetically/in-theory/
  // suppose/imagine/example moods, proposal/draft/proposed
  // subjects, false/premature markers, plan-eventually,
  // reported speech, and quoted/blockquoted acceptance
  // likewise name nothing. A
  // negated acceptance
  // names nothing, however long the negation runs: "does
  // not, under any circumstances whatsoever in this
  // release, accept finding D-1" and "will never, in any
  // release however the platform evolves, accept finding
  // D-1" are refusals, not acceptances. The negation scope
  // is the clause (back to the last sentence/paragraph/
  // heading boundary, reset by a contrastive "but"), so a
  // negation in an earlier sentence ("We do not accept the
  // premise. This accepts finding D-1") does not block a
  // real acceptance, and "not only" is emphasis, not
  // negation. Indented code lines are examples and are
  // excluded from the prose entirely.
  const prose = lines.slice(1)
    .filter((line) => !/^(?: {4,}|\t)/.test(line)).join('\n');
  for (const match of prose.matchAll(
      /\baccept(?:s|ing|ed)?\s+(?:the\s+)?findings?\s+`?\[?([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s+and\s+`?\[?([A-Za-z0-9][A-Za-z0-9._-]*))?/gi)) {
    const before = prose.slice(0, match.index).toLowerCase();
    const boundary = Math.max(
      before.lastIndexOf('.'), before.lastIndexOf(';'),
      before.lastIndexOf('!'), before.lastIndexOf('?'),
      before.lastIndexOf('\n\n'), before.lastIndexOf('\n#'));
    let clause = before.slice(boundary + 1);
    // A contrastive reset only when the contrast actually
    // introduces the acceptance ("does not defer but
    // accepts", "does not defer, however this accepts"):
    // "never, in any release however the platform evolves,
    // accept" and "not, but for the avoidance of doubt,
    // accept" keep their negation.
    for (const marker of [' but ', ' however ']) {
      const at = clause.lastIndexOf(marker);
      if (at === -1) continue;
      const tail = clause.slice(at + marker.length).trim()
        .replace(/^,\s*/, '');
      if (tail === '' ||
          (/^(?:this|it|we|the|that)\b/.test(tail) &&
           !tail.includes(',') &&
           tail.split(/\s+/).filter(Boolean).length <= 3)) {
        clause = tail;
      }
    }
    clause = clause.replace(/\bnot only\b/g, '');
    if (/\b(?:not|never|no longer|cannot|can not)\b|n't\b|\b(?:refus\w*|declin\w*)\s+to\b/
        .test(clause)) continue;
    // The rest of the sentence decides question/denied-
    // claim forms whose marker trails the acceptance.
    const tail = prose.slice(match.index + match[0].length);
    const sentenceTail = tail.split(/[.!?;\n]/)[0].toLowerCase();
    const sentenceEnd = tail[sentenceTail.length] || '';
    if (sentenceEnd === '?') continue;
    if (/^\s*(?:should|shall|can|could|would|will|do|does|did|is|are|was|were)\b/
        .test(clause.trim())) continue;
    // Future/hypothetical modal directly governing the
    // acceptance verb ("will accept", "would gladly
    // accept", "going to accept", "plan to accept").
    if (/\b(?:will|would|shall|should|may|might|could|can|must)(?:\s+\w+ly)?\s*$/
        .test(clause.trim()) ||
        /\b(?:have|has|had|need|needs|needed|ought) to\s*$/
        .test(clause.trim()) ||
        (/^accept\b/i.test(match[0]) &&
         /\b(?:will|would|shall)\b[^.!?;]*,\s*$/
           .test(clause.trim())) ||
        /\b(?:going|plan|plans|planned|intend|intends|intended|propose|proposes|proposed)\s+to\s*$/
          .test(clause.trim())) continue;
    // Denied claim: a claim/assertion/allegation subject
    // judged false/untrue in the same sentence, or a
    // leading "it is false that".
    const sentence = clause + ' ' + sentenceTail;
    if (/\bit is (?:false|untrue|incorrect) that\b/.test(clause) ||
        /\b(?:false|untrue|incorrect)\s+(?:claim|assertion|allegation)\b/
          .test(clause) ||
        (/\b(?:claim|assertion|allegation|statement)\b/
          .test(sentence) &&
         /\b(?:false|untrue|incorrect|not true)\b/
           .test(sentenceTail))) continue;
    // Non-accepting subjects and moods name nothing: nobody/
    // no one accepts, hardly/scarcely accepts, a conditional
    // or hypothetical acceptance (if / hypothetically / in
    // theory / suppose / imagine / for example), a proposal/
    // draft/proposed decision as subject, a bare false
    // marker, a premature acceptance, a plan to accept
    // eventually, and reported speech ("the report says
    // this accepts...") are not this record accepting.
    // Quoted or blockquoted acceptance is quoted text, not
    // a naming. Markers scope to the clause like negation,
    // so a real acceptance in the next sentence still names.
    if (/\b(?:nobody|no[ -]one|none|hardly|scarcely|barely)\b/
          .test(clause) ||
        /\b(?:if|hypothetically|theoretically|in theory|suppose|supposing|imagine|assuming|for example|example)\b/
          .test(clause) ||
        /\b(?:proposal|draft|proposed)\b/.test(clause) ||
        /\bfalse\b/.test(clause) ||
        /\bpremature(?:ly)?\b/.test(sentence) ||
        /\beventually\b/.test(clause) ||
        /^\s*,?\s*(?:if|eventually)\b/.test(sentenceTail) ||
        /\b(?:is|was)\s+(?:false|untrue|incorrect)\b/
          .test(sentenceTail) ||
        /\b(?:says|said|claims|claimed)\b/.test(clause) ||
        /\b(?:report|article|document|memo|email|note)\s+(?:states|stated|notes|noted)\b/
          .test(clause)) continue;
    // Hedged, revoked, conditional, and third-party
    // acceptance likewise names nothing: perhaps/maybe/
    // possibly, supposedly/allegedly/apparently/seemingly/
    // purportedly, arguably/in-principle/on-paper/nominally,
    // conditionally or subject-to-approval, accepted-but-
    // revoked / until-revoked, an old ADR or a previously
    // accepted claim, once-approved/when-the-board-agrees/
    // unless-costs-rise conditions, a vendor/Alice/someone/
    // anyone subject, expect/hope/considering to accept, a
    // whether-it-is-open question, accepting-would-be-wrong,
    // strikethrough, a template, few/rarely subjects, and
    // trailing "accept: no" / "not really" are not this
    // record accepting either. So are probably/likely/
    // presumably/reportedly/technically/effectively/
    // virtually/essentially/basically hedges, temporary/
    // provisional/tentative acceptance (before or after),
    // provided-costs/approval conditions, must-accept
    // obligation, propose/suggest/recommend accepting, a
    // team/management/board/they subject, accepted-but-
    // later-rejected/reversed, superseded-by-ADR,
    // formerly/historically/used-to acceptance, accepting
    // as an option, sort-of/kind-of/almost/nearly, and
    // inline-code or fenced acceptance, trial/pending/
    // short-term/future-effective hedges, and qualified
    // acceptance (temporary basis, with reservations/
    // caveats/conditions, stopgap, for the moment,
    // reluctantly/under protest; see below). Only
    // this record
    // ("This/We accept...") names. Fail-closed only: assuming/for-
    // example acceptance stays unnamed (backlog), never
    // loosened here.
    const clauseWords = clause.trim().split(/\s+/)
      .filter(Boolean);
    const clauseLine = clause.split('\n').pop().trim();
    if (/\b(?:perhaps|maybe|possibly|probably|likely|presumably|reportedly|technically|effectively|virtually|essentially|basically|temporarily|provisionally|tentatively|formerly|historically|almost|nearly|sort of|kind of|supposedly|allegedly|apparently|seemingly|purportedly|arguably|nominally|conditionally|in principle|on paper|in theory|theoretically|ostensibly|experimentally|half[- ]heartedly|halfheartedly)\b/
          .test(sentence) ||
        /\bsubject to (?:[a-z]+ )?(?:approval|review|confirmation|consent|sign-?off|change|reservations?|caveats?|conditions?)\b/
          .test(sentence) ||
        // Qualified/temporary acceptance names nothing:
        // on a temporary/provisional/interim basis, with
        // (some/serious) reservations/caveats/conditions,
        // as a stopgap/interim measure, for the moment, at
        // present, reluctantly/under protest. Unqualified
        // controls still name: "without reservations",
        // "on a permanent basis".
        /\bon (?:an? )?(?:temporary|provisional|tentative|interim|stopgap|short[- ]term|experimental|trial) basis\b/
          .test(sentence) ||
        /\bwith (?:[a-z]+ )?(?:reservations?|caveats?|conditions?|strings attached|misgivings?|doubts?|hesitation|qualifications?)\b/
          .test(sentence) ||
        /\bas an? (?:stopgap|interim measure|temporary measure|provisional measure)\b/
          .test(sentence) ||
        // Hedged-acceptance families, however spelled:
        // interim time (in the meantime/meanwhile), a
        // temporary fix/workaround/experiment/trial, an
        // until-revisit/review bound, a negated or
        // qualified duration (not permanently/finally,
        // semi-/partly-/pseudo-permanently, semi
        // indefinitely, indefinitely-/permanently-/
        // forever-/forevermore-/once-and-for-all-/
        // for-good-ish), approximators (more or less,
        // pretty much, all things/everything considered,
        // roughly/approximately), present-time bounds
        // (currently/presently, as of now/today, right
        // now, at the moment/this time, for the present),
        // de-facto
        // acceptance (by default/in practice/de facto and
        // their hyphenated/joined spellings by-default/
        // in-practice/de-facto/defacto, in effect, for
        // (all) practical purposes, as things/it/matters
        // stand(s), in reality -- no deliberate decision),
        // and frequency/generality hedges (generally
        // speaking, in general, as a (general) rule,
        // typically/normally/ordinarily/usually/commonly/
        // often, in most cases, for the most part -- an
        // acceptance that only usually holds is not this
        // record accepting). Controls still name:
        // unconditionally, without reservations or
        // caveats/strings attached, permanently, on a
        // permanent basis, for good, indefinitely/
        // forever/forevermore/in perpetuity (unbounded
        // durations, like permanent, not hedges), and
        // once and for all / once-and-for-all (a
        // permanent acceptance, not the once-approved
        // condition below); an unbounded duration beside
        // pending (indefinitely/permanently/forever
        // pending, either order) still names nothing, as
        // does pending review.
        /\b(?:in the meantime|meanwhile)\b/.test(sentence) ||
        /\bas an? (?:temporary |provisional |interim |short[- ]term |experimental )?(?:fix|workaround|measure|solution|patch|hack|expedient|experiment|trial|pilot)\b/
          .test(sentence) ||
        /\bworkaround\b/.test(sentence) ||
        /\buntil (?:we |it is |this is )?(?:revisit\w*|review\w*|reconsider\w*|further notice)\b/
          .test(sentence) ||
        /\bnot (?:permanently|finally|fully|completely|entirely)\b/
          .test(sentence) ||
        /\b(?:semi|partly|partially|quasi|pseudo)[- ]?(?:permanent\w*|indefinite\w*|forever(?:more)?|once[- ]and[- ]for[- ]all|for[- ]good)\b/
          .test(sentence) ||
        /\b(?:permanent\w*|indefinite\w*|forever(?:more)?|once[- ]and[- ]for[- ]all|for[- ]good)[- ]?ish\b/
          .test(sentence) ||
        /\b(?:more[- ]or[- ]less|pretty[- ]much|(?:all|everything)[- ](?:things[- ])?considered|roughly|approximately|near[- ]enough)\b/
          .test(sentence) ||
        /\b(?:currently|presently|as[- ]of[- ](?:now|today)|right[- ]now|at[- ]the[- ]moment|at[- ]this[- ]time|for[- ]the[- ]present)\b/
          .test(sentence) ||
        /\b(?:by[- ]default|in[- ]practice|de[- ]?facto|in[- ]effect|in[- ]reality|in[- ]actuality|for[- ](?:all[- ])?practical[- ]purposes|as[- ](?:things|it|matters)[- ]stands?|practically(?:[- ]speaking)?|in[- ]substance|in[- ]essence)\b/
          .test(sentence) ||
        /\b(?:generally(?:[- ]speaking)?|in[- ]general|as[- ]an?[- ](?:general[- ])?rule(?:[- ]of[- ]thumb)?|typically|normally|ordinarily|usually|commonly|frequently|often|in[- ]most[- ]cases|for[- ]the[- ]most[- ]part|most[- ]of[- ]the[- ]time|in[- ]the[- ]main|in[- ]practical[- ]terms|mostly|mainly|largely|predominantly|by[- ]and[- ]large|on[- ]the[- ]whole)\b/
          .test(sentence) ||
        /\b(?:indefinitely|permanently|forever(?:more)?)[- ]pending\b/
          .test(sentence) ||
        /\bpending[- ](?:indefinitely|permanently|forever(?:more)?)\b/
          .test(sentence) ||
        /\bfor the moment\b/.test(sentence) ||
        /\bat present\b/.test(sentence) ||
        /\b(?:reluctantly|grudgingly|begrudgingly|hesitantly|unwillingly|under protest)\b/
          .test(sentence) ||
        // Trial/pending/short-term/future-effective hedges:
        // on trial basis, until further notice, pending
        // confirmation, short term, for the time being, at
        // this stage, (provisional)/[draft], assuming
        // approval, after review, effective next quarter,
        // starting next year, agree/accept later, and may
        // revisit tomorrow are not this record accepting now.
        /\bon (?:a )?trial basis\b/.test(sentence) ||
        /\buntil further notice\b/.test(sentence) ||
        /\bpending (?:confirmation|approval|review|sign-?off|consent)\b/
          .test(sentence) ||
        /\bshort[- ]term\b/.test(sentence) ||
        /\bfor the time being\b/.test(sentence) ||
        /\bat this (?:stage|point)\b/.test(sentence) ||
        /\bfor now\b/.test(sentence) ||
        /\bin the interim\b/.test(sentence) ||
        /\(\s*(?:provisional|draft|tentative|temporary)\s*\)/
          .test(sentence) ||
        /\[\s*(?:provisional|draft|tentative|temporary)\s*\]/
          .test(sentence) ||
        /\bassuming (?:approval|confirmation|consent|sign-?off|review)\b/
          .test(sentence) ||
        /\bafter (?:further |final )?review\b/.test(sentence) ||
        /\b(?:effective|starting|beginning) (?:next|in|from|on)\b/
          .test(sentence) ||
        /\blater\b/.test(sentenceTail) ||
        /\bagree(?:s|d)? later\b/.test(sentence) ||
        /\bmay revisit\b/.test(sentence) ||
        /\brevisit\w*\b[^.!?;]*\btomorrow\b/
          .test(sentence) ||
        /\b(?:revok|reject|revers|overturn|withdraw|rescind)\w*\b/
          .test(sentenceTail) ||
        /\bsuperseded\b/.test(sentence) ||
        /\bprovided\b/.test(
          sentence.replace(/\bas provided\b/g, '')) ||
        /\bused to\b/.test(clause) ||
        /\bin the past\b/.test(clause) ||
        /^\s*(?:is|remains|would be|was)\s+(?:an?|one|the)?\s*option\b/
          .test(sentenceTail) ||
        /^\s*(?:is|remains)\s+optional\b/.test(sentenceTail) ||
        /\brevoked\b/.test(clause) ||
        /\bold (?:adr|decision|record|version)\b/.test(clause) ||
        /\bpreviously\b/.test(clause) ||
        /\bonce (?:approved|agreed|confirmed|signed|accepted)\b/
          .test(clause) ||
        /\bunless\b/.test(clause) ||
        // "Once and for all" / "once-and-for-all" is a
        // permanent acceptance, not a once-approved
        // condition, at either end of the sentence; the
        // -ish spelling is the qualified hedge above, and
        // any other leading once/when/unless condition
        // still names nothing.
        /^(?:when|once(?![- ]and[- ]for[- ]all\b(?![- ]?ish\b))|unless)\b/
          .test(clauseLine) ||
        /^\s*,?\s*(?:when|once(?![- ]and[- ]for[- ]all\b(?![- ]?ish\b))|unless|if)\b/
          .test(sentenceTail) ||
        /(?:^|\s)(?:the\s+)?(?:vendor|alice|someone|anyone|team|management|board|they|he|she|committee|leadership|customer|client|users?|developers?|engineers?)(?:\s+\w+ly)?\s*$/
          .test(clause.trim()) ||
        clauseWords.slice(-4).some((word) =>
          /^(?:expect\w*|hope\w*|hoping|considering|propos\w*|suggest\w*|recommend\w*)$/
            .test(word)) ||
        /\bwhether\b/.test(clause) ||
        /\bwould be (?:wrong|premature|a mistake)\b/
          .test(sentenceTail) ||
        /\b(?:is|remains) open\b/.test(sentenceTail) ||
        clause.includes('~~') || sentenceTail.includes('~~') ||
        /\btemplate\b/.test(clause) ||
        /\b(?:few|rarely)\b/.test(clause) ||
        /^\s*[:,]\s*no\b/.test(sentenceTail) ||
        /\bnot really\b/.test(sentenceTail)) continue;
    const lineStart = prose.lastIndexOf('\n', match.index) + 1;
    const paragraph = before.slice(
      Math.max(before.lastIndexOf('\n\n'),
        before.lastIndexOf('\n#')) + 1);
    // Inline-code acceptance (`this accepts...`) is quoted
    // example text, as is acceptance inside a fenced block:
    // an unmatched backtick run on the line before the verb,
    // or an odd fence count before it, names nothing. A
    // closed code span earlier in the sentence, and a
    // backticked finding id after the verb, still name.
    const linePrefix = prose.slice(lineStart, match.index);
    let codeRun = 0;
    for (const run of linePrefix.matchAll(/`+/g)) {
      if (!codeRun) codeRun = run[0].length;
      else if (run[0].length === codeRun) codeRun = 0;
    }
    const fences = (before.match(/^(?:```|~~~)/gm) || []).length;
    if (/^\s*>/.test(linePrefix) || codeRun ||
        fences % 2 === 1 ||
        (paragraph.match(/"/g) || []).length % 2 === 1 ||
        /["'\u2018\u201c`]\s*$/.test(clause.trimEnd()) ||
        clause.includes('\u201c')) continue;
    addFindingId(match[1]);
    if (match[2]) addFindingId(match[2]);
  }
  return {
    errors,
    adr: { id, number, file: fileName, status, refs, findingIds,
      confirmation: sections.confirmation
        ? sections.confirmation.join('\n') : '' },
  };
}

// Stale-confirmation check: an accepted ADR's Confirmation section
// names how the decision is checked. When it references a concrete
// artifact — a backticked repo path, a scripts/... path, a
// `node <path>` command, or an `npm run <script>` — that artifact
// must still exist, or the confirmation is stale and the decision
// is effectively unchecked. Prose-only confirmation stays valid
// here; the fitness registry (scripts/design-notes.js) is where an
// accepted ADR must gain a runnable/referenced check.
function staleConfirmationErrors(adr, root) {
  if (adr.status !== 'accepted' || !adr.confirmation) return [];
  const errors = [];
  const refs = new Set();
  for (const match of adr.confirmation.matchAll(/`([^`\n]+)`/g)) {
    const token = match[1].trim();
    const nodeCmd = /^node\s+(\S+\.(?:js|mjs|cjs))\b/.exec(token);
    if (nodeCmd) refs.add(nodeCmd[1]);
    else if (/^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)+$/.test(token) &&
        /\.[A-Za-z0-9]+$/.test(token)) refs.add(token);
  }
  for (const match of adr.confirmation
    .matchAll(/\b(scripts\/[A-Za-z0-9._/-]+\.(?:js|mjs|cjs))\b/g)) {
    refs.add(match[1]);
  }
  let scripts = null;
  for (const match of adr.confirmation
    .matchAll(/\bnpm\s+(?:run\s+([A-Za-z0-9:_-]+)|test)\b/g)) {
    if (scripts === null) {
      try {
        const pkgFile = path.join(root, 'package.json');
        const pkgStat = fs.lstatSync(pkgFile);
        if (pkgStat.isSymbolicLink() || !pkgStat.isFile() ||
            pkgStat.size > MAX_FILE_BYTES) {
          scripts = {};
        } else {
          const pkg = parseJsonStrict(fs.readFileSync(pkgFile, 'utf8'));
          scripts = pkg && typeof pkg === 'object' &&
            !Array.isArray(pkg) && pkg.scripts &&
            typeof pkg.scripts === 'object' && !Array.isArray(pkg.scripts)
            ? pkg.scripts : {};
        }
      } catch (_) { scripts = {}; }
    }
    const name = match[1] || 'test';
    if (typeof scripts[name] !== 'string') {
      errors.push(adr.file + ': stale confirmation: references npm ' +
        'script "' + name + '" which package.json no longer defines');
    }
  }
  for (const ref of [...refs].sort()) {
    if (ref.split('/').includes('..')) {
      errors.push(adr.file + ': stale confirmation: references ' +
        ref + ' which escapes the repository and cannot be checked');
      continue;
    }
    const componentError = symlinkComponentError(
      root, path.join(root, ref), adr.file);
    let stat = null;
    try { stat = fs.lstatSync(path.join(root, ref)); } catch (_) {}
    if (componentError || !stat || stat.isSymbolicLink() ||
        !stat.isFile()) {
      errors.push(adr.file + ': stale confirmation: references ' +
        ref + ' which does not exist as a regular file');
    }
  }
  return errors;
}

// Reads .loupe/decisions/*.md. Symlinked files/directories are refused:
// decision records suppress findings, so they are policy, and policy
// must not be redirectable by a committed symlink.
function loadDecisions(dir, options = {}) {
  const errors = [];
  const adrs = [];
  const derivedRoot = options.root ||
    (path.basename(dir) === 'decisions' &&
     path.basename(path.dirname(dir)) === '.loupe'
      ? path.dirname(path.dirname(dir)) : null);
  if (derivedRoot) {
    const componentError = symlinkComponentError(
      derivedRoot, dir, dir);
    if (componentError) return { errors: [componentError], adrs };
  } else if (symlinkedRoot(dir)) {
    return { errors: [dir + ': decisions directory traverses ' +
      'a symlink; policy paths must not redirect through an ' +
      'intermediate link (pass the real directory)'], adrs };
  }
  let entries;
  try {
    if (fs.lstatSync(dir).isSymbolicLink()) {
      return { errors: [dir + ': decisions directory is a symlink'], adrs };
    }
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (error) {
    if (error.code === 'ENOENT') return { errors, adrs, missing: true };
    return { errors: [dir + ': ' + error.message], adrs };
  }
  if (entries.length > 10000) {
    return { errors: [dir + ': too many entries'], adrs };
  }
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (!entry.name.endsWith('.md')) {
      // Decision-shaped files under other extensions (.mdx,
      // .MD, .markdown) are inventoried as errors, never
      // silently skipped beside the loaded ADRs.
      if (/\.(mdx|markdown)$/i.test(entry.name) ||
          /\.MD$/.test(entry.name)) {
        errors.push(entry.name + ': decision file with a ' +
          'non-.md extension is not loaded; rename it to ' +
          'NNNN-short-title.md so it is inventoried');
      }
      continue;
    }
    const absolute = path.join(dir, entry.name);
    if (entry.isSymbolicLink() || !entry.isFile()) {
      errors.push(entry.name + ': not a regular file (symlinks refused)');
      continue;
    }
    const stat = fs.statSync(absolute);
    if (stat.size > MAX_FILE_BYTES) {
      errors.push(entry.name + ': exceeds size cap');
      continue;
    }
    const parsed = parseAdr(entry.name, fs.readFileSync(absolute, 'utf8'));
    errors.push(...parsed.errors);
    if (parsed.adr) adrs.push(parsed.adr);
  }
  const byId = new Map();
  for (const adr of adrs) {
    if (byId.has(adr.id)) errors.push(adr.file + ': duplicate ' + adr.id);
    byId.set(adr.id, adr);
  }
  for (const adr of adrs) {
    for (const [key, target] of Object.entries(adr.refs)) {
      const other = byId.get(target);
      if (!other) {
        errors.push(adr.file + ': ' + key + ' ' + target + ' does not resolve');
      } else if (key === 'superseded-by' &&
          other.refs.supersedes !== adr.id) {
        errors.push(adr.file + ': ' + target +
          ' does not declare Supersedes: ' + adr.id);
      } else if (key === 'supersedes' &&
          other.refs['superseded-by'] !== adr.id) {
        errors.push(adr.file + ': ' + target +
          ' does not declare Superseded-by: ' + adr.id);
      }
    }
  }
  const root = options.root || (path.basename(dir) === 'decisions' &&
    path.basename(path.dirname(dir)) === '.loupe'
    ? path.dirname(path.dirname(dir)) : path.dirname(dir));
  for (const adr of adrs) {
    errors.push(...staleConfirmationErrors(adr, root));
  }
  return { errors, adrs };
}

// Calendar-year horizon for a debt dueDate (Feb 29 clamps to
// Feb 28); past dates are within it — overdue, not invalid.
function dueDateWithinHorizon(ymd, from, years) {
  if (years <= 2) return expiryWithinHorizon(ymd, from);
  const fromDay = typeof from === 'string'
    ? from.slice(0, 10) : from.toISOString().slice(0, 10);
  const [y, m, d] = fromDay.split('-').map(Number);
  if (!y || !m || !d) return false;
  const limit = new Date(Date.UTC(y + years, m - 1, d));
  if (limit.getUTCMonth() !== m - 1) limit.setUTCDate(0);
  return ymd <= limit.toISOString().slice(0, 10);
}

// options.now pins the dueDate horizon clock; options.findingIds
// (a Set/array of resolvable finding ids/fingerprints), when the
// caller has the complete findings set, makes every debt's
// findingIds resolve against it. Without it, findingIds are
// still required and shape-checked; resolvability is then
// enforced where a findings document is present (baseline
// create/check, for the debts backing deferred findings).
function validateDebtRegister(register, options = {}) {
  if (!isPlainObject(register)) {
    return ['debt register must be a JSON object'];
  }
  const errors = unknownKeyErrors(register, new Set(['version', 'debts']),
    'debt register');
  if (register.version !== 1) errors.push('debt register version must be 1');
  if (!Array.isArray(register.debts)) {
    errors.push('debt register debts must be an array');
    return errors;
  }
  if (register.debts.length > 10000) {
    errors.push('debt register debts exceeds 10000 entries');
  }
  const seen = new Set();
  register.debts.forEach((debt, index) => {
    const label = 'debts[' + index + ']';
    if (!isPlainObject(debt)) {
      errors.push(label + ' must be an object');
      return;
    }
    errors.push(...unknownKeyErrors(debt, new Set([
      'id', 'title', 'interest', 'trigger', 'principal', 'frequency',
      'status', 'dueDate', 'findingIds',
    ]), label));
    for (const field of ['id', 'title', 'interest', 'trigger']) {
      if (typeof debt[field] !== 'string' || !debt[field].trim() ||
          debt[field].length > 10000 || CONTROL_OR_BIDI.test(debt[field]) ||
          (field !== 'id' && !isSubstantiveText(debt[field]))) {
        errors.push(label + ': ' + field + ' must be a substantive ' +
          'string (placeholder/deferral text like "x", "someday" ' +
          'or "when needed" records no debt)' +
          (field === 'interest'
            ? ' (the observable recurring cost; unnameable interest ' +
              'is a note, not debt)' : ''));
      }
    }
    if (!DEBT_PRINCIPALS.has(debt.principal)) {
      errors.push(label + ': principal must be S, M, or L ' +
        '(one-off cost to pay the debt down)');
    }
    if (!DEBT_FREQUENCIES.has(debt.frequency)) {
      errors.push(label + ': frequency must be one of ' +
        [...DEBT_FREQUENCIES].join(', '));
    }
    if (!DEBT_STATUSES.has(debt.status)) {
      errors.push(label + ': status must be one of ' +
        [...DEBT_STATUSES].join(', '));
    }
    if (debt.dueDate !== undefined && !isIsoDate(debt.dueDate)) {
      errors.push(label + ': dueDate must be an ISO date');
    } else if (debt.dueDate !== undefined &&
        !dueDateWithinHorizon(debt.dueDate.slice(0, 10),
          options.now || new Date(),
          isLongHorizonTrigger(debt.trigger) ? 5 : 2)) {
      // The trigger is the primary due mechanism and the
      // dueDate its backstop: with a trigger that names an
      // event with real substance (isLongHorizonTrigger)
      // the backstop may sit up to 5 years out (a platform
      // migration three years away is a real horizon, not
      // suppression). A short or placeholder trigger keeps
      // the 2-year acceptance horizon, and the error names
      // which branch refused and why, so a thin trigger is
      // not mistaken for a date that is simply too far.
      const reason = isLongHorizonTrigger(debt.trigger)
        ? 'dueDate is more than 5 years out; a debt due ' +
          'that far away is suppression without a review date'
        : isSubstantiveText(debt.trigger)
          ? 'dueDate is more than 2 years out and the ' +
            'trigger is too thin to unlock the 5-year ' +
            'backstop (a long-horizon trigger names an ' +
            'event in at least two distinct words totalling ' +
            '8+ characters, e.g. "platform migration"; ' +
            'short triggers like "Q3" pass as fields but ' +
            'keep the 2-year horizon)'
          : 'dueDate is more than 2 years out and the ' +
            'trigger is placeholder or deferral text, so ' +
            'the 5-year backstop does not apply';
      errors.push(label + ': ' + reason);
    }
    if (debt.status === 'open' && debt.dueDate === undefined &&
        !debt.trigger) {
      errors.push(label + ': open debt needs a trigger or dueDate');
    }
    if (!Array.isArray(debt.findingIds) ||
        debt.findingIds.length === 0 || debt.findingIds.length > 100 ||
        debt.findingIds.some((id) => typeof id !== 'string' ||
          !/^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$/.test(id)) ||
        new Set(debt.findingIds).size !== debt.findingIds.length) {
      errors.push(label + ': findingIds must be a non-empty array ' +
        'of distinct finding ids (a debt linked to no finding ' +
        'backs no deferral)');
    } else if (options.findingIds) {
      const resolvable = options.findingIds instanceof Set
        ? options.findingIds : new Set(options.findingIds);
      for (const id of debt.findingIds) {
        if (!resolvable.has(id)) {
          errors.push(label + ': findingIds entry ' + id +
            ' does not resolve to a finding');
        }
      }
    }
    if (typeof debt.id === 'string') {
      if (seen.has(debt.id)) errors.push(label + ': duplicate id');
      seen.add(debt.id);
    }
  });
  return errors;
}

// Overdue debt is unfinished business, not a clean register:
// an open debt whose dueDate has passed is incomplete (exit
// 10 in decisions validate), exactly like an expired
// acceptance. Paid, accepted, and dropped are decisions that
// resolve the entry — a past dueDate on one of those is
// history, not a debt that stays overdue forever.
function overdueDebts(register, now = new Date()) {
  if (!register || !Array.isArray(register.debts)) return [];
  const today = now.toISOString().slice(0, 10);
  return register.debts.filter((debt) => debt &&
    debt.status === 'open' &&
    isIsoDate(debt.dueDate) &&
    debt.dueDate.slice(0, 10) < today);
}

// Accepted trade-offs must link an ADR that exists, is
// accepted, is not superseded, and names this finding in its
// Findings: list — an accepted ADR about something else (or
// naming a different finding, or none) suppresses nothing.
// Deferred-debt findings must be backed by an open, not
// overdue entry in the decision-debt register naming the
// finding; deferring into a register that does not exist, or
// that never heard of the finding, is suppression the same
// way. Returns error strings (empty = every acceptance and
// deferral is backed). options: {now, debtFile}.
function decisionLinkErrors(root, doc, decisionsDir, options = {}) {
  const findings = designFindingsOf(doc);
  const accepted = findings
    .filter((finding) => finding.decisionRef !== undefined);
  const deferred = findings
    .filter((finding) => finding.status === 'deferred-debt');
  if (!accepted.length && !deferred.length) return [];
  const dir = decisionsDir || path.join(root, '.loupe', 'decisions');
  const linkErrors = [];
  if (accepted.length) {
    const { errors, adrs, missing } = loadDecisions(dir, { root });
    if (missing) {
      linkErrors.push('design finding(s) link ADRs but ' + dir +
        ' does not exist; an acceptance without a decision record is ' +
        'suppression');
    } else if (errors.length) {
      linkErrors.push(...errors);
    } else {
      const byId = new Map(adrs.map((adr) => [adr.id, adr]));
      for (const finding of accepted) {
        const ref = typeof finding.decisionRef === 'string'
          ? 'ADR-' + String(Number(finding.decisionRef.slice(4)))
            .padStart(4, '0')
          : finding.decisionRef;
        const adr = byId.get(ref);
        if (!adr) {
          linkErrors.push(finding.id + ': decisionRef ' +
            finding.decisionRef +
            ' does not resolve to an ADR in ' + dir);
        } else if (finding.status === 'accepted-tradeoff' &&
            adr.status !== 'accepted') {
          linkErrors.push(finding.id + ': ' + finding.decisionRef +
            ' is ' + adr.status + ', not accepted');
        } else if (finding.status === 'accepted-tradeoff' &&
            adr.refs['superseded-by']) {
          // Status: accepted beside a reciprocal
          // Superseded-by is a superseded decision wearing an
          // accepted label; it suppresses nothing.
          linkErrors.push(finding.id + ': ' + finding.decisionRef +
            ' is superseded by ' + adr.refs['superseded-by'] +
            '; a superseded ADR cannot back an accepted trade-off');
        } else if (finding.status === 'accepted-tradeoff' &&
            !adr.findingIds.includes(finding.id) &&
            !adr.findingIds.includes(designFingerprint(finding))) {
          linkErrors.push(finding.id + ': ' + finding.decisionRef +
            ' does not name this finding in its Findings: list' +
            (adr.findingIds.length
              ? ' (it names ' + adr.findingIds.join(', ') + ')'
              : ' (it has no Findings: line)') +
            '; an ADR about a different finding suppresses nothing');
        }
      }
    }
  }
  if (deferred.length) {
    const debtFile = options.debtFile || path.join(dir, 'debt.json');
    let register = null;
    const componentError = symlinkComponentError(root, debtFile,
      debtFile);
    if (componentError) {
      linkErrors.push(componentError);
    } else {
      try {
        register = readJsonFile(debtFile, 'debt register');
      } catch (error) {
        linkErrors.push('deferred-debt finding(s) ' +
          deferred.map((finding) => finding.id).join(', ') +
          ' have no readable decision-debt register at ' +
          debtFile + ' (' + error.message + '); a deferral ' +
          'without a debt record is suppression');
      }
    }
    if (register) {
      const registerErrors = validateDebtRegister(register,
        { now: options.now });
      if (registerErrors.length) {
        linkErrors.push(...registerErrors.map((error) =>
          debtFile + ': ' + error));
      } else {
        const now = options.now || new Date();
        for (const finding of deferred) {
          const backing = register.debts.filter((debt) =>
            debt.findingIds.includes(finding.id) ||
            debt.findingIds.includes(designFingerprint(finding)));
          if (!backing.length) {
            linkErrors.push(finding.id + ': no debt register ' +
              'entry names this finding in findingIds; a ' +
              'deferral without a debt record is suppression');
            continue;
          }
          // A backing entry may also name findings outside
          // this document (a shared debt covering D-1 and
          // D-2, audited here for D-1 only): the entry must
          // name a finding in this document to back its
          // deferral, but its other findingIds need not
          // resolve against a partial audit.
          const live = backing.filter((debt) =>
            debt.status === 'open' &&
            !overdueDebts({ debts: [debt] }, now).length);
          if (!live.length) {
            linkErrors.push(finding.id + ': debt register ' +
              'entry backing this deferral is not open and ' +
              'current (status ' +
              backing.map((debt) => debt.status).join(', ') +
              (backing.some((debt) =>
                overdueDebts({ debts: [debt] }, now).length)
                ? ', overdue' : '') +
              '); paid/accepted/dropped or overdue debt backs ' +
              'no deferral');
          }
        }
      }
    }
  }
  return linkErrors;
}

// --- CLI ---

const VALUE_FLAGS = new Set(['root', 'findings', 'out', 'baseline', 'now',
  'dir', 'debt']);
const BOOL_FLAGS = new Set(['fail-on-new', 'force', 'allow-unignored',
  'allow-tracked-baseline', 'allow-incomplete', 'allow-empty']);

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) { args._.push(arg); continue; }
    const eq = arg.indexOf('=');
    const key = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
    if (Object.hasOwn(args, key)) throw new Error('duplicate flag (redacted)');
    if (BOOL_FLAGS.has(key)) {
      if (eq !== -1) throw new Error('--' + key + ' takes no value');
      args[key] = true;
    } else if (VALUE_FLAGS.has(key)) {
      // argv is cliGate-normalized: a --value here came
      // from --flag=--value and is consumed as the value.
      const value = eq === -1 ? argv[++i] : arg.slice(eq + 1);
      if (!value) {
        throw new Error('--' + key + ' needs a value');
      }
      args[key] = value;
    } else throw new Error('unknown flag (redacted)');
  }
  return args;
}

function readJsonFile(file, label) {
  const stat = fs.lstatSync(file);
  if (!stat.isFile()) throw new Error(label + ' is not a regular file');
  if (stat.size > MAX_FILE_BYTES) throw new Error(label + ' exceeds size cap');
  return parseJsonStrict(fs.readFileSync(file, 'utf8'));
}

// A nonexistent --root is invalid usage (64) with a clean
// message in every subcommand — never a raw ENOENT from the
// baseline path, and never exit 10 (incomplete) from decisions
// validate treating the missing root as zero records inspected.
function assertRootDirectory(root, spelled) {
  // A symlinked --root is refused (64) however spelled,
  // like every checker (PR #19 r3): decision records and
  // baselines are policy, and policy must not be
  // redirectable through an intermediate link (link/sub)
  // or a '..' spelling. Judge the raw spelling with the
  // shared symlinkedRoot walk.
  if (symlinkedRoot(spelled || root)) {
    throw new Error('--root is a symlink (or traverses ' +
      'one); refusing to follow it (pass the real ' +
      'directory): ' + (spelled || root));
  }
  let stat;
  try {
    stat = fs.lstatSync(root);
  } catch (_) {
    throw new Error('--root does not exist: ' + root);
  }
  if (!stat.isDirectory()) {
    throw new Error('--root is not a directory: ' + root);
  }
}

// Guard a --dir/--debt/--baseline argument as spelled
// (PR #19 r4 MUST 3): resolving first lexically cancels
// link/../outside and launders the intermediate link, and
// the in-root component walk returns null outside root.
// A relative spelling is walked segment by segment from
// the (already verified) root, preserving '..' so the OS
// judges the physical tree; an absolute spelling outside
// root gets the symlinkedRoot walk. Absolute in-root
// spellings keep the existing in-root guards (their
// ancestors above root are the caller's environment).
function assertPathArgNoSymlink(root, label, raw) {
  if (!raw) return;
  const resolved = path.resolve(root, raw);
  let traverses = false;
  if (path.isAbsolute(raw)) {
    traverses = !inside(root, resolved) && symlinkedRoot(raw);
  } else {
    let prefix = root;
    for (const segment of raw.split(/[\\/]+/)) {
      if (!segment) continue;
      prefix += path.sep + segment;
      try {
        if (fs.lstatSync(prefix).isSymbolicLink()) {
          traverses = true;
          break;
        }
      } catch (_) { /* missing: reported by the caller */ }
    }
  }
  if (traverses) {
    throw new Error(label + ' is a symlink (or traverses ' +
      'one); refusing to follow it (pass the real ' +
      'path): ' + raw);
  }
}

function baselineCommand(action, args) {
  const root = path.resolve(args.root || '.');
  assertRootDirectory(root, args.root || '.');
  if (!args.findings) throw new Error('baseline ' + action + ' needs --findings');
  const loaded = loadFindings(args.findings);
  if (loaded.errors.length) {
    for (const error of loaded.errors.slice(0, 50)) {
      console.error(args.findings + ': ' + error);
    }
    return 64;
  }
  const doc = loaded.doc;
  const now = args.now ? new Date(args.now) : new Date();
  if (args.now && (!isIsoDate(args.now) || Number.isNaN(now.getTime()))) {
    console.error('--now must be an ISO date or date-time');
    return 64;
  }
  if (args.now) assertNotBackdated('--now', args.now);
  const linkErrors = decisionLinkErrors(root, doc, null, { now });
  if (linkErrors.length) {
    for (const error of linkErrors.slice(0, 50)) console.error(error);
    return 64;
  }
  // Covered units verify against --root on create too
  // (PR #19 r3 MUST 3, mirroring baseline.js): a ghost
  // reviewed_path is fabricated coverage and refuses
  // (64, nothing written) even with --allow-incomplete;
  // other incompleteness (deferred/blocked units,
  // not_inspected, gaps) exits 10 unless
  // --allow-incomplete, and baselining despite it still
  // exits 10.
  const pathProblems = reviewedPathProblems(doc, root);
  if (action === 'create' && pathProblems.length) {
    for (const problem of pathProblems.slice(0, 50)) {
      console.error(args.findings + ': ' + problem);
    }
    return 64;
  }
  if (action === 'create') {
    const design = designFindingsOf(doc);
    if (!design.length && !args['allow-empty']) {
      console.error('findings document has no design findings; refusing ' +
        'to write an empty design baseline from a document that ' +
        'inspected no design (pass --allow-empty if that is intended)');
      return 10;
    }
    const needsEvidence = design.filter((finding) =>
      finding.status === 'needs-evidence' ||
      designVerdictOf(finding) === 'needs-evidence');
    const expired = design.filter((finding) =>
      isExpiredAcceptance(finding, now));
    const gaps = gapsOf(doc);
    const incomplete = needsEvidence.length || expired.length ||
      gaps.length ||
      isIncomplete(doc, now, { pathsVerified: true });
    if (incomplete && !args['allow-incomplete']) {
      console.error('design document is incomplete (' +
        [needsEvidence.length && needsEvidence.length + ' needs-evidence',
          expired.length && expired.length + ' expired acceptance(s) ' +
            'back to open awaiting re-decision',
          gaps.length && gaps.length + ' coverage gap(s)',
          isIncomplete(doc, now, { pathsVerified: true }) &&
            'unfinished coverage (deferred/blocked units, ' +
            'not_inspected, or unclear/unchecked findings)']
          .filter(Boolean).join(', ') +
        '); baselining now would mark unfinished work as known or drop ' +
        'it from the backlog. Finish it, or pass --allow-incomplete ' +
        '(unfinished findings stay out of the baseline either way).');
      return 10;
    }
    const out = path.resolve(root,
      args.out || path.join('.loupe', 'baseline.design.json'));
    if (!inside(root, out)) throw new Error('--out must stay inside --root');
    if (path.relative(root, out).split(path.sep)[0] === '.git') {
      throw new Error('--out must not be inside .git/');
    }
    assertNoSymlinkDirs(root, out);
    const baseline = createDesignBaseline(doc, { now });
    const selfErrors = validateDesignBaseline(baseline);
    if (selfErrors.length) {
      throw new Error('refusing to write a baseline check would reject: ' +
        selfErrors.slice(0, 5).join('; '));
    }
    if (!args['allow-unignored'] && !isIgnored(root, out)) {
      throw new Error(out + ' is not gitignored. It lists unfixed design ' +
        'defects — add .loupe/ to .gitignore first, or pass ' +
        '--allow-unignored if you accept the risk.');
    }
    writeGuarded(out, JSON.stringify(baseline, null, 2) + '\n',
      { force: Boolean(args.force), root, dirMode: 0o700 });
    fs.chmodSync(out, 0o600);
    console.log('design baseline written: ' + out + ' (' +
      baseline.findings.length + ' findings)');
    console.log('Keep it private: it lists unfixed design defects. ' +
      'Gitignore .loupe/.');
    return incomplete ? 10 : 0;
  }
  assertPathArgNoSymlink(root, '--baseline', args.baseline);
  const baselineFile = path.resolve(root,
    args.baseline || path.join('.loupe', 'baseline.design.json'));
  let baseline;
  try {
    if (inside(root, baselineFile)) assertNoSymlinkDirs(root, baselineFile);
    if (!args['allow-tracked-baseline'] && isTracked(root, baselineFile)) {
      throw new Error('design baseline is tracked in git — a committed ' +
        'baseline is attacker-controlled; restore it from a private ' +
        'store or pass --allow-tracked-baseline if you authored it');
    }
    baseline = readJsonFile(baselineFile, 'design baseline');
  } catch (error) {
    console.error(baselineFile + ': ' + error.message);
    return 64;
  }
  const baselineErrors = validateDesignBaseline(baseline);
  if (baselineErrors.length) {
    for (const error of baselineErrors.slice(0, 50)) {
      console.error(baselineFile + ': ' + error);
    }
    return 64;
  }
  const result = compareDesignBaseline(baseline, doc, { now });
  // Known-only is not clean when coverage did not happen: gaps /
  // not_inspected / unfinished units make the check incomplete (10),
  // aligned with the security baseline. Covered reviewed_paths
  // verify against --root here too (PR #19 r2).
  const incomplete = isIncomplete(doc, now,
    { pathsVerified: pathProblems.length === 0 });
  console.log(JSON.stringify({
    ...result,
    ...(gapsOf(doc).length ? { gaps: gapsOf(doc).map((gap) =>
      pickFields(gap, ['scope', 'reason', 'id'])) } : {}),
    ...(pathProblems.length
      ? { reviewedPathProblems: pathProblems } : {}),
    incomplete,
  }, null, 2));
  if (args['fail-on-new'] && result.gating.length) return 1;
  if (result.needsEvidence.length || result.expiredAcceptances.length ||
      incomplete) {
    return 10;
  }
  return 0;
}

function decisionsCommand(args) {
  const root = path.resolve(args.root || '.');
  assertRootDirectory(root, args.root || '.');
  const now = args.now ? new Date(args.now) : new Date();
  if (args.now && (!isIsoDate(args.now) || Number.isNaN(now.getTime()))) {
    console.error('--now must be an ISO date or date-time');
    return 64;
  }
  if (args.now) assertNotBackdated('--now', args.now);
  assertPathArgNoSymlink(root, '--dir', args.dir);
  assertPathArgNoSymlink(root, '--debt', args.debt);
  const dir = path.resolve(root, args.dir || path.join('.loupe', 'decisions'));
  const { errors, adrs, missing } = loadDecisions(dir, { root });
  const debtFile = args.debt
    ? path.resolve(root, args.debt)
    : path.join(dir, 'debt.json');
  let debts = null;
  if (args.debt || fs.existsSync(debtFile)) {
    try {
      if (inside(root, debtFile)) assertNoSymlinkDirs(root, debtFile);
      debts = readJsonFile(debtFile, 'debt register');
      errors.push(...validateDebtRegister(debts, { now }));
    } catch (error) {
      errors.push(debtFile + ': ' + error.message);
    }
  }
  if (errors.length) {
    for (const error of errors.slice(0, 50)) console.error(error);
    return 64;
  }
  if (missing || (!adrs.length && !(debts && debts.debts.length))) {
    console.error('no decision records inspected in ' + dir +
      ' (zero inspected is incomplete, not clean)');
    return 10;
  }
  const overdue = overdueDebts(debts, now);
  console.log(JSON.stringify({
    decisions: adrs.map((adr) => ({
      id: adr.id, file: adr.file, status: adr.status,
      ...(adr.findingIds.length ? { findings: adr.findingIds } : {}),
    })),
    ...(debts ? {
      debts: debts.debts.map((debt) => ({
        id: debt.id, status: debt.status, principal: debt.principal,
        frequency: debt.frequency,
        ...(debt.dueDate ? { dueDate: debt.dueDate } : {}),
        ...(overdue.includes(debt) ? { overdue: true } : {}),
      })),
    } : {}),
    ...(overdue.length ? {
      incomplete: true,
      problems: overdue.map((debt) => debt.status + ' debt ' +
        debt.id + ' is overdue (dueDate ' + debt.dueDate +
        '); pay it, re-decide it, or move the date with a reason ' +
        'recorded — an overdue open debt does not validate ' +
        'clean'),
    } : {}),
  }, null, 2));
  return overdue.length ? 10 : 0;
}

function selfTest() {
  const os = require('node:os');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-design-selftest-'));
  try {
    const finding = {
      kind: 'design', id: 'D-1', ruleId: 'dual-write-no-reconciliation',
      axis: 'data-consistency', severity: 'major', confidence: 'CONFIRMED',
      verdict: 'confirmed',
      evidenceKind: { state: 'implemented', source: 'code', strength: 'observed' },
      title: 'Orders dual-written without reconciliation',
      flow: 'checkout', component: 'orders-api',
      invariant: 'one authoritative store per order',
      consequence: 'stores diverge silently',
      smallestFix: 'write once, derive the copy',
      reversibility: 'hard-to-reverse', blastRadius: 'system',
      status: 'open',
    };
    const doc = { version: 1, findings: [finding] };
    const baseline = createDesignBaseline(doc);
    const known = compareDesignBaseline(baseline, doc);
    const worsened = compareDesignBaseline(baseline, {
      version: 1,
      findings: [{ ...finding, severity: 'blocker' }],
    });
    const accepted = {
      ...finding, id: 'D-2', status: 'accepted-tradeoff',
      verdict: 'tradeoff-accepted', decisionRef: 'ADR-0001',
      revisitWhen: 'second writer appears', expiresAt: '2020-01-01',
    };
    const expired = compareDesignBaseline(
      createDesignBaseline({ version: 1, findings: [{ ...accepted, expiresAt: '2027-06-01' }] }),
      { version: 1, findings: [accepted] },
      { now: new Date('2026-01-01T00:00:00Z') });
    fs.mkdirSync(path.join(root, '.loupe', 'decisions'), { recursive: true });
    fs.writeFileSync(path.join(root, '.loupe', 'decisions', '0001-one-store.md'),
      '# ADR-0001: One authoritative store\nStatus: accepted\n' +
      'Date: 2026-01-01\nRevisit-when: second writer appears\n' +
      'Findings: D-2\n\n## Context\nTwo stores diverge.\n\n' +
      '## Decision\nOne authoritative store.\n\n' +
      '## Consequences\nDerived copies may lag.\n\n' +
      '## Confirmation\nReconciliation job reports zero divergence.\n');
    const decisions = loadDecisions(path.join(root, '.loupe', 'decisions'));
    const checks = [
      ['baselined finding is known on re-check', known.known.length === 1],
      ['severity raise worsens and gates',
        worsened.worsened.length === 1 && worsened.gating.length === 1],
      // Expired acceptance returns to open and worsens; it gates once
      // re-verified confirmed (only confirmed blocker/major gates),
      // and until then the run is incomplete, never clean.
      ['expired acceptance returns to open and worsens',
        expired.expiredAcceptances.length === 1 &&
        expired.worsened.length === 1 && expired.gating.length === 0],
      ['crafted baseline is rejected',
        validateDesignBaseline({ ...baseline, findings: [
          { ...baseline.findings[0], component: 'other' }] }).length > 0],
      ['valid ADR loads', decisions.errors.length === 0 &&
        decisions.adrs.length === 1],
      ['debt without interest is rejected',
        validateDebtRegister({ version: 1, debts: [{
          id: 'debt-1', title: 'x', principal: 'S', frequency: 'rare',
          trigger: 'later', status: 'open',
        }] }).length > 0],
    ];
    const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
    if (failed.length) {
      console.error('design self-test FAILED: ' + failed.join('; '));
      return 1;
    }
    console.log('design self-test: ok (' + checks.length + ' checks)');
    return 0;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const USAGE = 'usage: node scripts/design.js baseline create|check ' +
  '--root <repo> --findings <findings.json> [--out <file>] ' +
  '[--baseline <file>] [--now <ISO date>] [--dir <decisions-dir>] ' +
  '[--debt <file>] [--fail-on-new] [--force] [--allow-unignored] ' +
  '[--allow-tracked-baseline] [--allow-incomplete] [--allow-empty] ' +
  '| decisions validate --root <repo> [--dir <decisions-dir>] ' +
  '[--debt <file>] [--now <ISO date>] ' +
  '| --self-test';

function main(argv) {
  if (hasUnknownFlag(argv.slice(2),
      [...VALUE_FLAGS].map((f) => '--' + f),
      [...BOOL_FLAGS].map((f) => '--' + f))) {
    console.error(USAGE);
    return 64;
  }
  const gated = cliGate(argv.slice(2), {
    valueFlags: [...VALUE_FLAGS].map((f) => '--' + f),
    boolFlags: [...BOOL_FLAGS].map((f) => '--' + f),
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  let args;
  try {
    args = parseArgs([argv[0], argv[1], ...gated.args]);
  } catch (error) {
    console.error(error.message + '\n' + USAGE);
    return 64;
  }
  const [command, action] = args._;
  const valid = (command === 'baseline' &&
      ['create', 'check'].includes(action) && args._.length === 2) ||
    (command === 'decisions' && action === 'validate' &&
      args._.length === 2);
  if (!valid) {
    console.error(USAGE);
    return 64;
  }
  const allowed = command === 'decisions'
    ? ['root', 'dir', 'debt', 'now']
    : action === 'create'
      ? ['root', 'findings', 'out', 'now', 'force', 'allow-unignored',
        'allow-incomplete', 'allow-empty']
      : ['root', 'findings', 'baseline', 'now', 'fail-on-new',
        'allow-tracked-baseline'];
  for (const key of Object.keys(args)) {
    if (key !== '_' && !allowed.includes(key)) {
      console.error('design: --' + key + ' is not valid for ' +
        command + ' ' + action);
      return 64;
    }
  }
  try {
    return command === 'baseline'
      ? baselineCommand(action, args)
      : decisionsCommand(args);
  } catch (error) {
    console.error(error.message);
    return 64;
  }
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = {
  createDesignBaseline, validateDesignBaseline, compareDesignBaseline,
  parseAdr, loadDecisions, staleConfirmationErrors,
  validateDebtRegister, overdueDebts, decisionLinkErrors,
  designFindingsOf, main,
};
