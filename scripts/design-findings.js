'use strict';

// Design findings: the kind:"design" half of the findings.json envelope.
//
// Security findings answer "can an attacker break this?"; design
// findings answer "will this shape keep working as it changes, fails,
// and grows?" They share the envelope (one findings.json per run) but
// not the vocabulary: design severity is blocker|major|minor|note (not
// the security scale), identity is ruleId + component/flow + invariant
// (not file/line — design defects move when code moves), the baseline
// is a separate namespace (.loupe/baseline.design.json, see
// scripts/design.js), and SARIF export is a separate "Loupe Design"
// run so trade-offs never pollute code scanning.
//
// No numeric scorecard gates: severity is calibrated qualitatively
// (impact x blast radius x irreversibility x time-to-hit, discounted
// by detectability and evidence strength), and the non-compensable
// gates below cannot be averaged away by strength elsewhere. A 0-10
// axis score is false precision and is rejected by design.
//
// Zero dependencies. Used by findings.js (validation), design.js
// (baseline + decisions), and findings-to-sarif.js (design run).

const crypto = require('node:crypto');
const {
  CONTROL_OR_BIDI, isPlainObject, validCalendarDate,
  expiryWithinHorizon, unknownKeyErrors, cliGate,
} = require('./lib');

const DESIGN_AXES = new Set([
  'correctness', 'boundaries-ownership', 'data-consistency',
  'failure-recovery', 'contract-compatibility', 'migration-safety',
  'evolvability', 'operability', 'cost-proportionality',
]);
const DESIGN_SEVERITIES = new Set(['blocker', 'major', 'minor', 'note']);
const DESIGN_SEVERITY_RANK = { note: 0, minor: 1, major: 2, blocker: 3 };
// Evidence-kind taxonomy: what state the design is in, where the
// evidence came from, and how strong it is. A proposed design seen in
// a document is not an implemented design observed at runtime, and a
// finding must say which it is judging.
const EVIDENCE_STATES = new Set(['proposed', 'implemented', 'retired']);
const EVIDENCE_SOURCES = new Set(['code', 'document', 'runtime', 'deployment']);
const EVIDENCE_STRENGTHS = new Set(
  ['unverified', 'assumed', 'documented', 'observed']);
const DESIGN_CONFIDENCES = new Set(['CONFIRMED', 'LIKELY', 'POSSIBLE']);
const CONFIDENCE_RANK = { POSSIBLE: 0, LIKELY: 1, CONFIRMED: 2 };
const REVERSIBILITIES = new Set(
  ['reversible', 'hard-to-reverse', 'irreversible']);
const REVERSIBILITY_RANK = {
  reversible: 0, 'hard-to-reverse': 1, irreversible: 2,
};
const BLAST_RADII = new Set(['local', 'component', 'system', 'all-tenants']);
const BLAST_RANK = { local: 0, component: 1, system: 2, 'all-tenants': 3 };
const DESIGN_STATUSES = new Set([
  'open', 'accepted-tradeoff', 'deferred-debt', 'needs-evidence',
  'resolved', 'refuted',
]);
// Design verifier verdicts (finder != verifier, same discipline as
// the security second check). Only confirmed blocker/major gates.
const DESIGN_VERDICTS = new Set([
  'confirmed', 'refuted', 'needs-evidence', 'tradeoff-accepted',
  'debt-recorded',
]);
// Non-compensable gates: a confirmed defect on one of these axes is
// never offset by quality elsewhere and never calibrated below major.
const DESIGN_GATES = new Set([
  'correctness', 'tenant-authorization', 'sensitive-data-deletion',
  'migration', 'recoverability',
]);
const RULE_ID = /^[a-z][a-z0-9-]{2,80}$/;
const DECISION_REF = /^ADR-\d{1,6}$/;
const MAX_STRING = 10000;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?)?$/;

function normalizeForFingerprint(value) {
  return String(value || '').normalize('NFC').toLowerCase()
    .replace(/[^\p{L}\p{M}\p{N}]+/gu, ' ').trim();
}

function requireString(errors, finding, field, label, max = MAX_STRING) {
  const value = finding[field];
  if (typeof value !== 'string' || !value.trim()) {
    errors.push(label + ': ' + field + ' must be a non-empty string');
  } else if (value.length > max) {
    errors.push(label + ': ' + field + ' exceeds ' + max + ' characters');
  } else if (CONTROL_OR_BIDI.test(value)) {
    errors.push(label + ': ' + field +
      ' must not contain control or bidi characters');
  }
}

function optionalString(errors, finding, field, label, max = MAX_STRING) {
  if (finding[field] !== undefined) {
    requireString(errors, finding, field, label, max);
  }
}

function isIsoDate(value) {
  return typeof value === 'string' && ISO_DATE.test(value) &&
    validCalendarDate(value.slice(0, 10)) &&
    !Number.isNaN(Date.parse(value.length === 10 ? value + 'T23:59:59.999Z' : value));
}

// Identity is ruleId + component/flow + invariant: rewording the title,
// moving the code, or re-calibrating severity keeps the same finding;
// pointing the same rule at a different component or invariant is a
// different finding. Wording and line numbers are deliberately absent.
function designFingerprint(finding) {
  const basis = [
    'design',
    normalizeForFingerprint(finding.ruleId),
    normalizeForFingerprint(finding.component),
    normalizeForFingerprint(finding.flow),
    normalizeForFingerprint(finding.invariant),
  ].join('|');
  return 'loupe-design-' +
    crypto.createHash('sha256').update(basis).digest('hex').slice(0, 16);
}

function designVerdictOf(finding) {
  return finding.verdict === undefined ? 'unchecked' : finding.verdict;
}

// An acceptance (trade-off or deferred debt) past its expiry is open
// again: expiry returns the finding to the gate, it never silently
// renews. `now` is injectable so checks are reproducible in tests.
function isExpiredAcceptance(finding, now = new Date()) {
  return ['accepted-tradeoff', 'deferred-debt'].includes(finding.status) &&
    isIsoDate(finding.expiresAt) &&
    Date.parse(finding.expiresAt.length === 10
      ? finding.expiresAt + 'T23:59:59.999Z' : finding.expiresAt) <= now.getTime();
}

function effectiveStatus(finding, now = new Date()) {
  return isExpiredAcceptance(finding, now) ? 'open' : finding.status;
}

// The gate: only a confirmed, effectively-open blocker/major blocks.
// Accepted trade-offs, recorded debt, needs-evidence hypotheses, and
// refuted/resolved findings never gate — but an expired acceptance is
// open again and gates like any other confirmed blocker/major.
function isGatingDesignFinding(finding, now = new Date()) {
  return finding.kind === 'design' &&
    designVerdictOf(finding) === 'confirmed' &&
    effectiveStatus(finding, now) === 'open' &&
    DESIGN_SEVERITY_RANK[finding.severity] >= DESIGN_SEVERITY_RANK.major;
}

const DESIGN_FINDING_FIELDS = new Set([
  'kind', 'id', 'title', 'flow', 'component', 'invariant',
  'consequence', 'smallestFix', 'ruleId', 'axis', 'severity',
  'confidence', 'evidenceKind', 'reversibility', 'blastRadius',
  'status', 'gate', 'verdict', 'decisionRef', 'revisitWhen',
  'expiresAt', 'location', 'fitnessMode', 'fingerprint',
]);

function validateDesignFinding(finding, index, options = {}) {
  const label = 'findings[' + index + ']';
  if (!isPlainObject(finding)) return [label + ' must be an object'];
  const errors = unknownKeyErrors(finding, DESIGN_FINDING_FIELDS, label);
  if (finding.kind !== 'design') {
    errors.push(label + ': kind must be "design"');
  }
  for (const field of ['id', 'title', 'flow', 'component', 'invariant',
    'consequence', 'smallestFix']) {
    requireString(errors, finding, field, label,
      ['flow', 'component'].includes(field) ? 500 : MAX_STRING);
  }
  // Identity fields must survive fingerprint normalization, otherwise
  // distinct findings collide into one fingerprint and hide each other.
  for (const field of ['component', 'flow', 'invariant']) {
    if (typeof finding[field] === 'string' && finding[field].trim() &&
        !normalizeForFingerprint(finding[field])) {
      errors.push(label + ': ' + field + ' must contain letters or digits');
    }
  }
  if (typeof finding.ruleId !== 'string' || !RULE_ID.test(finding.ruleId)) {
    errors.push(label + ': ruleId must be a lowercase slug ' +
      '(e.g. "dual-write-without-reconciliation")');
  }
  if (!DESIGN_AXES.has(finding.axis)) {
    errors.push(label + ': axis must be one of ' + [...DESIGN_AXES].join(', '));
  }
  if (!DESIGN_SEVERITIES.has(finding.severity)) {
    errors.push(label + ': severity must be one of ' +
      [...DESIGN_SEVERITIES].join(', ') +
      ' (design scale, not the security scale)');
  }
  if (!DESIGN_CONFIDENCES.has(finding.confidence)) {
    errors.push(label + ': confidence must be one of ' +
      [...DESIGN_CONFIDENCES].join(', '));
  }
  const evidenceKind = finding.evidenceKind;
  errors.push(...unknownKeyErrors(evidenceKind,
    new Set(['state', 'source', 'strength']), label + '.evidenceKind'));
  if (!isPlainObject(evidenceKind) ||
      !EVIDENCE_STATES.has(evidenceKind.state) ||
      !EVIDENCE_SOURCES.has(evidenceKind.source) ||
      !EVIDENCE_STRENGTHS.has(evidenceKind.strength)) {
    errors.push(label + ': evidenceKind must be {state: ' +
      [...EVIDENCE_STATES].join('|') + ', source: ' +
      [...EVIDENCE_SOURCES].join('|') + ', strength: ' +
      [...EVIDENCE_STRENGTHS].join('|') + '}');
  }
  if (!REVERSIBILITIES.has(finding.reversibility)) {
    errors.push(label + ': reversibility must be one of ' +
      [...REVERSIBILITIES].join(', '));
  }
  if (!BLAST_RADII.has(finding.blastRadius)) {
    errors.push(label + ': blastRadius must be one of ' +
      [...BLAST_RADII].join(', '));
  }
  if (!DESIGN_STATUSES.has(finding.status)) {
    errors.push(label + ': status must be one of ' +
      [...DESIGN_STATUSES].join(', '));
  }
  if (finding.gate !== undefined && !DESIGN_GATES.has(finding.gate)) {
    errors.push(label + ': gate must be one of ' +
      [...DESIGN_GATES].join(', ') + ' when present');
  }
  // Verifier verdict: mandatory at major and above (the gating band),
  // optional for minor/note. Status and verdict must agree, so a
  // finding cannot claim an accepted trade-off the verifier never saw.
  const verdict = designVerdictOf(finding);
  if (verdict !== 'unchecked' && !DESIGN_VERDICTS.has(verdict)) {
    errors.push(label + ': verdict must be one of ' +
      [...DESIGN_VERDICTS].join(', '));
  } else if (verdict === 'unchecked' &&
      DESIGN_SEVERITY_RANK[finding.severity] >= DESIGN_SEVERITY_RANK.major &&
      !['resolved', 'refuted'].includes(finding.status)) {
    errors.push(label + ': verdict is required for major and above ' +
      '(design second check)');
  }
  const statusVerdict = {
    'accepted-tradeoff': 'tradeoff-accepted',
    'deferred-debt': 'debt-recorded',
    'needs-evidence': 'needs-evidence',
    refuted: 'refuted',
  };
  if (statusVerdict[finding.status] &&
      verdict !== statusVerdict[finding.status]) {
    // Agreement is required at every severity: a minor
    // accepted-tradeoff with no verifier verdict is suppression
    // the verifier never saw, exactly like a major one.
    errors.push(label + ': status ' + finding.status +
      ' requires verdict ' + statusVerdict[finding.status]);
  }
  if (finding.fitnessMode !== undefined &&
      !['blocking', 'tracked'].includes(finding.fitnessMode)) {
    errors.push(label + ': fitnessMode must be blocking or tracked ' +
      'when present');
  }
  if (finding.fingerprint !== undefined &&
      (typeof finding.fingerprint !== 'string' ||
       !/^loupe-design-[0-9a-f]{16}$/.test(finding.fingerprint) ||
       finding.fingerprint !== designFingerprint(finding))) {
    errors.push(label + ': fingerprint must be the design ' +
      'fingerprint of this finding (loupe-design-<16 hex>)');
  }
  if (finding.status === 'open' &&
      ['tradeoff-accepted', 'debt-recorded'].includes(verdict)) {
    errors.push(label + ': an open finding cannot carry verdict ' + verdict +
      ' (record the trade-off/debt status instead)');
  }
  // An accepted trade-off without a decision record is just
  // suppression: it must link an ADR, name when to revisit, and expire.
  if (finding.status === 'accepted-tradeoff') {
    if (typeof finding.decisionRef !== 'string' ||
        !DECISION_REF.test(finding.decisionRef)) {
      errors.push(label + ': accepted-tradeoff must link an ADR via ' +
        'decisionRef (e.g. "ADR-0007"); without one it is suppression');
    }
    requireString(errors, finding, 'revisitWhen', label, 1000);
    if (!isIsoDate(finding.expiresAt)) {
      errors.push(label + ': accepted-tradeoff must carry an ISO ' +
        'expiresAt; expired acceptance returns to open');
    }
  }
  if (finding.status === 'deferred-debt') {
    requireString(errors, finding, 'revisitWhen', label, 1000);
    if (!isIsoDate(finding.expiresAt)) {
      errors.push(label + ': deferred-debt must carry an ISO expiresAt ' +
        '(the due date); expired debt returns to open');
    }
  }
  if (finding.decisionRef !== undefined &&
      (typeof finding.decisionRef !== 'string' ||
       !DECISION_REF.test(finding.decisionRef))) {
    errors.push(label + ': decisionRef must look like "ADR-0007"');
  }
  optionalString(errors, finding, 'revisitWhen', label, 1000);
  if (finding.expiresAt !== undefined && !isIsoDate(finding.expiresAt)) {
    errors.push(label + ': expiresAt must be an ISO date or date-time');
  } else if (finding.expiresAt !== undefined &&
      !expiryWithinHorizon(finding.expiresAt.slice(0, 10),
        options.now || new Date())) {
    errors.push(label + ': expiresAt is more than 2 years out; an ' +
      'acceptance that far away is suppression without a review date');
  }
  // Severity calibration, enforced where it is mechanical:
  // - a confirmed blocker/major rests on documented or observed
  //   evidence, never on an assumption (assumed evidence is a
  //   needs-evidence hypothesis, not a gate);
  // - a confirmed non-compensable-gate defect is at least major —
  //   strength elsewhere cannot average it down.
  if (verdict === 'confirmed' && isPlainObject(evidenceKind) &&
      DESIGN_SEVERITY_RANK[finding.severity] >= DESIGN_SEVERITY_RANK.major &&
      ['unverified', 'assumed'].includes(evidenceKind.strength)) {
    errors.push(label + ': confirmed ' + finding.severity +
      ' requires documented or observed evidence; ' +
      evidenceKind.strength + ' evidence is needs-evidence, not a gate');
  }
  if (verdict === 'confirmed' && finding.gate !== undefined &&
      DESIGN_GATES.has(finding.gate) &&
      DESIGN_SEVERITY_RANK[finding.severity] < DESIGN_SEVERITY_RANK.major) {
    errors.push(label + ': confirmed ' + finding.gate +
      ' gate defect is non-compensable and calibrates at least major');
  }
  // Optional location: only confirmed, locatable findings reach SARIF.
  // A design finding about a flow with no single home omits it and
  // stays in the report/baseline, out of code scanning.
  if (finding.location !== undefined) {
    const location = finding.location;
    errors.push(...unknownKeyErrors(location,
      new Set(['file', 'lineStart', 'lineEnd']), label + '.location'));
    if (!isPlainObject(location) ||
        typeof location.file !== 'string' || !location.file ||
        location.file.startsWith('/') || location.file.includes('\\') ||
        /[\0-\x20\x7f-\u009f\u202a-\u202e\u2066-\u2069%#:]/.test(location.file) ||
        location.file.split('/').some(
          (part) => !part || part === '.' || part === '..') ||
        !Number.isInteger(location.lineStart) ||
        location.lineStart < 1 || location.lineStart > 10000000 ||
        (location.lineEnd !== undefined &&
          (!Number.isInteger(location.lineEnd) ||
           location.lineEnd < location.lineStart ||
           location.lineEnd > 10000000))) {
      errors.push(label + ': location must be {file: canonical ' +
        'repository-relative path, lineStart, lineEnd?} when present');
    }
  }
  return errors;
}

// Library only: running it directly is invalid usage (64),
// never a silent exit 0 that reads as a clean check.
if (require.main === module) {
  const usage = 'usage: design-findings.js is a library ' +
    '(validateDesignFinding); run scripts/design.js or ' +
    'scripts/validate-findings.js instead';
  const gated = cliGate(process.argv.slice(2), {}, usage);
  process.exitCode = gated.exitCode !== undefined
    ? gated.exitCode : 64;
  if (gated.exitCode === undefined) console.error(usage);
}

module.exports = {
  DESIGN_AXES,
  DESIGN_SEVERITIES,
  DESIGN_SEVERITY_RANK,
  DESIGN_CONFIDENCES,
  CONFIDENCE_RANK,
  DESIGN_STATUSES,
  DESIGN_VERDICTS,
  DESIGN_GATES,
  REVERSIBILITY_RANK,
  BLAST_RANK,
  DECISION_REF,
  isIsoDate,
  validateDesignFinding,
  designFingerprint,
  designVerdictOf,
  isExpiredAcceptance,
  effectiveStatus,
  isGatingDesignFinding,
  normalizeForFingerprint,
};
