'use strict';

// Shared findings.json schema, validation, and stable fingerprints.
// Zero dependencies. Used by validate-findings.js, findings-to-sarif.js,
// and baseline.js so all three agree on what a finding is.

const crypto = require('node:crypto');
const fs = require('node:fs');
const { validateStandards } = require('./standards');
const {
  validateDesignFinding, designFingerprint, designVerdictOf,
  effectiveStatus, normalizeForFingerprint, CONTROL_OR_BIDI,
} = require('./design-findings');
const { validateCoverage, isPartial } = require('./coverage');

const SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
const CONFIDENCES = new Set(['CONFIRMED', 'LIKELY', 'POSSIBLE']);
const VERDICTS = new Set(['confirmed', 'unclear', 'conditional', 'refuted', 'unchecked']);
// How far the evidence actually went: reading code, building/running a
// local harness, or observing the deployed system. A pass claim must
// name its level; source-only evidence never proves runtime behaviour.
const EVIDENCE_LEVELS = new Set(['source', 'build', 'runtime']);
// Invariant ids cited from SECURITY_MODEL.md (see docs/security-model.md).
const INVARIANT_ID = /^INV-[1-9]\d*$/;
const MAX_GAPS = 1000;
const MAX_FINDINGS = 10000;
const MAX_STRING = 10000;
const MAX_FILE_BYTES = 10 * 1024 * 1024;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

// Canonical repository-relative POSIX path only: no schemes, drive
// letters, dot segments, duplicate slashes, percent-encoding, or
// whitespace — one spelling per file, so fingerprints and SARIF URIs match.
function isRepoRelativePath(value) {
  if (typeof value !== 'string' || !value || value.length > 1024) return false;
  if (/[\0-\x20\x7f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\\:%#]/.test(value)) return false;
  if (value.startsWith('/') || value.endsWith('/')) return false;
  return value.split('/').every((part) => part && part !== '.' && part !== '..');
}

function requireString(errors, finding, field, label, max = MAX_STRING) {
  const value = finding[field];
  if (typeof value !== 'string' || !value.trim()) {
    errors.push(label + ': ' + field + ' must be a non-empty string');
  } else if (value.length > max) {
    errors.push(label + ': ' + field + ' exceeds ' + max + ' characters');
  } else if (CONTROL_OR_BIDI.test(value)) {
    errors.push(label + ': ' + field + ' must not contain control or bidi characters');
  }
}

function validateFinding(finding, index) {
  const label = 'findings[' + index + ']';
  if (!isPlainObject(finding)) return [label + ' must be an object'];
  const errors = [];
  for (const field of ['id', 'category', 'title', 'attackPath', 'impact', 'fix']) {
    requireString(errors, finding, field, label, field === 'category' ? 200 : MAX_STRING);
  }
  // Identity fields must survive fingerprint normalization, otherwise
  // distinct findings collide into one fingerprint and hide each other.
  for (const field of ['category', 'title']) {
    if (typeof finding[field] === 'string' && finding[field].trim() &&
        !normalizeForFingerprint(finding[field])) {
      errors.push(label + ': ' + field + ' must contain letters or digits');
    }
  }
  if (!SEVERITIES.has(finding.severity)) {
    errors.push(label + ': severity must be one of ' + [...SEVERITIES].join(', '));
  }
  if (!CONFIDENCES.has(finding.confidence)) {
    errors.push(label + ': confidence must be one of ' + [...CONFIDENCES].join(', '));
  }
  // Second check is mandatory at MEDIUM and above; LOW/INFO may be
  // explicitly unchecked instead of claiming a verdict nobody gave.
  const verdict = finding.verdict === undefined ? 'unchecked' : finding.verdict;
  if (!VERDICTS.has(verdict)) {
    errors.push(label + ': verdict must be one of ' + [...VERDICTS].join(', '));
  } else if (verdict === 'unchecked' && !['LOW', 'INFO'].includes(finding.severity)) {
    errors.push(label + ': verdict is required for MEDIUM and above (second check)');
  }
  if (!isRepoRelativePath(finding.file)) {
    errors.push(label + ': file must be a canonical repository-relative path');
  }
  if (!Number.isInteger(finding.lineStart) || finding.lineStart < 1 || finding.lineStart > 10000000) {
    errors.push(label + ': lineStart must be a positive integer');
  }
  if (finding.lineEnd !== undefined &&
      (!Number.isInteger(finding.lineEnd) || finding.lineEnd < finding.lineStart ||
       finding.lineEnd > 10000000)) {
    errors.push(label + ': lineEnd must be an integer >= lineStart');
  }
  if (finding.sink !== undefined &&
      (typeof finding.sink !== 'string' || finding.sink.length > 1000 ||
       !normalizeForFingerprint(finding.sink) || CONTROL_OR_BIDI.test(finding.sink))) {
    errors.push(label + ': sink must be <=1000 chars with letters or digits when present');
  }
  if (verdict === 'conditional' || finding.condition !== undefined) {
    requireString(errors, finding, 'condition', label);
  }
  if (verdict === 'refuted' || finding.verdictReason !== undefined) {
    requireString(errors, finding, 'verdictReason', label);
  }
  if (finding.invariants !== undefined) {
    if (!Array.isArray(finding.invariants) || finding.invariants.length > 20 ||
        finding.invariants.some((id) => typeof id !== 'string' || !INVARIANT_ID.test(id)) ||
        new Set(finding.invariants).size !== finding.invariants.length) {
      errors.push(label + ': invariants must be an array of at most 20 unique ' +
        'INV-n ids cited from SECURITY_MODEL.md');
    }
  }
  // Optional entry-point label from the inventory (scripts/entry-points.js),
  // e.g. "POST /transfer" or an MCP tool name: ties the finding to the
  // surface an attacker reaches it through. Label only; not identity.
  if (finding.entryPoint !== undefined &&
      (typeof finding.entryPoint !== 'string' || !finding.entryPoint.trim() ||
       finding.entryPoint.length > 500 || CONTROL_OR_BIDI.test(finding.entryPoint))) {
    errors.push(label + ': entryPoint must be a non-empty string <=500 chars');
  }
  if (finding.evidenceLevel !== undefined && !EVIDENCE_LEVELS.has(finding.evidenceLevel)) {
    errors.push(label + ': evidenceLevel must be one of ' + [...EVIDENCE_LEVELS].join(', '));
  }
  // Standards tagging (CWE + edition-pinned OWASP ids, or explicit
  // not_applicable): optional for documents written before tagging
  // existed, strict when present. See docs/standards-coverage.md.
  errors.push(...validateStandards(finding.standards, label));
  return errors;
}

function validCalendarDate(ymd) {
  const [y, m, d] = ymd.split('-').map(Number);
  const date = new Date(Date.UTC(y, m - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === m - 1 &&
    date.getUTCDate() === d;
}

function verdictOf(finding) {
  return finding.verdict === undefined ? 'unchecked' : finding.verdict;
}

// Returns a list of human-readable errors; empty means valid.
function validateFindings(doc) {
  if (!isPlainObject(doc)) return ['findings document must be a JSON object'];
  const errors = [];
  if (doc.version !== 1) errors.push('version must be 1');
  if (doc.generatedAt !== undefined &&
      (typeof doc.generatedAt !== 'string' || !ISO_DATE.test(doc.generatedAt) ||
       Number.isNaN(Date.parse(doc.generatedAt)) ||
       !validCalendarDate(doc.generatedAt.slice(0, 10)))) {
    errors.push('generatedAt must be an ISO 8601 date-time string when present');
  }
  // Gaps are coverage that did not happen (scanner failed, surface not
  // inspected, evidence unavailable) — never findings, and never clean.
  // A document with gaps is incomplete; CLIs surface that (exit 10).
  if (doc.gaps !== undefined) {
    if (!Array.isArray(doc.gaps) || doc.gaps.length > MAX_GAPS) {
      errors.push('gaps must be an array of at most ' + MAX_GAPS + ' entries');
    } else {
      doc.gaps.forEach((gap, index) => {
        const label = 'gaps[' + index + ']';
        if (!isPlainObject(gap)) {
          errors.push(label + ' must be an object with scope and reason');
          return;
        }
        requireString(errors, gap, 'scope', label, 1000);
        requireString(errors, gap, 'reason', label);
        if (gap.id !== undefined) requireString(errors, gap, 'id', label, 200);
      });
    }
  }
  // Coverage ledger-lite: units (surface x trust boundary x attack
  // class) + not_inspected. Optional for older documents; when present
  // the covered-evidence rule is enforced. See scripts/coverage.js.
  errors.push(...validateCoverage(doc.coverage));
  if (!Array.isArray(doc.findings)) {
    errors.push('findings must be an array');
    return errors;
  }
  if (doc.findings.length > MAX_FINDINGS) {
    errors.push('findings exceeds ' + MAX_FINDINGS + ' entries');
  }
  const seenIds = new Set();
  const seenFingerprints = new Set();
  doc.findings.forEach((finding, index) => {
    // One envelope, two kinds: security findings (kind absent or
    // "security") and design findings (kind "design", own vocabulary
    // and fingerprint — see scripts/design-findings.js). Anything else
    // is rejected rather than silently graded on the wrong scale.
    const isDesign = isPlainObject(finding) && finding.kind === 'design';
    if (isPlainObject(finding) && finding.kind !== undefined &&
        finding.kind !== 'security' && !isDesign) {
      errors.push('findings[' + index + ']: kind must be "security" or "design"');
    }
    errors.push(...(isDesign
      ? validateDesignFinding(finding, index)
      : validateFinding(finding, index)));
    if (!isPlainObject(finding)) return;
    if (typeof finding.id === 'string') {
      if (seenIds.has(finding.id)) errors.push('findings[' + index + ']: duplicate id');
      seenIds.add(finding.id);
    }
    const identity = isDesign
      ? (typeof finding.ruleId === 'string' &&
         typeof finding.component === 'string' &&
         typeof finding.flow === 'string' &&
         typeof finding.invariant === 'string'
          ? designFingerprint(finding) : null)
      : (typeof finding.category === 'string' &&
         typeof finding.file === 'string' &&
         typeof finding.title === 'string' ? fingerprint(finding) : null);
    if (identity) {
      if (seenFingerprints.has(identity)) {
        errors.push('findings[' + index + ']: duplicate fingerprint ' +
          identity + (isDesign
            ? ' (same ruleId, component/flow, and invariant as an earlier finding)'
            : ' (same category, file, and sink/title as an earlier finding)'));
      }
      seenFingerprints.add(identity);
    }
  });
  return errors;
}

// Stable across re-runs and line moves: category + file + sink/title only.
// Rewording the title (or adding a sink later) changes identity by design.
function fingerprint(finding) {
  const basis = [
    normalizeForFingerprint(finding.category),
    String(finding.file || ''),
    normalizeForFingerprint(finding.sink || finding.title),
  ].join('|');
  return 'loupe-' + crypto.createHash('sha256').update(basis).digest('hex').slice(0, 16);
}

// Read + parse + validate a findings file. Returns { doc, errors }.
function loadFindings(file) {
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
    doc = JSON.parse(raw);
  } catch (error) {
    return { doc: null, errors: [error.message] };
  }
  return { doc, errors: validateFindings(doc) };
}

function gapsOf(doc) {
  return doc && Array.isArray(doc.gaps) ? doc.gaps : [];
}

// Incomplete = coverage that did not happen was recorded: gaps, a
// not_inspected list, or ledger units not yet covered/decided. Such a
// document is partial, never a clean result (CLIs exit 10). A document
// with no ledger at all is not incomplete here — it predates the
// ledger; scripts/coverage.js is the gate that requires one.
function isIncomplete(doc, now = new Date()) {
  if (isPartial(doc)) return true;
  // A design hypothesis still waiting on evidence, or an acceptance
  // that expired and returned to open, is unfinished business: the run
  // is partial, never a clean design verdict.
  return Boolean(doc) && Array.isArray(doc.findings) &&
    doc.findings.some((finding) => isPlainObject(finding) &&
      finding.kind === 'design' &&
      (designVerdictOf(finding) === 'needs-evidence' ||
       finding.status === 'needs-evidence' ||
       (['accepted-tradeoff', 'deferred-debt'].includes(finding.status) &&
        effectiveStatus(finding, now) === 'open')));
}

module.exports = {
  SEVERITIES,
  VERDICTS,
  EVIDENCE_LEVELS,
  INVARIANT_ID,
  isRepoRelativePath,
  normalizeForFingerprint,
  validateFindings,
  verdictOf,
  gapsOf,
  isIncomplete,
  fingerprint,
  loadFindings,
  CONTROL_OR_BIDI,
  validCalendarDate,
};
