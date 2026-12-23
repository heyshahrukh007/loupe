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
// Variant sweep (docs/variant-sweep-pr-drive.md): after a fix, the same
// root cause is hunted elsewhere by generalizing one axis at a time.
// variant_query records the reproducible git grep patterns of that
// sweep; variantOf/family link a variant to the original finding's
// fingerprint family (the original may already be fixed and absent
// from this document, so the link is a fingerprint, not a local id).
const FINGERPRINT_ID = /^loupe-[0-9a-f]{16}$/;
const VARIANT_AXES = new Set([
  'identifier', 'route', 'method', 'caller', 'entry-point',
  'auth-state', 'tenant', 'data-shape', 'sink', 'other',
]);
const VARIANT_OUTCOMES = new Set(['variants_found', 'none_found']);
// One sweep stays narrow enough to triage by hand; a wider hunt is
// split into further sweeps, each with its own variant_query.
const MAX_VARIANT_FILES = 40;
// Outcome vocabulary for a decided finding. These four are NOT synonyms:
// false-positive = the claim was never true (a control on the path kills
// it); accepted-risk = the claim is true and an owner accepts it until an
// expiry; mitigated = a compensating control reduces it (cite it);
// used-in-tests = the flagged pattern exists only in test code. Mixing
// them up is how real defects get buried as "false positives".
const OUTCOMES = new Set([
  'false-positive', 'accepted-risk', 'mitigated', 'used-in-tests',
]);
// Outcomes that reject the claim: verdict must be refuted.
const REJECTING_OUTCOMES = new Set(['false-positive', 'used-in-tests']);
const CWE_ID = /^CWE-[1-9]\d{0,4}$/;
const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/;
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

// Shared by findings.json and the PR-drive ledger (scripts/pr-ledger.js)
// so a variant means the same thing in both. ownFingerprint may be null
// when identity fields are too broken to fingerprint.
function validateVariantFields(record, label, ownFingerprint) {
  const errors = [];
  for (const field of ['variantOf', 'family']) {
    if (record[field] !== undefined &&
        (typeof record[field] !== 'string' || !FINGERPRINT_ID.test(record[field]))) {
      errors.push(label + ': ' + field + ' must be a loupe-<16 hex> ' +
        'fingerprint of the original finding');
    }
  }
  if (record.variantOf !== undefined && record.family === undefined) {
    errors.push(label + ': family is required with variantOf ' +
      '(the root fingerprint of the variant family)');
  }
  if (ownFingerprint && record.variantOf === ownFingerprint) {
    errors.push(label + ': variantOf must not be the finding itself');
  }
  if (ownFingerprint && record.variantOf !== undefined &&
      record.family === ownFingerprint) {
    errors.push(label + ': family must be the root original, not the variant itself');
  }
  if (ownFingerprint && record.variantOf === undefined &&
      record.family !== undefined && record.family !== ownFingerprint) {
    errors.push(label + ': family without variantOf must be the ' +
      'finding\'s own fingerprint (it is the family root)');
  }
  const query = record.variant_query;
  if (query !== undefined) {
    if (!isPlainObject(query)) {
      errors.push(label + ': variant_query must be an object with ' +
        'patterns, axes, filesScanned, and outcome');
    } else {
      if (!Array.isArray(query.patterns) || !query.patterns.length ||
          query.patterns.length > 20 ||
          query.patterns.some((pattern) => typeof pattern !== 'string' ||
            !pattern.trim() || pattern.length > 500 ||
            pattern.startsWith('-') || CONTROL_OR_BIDI.test(pattern)) ||
          new Set(query.patterns).size !== query.patterns.length) {
        errors.push(label + ': variant_query.patterns must be 1-20 unique ' +
          'git grep patterns (<=500 chars, never starting with "-" so a ' +
          'recorded pattern cannot become a grep option)');
      }
      if (!Array.isArray(query.axes) || !query.axes.length ||
          query.axes.length > VARIANT_AXES.size ||
          query.axes.some((axis) => !VARIANT_AXES.has(axis)) ||
          new Set(query.axes).size !== query.axes.length) {
        errors.push(label + ': variant_query.axes must be unique axes from ' +
          [...VARIANT_AXES].join(', ') +
          ' (generalize one axis at a time, record each axis tried)');
      }
      if (!Number.isInteger(query.filesScanned) || query.filesScanned < 0 ||
          query.filesScanned > MAX_VARIANT_FILES) {
        errors.push(label + ': variant_query.filesScanned must be an ' +
          'integer 0-' + MAX_VARIANT_FILES + ' (one sweep stays narrow; ' +
          'split a wider hunt into further sweeps)');
      }
      if (!VARIANT_OUTCOMES.has(query.outcome)) {
        errors.push(label + ': variant_query.outcome must be one of ' +
          [...VARIANT_OUTCOMES].join(', '));
      }
    }
  }
  return errors;
}

// Outcome + control citation + scanner evidence (docs/scanner-leads-fp-loop.md).
// A false-positive justification must name the control that kills the
// claim at file:line — "the framework handles it" without a location is
// a rationalization, not a refutation. Scanner leads attach as
// scannerEvidence only after a Loupe source->sink trace confirms (or
// refutes) them: an untriaged lead is never a finding, and scanner
// output alone never upgrades a verdict.
function validateOutcomeFields(finding, label, verdict) {
  const errors = [];
  if (finding.outcome !== undefined && !OUTCOMES.has(finding.outcome)) {
    errors.push(label + ': outcome must be one of ' + [...OUTCOMES].join(', ') +
      ' (false-positive is not accepted-risk is not mitigated is not used-in-tests)');
  }
  if (finding.outcome !== undefined || finding.outcomeReason !== undefined) {
    requireString(errors, finding, 'outcomeReason', label);
  }
  if (REJECTING_OUTCOMES.has(finding.outcome) && verdict !== 'refuted') {
    errors.push(label + ': outcome "' + finding.outcome +
      '" rejects the claim, so verdict must be "refuted" with verdictReason');
  }
  if (finding.outcome === 'mitigated' &&
      !['refuted', 'conditional'].includes(verdict)) {
    errors.push(label + ': outcome "mitigated" requires verdict "refuted" ' +
      '(control fully kills it) or "conditional" (partial mitigation, ' +
      'state the remaining condition)');
  }
  if (finding.outcome === 'accepted-risk' && verdict === 'refuted') {
    errors.push(label + ': outcome "accepted-risk" means the claim is true; ' +
      'it cannot be verdict "refuted" (that is how real defects get buried)');
  }
  if (finding.outcome === 'accepted-risk' &&
      !['confirmed', 'conditional'].includes(verdict)) {
    errors.push(label + ': outcome "accepted-risk" requires a traced ' +
      'verdict ("confirmed" or "conditional"); an unchecked claim cannot ' +
      'be accepted, only ignored');
  }
  // Expiry: an accepted risk and a recorded false positive both go stale.
  // The baseline re-raises a rejected finding past its expiry or when the
  // cited control code changes, so the date is mandatory, not decoration.
  if (['accepted-risk', 'false-positive', 'used-in-tests', 'mitigated']
    .includes(finding.outcome) || finding.outcomeExpiresAt !== undefined) {
    if (typeof finding.outcomeExpiresAt !== 'string' ||
        !ISO_DAY.test(finding.outcomeExpiresAt) ||
        !validCalendarDate(finding.outcomeExpiresAt)) {
      errors.push(label + ': outcomeExpiresAt must be a YYYY-MM-DD date ' +
        '(accepted risks and recorded rejections expire; they never ' +
        'suppress forever)');
    }
  }
  if (finding.outcomeScope !== undefined &&
      (typeof finding.outcomeScope !== 'string' ||
       !finding.outcomeScope.trim() || finding.outcomeScope.length > 500 ||
       CONTROL_OR_BIDI.test(finding.outcomeScope))) {
    errors.push(label + ': outcomeScope must be a non-empty string <=500 chars ' +
      '(the path/surface the outcome covers; default is the finding file)');
  }
  const controlRequired = ['false-positive', 'mitigated', 'used-in-tests']
    .includes(finding.outcome);
  if (controlRequired || finding.control !== undefined) {
    const control = finding.control;
    if (!isPlainObject(control)) {
      errors.push(label + ': control must be an object {file, lineStart} ' +
        'naming the control that justifies the outcome, at file:line');
    } else {
      if (!isRepoRelativePath(control.file) ||
          /^(?:\.loupe|\.git)\//.test(control.file)) {
        errors.push(label + ': control.file must be a canonical ' +
          'repository-relative source path (never .loupe/ or .git/: a ' +
          'private or metadata file is not a control)');
      }
      if (finding.outcome === 'used-in-tests' &&
          isRepoRelativePath(control.file) &&
          !/(?:^|\/)(?:tests?|__tests__|spec|fixtures?|e2e)(?:\/|$)|\.(?:test|spec)\./
            .test(control.file)) {
        errors.push(label + ': outcome "used-in-tests" must cite a test ' +
          'location as control (test/spec/fixture path), not production code');
      }
      if (!Number.isInteger(control.lineStart) || control.lineStart < 1 ||
          control.lineStart > 10000000) {
        errors.push(label + ': control.lineStart must be a positive integer');
      }
      if (control.lineEnd !== undefined &&
          (!Number.isInteger(control.lineEnd) ||
           control.lineEnd < control.lineStart ||
           control.lineEnd > 10000000 ||
           control.lineEnd - control.lineStart > 200)) {
        errors.push(label + ': control.lineEnd must be an integer >= lineStart ' +
          'spanning at most 200 lines (the baseline hashes exactly these ' +
          'lines to detect control changes)');
      }
      if (control.name !== undefined &&
          (typeof control.name !== 'string' || !control.name.trim() ||
           control.name.length > 200 || CONTROL_OR_BIDI.test(control.name))) {
        errors.push(label + ': control.name must be a non-empty string <=200 chars');
      }
    }
  }
  if (finding.scannerEvidence !== undefined) {
    if (!Array.isArray(finding.scannerEvidence) ||
        !finding.scannerEvidence.length ||
        finding.scannerEvidence.length > 20) {
      errors.push(label + ': scannerEvidence must be an array of 1-20 leads ' +
        'that a Loupe trace confirmed or refuted');
    } else {
      if (!['confirmed', 'conditional', 'refuted'].includes(verdict)) {
        errors.push(label + ': scannerEvidence attaches only after a Loupe ' +
          'trace confirms, conditions, or refutes the lead (verdict is "' +
          verdict + '"); an untriaged scanner lead is not a finding');
      }
      const seen = new Set();
      finding.scannerEvidence.forEach((lead, leadIndex) => {
        const leadLabel = label + '.scannerEvidence[' + leadIndex + ']';
        if (!isPlainObject(lead)) {
          errors.push(leadLabel + ' must be an object {tool, ruleId, file, lineStart}');
          return;
        }
        for (const field of ['tool', 'ruleId']) {
          if (typeof lead[field] !== 'string' || !lead[field].trim() ||
              lead[field].length > 200 || CONTROL_OR_BIDI.test(lead[field])) {
            errors.push(leadLabel + ': ' + field +
              ' must be a non-empty string <=200 chars');
          }
        }
        if (lead.cwe !== undefined &&
            (typeof lead.cwe !== 'string' || !CWE_ID.test(lead.cwe))) {
          errors.push(leadLabel + ': cwe must be a CWE-<n> id when present');
        }
        if (!isRepoRelativePath(lead.file)) {
          errors.push(leadLabel + ': file must be a canonical ' +
            'repository-relative path');
        } else if (lead.file !== finding.file) {
          errors.push(leadLabel + ': file must match the finding file ' +
            '(a lead about another file is a different finding)');
        }
        if (!Number.isInteger(lead.lineStart) || lead.lineStart < 1 ||
            lead.lineStart > 10000000) {
          errors.push(leadLabel + ': lineStart must be a positive integer');
        }
        if (lead.leadId !== undefined &&
            (typeof lead.leadId !== 'string' ||
             !/^lead-[0-9a-f]{16}$/.test(lead.leadId))) {
          errors.push(leadLabel + ': leadId must be a lead-<16 hex> id from ' +
            'scripts/scanner-leads.js when present');
        }
        const key = [lead.tool, lead.ruleId, lead.file, lead.lineStart].join('|');
        if (seen.has(key)) errors.push(leadLabel + ': duplicate scanner lead');
        seen.add(key);
      });
    }
  }
  return errors;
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
  errors.push(...validateVariantFields(finding, label,
    typeof finding.category === 'string' && typeof finding.file === 'string' &&
    typeof finding.title === 'string' ? fingerprint(finding) : null));
  // Standards tagging (CWE + edition-pinned OWASP ids, or explicit
  // not_applicable): optional for documents written before tagging
  // existed, strict when present. See docs/standards-coverage.md.
  errors.push(...validateStandards(finding.standards, label));
  errors.push(...validateOutcomeFields(finding, label, verdict));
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
  // Variant family consistency inside one document: when the parent is
  // present, the variant's family must be the parent's root, and the
  // variantOf chain must not cycle. A parent absent from the document
  // (already fixed) is fine — the fingerprint link stands on its own.
  const byFingerprint = new Map();
  doc.findings.forEach((finding) => {
    if (isPlainObject(finding) && finding.kind !== 'design' &&
        typeof finding.category === 'string' &&
        typeof finding.file === 'string' &&
        typeof finding.title === 'string') {
      byFingerprint.set(fingerprint(finding), finding);
    }
  });
  doc.findings.forEach((finding, index) => {
    if (!isPlainObject(finding) || finding.kind === 'design' ||
        typeof finding.variantOf !== 'string') return;
    const label = 'findings[' + index + ']';
    const parent = byFingerprint.get(finding.variantOf);
    if (parent) {
      const root = typeof parent.family === 'string'
        ? parent.family : finding.variantOf;
      if (finding.family !== root) {
        errors.push(label + ': family must match the variantOf ' +
          'parent\'s family root (' + root + ')');
      }
    }
    const seen = new Set();
    let cursor = finding;
    while (cursor && typeof cursor.variantOf === 'string') {
      if (seen.has(cursor.variantOf)) {
        errors.push(label + ': variantOf chain cycles');
        break;
      }
      seen.add(cursor.variantOf);
      cursor = byFingerprint.get(cursor.variantOf);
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
  // An outcome past its expiry (accepted risk, recorded false positive)
  // is overdue for a fresh decision: partial, never silently renewed.
  const today = now.toISOString().slice(0, 10);
  if (Boolean(doc) && Array.isArray(doc.findings) &&
      doc.findings.some((finding) => isPlainObject(finding) &&
        finding.kind !== 'design' &&
        typeof finding.outcomeExpiresAt === 'string' &&
        finding.outcomeExpiresAt < today)) return true;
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
  OUTCOMES,
  REJECTING_OUTCOMES,
  CWE_ID,
  ISO_DAY,
  MAX_FILE_BYTES,
  EVIDENCE_LEVELS,
  INVARIANT_ID,
  FINGERPRINT_ID,
  VARIANT_AXES,
  MAX_VARIANT_FILES,
  validateVariantFields,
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
