'use strict';

// Standards tagging for findings: CWE (primary + optional secondary),
// OWASP Top 10:2025, OWASP API Security Top 10:2023, and — only when an
// LLM/agent surface exists — OWASP Top 10 for LLM Applications 2025.
// Optional ASVS chapter tags, an evidence-justified CVSS v4.0 vector,
// and OpenCRE ids may ride along as classification only: none of them
// is a conformance, crosswalk, or coverage claim (see
// docs/fitness-supply-chain-structural.md).
// Edition is pinned in every tag: a bare "A03" is ambiguous across
// editions (2021 A03 is Injection, 2025 A03 is supply chain), so the
// validator rejects unpinned tags. Explicit "not_applicable" is a
// decision; a missing tag is an omission.
//
// Only identifiers and short category names live here, in Loupe's own
// words. No OWASP/CWE descriptive text is reproduced (OWASP material is
// CC-BY-SA; see NOTICE for the attribution and license fencing).

const { isPlainObject, CONTROL_OR_BIDI,
  isPlaceholderText, cliGate } = require('./lib');

const NOT_APPLICABLE = 'not_applicable';

// Curated subset of CWE ids Loupe findings actually cite, with short
// names for SARIF taxa and reports. This is deliberately not the full
// CWE dictionary: any well-formed CWE-<n> id validates, the table only
// supplies a human name when Loupe knows one.
const CWE_NAMES = {
  'CWE-22': 'Path traversal',
  'CWE-78': 'OS command injection',
  'CWE-79': 'Cross-site scripting',
  'CWE-89': 'SQL injection',
  'CWE-94': 'Code injection',
  'CWE-200': 'Exposure of sensitive information',
  'CWE-209': 'Error message with sensitive information',
  'CWE-284': 'Improper access control',
  'CWE-287': 'Improper authentication',
  'CWE-295': 'Improper certificate validation',
  'CWE-306': 'Missing authentication for critical function',
  'CWE-307': 'Improper restriction of excessive authentication attempts',
  'CWE-311': 'Missing encryption of sensitive data',
  'CWE-312': 'Cleartext storage of sensitive information',
  'CWE-319': 'Cleartext transmission of sensitive information',
  'CWE-326': 'Inadequate encryption strength',
  'CWE-327': 'Use of a broken or risky cryptographic algorithm',
  'CWE-330': 'Use of insufficiently random values',
  'CWE-338': 'Use of cryptographically weak pseudo-random number generator',
  'CWE-347': 'Improper verification of cryptographic signature',
  'CWE-352': 'Cross-site request forgery',
  'CWE-359': 'Exposure of personal information to an unauthorized actor',
  'CWE-362': 'Race condition',
  'CWE-384': 'Session fixation',
  'CWE-400': 'Uncontrolled resource consumption',
  'CWE-434': 'Unrestricted upload of dangerous file type',
  'CWE-502': 'Deserialization of untrusted data',
  'CWE-532': 'Sensitive information in log file',
  'CWE-601': 'Open redirect',
  'CWE-611': 'XML external entity reference',
  'CWE-613': 'Insufficient session expiration',
  'CWE-639': 'Authorization bypass through user-controlled key',
  'CWE-770': 'Allocation of resources without limits',
  'CWE-778': 'Insufficient logging',
  'CWE-798': 'Use of hard-coded credentials',
  'CWE-799': 'Improper control of interaction frequency',
  'CWE-807': 'Reliance on untrusted inputs in a security decision',
  'CWE-841': 'Improper enforcement of behavioral workflow',
  'CWE-862': 'Missing authorization',
  'CWE-863': 'Incorrect authorization',
  'CWE-918': 'Server-side request forgery',
  'CWE-943': 'NoSQL injection',
  'CWE-1021': 'Improper restriction of rendered UI layers (clickjacking)',
  'CWE-1104': 'Use of unmaintained third-party components',
  'CWE-1188': 'Insecure default initialization of resource',
};

// Edition-pinned category tables: id -> short name (Loupe's wording for
// the label; the ids are the standards' own).
const OWASP_TOP10_2025 = {
  'A01:2025': 'Broken access control',
  'A02:2025': 'Security misconfiguration',
  'A03:2025': 'Software supply chain failures',
  'A04:2025': 'Cryptographic failures',
  'A05:2025': 'Injection',
  'A06:2025': 'Insecure design',
  'A07:2025': 'Authentication failures',
  'A08:2025': 'Software or data integrity failures',
  'A09:2025': 'Security logging and alerting failures',
  'A10:2025': 'Mishandling of exceptional conditions',
};

const OWASP_API_TOP10_2023 = {
  'API1:2023': 'Broken object level authorization',
  'API2:2023': 'Broken authentication',
  'API3:2023': 'Broken object property level authorization',
  'API4:2023': 'Unrestricted resource consumption',
  'API5:2023': 'Broken function level authorization',
  'API6:2023': 'Unrestricted access to sensitive business flows',
  'API7:2023': 'Server side request forgery',
  'API8:2023': 'Security misconfiguration',
  'API9:2023': 'Improper inventory management',
  'API10:2023': 'Unsafe consumption of APIs',
};

const OWASP_LLM_TOP10_2025 = {
  'LLM01:2025': 'Prompt injection',
  'LLM02:2025': 'Sensitive information disclosure',
  'LLM03:2025': 'Supply chain',
  'LLM04:2025': 'Data and model poisoning',
  'LLM05:2025': 'Improper output handling',
  'LLM06:2025': 'Excessive agency',
  'LLM07:2025': 'System prompt leakage',
  'LLM08:2025': 'Vector and embedding weaknesses',
  'LLM09:2025': 'Misinformation',
  'LLM10:2025': 'Unbounded consumption',
};

const CWE_ID = /^CWE-[1-9]\d{0,4}$/;
const STANDARDS_FIELDS = new Set(
  ['cwe', 'cweSecondary', 'owaspTop10', 'apiTop10', 'llmTop10',
    'asvs', 'cvss', 'opencre']);

// ASVS editions Loupe tags against, with each edition's chapter count.
// Only the edition, chapter, and (when the reviewer is confident) the
// requirement id are recorded — never requirement text, a level, or a
// conformance claim. ASVS material is CC-BY-SA; see NOTICE fencing.
const ASVS_EDITIONS = { '4.0.3': 14, '5.0': 17 };
const CRE_ID = /^\d{3}-\d{3}$/;

// CVSS v4.0 base metrics and their allowed values (FIRST CVSS v4.0
// specification; see NOTICE). Loupe validates the vector shape and
// that baseScore sits in the Loupe severity band — it does not
// recompute the v4.0 score (the macro-vector lookup is not a simple
// formula), so a score the vector does not support is a review error
// the justification must make checkable, not a validator proof.
const CVSS_BASE = {
  AV: ['N', 'A', 'L', 'P'], AC: ['L', 'H'], AT: ['N', 'P'],
  PR: ['N', 'L', 'H'], UI: ['N', 'P', 'A'],
  VC: ['H', 'L', 'N'], VI: ['H', 'L', 'N'], VA: ['H', 'L', 'N'],
  SC: ['H', 'L', 'N'], SI: ['H', 'L', 'N'], SA: ['H', 'L', 'N'],
};
// Loupe severity -> CVSS base-score band. A cvss block outside its
// finding's band means one of the two is wrong; fix the severity or
// drop the vector. SARIF security-severity stays the fixed Loupe
// band map regardless (see findings-to-sarif.js).
const CVSS_BANDS = {
  CRITICAL: [9.0, 10.0], HIGH: [7.0, 8.9], MEDIUM: [4.0, 6.9],
  LOW: [0.1, 3.9], INFO: [0.0, 0.0],
};

function isCweId(value) {
  return typeof value === 'string' && CWE_ID.test(value);
}

// A coverage unit's attack class: one edition-pinned category id from
// any of the three OWASP lists (the class axis of the coverage ledger).
function isAttackClass(value) {
  return typeof value === 'string' &&
    (Object.hasOwn(OWASP_TOP10_2025, value) ||
     Object.hasOwn(OWASP_API_TOP10_2023, value) ||
     Object.hasOwn(OWASP_LLM_TOP10_2025, value));
}

function cweName(id) {
  return Object.hasOwn(CWE_NAMES, id) ? CWE_NAMES[id] : null;
}

// Validate one finding's optional standards block. Absent is allowed
// (documents written before tagging existed stay valid; skills require
// tagging on new runs). Present means complete: cwe + owaspTop10 are
// required, each may be explicitly not_applicable; apiTop10 applies to
// API surfaces and llmTop10 only when an LLM/agent surface exists, so
// both are optional but edition-pinned when present. Unknown fields
// are rejected — a typo'd field would silently drop the tag.
function validateStandards(standards, label, severity) {
  if (standards === undefined) return [];
  if (!isPlainObject(standards)) {
    return [label + ': standards must be an object'];
  }
  const errors = [];
  const unknownFields = Object.keys(standards)
    .map((field, at) => STANDARDS_FIELDS.has(field) ? null : at)
    .filter((at) => at !== null);
  unknownFields.forEach((at, index) => {
    // Never echo the raw unknown name: it may itself be
    // secret-shaped. Count and position instead.
    errors.push(label + ': standards unknown field ' +
      (index + 1) + ' of ' + unknownFields.length +
      ' at position ' + (at + 1) +
      ' (name redacted) is not a known field ' +
      '(cwe, cweSecondary, owaspTop10, apiTop10, llmTop10, asvs, cvss, opencre)');
  });
  if (standards.cwe === undefined) {
    errors.push(label + ': standards.cwe is required when standards is present ' +
      '(a CWE-<n> id or "not_applicable")');
  } else if (standards.cwe !== NOT_APPLICABLE && !isCweId(standards.cwe)) {
    errors.push(label + ': standards.cwe must be a CWE-<n> id or "not_applicable"');
  }
  if (standards.cweSecondary !== undefined) {
    const secondary = standards.cweSecondary;
    if (!Array.isArray(secondary) || secondary.length > 5 ||
        secondary.some((id) => !isCweId(id)) ||
        new Set(secondary).size !== secondary.length ||
        secondary.includes(standards.cwe)) {
      errors.push(label + ': standards.cweSecondary must be an array of at most 5 ' +
        'unique CWE-<n> ids different from standards.cwe');
    }
  }
  const pinned = [
    ['owaspTop10', OWASP_TOP10_2025, 'A01:2025', true],
    ['apiTop10', OWASP_API_TOP10_2023, 'API1:2023', false],
    ['llmTop10', OWASP_LLM_TOP10_2025, 'LLM01:2025', false],
  ];
  for (const [field, table, example, required] of pinned) {
    const value = standards[field];
    if (value === undefined) {
      if (required) {
        errors.push(label + ': standards.' + field + ' is required when standards ' +
          'is present (an edition-pinned id like ' + example + ', or "not_applicable")');
      }
    } else if (value !== NOT_APPLICABLE && !Object.hasOwn(table, value)) {
      errors.push(label + ': standards.' + field + ' must be an edition-pinned id ' +
        'like ' + example + ' or "not_applicable" (bare ids without the edition ' +
        'are ambiguous and rejected)');
    }
  }
  if (standards.asvs !== undefined) {
    const asvs = standards.asvs;
    if (!Array.isArray(asvs) || asvs.length === 0 || asvs.length > 5) {
      errors.push(label + ': standards.asvs must be an array of 1-5 ' +
        '{version, chapter, requirement} chapter tags');
    } else {
      const seen = new Set();
      for (const tag of asvs) {
        if (!isPlainObject(tag) ||
            Object.keys(tag).some((k) =>
              !['version', 'chapter', 'requirement'].includes(k)) ||
            !Object.hasOwn(ASVS_EDITIONS, tag.version || '') ||
            typeof tag.chapter !== 'string' ||
            !/^V([1-9]|1\d)$/.test(tag.chapter) ||
            Number(tag.chapter.slice(1)) > ASVS_EDITIONS[tag.version] ||
            !(tag.requirement === null ||
              (typeof tag.requirement === 'string' &&
               new RegExp('^' + tag.chapter.slice(1) +
                 '\\.\\d{1,2}\\.\\d{1,2}$').test(tag.requirement)))) {
          errors.push(label + ': standards.asvs entries must be ' +
            '{version: "4.0.3"|"5.0", chapter: "V<n>" within that ' +
            'edition, requirement: null or "<chapter>.<section>.' +
            '<requirement>" matching the chapter} — chapter tagging ' +
            'only, no level or conformance fields');
          break;
        }
        const key = tag.version + '|' + tag.chapter + '|' + tag.requirement;
        if (seen.has(key)) {
          errors.push(label + ': standards.asvs entries must be unique');
          break;
        }
        seen.add(key);
      }
    }
  }
  if (standards.cvss !== undefined) {
    const cvss = standards.cvss;
    const bad = (why) => errors.push(label + ': standards.cvss ' + why);
    if (!isPlainObject(cvss) ||
        Object.keys(cvss).some((k) =>
          !['version', 'vector', 'baseScore', 'justification'].includes(k))) {
      bad('must be {version, vector, baseScore, justification}');
    } else {
      if (cvss.version !== '4.0') bad('version must be "4.0"');
      if (typeof cvss.justification !== 'string' ||
          cvss.justification.trim().length < 12 ||
          cvss.justification.length > 1000 ||
          CONTROL_OR_BIDI.test(cvss.justification)) {
        bad('needs a justification naming the evidence behind the ' +
          'vector (12-1000 chars, no control/bidi characters; a score ' +
          'without evidence is decoration)');
      } else if (isPlaceholderText(cvss.justification)) {
        bad('justification is a placeholder ("' +
          cvss.justification.trim() + '"); the vector needs ' +
          'evidence a reviewer can check, not a deferral');
      }
      if (typeof cvss.baseScore !== 'number' ||
          !Number.isFinite(cvss.baseScore) ||
          cvss.baseScore < 0 || cvss.baseScore > 10 ||
          Math.round(cvss.baseScore * 10) !== cvss.baseScore * 10) {
        bad('baseScore must be 0.0-10.0 with one decimal');
      } else if (severity && CVSS_BANDS[severity] &&
          (cvss.baseScore < CVSS_BANDS[severity][0] ||
           cvss.baseScore > CVSS_BANDS[severity][1])) {
        bad('baseScore ' + cvss.baseScore + ' is outside the ' +
          severity + ' band ' + CVSS_BANDS[severity].join('-') +
          '; fix the severity or drop the vector');
      }
      const parts = typeof cvss.vector === 'string'
        ? cvss.vector.split('/') : [];
      const metrics = {};
      let vectorOk = parts[0] === 'CVSS:4.0' &&
        parts.length === 1 + Object.keys(CVSS_BASE).length;
      if (vectorOk) {
        for (const part of parts.slice(1)) {
          const match = /^([A-Z]{2}):([A-Z])$/.exec(part);
          if (!match || !CVSS_BASE[match[1]] ||
              !CVSS_BASE[match[1]].includes(match[2]) ||
              metrics[match[1]] !== undefined) {
            vectorOk = false;
            break;
          }
          metrics[match[1]] = match[2];
        }
        vectorOk = vectorOk &&
          Object.keys(metrics).length === Object.keys(CVSS_BASE).length;
      }
      if (!vectorOk) {
        bad('vector must be a CVSS:4.0 base vector with each of ' +
          Object.keys(CVSS_BASE).join('/') + ' exactly once and ' +
          'allowed values (threat/environmental metrics are not ' +
          'recorded; see docs)');
      }
    }
  }
  if (standards.opencre !== undefined) {
    const cre = standards.opencre;
    if (!Array.isArray(cre) || cre.length === 0 || cre.length > 5 ||
        cre.some((id) => typeof id !== 'string' || !CRE_ID.test(id)) ||
        new Set(cre).size !== cre.length) {
      errors.push(label + ': standards.opencre must be an array of ' +
        '1-5 unique CRE ids like "123-456" (identifiers only; no ' +
        'crosswalk claim is made or checked)');
    }
  }
  return errors;
}

// Every CWE id a finding cites (primary first), or [] when untagged /
// not_applicable.
function cweIdsOf(finding) {
  const standards = finding && finding.standards;
  if (!isPlainObject(standards)) return [];
  const ids = [];
  if (isCweId(standards.cwe)) ids.push(standards.cwe);
  if (Array.isArray(standards.cweSecondary)) {
    for (const id of standards.cweSecondary) if (isCweId(id)) ids.push(id);
  }
  return ids;
}

// The classification signature used for SARIF rule identity and the
// baseline reclassification check. Secondary CWEs are annotation, not
// classification, so they are not part of the signature.
function standardsSignature(standards) {
  if (!isPlainObject(standards)) return null;
  const asvs = Array.isArray(standards.asvs)
    ? standards.asvs.map((t) => t && [t.version, t.chapter,
      t.requirement].join(':')).sort().join(',')
    : '';
  const cvss = isPlainObject(standards.cvss)
    ? [standards.cvss.version, standards.cvss.vector,
      standards.cvss.baseScore].join(':')
    : '';
  const opencre = Array.isArray(standards.opencre)
    ? [...standards.opencre].sort().join(',') : '';
  return [standards.cwe, standards.owaspTop10, standards.apiTop10 || '',
    standards.llmTop10 || '', asvs, cvss, opencre].join('|');
}

// Library only: running it directly is invalid usage (64),
// never a silent exit 0 that reads as a clean check.
if (require.main === module) {
  const usage = 'usage: standards.js is a library ' +
    '(CWE/OWASP tagging); it has no CLI';
  const gated = cliGate(process.argv.slice(2), {}, usage);
  process.exitCode = gated.exitCode !== undefined
    ? gated.exitCode : 64;
  if (gated.exitCode === undefined) console.error(usage);
}

module.exports = {
  NOT_APPLICABLE,
  CWE_NAMES,
  OWASP_TOP10_2025,
  OWASP_API_TOP10_2023,
  OWASP_LLM_TOP10_2025,
  ASVS_EDITIONS,
  CVSS_BANDS,
  isAttackClass,
  cweName,
  validateStandards,
  cweIdsOf,
  standardsSignature,
};
