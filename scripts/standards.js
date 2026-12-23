'use strict';

// Standards tagging for findings: CWE (primary + optional secondary),
// OWASP Top 10:2025, OWASP API Security Top 10:2023, and — only when an
// LLM/agent surface exists — OWASP Top 10 for LLM Applications 2025.
// Edition is pinned in every tag: a bare "A03" is ambiguous across
// editions (2021 A03 is Injection, 2025 A03 is supply chain), so the
// validator rejects unpinned tags. Explicit "not_applicable" is a
// decision; a missing tag is an omission.
//
// Only identifiers and short category names live here, in Loupe's own
// words. No OWASP/CWE descriptive text is reproduced (OWASP material is
// CC-BY-SA; see NOTICE for the attribution and license fencing).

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
  ['cwe', 'cweSecondary', 'owaspTop10', 'apiTop10', 'llmTop10']);

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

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
function validateStandards(standards, label) {
  if (standards === undefined) return [];
  if (!isPlainObject(standards)) {
    return [label + ': standards must be an object'];
  }
  const errors = [];
  for (const field of Object.keys(standards)) {
    if (!STANDARDS_FIELDS.has(field)) {
      errors.push(label + ': standards.' + field + ' is not a known field ' +
        '(cwe, cweSecondary, owaspTop10, apiTop10, llmTop10)');
    }
  }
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
  return [standards.cwe, standards.owaspTop10, standards.apiTop10 || '',
    standards.llmTop10 || ''].join('|');
}

module.exports = {
  NOT_APPLICABLE,
  CWE_NAMES,
  OWASP_TOP10_2025,
  OWASP_API_TOP10_2023,
  OWASP_LLM_TOP10_2025,
  isAttackClass,
  cweName,
  validateStandards,
  cweIdsOf,
  standardsSignature,
};
