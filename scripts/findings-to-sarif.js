#!/usr/bin/env node
'use strict';

// Export findings.json as SARIF 2.1.0 for GitHub code scanning / CI gates.
// Usage: node scripts/findings-to-sarif.js <findings.json>
//        [--out <file.sarif>] [--root <repo>]
// --root verifies covered units' reviewed_paths exist in that
// tree (ghost paths are invalid, 64). Without it a covered
// ledger exports downgraded: partial/unverified header, no
// percentage, exit 10 — never complete 100% (PR #19 r2).
// Exit codes: 0 exported, 10 exported but the document is incomplete
// (coverage gaps / not_inspected / unfinished or unverified
// ledger units), 64 invalid usage/input or refused output.
// Unclear findings are excluded (chat/report-only until evidence is
// complete). Refuted findings are excluded too — unless they carry an
// outcome (false-positive / used-in-tests / mitigated), in which case
// they export with a SARIF suppressions[] entry so code scanning shows
// the decision and its justification instead of re-raising the lead
// forever. Accepted-risk findings export suppressed the same way: the
// claim is true, an owner accepted it until outcomeExpiresAt. A
// refutation without an outcome/justification suppresses nothing.
// Tiered proof propagates as a summary, never the exploit itself:
// poc exports {bounded, usesLiveCredentials, usesRealData,
// reproducesOnBaseline} without artifact path or marker (those stay in
// the private findings document); pocWaiver exports its reason (the
// justification is the point); trace/precondition export in full;
// fixVerification exports without its marker.
// Design findings (kind:"design") export as a separate "Loupe Design"
// run, never mixed into the security run: only confirmed, locatable,
// effectively-open defects (blocker->error, major->warning,
// minor->note, no security-severity — design severity is not a
// security score). Accepted trade-offs, recorded debt, needs-evidence
// hypotheses, ADRs, and roadmap notes stay out of code scanning.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { loadFindings, fingerprint, verdictOf, gapsOf, isIncomplete,
  gitInvocation } = require('./findings');
const { dispositionSuppresses } = require('./baseline');
const { sanitizeText } = require('./scanner-leads');
const { isSecretCitationPath } = require('./findings');
const {
  cweIdsOf, cweName, standardsSignature, ASVS_EDITIONS,
  OWASP_TOP10_2025, OWASP_API_TOP10_2023, OWASP_LLM_TOP10_2025,
} = require('./standards');
const { summarizeCoverage, coverageOf, reviewedPathProblems } =
  require('./coverage-ledger');
const {
  designFingerprint, designVerdictOf, effectiveStatus, DESIGN_AXES,
} = require('./design-findings');
const { pickFields, writeGuarded, cliGate, isPlainObject,
  CONTROL_OR_BIDI, symlinkedRoot } =
  require('./lib');
const { execFileSync } = require('node:child_process');

// level + GitHub security-severity per Loupe severity. Rules are per
// category+severity+confidence+standards-signature because GitHub reads
// security-severity, precision, and tags from the rule, while Loupe
// severity/confidence/tags are per finding: a rule must be homogeneous
// in all of them or the exported values would lie about some findings.
const SEVERITY = {
  CRITICAL: { level: 'error', score: '9.5' },
  HIGH: { level: 'error', score: '8.0' },
  MEDIUM: { level: 'warning', score: '5.5' },
  LOW: { level: 'note', score: '3.0' },
  INFO: { level: 'note', score: '1.0' },
};

// GitHub precision from Loupe confidence (evidence strength).
const PRECISION = { CONFIRMED: 'high', LIKELY: 'medium', POSSIBLE: 'low' };

// Exported finding text is redacted like scanner-lead text: a
// title/attackPath quoting "password hunter2" or an Authorization
// header must not ride verbatim into code scanning.
const clean = (value, max = 10000) =>
  sanitizeText(typeof value === 'string' ? value : '', max);
// Deep-clean nested records: only expected primitive types
// export. A non-string nested field (scannerEvidence.tool as
// an object, trace.source as an object, control.name as an
// object, gaps.id as an object) is dropped, never copied
// verbatim into code scanning; strings are secret-redacted,
// finite numbers and booleans keep their type.
const cleanFields = (object, fields) => {
  const picked = pickFields(object, fields);
  for (const field of fields) {
    if (typeof picked[field] === 'string') {
      picked[field] = clean(picked[field]);
    } else if (typeof picked[field] === 'number') {
      if (!Number.isFinite(picked[field])) delete picked[field];
    } else if (typeof picked[field] !== 'boolean') {
      delete picked[field];
    }
  }
  return picked;
};
// A secret-path location exports as a redaction marker, never
// the path itself (finding file, design location,
// scannerEvidence.file, control, regression test). A
// non-secret path encodes literally, segment by segment:
// running it through sanitizeText redacted path segments
// that merely look like credential names ("src/secret
// value.js" -> "src/secret%20%5Bredacted%5D", extension
// eaten, distinct files colliding). Space/#/% round-trip
// as %20/%23/%25; control/invisible characters (never in a
// validated path) become U+FFFD before encoding.
// Round 37: a traversal/absolute URI (a/b/../c.js,
// ..%2fsecret, src/%2e%2e/x, /etc/passwd, C:\\x, //host/x)
// exports as a redaction marker, never a uri code scanning
// would resolve outside the repo. A dotfile segment
// (src/..hidden/a.js) is not traversal and stays.
const isTraversalPath = (file) => {
  if (typeof file !== 'string') return false;
  let decoded = file;
  for (let level = 0; level < 3; level += 1) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch (_) { break; }
  }
  const normalized = decoded.split('\\').join('/')
    .replace(/\uFF5E/g, '~');
  // Round 38: ~/secret.js (and $HOME/...) is a home path,
  // not a repo-relative uri. Round 39: ~alice/... and
  // ${HOME}/... (and %7E spellings, decoded above) alike.
  // Round 40: $USER/${USER}/%USERPROFILE%/%HOME% and the
  // fullwidth-tilde spelling are home paths too; any
  // env-var prefix is not a repo-relative uri. The raw
  // spelling is checked too (%HOME% does not decode).
  const raw = String(file).split('\\').join('/')
    .replace(/\uFF5E/g, '~');
  // Round 41: the PowerShell spellings $env:USERPROFILE
  // and ${env:HOME} are env-prefixed home paths too.
  const envPrefixed = (value) =>
    /^\$(?:\{env:[A-Za-z_][A-Za-z0-9_]*\}|env:[A-Za-z_][A-Za-z0-9_]*|\{?[A-Za-z_][A-Za-z0-9_]*\}?)(?:\/|$)/i
      .test(value) ||
    /^%[A-Za-z_][A-Za-z0-9_]*%(?:\/|$)/.test(value);
  return normalized.startsWith('/') ||
    /^~[^/]*(?:\/|$)/.test(normalized) ||
    envPrefixed(normalized) || envPrefixed(raw) ||
    /^[a-z][a-z0-9+.-]*:/i.test(normalized) ||
    normalized.split('/').some((segment) =>
      segment === '..' || segment === '..;');
};
const cleanPath = (file) => {
  if (typeof file !== 'string' || !file ||
      isSecretCitationPath(file) || isTraversalPath(file)) {
    return '[redacted-path]';
  }
  const literal = file.slice(0, 500).replace(
    new RegExp(CONTROL_OR_BIDI.source, 'gu'), '\uFFFD');
  return literal.split('/').map(encodeURIComponent).join('/');
};

// Allowlist helpers for unvalidated documents: identifier-shaped
// fields export only when they match the identifier grammar —
// a raw string there ("password …" as an invariant, variantOf,
// evidenceLevel, CWE, OpenCRE id, or ASVS version/requirement)
// never rides into code scanning.
const CWE_RE = /^CWE-[1-9]\d{0,4}$/;
const INV_RE = /^INV-[1-9]\d{0,8}$/;
const FINGERPRINT_RE = /^loupe-[0-9a-f]{16}$/;
const CRE_RE = /^\d{3}-\d{3}$/;
const EVIDENCE_LEVELS = new Set(['source', 'build', 'runtime']);
const VERDICTS = new Set(
  ['confirmed', 'conditional', 'refuted', 'unclear', 'unchecked']);
const cleanIdList = (value, re, cap) => (Array.isArray(value)
  ? [...new Set(value.filter((id) =>
      typeof id === 'string' && re.test(id)))].slice(0, cap)
  : undefined);
function cleanAsvs(value) {
  if (!Array.isArray(value)) return undefined;
  const tags = [];
  for (const tag of value.slice(0, 5)) {
    if (!isPlainObject(tag) ||
        !Object.hasOwn(ASVS_EDITIONS, tag.version || '') ||
        typeof tag.chapter !== 'string' ||
        !/^V([1-9]|1\d)$/.test(tag.chapter) ||
        Number(tag.chapter.slice(1)) > ASVS_EDITIONS[tag.version]) {
      continue;
    }
    const requirement = tag.requirement === null ? null
      : (typeof tag.requirement === 'string' &&
          new RegExp('^' + tag.chapter.slice(1) +
            '\\.\\d{1,2}\\.\\d{1,2}$').test(tag.requirement)
        ? tag.requirement : undefined);
    tags.push({ version: tag.version, chapter: tag.chapter,
      ...(requirement !== undefined ? { requirement } : {}) });
  }
  return tags.length ? tags : undefined;
}
function cleanStandards(standards) {
  if (!isPlainObject(standards)) return undefined;
  const out = {};
  if (standards.cwe === 'not_applicable' ||
      CWE_RE.test(standards.cwe || '')) out.cwe = standards.cwe;
  const secondary = cleanIdList(standards.cweSecondary, CWE_RE, 5);
  if (secondary) out.cweSecondary = secondary;
  for (const [field, table] of [
    ['owaspTop10', OWASP_TOP10_2025],
    ['apiTop10', OWASP_API_TOP10_2023],
    ['llmTop10', OWASP_LLM_TOP10_2025]]) {
    if (standards[field] === 'not_applicable' ||
        Object.hasOwn(table, standards[field] || '')) {
      out[field] = standards[field];
    }
  }
  const opencre = cleanIdList(standards.opencre, CRE_RE, 5);
  if (opencre) out.opencre = opencre;
  const asvs = cleanAsvs(standards.asvs);
  if (asvs) out.asvs = asvs;
  if (isPlainObject(standards.cvss)) {
    const cvss = cleanFields(standards.cvss,
      ['version', 'vector', 'baseScore', 'justification']);
    if (cvss.version !== '4.0') delete cvss.version;
    if (typeof cvss.vector !== 'string' ||
        !/^CVSS:4\.0\/[A-Z]{1,3}:[A-Z](\/[A-Z]{1,3}:[A-Z])*$/
          .test(cvss.vector)) delete cvss.vector;
    if (typeof cvss.baseScore !== 'number') delete cvss.baseScore;
    if (Object.keys(cvss).length) out.cvss = cvss;
  }
  return Object.keys(out).length ? out : undefined;
}
function assertSarifDoc(doc) {
  if (!isPlainObject(doc) || !Array.isArray(doc.findings)) {
    throw new Error('toSarif: document must be an object with a ' +
      'findings array (validate it with validateFindings first)');
  }
}
const cleanVersion = (version) =>
  (typeof version === 'string' && version ? clean(version, 100)
    : undefined);

function ruleId(finding) {
  const category = String(finding.category);
  const slug = clean(category, 500).toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-|-$/g, '') || 'finding';
  const hash = crypto.createHash('sha256').update(category).digest('hex').slice(0, 6);
  let id = 'loupe/' + slug + '-' + hash + '/' +
    String(finding.severity).toLowerCase() + '-' +
    String(finding.confidence).toLowerCase();
  const signature = standardsSignature(finding.standards);
  if (signature !== null) {
    // Secondary CWEs ride in tags/relationships; they are part of rule
    // identity too, or two findings differing only there would share a
    // rule whose tags describe only one of them.
    const secondary = (cleanIdList(
      isPlainObject(finding.standards)
        ? finding.standards.cweSecondary : undefined, CWE_RE, 5) ||
      []).sort().join(',');
    id += '-s' + crypto.createHash('sha256')
      .update(signature + '|' + secondary).digest('hex').slice(0, 6);
  }
  return id;
}

// GitHub-practical layer: properties.tags (GitHub renders CWE chips
// from external/cwe/cwe-<n> and ignores taxonomies).
function ruleTags(finding) {
  const tags = ['security', 'loupe'];
  for (const id of cweIdsOf(finding)) {
    tags.push('external/cwe/' + id.toLowerCase());
  }
  // Only known edition-pinned ids become tags, even if toSarif is
  // called on a document that skipped validation.
  const standards = isPlainObject(finding.standards)
    ? finding.standards : {};
  const pinnedTags = [
    ['owasp-top10/', standards.owaspTop10, OWASP_TOP10_2025],
    ['owasp-api-top10/', standards.apiTop10, OWASP_API_TOP10_2023],
    ['owasp-llm-top10/', standards.llmTop10, OWASP_LLM_TOP10_2025],
  ];
  for (const [prefix, value, table] of pinnedTags) {
    if (typeof value === 'string' && Object.hasOwn(table, value)) {
      tags.push(prefix + value.toLowerCase().replace(':', '-'));
    }
  }
  // ASVS chapter tags ride as tags + the full standards block in
  // result properties. Chapter only: exporting a tag is not an ASVS
  // conformance claim. CVSS likewise stays in properties; the rule
  // security-severity remains the fixed Loupe severity band map, so
  // GitHub ordering follows Loupe severity, not a self-assessed score.
  for (const tag of cleanAsvs(standards.asvs) || []) {
    tags.push('owasp-asvs/' + tag.version.replace(/\./g, '-') +
      '-' + tag.chapter.toLowerCase());
  }
  return tags;
}

const DESIGN_LEVEL = { blocker: 'error', major: 'warning', minor: 'note' };

function designRun(doc, version) {
  assertSarifDoc(doc);
  const included = doc.findings.filter((finding) =>
    isPlainObject(finding) && finding.kind === 'design' &&
    designVerdictOf(finding) === 'confirmed' &&
    effectiveStatus(finding) === 'open' &&
    Object.hasOwn(DESIGN_LEVEL, finding.severity) &&
    finding.location && typeof finding.location.file === 'string');
  if (!included.length) return null;
  const rules = new Map();
  // toSarif may be called on an unvalidated document: never let a raw
  // ruleId/axis inject path or tag syntax into the export.
  const slug = (value) => clean(value, 500).toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-').replace(/^-|-$/g, '') || 'finding';
  for (const finding of included) {
    const id = 'loupe-design/' + slug(finding.ruleId) + '/' + finding.severity;
    if (!rules.has(id)) {
      rules.set(id, {
        id,
        name: clean(finding.ruleId, 500) + ' (' + finding.severity + ')',
        shortDescription: {
          text: 'Loupe design ' + finding.severity + ': ' + clean(finding.ruleId, 500),
        },
        helpUri: 'https://github.com/heyshahrukh007/loupe/blob/main/docs/design-findings.md',
        defaultConfiguration: { level: DESIGN_LEVEL[finding.severity] },
        properties: { tags: ['design', 'loupe', 'axis/' +
          (DESIGN_AXES.has(finding.axis) ? finding.axis
            : 'other')] },
      });
    }
  }
  return {
    tool: {
      driver: {
        name: 'Loupe Design',
        ...(cleanVersion(version)
          ? { version: cleanVersion(version) } : {}),
        informationUri: 'https://github.com/heyshahrukh007/loupe',
        rules: [...rules.values()],
      },
    },
    results: included.map((finding) => ({
      ruleId: 'loupe-design/' + slug(finding.ruleId) + '/' + finding.severity,
      level: DESIGN_LEVEL[finding.severity],
      message: { text: clean(finding.title) + ' — ' + clean(finding.consequence) },
      locations: [{
        physicalLocation: {
          artifactLocation: {
            uri: cleanPath(finding.location.file),
          },
          region: (() => {
            const startLine =
              Number.isInteger(finding.location.lineStart) &&
              finding.location.lineStart >= 1
                ? finding.location.lineStart : 1;
            return {
              startLine,
              // endLine before startLine is malformed; drop it.
              ...(Number.isInteger(finding.location.lineEnd) &&
                  finding.location.lineEnd >= startLine
                ? { endLine: finding.location.lineEnd } : {}),
            };
          })(),
        },
      }],
      partialFingerprints: { loupeDesignFindingId: designFingerprint(finding) },
      properties: {
        kind: 'design',
        // Axis exports only as a known axis or a slug — never
        // raw unvalidated text.
        axis: DESIGN_AXES.has(finding.axis) ? finding.axis
          : 'other',
        severity: finding.severity,
        ...(Object.hasOwn(PRECISION, finding.confidence || '')
          ? { confidence: finding.confidence } : {}),
        verdict: designVerdictOf(finding),
        evidenceKind: (() => {
          const kind = pickFields(finding.evidenceKind,
            ['state', 'source', 'strength']);
          const allowed = {
            state: ['proposed', 'implemented', 'retired'],
            source: ['code', 'document', 'runtime', 'deployment'],
            strength: ['unverified', 'assumed', 'documented',
              'observed'],
          };
          for (const field of Object.keys(kind)) {
            if (!allowed[field].includes(kind[field])) {
              delete kind[field];
            }
          }
          return kind;
        })(),
        flow: clean(finding.flow),
        component: clean(finding.component),
        invariant: clean(finding.invariant),
        smallestFix: clean(finding.smallestFix),
        ...(['reversible', 'hard-to-reverse', 'irreversible']
            .includes(finding.reversibility)
          ? { reversibility: finding.reversibility } : {}),
        blastRadius: clean(finding.blastRadius),
        ...(finding.gate ? { gate: clean(finding.gate, 200) } : {}),
      },
    })),
  };
}

const SUPPRESSING_OUTCOMES = new Set([
  'false-positive', 'used-in-tests', 'mitigated', 'accepted-risk',
]);

function suppressionOf(finding, now = new Date()) {
  // Defensive: an unvalidated document cannot mint a SARIF
  // suppression with an invalid disposition (false-positive on
  // a confirmed finding, false-positive with no control, expiry
  // 9999-99-99 / 2999, mitigated + confirmed, expired, scope
  // that does not cover the file, placeholder owner) —
  // dispositionSuppresses re-checks all of it. An invalid or
  // expired outcome exports unsuppressed so code scanning
  // re-raises it for a fresh decision.
  if (!dispositionSuppresses(finding, now)) return undefined;
  const justification = [finding.outcome + ': ' +
    (finding.outcomeReason || finding.verdictReason || ''),
  finding.control
    ? 'control ' + (isSecretCitationPath(finding.control.file) ||
        isTraversalPath(finding.control.file)
        ? '[redacted-path]' : finding.control.file) + ':' +
      finding.control.lineStart
    : '',
  finding.outcomeScope
    ? 'scope ' + (isSecretCitationPath(finding.outcomeScope) ||
        isTraversalPath(finding.outcomeScope)
        ? '[redacted-path]' : finding.outcomeScope) : '',
  finding.outcomeExpiresAt ? 'expires ' + finding.outcomeExpiresAt : '']
    .filter(Boolean).join('; ');
  return [{ kind: 'external', status: 'accepted',
    justification: clean(justification) }];
}

function toSarif(doc, version, options = {}) {
  // Refuse malformed shapes with a controlled error, never a
  // TypeError crash: null / missing findings / a bogus severity
  // on an exported finding is invalid input, not an export.
  assertSarifDoc(doc);
  if (doc.findings.some((finding) => !isPlainObject(finding))) {
    throw new Error('toSarif: findings entries must be objects ' +
      '(validate the document with validateFindings first)');
  }
  const now = options.now || new Date();
  const included = doc.findings.filter((finding) =>
    isPlainObject(finding) && finding.kind !== 'design' &&
    verdictOf(finding) !== 'unclear' &&
    (verdictOf(finding) !== 'refuted' ||
     SUPPRESSING_OUTCOMES.has(finding.outcome)));
  for (const finding of included) {
    if (!Object.hasOwn(SEVERITY, finding.severity || '') ||
        !Object.hasOwn(PRECISION, finding.confidence || '') ||
        !VERDICTS.has(verdictOf(finding)) ||
        typeof finding.category !== 'string' ||
        !finding.category.trim() ||
        typeof finding.title !== 'string' ||
        typeof finding.file !== 'string' || !finding.file ||
        !Number.isInteger(finding.lineStart) ||
        finding.lineStart < 1) {
      throw new Error('toSarif: malformed finding (severity, ' +
        'confidence, verdict, category, title, file, and ' +
        'lineStart must be valid; validate the document with ' +
        'validateFindings first)');
    }
  }
  const rules = new Map();
  const taxa = new Map();
  for (const finding of included) {
    for (const id of cweIdsOf(finding)) {
      if (!taxa.has(id)) {
        const name = cweName(id);
        taxa.set(id, {
          id,
          name: name || id,
          shortDescription: { text: name ? id + ': ' + name : id },
        });
      }
    }
    const id = ruleId(finding);
    if (!rules.has(id)) {
      const cwes = cweIdsOf(finding);
      rules.set(id, {
        id,
        name: clean(finding.category, 500) + ' (' + finding.severity + ')',
        shortDescription: { text: 'Loupe ' + finding.severity + ' finding: ' + clean(finding.category, 500) },
        helpUri: 'https://github.com/heyshahrukh007/loupe/blob/main/docs/findings-baseline-sarif.md',
        defaultConfiguration: { level: SEVERITY[finding.severity].level },
        // Spec layer: relationships into the CWE taxonomy declared in
        // run.taxonomies (SARIF 2.1.0 section 3.19.3). GitHub ignores
        // this and reads properties.tags instead; both are emitted.
        ...(cwes.length ? {
          relationships: cwes.map((cwe) => ({
            target: { id: cwe, toolComponent: { name: 'CWE' } },
            kinds: ['relevant'],
          })),
        } : {}),
        properties: {
          tags: ruleTags(finding),
          'security-severity': SEVERITY[finding.severity].score,
          precision: PRECISION[finding.confidence],
        },
      });
    }
  }
  const extraRun = designRun(doc, version);
  const runProperties = {};
  if (gapsOf(doc).length) {
    runProperties.loupeCoverageGaps = gapsOf(doc).map((gap) => {
      const cleaned = cleanFields(gap, ['scope', 'reason', 'id']);
      if (isPlainObject(gap) &&
          isSecretCitationPath(gap.scope) ||
          isTraversalPath(gap.scope)) {
        cleaned.scope = '[redacted-path]';
      }
      return cleaned;
    });
  }
  if (coverageOf(doc)) {
    // The summary is deep-cleaned like every other export:
    // not_inspected scopes and unit ids are redacted text,
    // never verbatim ("password <secret>" as a scope).
    const summary = summarizeCoverage(doc,
      { pathsVerified: options.pathsVerified === true });
    runProperties.loupeCoverage = {
      ...summary,
      header: clean(summary.header, 1000),
      reasons: summary.reasons.filter((reason) =>
        typeof reason === 'string'),
      deferred: summary.deferred.map((id) => clean(id, 200)),
      blocked: summary.blocked.map((id) => clean(id, 200)),
      notInspected: summary.notInspected.map((scope) =>
        isSecretCitationPath(scope) || isTraversalPath(scope)
          ? '[redacted-path]' : clean(scope, 1000)),
    };
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'Loupe',
          ...(cleanVersion(version)
            ? { version: cleanVersion(version) } : {}),
          informationUri: 'https://github.com/heyshahrukh007/loupe',
          rules: [...rules.values()],
        },
      },
      // CWE taxonomy for the relationships above; only the CWEs this
      // run actually cites, with Loupe's short names (no dictionary
      // text is vendored).
      ...(taxa.size ? {
        taxonomies: [{
          name: 'CWE',
          informationUri: 'https://cwe.mitre.org/',
          taxa: [...taxa.values()].sort((a, b) =>
            Number(a.id.slice(4)) - Number(b.id.slice(4))),
        }],
      } : {}),
      ...(Object.keys(runProperties).length
        ? { properties: runProperties } : {}),
      results: included.map((finding) => {
        const suppression = suppressionOf(finding, now);
        return {
        ruleId: ruleId(finding),
        level: SEVERITY[finding.severity].level,
        message: { text: clean(finding.title) + ' — ' + clean(finding.impact) },
        locations: [{
          physicalLocation: {
            artifactLocation: {
              uri: cleanPath(finding.file),
            },
            region: {
              startLine: finding.lineStart,
              ...(Number.isInteger(finding.lineEnd) &&
                  finding.lineEnd >= finding.lineStart
                ? { endLine: finding.lineEnd } : {}),
            },
          },
        }],
        partialFingerprints: { loupeFindingId: fingerprint(finding) },
        ...(suppression ? { suppressions: suppression } : {}),
        properties: {
          severity: finding.severity,
          confidence: finding.confidence,
          verdict: verdictOf(finding),
          ...(SUPPRESSING_OUTCOMES.has(finding.outcome) ? {
            outcome: finding.outcome,
            outcomeReason: clean(finding.outcomeReason),
            ...(finding.outcomeScope
              ? { outcomeScope: isSecretCitationPath(finding.outcomeScope) ||
                    isTraversalPath(finding.outcomeScope)
                  ? '[redacted-path]'
                  : clean(finding.outcomeScope, 500) } : {}),
            ...(finding.outcomeOwner
              ? { outcomeOwner: clean(finding.outcomeOwner, 200) } : {}),
            ...(typeof finding.outcomeExpiresAt === 'string' &&
                /^\d{4}-\d{2}-\d{2}$/.test(finding.outcomeExpiresAt)
              ? { outcomeExpiresAt: finding.outcomeExpiresAt } : {}),
            ...(isPlainObject(finding.control) ? { control: (() => {
              const control = cleanFields(finding.control,
                ['file', 'lineStart', 'lineEnd', 'name']);
              control.file = cleanPath(finding.control.file);
              if (!Number.isInteger(control.lineStart) ||
                  control.lineStart < 1) delete control.lineStart;
              if (!Number.isInteger(control.lineEnd) ||
                  control.lineEnd < (control.lineStart || 1)) {
                delete control.lineEnd;
              }
              return control;
            })() } : {}),
          } : {}),
          ...(Array.isArray(finding.scannerEvidence)
            ? { scannerEvidence: finding.scannerEvidence
                .slice(0, 20).map((lead) => {
                  const cleaned = cleanFields(lead,
                    ['tool', 'ruleId', 'cwe', 'file', 'lineStart',
                      'leadId']);
                  if (!CWE_RE.test(cleaned.cwe || '')) {
                    delete cleaned.cwe;
                  }
                  if (!/^lead-[0-9a-f]{16}$/
                    .test(cleaned.leadId || '')) {
                    delete cleaned.leadId;
                  }
                  if (!Number.isInteger(cleaned.lineStart) ||
                      cleaned.lineStart < 1) {
                    delete cleaned.lineStart;
                  }
                  // Judge the raw path, not the sanitized one:
                  // sanitizeText rewrites secret paths
                  // ('secrets/SECRET.key' -> 'secrets=[redacted]')
                  // into strings the secret check no longer
                  // recognizes. cleanPath redacts secret paths
                  // and encodes the rest literally.
                  cleaned.file = cleanPath(
                    isPlainObject(lead) ? lead.file : undefined);
                  return cleaned;
                }) }
            : {}),
          ...(isPlainObject(finding.poc) ? { poc: Object.fromEntries(
            ['bounded', 'usesLiveCredentials', 'usesRealData',
              'reproducesOnBaseline']
              .filter((field) =>
                typeof finding.poc[field] === 'boolean')
              .map((field) => [field, finding.poc[field]])) } : {}),
          ...(isPlainObject(finding.pocWaiver)
            ? { pocWaiver: { reason: clean(finding.pocWaiver.reason) } } : {}),
          ...(isPlainObject(finding.trace)
            ? { trace: cleanFields(finding.trace,
                ['source', 'sink', 'precondition']) } : {}),
          ...(isPlainObject(finding.fixVerification)
            ? { fixVerification: {
                ...(['reproduced', 'not-reproduced', 'not-run']
                    .includes(finding.fixVerification.pocBefore)
                  ? { pocBefore: finding.fixVerification.pocBefore }
                  : {}),
                ...(['blocked', 'still-reproduces', 'not-run']
                    .includes(finding.fixVerification.pocAfter)
                  ? { pocAfter: finding.fixVerification.pocAfter }
                  : {}),
                ...(Number.isInteger(
                    finding.fixVerification.variantsTried)
                  ? { variantsTried:
                      finding.fixVerification.variantsTried } : {}),
                ...(typeof finding.fixVerification
                    .siblingPathsChecked === 'boolean'
                  ? { siblingPathsChecked:
                      finding.fixVerification.siblingPathsChecked }
                  : {}),
                ...(isPlainObject(
                    finding.fixVerification.regressionTest)
                  ? { regressionTest: (() => {
                      const test = cleanFields(
                        finding.fixVerification.regressionTest,
                        ['file', 'failsOnPreFix', 'name']);
                      if (typeof test.failsOnPreFix !== 'boolean') {
                        delete test.failsOnPreFix;
                      }
                      test.file = cleanPath(
                        finding.fixVerification
                          .regressionTest.file);
                      return test;
                    })() }
                  : {}),
              } } : {}),
          ...(finding.condition ? { condition: clean(finding.condition) } : {}),
          ...((() => {
            const invariants = cleanIdList(finding.invariants,
              INV_RE, 20);
            return invariants && invariants.length
              ? { invariants } : {};
          })()),
          ...(EVIDENCE_LEVELS.has(finding.evidenceLevel)
            ? { evidenceLevel: finding.evidenceLevel } : {}),
          ...(finding.entryPoint ? { entryPoint: clean(finding.entryPoint, 500) } : {}),
          ...(FINGERPRINT_RE.test(finding.variantOf || '')
            ? { variantOf: finding.variantOf } : {}),
          ...(FINGERPRINT_RE.test(finding.family || '')
            ? { family: finding.family } : {}),
          ...((() => {
            const standards = cleanStandards(finding.standards);
            return standards ? { standards } : {};
          })()),
          ...(isPlainObject(finding.specVerdict)
            ? { specVerdict: (() => {
                const spec = cleanFields(finding.specVerdict,
                  ['verdict', 'requirement', 'source']);
                if (!['implemented', 'partial', 'contradicted',
                      'absent', 'stronger-than-spec', 'undecidable']
                    .includes(spec.verdict)) delete spec.verdict;
                return spec;
              })() }
            : {}),
          attackPath: clean(finding.attackPath),
          fix: clean(finding.fix),
        },
        };
      }),
    }, ...(extraRun ? [extraRun] : [])],
  };
}

function selfTest() {
  const sarif = toSarif({ version: 1, findings: [{
    id: 'F-1', severity: 'LOW', confidence: 'LIKELY', verdict: 'refuted',
    verdictReason: 'not reachable', category: 'authz', title: 'x',
    file: 'src/a.js', lineStart: 1, attackPath: 'a', impact: 'i', fix: 'f',
  }] }, '0.0.0');
  const tagged = toSarif({ version: 1, findings: [{
    id: 'F-2', severity: 'HIGH', confidence: 'CONFIRMED', verdict: 'confirmed',
    category: 'authz', title: 'x', file: 'src/a.js', lineStart: 1,
    attackPath: 'a', impact: 'i', fix: 'f',
    standards: { cwe: 'CWE-862', owaspTop10: 'A01:2025' },
    poc: { artifact: '.loupe/poc/f-2.js', bounded: true,
      usesLiveCredentials: false, usesRealData: false,
      marker: 'LOUPE-POC-F2', reproducesOnBaseline: true },
  }] }, '0.0.0').runs[0];
  const designDoc = { version: 1, findings: [{
    kind: 'design', id: 'D-1', ruleId: 'dual-write', axis: 'data-consistency',
    severity: 'major', confidence: 'CONFIRMED', verdict: 'confirmed',
    evidenceKind: { state: 'implemented', source: 'code', strength: 'observed' },
    title: 'Dual write', flow: 'checkout', component: 'orders',
    invariant: 'one store', consequence: 'divergence',
    smallestFix: 'derive copy', reversibility: 'hard-to-reverse',
    blastRadius: 'system', status: 'open',
    location: { file: 'src/orders.js', lineStart: 3 },
  }, {
    kind: 'design', id: 'D-2', ruleId: 'dual-write', axis: 'data-consistency',
    severity: 'major', confidence: 'CONFIRMED', verdict: 'tradeoff-accepted',
    evidenceKind: { state: 'implemented', source: 'code', strength: 'observed' },
    title: 'Accepted', flow: 'billing', component: 'billing',
    invariant: 'one store', consequence: 'divergence',
    smallestFix: 'derive copy', reversibility: 'hard-to-reverse',
    blastRadius: 'system', status: 'accepted-tradeoff',
    decisionRef: 'ADR-0001', revisitWhen: 'later', expiresAt: new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10),
    location: { file: 'src/billing.js', lineStart: 3 },
  }] };
  const designSarif = toSarif(designDoc, '0.0.0');
  const suppressed = toSarif({ version: 1, findings: [{
    id: 'F-3', severity: 'HIGH', confidence: 'LIKELY', verdict: 'refuted',
    verdictReason: 'guard on path', category: 'authz', title: 'x',
    file: 'src/a.js', lineStart: 1, attackPath: 'a', impact: 'i', fix: 'f',
    outcome: 'false-positive', outcomeReason: 'guard kills it',
    outcomeExpiresAt: new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10),
    control: { file: 'src/guard.js', lineStart: 3 },
  }] }, '0.0.0').runs[0].results;
  const expired = toSarif({ version: 1, findings: [{
    id: 'F-4', severity: 'HIGH', confidence: 'LIKELY', verdict: 'refuted',
    verdictReason: 'guard on path', category: 'authz', title: 'x',
    file: 'src/a.js', lineStart: 1, attackPath: 'a', impact: 'i', fix: 'f',
    outcome: 'false-positive', outcomeReason: 'guard kills it',
    outcomeExpiresAt: '2020-01-01',
    control: { file: 'src/guard.js', lineStart: 3, secret: 'nope' },
  }] }, '0.0.0').runs[0].results;
  const checks = [
    sarif.runs[0].results.length === 0,
    expired.length === 1 && !expired[0].suppressions &&
      !JSON.stringify(expired).includes('nope'),
    suppressed.length === 1 &&
      suppressed[0].suppressions[0].status === 'accepted' &&
      suppressed[0].suppressions[0].justification
        .includes('src/guard.js:3'),
    designSarif.runs.length === 2 &&
      designSarif.runs[1].tool.driver.name === 'Loupe Design' &&
      designSarif.runs[1].results.length === 1 &&
      designSarif.runs[1].results[0].level === 'warning' &&
      !('security-severity' in
        designSarif.runs[1].tool.driver.rules[0].properties),
    tagged.taxonomies[0].taxa[0].id === 'CWE-862',
    tagged.tool.driver.rules[0].relationships[0].target.id === 'CWE-862',
    tagged.tool.driver.rules[0].properties.tags.includes('external/cwe/cwe-862'),
    tagged.tool.driver.rules[0].properties.precision === 'high',
    tagged.results[0].properties.poc.reproducesOnBaseline === true &&
      !JSON.stringify(tagged).includes('.loupe/poc/f-2.js') &&
      !JSON.stringify(tagged).includes('LOUPE-POC-F2'),
  ];
  if (checks.some((ok) => !ok)) {
    console.error('findings-to-sarif self-test FAILED');
    return 1;
  }
  console.log('findings-to-sarif self-test: ok (' + checks.length + ' checks)');
  return 0;
}

const USAGE = 'usage: node scripts/findings-to-sarif.js <findings.json> ' +
  '[--out <file.sarif>] [--root <repo>] [--force] ' +
  '[--allow-unignored] | --self-test';

function main(argv) {
  const gated = cliGate(argv.slice(2), {
    valueFlags: ['--out', '--root'],
    boolFlags: ['--force', '--allow-unignored'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  const args = gated.args;
  if (args.length === 1 && args[0] === '--self-test') return selfTest();
  let file = null;
  let out = null;
  let root = null;
  let force = false;
  let allowUnignored = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--out' && out === null) out = args[++i];
    else if (arg === '--root' && root === null) root = args[++i];
    else if (arg.startsWith('--root=') && root === null &&
        arg.slice('--root='.length)) {
      root = arg.slice('--root='.length);
    }
    else if (arg === '--force' && !force) force = true;
    else if (arg === '--allow-unignored' && !allowUnignored) {
      allowUnignored = true;
    }
    else if (arg.startsWith('--') || file) {
      console.error(USAGE);
      return 64;
    } else file = arg;
  }
  if (!file) {
    console.error(USAGE);
    return 64;
  }
  const { doc, errors } = loadFindings(file);
  if (errors.length) {
    for (const error of errors.slice(0, 50)) console.error(file + ': ' + error);
    return 64;
  }
  let pathsVerified = false;
  if (root) {
    if (symlinkedRoot(root)) {
      console.error('--root is a symlink: ' + root +
        '; pass the real directory as --root and re-run.');
      return 64;
    }
    let rootOk = false;
    try { rootOk = fs.statSync(root).isDirectory(); } catch (_) { /* below */ }
    if (!rootOk) {
      console.error('--root is not a directory: ' + root);
      return 64;
    }
    const pathProblems = reviewedPathProblems(doc, root);
    if (pathProblems.length) {
      for (const problem of pathProblems.slice(0, 50)) {
        console.error(file + ': ' + problem);
      }
      return 64;
    }
    pathsVerified = true;
  }
  let version;
  try { version = require('../package.json').version; } catch (_) { version = undefined; }
  const sarif = JSON.stringify(
    toSarif(doc, version, { pathsVerified }), null, 2) + '\n';
  try {
    if (out) {
      if (!allowUnignored) {
        // SARIF contains attack paths: refuse an unignored in-repo target.
        // Resolve from the nearest existing ancestor (the output dir may
        // not exist yet) and fail closed when git cannot answer.
        let ancestor = path.dirname(path.resolve(out));
        while (!fs.existsSync(ancestor)) ancestor = path.dirname(ancestor);
        let dir = ancestor;
        let inRepo = false;
        for (;;) {
          if (fs.existsSync(path.join(dir, '.git'))) { inRepo = true; break; }
          const parent = path.dirname(dir);
          if (parent === dir) break;
          dir = parent;
        }
        if (inRepo) {
          try {
            const invocation = gitInvocation(ancestor,
              ['check-ignore', '-q', '--', path.resolve(out)]);
            execFileSync(invocation.command, invocation.args,
              { stdio: 'ignore', env: invocation.env });
          } catch (error) {
            throw new Error(out + ' is inside a git repo and not gitignored; ' +
              'SARIF contains attack paths — write under .loupe/ or pass --allow-unignored');
          }
        }
      }
      writeGuarded(out, sarif, { force });
    }
    else process.stdout.write(sarif);
  } catch (error) {
    console.error(error.message);
    return 64;
  }
  // Export succeeded; recorded incompleteness still means partial.
  return isIncomplete(doc, undefined, { pathsVerified }) ? 10 : 0;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { toSarif, ruleId, designRun, suppressionOf, main };
