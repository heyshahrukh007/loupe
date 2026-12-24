#!/usr/bin/env node
'use strict';

// Export findings.json as SARIF 2.1.0 for GitHub code scanning / CI gates.
// Usage: node scripts/findings-to-sarif.js <findings.json> [--out <file.sarif>]
// Exit codes: 0 exported, 10 exported but the document is incomplete
// (coverage gaps / not_inspected / unfinished ledger units), 64
// invalid usage/input or refused output.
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
const { scopeCovers } = require('./baseline');
const { sanitizeText } = require('./scanner-leads');
const { validOwner, isSecretCitationPath } = require('./findings');
const {
  cweIdsOf, cweName, standardsSignature,
  OWASP_TOP10_2025, OWASP_API_TOP10_2023, OWASP_LLM_TOP10_2025,
} = require('./standards');
const { summarizeCoverage, coverageOf } = require('./coverage-ledger');
const {
  designFingerprint, designVerdictOf, effectiveStatus,
} = require('./design-findings');
const { pickFields, writeGuarded, cliGate, todayUtc } = require('./lib');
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
  sanitizeText(typeof value === 'string' ? value : String(value ?? ''), max);
const cleanFields = (object, fields) => {
  const picked = pickFields(object, fields);
  for (const field of fields) {
    if (typeof picked[field] === 'string') {
      picked[field] = clean(picked[field]);
    }
  }
  return picked;
};

function ruleId(finding) {
  const category = String(finding.category);
  const slug = category.toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-|-$/g, '') || 'finding';
  const hash = crypto.createHash('sha256').update(category).digest('hex').slice(0, 6);
  let id = 'loupe/' + slug + '-' + hash + '/' + finding.severity.toLowerCase() +
    '-' + finding.confidence.toLowerCase();
  const signature = standardsSignature(finding.standards);
  if (signature !== null) {
    // Secondary CWEs ride in tags/relationships; they are part of rule
    // identity too, or two findings differing only there would share a
    // rule whose tags describe only one of them.
    const secondary = [...(finding.standards.cweSecondary || [])].sort().join(',');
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
  const standards = finding.standards || {};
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
  if (Array.isArray(standards.asvs)) {
    for (const tag of standards.asvs) {
      if (tag && typeof tag.version === 'string' &&
          /^V\d{1,2}$/.test(tag.chapter || '')) {
        tags.push('owasp-asvs/' + tag.version.replace(/\./g, '-') +
          '-' + tag.chapter.toLowerCase());
      }
    }
  }
  return tags;
}

const DESIGN_LEVEL = { blocker: 'error', major: 'warning', minor: 'note' };

function designRun(doc, version) {
  const included = doc.findings.filter((finding) =>
    finding.kind === 'design' &&
    designVerdictOf(finding) === 'confirmed' &&
    effectiveStatus(finding) === 'open' &&
    Object.hasOwn(DESIGN_LEVEL, finding.severity) &&
    finding.location && typeof finding.location.file === 'string');
  if (!included.length) return null;
  const rules = new Map();
  // toSarif may be called on an unvalidated document: never let a raw
  // ruleId/axis inject path or tag syntax into the export.
  const slug = (value) => String(value).toLowerCase()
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
        properties: { tags: ['design', 'loupe', 'axis/' + slug(finding.axis)] },
      });
    }
  }
  return {
    tool: {
      driver: {
        name: 'Loupe Design',
        ...(version ? { version } : {}),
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
            uri: clean(finding.location.file, 500).split('/')
              .map(encodeURIComponent).join('/'),
          },
          region: {
            startLine: finding.location.lineStart,
            ...(finding.location.lineEnd
              ? { endLine: finding.location.lineEnd } : {}),
          },
        },
      }],
      partialFingerprints: { loupeDesignFindingId: designFingerprint(finding) },
      properties: {
        kind: 'design',
        axis: finding.axis,
        severity: finding.severity,
        confidence: finding.confidence,
        verdict: designVerdictOf(finding),
        evidenceKind: pickFields(finding.evidenceKind,
          ['state', 'source', 'strength']),
        flow: clean(finding.flow),
        component: clean(finding.component),
        invariant: clean(finding.invariant),
        smallestFix: clean(finding.smallestFix),
        reversibility: finding.reversibility,
        blastRadius: clean(finding.blastRadius),
        ...(finding.gate ? { gate: finding.gate } : {}),
      },
    })),
  };
}

const SUPPRESSING_OUTCOMES = new Set([
  'false-positive', 'used-in-tests', 'mitigated', 'accepted-risk',
]);

function suppressionOf(finding, now = new Date()) {
  if (!SUPPRESSING_OUTCOMES.has(finding.outcome)) return undefined;
  if (finding.outcome === 'accepted-risk' &&
      !validOwner(finding.outcomeOwner)) return undefined;
  // A scope that does not cover this finding's file (negated, or
  // naming another file) suppresses nothing here.
  if (finding.outcomeScope !== undefined &&
      !scopeCovers(finding.outcomeScope, finding.file)) return undefined;
  // An expired outcome suppresses nothing: it exports unsuppressed so
  // code scanning re-raises it for a fresh decision.
  if (typeof finding.outcomeExpiresAt === 'string' &&
      finding.outcomeExpiresAt < todayUtc(now)) return undefined;
  const justification = [finding.outcome + ': ' +
    (finding.outcomeReason || finding.verdictReason || ''),
  finding.control
    ? 'control ' + (isSecretCitationPath(finding.control.file)
        ? '[redacted-path]' : finding.control.file) + ':' +
      finding.control.lineStart
    : '',
  finding.outcomeScope ? 'scope ' + finding.outcomeScope : '',
  finding.outcomeExpiresAt ? 'expires ' + finding.outcomeExpiresAt : '']
    .filter(Boolean).join('; ');
  return [{ kind: 'external', status: 'accepted',
    justification: clean(justification) }];
}

function toSarif(doc, version, options = {}) {
  const now = options.now || new Date();
  const included = doc.findings.filter((finding) =>
    finding.kind !== 'design' &&
    verdictOf(finding) !== 'unclear' &&
    (verdictOf(finding) !== 'refuted' ||
     SUPPRESSING_OUTCOMES.has(finding.outcome)));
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
    runProperties.loupeCoverageGaps = gapsOf(doc).map((gap) =>
      cleanFields(gap, ['scope', 'reason', 'id']));
  }
  if (coverageOf(doc)) runProperties.loupeCoverage = summarizeCoverage(doc);
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'Loupe',
          ...(version ? { version } : {}),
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
      results: included.map((finding) => ({
        ruleId: ruleId(finding),
        level: SEVERITY[finding.severity].level,
        message: { text: clean(finding.title) + ' — ' + clean(finding.impact) },
        locations: [{
          physicalLocation: {
            artifactLocation: {
              uri: clean(finding.file, 500).split('/')
                .map(encodeURIComponent).join('/'),
            },
            region: {
              startLine: finding.lineStart,
              ...(finding.lineEnd ? { endLine: finding.lineEnd } : {}),
            },
          },
        }],
        partialFingerprints: { loupeFindingId: fingerprint(finding) },
        ...(suppressionOf(finding, now)
          ? { suppressions: suppressionOf(finding, now) } : {}),
        properties: {
          severity: finding.severity,
          confidence: finding.confidence,
          verdict: verdictOf(finding),
          ...(finding.outcome ? {
            outcome: finding.outcome,
            outcomeReason: clean(finding.outcomeReason),
            ...(finding.outcomeScope
              ? { outcomeScope: clean(finding.outcomeScope, 500) } : {}),
            ...(finding.outcomeOwner
              ? { outcomeOwner: clean(finding.outcomeOwner, 200) } : {}),
            outcomeExpiresAt: finding.outcomeExpiresAt,
            ...(finding.control ? { control: (() => {
              const control = cleanFields(finding.control,
                ['file', 'lineStart', 'lineEnd', 'name']);
              if (isSecretCitationPath(finding.control.file)) {
                control.file = '[redacted-path]';
              }
              return control;
            })() } : {}),
          } : {}),
          ...(finding.scannerEvidence ? { scannerEvidence:
            finding.scannerEvidence.map((lead) => cleanFields(lead,
              ['tool', 'ruleId', 'cwe', 'file', 'lineStart', 'leadId'])) }
            : {}),
          ...(finding.poc ? { poc: {
            bounded: finding.poc.bounded,
            usesLiveCredentials: finding.poc.usesLiveCredentials,
            usesRealData: finding.poc.usesRealData,
            reproducesOnBaseline: finding.poc.reproducesOnBaseline,
          } } : {}),
          ...(finding.pocWaiver
            ? { pocWaiver: { reason: clean(finding.pocWaiver.reason) } } : {}),
          ...(finding.trace ? { trace: cleanFields(finding.trace,
            ['source', 'sink', 'precondition']) } : {}),
          ...(finding.fixVerification ? { fixVerification: {
            pocBefore: finding.fixVerification.pocBefore,
            pocAfter: finding.fixVerification.pocAfter,
            variantsTried: finding.fixVerification.variantsTried,
            siblingPathsChecked: finding.fixVerification.siblingPathsChecked,
            ...(finding.fixVerification.regressionTest
              ? { regressionTest: cleanFields(
                  finding.fixVerification.regressionTest,
                  ['file', 'failsOnPreFix', 'name']) }
              : {}),
          } } : {}),
          ...(finding.condition ? { condition: clean(finding.condition) } : {}),
          ...(finding.invariants ? { invariants: finding.invariants } : {}),
          ...(finding.evidenceLevel ? { evidenceLevel: finding.evidenceLevel } : {}),
          ...(finding.entryPoint ? { entryPoint: clean(finding.entryPoint, 500) } : {}),
          ...(finding.variantOf ? { variantOf: finding.variantOf } : {}),
          ...(finding.family ? { family: finding.family } : {}),
          ...(finding.standards ? { standards: {
            ...pickFields(finding.standards, ['cwe', 'cweSecondary',
              'owaspTop10', 'apiTop10', 'llmTop10', 'opencre']),
            ...(Array.isArray(finding.standards.asvs) ? { asvs:
              finding.standards.asvs.map((tag) => pickFields(tag,
                ['version', 'chapter', 'requirement'])) } : {}),
            ...(finding.standards.cvss ? { cvss: cleanFields(
              finding.standards.cvss,
              ['version', 'vector', 'baseScore', 'justification']) } : {}),
          } } : {}),
          ...(finding.specVerdict ? { specVerdict: cleanFields(
            finding.specVerdict, ['verdict', 'requirement', 'source']) }
            : {}),
          attackPath: clean(finding.attackPath),
          fix: clean(finding.fix),
        },
      })),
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
  '[--out <file.sarif>] [--force] [--allow-unignored] | --self-test';

function main(argv) {
  const gated = cliGate(argv.slice(2), {
    valueFlags: ['--out'], boolFlags: ['--force', '--allow-unignored'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  const args = gated.args;
  if (args.length === 1 && args[0] === '--self-test') return selfTest();
  let file = null;
  let out = null;
  let force = false;
  let allowUnignored = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--out' && out === null) out = args[++i];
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
  let version;
  try { version = require('../package.json').version; } catch (_) { version = undefined; }
  const sarif = JSON.stringify(toSarif(doc, version), null, 2) + '\n';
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
  return isIncomplete(doc) ? 10 : 0;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { toSarif, ruleId, designRun, suppressionOf, main };
