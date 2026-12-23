#!/usr/bin/env node
'use strict';

// Coverage honesty: the coverage ledger-lite inside findings.json.
//
//   node scripts/coverage.js validate <findings.json> [--gate]
//   node scripts/coverage.js summary  <findings.json> [--gate]
//   node scripts/coverage.js --self-test
//
// A findings list alone cannot say what was NOT looked at. The ledger
// records coverage units — entry surface × trust boundary × attack
// class (edition-pinned OWASP ids, see scripts/standards.js) — plus a
// not_inspected list for surfaces/checks that did not happen (a missing
// or failed scanner is not a clean result). "covered" is an evidence
// claim: it requires reviewed paths and at least one check naming the
// invariant, method, and result. Any planned / in-progress / candidate
// / blocked / deferred unit, any not_inspected entry, or any recorded
// gap makes the run partial: the report header says partial, never
// "no issues found", and a coverage percentage is only ever shown next
// to the deferred/blocked list, never alone.
//
// Exit codes (shared Loupe checker contract): 0 complete, 1 partial
// under --gate (CI gate), 10 partial/incomplete (including a document
// with no coverage ledger at all — absence of a ledger is not proof of
// coverage), 64 invalid usage/input.

const { isAttackClass } = require('./standards');

const COVERAGE_STATUSES = new Set([
  'planned', 'in_progress', 'blocked', 'covered', 'candidate',
  'deferred', 'out_of_scope', 'not_applicable',
]);
// Statuses that mean the run did not finish looking: partial.
const INCOMPLETE_STATUSES = new Set(
  ['planned', 'in_progress', 'blocked', 'candidate', 'deferred']);
// Statuses that are a decision not to look: they must carry a reason.
const REASON_REQUIRED = new Set(
  ['blocked', 'deferred', 'out_of_scope', 'not_applicable']);
const CHECK_RESULTS = new Set(['no_issue_found', 'finding_raised', 'inconclusive']);
const MAX_UNITS = 5000;
const MAX_NOT_INSPECTED = 1000;
const UNIT_ID = /^[a-z0-9][a-z0-9._/-]{0,127}$/;

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

// findings.js requires this module for schema validation, so the shared
// path/control-character rules are loaded lazily to avoid a require
// cycle; by call time both modules are fully loaded.
function sharedRules() {
  return require('./findings');
}

function checkString(errors, value, label, max = 10000) {
  const { CONTROL_OR_BIDI } = sharedRules();
  if (typeof value !== 'string' || !value.trim()) {
    errors.push(label + ' must be a non-empty string');
  } else if (value.length > max) {
    errors.push(label + ' exceeds ' + max + ' characters');
  } else if (CONTROL_OR_BIDI.test(value)) {
    errors.push(label + ' must not contain control or bidi characters');
  }
}

function validateUnit(unit, index) {
  const label = 'coverage.units[' + index + ']';
  if (!isPlainObject(unit)) return [label + ' must be an object'];
  const errors = [];
  if (typeof unit.id !== 'string' || !UNIT_ID.test(unit.id) ||
      unit.id.split('/').some((part) => !part || part === '.' || part === '..')) {
    errors.push(label + ': id must be a stable slug (lowercase letters, digits, ' +
      '".", "_", "-", "/"; derive it from surface/boundary/class, never renumber)');
  }
  checkString(errors, unit.surface, label + ': surface', 500);
  checkString(errors, unit.trust_boundary, label + ': trust_boundary', 500);
  if (!isAttackClass(unit.attack_class)) {
    errors.push(label + ': attack_class must be an edition-pinned OWASP id ' +
      '(A01:2025, API1:2023, or LLM01:2025 style; bare ids are ambiguous)');
  }
  if (!COVERAGE_STATUSES.has(unit.status)) {
    errors.push(label + ': status must be one of ' + [...COVERAGE_STATUSES].join(', '));
  }
  if (REASON_REQUIRED.has(unit.status) || unit.reason !== undefined) {
    checkString(errors, unit.reason, label + ': reason');
  }
  const { isRepoRelativePath } = sharedRules();
  if (unit.reviewed_paths !== undefined) {
    if (!Array.isArray(unit.reviewed_paths) || unit.reviewed_paths.length > 200 ||
        unit.reviewed_paths.some((file) => !isRepoRelativePath(file)) ||
        new Set(unit.reviewed_paths).size !== unit.reviewed_paths.length) {
      errors.push(label + ': reviewed_paths must be an array of at most 200 unique ' +
        'canonical repository-relative paths');
    }
  }
  if (unit.checks !== undefined) {
    if (!Array.isArray(unit.checks) || unit.checks.length > 50) {
      errors.push(label + ': checks must be an array of at most 50 entries');
    } else {
      unit.checks.forEach((check, checkIndex) => {
        const checkLabel = label + '.checks[' + checkIndex + ']';
        if (!isPlainObject(check)) {
          errors.push(checkLabel + ' must be an object with invariant, method, result');
          return;
        }
        checkString(errors, check.invariant, checkLabel + ': invariant', 1000);
        checkString(errors, check.method, checkLabel + ': method', 1000);
        if (!CHECK_RESULTS.has(check.result)) {
          errors.push(checkLabel + ': result must be one of ' +
            [...CHECK_RESULTS].join(', '));
        }
      });
    }
  }
  // The evidence rule: covered without reviewed paths and a named check
  // is a claim nobody can audit, so the validator refuses it. An
  // inconclusive check cannot support covered either.
  if (unit.status === 'covered') {
    if (!Array.isArray(unit.reviewed_paths) || unit.reviewed_paths.length === 0) {
      errors.push(label + ': status "covered" requires non-empty reviewed_paths');
    }
    if (!Array.isArray(unit.checks) || unit.checks.length === 0) {
      errors.push(label + ': status "covered" requires at least one check naming ' +
        'invariant, method, and result');
    } else if (unit.checks.some(
      (check) => isPlainObject(check) && check.result === 'inconclusive')) {
      errors.push(label + ': status "covered" cannot rest on an inconclusive check');
    }
  }
  return errors;
}

// Validate the optional top-level coverage block of a findings document.
function validateCoverage(coverage) {
  if (coverage === undefined) return [];
  if (!isPlainObject(coverage)) return ['coverage must be an object'];
  const errors = [];
  for (const field of Object.keys(coverage)) {
    if (!['not_inspected', 'units'].includes(field)) {
      errors.push('coverage.' + field + ' is not a known field (not_inspected, units)');
    }
  }
  const notInspected = coverage.not_inspected === undefined ? [] : coverage.not_inspected;
  const units = coverage.units === undefined ? [] : coverage.units;
  if (!Array.isArray(notInspected) || notInspected.length > MAX_NOT_INSPECTED) {
    errors.push('coverage.not_inspected must be an array of at most ' +
      MAX_NOT_INSPECTED + ' entries');
  } else {
    notInspected.forEach((entry, index) => {
      const label = 'coverage.not_inspected[' + index + ']';
      if (!isPlainObject(entry)) {
        errors.push(label + ' must be an object with scope and reason');
        return;
      }
      checkString(errors, entry.scope, label + ': scope', 1000);
      checkString(errors, entry.reason, label + ': reason');
      if (entry.id !== undefined) checkString(errors, entry.id, label + ': id', 200);
    });
  }
  if (!Array.isArray(units) || units.length > MAX_UNITS) {
    errors.push('coverage.units must be an array of at most ' + MAX_UNITS + ' entries');
  } else {
    const seenIds = new Set();
    const seenTriples = new Set();
    units.forEach((unit, index) => {
      errors.push(...validateUnit(unit, index));
      if (!isPlainObject(unit)) return;
      if (typeof unit.id === 'string') {
        if (seenIds.has(unit.id)) {
          errors.push('coverage.units[' + index + ']: duplicate unit id ' + unit.id);
        }
        seenIds.add(unit.id);
      }
      const triple = [unit.surface, unit.trust_boundary, unit.attack_class].join('|');
      if (seenTriples.has(triple)) {
        errors.push('coverage.units[' + index + ']: duplicate unit (same surface, ' +
          'trust_boundary, and attack_class as an earlier unit)');
      }
      seenTriples.add(triple);
    });
  }
  if (Array.isArray(notInspected) && Array.isArray(units) &&
      notInspected.length === 0 && units.length === 0) {
    errors.push('coverage records zero units and zero not_inspected entries: ' +
      'an empty ledger is not coverage — record the units, or omit coverage');
  }
  return errors;
}

function coverageOf(doc) {
  return doc && isPlainObject(doc.coverage) ? doc.coverage : null;
}

function unitsOf(doc) {
  const coverage = coverageOf(doc);
  return coverage && Array.isArray(coverage.units) ? coverage.units : [];
}

function notInspectedOf(doc) {
  const coverage = coverageOf(doc);
  return coverage && Array.isArray(coverage.not_inspected)
    ? coverage.not_inspected : [];
}

// Why a run is partial, as short machine-readable reasons. Gaps (the
// older findings-vs-gaps list) count too: both mean coverage that did
// not happen. No ledger at all is its own reason only when the caller
// asks for ledger honesty (requireLedger) — older documents without a
// ledger stay valid findings documents, they just cannot claim coverage.
function partialReasons(doc, options = {}) {
  const reasons = [];
  if (doc && Array.isArray(doc.gaps) && doc.gaps.length) reasons.push('gaps');
  if (notInspectedOf(doc).length) reasons.push('not_inspected');
  const statuses = new Set(unitsOf(doc).map((unit) => unit && unit.status));
  for (const status of INCOMPLETE_STATUSES) {
    if (statuses.has(status)) reasons.push(status);
  }
  if (options.requireLedger && !coverageOf(doc)) reasons.push('no_coverage_ledger');
  return reasons;
}

function isPartial(doc, options) {
  return partialReasons(doc, options).length > 0;
}

// Summary for reports. coveragePercent is meaningless alone (a run can
// be 100% of a trivial ledger), so it is always emitted in the same
// object as the deferred/blocked/not-inspected lists, and the human
// header names partial state before any percentage.
function summarizeCoverage(doc, options = {}) {
  const units = unitsOf(doc);
  const counts = {};
  for (const status of COVERAGE_STATUSES) counts[status] = 0;
  for (const unit of units) {
    if (unit && Object.hasOwn(counts, unit.status)) counts[unit.status] += 1;
  }
  const idsWith = (status) => units
    .filter((unit) => unit && unit.status === status).map((unit) => unit.id);
  const denominator = units.length - counts.not_applicable - counts.out_of_scope;
  const reasons = partialReasons(doc,
    { requireLedger: options.requireLedger !== false });
  const partial = reasons.length > 0;
  return {
    partial,
    header: partial
      ? 'partial — coverage incomplete (' + reasons.join(', ') + '); ' +
        'do not report as "no issues found"'
      : 'complete — every ledger unit is covered or decided not applicable/out of scope',
    reasons,
    units: units.length,
    counts,
    coveragePercent: denominator > 0
      ? Math.round((counts.covered / denominator) * 1000) / 10 : null,
    deferred: idsWith('deferred'),
    blocked: idsWith('blocked'),
    notInspected: notInspectedOf(doc).map((entry) => entry.scope),
    gaps: doc && Array.isArray(doc.gaps) ? doc.gaps.length : 0,
  };
}

// Stable unit id derivation: slug of surface + boundary + class, so the
// same unit keeps its id across runs without a registry.
function unitId(surface, trustBoundary, attackClass) {
  const slug = (value) => String(value || '').toLowerCase()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  return [slug(surface), slug(trustBoundary), slug(attackClass)]
    .filter(Boolean).join('/');
}

function selfTest() {
  const covered = {
    id: 'api-invoices/tenant/a01-2025', surface: 'GET /invoices/:id',
    trust_boundary: 'tenant', attack_class: 'A01:2025', status: 'covered',
    reviewed_paths: ['src/invoices.js'],
    checks: [{ invariant: 'owner-only read', method: 'source trace',
      result: 'finding_raised' }],
  };
  const doc = (coverage) => ({ version: 1, findings: [], coverage });
  const checks = [
    ['accepts a covered unit with evidence',
      validateCoverage({ units: [covered] }).length === 0],
    ['rejects covered without evidence',
      validateCoverage({ units: [{ ...covered, reviewed_paths: [], checks: [] }] })
        .length > 0],
    ['rejects a bare attack class',
      validateCoverage({ units: [{ ...covered, attack_class: 'A01' }] }).length > 0],
    ['deferred without reason is rejected and partial',
      validateCoverage({ units: [{ ...covered, status: 'deferred' }] }).length > 0 &&
      isPartial(doc({ units: [{ ...covered, status: 'deferred', reason: 'later' }] }))],
    ['no ledger is incomplete, not clean',
      isPartial({ version: 1, findings: [] }, { requireLedger: true })],
    ['empty ledger is invalid',
      validateCoverage({ units: [], not_inspected: [] }).length > 0],
  ];
  const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length) {
    console.error('coverage self-test FAILED: ' + failed.join('; '));
    return 1;
  }
  console.log('coverage self-test: ok (' + checks.length + ' checks)');
  return 0;
}

function main(argv) {
  if (argv.length === 3 && argv[2] === '--self-test') return selfTest();
  const command = argv[2];
  let file = null;
  let gate = false;
  for (const arg of argv.slice(3)) {
    if (arg === '--gate' && !gate) gate = true;
    else if (!arg.startsWith('--') && !file) file = arg;
    else {
      console.error('usage: node scripts/coverage.js validate|summary ' +
        '<findings.json> [--gate]');
      return 64;
    }
  }
  if (!['validate', 'summary'].includes(command) || !file) {
    console.error('usage: node scripts/coverage.js validate|summary ' +
      '<findings.json> [--gate]');
    return 64;
  }
  const { loadFindings } = sharedRules();
  const { doc, errors } = loadFindings(file);
  if (errors.length) {
    for (const error of errors.slice(0, 50)) console.error(file + ': ' + error);
    return 64;
  }
  const summary = summarizeCoverage(doc);
  if (command === 'summary') {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log(file + ': coverage ' + (summary.partial ? 'partial' : 'complete') +
      ' (' + summary.counts.covered + '/' + summary.units + ' units covered' +
      (summary.coveragePercent === null ? '' :
        ', ' + summary.coveragePercent + '% of applicable units') +
      '; deferred: ' + (summary.deferred.join(', ') || 'none') +
      '; blocked: ' + (summary.blocked.join(', ') || 'none') +
      '; not_inspected: ' + summary.notInspected.length + ')');
    if (summary.partial) console.log(summary.header);
  }
  if (!summary.partial) return 0;
  return gate ? 1 : 10;
}

module.exports = {
  validateCoverage,
  coverageOf,
  isPartial,
  summarizeCoverage,
  unitId,
  main,
};

// After exports: main() lazily loads findings.js, which requires this
// module — exports must exist before that cycle resolves.
if (require.main === module) process.exitCode = main(process.argv);
