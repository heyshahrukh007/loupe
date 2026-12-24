#!/usr/bin/env node
'use strict';

// Coverage ledger CLI (ledger logic: scripts/coverage-ledger.js).
//
//   node scripts/coverage.js validate <findings.json> [--gate]
//        [--allow-no-covered]
//   node scripts/coverage.js summary  <findings.json> [--gate]
//   node scripts/coverage.js --self-test
//
// Exit codes: 0 complete, 1 partial under --gate, 10 partial /
// incomplete (including no ledger, or zero covered units without
// --allow-no-covered), 64 invalid usage/input.

const {
  validateCoverage, isPartial, summarizeCoverage, unitId, coverageOf,
} = require('./coverage-ledger');
const { cliGate } = require('./lib');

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
    ['all-decided-away ledger is partial, not complete',
      isPartial(doc({ units: [{ ...covered, status: 'not_applicable',
        reason: 'no surface' }] })) &&
      !isPartial(doc({ units: [{ ...covered, status: 'not_applicable',
        reason: 'no surface' }] }), { allowNoCovered: true })],
    ['unknown unit field is invalid',
      validateCoverage({ units: [{ ...covered, notez: 'x' }] }).length > 0],
  ];
  const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length) {
    console.error('coverage self-test FAILED: ' + failed.join('; '));
    return 1;
  }
  console.log('coverage self-test: ok (' + checks.length + ' checks)');
  return 0;
}

const USAGE = 'usage: node scripts/coverage.js validate|summary ' +
  '<findings.json> [--gate] [--allow-no-covered] | --self-test';

function main(argv) {
  const gated = cliGate(argv.slice(2),
    { boolFlags: ['--gate', '--allow-no-covered'] }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  const args = gated.args;
  if (args.length === 1 && args[0] === '--self-test') return selfTest();
  const command = args[0];
  let file = null;
  let gate = false;
  let allowNoCovered = false;
  for (const arg of args.slice(1)) {
    if (arg === '--gate' && !gate) gate = true;
    else if (arg === '--allow-no-covered' && !allowNoCovered &&
        command === 'validate') allowNoCovered = true;
    else if (!arg.startsWith('--') && !file) file = arg;
    else {
      console.error(USAGE);
      return 64;
    }
  }
  if (!['validate', 'summary'].includes(command) || !file) {
    console.error(USAGE);
    return 64;
  }
  const { loadFindings } = require('./findings');
  const { doc, errors } = loadFindings(file);
  if (errors.length) {
    for (const error of errors.slice(0, 50)) console.error(file + ': ' + error);
    return 64;
  }
  const summary = summarizeCoverage(doc, { allowNoCovered });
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

if (require.main === module) process.exitCode = main(process.argv);
