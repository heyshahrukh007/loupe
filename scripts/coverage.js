#!/usr/bin/env node
'use strict';

// Coverage ledger CLI (ledger logic: scripts/coverage-ledger.js).
//
//   node scripts/coverage.js validate <findings.json> [--gate]
//        [--allow-no-covered] [--root <repo>]
//   node scripts/coverage.js summary  <findings.json> [--gate]
//        [--root <repo>]
// --root verifies covered units' reviewed_paths exist as regular
// files in that tree; a covered claim over nonexistent paths is
// invalid (64), never 100%.
//   node scripts/coverage.js --self-test
//
// Exit codes: 0 complete, 1 partial under --gate, 10 partial /
// incomplete (including no ledger, or zero covered units without
// --allow-no-covered), 64 invalid usage/input.

const fs = require('node:fs');
const path = require('node:path');
// A symlinked --root is refused (64) however it is spelled:
// lstat('link/'), lstat('link//') and lstat('link/.') all
// follow the link and report a directory, so the final
// component is judged after lexical normalization
// (link/sub/.. normalizes to link). A '..' that traverses a
// symlinked component (link/sub/../..) is refused too: the
// directory it lands on is not the one the spelling names.
// Remedy in both cases: pass the real directory.
function symlinkedRoot(root) {
  const text = String(root);
  const segments = text.split(/[\\/]+/);
  let prefix = path.isAbsolute(text) ? path.sep : '';
  for (const segment of segments) {
    if (!segment || segment === '.') continue;
    if (segment === '..') {
      let current = path.isAbsolute(text) ? path.sep : '';
      for (const part of prefix.split(path.sep).filter(Boolean)) {
        current = current === path.sep
          ? path.sep + part : path.join(current || '.', part);
        try {
          if (fs.lstatSync(current).isSymbolicLink()) return true;
        } catch (_) { /* missing: reported by the caller */ }
      }
      prefix = path.dirname(prefix || '.');
      continue;
    }
    prefix = prefix ? path.join(prefix, segment) : segment;
  }
  const normalized = path.normalize(text)
    .replace(/[/\\]+$/, '') || path.sep;
  try {
    return fs.lstatSync(normalized).isSymbolicLink();
  } catch (_) {
    return false;
  }
}

const {
  validateCoverage, isPartial, summarizeCoverage, unitId, coverageOf,
  reviewedPathProblems,
} = require('./coverage-ledger');
const { cliGate } = require('./lib');

function selfTest() {
  const covered = {
    id: 'api-invoices/tenant/a01-2025', surface: 'GET /invoices/:id',
    trust_boundary: 'tenant', attack_class: 'A01:2025', status: 'covered',
    reviewed_paths: ['src/invoices.js'],
    checks: [{ invariant: 'owner-only read', method: 'source trace',
      result: 'no_issue_found' }],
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
  '<findings.json> [--gate] [--allow-no-covered] [--root <repo>] ' +
  '| --self-test';

function main(argv) {
  const gated = cliGate(argv.slice(2),
    { boolFlags: ['--gate', '--allow-no-covered'],
      valueFlags: ['--root'] }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  const args = gated.args;
  if (args.length === 1 && args[0] === '--self-test') return selfTest();
  const command = args[0];
  let file = null;
  let gate = false;
  let allowNoCovered = false;
  let root = null;
  const rest = args.slice(1);
  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === '--gate' && !gate) gate = true;
    else if (arg === '--allow-no-covered' && !allowNoCovered &&
        command === 'validate') allowNoCovered = true;
    else if (arg === '--root' && !root && rest[i + 1]) {
      root = rest[i + 1];
      i += 1;
    } else if (arg.startsWith('--root=') && !root &&
        arg.slice('--root='.length)) {
      root = arg.slice('--root='.length);
    } else if (!arg.startsWith('--') && !file) file = arg;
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
  if (root) {
    if (symlinkedRoot(root)) {
      console.error('--root is a symlink (or traverses one ' +
        'through ..): ' + root + '; refusing to verify ' +
        'reviewed_paths through a link. Pass the real ' +
        'directory as --root and re-run.');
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
  }
  const summary = summarizeCoverage(doc, { allowNoCovered });
  if (command === 'summary') {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log(file + ': coverage ' + (summary.partial ? 'partial' : 'complete') +
      ' (' + summary.counts.covered + '/' + summary.units + ' units covered' +
      (summary.coveragePercent === null ? '' :
        ', ' + summary.coveragePercent + '% of ' +
        summary.denominator + ' applicable units, ' +
        summary.coveredOfTotalPercent + '% of all units, ' +
        summary.decidedAway + ' decided away') +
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
  reviewedPathProblems,
  coverageOf,
  isPartial,
  summarizeCoverage,
  unitId,
  symlinkedRoot,
  main,
};

if (require.main === module) process.exitCode = main(process.argv);
