#!/usr/bin/env node
'use strict';

// Validate a findings.json document against the Loupe findings schema.
// Usage: node scripts/validate-findings.js <findings.json>
//        [--root <repo>]
//        node scripts/validate-findings.js --self-test
// --root verifies covered units' reviewed_paths exist in that
// tree (ghost paths are invalid, 64). Without it a covered
// ledger is valid but incomplete/unverified, never "valid and
// complete" over fabricated paths (PR #19 r2).
//
// Exit codes (shared Loupe checker contract): 0 valid and complete,
// 10 valid but incomplete (the document records coverage gaps, a
// not_inspected list, or unfinished/unverified coverage-ledger
// units — missing inspection is not a clean result), 64 invalid
// usage/input.
// The validator checks shape, not coverage: an empty findings array is
// a valid document, so --self-test proves the validator can still
// reject a bad one (a checker that inspects zero items must fail).

const fs = require('node:fs');
const { loadFindings, validateFindings, gapsOf, isIncomplete } = require('./findings');
const { reviewedPathProblems } = require('./coverage-ledger');
const { cliGate, symlinkedRoot } = require('./lib');

function selfTest() {
  const valid = {
    version: 1,
    findings: [{
      id: 'F-1', severity: 'HIGH', confidence: 'CONFIRMED', verdict: 'confirmed',
      category: 'authz', title: 'Record readable by any user id',
      file: 'src/records.js', lineStart: 1, invariants: ['INV-1'],
      evidenceLevel: 'source', attackPath: 'GET /records/:id',
      standards: { cwe: 'CWE-862', owaspTop10: 'A01:2025', apiTop10: 'API1:2023' },
      impact: 'Cross-tenant disclosure', fix: 'Check ownership server-side',
    poc: { artifact: '.loupe/poc/f-1.js', bounded: true,
      usesLiveCredentials: false, usesRealData: false,
      marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
    trace: { source: 'GET /invoices/:id id parameter',
      sink: 'invoice query without owner scope',
      precondition: 'attacker holds any valid account' },
    }],
  };
  const checks = [
    ['accepts a valid document', validateFindings(valid).length === 0],
    ['rejects an invalid document',
      validateFindings({ version: 1, findings: [{ id: 'x' }] }).length > 0],
    ['rejects a bad invariant citation',
      validateFindings({ ...valid, findings: [{ ...valid.findings[0], invariants: ['INV-x'] }] }).length > 0],
    ['gaps make a document incomplete, not invalid',
      validateFindings({ ...valid, gaps: [{ scope: 'api', reason: 'not inspected' }] }).length === 0 &&
      gapsOf({ gaps: [{ scope: 'api', reason: 'not inspected' }] }).length === 1],
    ['rejects a bare (unpinned) OWASP tag',
      validateFindings({ ...valid, findings: [{ ...valid.findings[0],
        standards: { cwe: 'CWE-862', owaspTop10: 'A01' } }] }).length > 0],
    ['accepts a design finding in the same envelope',
      validateFindings({ version: 1, findings: [{
        kind: 'design', id: 'D-1', ruleId: 'dual-write',
        axis: 'data-consistency', severity: 'major',
        confidence: 'CONFIRMED', verdict: 'confirmed',
        evidenceKind: { state: 'implemented', source: 'code', strength: 'observed' },
        title: 'Dual write', flow: 'checkout', component: 'orders',
        invariant: 'one authoritative store', consequence: 'divergence',
        smallestFix: 'derive the copy', reversibility: 'hard-to-reverse',
        blastRadius: 'system', status: 'open',
      }] }).length === 0],
    ['rejects an accepted trade-off with no ADR link',
      validateFindings({ version: 1, findings: [{
        kind: 'design', id: 'D-1', ruleId: 'dual-write',
        axis: 'data-consistency', severity: 'major',
        confidence: 'CONFIRMED', verdict: 'tradeoff-accepted',
        evidenceKind: { state: 'implemented', source: 'code', strength: 'observed' },
        title: 'Dual write', flow: 'checkout', component: 'orders',
        invariant: 'one authoritative store', consequence: 'divergence',
        smallestFix: 'derive the copy', reversibility: 'hard-to-reverse',
        blastRadius: 'system', status: 'accepted-tradeoff',
        revisitWhen: 'later', expiresAt: new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10),
      }] }).length > 0],
    ['deferred coverage unit makes a document incomplete, not invalid',
      validateFindings({ ...valid, coverage: { units: [{
        id: 'api/tenant/a01-2025', surface: 'GET /records/:id',
        trust_boundary: 'tenant', attack_class: 'A01:2025',
        status: 'deferred', reason: 'next run',
      }] } }).length === 0 &&
      isIncomplete({ coverage: { units: [{ status: 'deferred' }] } })],
  ];
  const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length) {
    console.error('validate-findings self-test FAILED: ' + failed.join('; '));
    return 1;
  }
  console.log('validate-findings self-test: ok (' + checks.length + ' checks)');
  return 0;
}

const USAGE = 'usage: node scripts/validate-findings.js ' +
  '<findings.json> [--root <repo>] | --self-test';

function main(argv) {
  const gated = cliGate(argv.slice(2),
    { valueFlags: ['--root'] }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  const args = gated.args;
  if (args.length === 1 && args[0] === '--self-test') return selfTest();
  let file = null;
  let root = null;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--root' && root === null) root = args[++i];
    else if (arg.startsWith('--root=') && root === null &&
        arg.slice('--root='.length)) {
      root = arg.slice('--root='.length);
    } else if (!arg.startsWith('--') && file === null) file = arg;
    else {
      console.error(USAGE);
      return 64;
    }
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
  const gaps = gapsOf(doc);
  const incomplete = isIncomplete(doc, undefined, { pathsVerified });
  console.log(file + ': valid (' + doc.findings.length + ' findings' +
    (gaps.length ? ', ' + gaps.length + ' coverage gap(s)' : '') +
    (incomplete
      ? ' — incomplete (partial/unverified coverage)' : '') + ')');
  return incomplete ? 10 : 0;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { main };
