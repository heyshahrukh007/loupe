#!/usr/bin/env node
'use strict';

// Validate a findings.json document against the Loupe findings schema.
// Usage: node scripts/validate-findings.js <findings.json>
//        node scripts/validate-findings.js --self-test
//
// Exit codes (shared Loupe checker contract): 0 valid and complete,
// 10 valid but incomplete (the document records coverage gaps —
// missing inspection is not a clean result), 64 invalid usage/input.
// The validator checks shape, not coverage: an empty findings array is
// a valid document, so --self-test proves the validator can still
// reject a bad one (a checker that inspects zero items must fail).

const { loadFindings, validateFindings, gapsOf } = require('./findings');

function selfTest() {
  const valid = {
    version: 1,
    findings: [{
      id: 'F-1', severity: 'HIGH', confidence: 'CONFIRMED', verdict: 'confirmed',
      category: 'authz', title: 'Record readable by any user id',
      file: 'src/records.js', lineStart: 1, invariants: ['INV-1'],
      evidenceLevel: 'source', attackPath: 'GET /records/:id',
      impact: 'Cross-tenant disclosure', fix: 'Check ownership server-side',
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
  ];
  const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length) {
    console.error('validate-findings self-test FAILED: ' + failed.join('; '));
    return 1;
  }
  console.log('validate-findings self-test: ok (' + checks.length + ' checks)');
  return 0;
}

function main(argv) {
  if (argv.length === 3 && argv[2] === '--self-test') return selfTest();
  const file = argv[2];
  if (!file || argv.length > 3) {
    console.error('usage: node scripts/validate-findings.js <findings.json>');
    return 64;
  }
  const { doc, errors } = loadFindings(file);
  if (errors.length) {
    for (const error of errors.slice(0, 50)) console.error(file + ': ' + error);
    return 64;
  }
  const gaps = gapsOf(doc);
  console.log(file + ': valid (' + doc.findings.length + ' findings' +
    (gaps.length ? ', ' + gaps.length + ' coverage gap(s) — incomplete' : '') + ')');
  return gaps.length ? 10 : 0;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { main };
