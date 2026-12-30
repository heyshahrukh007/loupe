#!/usr/bin/env node
'use strict';

// Validate a findings.json document against the Loupe findings schema.
// Usage: node scripts/validate-findings.js <findings.json>

const { loadFindings } = require('./findings');

function main(argv) {
  const file = argv[2];
  if (!file || argv.length > 3) {
    console.error('usage: node scripts/validate-findings.js <findings.json>');
    return 2;
  }
  const { doc, errors } = loadFindings(file);
  if (errors.length) {
    for (const error of errors.slice(0, 50)) console.error(file + ': ' + error);
    return 1;
  }
  console.log(file + ': valid (' + doc.findings.length + ' findings)');
  return 0;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { main };
