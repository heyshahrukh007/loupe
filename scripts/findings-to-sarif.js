#!/usr/bin/env node
'use strict';

// Export findings.json as SARIF 2.1.0 for GitHub code scanning / CI gates.
// Usage: node scripts/findings-to-sarif.js <findings.json> [--out <file.sarif>]
// Exit codes: 0 exported, 10 exported but document records coverage
// gaps (incomplete), 64 invalid usage/input or refused output.
// Refuted and unclear findings are excluded: refuted was rejected by the
// second check, unclear is chat/report-only until evidence is complete.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { loadFindings, fingerprint, verdictOf, gapsOf } = require('./findings');
const { writeFileAtomic } = require('./atomic-file');
const { execFileSync } = require('node:child_process');

// level + GitHub security-severity per Loupe severity. Rules are per
// category+severity because GitHub reads security-severity from the rule.
const SEVERITY = {
  CRITICAL: { level: 'error', score: '9.5' },
  HIGH: { level: 'error', score: '8.0' },
  MEDIUM: { level: 'warning', score: '5.5' },
  LOW: { level: 'note', score: '3.0' },
  INFO: { level: 'note', score: '1.0' },
};

function ruleId(category, severity) {
  const slug = String(category).toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-|-$/g, '') || 'finding';
  const hash = crypto.createHash('sha256').update(String(category)).digest('hex').slice(0, 6);
  return 'loupe/' + slug + '-' + hash + '/' + severity.toLowerCase();
}

function toSarif(doc, version) {
  const included = doc.findings.filter(
    (finding) => !['refuted', 'unclear'].includes(verdictOf(finding)));
  const rules = new Map();
  for (const finding of included) {
    const id = ruleId(finding.category, finding.severity);
    if (!rules.has(id)) {
      rules.set(id, {
        id,
        name: finding.category + ' (' + finding.severity + ')',
        shortDescription: { text: 'Loupe ' + finding.severity + ' finding: ' + finding.category },
        helpUri: 'https://github.com/heyshahrukh007/loupe/blob/main/docs/findings-baseline-sarif.md',
        defaultConfiguration: { level: SEVERITY[finding.severity].level },
        properties: {
          tags: ['security', 'loupe'],
          'security-severity': SEVERITY[finding.severity].score,
        },
      });
    }
  }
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
      ...(gapsOf(doc).length
        ? { properties: { loupeCoverageGaps: gapsOf(doc) } } : {}),
      results: included.map((finding) => ({
        ruleId: ruleId(finding.category, finding.severity),
        level: SEVERITY[finding.severity].level,
        message: { text: finding.title + ' — ' + finding.impact },
        locations: [{
          physicalLocation: {
            artifactLocation: {
              uri: finding.file.split('/').map(encodeURIComponent).join('/'),
            },
            region: {
              startLine: finding.lineStart,
              ...(finding.lineEnd ? { endLine: finding.lineEnd } : {}),
            },
          },
        }],
        partialFingerprints: { loupeFindingId: fingerprint(finding) },
        properties: {
          severity: finding.severity,
          confidence: finding.confidence,
          verdict: verdictOf(finding),
          ...(finding.condition ? { condition: finding.condition } : {}),
          ...(finding.invariants ? { invariants: finding.invariants } : {}),
          ...(finding.evidenceLevel ? { evidenceLevel: finding.evidenceLevel } : {}),
          ...(finding.entryPoint ? { entryPoint: finding.entryPoint } : {}),
          attackPath: finding.attackPath,
          fix: finding.fix,
        },
      })),
    }],
  };
}

function selfTest() {
  const sarif = toSarif({ version: 1, findings: [{
    id: 'F-1', severity: 'LOW', confidence: 'LIKELY', verdict: 'refuted',
    verdictReason: 'not reachable', category: 'authz', title: 'x',
    file: 'src/a.js', lineStart: 1, attackPath: 'a', impact: 'i', fix: 'f',
  }] }, '0.0.0');
  if (sarif.runs[0].results.length !== 0) {
    console.error('findings-to-sarif self-test FAILED: refuted finding exported');
    return 1;
  }
  console.log('findings-to-sarif self-test: ok (1 check)');
  return 0;
}

function main(argv) {
  if (argv.length === 3 && argv[2] === '--self-test') return selfTest();
  let file = null;
  let out = null;
  let force = false;
  let allowUnignored = false;
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--out') {
      if (out !== null) { console.error('duplicate --out'); return 64; }
      out = argv[++i];
      if (!out || out.startsWith('--')) {
        console.error('--out needs a value');
        return 64;
      }
    }
    else if (arg.startsWith('--out=')) {
      if (out !== null) { console.error('duplicate --out'); return 64; }
      out = arg.slice('--out='.length);
    } else if (arg === '--force') force = true;
    else if (arg === '--allow-unignored') allowUnignored = true;
    else if (arg.startsWith('--') || file) {
      console.error('usage: node scripts/findings-to-sarif.js <findings.json> [--out <file.sarif>]');
      return 64;
    } else file = arg;
  }
  if (!file || out === undefined || out === '') {
    console.error('usage: node scripts/findings-to-sarif.js <findings.json> [--out <file.sarif>]');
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
      // Refuse writing through a symlinked directory component.
      let current = path.parse(path.resolve(out)).root;
      for (const part of path.resolve(out).split(path.sep).slice(1, -1)) {
        current = path.join(current, part);
        try {
          if (fs.lstatSync(current).isSymbolicLink()) {
            throw new Error('refusing to write through symlinked directory: ' + current);
          }
        } catch (error) {
          if (error.code !== 'ENOENT') throw error;
        }
      }
      if (!force && fs.existsSync(out)) {
        throw new Error(out + ' already exists (pass --force to overwrite)');
      }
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
            execFileSync('git', ['-C', ancestor, 'check-ignore', '-q', path.resolve(out)],
              { stdio: 'ignore' });
          } catch (error) {
            throw new Error(out + ' is inside a git repo and not gitignored; ' +
              'SARIF contains attack paths — write under .loupe/ or pass --allow-unignored');
          }
        }
      }
      writeFileAtomic(out, sarif);
    }
    else process.stdout.write(sarif);
  } catch (error) {
    console.error(error.message);
    return 64;
  }
  // Export succeeded; recorded coverage gaps still mean incomplete.
  return gapsOf(doc).length ? 10 : 0;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { toSarif, ruleId, main };
