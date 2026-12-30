#!/usr/bin/env node
'use strict';

// Export findings.json as SARIF 2.1.0 for GitHub code scanning / CI gates.
// Usage: node scripts/findings-to-sarif.js <findings.json> [--out <file.sarif>]
// Refuted and unclear findings are excluded: refuted was rejected by the
// second check, unclear is chat/report-only until evidence is complete.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { loadFindings, fingerprint, verdictOf } = require('./findings');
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

function diskRel(root, file) {
  const canonical = String(file || '').replace(/\\/g, '/');
  if (!root || process.platform !== 'win32') return canonical;
  try {
    const real = fs.realpathSync.native(path.resolve(root, canonical));
    const relative = path.relative(root, real).split(path.sep).join('/');
    if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) return canonical;
    return relative;
  } catch (_) {
    return canonical;
  }
}

function toSarif(doc, version, root) {
  const seen = new Set();
  const included = [];
  for (const finding of doc.findings) {
    if (['refuted', 'unclear'].includes(verdictOf(finding))) continue;
    const stored = { ...finding, file: diskRel(root, finding.file) };
    const key = process.platform === 'win32'
      ? fingerprint({ ...stored, file: stored.file.toLowerCase() })
      : fingerprint(stored);
    if (seen.has(key)) continue;
    seen.add(key);
    included.push(stored);
  }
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
          attackPath: finding.attackPath,
          fix: finding.fix,
        },
      })),
    }],
  };
}

function main(argv) {
  let file = null;
  let out = null;
  let force = false;
  let allowUnignored = false;
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--out') {
      if (out !== null) { console.error('duplicate --out'); return 2; }
      out = argv[++i];
      if (!out || out.startsWith('--')) {
        console.error('--out needs a value');
        return 2;
      }
    }
    else if (arg.startsWith('--out=')) {
      if (out !== null) { console.error('duplicate --out'); return 2; }
      out = arg.slice('--out='.length);
    } else if (arg === '--force') force = true;
    else if (arg === '--allow-unignored') allowUnignored = true;
    else if (arg.startsWith('--') || file) {
      console.error('usage: node scripts/findings-to-sarif.js <findings.json> [--out <file.sarif>]');
      return 2;
    } else file = arg;
  }
  if (!file || out === undefined || out === '') {
    console.error('usage: node scripts/findings-to-sarif.js <findings.json> [--out <file.sarif>]');
    return 2;
  }
  const { doc, errors } = loadFindings(file);
  if (errors.length) {
    for (const error of errors.slice(0, 50)) console.error(file + ': ' + error);
    return 1;
  }
  let version;
  try { version = require('../package.json').version; } catch (_) { version = undefined; }
  const sarif = JSON.stringify(toSarif(doc, version, process.cwd()), null, 2) + '\n';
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
    return 1;
  }
  return 0;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { toSarif, ruleId, main };
