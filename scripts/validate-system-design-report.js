#!/usr/bin/env node
'use strict';

// Validate a system-design evidence report (JSON) against the repo
// it claims to have inspected.
//   node scripts/validate-system-design-report.js --repo <dir>
//     --report <evidence.json> [--mode existing|proposed|compare]
//     [--depth focused|standard|deep] [--must-inspect <path>]...
//     [--must-not-inspect <path-or-directory>]...
//   node scripts/validate-system-design-report.js --self-test
// Vocabulary in this report format is lowercase (severity:
// critical|high|medium|low|info; confidence: high|medium|low) —
// deliberately distinct from findings.json uppercase severities;
// do not copy values between the two formats.
// Exit codes: 0 valid, 1 validation failed, 64 invalid usage/input
// (missing repo/report, malformed JSON, unknown flags).

const fs = require('node:fs');
const path = require('node:path');
const {
  inside, isPlainObject, unknownKeyErrors: unknownKeyErrorsRaw,
  cliGate,
} = require('./lib');
// Unknown field names are attacker-controlled text and may be
// secret-shaped; report them by count, never echoed (the lib
// helper names each key, so wrap it here until lib redacts).
function unknownKeyErrors(record, allowedInput, label) {
  const raw = unknownKeyErrorsRaw(record, allowedInput, label);
  if (!raw.length) return raw;
  const allowed = allowedInput instanceof Set
    ? allowedInput : new Set(allowedInput);
  return [label + ': ' + raw.length + ' unknown field(s) ' +
    '(names redacted; allowed: ' + [...allowed].join(', ') + ')'];
}

// Pre-screen argv before cliGate: an unknown flag (or a value
// flag followed by another flag) is usage-only, so a
// secret-shaped flag name is never echoed by any parser layer.
function hasUnknownFlag(args, valueFlags, boolFlags = []) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    const name = eq === -1 ? arg : arg.slice(0, eq);
    if (name === '--help' || name === '--self-test') continue;
    if (valueFlags.includes(name)) {
      if (eq === -1) {
        const next = args[i + 1];
        if (next === undefined || next.startsWith('--')) return true;
        i += 1;
      }
    } else if (!boolFlags.includes(name)) return true;
  }
  return false;
}


const MAX_REPORT_BYTES = 16 * 1024 * 1024;
const MAX_SOURCE_BYTES = 16 * 1024 * 1024;

class Invalid extends Error {}

const MODES = new Set(['existing', 'proposed', 'compare']);
const DEPTHS = new Set(['focused', 'standard', 'deep']);
const CLASSIFICATIONS = new Set(['verified', 'inferred', 'assumed', 'unknown']);
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const CONFIDENCES = new Set(['high', 'medium', 'low']);

function normalizeConstraint(repoPath) {
  if (typeof repoPath !== 'string' || !repoPath.trim() || repoPath.includes('\0')) {
    throw new Error('scope path must be a non-empty repository-relative path');
  }
  const normalized = repoPath.replace(/\\/g, '/');
  if (path.posix.isAbsolute(normalized) || /^[A-Za-z]:\//.test(normalized)) {
    throw new Error('scope path must be repository-relative: ' + repoPath);
  }
  const clean = path.posix.normalize(normalized);
  if (clean === '..' || clean.startsWith('../') || clean === '.') {
    throw new Error('scope path escapes the repository: ' + repoPath);
  }
  return clean.replace(/\/$/, '');
}

function countPhysicalLines(contents) {
  if (contents.length === 0) return 0;
  const lines = contents.split(/\r\n|\r|\n/);
  if (/(?:\r\n|\r|\n)$/.test(contents)) lines.pop();
  return lines.length;
}

function resolveRepoFile(repoRoot, repoPath) {
  const clean = normalizeConstraint(repoPath);
  const absolute = path.resolve(repoRoot, ...clean.split('/'));
  if (!inside(repoRoot, absolute)) throw new Error('source path escapes the repository: ' + repoPath);
  const real = fs.realpathSync(absolute);
  if (!inside(repoRoot, real)) throw new Error('source path resolves outside the repository: ' + repoPath);
  const stat = fs.statSync(real);
  if (!stat.isFile()) throw new Error('source path is not a regular file: ' + repoPath);
  return { normalized: clean, absolute: real,
    canonical: path.relative(repoRoot, real).split(path.sep).join('/') };
}

function validateReport(report, options = {}) {
  const errors = [];
  if (!report || typeof report !== 'object' || Array.isArray(report)) {
    return ['report must be a JSON object'];
  }

  errors.push(...unknownKeyErrors(report,
    ['schemaVersion', 'mode', 'depth', 'scope', 'inspectedFiles',
      'uninspectedFiles', 'findings', 'unknowns', 'diagrams'],
    'report'));
  let repoRoot;
  try {
    repoRoot = fs.realpathSync(
      path.resolve(options.repoRoot || process.cwd()));
  } catch (_) {
    throw new Invalid('--repo does not exist: ' +
      (options.repoRoot || process.cwd()));
  }
  if (!MODES.has(report.mode)) errors.push('mode must be existing, proposed, or compare');
  if (!DEPTHS.has(report.depth)) errors.push('depth must be focused, standard, or deep');
  if (typeof report.scope !== 'string' || !report.scope.trim()) errors.push('scope must be a non-empty string');
  if (report.schemaVersion !== 1) errors.push('schemaVersion must be 1');

  if (options.mode && report.mode !== options.mode) errors.push('report mode does not match expected mode ' + options.mode);
  if (options.depth && report.depth !== options.depth) errors.push('report depth does not match expected depth ' + options.depth);

  for (const field of ['inspectedFiles', 'uninspectedFiles', 'findings', 'unknowns', 'diagrams']) {
    if (!Array.isArray(report[field])) errors.push(field + ' must be an array');
  }
  if (errors.some((error) => /must be an array/.test(error))) return errors;

  const inspected = new Set();
  const inspectedCanonical = new Set();
  const uninspected = new Set();

  function checkFileList(values, label, destination) {
    for (const value of values) {
      try {
        const resolved = resolveRepoFile(repoRoot, value);
        if (destination.has(resolved.normalized)) errors.push(label + ' contains duplicate path: ' + resolved.normalized);
        destination.add(resolved.normalized);
        if (destination === inspected) inspectedCanonical.add(resolved.canonical);
      } catch (error) {
        errors.push(label + ': ' + error.message);
      }
    }
  }

  checkFileList(report.inspectedFiles, 'inspectedFiles', inspected);
  checkFileList(report.uninspectedFiles, 'uninspectedFiles', uninspected);
  for (const file of inspected) {
    if (uninspected.has(file)) errors.push('path is both inspected and uninspected: ' + file);
  }

  for (const required of options.mustInspect || []) {
    try {
      const resolved = resolveRepoFile(repoRoot, required);
      if (!inspected.has(resolved.normalized)) {
        errors.push('required path was not inspected: ' + resolved.normalized);
      }
    } catch (error) {
      errors.push('must-inspect: ' + error.message);
    }
  }

  for (const forbiddenPath of options.mustNotInspect || []) {
    try {
      const forbidden = normalizeConstraint(forbiddenPath);
      const forbiddenAbsolute = path.resolve(repoRoot, ...forbidden.split('/'));
      if (!inside(repoRoot, forbiddenAbsolute)) throw new Error('scope path escapes the repository: ' + forbiddenPath);
      let forbiddenCanonical = forbidden;
      try {
        forbiddenCanonical = path.relative(repoRoot, fs.realpathSync(forbiddenAbsolute)).split(path.sep).join('/');
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
      const match = [...inspected].find((file) => file === forbidden || file.startsWith(forbidden + '/')) ||
        [...inspectedCanonical].find((file) =>
          file === forbiddenCanonical || file.startsWith(forbiddenCanonical + '/'));
      if (match) errors.push('out-of-scope path was inspected: ' + match + ' (blocked by ' + forbidden + ')');
    } catch (error) {
      errors.push('must-not-inspect: ' + error.message);
    }
  }

  report.findings.forEach((finding, index) => {
    const label = 'findings[' + index + ']';
    if (!finding || typeof finding !== 'object' || Array.isArray(finding)) {
      errors.push(label + ' must be an object');
      return;
    }
    errors.push(...unknownKeyErrors(finding,
      ['id', 'category', 'title', 'observation', 'impact',
        'qualityAttribute', 'recommendation', 'tradeoffs',
        'validation', 'status', 'severity', 'confidence',
        'classification', 'sources', 'supportingObservations',
        'assumption', 'unknownReason'], label));
    for (const field of ['id', 'category', 'title', 'observation', 'impact', 'qualityAttribute', 'recommendation', 'tradeoffs', 'validation', 'status']) {
      if (typeof finding[field] !== 'string' || !finding[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (!SEVERITIES.has(finding.severity)) errors.push(label + '.severity is invalid');
    if (!CONFIDENCES.has(finding.confidence)) errors.push(label + '.confidence is invalid');
    if (!CLASSIFICATIONS.has(finding.classification)) errors.push(label + '.classification is invalid');
    if (!Array.isArray(finding.sources) || finding.sources.length === 0) {
      errors.push(label + '.sources must contain at least one evidence reference');
      return;
    }

    if (finding.classification === 'inferred' &&
        (!Array.isArray(finding.supportingObservations) || finding.supportingObservations.length === 0)) {
      errors.push(label + ' inferred finding needs supportingObservations');
    }
    if (finding.classification === 'assumed' &&
        (typeof finding.assumption !== 'string' || !finding.assumption.trim())) {
      errors.push(label + ' assumed finding needs a disclosed assumption');
    }
    if (finding.classification === 'unknown' &&
        (typeof finding.unknownReason !== 'string' || !finding.unknownReason.trim())) {
      errors.push(label + ' unknown finding needs unknownReason');
    }

    finding.sources.forEach((source, sourceIndex) => {
      const sourceLabel = label + '.sources[' + sourceIndex + ']';
      if (isPlainObject(source)) {
        errors.push(...unknownKeyErrors(source,
          ['path', 'line', 'heading', 'page', 'node'], sourceLabel));
      }
      if (!source || typeof source !== 'object' || typeof source.path !== 'string') {
        errors.push(sourceLabel + ' needs a repository-relative path');
        return;
      }
      try {
        const resolved = resolveRepoFile(repoRoot, source.path);
        if (finding.classification === 'verified' &&
            !inspected.has(resolved.normalized) && !inspectedCanonical.has(resolved.canonical)) {
          errors.push(sourceLabel + ' is verified but its file is not in inspectedFiles: ' + resolved.normalized);
        }
        if (source.line !== undefined) {
          const line = Number(source.line);
          if (!Number.isInteger(line) || line < 1) {
            errors.push(sourceLabel + '.line must be a positive integer');
          } else {
            if (fs.statSync(resolved.absolute).size >
                MAX_SOURCE_BYTES) {
              errors.push(sourceLabel + ' source exceeds size cap: ' +
                resolved.normalized);
              return;
            }
            const lineCount = countPhysicalLines(fs.readFileSync(resolved.absolute, 'utf8'));
            if (line > lineCount) errors.push(sourceLabel + '.line exceeds file length: ' + resolved.normalized + ':' + line);
          }
        } else if (!source.heading && source.page === undefined && !source.node) {
          errors.push(sourceLabel + ' needs line, heading, page, or node evidence location');
        }
      } catch (error) {
        errors.push(sourceLabel + ': ' + error.message);
      }
    });
  });

  report.unknowns.forEach((unknown, index) => {
    if (isPlainObject(unknown)) {
      errors.push(...unknownKeyErrors(unknown,
        ['topic', 'reason', 'impact', 'nextStep'],
        'unknowns[' + index + ']'));
    }
    if (!unknown || typeof unknown !== 'object' ||
        typeof unknown.reason !== 'string' || !unknown.reason.trim()) {
      errors.push('unknowns[' + index + '] must include a reason');
    }
  });

  report.diagrams.forEach((diagram, index) => {
    if (isPlainObject(diagram)) {
      errors.push(...unknownKeyErrors(diagram,
        ['type', 'mermaid', 'title'], 'diagrams[' + index + ']'));
    }
    if (!diagram || typeof diagram !== 'object' ||
        typeof diagram.type !== 'string' || typeof diagram.mermaid !== 'string' ||
        !diagram.mermaid.trim()) {
      errors.push('diagrams[' + index + '] must include type and Mermaid source');
    }
  });

  return errors;
}

const USAGE = 'Usage: node scripts/validate-system-design-report.js ' +
  '--repo <repository> --report <evidence.json> ' +
  '[--mode existing|proposed|compare] ' +
  '[--depth focused|standard|deep] [--must-inspect <path>] ' +
  '[--must-not-inspect <path-or-directory>]';

function parseArgs(argv) {
  // argv is process.argv-shaped (node, script, ...flags) for
  // compatibility; flags go through the shared CLI convention.
  if (hasUnknownFlag(argv.slice(2),
      ['--repo', '--report', '--mode', '--depth',
        '--must-inspect', '--must-not-inspect'])) {
    const options = { mustInspect: [], mustNotInspect: [] };
    options.exitCode = 64;
    console.error(USAGE);
    return options;
  }
  const gated = cliGate(argv.slice(2), {
    valueFlags: ['--repo', '--report', '--mode', '--depth',
      '--must-inspect', '--must-not-inspect'],
    repeatable: ['--must-inspect', '--must-not-inspect'],
  }, USAGE);
  if (gated.exitCode !== undefined) {
    const options = { mustInspect: [], mustNotInspect: [] };
    options.exitCode = gated.exitCode;
    return options;
  }
  const options = { mustInspect: [], mustNotInspect: [] };
  const args = gated.args;
  for (let index = 0; index < args.length; index += 1) {
    const name = args[index];
    const value = args[index + 1];
    if (name === '--repo') { options.repoRoot = value; index += 1; }
    else if (name === '--report') { options.reportPath = value; index += 1; }
    else if (name === '--mode') { options.mode = value; index += 1; }
    else if (name === '--depth') { options.depth = value; index += 1; }
    else if (name === '--must-inspect') { options.mustInspect.push(value); index += 1; }
    else if (name === '--must-not-inspect') { options.mustNotInspect.push(value); index += 1; }
    else throw new Invalid('unknown argument (redacted)');
  }
  return options;
}

function selfTest() {
  const checks = [
    ['rejects an invalid report',
      validateReport({ mode: 'bogus', depth: 'standard' }).length > 0],
    ['rejects an escaping scope path', (() => {
      try { normalizeConstraint('../outside'); return false; } catch (_) { return true; }
    })()],
  ];
  const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length) {
    console.error('validate-system-design-report self-test FAILED: ' + failed.join('; '));
    return 1;
  }
  console.log('validate-system-design-report self-test: ok (' + checks.length + ' checks)');
  return 0;
}

function main(argv = process.argv) {
  if (argv.length === 3 && argv[2] === '--self-test') return selfTest();
  let options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    console.error('validate-system-design-report: ' + error.message);
    return 64;
  }
  if (options.exitCode !== undefined) return options.exitCode;
  if (!options.repoRoot || !options.reportPath) {
    console.error('Both --repo and --report are required. ' +
      'Use --help for usage.');
    return 64;
  }
  const reportPath = path.resolve(options.reportPath);
  let report;
  try {
    const stat = fs.lstatSync(reportPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Invalid('--report must be a regular file: ' + reportPath);
    }
    if (stat.size > MAX_REPORT_BYTES) {
      throw new Invalid('--report exceeds size cap: ' + reportPath);
    }
    report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  } catch (error) {
    console.error('validate-system-design-report: invalid: ' +
      (error instanceof Invalid ? error.message
        : 'cannot read/parse --report: ' + reportPath));
    return 64;
  }
  let errors;
  try {
    errors = validateReport(report, options);
  } catch (error) {
    if (error instanceof Invalid) {
      console.error('validate-system-design-report: invalid: ' +
        error.message);
      return 64;
    }
    throw error;
  }
  if (errors.length) {
    console.error('System Design report validation failed:');
    for (const error of errors) console.error('- ' + error);
    return 1;
  }

  console.log('System Design report validation passed.');
  console.log('- Mode: ' + report.mode);
  console.log('- Depth: ' + report.depth);
  console.log('- Inspected files: ' + report.inspectedFiles.length);
  console.log('- Findings: ' + report.findings.length);
  console.log('- Unknowns: ' + report.unknowns.length);
  return 0;
}

if (require.main === module) {
  try {
    process.exitCode = main();
  } catch (error) {
    console.error(error.message || error);
    process.exitCode = 64;
  }
}

module.exports = { main, parseArgs, normalizeConstraint, countPhysicalLines, resolveRepoFile, validateReport, Invalid };
