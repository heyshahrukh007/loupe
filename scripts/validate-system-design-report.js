#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const MODES = new Set(['existing', 'proposed', 'compare']);
const DEPTHS = new Set(['focused', 'standard', 'deep']);
const CLASSIFICATIONS = new Set(['verified', 'inferred', 'assumed', 'unknown']);
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const CONFIDENCES = new Set(['high', 'medium', 'low']);

function inside(parent, child) {
  const relative = path.relative(parent, child);
  return relative === '' || (!relative.startsWith('..' + path.sep) && relative !== '..' && !path.isAbsolute(relative));
}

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

  const repoRoot = fs.realpathSync(path.resolve(options.repoRoot || process.cwd()));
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
    if (!unknown || typeof unknown !== 'object' ||
        typeof unknown.reason !== 'string' || !unknown.reason.trim()) {
      errors.push('unknowns[' + index + '] must include a reason');
    }
  });

  report.diagrams.forEach((diagram, index) => {
    if (!diagram || typeof diagram !== 'object' ||
        typeof diagram.type !== 'string' || typeof diagram.mermaid !== 'string' ||
        !diagram.mermaid.trim()) {
      errors.push('diagrams[' + index + '] must include type and Mermaid source');
    }
  });

  return errors;
}

function parseArgs(argv) {
  const options = { mustInspect: [], mustNotInspect: [] };
  for (let index = 2; index < argv.length; index += 1) {
    const name = argv[index];
    const value = argv[index + 1];
    if (name === '--repo' && value) { options.repoRoot = value; index += 1; }
    else if (name === '--report' && value) { options.reportPath = value; index += 1; }
    else if (name === '--mode' && value) { options.mode = value; index += 1; }
    else if (name === '--depth' && value) { options.depth = value; index += 1; }
    else if (name === '--must-inspect' && value) { options.mustInspect.push(value); index += 1; }
    else if (name === '--must-not-inspect' && value) { options.mustNotInspect.push(value); index += 1; }
    else if (name === '--help' || name === '-h') options.help = true;
    else throw new Error('Unknown or incomplete argument: ' + name);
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
  const options = parseArgs(argv);
  if (options.help) {
    console.log('Usage: node scripts/validate-system-design-report.js --repo <repository> --report <evidence.json> [--mode existing|proposed|compare] [--depth focused|standard|deep] [--must-inspect <path>] [--must-not-inspect <path-or-directory>]');
    return 0;
  }
  if (!options.repoRoot || !options.reportPath) {
    throw new Error('Both --repo and --report are required. Use --help for usage.');
  }

  const reportPath = path.resolve(options.reportPath);
  const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  const errors = validateReport(report, options);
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
    process.exitCode = 1;
  }
}

module.exports = { main, parseArgs, normalizeConstraint, countPhysicalLines, resolveRepoFile, validateReport };
