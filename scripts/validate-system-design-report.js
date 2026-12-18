#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const MODES = new Set(['existing', 'proposed', 'greenfield', 'compare']);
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

function validateGreenfieldDesign(design, context, errors) {
  if (!design || typeof design !== 'object' || Array.isArray(design)) {
    errors.push('greenfield report must include a design object');
    return;
  }

  const readinessValues = new Set(['ready', 'ready-with-open-decisions', 'not-ready']);
  if (!readinessValues.has(design.readiness)) {
    errors.push('design.readiness must be ready, ready-with-open-decisions, or not-ready');
  }
  if (typeof design.readinessRationale !== 'string' || !design.readinessRationale.trim()) {
    errors.push('design.readinessRationale is required');
  }

  const arrayFields = [
    'requirements', 'options', 'decisions', 'assumptions',
    'openQuestions', 'validationPlan', 'implementationSlices',
  ];
  for (const field of arrayFields) {
    if (!Array.isArray(design[field])) errors.push('design.' + field + ' must be an array');
  }
  if (arrayFields.some((field) => !Array.isArray(design[field]))) return;
  if (!design.requirements.length) errors.push('greenfield design needs at least one requirement');
  if (design.options.length < 2 &&
      (typeof design.optionsRationale !== 'string' || !design.optionsRationale.trim())) {
    errors.push('greenfield design needs at least two architecture options or an optionsRationale');
  }
  if (!design.decisions.length) errors.push('greenfield design needs at least one architecture decision');
  if (!design.validationPlan.length) errors.push('greenfield design needs a validationPlan');
  if (!design.implementationSlices.length) errors.push('greenfield design needs implementationSlices');

  const requirementIds = new Set();
  const optionIds = new Set();
  const decisionIds = new Set();
  const architectureElementIds = new Set();
  const dataOwnershipIds = new Set();
  const implementationSliceIds = new Set();
  const registeredDesignIds = new Map();
  const collectIds = (items, label, destination) => {
    items.forEach((item, index) => {
      if (!item || typeof item !== 'object' || Array.isArray(item) ||
          typeof item.id !== 'string' || !item.id.trim()) {
        errors.push(label + '[' + index + '] needs a non-empty id');
        return;
      }
      const previous = registeredDesignIds.get(item.id);
      if (previous) {
        errors.push(label + '[' + index + '] id "' + item.id + '" duplicates ' + previous);
      } else {
        registeredDesignIds.set(item.id, label + '[' + index + ']');
      }
      destination.add(item.id);
    });
  };
  collectIds(design.requirements, 'design.requirements', requirementIds);
  collectIds(design.options, 'design.options', optionIds);
  collectIds(design.decisions, 'design.decisions', decisionIds);

  const architecture = design.recommendedArchitecture;
  if (!architecture || typeof architecture !== 'object' || Array.isArray(architecture)) {
    errors.push('greenfield design needs a recommendedArchitecture object');
  }

  const componentIds = new Set();
  const relationshipIds = new Set();
  if (architecture && typeof architecture === 'object' && !Array.isArray(architecture)) {
    if (typeof architecture.summary !== 'string' || !architecture.summary.trim()) {
      errors.push('design.recommendedArchitecture.summary is required');
    }
    if (typeof architecture.chosenOptionId !== 'string' ||
        !optionIds.has(architecture.chosenOptionId)) {
      errors.push('design.recommendedArchitecture.chosenOptionId must reference an existing option');
    }
    if (!Array.isArray(architecture.components) || architecture.components.length === 0) {
      errors.push('design.recommendedArchitecture.components must contain at least one component');
    } else {
      collectIds(architecture.components, 'design.recommendedArchitecture.components', componentIds);
      for (const id of componentIds) architectureElementIds.add(id);
      architecture.components.forEach((component, index) => {
        const label = 'design.recommendedArchitecture.components[' + index + ']';
        if (!component || typeof component !== 'object' || Array.isArray(component)) return;
        for (const field of ['name', 'responsibility']) {
          if (typeof component[field] !== 'string' || !component[field].trim()) {
            errors.push(label + '.' + field + ' is required');
          }
        }
      });
    }

    if (!Array.isArray(architecture.relationships)) {
      errors.push('design.recommendedArchitecture.relationships must be an array');
    } else {
      if (componentIds.size > 1 && architecture.relationships.length === 0) {
        errors.push('design.recommendedArchitecture.relationships must describe interactions between components');
      }
      if (architecture.relationships.length === 0 &&
          (typeof architecture.relationshipsRationale !== 'string' || !architecture.relationshipsRationale.trim())) {
        errors.push('design.recommendedArchitecture.relationshipsRationale is required when no relationships are listed');
      }
      collectIds(architecture.relationships, 'design.recommendedArchitecture.relationships', relationshipIds);
      for (const id of relationshipIds) architectureElementIds.add(id);
      architecture.relationships.forEach((relationship, index) => {
        const label = 'design.recommendedArchitecture.relationships[' + index + ']';
        if (!relationship || typeof relationship !== 'object' || Array.isArray(relationship)) return;
        for (const field of ['from', 'to', 'interaction', 'purpose']) {
          if (typeof relationship[field] !== 'string' || !relationship[field].trim()) {
            errors.push(label + '.' + field + ' is required');
          }
        }
        if (relationship.from && !componentIds.has(relationship.from)) {
          errors.push(label + '.from references unknown component: ' + relationship.from);
        }
        if (relationship.to && !componentIds.has(relationship.to)) {
          errors.push(label + '.to references unknown component: ' + relationship.to);
        }
        if (relationship.from && relationship.to && relationship.from === relationship.to) {
          errors.push(label + ' must connect two different components');
        }
      });
    }

    if (!Array.isArray(architecture.dataOwnership)) {
      errors.push('design.recommendedArchitecture.dataOwnership must be an array');
    } else {
      collectIds(architecture.dataOwnership, 'design.recommendedArchitecture.dataOwnership', dataOwnershipIds);
      for (const id of dataOwnershipIds) architectureElementIds.add(id);
      if (architecture.dataOwnership.length === 0 &&
          (typeof architecture.dataOwnershipRationale !== 'string' || !architecture.dataOwnershipRationale.trim())) {
        errors.push('design.recommendedArchitecture.dataOwnershipRationale is required when no data ownership is listed');
      }
      architecture.dataOwnership.forEach((ownership, index) => {
        const label = 'design.recommendedArchitecture.dataOwnership[' + index + ']';
        if (!ownership || typeof ownership !== 'object' || Array.isArray(ownership)) return;
        for (const field of ['id', 'ownerComponentId', 'data']) {
          if (typeof ownership[field] !== 'string' || !ownership[field].trim()) {
            errors.push(label + '.' + field + ' is required');
          }
        }
        if (ownership.ownerComponentId && !componentIds.has(ownership.ownerComponentId)) {
          errors.push(label + '.ownerComponentId references unknown component: ' + ownership.ownerComponentId);
        }
      });
    }
  }

  design.requirements.forEach((item, index) => {
    const label = 'design.requirements[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    for (const field of ['statement', 'coverage', 'validation']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (!['must', 'should', 'could'].includes(item.priority)) errors.push(label + '.priority is invalid');
    if (!['addressed', 'partial', 'open'].includes(item.status)) errors.push(label + '.status is invalid');
    if (!Array.isArray(item.coveredBy)) {
      errors.push(label + '.coveredBy must be an array of architecture element IDs');
    } else {
      if (item.status === 'addressed' && item.coveredBy.length === 0) {
        errors.push(label + '.coveredBy must link an addressed requirement to architecture elements');
      }
      for (const id of item.coveredBy) {
        if (!architectureElementIds.has(id) && !decisionIds.has(id)) {
          errors.push(label + '.coveredBy references unknown architecture element: ' + id);
        }
      }
    }
    const source = item.source;
    if (!source || typeof source !== 'object' || Array.isArray(source)) {
      errors.push(label + '.source must identify conversation or file input');
    } else if (source.kind === 'conversation') {
      if (typeof source.reference !== 'string' || !source.reference.trim()) {
        errors.push(label + '.source.reference is required for conversation input');
      }
    } else if (source.kind === 'file') {
      if (typeof source.path !== 'string' || !source.path.trim()) {
        errors.push(label + '.source.path is required for file input');
      } else {
        try {
          const resolved = resolveRepoFile(context.repoRoot, source.path);
          if (!context.inspected.has(resolved.normalized) && !context.inspectedCanonical.has(resolved.canonical)) {
            errors.push(label + '.source file must appear in inspectedFiles: ' + resolved.normalized);
          }
          if (source.line !== undefined) {
            const line = Number(source.line);
            if (!Number.isInteger(line) || line < 1 ||
                line > countPhysicalLines(fs.readFileSync(resolved.absolute, 'utf8'))) {
              errors.push(label + '.source.line is outside the source file: ' + resolved.normalized);
            }
          } else if (!source.heading && source.page === undefined) {
            errors.push(label + '.source needs line, heading, or page');
          }
        } catch (error) {
          errors.push(label + '.source: ' + error.message);
        }
      }
    } else {
      errors.push(label + '.source.kind must be conversation or file');
    }
  });

  design.options.forEach((item, index) => {
    const label = 'design.options[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    for (const field of ['name', 'summary', 'tradeoffs']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
  });

  design.decisions.forEach((item, index) => {
    const label = 'design.decisions[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    for (const field of ['id', 'title', 'choice', 'rationale']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (!['proposed', 'accepted', 'deferred'].includes(item.status)) errors.push(label + '.status is invalid');
    if (!Array.isArray(item.alternativesConsidered) || !item.alternativesConsidered.length) {
      errors.push(label + '.alternativesConsidered must be a non-empty array');
    }
    if (!Array.isArray(item.requirementIds)) errors.push(label + '.requirementIds must be an array');
    else for (const id of item.requirementIds) {
      if (!requirementIds.has(id)) errors.push(label + ' references unknown requirement id: ' + id);
    }
  });

  const assumptionIds = new Set();
  collectIds(design.assumptions, 'design.assumptions', assumptionIds);
  design.assumptions.forEach((item, index) => {
    const label = 'design.assumptions[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    for (const field of ['id', 'statement', 'impact', 'validation']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
  });
  const openQuestionIds = new Set();
  collectIds(design.openQuestions, 'design.openQuestions', openQuestionIds);
  design.openQuestions.forEach((item, index) => {
    const label = 'design.openQuestions[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    for (const field of ['id', 'question', 'whyItMatters']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (typeof item.blocking !== 'boolean') errors.push(label + '.blocking must be a boolean');
  });
  const validationIds = new Set();
  collectIds(design.validationPlan, 'design.validationPlan', validationIds);
  design.validationPlan.forEach((item, index) => {
    const label = 'design.validationPlan[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    for (const field of ['id', 'area', 'method', 'successCriteria']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
  });
  collectIds(design.implementationSlices, 'design.implementationSlices', implementationSliceIds);
  const dependencyGraph = new Map();
  design.implementationSlices.forEach((item, index) => {
    const label = 'design.implementationSlices[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    for (const field of ['id', 'name', 'outcome']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (!Array.isArray(item.acceptanceCriteria) || !item.acceptanceCriteria.length) {
      errors.push(label + '.acceptanceCriteria must be a non-empty array');
    }
    if (!Array.isArray(item.dependsOn)) {
      errors.push(label + '.dependsOn must be an array');
      return;
    }
    const sliceId = typeof item.id === 'string' ? item.id : '';
    const seenDependencies = new Set();
    const validDependencies = [];
    item.dependsOn.forEach((dependencyId) => {
      if (typeof dependencyId !== 'string' || !dependencyId.trim()) {
        errors.push(label + '.dependsOn entries must be non-empty implementation slice IDs');
      } else if (seenDependencies.has(dependencyId)) {
        errors.push(label + '.dependsOn contains duplicate reference: ' + dependencyId);
      } else if (dependencyId === sliceId) {
        errors.push(label + ' cannot depend on itself');
      } else if (!implementationSliceIds.has(dependencyId)) {
        errors.push(label + '.dependsOn references unknown implementation slice: ' + dependencyId);
      } else {
        seenDependencies.add(dependencyId);
        validDependencies.push(dependencyId);
      }
    });
    if (sliceId && implementationSliceIds.has(sliceId)) dependencyGraph.set(sliceId, validDependencies);
  });

  const visitingSlices = new Set();
  const visitedSlices = new Set();
  function hasDependencyCycle(sliceId) {
    if (visitingSlices.has(sliceId)) return true;
    if (visitedSlices.has(sliceId)) return false;
    visitingSlices.add(sliceId);
    for (const dependencyId of dependencyGraph.get(sliceId) || []) {
      if (hasDependencyCycle(dependencyId)) return true;
    }
    visitingSlices.delete(sliceId);
    visitedSlices.add(sliceId);
    return false;
  }
  for (const sliceId of implementationSliceIds) {
    if (hasDependencyCycle(sliceId)) {
      errors.push('design.implementationSlices dependencies contain a cycle');
      break;
    }
  }

  const blockingRequirement = design.requirements.some((item) =>
    item && item.priority === 'must' && ['partial', 'open'].includes(item.status));
  const blockingQuestion = design.openQuestions.some((item) => item && item.blocking === true);
  const unresolved = design.requirements.some((item) => item && item.status !== 'addressed') ||
    design.decisions.some((item) => item && ['proposed', 'deferred'].includes(item.status)) ||
    design.openQuestions.length > 0;
  if ((blockingRequirement || blockingQuestion) && design.readiness !== 'not-ready') {
    errors.push('design.readiness must be not-ready while a must requirement or blocking question remains');
  } else if (!blockingRequirement && !blockingQuestion && unresolved && design.readiness === 'ready') {
    errors.push('design.readiness cannot be ready while requirements, decisions, or questions remain open');
  }
}
function validateReport(report, options = {}) {
  const errors = [];
  if (!report || typeof report !== 'object' || Array.isArray(report)) {
    return ['report must be a JSON object'];
  }

  const repoRoot = fs.realpathSync(path.resolve(options.repoRoot || process.cwd()));
  if (!MODES.has(report.mode)) errors.push('mode must be existing, proposed, greenfield, or compare');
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

  if (report.mode === 'greenfield') {
    validateGreenfieldDesign(report.design, { repoRoot, inspected, inspectedCanonical }, errors);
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

function main(argv = process.argv) {
  const options = parseArgs(argv);
  if (options.help) {
    console.log('Usage: node scripts/validate-system-design-report.js --repo <repository> --report <evidence.json> [--mode existing|proposed|greenfield|compare] [--depth focused|standard|deep] [--must-inspect <path>] [--must-not-inspect <path-or-directory>]');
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

module.exports = { main, parseArgs, normalizeConstraint, countPhysicalLines, resolveRepoFile, validateReport, validateGreenfieldDesign };
