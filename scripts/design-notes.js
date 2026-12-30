#!/usr/bin/env node
'use strict';

// Design-notes validator: checks the committed architecture notes a
// Loupe design/architecture run maintains under .loupe/ —
//   .loupe/c4-context.md       C4 level 1 (system context, Mermaid)
//   .loupe/c4-container.md     C4 level 2 (containers, Mermaid)
//   .loupe/quality-scenarios.md  3-5 measurable quality scenarios
//   .loupe/reliability.md      reliability-pack header + sections
//   .loupe/architecture-notes.md  optional arc42-style drawer
//   .loupe/fitness.md          fitness-function registry (see below)
//   node scripts/design-notes.js validate --root . [--json]
//     [--require context,container,scenarios,reliability,fitness]
//     [--allow-partial] [--run-fitness --i-trust-this-repo]
//   node scripts/design-notes.js --self-test
//
// The validator checks shape and honesty markers, not truth: every
// C4 element/relationship is evidence-cited or marked uncertain,
// scenarios carry a measurable response measure, reliability
// sections are filled or carry a justified N/A, and numeric risk
// scoring (RPN-style multiplication, pillar scores) is rejected —
// severity stays qualitative and catastrophic failure modes are
// non-compensable. Modelling uncertainty is a gate, not a footnote:
// unsupported architecture must be marked uncertain or asked about,
// never drawn as fact.
//
// Exit codes: 0 valid, 1 blocking fitness drift (missing/failed
// check, stale ADR/invariant, accepted ADR with no confirmation
// check), 10 incomplete (required note missing, zero notes
// inspected, tracked fitness drift), 64 invalid usage/input.
// --allow-partial downgrades a missing-required-note gap to
// exit 0 only when at least one note was inspected: with zero
// notes inspected it still exits 10, because a partial pass
// over nothing inspected nothing. Zero dependencies, symlinks
// never followed.

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { designFingerprint } = require('./design-findings');
const {
  CONTROL_OR_BIDI, cliGate, isPlaceholderText, foldConfusables,
  symlinkedRoot,
} = require('./lib');
const { parseJsonStrict, validOwner } = require('./findings');

const MAX_BYTES = 256 * 1024;

class Invalid extends Error {}

const NOTES = {
  context: '.loupe/c4-context.md',
  container: '.loupe/c4-container.md',
  scenarios: '.loupe/quality-scenarios.md',
  reliability: '.loupe/reliability.md',
  arc42: '.loupe/architecture-notes.md',
  fitness: '.loupe/fitness.md',
};
const DEFAULT_REQUIRED = ['context', 'container', 'scenarios', 'reliability'];

const ARC42_SECTIONS = [
  'Introduction and goals', 'Constraints', 'Context and scope',
  'Solution strategy', 'Building block view', 'Runtime view',
  'Deployment view', 'Cross-cutting concepts',
  'Architecture decisions', 'Quality requirements',
  'Risks and technical debt', 'Glossary',
];

const SCENARIO_FIELDS = ['Source', 'Stimulus', 'Artifact',
  'Environment', 'Response', 'Response measure'];

const FMEA_LABELS = ['Failure mode', 'Cause', 'Effect', 'Prevention',
  'Detection', 'Recovery', 'Blast radius'];
const CAPACITY_LABELS = ['Resource', 'Limit', 'Time to exhaust',
  'Decision/trigger'];
const DATA_FLOW_LABELS = ['Authoritative', 'Derived',
  'Transaction boundary', 'Dual writes', 'Ordering', 'Idempotency',
  'Reconciliation', 'Deletion propagation', 'Crash between steps'];
const MIGRATION_LABELS = ['Expand', 'Backfill', 'Verify', 'Switch',
  'Contract', 'Rollback or roll-forward'];
const OPERABILITY_LABELS = ['SLI', 'Symptom alert', 'Runbook',
  'Restore drill', 'Quota alert', 'Owner'];

function readNote(root, rel) {
  const abs = path.join(root, rel);
  let stat;
  try {
    stat = fs.lstatSync(abs);
  } catch (_) {
    return null;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Invalid(rel + ' must be a regular file, not a symlink');
  }
  if (stat.size > MAX_BYTES) {
    throw new Invalid(rel + ' exceeds ' + MAX_BYTES + ' bytes');
  }
  const text = fs.readFileSync(abs, 'utf8');
  if (CONTROL_OR_BIDI.test(text.replace(/[\n\r\t]/g, ''))) {
    throw new Invalid(rel + ' contains control or bidi characters');
  }
  return text;
}

// Split markdown into {heading, level, body} sections. The preamble
// before the first heading is level 0 with heading ''.
function sections(text) {
  const out = [{ heading: '', level: 0, body: [] }];
  let inFence = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*```/.test(line)) inFence = !inFence;
    const match = inFence ? null : line.match(/^(#{1,6})\s+(.*?)\s*$/);
    if (match) {
      out.push({ heading: match[2], level: match[1].length, body: [] });
    } else {
      out[out.length - 1].body.push(line);
    }
  }
  return out.map((s) => ({ ...s, body: s.body.join('\n') }));
}

function findSection(list, pattern, level = 2) {
  return list.find((s) => s.level === level && pattern.test(s.heading));
}

function bullets(body) {
  // Fenced bullets are examples, not fields: a fenced duplicate
  // "- Mode: tracked" must neither count nor downgrade the entry.
  const out = [];
  let inFence = false;
  for (const line of body.split('\n')) {
    if (/^\s*(```|~~~)/.test(line)) { inFence = !inFence; continue; }
    if (inFence) continue;
    if (/^\s*[-*]\s+\S/.test(line)) {
      out.push(line.replace(/^\s*[-*]\s+/, '').trim());
    }
  }
  return out;
}

// Strip HTML comments (line-preserving): commented-out notes
// are not notes. A whole required set wrapped in <!-- ... -->
// validated clean (inspected 4, exit 0) when only ADR Status
// parsing stripped comments. Fence-aware: a comment marker
// inside a fenced block is example text, and an unterminated
// comment swallows the rest of the file, as it does for a
// markdown renderer. Inline code spans on a line are skipped
// so `<!--` in backticks does not open a comment.
function stripHtmlComments(text) {
  let inFence = false;
  let inComment = false;
  return text.split('\n').map((line) => {
    if (!inComment && /^\s*(```|~~~)/.test(line)) {
      inFence = !inFence;
      return line;
    }
    if (inFence) return line;
    let out = '';
    let i = 0;
    while (i < line.length) {
      if (inComment) {
        const end = line.indexOf('-->', i);
        if (end === -1) return out;
        inComment = false;
        i = end + 3;
        continue;
      }
      if (line.startsWith('<!--', i)) {
        inComment = true;
        i += 4;
        continue;
      }
      if (line[i] === '`') {
        const close = line.indexOf('`', i + 1);
        if (close !== -1) {
          out += line.slice(i, close + 1);
          i = close + 1;
          continue;
        }
      }
      out += line[i];
      i += 1;
    }
    return out;
  }).join('\n');
}

// Strip HTML comments and fenced blocks (line-preserving) so a
// Status inside <!-- ... --> or a fence is not the ADR status.
function stripCommentsAndFences(text) {
  const noComments = stripHtmlComments(text);
  let inFence = false;
  return noComments.split('\n').map((line) => {
    if (/^\s*(```|~~~)/.test(line)) { inFence = !inFence; return ''; }
    return inFence ? '' : line;
  }).join('\n');
}

// Placeholder text is the shared lib definition (awaiting
// review, to be reviewed, WIP, later, pending review,
// undecided, in progress, TBD-decide-later, tbd123, Cyrillic
// lookalikes), plus lorem-ipsum filler and a bare "never" /
// "?" where a decision/trigger belongs. Long real prose that
// merely mentions a deferral stays valid via isPlaceholderText.
function isPlaceholderValue(value) {
  const text = String(value || '').trim();
  if (!text) return true;
  if (isPlaceholderText(text)) return true;
  const tokens = foldConfusables(text).toLowerCase()
    .split(/[^a-z0-9]+/).filter(Boolean);
  if (tokens[0] === 'lorem' && tokens[1] === 'ipsum') return true;
  return tokens.length === 1 && tokens[0] === 'never';
}

function isJustifiedNa(text) {
  const match = text.match(/^N\/A\s*[:—-]\s*(.+)$/i);
  return Boolean(match) && match[1].trim().length >= 12 &&
    !isPlaceholderValue(match[1].trim());
}

// A section is satisfied by content, or by one justified N/A line.
// An unjustified N/A ("N/A", "N/A: none") is a silent skip.
function sectionContent(errors, label, section, name) {
  if (!section) {
    errors.push(label + ': missing "## ' + name + '" section ' +
      '(fill it, or mark it with a justified N/A)');
    return null;
  }
  const lines = bullets(section.body);
  const na = lines.find((line) => /^N\/A\b/i.test(line));
  if (na && lines.length === 1) {
    if (!isJustifiedNa(na)) {
      errors.push(label + ': "## ' + name + '" N/A needs a justification ' +
        '(why this cannot apply here), not a bare skip');
      return null;
    }
    return { na: true, lines };
  }
  if (lines.length === 0 && !section.body.trim()) {
    errors.push(label + ': "## ' + name + '" is empty');
    return null;
  }
  return { na: false, lines };
}

function checkNoNumericScoring(errors, label, text) {
  // RPN multiplication and pillar/maturity scores are deliberately
  // not adopted: they let a catastrophic mode hide inside an average.
  // Mentioning the ban is fine; carrying a score is not.
  if (/\bRPN\s*[:=]\s*\d/i.test(text) ||
      /\|\s*RPN\s*\|/i.test(text) ||
      /\brisk priority number\s*[:=]/i.test(text)) {
    errors.push(label + ': numeric RPN scoring is not adopted; ' +
      'calibrate qualitatively and treat catastrophic modes as ' +
      'non-compensable');
  }
  if (/\b(pillar|maturity|architecture)\s+score\s*[:=]\s*\d/i.test(text)) {
    errors.push(label + ': numeric pillar/maturity scoring is not ' +
      'adopted; name the threatened scenario instead');
  }
}

// Evidence must cite something checkable: a path/line-ish
// reference, a URL, a named record (ADR/INV/QS/FF), or a named
// source (interview, contract, dashboard, logs, ...). Any
// non-TBD prose ("evidence: trust me") is shape-only honesty.
function isCitedEvidence(text) {
  const cited = text.trim().replace(/^[`'"]|[`'".]+$/g, '');
  if (!cited || isPlaceholderValue(cited) ||
      /^(trust me|looks right|obvious)\b/i.test(cited)) return false;
  if (/https?:\/\/\S+/.test(cited)) return true;
  if (/\b(ADR|INV|QS|FF)-\d+\b/.test(cited)) return true;
  // path/to/file.ext, optionally :line or #Lline; or file.ext:line
  if (/(?:[A-Za-z0-9._-]+\/)+[A-Za-z0-9._-]+\.[A-Za-z0-9]+(?::\d+|#L\d+)?\b/
      .test(cited)) return true;
  if (/\b[A-Za-z0-9._-]+\.[A-Za-z0-9]+:\d+\b/.test(cited)) return true;
  if (/\b(interview|conversation|meeting|contract|vendor|runbook|dashboard|alert|ticket|issue|pull request|commit|deploy(ment)?|observed|observation|runtime|logs?|metrics|trace|ci run|test run|incident|postmortem|specification|rfc)\b/i
      .test(cited) && cited.length >= 12) return true;
  return false;
}

function hasEvidenceOrUncertainty(line) {
  const evidence = line.match(/\bevidence\s*:\s*(\S.*)$/i);
  if (evidence && isCitedEvidence(evidence[1])) return true;
  const uncertain = line.match(/\buncertain\s*:\s*(\S.*)$/i);
  // An uncertain rationale explicitly declares unfinished
  // knowledge ("contract not inspected yet" is the point), so
  // only bare placeholder tokens reject it, not unfinished
  // phrases.
  const why = uncertain && uncertain[1].trim();
  return Boolean(why) && why.length >= 8 &&
    !/^(todo|tbd|tba|tbc|unknown|pending|wip|later|n\/a)[.!]?$/i
      .test(why);
}

// A response measure is measurable only with a number plus a
// unit or a comparator: "99% within 2 s", "< 200 ms", "at most
// 5 errors". A bare digit ("level 3", "by 2027") measures nothing.
function isMeasurable(text) {
  if (/\d+(?:\.\d+)?\s*(?:%|(?:ms|sec|secs|seconds?|s|min|mins|minutes?|hr|hrs|hours?|h|days?|weeks?|req\/s|rps|qps|mb|gb|kb|tb|bytes?|users?|requests?|errors?|x)\b)/i
      .test(text)) return true;
  const comparator =
    '(?:<|<=|>|>=|at most|at least|under|over|within|below|above|' +
    'no more than|no fewer than|fewer than|more than|' +
    'max(?:imum)?|min(?:imum)?)';
  const number = '\\d+(?:\\.\\d+)?';
  return new RegExp(comparator + '[^0-9]{0,24}' + number, 'i')
    .test(text) ||
    new RegExp(number + '[^0-9]{0,24}' + comparator, 'i').test(text);
}

function validateC4(label, text, titlePattern, errors) {
  const list = sections(text);
  const title = list.find((s) => s.level === 1);
  if (!title || !titlePattern.test(title.heading)) {
    errors.push(label + ': must start with a "# C4 ' +
      (label.includes('context') ? 'Context' : 'Container') + '" heading');
  }
  if (!/```mermaid\s*\n[\s\S]*?\b(flowchart|graph|C4Context|C4Container)\b/
    .test(text)) {
    errors.push(label + ': needs a Mermaid diagram fence ' +
      '(flowchart/graph/C4Context/C4Container)');
  }
  for (const name of ['Elements', 'Relationships', 'Modelling uncertainty']) {
    const matches = list.filter((sec) => sec.level === 2 &&
      new RegExp('^' + name + '$', 'i').test(sec.heading));
    if (matches.length > 1) {
      errors.push(label + ': duplicate "## ' + name +
        '" section; the second copy would be silently ignored');
    }
    const section = findSection(list, new RegExp('^' + name + '$', 'i'));
    const content = sectionContent(errors, label, section, name);
    if (!content || content.na) continue;
    if (name !== 'Modelling uncertainty') {
      if (content.lines.length === 0) {
        errors.push(label + ': "## ' + name + '" needs at least one bullet');
      }
      for (const line of content.lines) {
        if (!hasEvidenceOrUncertainty(line)) {
          errors.push(label + ': ' + name.toLowerCase() + ' entry lacks ' +
            '"evidence: <path:line or document>" or "uncertain: <why>": ' +
            line.slice(0, 100));
        }
        if (name === 'Relationships' && !/(->|→|-->)/.test(line)) {
          errors.push(label + ': relationship entry must name both ends ' +
            'with "->": ' + line.slice(0, 100));
        }
      }
    } else if (content.lines.length === 0 &&
        !/^\s*none\b/im.test(section.body)) {
      errors.push(label + ': "## Modelling uncertainty" must list what ' +
        'is uncertain, or state "None — <what was inspected>"');
    }
  }
}

function validateScenarios(label, text, errors) {
  const list = sections(text);
  const title = list.find((s) => s.level === 1);
  if (!title || !/quality scenarios/i.test(title.heading)) {
    errors.push(label + ': must start with a "# Quality scenarios" heading');
  }
  const scenarios = list.filter((s) => s.level === 2);
  if (scenarios.length < 3 || scenarios.length > 5) {
    errors.push(label + ': needs 3-5 quality scenarios, found ' +
      scenarios.length + ' (fewer is a slogan, more is a wish list)');
  }
  const ids = new Set();
  for (const scenario of scenarios) {
    const idMatch = scenario.heading.match(/^(QS-\d+)\b/);
    if (!idMatch) {
      errors.push(label + ': scenario heading must start with an id ' +
        'like "## QS-1 ...": ' + scenario.heading.slice(0, 80));
      continue;
    }
    if (ids.has(idMatch[1])) {
      errors.push(label + ': duplicate scenario id ' + idMatch[1]);
    }
    ids.add(idMatch[1]);
    for (const field of SCENARIO_FIELDS) {
      const pattern = new RegExp('^\\s*[-*]\\s+' +
        field.replace(/ /g, '\\s+') + '\\s*:\\s*(\\S.*)$', 'im');
      const match = scenario.body.match(pattern);
      if (!match) {
        errors.push(label + ': ' + idMatch[1] + ' is missing "- ' +
          field + ': ..."');
      } else if (isPlaceholderValue(match[1])) {
        errors.push(label + ': ' + idMatch[1] + ' ' + field +
          ' is placeholder text, not a scenario value: ' +
          match[1].slice(0, 80));
      } else if (field === 'Response measure' &&
          !isMeasurable(match[1])) {
        errors.push(label + ': ' + idMatch[1] + ' response measure ' +
          'must be measurable (a number plus a unit or comparator, ' +
          'e.g. "99% within 2 s" or "< 200 ms"): ' +
          match[1].slice(0, 80));
      }
    }
  }
}

function labelledRows(errors, label, sectionName, content, labels) {
  if (!content || content.na) return;
  if (content.lines.length === 0) {
    errors.push(label + ': "## ' + sectionName + '" needs at least one ' +
      'labelled row, or a justified N/A');
    return;
  }
  for (const line of content.lines) {
    if (/^N\/A\b/i.test(line)) {
      if (!isJustifiedNa(line)) {
        errors.push(label + ': "## ' + sectionName + '" N/A row needs ' +
          'a justification: ' + line.slice(0, 100));
      }
      continue;
    }
    for (const field of labels) {
      if (!new RegExp(field.replace(/[/ ]/g, '\\s*[/ ]\\s*') + '\\s*:',
        'i').test(line)) {
        errors.push(label + ': "## ' + sectionName + '" row is missing "' +
          field + ':": ' + line.slice(0, 100));
      }
    }
  }
}

function labelledChecklist(errors, label, sectionName, content, labels) {
  if (!content || content.na) return;
  for (const field of labels) {
    const line = content.lines.find((entry) =>
      new RegExp('^' + field.replace(/[/ ]/g, '\\s*[/ ]\\s*') + '\\s*:',
        'i').test(entry) ||
      new RegExp('^N/A\\s*[:—-]\\s*' +
        field.replace(/[/ ]/g, '\\s*[/ ]\\s*') + '\\b', 'i').test(entry));
    if (!line) {
      errors.push(label + ': "## ' + sectionName + '" is missing "- ' +
        field + ': ..." (or a justified "N/A: ' + field + ' — why")');
    } else if (/^N\/A\b/i.test(line) && !isJustifiedNa(line)) {
      errors.push(label + ': "## ' + sectionName + '" N/A for ' + field +
        ' needs a justification');
    }
  }
}

function validateReliability(label, text, errors) {
  const list = sections(text);
  const title = list.find((s) => s.level === 1);
  if (!title || !/reliability/i.test(title.heading)) {
    errors.push(label + ': must start with a "# Reliability" heading');
  }
  // Header gate: profile and critical flows come before any table,
  // so the pack is scoped to what can actually hurt.
  const header = title ? title.body : '';
  for (const field of ['Profile', 'Critical flows', 'State owner',
    'Invariants']) {
    const pattern = new RegExp('^\\s*[-*]\\s+' +
      field.replace(/ /g, '\\s+') + '\\s*:\\s*(\\S.*)$', 'im');
    const match = header.match(pattern);
    if (!match || match[1].trim().length < 4 ||
        isPlaceholderValue(match[1].trim())) {
      errors.push(label + ': header gate needs "- ' + field +
        ': ..." before the first section');
    }
  }
  for (const line of bullets(header)) {
    if (/^N\/A\b/i.test(line) && !isJustifiedNa(line)) {
      errors.push(label + ': header N/A needs a justification: ' +
        line.slice(0, 100));
    }
  }
  const get = (pattern, name) => sectionContent(
    errors, label, findSection(list, pattern), name);
  labelledRows(errors, label, 'FMEA-lite',
    get(/^FMEA-lite$/i, 'FMEA-lite'), FMEA_LABELS);
  labelledRows(errors, label, 'Capacity, quota and cost cliffs',
    get(/^Capacity, quota and cost cliffs$/i,
      'Capacity, quota and cost cliffs'), CAPACITY_LABELS);
  labelledChecklist(errors, label, 'Data flow and consistency',
    get(/^Data flow and consistency$/i, 'Data flow and consistency'),
    DATA_FLOW_LABELS);
  labelledChecklist(errors, label, 'Migration and rollout',
    get(/^Migration and rollout$/i, 'Migration and rollout'),
    MIGRATION_LABELS);
  labelledChecklist(errors, label, 'Operability (PRR-lite)',
    get(/^Operability \(PRR-lite\)$/i, 'Operability (PRR-lite)'),
    OPERABILITY_LABELS);
}

function validateArc42(label, text, errors) {
  const list = sections(text);
  ARC42_SECTIONS.forEach((name, index) => {
    const pattern = new RegExp('^' + (index + 1) + '\\.\\s+' +
      name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$', 'i');
    const section = findSection(list, pattern);
    if (!section) {
      errors.push(label + ': arc42 drawer is missing "## ' +
        (index + 1) + '. ' + name + '" (write it, or mark it ' +
        '"Omitted: <why>" under that heading)');
      return;
    }
    const body = section.body.trim();
    if (!body) {
      errors.push(label + ': "## ' + (index + 1) + '. ' + name +
        '" is empty; omitted sections must say "Omitted: <why>"');
    } else if (body.split('\n').map((line) => line.trim())
        .filter(Boolean)
        .every((line) => isPlaceholderValue(line))) {
      errors.push(label + ': arc42 section ' + (index + 1) +
        ' is placeholder text, not architecture notes');
    } else if (/^Omitted\b/i.test(body) &&
        (!/^Omitted\s*[:—-]\s*.{12,}/is.test(body) ||
         isPlaceholderValue(body.replace(/^Omitted\s*[:—-]\s*/i, '')))) {
      errors.push(label + ': omitted arc42 section ' + (index + 1) +
        ' needs a reason after "Omitted:"');
    }
  });
}


// --- Fitness functions: .loupe/fitness.md registry ---
// A fitness function is an executable (or explicitly referenced)
// check that protects a named ADR or invariant, so architectural
// drift is caught by a run, not rediscovered by a reviewer. Format:
//
//   # Fitness functions
//   ## FF-1 Zero runtime dependencies
//   - Protects: invariant: scripts use Node builtins only
//     (or ADR-0007, or INV-3 from SECURITY_MODEL.md)
//   - Check: command: node scripts/check-deps.js --self-test
//     (or script: scripts/check-deps.js, or reference: .github/workflows/ci.yml)
//   - Mode: blocking        (or tracked: reported, never gates)
//   - Owner: platform       (optional)
//
// Validation never executes anything. --run-fitness EXECUTES repo
// scripts named by the registry: that is running code from the repo
// under audit, so it requires the explicit acknowledgement flag
// --i-trust-this-repo, prints a loud warning, and runs with a
// scrubbed environment. Only run it on repos you trust. With it, only
// `command: node <repo-relative .js> [safe args]` checks execute
// (no shell, bounded); every other check is referenced — its target
// must exist — and reported not-executed, never silently passed.
// Drift (missing script/reference/npm script, ADR missing or no
// longer accepted, INV-n not in SECURITY_MODEL.md, a failed run, an
// accepted ADR no fitness entry protects) is emitted as a
// fingerprinted kind:"design" finding for the design baseline.
// Blocking drift exits 1; tracked drift exits 10 (reported, partial,
// never clean, never gating).

function fitnessFinding(ruleId, mode, component, invariant, title,
  consequence, smallestFix) {
  const finding = {
    kind: 'design',
    axis: 'evolvability',
    severity: mode === 'blocking' ? 'major' : 'minor',
    confidence: 'CONFIRMED',
    evidenceKind: { state: 'implemented', source: 'document',
      strength: 'observed' },
    title,
    flow: 'fitness registry',
    component,
    invariant,
    consequence,
    smallestFix,
    reversibility: 'reversible',
    blastRadius: 'component',
    status: 'open',
    verdict: 'confirmed',
    ruleId,
    fitnessMode: mode,
  };
  finding.id = designFingerprint(finding);
  finding.fingerprint = finding.id;
  return finding;
}

function repoPathState(root, rel) {
  if (!rel || rel.startsWith('/') || rel.split('/').includes('..') ||
      /[\0-\x1f\x7f]/.test(rel)) return 'invalid';
  // Every component is checked: a symlinked parent directory must
  // not redirect a registry check outside the repo.
  let current = root;
  const parts = rel.split('/');
  for (let i = 0; i < parts.length; i += 1) {
    current = path.join(current, parts[i]);
    let stat;
    try { stat = fs.lstatSync(current); } catch (_) { return 'missing'; }
    if (stat.isSymbolicLink()) return 'symlink';
    if (i < parts.length - 1 && !stat.isDirectory()) return 'missing';
    if (i === parts.length - 1) return stat.isFile() ? 'file' : 'other';
  }
  return 'missing';
}

function acceptedAdrs(root, errors) {
  const dir = path.join(root, '.loupe', 'decisions');
  let entries;
  try {
    if (fs.lstatSync(path.join(root, '.loupe')).isSymbolicLink()) {
      errors.push('.loupe must not be a symlink');
      return null;
    }
    if (fs.lstatSync(dir).isSymbolicLink()) {
      errors.push('.loupe/decisions must not be a symlink');
      return null;
    }
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (_) {
    return null; // no decisions directory: nothing to cover
  }
  const adrs = new Map();
  for (const entry of entries) {
    const match = /^(\d{4})-[a-z0-9][a-z0-9-]*\.md$/.exec(entry.name);
    if (!match) continue;
    if (entry.isSymbolicLink() || !entry.isFile()) {
      errors.push('.loupe/decisions/' + entry.name +
        ': symlinks refused in decision records');
      continue;
    }
    if (fs.statSync(path.join(dir, entry.name)).size > MAX_BYTES) {
      errors.push('.loupe/decisions/' + entry.name + ' exceeds size cap');
      continue;
    }
    const text = stripCommentsAndFences(
      fs.readFileSync(path.join(dir, entry.name), 'utf8'));
    const statuses = [...text.matchAll(/^Status:\s*(\S+)\s*$/gim)];
    if (statuses.length > 1) {
      errors.push('.loupe/decisions/' + entry.name +
        ': duplicate Status field');
    }
    const adrId = 'ADR-' + match[1];
    if (adrs.has(adrId)) {
      errors.push('.loupe/decisions/' + entry.name +
        ': duplicate ADR number ' + adrId +
        '; the second record must not overwrite the first');
      continue;
    }
    adrs.set(adrId,
      statuses.length === 1 ? statuses[0][1].toLowerCase() : 'unknown');
  }
  return adrs;
}

function packageScripts(root) {
  try {
    const file = path.join(root, 'package.json');
    if (fs.lstatSync(file).isSymbolicLink() ||
        fs.statSync(file).size > MAX_BYTES) return null;
    const pkg = parseJsonStrict(fs.readFileSync(file, 'utf8'));
    return pkg && typeof pkg === 'object' && pkg.scripts &&
      typeof pkg.scripts === 'object' && !Array.isArray(pkg.scripts)
      ? pkg.scripts : null;
  } catch (_) {
    return null;
  }
}

function parseFitness(root, text, options = {}) {
  const label = NOTES.fitness;
  const errors = [];
  const findings = [];
  const entries = [];
  const list = sections(text);
  const title = list.find((s) => s.level === 1);
  if (!title || !/fitness/i.test(title.heading)) {
    errors.push(label + ': must start with a "# Fitness functions" heading');
  }
  const adrs = acceptedAdrs(root, errors);
  const protectedAdrs = new Set();
  const adrProtections = new Map(); // ADR id -> [entry]
  const gaps = [];
  const ids = new Set();
  // A ### FF- entry is an entry at the wrong level: inventoried
  // as an error, never silently dropped from the registry.
  for (const section of list.filter((s) => s.level !== 2)) {
    if (/^FF-\d+\b/.test(section.heading)) {
      errors.push(label + ': fitness entry "' +
        section.heading.slice(0, 80) + '" is at heading level ' +
        section.level + '; entries must be "## FF-1 <name>" so ' +
        'they are inventoried');
    }
  }
  for (const section of list.filter((s) => s.level === 2)) {
    const idMatch = /^(FF-\d+)\s+(.+)$/.exec(section.heading);
    if (!idMatch) {
      errors.push(label + ': entry heading must look like ' +
        '"## FF-1 <name>": ' + section.heading.slice(0, 80));
      continue;
    }
    const [, id, name] = idMatch;
    if (/^FF-0+$/.test(id)) {
      errors.push(label + ': fitness id ' + id +
        ' is invalid; ids start at FF-1');
      continue;
    }
    if (isPlaceholderValue(name)) {
      errors.push(label + ': ' + id +
        ' name is placeholder text, not a fitness function');
    }
    if (ids.has(id)) errors.push(label + ': duplicate fitness id ' + id);
    ids.add(id);
    const fields = {};
    for (const line of bullets(section.body)) {
      // Bold labels (- **Protects:** ..., - **Mode**: ...)
      // and checkbox bullets (- [ ] Protects: ...) are the
      // same field spelled the way markdown registries are
      // commonly written; accept them instead of reporting a
      // misleading missing-Mode error for a complete entry.
      const field = /^(?:\[[ xX]\]\s+)?(?:\*\*)?([A-Za-z]+)(?:\*\*)?:(?:\*\*)?\s*(.+)$/
        .exec(line);
      if (!field) continue;
      const key = field[1].toLowerCase();
      if (key in fields) {
        // A duplicate Mode/Check/Protects must not silently
        // downgrade blocking -> tracked (last-wins).
        errors.push(label + ': ' + id + ' duplicate field "' +
          field[1] + '"; one value per field');
        continue;
      }
      if (!['protects', 'check', 'mode', 'owner'].includes(key)) {
        errors.push(label + ': ' + id + ' unknown field "' +
          field[1] + '"; allowed fields are Protects, Check, ' +
          'Mode, Owner');
        continue;
      }
      fields[key] = field[2].trim();
    }
    const mode = (fields.mode || '').toLowerCase();
    if (!['blocking', 'tracked'].includes(mode)) {
      errors.push(label + ': ' + id + ' needs "- Mode: blocking" or ' +
        '"- Mode: tracked" (blocking gates, tracked only reports)');
      continue;
    }
    const entry = { id, name: name.trim(), mode,
      protects: fields.protects || null, check: fields.check || null,
      owner: fields.owner || null,
      status: 'referenced' };
    if (fields.owner !== undefined && !validOwner(fields.owner)) {
      errors.push(label + ': ' + id + ' Owner "' +
        fields.owner.slice(0, 80) + '" is not a real owner ' +
        '(placeholder/unknown owners own nothing); name the ' +
        'accountable person or team');
    }
    entries.push(entry);
    const drift = (ruleId, invariant, titleText, fix) => {
      entry.status = 'drift';
      findings.push(fitnessFinding(ruleId, mode, id + ' ' + entry.name,
        invariant, titleText,
        'The registry claims this decision is checked; it is not, so ' +
        'drift against it is invisible until a reviewer rediscovers it.',
        fix));
    };
    // Protects: ADR-#### | INV-n | invariant: <text>
    const protects = fields.protects || '';
    const adrMatch = /^(ADR-\d{4})$/.exec(protects);
    const invMatch = /^(INV-\d+)$/.exec(protects);
    if (adrMatch) {
      protectedAdrs.add(adrMatch[1]);
      if (!adrProtections.has(adrMatch[1])) {
        adrProtections.set(adrMatch[1], []);
      }
      adrProtections.get(adrMatch[1]).push(entry);
      if (!adrs || !adrs.has(adrMatch[1])) {
        drift('fitness-stale-adr',
          id + ' protects ' + adrMatch[1] + ', which exists and is accepted',
          'Fitness ' + id + ' protects missing ' + adrMatch[1],
          'Restore the ADR, repoint ' + id + ' at the decision that ' +
          'replaced it, or retire the entry with the decision.');
      } else if (adrs.get(adrMatch[1]) !== 'accepted') {
        drift('fitness-stale-adr',
          id + ' protects ' + adrMatch[1] + ', which is accepted',
          'Fitness ' + id + ' protects ' + adrMatch[1] + ' (' +
            adrs.get(adrMatch[1]) + ', not accepted)',
          'A check guarding a dead decision is noise: retire it or ' +
          'repoint it at the superseding ADR.');
      }
    } else if (invMatch) {
      const model = readNote(root, 'SECURITY_MODEL.md');
      if (!model || !new RegExp('\\b' + invMatch[1] + '\\b')
          .test(stripHtmlComments(model))) {
        drift('fitness-stale-invariant',
          id + ' protects ' + invMatch[1] + ' from SECURITY_MODEL.md',
          'Fitness ' + id + ' protects ' + invMatch[1] +
            ', absent from SECURITY_MODEL.md',
          'Restore the invariant, repoint the entry, or retire it.');
      }
    } else if (!/^invariant:\s*.{8,}$/i.test(protects) ||
        isPlaceholderValue(
          protects.replace(/^invariant:\s*/i, ''))) {
      errors.push(label + ': ' + id + ' needs "- Protects: ADR-0007", ' +
        '"- Protects: INV-3", or "- Protects: invariant: <text>"');
    }
    // Check: command: ... | script: <path> | reference: <path>
    const check = fields.check || '';
    const checkMatch = /^(command|script|reference):\s*(.+)$/.exec(check);
    if (!checkMatch) {
      errors.push(label + ': ' + id + ' needs "- Check: command: ...", ' +
        '"- Check: script: <path>", or "- Check: reference: <path>"');
      continue;
    }
    const [, kind, target] = checkMatch;
    entry.checkKind = kind;
    if (kind === 'script' || kind === 'reference') {
      const state = repoPathState(root, target.trim());
      if (state === 'invalid' || state === 'symlink') {
        errors.push(label + ': ' + id + ' check path must be a ' +
          'repo-relative regular file: ' + target.slice(0, 80));
      } else if (state !== 'file') {
        drift('fitness-missing-check',
          id + ' check target ' + target.trim() + ' exists',
          'Fitness ' + id + ' check target is missing: ' + target.trim(),
          'Restore the check, repoint the entry, or retire it with ' +
          'the decision it protected.');
      }
      // script:/reference: entries are never executed (only
      // command: node <script> runs): under --run-fitness they are
      // not-executed and the run is incomplete (exit 10), exactly
      // like npm checks — never a silent referenced pass. Without
      // --run-fitness they stay referenced.
      if (entry.status !== 'drift' && options.runFitness) {
        entry.status = 'not-executed';
        entry.notExecutedReason = 'only command: node <script> ' +
          'checks execute under --run-fitness — ' +
          'npm/script:/reference: checks are shape-validated only';
        entry.notExecutedAdvice =
          'rewrite as command: node <script> to execute it';
      }
      continue;
    }
    // command checks
    const command = target.trim();
    if (/^node\s+(?:--eval|-e|--print|-p)(?:=|\s|$)/.test(command)) {
      errors.push(label + ': ' + id + ' check command uses ' +
        'node --eval/-e; inline code is not a fitness check ' +
        'script — name a repo script instead');
      entry.status = 'not-executed';
      entry.notExecutedReason = 'the check was refused ' +
        '(see the error above)';
      entry.notExecutedAdvice =
        'fix the check as the error describes';
      continue;
    }
    // Package-manager script checks shape-validate against
    // package.json scripts, whichever manager spells them:
    // npm run <name>/npm test, pnpm run <name>/pnpm <name>/
    // pnpm test, yarn run <name>/yarn <name>/yarn test, and
    // bun run <name> (bun test is bun's own test runner, not
    // the package.json test script, so it stays an unknown
    // shape below). A bare pnpm/yarn subcommand that is the
    // manager's own verb (install, add, dlx, ...) is not a
    // script name and likewise stays unknown, never drift
    // against a same-named script it would not run.
    const RESERVED_PM = new Set(['install', 'add', 'remove', 'rm',
      'dlx', 'exec', 'create', 'init', 'publish', 'pack', 'audit',
      'outdated', 'update', 'upgrade', 'link', 'unlink', 'why',
      'list', 'info', 'config', 'cache', 'version', 'workspace',
      'workspaces', 'set', 'plugin', 'node', 'store', 'fetch',
      'prune', 'rebuild', 'root', 'bin', 'env', 'setup', 'deploy',
      'import', 'patch', 'run', 'test']);
    const pmRun = /^(npm|pnpm|yarn|bun)\s+run\s+([A-Za-z0-9:_-]+)$/
      .exec(command);
    const pmBare = /^(npm|pnpm|yarn)\s+([A-Za-z0-9:_-]+)$/
      .exec(command);
    const npmMatch = pmRun || (pmBare &&
      (pmBare[2] === 'test' ||
        (pmBare[1] !== 'npm' && !RESERVED_PM.has(pmBare[2])))
      ? pmBare : null);
    const nodeMatch = /^node\s+(\S+\.(?:js|mjs|cjs))((?:\s+\S+)*)$/
      .exec(command);
    if (npmMatch) {
      const scripts = packageScripts(root);
      const manager = npmMatch[1];
      const scriptName = npmMatch[2];
      if (!scripts || typeof scripts[scriptName] !== 'string') {
        drift('fitness-missing-check',
          id + ' check "' + command +
            '" exists in package.json scripts',
          'Fitness ' + id + ' check names a missing ' + manager +
            ' script: ' + scriptName,
          'Restore the script, repoint the entry, or retire it.');
      }
      // Package-manager commands are never executed by
      // --run-fitness (only node <script> runs, no shell):
      // under --run-fitness they are not-executed and the run
      // is incomplete (exit 10), never a silent pass. Without
      // --run-fitness they are referenced.
      entry.status = entry.status === 'drift' ? 'drift'
        : options.runFitness ? 'not-executed' : 'referenced';
      if (entry.status === 'not-executed') {
        entry.notExecutedReason = 'only command: node <script> ' +
          'checks execute under --run-fitness — ' +
          manager + '/script:/reference: checks are ' +
          'shape-validated only';
        entry.notExecutedAdvice =
          'rewrite as command: node <script> to execute it';
      }
    } else if (nodeMatch) {
      const state = repoPathState(root, nodeMatch[1]);
      if (state === 'invalid' || state === 'symlink') {
        errors.push(label + ': ' + id + ' command script must be a ' +
          'repo-relative regular file: ' + nodeMatch[1]);
      } else if (state !== 'file') {
        drift('fitness-missing-check',
          id + ' check script ' + nodeMatch[1] + ' exists',
          'Fitness ' + id + ' check script is missing: ' + nodeMatch[1],
          'Restore the check, repoint the entry, or retire it with ' +
          'the decision it protected.');
      } else if (nodeMatch[2].trim().split(/\s+/).filter(Boolean)
          .some((arg) => {
            // Args escaping the repo (--root=/etc, --out=../../,
            // bare /etc or ../x) are refused at validation time,
            // not only when --run-fitness would execute them.
            const value = arg.includes('=')
              ? arg.slice(arg.indexOf('=') + 1) : arg;
            return value.startsWith('/') ||
              value.split('/').includes('..') ||
              /^[A-Za-z]:[\\/]/.test(value);
          })) {
        entry.status = 'not-executed';
        entry.notExecutedReason = 'the check was refused ' +
          '(see the error above)';
        entry.notExecutedAdvice =
          'fix the check as the error describes';
        errors.push(label + ': ' + id + ' command args escape ' +
          'the repository (--root=/etc, --out=../../ class); ' +
          'refusing the check');
      } else if (options.runFitness) {
        const args = nodeMatch[2].trim()
          ? nodeMatch[2].trim().split(/\s+/) : [];
        if (args.some((arg) => !/^[A-Za-z0-9._\-/:=]+$/.test(arg))) {
          entry.status = 'not-executed';
          entry.notExecutedReason = 'the check was refused ' +
            '(see the error above)';
          entry.notExecutedAdvice =
            'fix the check as the error describes';
          errors.push(label + ': ' + id + ' command args are not in ' +
            'the safe set; refusing to execute');
        } else {
          try {
            // Scrubbed environment: no inherited tokens/secrets.
            const env = {};
            for (const key of ['PATH', 'HOME', 'LANG', 'LC_ALL', 'TZ',
              'SystemRoot', 'TEMP', 'TMP']) {
              if (process.env[key] !== undefined) env[key] = process.env[key];
            }
            execFileSync(process.execPath,
              [path.join(root, nodeMatch[1]), ...args],
              { cwd: root, timeout: 120000, maxBuffer: 4 * 1024 * 1024,
                env, stdio: ['ignore', 'pipe', 'pipe'] });
            if (entry.status !== 'drift') entry.status = 'passed';
          } catch (error) {
            entry.status = 'failed';
            findings.push(fitnessFinding('fitness-check-failed', mode,
              id + ' ' + entry.name,
              id + ' check passes: ' + command,
              'Fitness ' + id + ' check failed: ' + command +
                ' (exit ' + (error.status === null || error.status ===
                  undefined ? 'timeout/signal' : error.status) + ')',
              'The protected decision or invariant no longer holds, ' +
              'or the check itself is broken; either way the drift ' +
              'is real until distinguished.',
              'Fix the drift, or supersede the decision and update ' +
              'the registry in the same change.'));
          }
        }
      }
    } else {
      // Unknown command shape (curl ... | sh, make ...,
      // node check.ts — only .js/.mjs/.cjs node scripts are
      // an executable/shape-validated form, so a TypeScript
      // check gaps here until it is compiled or wrapped):
      // its existence/shape cannot be validated like
      // node/package-manager checks, so it is a named gap
      // (not-executed, exit 10) with or without
      // --run-fitness — never a referenced clean pass.
      // The gap wording is mode-accurate: plain validate must
      // not blame a --run-fitness flag that is not in use.
      entry.status = 'not-executed';
      if (options.runFitness) {
        entry.notExecutedReason = 'only command: node <script> ' +
          'checks execute under --run-fitness, and this command ' +
          'shape is neither executed nor shape-validated';
        entry.notExecutedAdvice =
          'rewrite as command: node <script> to execute it';
      } else {
        entry.notExecutedReason = 'plain validate mode does ' +
          'not execute checks, and this command shape cannot ' +
          'be shape-validated like command: node <script>, ' +
          'npm, script:, or reference: checks' +
          ' (pnpm/yarn/bun script checks likewise; ' +
          'node <check>.ts is not a validated form)';
        entry.notExecutedAdvice = 'rewrite it as a shape ' +
          'validate can check (command: node <script>, ' +
          'npm run <name>/npm test, pnpm/yarn/bun script ' +
          'forms, script: <path>, or reference: <path>)';
      }
    }
  }
  if (entries.length === 0 && errors.length === 0) {
    errors.push(label + ': registry has zero fitness entries; an ' +
      'empty registry protects nothing');
  }
  // An accepted ADR protected only by tracked reference/script
  // entries is protected by a check that neither gates nor runs:
  // honesty gap / not-executed (exit 10), never a clean pass.
  // A blocking entry, or a command entry, protecting the same ADR
  // clears this; tracked/reference protection of a plain
  // invariant stays referenced-clean (existing registry shape).
  if (adrs) {
    for (const [adrId, status] of [...adrs.entries()].sort()) {
      if (status !== 'accepted') continue;
      const protections = adrProtections.get(adrId) || [];
      if (protections.length && protections.every((entry) =>
        entry.mode === 'tracked' &&
        ['reference', 'script'].includes(entry.checkKind))) {
        for (const entry of protections) {
          if (entry.status !== 'drift') entry.status = 'not-executed';
          entry.weakProtection = true;
        }
        gaps.push('fitness protection for accepted ' + adrId +
          ' is tracked reference only (' +
          protections.map((entry) => entry.id).join(', ') +
          '); a non-gating, non-executed reference does not ' +
          'confirm the decision — add a blocking or command check');
      }
    }
  }
  // An accepted ADR with no fitness entry protecting it has a
  // confirmation section nobody runs: that is a finding, not a pass.
  if (adrs) {
    for (const [adrId, status] of [...adrs.entries()].sort()) {
      if (status === 'accepted' && !protectedAdrs.has(adrId)) {
        findings.push(fitnessFinding('fitness-adr-unconfirmed',
          'blocking', adrId,
          adrId + ' (accepted) is protected by a fitness entry',
          'Accepted ' + adrId + ' has no fitness confirmation check',
          'The ADR states how the decision is confirmed, but no ' +
          'registry entry runs or references that check, so the ' +
          'decision can rot silently.',
          'Add a fitness entry protecting ' + adrId + ' whose check ' +
          'is the ADR confirmation, or supersede the ADR.'));
      }
    }
  }
  return { entries, errors, findings, gaps };
}

const VALIDATORS = {
  context: (label, text, errors) =>
    validateC4(label, text, /c4 context/i, errors),
  container: (label, text, errors) =>
    validateC4(label, text, /c4 container/i, errors),
  scenarios: validateScenarios,
  reliability: validateReliability,
  arc42: validateArc42,
};

function validateNotes(root, options = {}) {
  const required = options.required === undefined
    ? DEFAULT_REQUIRED : options.required;
  // An explicitly empty required set (--require=, / --require '')
  // gates on nothing: invalid usage (64), never a clean validate
  // that inspected only optional notes or nothing at all.
  if (!Array.isArray(required) || required.length === 0) {
    throw new Invalid('--require must name at least one note (' +
      Object.keys(NOTES).join(', ') + '); an empty required set ' +
      'inspects nothing and cannot validate clean');
  }
  for (const name of required) {
    if (!NOTES[name]) throw new Invalid('unknown note: ' + name);
  }
  let stat;
  try {
    stat = fs.statSync(root);
  } catch (_) {
    throw new Invalid('root does not exist: ' + root);
  }
  if (!stat.isDirectory()) throw new Invalid('root is not a directory: ' + root);
  const errors = [];
  const gaps = [];
  const inspected = [];
  // arc42 drawer is optional, but validated when present: an
  // unvalidated drawer is where stale architecture goes to hide.
  const loupeDir = path.join(root, '.loupe');
  try {
    if (fs.lstatSync(loupeDir).isSymbolicLink()) {
      throw new Invalid('.loupe must not be a symlink');
    }
  } catch (error) {
    if (error instanceof Invalid) throw error;
    // Missing .loupe: every required note is a gap below.
  }
  const wanted = [...new Set([...required, 'arc42', 'fitness'])];
  let fitness = null;
  for (const name of wanted) {
    const rel = NOTES[name];
    const text = readNote(root, rel);
    if (text === null) {
      if (required.includes(name)) {
        gaps.push(rel + ' is missing (required design note not inspected)');
      }
      continue;
    }
    inspected.push(rel);
    // Sections, bullets, headings, and the Mermaid fence are
    // parsed from comment-stripped text: a note that exists only
    // inside <!-- ... --> is missing, not valid.
    const visible = stripHtmlComments(text);
    checkNoNumericScoring(errors, rel, visible);
    if (name === 'fitness') {
      fitness = parseFitness(root, visible,
        { runFitness: Boolean(options.runFitness) });
      errors.push(...fitness.errors);
      gaps.push(...(fitness.gaps || []));
    } else {
      VALIDATORS[name](rel, visible, errors);
    }
  }
  if (inspected.length === 0) {
    gaps.push('zero design notes inspected');
  }
  const findings = fitness ? fitness.findings : [];
  const blocking = findings.some((f) => f.fitnessMode === 'blocking');
  const notExecuted = fitness
    ? fitness.entries.filter((e) => e.status === 'not-executed' &&
        !e.weakProtection)
    : [];
  for (const entry of notExecuted) {
    // Mode-accurate reason recorded where the entry became
    // not-executed; the fallback likewise never names
    // --run-fitness in a plain validate run.
    const reason = entry.notExecutedReason ||
      (options.runFitness
        ? 'only command: node <script> checks execute under ' +
          '--run-fitness'
        : 'plain validate mode does not execute checks');
    const advice = entry.notExecutedAdvice ||
      'rewrite as command: node <script> to execute it';
    gaps.push('fitness ' + entry.id + ' check was not executed (' +
      entry.check + '); ' + reason + ' and gap (exit 10) here ' +
      'rather than passing; ' + advice);
  }
  return {
    ok: errors.length === 0 && gaps.length === 0 && findings.length === 0,
    complete: gaps.length === 0,
    inspected,
    gaps,
    errors,
    findings,
    ...(fitness ? { fitness: { entries: fitness.entries } } : {}),
    exitCode: errors.length ? 64 : blocking ? 1
      : (gaps.length || findings.length) ? 10 : 0,
  };
}

const GOOD_CONTEXT = [
  '# C4 Context', '',
  '```mermaid', 'flowchart LR',
  '  User[User] -->|HTTPS| App[App]',
  '  App -->|API| Vendor[Vendor]',
  '```', '',
  '## Elements',
  '- User (person) — evidence: docs/product.md:4',
  '- App (system) — evidence: src/server.js:1',
  '- Vendor (external) — uncertain: contract not inspected yet', '',
  '## Relationships',
  '- User -> App: HTTPS — evidence: src/server.js:12',
  '- App -> Vendor: API calls — evidence: src/vendor.js:8', '',
  '## Modelling uncertainty',
  '- Vendor internals and limits are not inspected.',
  '',
].join('\n');

const GOOD_CONTAINER = GOOD_CONTEXT
  .replace('# C4 Context', '# C4 Container')
  .replace('App (system)', 'API (container: Node service)')
  .replace('Vendor (external) — uncertain: contract not inspected yet',
    'DB (container: Postgres) — evidence: db/schema.sql:1');

const GOOD_SCENARIOS = [
  '# Quality scenarios', '',
  ...[1, 2, 3].flatMap((n) => [
    '## QS-' + n + ' Scenario ' + n,
    '- Source: operator',
    '- Stimulus: dependency fails',
    '- Artifact: checkout flow',
    '- Environment: production peak',
    '- Response: degrade to queued writes',
    '- Response measure: 99% of checkouts complete within 2 s',
    '',
  ]),
].join('\n');

const GOOD_RELIABILITY = [
  '# Reliability', '',
  '- Profile: single-region web service, paid tier',
  '- Critical flows: checkout, nightly reconciliation',
  '- State owner: orders service owns order state',
  '- Invariants: one authoritative store per order', '',
  '## FMEA-lite',
  '- Checkout | Failure mode: payment dependency down | Cause: vendor ' +
    'outage | Effect: checkout stalls | Prevention: timeout + queue | ' +
    'Detection: symptom alert on checkout success | Recovery: replay ' +
    'queued writes | Blast radius: checkout only', '',
  '## Capacity, quota and cost cliffs',
  '- Resource: CI minutes | Limit: 2000/month | Current/estimate: ' +
    '900/month | Time to exhaust: ~2 months at current growth | ' +
    'Decision/trigger: alert at 80%, revisit runner choice', '',
  '## Data flow and consistency',
  '- Authoritative: orders table',
  '- Derived: search index, rebuilt nightly',
  '- Transaction boundary: order + payment row in one transaction',
  '- Dual writes: none; index derives from orders',
  '- Ordering: per-order sequence number',
  '- Idempotency: client-supplied key, stored with the order',
  '- Reconciliation: nightly job alarms on divergence',
  '- Deletion propagation: tombstone, index purge within 24 h',
  '- Crash between steps: outbox row commits with the order', '',
  '## Migration and rollout',
  '- Expand: add nullable column',
  '- Backfill: resumable batches of 1000, checkpointed',
  '- Verify: row counts and checksums match',
  '- Switch: flag read path, owner named, expires in 30 days',
  '- Contract: drop old column after one release',
  '- Rollback or roll-forward: roll forward; old column kept until contract',
  '',
  '## Operability (PRR-lite)',
  '- SLI: checkout success ratio',
  '- Symptom alert: success ratio below 99% for 10 min',
  '- Runbook: docs/runbooks/checkout.md',
  '- Restore drill: quarterly, last 2026-11-01, timed',
  '- Quota alert: CI minutes at 80%',
  '- Owner: platform on-call',
  '',
].join('\n');

const GOOD_FITNESS = [
  '# Fitness functions', '',
  '## FF-1 Zero runtime dependencies',
  '- Protects: invariant: scripts use Node builtins only',
  '- Check: command: node scripts/fitness-check.js',
  '- Mode: blocking', '',
  '## FF-2 Docs stay linked',
  '- Protects: invariant: every doc is linked from the README',
  '- Check: reference: README.md',
  '- Mode: tracked', '',
].join('\n');

function writeGoodSet(root) {
  fs.mkdirSync(path.join(root, '.loupe'), { recursive: true });
  fs.writeFileSync(path.join(root, NOTES.context), GOOD_CONTEXT);
  fs.writeFileSync(path.join(root, NOTES.container), GOOD_CONTAINER);
  fs.writeFileSync(path.join(root, NOTES.scenarios), GOOD_SCENARIOS);
  fs.writeFileSync(path.join(root, NOTES.reliability), GOOD_RELIABILITY);
}

function selfTest() {
  const checks = [];
  const check = (name, ok) => checks.push({ name, ok: Boolean(ok) });
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-notes-'));
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-notes-empty-'));
  try {
    writeGoodSet(root);
    const good = validateNotes(root);
    check('complete note set validates', good.ok && good.inspected.length === 4);
    check('empty root is incomplete, zero inspected',
      !validateNotes(empty).complete &&
      validateNotes(empty).gaps.some((g) => g.includes('zero')));

    fs.writeFileSync(path.join(root, NOTES.context),
      GOOD_CONTEXT.replace(' — evidence: src/server.js:1', ''));
    check('uncited C4 element is invalid',
      validateNotes(root).errors.some((e) => e.includes('evidence')));
    fs.writeFileSync(path.join(root, NOTES.context), GOOD_CONTEXT);

    fs.writeFileSync(path.join(root, NOTES.scenarios),
      GOOD_SCENARIOS.replace('99% of checkouts complete within 2 s',
        'fast enough'));
    check('unmeasurable response measure is invalid',
      validateNotes(root).errors.some((e) => e.includes('measurable')));
    fs.writeFileSync(path.join(root, NOTES.scenarios), GOOD_SCENARIOS);

    fs.writeFileSync(path.join(root, NOTES.reliability),
      GOOD_RELIABILITY.replace('- State owner: orders service owns order state\n', ''));
    check('missing reliability header field is invalid',
      validateNotes(root).errors.some((e) => e.includes('State owner')));
    fs.writeFileSync(path.join(root, NOTES.reliability),
      GOOD_RELIABILITY + '\nRPN: 120\n');
    check('numeric RPN is rejected',
      validateNotes(root).errors.some((e) => e.includes('RPN')));
    fs.writeFileSync(path.join(root, NOTES.reliability), GOOD_RELIABILITY);

    fs.rmSync(path.join(root, NOTES.container));
    const partial = validateNotes(root);
    check('missing required note is a gap, not clean',
      !partial.complete && partial.errors.length === 0);
    check('--require scopes the gate',
      validateNotes(root, { required: ['context'] }).ok);

    // Fitness registry: referenced clean, run passes, drift gates.
    fs.mkdirSync(path.join(root, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(root, 'scripts', 'fitness-check.js'),
      'process.exit(0);\n');
    fs.writeFileSync(path.join(root, 'README.md'), '# fixture\n');
    fs.writeFileSync(path.join(root, NOTES.fitness), GOOD_FITNESS);
    const fitOpts = { required: ['fitness'] };
    check('fitness registry validates referenced',
      validateNotes(root, fitOpts).ok);
    const ran = validateNotes(root, { ...fitOpts, runFitness: true });
    check('--run-fitness executes node checks; reference entries ' +
      'are not-executed (exit 10), never a silent pass',
      ran.fitness.entries[0].status === 'passed' &&
      ran.fitness.entries[1].status === 'not-executed' &&
      ran.exitCode === 10);
    fs.writeFileSync(path.join(root, 'scripts', 'fitness-check.js'),
      'process.exit(3);\n');
    const failedRun = validateNotes(root,
      { ...fitOpts, runFitness: true });
    check('failed blocking fitness check exits 1 with fingerprint',
      failedRun.exitCode === 1 && failedRun.findings.some((f) =>
        f.ruleId === 'fitness-check-failed' &&
        /^loupe-design-[0-9a-f]{16}$/.test(f.id)));
    fs.rmSync(path.join(root, 'scripts', 'fitness-check.js'));
    check('missing check script is blocking drift',
      validateNotes(root, fitOpts).exitCode === 1);
    fs.writeFileSync(path.join(root, 'scripts', 'fitness-check.js'),
      'process.exit(0);\n');
    fs.mkdirSync(path.join(root, '.loupe', 'decisions'),
      { recursive: true });
    fs.writeFileSync(path.join(root, '.loupe', 'decisions',
      '0007-one-store.md'),
      '# ADR-0007: One store\nStatus: accepted\n' +
      '## Confirmation\nReconciliation reports zero divergence.\n');
    check('accepted ADR with no fitness entry is a finding',
      validateNotes(root, fitOpts).findings.some((f) =>
        f.ruleId === 'fitness-adr-unconfirmed'));
    fs.writeFileSync(path.join(root, NOTES.fitness),
      GOOD_FITNESS.replace(
        'invariant: scripts use Node builtins only', 'ADR-0007'));
    check('protecting the ADR clears the finding',
      validateNotes(root, fitOpts).ok);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(empty, { recursive: true, force: true });
  }
  const failed = checks.filter((c) => !c.ok);
  return { ok: failed.length === 0, checks };
}

const USAGE = 'usage: design-notes.js validate --root <dir> ' +
  '[--json] [--require context,container,scenarios,reliability,' +
  'arc42,fitness] [--allow-partial] ' +
  '[--run-fitness --i-trust-this-repo] | --self-test';

function main(argv) {
  let root = '.';
  let json = false;
  let allowPartial = false;
  let runFitness = false;
  let trustRepo = false;
  let required = DEFAULT_REQUIRED;
  const gated = cliGate(argv, {
    valueFlags: ['--root', '--require'],
    boolFlags: ['--json', '--allow-partial', '--run-fitness',
      '--i-trust-this-repo'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  const args = [...gated.args];
  if (args[0] === 'validate') args.shift();
  if (args.length === 1 && args[0] === '--self-test') {
    const result = selfTest();
    console.log(JSON.stringify(result, null, 2));
    return result.ok ? 0 : 1;
  }
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--json') json = true;
    else if (arg === '--allow-partial') allowPartial = true;
    else if (arg === '--run-fitness') runFitness = true;
    else if (arg === '--i-trust-this-repo') trustRepo = true;
    else if (arg === '--root') { root = args[i + 1]; i += 1; }
    else if (arg === '--require') {
      required = args[i + 1].split(',').map((s) => s.trim())
        .filter(Boolean);
      i += 1;
    } else {
      console.error(USAGE);
      return 64;
    }
  }
  if (runFitness && !trustRepo) {
    console.error('design-notes: --run-fitness executes only ' +
      'command: node <script> checks named by this repo\'s fitness ' +
      'registry (npm/script:/reference: checks are shape-validated ' +
      'only and gap, exit 10 — they never execute; ' +
      'pnpm/yarn/bun script checks likewise). Re-run with ' +
      '--i-trust-this-repo only if you trust this repo\'s code.');
    return 64;
  }
  if (runFitness) {
    console.error('design-notes: WARNING --run-fitness executes ' +
      'only command: node <script> fitness checks from ' +
      path.resolve(root) + ' (trusted-repo mode, scrubbed ' +
      'environment); npm/script:/reference: checks are ' +
      'shape-validated only and gap (exit 10), never executed ' +
      '(pnpm/yarn/bun script checks likewise)');
  }
  try {
    if (symlinkedRoot(root)) {
      console.error('design-notes: --root is a symlink ' +
        '(or traverses one); refusing to follow it ' +
        '(pass the real directory)');
      return 64;
    }
    fs.lstatSync(path.resolve(root));
  } catch (error) {
    if (error && error.code === 'ENOENT') {
      console.error('design-notes: --root does not exist');
      return 64;
    }
    throw error;
  }
  try {
    const report = validateNotes(root, { required, runFitness });
    if (json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log('design-notes: inspected ' + report.inspected.length +
        ' note(s)' + (report.complete ? '' : ' (INCOMPLETE)'));
      for (const gap of report.gaps) console.log('gap: ' + gap);
      for (const error of report.errors) console.log('invalid: ' + error);
      for (const finding of report.findings) {
        console.log('drift [' + finding.fitnessMode + '] ' +
          finding.id + ' ' + finding.title);
      }
    }
    if (report.errors.length > 0) return 64;
    if (report.findings.some((f) => f.fitnessMode === 'blocking')) return 1;
    if (report.findings.length > 0) return 10;
    if (report.fitness && report.fitness.entries
      .some((e) => e.status === 'not-executed')) return 10;
    if (!report.complete) {
      return allowPartial && report.inspected.length > 0 ? 0 : 10;
    }
    return 0;
  } catch (error) {
    if (error instanceof Invalid) {
      console.error('design-notes: invalid: ' + error.message);
      return 64;
    }
    throw error;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = {
  validateNotes, parseFitness, selfTest, stripHtmlComments,
  stripCommentsAndFences, isPlaceholderValue,
  NOTES, DEFAULT_REQUIRED,
  ARC42_SECTIONS, Invalid, main,
};
