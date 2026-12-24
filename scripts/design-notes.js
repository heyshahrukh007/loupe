#!/usr/bin/env node
'use strict';

// Design-notes validator: checks the committed architecture notes a
// Loupe design/architecture run maintains under .loupe/ —
//   .loupe/c4-context.md       C4 level 1 (system context, Mermaid)
//   .loupe/c4-container.md     C4 level 2 (containers, Mermaid)
//   .loupe/quality-scenarios.md  3-5 measurable quality scenarios
//   .loupe/reliability.md      reliability-pack header + sections
//   .loupe/architecture-notes.md  optional arc42-style drawer
//   node scripts/design-notes.js validate --root . [--json]
//     [--require context,container,scenarios,reliability]
//     [--allow-partial]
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
// Exit codes: 0 valid, 1 unused (reserved for gates), 10 incomplete
// (required note missing, zero notes inspected), 64 invalid
// usage/input. Zero dependencies, symlinks never followed.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const MAX_BYTES = 256 * 1024;
const CONTROL_OR_BIDI = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;

class Invalid extends Error {}

const NOTES = {
  context: '.loupe/c4-context.md',
  container: '.loupe/c4-container.md',
  scenarios: '.loupe/quality-scenarios.md',
  reliability: '.loupe/reliability.md',
  arc42: '.loupe/architecture-notes.md',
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
  return body.split('\n')
    .filter((line) => /^\s*[-*]\s+\S/.test(line))
    .map((line) => line.replace(/^\s*[-*]\s+/, '').trim());
}

function isJustifiedNa(text) {
  const match = text.match(/^N\/A\s*[:—-]\s*(.+)$/i);
  return Boolean(match) && match[1].trim().length >= 12 &&
    !/^(tbd|todo|none|n\/a)\.?$/i.test(match[1].trim());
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

function hasEvidenceOrUncertainty(line) {
  const evidence = line.match(/\bevidence\s*:\s*(\S.*)$/i);
  if (evidence && !/^(tbd|todo|unknown|none)\b/i.test(evidence[1].trim())) {
    return true;
  }
  const uncertain = line.match(/\buncertain\s*:\s*(\S.*)$/i);
  return Boolean(uncertain) && uncertain[1].trim().length >= 8;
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
      } else if (field === 'Response measure' && !/\d/.test(match[1])) {
        errors.push(label + ': ' + idMatch[1] + ' response measure ' +
          'must be measurable (carry a number, bound, or count): ' +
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
        /^(tbd|todo|unknown|none)\.?$/i.test(match[1].trim())) {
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
    } else if (/^Omitted\b/i.test(body) &&
        !/^Omitted\s*[:—-]\s*.{12,}/is.test(body)) {
      errors.push(label + ': omitted arc42 section ' + (index + 1) +
        ' needs a reason after "Omitted:"');
    }
  });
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
  const required = options.required || DEFAULT_REQUIRED;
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
  const wanted = [...new Set([...required, 'arc42'])];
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
    checkNoNumericScoring(errors, rel, text);
    VALIDATORS[name](rel, text, errors);
  }
  if (inspected.length === 0) {
    gaps.push('zero design notes inspected');
  }
  return {
    ok: errors.length === 0 && gaps.length === 0,
    complete: gaps.length === 0,
    inspected,
    gaps,
    errors,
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
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(empty, { recursive: true, force: true });
  }
  const failed = checks.filter((c) => !c.ok);
  return { ok: failed.length === 0, checks };
}

function main(argv) {
  let root = '.';
  let json = false;
  let allowPartial = false;
  let required = DEFAULT_REQUIRED;
  const args = [...argv];
  if (args[0] === 'validate') args.shift();
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--self-test') {
      const result = selfTest();
      console.log(JSON.stringify(result, null, 2));
      return result.ok ? 0 : 1;
    } else if (arg === '--json') json = true;
    else if (arg === '--allow-partial') allowPartial = true;
    else if (arg === '--root' || arg === '--require') {
      if (i + 1 >= args.length) {
        console.error('design-notes: ' + arg + ' needs a value');
        return 64;
      }
      if (arg === '--root') root = args[i + 1];
      else required = args[i + 1].split(',').map((s) => s.trim()).filter(Boolean);
      i += 1;
    } else {
      console.error('usage: design-notes.js validate --root <dir> ' +
        '[--json] [--require context,container,scenarios,reliability] ' +
        '[--allow-partial] | --self-test');
      return 64;
    }
  }
  try {
    const report = validateNotes(root, { required });
    if (json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log('design-notes: inspected ' + report.inspected.length +
        ' note(s)' + (report.complete ? '' : ' (INCOMPLETE)'));
      for (const gap of report.gaps) console.log('gap: ' + gap);
      for (const error of report.errors) console.log('invalid: ' + error);
    }
    if (report.errors.length > 0) return 64;
    if (!report.complete) return allowPartial ? 0 : 10;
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
  validateNotes, selfTest, NOTES, DEFAULT_REQUIRED, ARC42_SECTIONS, Invalid,
};
