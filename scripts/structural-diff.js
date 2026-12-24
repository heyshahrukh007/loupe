#!/usr/bin/env node
'use strict';

// Structural baseline diff: what changed about the shape of the
// system between two snapshots — new entry points, weakened auth
// classification, new boundary crossings, coupling trend. Each new
// entry point or crossing is an incremental-audit trigger: the
// surface grew, so the audit scope grows with it, instead of the
// change slipping in under a baseline taken before it existed.
//
//   node scripts/structural-diff.js snapshot --root <repo>
//        [--out .loupe/structural-baseline.json]
//   node scripts/structural-diff.js diff --old <before.json>
//        --new <after.json> [--json]
//   node scripts/structural-diff.js --self-test
//
// A snapshot composes the entry-point inventory
// (scripts/entry-points.js) and the boundary report
// (scripts/boundaries.js): entry points (label/kind/classification/
// file), confirmed boundary/cycle findings (ruleId/component/
// invariant identity, not wording), and per-module Ca/Ce/Instability.
// Snapshots list attack surface: keep them private like other
// .loupe/ baselines, never commit or share them.
//
// Exit codes: snapshot 0 written (10 when the underlying scans had
// gaps or zero inspected), diff 0 no triggers, 1 triggers present
// (new entry point, weakened classification, new crossing), 10
// incomplete (either snapshot has gaps / zero inspected), 64
// invalid usage/input. Zero dependencies.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { inventoryEntryPoints } = require('./entry-points');
const { checkBoundaries, couplingTrend } = require('./boundaries');
const { writeFileAtomic } = require('./atomic-file');

const MAX_BYTES = 16 * 1024 * 1024;
const CONTROL_OR_BIDI = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;
// Stronger classification = higher rank; a drop is a weakening
// trigger. review-required ranks with unauthenticated: unknown auth
// is not stronger than none.
const CLASS_RANK = {
  unauthenticated: 0, 'review-required': 0, authenticated: 1,
  'owner-scoped': 2, internal: 2, admin: 3,
};

class Invalid extends Error {}

function cleanText(value) {
  return String(value).replace(new RegExp(CONTROL_OR_BIDI.source, 'gu'), '?')
    .slice(0, 500);
}

function snapshotStructural(root, options = {}) {
  const inventory = inventoryEntryPoints(root);
  const boundaries = checkBoundaries(root, options.boundaries || {});
  const gaps = [
    ...inventory.gaps.map((gap) => ({ scope: 'entry-points',
      reason: cleanText(gap.reason || gap.scope || 'gap') })),
    ...boundaries.gaps.map((gap) => ({ scope: 'boundaries',
      reason: cleanText(gap.reason || gap.scope || 'gap') })),
  ];
  return {
    version: 1,
    kind: 'structural-baseline',
    generatedAt: (options.now || new Date()).toISOString(),
    filesInspected: {
      entryPoints: inventory.filesInspected,
      boundaries: boundaries.filesInspected,
    },
    entryPoints: inventory.entryPoints.map((entry) => ({
      label: cleanText(entry.label),
      kind: cleanText(entry.kind),
      classification: cleanText(entry.classification),
      file: cleanText(entry.file),
    })).sort((a, b) => a.label.localeCompare(b.label) ||
      a.file.localeCompare(b.file)),
    boundaryFindings: boundaries.findings
      .filter((finding) => finding.verdict === 'confirmed')
      .map((finding) => ({
        ruleId: cleanText(finding.ruleId),
        component: cleanText(finding.component),
        invariant: cleanText(finding.invariant),
      })).sort((a, b) => a.ruleId.localeCompare(b.ruleId) ||
        a.component.localeCompare(b.component)),
    modules: boundaries.metrics.modules.map((mod) => ({
      module: mod.module, ca: mod.ca, ce: mod.ce,
      instability: mod.instability,
    })),
    gaps,
  };
}

function validateSnapshot(doc, label) {
  const errors = [];
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return [label + ': snapshot must be a JSON object'];
  }
  if (doc.version !== 1) errors.push(label + ': version must be 1');
  if (doc.kind !== 'structural-baseline') {
    errors.push(label + ': kind must be "structural-baseline"');
  }
  for (const field of ['entryPoints', 'boundaryFindings', 'modules',
    'gaps']) {
    if (!Array.isArray(doc[field])) {
      errors.push(label + ': ' + field + ' must be an array');
    } else if (doc[field].length > 50000) {
      errors.push(label + ': ' + field + ' is unreasonably large');
    }
  }
  for (const field of ['boundaryFindings', 'modules', 'gaps']) {
    if (Array.isArray(doc[field]) && doc[field].some((entry) =>
      !entry || typeof entry !== 'object' || Array.isArray(entry))) {
      errors.push(label + ': ' + field + ' entries must be objects');
    }
  }
  if (Array.isArray(doc.boundaryFindings) &&
      doc.boundaryFindings.some((f) => f &&
        (typeof f.ruleId !== 'string' ||
         typeof f.component !== 'string' ||
         typeof f.invariant !== 'string'))) {
    errors.push(label + ': boundaryFindings need ruleId/component/' +
      'invariant strings');
  }
  if (Array.isArray(doc.entryPoints)) {
    for (const entry of doc.entryPoints) {
      if (!entry || typeof entry.label !== 'string' ||
          typeof entry.classification !== 'string' ||
          !Object.hasOwn(CLASS_RANK, entry.classification)) {
        errors.push(label + ': entryPoints need label + a known ' +
          'classification');
        break;
      }
    }
  }
  return errors;
}

function entryKey(entry) {
  return entry.kind + '|' + entry.label;
}
function crossingKey(finding) {
  return finding.ruleId + '|' + finding.component + '|' +
    finding.invariant;
}

function diffStructural(oldDoc, newDoc) {
  const errors = [...validateSnapshot(oldDoc, 'old'),
    ...validateSnapshot(newDoc, 'new')];
  if (errors.length) throw new Invalid(errors.join('; '));
  const oldEntries = new Map(oldDoc.entryPoints.map((e) =>
    [entryKey(e), e]));
  const newEntries = new Map(newDoc.entryPoints.map((e) =>
    [entryKey(e), e]));
  const newEntryPoints = [...newEntries.entries()]
    .filter(([key]) => !oldEntries.has(key)).map(([, e]) => e);
  const removedEntryPoints = [...oldEntries.entries()]
    .filter(([key]) => !newEntries.has(key)).map(([, e]) => e);
  const weakened = [];
  const strengthened = [];
  for (const [key, entry] of newEntries) {
    const before = oldEntries.get(key);
    if (!before) continue;
    const delta = CLASS_RANK[entry.classification] -
      CLASS_RANK[before.classification];
    if (delta < 0) {
      weakened.push({ label: entry.label, kind: entry.kind,
        from: before.classification, to: entry.classification,
        file: entry.file });
    } else if (delta > 0) {
      strengthened.push({ label: entry.label, kind: entry.kind,
        from: before.classification, to: entry.classification,
        file: entry.file });
    }
  }
  const oldCrossings = new Map(oldDoc.boundaryFindings.map((f) =>
    [crossingKey(f), f]));
  const newCrossings = new Map(newDoc.boundaryFindings.map((f) =>
    [crossingKey(f), f]));
  const addedCrossings = [...newCrossings.entries()]
    .filter(([key]) => !oldCrossings.has(key)).map(([, f]) => f);
  const resolvedCrossings = [...oldCrossings.entries()]
    .filter(([key]) => !newCrossings.has(key)).map(([, f]) => f);
  const trend = couplingTrend(oldDoc.modules, newDoc.modules);
  const triggers = [
    ...newEntryPoints.map((entry) => ({ kind: 'new-entry-point',
      detail: entry.label + ' (' + entry.classification + ') in ' +
        entry.file,
      action: 'incremental audit: classify auth, name invariants, ' +
        'add coverage unit before this surface is baselined' })),
    ...weakened.map((entry) => ({ kind: 'weakened-classification',
      detail: entry.label + ': ' + entry.from + ' -> ' + entry.to,
      action: 'incremental audit: prove the weaker gate is ' +
        'intended, or restore the stronger one' })),
    ...addedCrossings.map((finding) => ({ kind: 'new-boundary-crossing',
      detail: finding.ruleId + ' at ' + finding.component,
      action: 'incremental design review: the crossing is a ' +
        'confirmed design finding until fixed or accepted via ADR' })),
  ];
  const gaps = [...oldDoc.gaps.map((g) => ({ ...g, snapshot: 'old' })),
    ...newDoc.gaps.map((g) => ({ ...g, snapshot: 'new' }))];
  const zeroInspected = [oldDoc, newDoc].some((doc) =>
    !doc.filesInspected ||
    (doc.filesInspected.entryPoints === 0 &&
     doc.filesInspected.boundaries === 0));
  const exitCode = triggers.length ? 1
    : (gaps.length || zeroInspected) ? 10 : 0;
  return {
    version: 1,
    kind: 'structural-diff',
    triggers,
    newEntryPoints,
    removedEntryPoints,
    weakened,
    strengthened,
    addedCrossings,
    resolvedCrossings,
    couplingTrend: trend,
    gaps,
    zeroInspected,
    exitCode,
    limits: [
      'Entry-point identity is kind+label from a heuristic ' +
        'inventory; a renamed route reads as removed+new, which ' +
        'errs toward re-audit, never toward silence.',
      'Coupling trend is evidence, not a gate; only new surface, ' +
        'weakened classification, and new crossings trigger.',
    ],
  };
}

function readSnapshot(file, label) {
  let stat;
  try { stat = fs.lstatSync(file); } catch (_) {
    throw new Invalid(label + ' snapshot does not exist: ' + file);
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Invalid(label + ' snapshot must be a regular file');
  }
  if (stat.size > MAX_BYTES) {
    throw new Invalid(label + ' snapshot exceeds size cap');
  }
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    throw new Invalid(label + ' snapshot is not valid JSON');
  }
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-structural-'));
  try {
    fs.mkdirSync(path.join(root, 'src', 'domain'), { recursive: true });
    fs.mkdirSync(path.join(root, 'src', 'infra'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src', 'routes.js'),
      "router.post('/transfer', requireAuth, handler);\n");
    fs.writeFileSync(path.join(root, 'src', 'domain', 'order.js'),
      "import { helper } from './helper.js';\nexport const o = helper;\n");
    fs.writeFileSync(path.join(root, 'src', 'domain', 'helper.js'),
      'export const helper = 1;\n');
    fs.writeFileSync(path.join(root, 'src', 'infra', 'db.js'),
      'export const db = {};\n');
    const config = { version: 1, rules: [
      { id: 'domain-no-infra', from: 'src/domain/**',
        to: 'src/infra/**' }] };
    const before = snapshotStructural(root,
      { boundaries: { config } });
    // Grow the surface: new route + a boundary crossing.
    fs.writeFileSync(path.join(root, 'src', 'routes.js'),
      "router.post('/transfer', requireAuth, handler);\n" +
      "router.post('/admin/export', handler);\n");
    fs.writeFileSync(path.join(root, 'src', 'domain', 'order.js'),
      "import { db } from '../infra/db.js';\nexport const o = db;\n");
    const after = snapshotStructural(root, { boundaries: { config } });
    const diff = diffStructural(before, after);
    const same = diffStructural(before, before);
    const weakenedDoc = JSON.parse(JSON.stringify(before));
    weakenedDoc.entryPoints[0].classification = 'unauthenticated';
    const weakened = diffStructural(before, weakenedDoc);
    const checks = [
      ['snapshot captures entry points + modules',
        before.entryPoints.length >= 1 && before.modules.length >= 1],
      ['new entry point is a trigger',
        diff.triggers.some((t) => t.kind === 'new-entry-point')],
      ['new boundary crossing is a trigger',
        diff.triggers.some((t) => t.kind === 'new-boundary-crossing')],
      ['triggers exit 1', diff.exitCode === 1],
      ['identical snapshots: no triggers',
        same.triggers.length === 0],
      ['weakened classification triggers',
        weakened.triggers.some((t) =>
          t.kind === 'weakened-classification')],
      ['coupling trend present',
        diff.couplingTrend.modules.length >= 1],
    ];
    const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
    if (failed.length) {
      console.error('structural-diff self-test FAILED: ' +
        failed.join('; '));
      return 1;
    }
    console.log('structural-diff self-test: ok (' + checks.length +
      ' checks)');
    return 0;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function main(argv) {
  const args = [...argv];
  const command = args[0];
  if (command === '--self-test') return selfTest();
  if (!['snapshot', 'diff'].includes(command)) {
    console.error('usage: structural-diff.js snapshot --root <repo> ' +
      '[--out <file>] | diff --old <before.json> --new <after.json> ' +
      '[--json] | --self-test');
    return 64;
  }
  const options = {};
  for (let i = 1; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--json') { options.json = true; continue; }
    const key = { '--root': 'root', '--out': 'out', '--old': 'old',
      '--new': 'new' }[arg];
    if (!key || i + 1 >= args.length) {
      console.error('structural-diff: unknown or valueless flag ' + arg);
      return 64;
    }
    options[key] = args[i + 1];
    i += 1;
  }
  try {
    if (command === 'snapshot') {
      const root = path.resolve(options.root || '.');
      if (!fs.statSync(root).isDirectory()) {
        throw new Invalid('root is not a directory: ' + root);
      }
      const snapshot = snapshotStructural(root);
      const text = JSON.stringify(snapshot, null, 2) + '\n';
      if (options.out) {
        const target = path.resolve(options.out);
        try {
          if (fs.lstatSync(target).isSymbolicLink()) {
            throw new Invalid('refusing to write through a symlink');
          }
        } catch (error) {
          if (error instanceof Invalid) throw error;
        }
        fs.mkdirSync(path.dirname(target), { recursive: true });
        writeFileAtomic(target, text);
        console.error('structural-diff: snapshot ' +
          snapshot.entryPoints.length + ' entry point(s), ' +
          snapshot.boundaryFindings.length + ' crossing(s), ' +
          snapshot.gaps.length + ' gap(s) -> ' + options.out +
          ' (private: lists attack surface, do not commit)');
      } else {
        process.stdout.write(text);
      }
      return snapshot.gaps.length ? 10 : 0;
    }
    if (!options.old || !options.new) {
      console.error('structural-diff diff needs --old and --new');
      return 64;
    }
    const diff = diffStructural(
      readSnapshot(path.resolve(options.old), 'old'),
      readSnapshot(path.resolve(options.new), 'new'));
    if (options.json) {
      console.log(JSON.stringify(diff, null, 2));
    } else {
      console.log('structural-diff: ' + diff.triggers.length +
        ' trigger(s), ' + diff.resolvedCrossings.length +
        ' resolved crossing(s), ' + diff.gaps.length + ' gap(s)');
      for (const trigger of diff.triggers) {
        console.log('trigger [' + trigger.kind + '] ' +
          trigger.detail + ' — ' + trigger.action);
      }
      for (const mod of diff.couplingTrend.modules) {
        if (mod.ca.delta || mod.ce.delta) {
          console.log('trend ' + mod.module + ': Ca ' +
            mod.ca.before + '->' + mod.ca.after + ', Ce ' +
            mod.ce.before + '->' + mod.ce.after + ', I ' +
            mod.instability.before + '->' + mod.instability.after);
        }
      }
    }
    return diff.exitCode;
  } catch (error) {
    if (error instanceof Invalid) {
      console.error('structural-diff: invalid: ' + error.message);
      return 64;
    }
    throw error;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = {
  snapshotStructural, diffStructural, validateSnapshot, selfTest,
  Invalid,
};
