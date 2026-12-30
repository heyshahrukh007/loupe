const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const contractDiff = require('../scripts/contract-diff');
const designNotes = require('../scripts/design-notes');
const { validateDesignFinding } = require('../scripts/design-findings');

function run(script, args) {
  try {
    const stdout = execFileSync(process.execPath,
      [path.join(ROOT, 'scripts', script), ...args],
      { encoding: 'utf8' });
    return { code: 0, stdout };
  } catch (error) {
    return {
      code: error.status,
      stdout: String(error.stdout || ''),
      stderr: String(error.stderr || ''),
    };
  }
}

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-s12-test-'));
}

const clone = (v) => JSON.parse(JSON.stringify(v));
const breakingKinds = (report) => report.breaking.map((c) => c.kind);
const compatibleKinds = (report) => report.compatible.map((c) => c.kind);

const MANIFEST = {
  tools: [{
    name: 'get_order',
    description: 'Fetch one order',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string' },
        format: { type: 'string', enum: ['json', 'csv'], default: 'json' },
        limit: { type: 'integer', minimum: 1, maximum: 100 },
      },
      required: ['id'],
      additionalProperties: false,
    },
    outputSchema: {
      type: 'object',
      properties: {
        state: { type: 'string', enum: ['open', 'closed'] },
        total: { type: 'number' },
      },
      required: ['state', 'total'],
    },
    scopes: ['orders:read'],
    errors: ['not_found', 'forbidden'],
    annotations: { readOnlyHint: true },
  }],
};

describe('contract-diff: MCP manifest classification', () => {
  it('identical manifests are clean and complete', () => {
    const report = contractDiff.diffContracts(MANIFEST, clone(MANIFEST));
    assert.equal(report.complete, true);
    assert.equal(report.breaking.length, 0);
    assert.equal(report.compatible.length, 0);
    assert.equal(report.inspected.oldTools, 1);
  });

  it('removed and renamed tools break; added tools are compatible', () => {
    const removed = contractDiff.diffContracts(
      MANIFEST, { tools: [] }, { allowEmpty: true });
    assert.ok(breakingKinds(removed).includes('tool-removed'));
    const renamedDoc = clone(MANIFEST);
    renamedDoc.tools[0].name = 'fetch_order';
    const renamed = contractDiff.diffContracts(MANIFEST, renamedDoc);
    assert.deepEqual(breakingKinds(renamed), ['tool-renamed']);
    const addedDoc = clone(MANIFEST);
    addedDoc.tools.push({ name: 'list_orders', inputSchema: { type: 'object' } });
    const added = contractDiff.diffContracts(MANIFEST, addedDoc);
    assert.equal(added.breaking.length, 0);
    assert.ok(compatibleKinds(added).includes('tool-added'));
  });

  it('newly required input breaks, optional input does not', () => {
    const required = clone(MANIFEST);
    required.tools[0].inputSchema.properties.tenant = { type: 'string' };
    required.tools[0].inputSchema.required.push('tenant');
    assert.ok(breakingKinds(contractDiff.diffContracts(MANIFEST, required))
      .includes('newly-required-input'));
    const becameRequired = clone(MANIFEST);
    becameRequired.tools[0].inputSchema.required.push('format');
    assert.ok(breakingKinds(
      contractDiff.diffContracts(MANIFEST, becameRequired))
      .includes('newly-required-input'));
    const optional = clone(MANIFEST);
    optional.tools[0].inputSchema.properties.note = { type: 'string' };
    assert.equal(contractDiff.diffContracts(MANIFEST, optional)
      .breaking.length, 0);
  });

  it('field removal and rename break on both sides', () => {
    const removedInput = clone(MANIFEST);
    delete removedInput.tools[0].inputSchema.properties.limit;
    assert.ok(breakingKinds(contractDiff.diffContracts(MANIFEST, removedInput))
      .includes('field-removed'));
    const renamedField = clone(MANIFEST);
    renamedField.tools[0].inputSchema.properties.orderId =
      renamedField.tools[0].inputSchema.properties.id;
    delete renamedField.tools[0].inputSchema.properties.id;
    renamedField.tools[0].inputSchema.required = ['orderId'];
    const report = contractDiff.diffContracts(MANIFEST, renamedField);
    assert.ok(breakingKinds(report).includes('field-renamed'));
    assert.ok(!breakingKinds(report).includes('field-removed'));
    const removedOutput = clone(MANIFEST);
    delete removedOutput.tools[0].outputSchema.properties.total;
    removedOutput.tools[0].outputSchema.required = ['state'];
    assert.ok(breakingKinds(contractDiff.diffContracts(MANIFEST, removedOutput))
      .includes('field-removed'));
  });

  it('enum direction matters: narrow input / widen output break', () => {
    const narrowInput = clone(MANIFEST);
    narrowInput.tools[0].inputSchema.properties.format.enum = ['json'];
    assert.ok(breakingKinds(contractDiff.diffContracts(MANIFEST, narrowInput))
      .includes('enum-narrowed'));
    const widenInput = clone(MANIFEST);
    widenInput.tools[0].inputSchema.properties.format.enum.push('xml');
    assert.equal(contractDiff.diffContracts(MANIFEST, widenInput)
      .breaking.length, 0);
    const widenOutput = clone(MANIFEST);
    widenOutput.tools[0].outputSchema.properties.state.enum.push('archived');
    assert.ok(breakingKinds(contractDiff.diffContracts(MANIFEST, widenOutput))
      .includes('enum-widened'));
    const narrowOutput = clone(MANIFEST);
    narrowOutput.tools[0].outputSchema.properties.state.enum = ['open'];
    assert.equal(contractDiff.diffContracts(MANIFEST, narrowOutput)
      .breaking.length, 0);
  });

  it('changed default, error contract, auth scope, and effect break', () => {
    const def = clone(MANIFEST);
    def.tools[0].inputSchema.properties.format.default = 'csv';
    assert.ok(breakingKinds(contractDiff.diffContracts(MANIFEST, def))
      .includes('default-changed'));
    const err = clone(MANIFEST);
    err.tools[0].errors = ['missing', 'forbidden'];
    assert.ok(breakingKinds(contractDiff.diffContracts(MANIFEST, err))
      .includes('error-contract-changed'));
    const scope = clone(MANIFEST);
    scope.tools[0].scopes = ['orders:read', 'orders:write'];
    assert.ok(breakingKinds(contractDiff.diffContracts(MANIFEST, scope))
      .includes('auth-scope-changed'));
    const effect = clone(MANIFEST);
    effect.tools[0].annotations.readOnlyHint = false;
    assert.ok(breakingKinds(contractDiff.diffContracts(MANIFEST, effect))
      .includes('tool-effect-changed'));
  });

  it('constraint tightening breaks on input, loosening does not', () => {
    const tightened = clone(MANIFEST);
    tightened.tools[0].inputSchema.properties.limit.maximum = 50;
    assert.ok(breakingKinds(contractDiff.diffContracts(MANIFEST, tightened))
      .includes('constraint-narrowed'));
    const loosened = clone(MANIFEST);
    loosened.tools[0].inputSchema.properties.limit.maximum = 500;
    assert.equal(contractDiff.diffContracts(MANIFEST, loosened)
      .breaking.length, 0);
    const closed = clone(MANIFEST);
    closed.tools[0].inputSchema.additionalProperties = true;
    assert.equal(contractDiff.diffContracts(closed, MANIFEST)
      .breaking.some((c) => c.kind === 'additional-properties-closed'),
    true);
  });

  it('type narrowing/widening respects integer subset of number', () => {
    const asNumber = clone(MANIFEST);
    asNumber.tools[0].inputSchema.properties.limit.type = 'number';
    assert.equal(contractDiff.diffContracts(MANIFEST, asNumber)
      .breaking.length, 0);
    assert.ok(breakingKinds(contractDiff.diffContracts(asNumber, MANIFEST))
      .includes('type-narrowed'));
  });

  it('breaking changes emit valid kind:"design" findings', () => {
    const required = clone(MANIFEST);
    required.tools[0].inputSchema.required.push('format');
    const report = contractDiff.diffContracts(MANIFEST, required);
    assert.equal(report.findings.length, report.breaking.length);
    report.findings.forEach((finding, index) => {
      assert.deepEqual(validateDesignFinding(finding, index), []);
      assert.equal(finding.axis, 'contract-compatibility');
      assert.match(finding.smallestFix, /versioning, deprecation-window, or shim/);
    });
    assert.match(report.summary.decisionRequired, /ADR/);
  });

  it('zero inspected and one-empty-side are incomplete, not clean', () => {
    assert.equal(contractDiff.diffContracts({ tools: [] }, { tools: [] })
      .complete, false);
    assert.equal(contractDiff.diffContracts(MANIFEST, { tools: [] })
      .complete, false);
    assert.equal(contractDiff.diffContracts(
      MANIFEST, { tools: [] }, { allowEmpty: true }).complete, true);
  });

  it('unrecognized and duplicate shapes are invalid', () => {
    assert.throws(() => contractDiff.diffContracts({ nope: 1 }, MANIFEST),
      contractDiff.Invalid);
    const dup = clone(MANIFEST);
    dup.tools.push(clone(MANIFEST.tools[0]));
    assert.throws(() => contractDiff.diffContracts(dup, MANIFEST),
      /duplicate tool name/);
  });
});

describe('contract-diff: hostile and unprovable shapes', () => {
  it('unhandled schema keywords break instead of diffing clean', () => {
    const oldDoc = { schemas: { S: { type: 'array', prefixItems: [{ type: 'string' }] } } };
    const newDoc = { schemas: { S: { type: 'array', prefixItems: [{ type: 'number' }] } } };
    assert.ok(breakingKinds(contractDiff.diffContracts(oldDoc, newDoc))
      .includes('unhandled-schema-change'));
    const annotated = clone(oldDoc);
    annotated.schemas.S.title = 'Renamed title only';
    assert.equal(contractDiff.diffContracts(oldDoc, annotated)
      .breaking.length, 0);
  });

  it('snapshot-controlled bidi cannot reach design findings', () => {
    const oldDoc = { tools: [{ name: 't', inputSchema: {
      type: 'object', properties: { 'x\u202ey': { type: 'string' } } } }] };
    const newDoc = { tools: [{ name: 't', inputSchema: {
      type: 'object', properties: {} } }] };
    const report = contractDiff.diffContracts(oldDoc, newDoc);
    assert.deepEqual(validateDesignFinding(report.findings[0], 0), []);
  });

  it('malformed properties/required are invalid, not empty shapes', () => {
    assert.throws(() => contractDiff.diffContracts(
      { schemas: { S: { type: 'object', properties: [] } } },
      { schemas: { S: { type: 'object' } } }), contractDiff.Invalid);
    assert.throws(() => contractDiff.diffContracts(
      { schemas: { S: { type: 'object', required: 'id' } } },
      { schemas: { S: { type: 'object' } } }), contractDiff.Invalid);
  });

  it('auth object changes break even without a scopes list', () => {
    const oldDoc = clone(MANIFEST);
    const newDoc = clone(MANIFEST);
    oldDoc.tools[0].auth = { type: 'oauth', scopes: ['orders:read'] };
    newDoc.tools[0].auth = { type: 'apiKey', scopes: ['orders:read'] };
    delete oldDoc.tools[0].scopes;
    delete newDoc.tools[0].scopes;
    assert.ok(breakingKinds(contractDiff.diffContracts(oldDoc, newDoc))
      .includes('auth-scope-changed'));
  });
});

describe('contract-diff: JSON schema snapshots and CLI', () => {
  it('schema maps diff with rename detection', () => {
    const oldDoc = { schemas: { Order: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } } };
    const newDoc = { schemas: { Purchase: clone(oldDoc.schemas.Order) } };
    assert.deepEqual(
      breakingKinds(contractDiff.diffContracts(oldDoc, newDoc)),
      ['schema-renamed']);
  });

  it('bare schema is judged input-shaped', () => {
    const oldDoc = { type: 'object', properties: { a: { type: 'string' } } };
    const newDoc = clone(oldDoc);
    newDoc.required = ['a'];
    assert.ok(breakingKinds(contractDiff.diffContracts(oldDoc, newDoc))
      .includes('newly-required-input'));
  });

  it('CLI exit codes: 0 clean, 1 breaking, 10 incomplete, 64 invalid', () => {
    const dir = tmpDir();
    const oldFile = path.join(dir, 'old.json');
    const newFile = path.join(dir, 'new.json');
    fs.writeFileSync(oldFile, JSON.stringify(MANIFEST));
    fs.writeFileSync(newFile, JSON.stringify(MANIFEST));
    assert.equal(run('contract-diff.js',
      ['--old', oldFile, '--new', newFile]).code, 0);
    const breaking = clone(MANIFEST);
    breaking.tools[0].scopes = ['orders:admin'];
    fs.writeFileSync(newFile, JSON.stringify(breaking));
    const gated = run('contract-diff.js', [oldFile, newFile, '--json']);
    assert.equal(gated.code, 1);
    assert.equal(JSON.parse(gated.stdout).summary.breaking, 1);
    assert.equal(run('contract-diff.js',
      [oldFile, newFile, '--report-only']).code, 0);
    fs.writeFileSync(newFile, JSON.stringify({ tools: [] }));
    assert.equal(run('contract-diff.js', [oldFile, newFile]).code, 10);
    assert.equal(run('contract-diff.js',
      [oldFile, newFile, '--allow-empty']).code, 1);
    fs.writeFileSync(newFile, '{not json');
    assert.equal(run('contract-diff.js', [oldFile, newFile]).code, 64);
    assert.equal(run('contract-diff.js', ['--bogus']).code, 64);
    assert.equal(run('contract-diff.js', ['--self-test']).code, 0);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('symlinked snapshots are refused', () => {
    const dir = tmpDir();
    const real = path.join(dir, 'real.json');
    const link = path.join(dir, 'link.json');
    fs.writeFileSync(real, JSON.stringify(MANIFEST));
    fs.symlinkSync(real, link);
    assert.equal(run('contract-diff.js', [link, real]).code, 64);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

function writeNotes(root, mutate) {
  // Reuse the script self-test fixtures via a fresh good set built
  // from the documented shapes, then let each test break one thing.
  const dir = path.join(root, '.loupe');
  fs.mkdirSync(dir, { recursive: true });
  const files = {
    'c4-context.md': [
      '# C4 Context', '', '```mermaid', 'flowchart LR',
      '  User[User] --> App[App]', '```', '',
      '## Elements',
      '- User (person) — evidence: docs/product.md:4',
      '- App (system) — evidence: src/server.js:1',
      '- Vendor (external) — uncertain: contract not inspected yet', '',
      '## Relationships',
      '- User -> App: HTTPS — evidence: src/server.js:12', '',
      '## Modelling uncertainty',
      '- Vendor internals are not inspected.', '',
    ].join('\n'),
    'c4-container.md': [
      '# C4 Container', '', '```mermaid', 'flowchart LR',
      '  API[API] --> DB[(DB)]', '```', '',
      '## Elements',
      '- API (container: Node service) — evidence: src/server.js:1',
      '- DB (container: Postgres) — evidence: db/schema.sql:1', '',
      '## Relationships',
      '- API -> DB: SQL — evidence: src/db.js:3', '',
      '## Modelling uncertainty',
      '- None — both containers inspected in source.', '',
    ].join('\n'),
    'quality-scenarios.md': [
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
    ].join('\n'),
    'reliability.md': [
      '# Reliability', '',
      '- Profile: single-region web service',
      '- Critical flows: checkout',
      '- State owner: orders service owns order state',
      '- Invariants: one authoritative store per order', '',
      '## FMEA-lite',
      '- Checkout | Failure mode: vendor down | Cause: outage | ' +
        'Effect: stalls | Prevention: timeout | Detection: symptom ' +
        'alert | Recovery: replay queue | Blast radius: checkout', '',
      '## Capacity, quota and cost cliffs',
      '- Resource: CI minutes | Limit: 2000/month | ' +
        'Current/estimate: 900/month | Time to exhaust: 2 months | ' +
        'Decision/trigger: alert at 80%', '',
      '## Data flow and consistency',
      '- Authoritative: orders table',
      '- Derived: search index',
      '- Transaction boundary: order + payment row',
      '- Dual writes: none',
      '- Ordering: per-order sequence',
      '- Idempotency: client key stored with order',
      '- Reconciliation: nightly job alarms',
      '- Deletion propagation: tombstone + purge in 24 h',
      '- Crash between steps: outbox commits with order', '',
      '## Migration and rollout',
      '- Expand: add nullable column',
      '- Backfill: resumable batches',
      '- Verify: counts match',
      '- Switch: flag with owner and expiry',
      '- Contract: drop old column next release',
      '- Rollback or roll-forward: roll forward', '',
      '## Operability (PRR-lite)',
      '- SLI: checkout success ratio',
      '- Symptom alert: below 99% for 10 min',
      '- Runbook: docs/runbooks/checkout.md',
      '- Restore drill: quarterly, timed',
      '- Quota alert: CI minutes at 80%',
      '- Owner: platform on-call', '',
    ].join('\n'),
  };
  if (mutate) mutate(files);
  for (const [name, text] of Object.entries(files)) {
    if (text !== null) fs.writeFileSync(path.join(dir, name), text);
  }
  return files;
}

describe('design-notes validator', () => {
  it('complete note set validates; CLI exits 0', () => {
    const root = tmpDir();
    writeNotes(root);
    const report = designNotes.validateNotes(root);
    assert.equal(report.ok, true, report.errors.join('; '));
    assert.equal(report.inspected.length, 4);
    assert.equal(run('design-notes.js', ['validate', '--root', root]).code, 0);
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('zero inspected and missing required notes are incomplete (10)', () => {
    const root = tmpDir();
    assert.equal(run('design-notes.js', ['validate', '--root', root]).code, 10);
    writeNotes(root, (files) => { files['c4-container.md'] = null; });
    const report = designNotes.validateNotes(root);
    assert.equal(report.complete, false);
    assert.equal(report.errors.length, 0);
    assert.equal(run('design-notes.js', ['validate', '--root', root]).code, 10);
    assert.equal(run('design-notes.js',
      ['validate', '--root', root, '--allow-partial']).code, 0);
    assert.equal(run('design-notes.js',
      ['validate', '--root', root, '--require', 'context,scenarios']).code, 0);
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('uncited C4 entries and missing Mermaid are invalid (64)', () => {
    const root = tmpDir();
    writeNotes(root, (files) => {
      files['c4-context.md'] = files['c4-context.md']
        .replace(' — evidence: src/server.js:1', '');
    });
    assert.equal(run('design-notes.js', ['validate', '--root', root]).code, 64);
    writeNotes(root, (files) => {
      files['c4-container.md'] = files['c4-container.md']
        .replace(/```mermaid[\s\S]*?```/, 'no diagram');
    });
    const report = designNotes.validateNotes(root);
    assert.ok(report.errors.some((e) => e.includes('Mermaid')));
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('scenario count, fields, and measurable measure are enforced', () => {
    const root = tmpDir();
    writeNotes(root, (files) => {
      files['quality-scenarios.md'] = files['quality-scenarios.md']
        .replace('99% of checkouts complete within 2 s', 'fast enough');
    });
    assert.ok(designNotes.validateNotes(root).errors
      .some((e) => e.includes('measurable')));
    writeNotes(root, (files) => {
      files['quality-scenarios.md'] =
        '# Quality scenarios\n\n## QS-1 Only one\n' +
        '- Source: a\n- Stimulus: b\n- Artifact: c\n' +
        '- Environment: d\n- Response: e\n- Response measure: 1 s\n';
    });
    assert.ok(designNotes.validateNotes(root).errors
      .some((e) => e.includes('3-5')));
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('reliability header gate, labelled rows, justified N/A', () => {
    const root = tmpDir();
    writeNotes(root, (files) => {
      files['reliability.md'] = files['reliability.md']
        .replace('- State owner: orders service owns order state\n', '');
    });
    assert.ok(designNotes.validateNotes(root).errors
      .some((e) => e.includes('State owner')));
    writeNotes(root, (files) => {
      files['reliability.md'] = files['reliability.md']
        .replace(' | Recovery: replay queue', '');
    });
    assert.ok(designNotes.validateNotes(root).errors
      .some((e) => e.includes('Recovery')));
    writeNotes(root, (files) => {
      files['reliability.md'] = files['reliability.md'].replace(
        /## Capacity, quota and cost cliffs\n- Resource:[^\n]*/,
        '## Capacity, quota and cost cliffs\n- N/A: none');
    });
    assert.ok(designNotes.validateNotes(root).errors
      .some((e) => e.includes('justification')));
    writeNotes(root, (files) => {
      files['reliability.md'] = files['reliability.md'].replace(
        /## Capacity, quota and cost cliffs\n- Resource:[^\n]*/,
        '## Capacity, quota and cost cliffs\n' +
        '- N/A: no hosted quotas; self-hosted batch job with no ' +
        'external limits');
    });
    assert.equal(designNotes.validateNotes(root).ok, true);
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('numeric RPN and pillar scores are rejected', () => {
    const root = tmpDir();
    writeNotes(root, (files) => {
      files['reliability.md'] += '\nRPN: 120\n';
    });
    assert.ok(designNotes.validateNotes(root).errors
      .some((e) => e.includes('RPN')));
    writeNotes(root, (files) => {
      files['c4-context.md'] += '\nPillar score: 4\n';
    });
    assert.ok(designNotes.validateNotes(root).errors
      .some((e) => e.includes('pillar')));
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('arc42 drawer is optional but validated when present', () => {
    const root = tmpDir();
    writeNotes(root);
    const drawer = ['# Architecture notes', '',
      ...designNotes.ARC42_SECTIONS.flatMap((name, i) => [
        '## ' + (i + 1) + '. ' + name,
        i === 0 ? 'Goals in one paragraph.'
          : 'Omitted: covered by C4 notes and ADRs; no separate text.',
        '',
      ])].join('\n');
    fs.writeFileSync(path.join(root, '.loupe', 'architecture-notes.md'),
      drawer);
    assert.equal(designNotes.validateNotes(root).ok, true);
    fs.writeFileSync(path.join(root, '.loupe', 'architecture-notes.md'),
      drawer.replace('## 12. Glossary\nOmitted: covered by C4 notes ' +
        'and ADRs; no separate text.', '## 12. Glossary\n'));
    assert.ok(designNotes.validateNotes(root).errors
      .some((e) => e.includes('Glossary')));
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('symlinked notes are refused; self-test passes; bad usage is 64', () => {
    const root = tmpDir();
    writeNotes(root);
    const target = path.join(root, '.loupe', 'c4-context.md');
    const copy = path.join(root, 'copy.md');
    fs.copyFileSync(target, copy);
    fs.rmSync(target);
    fs.symlinkSync(copy, target);
    assert.equal(run('design-notes.js', ['validate', '--root', root]).code, 64);
    assert.equal(run('design-notes.js', ['--self-test']).code, 0);
    assert.equal(run('design-notes.js', ['--bogus']).code, 64);
    fs.rmSync(root, { recursive: true, force: true });
  });
});

describe('design-notes: hostile shapes', () => {
  it('headings inside code fences do not split sections', () => {
    const root = tmpDir();
    writeNotes(root, (files) => {
      files['c4-context.md'] = files['c4-context.md'].replace(
        '## Elements',
        '```text\n## Elements\n```\n\n## Elements');
    });
    assert.equal(designNotes.validateNotes(root).ok, true);
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('a symlinked .loupe directory is refused', () => {
    const root = tmpDir();
    const elsewhere = tmpDir();
    writeNotes(elsewhere);
    fs.symlinkSync(path.join(elsewhere, '.loupe'),
      path.join(root, '.loupe'));
    assert.equal(run('design-notes.js', ['validate', '--root', root]).code, 64);
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(elsewhere, { recursive: true, force: true });
  });
});

describe('reliability/C4/contracts wiring', () => {
  it('skills, ruleset, docs, README, CHANGELOG, NOTICE carry the pack', () => {
    const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
    const skill = read('skills/loupe-system-design/SKILL.md');
    assert.match(skill, /reliability pack/);
    assert.match(skill, /c4-quality-scenarios/);
    assert.match(skill, /contract-diff\.js/);
    assert.match(skill, /design-notes\.js/);
    const scale = read('skills/loupe-system-design/references/scale-reliability.md');
    for (const needle of ['FMEA-lite', 'cost cliffs', 'Crash between steps',
      'expand', 'PRR-lite', 'no RPN', 'non-compensable']) {
      assert.ok(scale.includes(needle), needle);
    }
    const c4 = read('skills/loupe-system-design/references/c4-quality-scenarios.md');
    for (const needle of ['Modelling-uncertainty gate', 'arc42',
      'quality scenarios', 'oasdiff', 'incremental diff']) {
      assert.ok(c4.toLowerCase().includes(needle.toLowerCase()), needle);
    }
    for (const rel of ['skills/loupe-architecture/SKILL.md',
      'skills/loupe-design/SKILL.md', 'skills/loupe-flow/SKILL.md',
      'skills/loupe-help/SKILL.md', 'content/ruleset.md',
      'docs/reliability-c4-contracts.md', 'README.md', 'CHANGELOG.md']) {
      assert.match(read(rel), /reliability pack/i, rel);
    }
    const notice = read('NOTICE');
    assert.match(notice, /C4 model/);
    assert.match(notice, /CC BY 4\.0/);
    assert.match(notice, /oasdiff/);
    const pkg = JSON.parse(read('package.json'));
    assert.equal(pkg.scripts['design-notes'], 'node scripts/design-notes.js');
    assert.equal(pkg.scripts['contract-diff'], 'node scripts/contract-diff.js');
  });
});
