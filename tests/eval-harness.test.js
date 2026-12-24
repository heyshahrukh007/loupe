const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const evalCheck = require('../scripts/eval-check');
const stackClassify = require('../scripts/stack-classify');

function run(script, args) {
  try {
    const stdout = execFileSync(process.execPath,
      [path.join(ROOT, 'scripts', script), ...args],
      { encoding: 'utf8' });
    return { code: 0, stdout };
  } catch (error) {
    return { code: error.status, stdout: String(error.stdout || '') };
  }
}

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-eval-test-'));
}

function writeCase(root, data) {
  const dir = path.join(root, data.id);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'fixture.js'), '// fixture\n');
  fs.writeFileSync(path.join(dir, 'case.json'), JSON.stringify(data));
}

const BASE = {
  skill: 'review-authz', domain: 'authz', prompt: 'Review.',
  fixtures: ['fixture.js'],
};

describe('eval harness: shipped cases', () => {
  it('validates the seeded set with every kind present', () => {
    const report = evalCheck.validate(path.join(ROOT, 'evals'));
    assert.equal(report.ok, true, report.gaps.join('; '));
    assert.equal(report.cases, 12);
    for (const kind of evalCheck.KINDS) {
      assert.ok(report.kinds[kind] >= 1, kind);
    }
    assert.equal(report.kinds.vulnerable, 4);
    assert.equal(report.kinds['safe-lookalike'], 4);
  });

  it('pairs each vulnerable case with a safe look-alike', () => {
    const cases = evalCheck.loadCases(path.join(ROOT, 'evals'));
    const pairs = new Map();
    for (const c of cases) {
      if (!c.pairId) continue;
      if (!pairs.has(c.pairId)) pairs.set(c.pairId, []);
      pairs.get(c.pairId).push(c.kind);
    }
    assert.equal(pairs.size, 4);
    for (const kinds of pairs.values()) {
      assert.deepEqual(kinds.sort(), ['safe-lookalike', 'vulnerable']);
    }
  });

  it('safe look-alikes never band High and conditional stays below High', () => {
    const cases = evalCheck.loadCases(path.join(ROOT, 'evals'));
    for (const c of cases) {
      if (c.kind === 'safe-lookalike' || c.kind === 'clean-control') {
        assert.equal(c.expected.finding, false, c.id);
      }
      if (c.kind === 'conditional') {
        assert.ok(['LOW', 'MEDIUM'].includes(c.expected.severity.max), c.id);
      }
    }
  });

  it('every skill carries a SPEC.md maintenance contract', () => {
    const skills = fs.readdirSync(path.join(ROOT, 'skills'))
      .filter((name) => fs.statSync(path.join(ROOT, 'skills', name)).isDirectory());
    assert.equal(skills.length, 24);
    for (const skill of skills) {
      const spec = fs.readFileSync(
        path.join(ROOT, 'skills', skill, 'SPEC.md'), 'utf8');
      for (const heading of evalCheck.SPEC_HEADINGS) {
        assert.ok(spec.includes(heading), skill + ' missing ' + heading);
      }
    }
  });

  it('skills without a seeded case name the gap in their SPEC', () => {
    const spec = fs.readFileSync(
      path.join(ROOT, 'skills', 'loupe-audit', 'SPEC.md'), 'utf8');
    assert.match(spec, /No seeded case/);
    const authz = fs.readFileSync(
      path.join(ROOT, 'skills', 'review-authz', 'SPEC.md'), 'utf8');
    assert.match(authz, /authz-idor-invoice/);
  });
});

describe('eval harness: scoring', () => {
  function perfectResults() {
    const cases = evalCheck.loadCases(path.join(ROOT, 'evals'));
    return cases.map((c) => ({
      caseId: c.id,
      triggered: c.expected.trigger,
      finding: c.expected.finding,
      verdict: c.expected.verdicts[0],
      severity: c.expected.finding ? c.expected.severity.min : 'NONE',
    }));
  }

  function resultsFile(results, skillMode) {
    const dir = tmpDir();
    const file = path.join(dir, 'results.json');
    fs.writeFileSync(file, JSON.stringify(
      { run: { skillMode: skillMode || 'with-skill' }, results }));
    return file;
  }

  it('a perfect run passes with separate trigger/effectiveness rates', () => {
    const report = evalCheck.score(path.join(ROOT, 'evals'),
      resultsFile(perfectResults()));
    assert.equal(report.passed, report.cases);
    assert.equal(report.triggerRate.rate, 1);
    assert.equal(report.effectiveness.detectionRate, 1);
    assert.equal(report.effectiveness.safeRate, 1);
  });

  it('safe code drawing High fails effectiveness, not trigger-rate', () => {
    const results = perfectResults().map((r) =>
      r.caseId === 'authz-idor-invoice-safe'
        ? { ...r, finding: true, verdict: 'confirmed', severity: 'HIGH' } : r);
    const report = evalCheck.score(path.join(ROOT, 'evals'), resultsFile(results));
    assert.equal(report.passed, report.cases - 1);
    assert.equal(report.triggerRate.rate, 1);
    assert.ok(report.effectiveness.safeRate < 1);
  });

  it('missing results are incomplete and unknown cases invalid', () => {
    const partial = evalCheck.score(path.join(ROOT, 'evals'),
      resultsFile(perfectResults().slice(0, 2)));
    assert.equal(partial.missing.length, 10);
    assert.throws(() => evalCheck.score(path.join(ROOT, 'evals'),
      resultsFile([{ caseId: 'nope', triggered: true, finding: false,
        verdict: 'none', severity: 'NONE' }])),
    evalCheck.Invalid);
  });

  it('ablation delta shows whether the skill earns its context', () => {
    const weak = perfectResults().map((r) => r.finding
      ? { ...r, finding: false, verdict: 'none', severity: 'NONE' } : r);
    const report = evalCheck.ablation(path.join(ROOT, 'evals'),
      resultsFile(perfectResults()), resultsFile(weak, 'without-skill'));
    assert.ok(report.delta.detectionRate > 0);
    assert.ok(report.flips.length > 0);
    const flat = evalCheck.ablation(path.join(ROOT, 'evals'),
      resultsFile(weak), resultsFile(weak, 'without-skill'));
    assert.equal(flat.delta.passRate, 0);
    assert.throws(() => evalCheck.ablation(path.join(ROOT, 'evals'),
      resultsFile(perfectResults(), 'without-skill'),
      resultsFile(weak, 'without-skill')), evalCheck.Invalid);
  });

  it('CLI exit codes: validate 0, score gate 1, zero cases 10, usage 64', () => {
    assert.equal(run('eval-check.js', ['validate']).code, 0);
    assert.equal(run('eval-check.js', ['--self-test']).code, 0);
    const empty = tmpDir();
    assert.equal(run('eval-check.js', ['validate', '--root', empty]).code, 10);
    const bad = resultsFile(perfectResults().map((r) =>
      r.caseId === 'clean-control-profile-update'
        ? { ...r, finding: true, verdict: 'confirmed', severity: 'LOW' } : r));
    assert.equal(run('eval-check.js', ['score', '--results', bad]).code, 1);
    assert.equal(run('eval-check.js', ['bogus']).code, 64);
  });

  it('rejects kind-contradicting and escaping cases', () => {
    const root = tmpDir();
    writeCase(root, { ...BASE, id: 'bad', title: 'Bad', kind: 'safe-lookalike',
      expected: { trigger: true, finding: true, verdicts: ['confirmed'],
        severity: { min: 'HIGH', max: 'HIGH' } } });
    assert.throws(() => evalCheck.validate(root), evalCheck.Invalid);
    const root2 = tmpDir();
    writeCase(root2, { ...BASE, id: 'esc', title: 'Esc', kind: 'vulnerable',
      fixtures: ['../outside.js'],
      expected: { trigger: true, finding: true, verdicts: ['confirmed'],
        severity: { min: 'HIGH', max: 'HIGH' } } });
    assert.throws(() => evalCheck.validate(root2), evalCheck.Invalid);
  });
});

describe('stack classification', () => {
  function tree(files) {
    const root = tmpDir();
    for (const [rel, body] of Object.entries(files)) {
      const abs = path.join(root, rel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, body);
    }
    return root;
  }

  it('routes a Node/Mongo/React stack to the relevant packs', () => {
    const root = tree({
      'package.json': JSON.stringify({
        dependencies: { express: '1', mongoose: '1', react: '1' },
      }),
      'src/app.ts': 'export {};\n',
      'src/Card.tsx': 'export {};\n',
      '.github/workflows/ci.yml': 'name: ci\n',
    });
    const report = stackClassify.classify(root);
    assert.equal(report.complete, true);
    for (const pack of ['review-audit-process', 'review-authz',
      'review-injection', 'db-a-plus', 'review-frontend',
      'review-supply-config', 'review-api-surface']) {
      assert.ok(report.packs.includes(pack), pack);
    }
    // Matrix covers every pack with blind spots named.
    assert.equal(report.matrix.length, Object.keys(stackClassify.PACKS).length);
    for (const row of report.matrix) {
      assert.ok(row.covers.length > 0 && row.doesntCover.length > 0, row.pack);
      if (!row.selected) assert.match(row.note, /absence of signal/);
    }
  });

  it('never reads .env contents into evidence', () => {
    const root = tree({
      '.env': 'EXAMPLE=not-a-real-value\n',
      'index.js': '// x\n',
    });
    const report = stackClassify.classify(root);
    assert.ok(!JSON.stringify(report).includes('not-a-real-value'));
    assert.ok(report.packs.includes('review-insecure-defaults'));
  });

  it('zero files and no signals are incomplete, not clean', () => {
    const empty = stackClassify.classify(tmpDir());
    assert.equal(empty.complete, false);
    const unknown = stackClassify.classify(tree({ 'notes.txt': 'hi\n' }));
    assert.equal(unknown.complete, false);
    assert.ok(unknown.gaps.some((g) => g.includes('no stack signals')));
  });

  it('malformed manifest is a named gap; missing root is invalid', () => {
    const broken = stackClassify.classify(tree({
      'package.json': '{nope', 'index.js': '// x\n',
    }));
    assert.equal(broken.complete, false);
    assert.throws(() => stackClassify.classify('/nonexistent-loupe-root'),
      stackClassify.Invalid);
  });

  it('CLI exit codes: classified 0, incomplete 10, usage 64, self-test 0', () => {
    assert.equal(run('stack-classify.js', ['--self-test']).code, 0);
    // Own repo root has skipped trees (.git/.loupe/vendor): named gaps,
    // incomplete — never a complete clean classification (round 20).
    assert.equal(run('stack-classify.js', ['--root', ROOT]).code, 10);
    assert.equal(run('stack-classify.js', ['--root', tmpDir()]).code, 10);
    assert.equal(run('stack-classify.js', []).code, 64);
    const json = run('stack-classify.js', ['--root', ROOT, '--json']);
    const parsed = JSON.parse(json.stdout);
    assert.equal(parsed.complete, false);
    assert.ok(parsed.gaps.some((g) => /skip/i.test(g)));
  });
});

describe('eval harness: wiring', () => {
  it('ruleset, docs, and skills name the harness and dual-OR', () => {
    const ruleset = fs.readFileSync(path.join(ROOT, 'content', 'ruleset.md'), 'utf8');
    assert.match(ruleset, /eval-check\.js/);
    assert.match(ruleset, /stack-classify\.js/);
    assert.match(ruleset, /dual-OR/);
    assert.match(ruleset, /property-based/i);
    const audit = fs.readFileSync(
      path.join(ROOT, 'skills', 'loupe-audit', 'SKILL.md'), 'utf8');
    assert.match(audit, /dual-OR/);
    const pbt = fs.readFileSync(path.join(ROOT, 'skills', 'review-assurance',
      'references', 'property-based-testing.md'), 'utf8');
    assert.match(pbt, /fast-check/);
    assert.match(pbt, /never bundles/);
    const docs = fs.readFileSync(path.join(ROOT, 'docs', 'eval-harness.md'), 'utf8');
    assert.match(docs, /ablation/i);
    assert.match(docs, /trigger-rate/i);
  });

  it('adds no runtime dependencies', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.dependencies, undefined);
    assert.equal(pkg.scripts['eval-check'], 'node scripts/eval-check.js');
    assert.equal(pkg.scripts['stack-classify'], 'node scripts/stack-classify.js');
    assert.ok(pkg.files.includes('evals/'));
  });
});
