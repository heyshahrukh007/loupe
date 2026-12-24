const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  validateCorpus, scanDefaults, parseDerived, DEFAULT_SKILL_DIR,
} = require('../scripts/corpus-check');

const ROOT = path.join(__dirname, '..');
const SCRIPT = path.join(ROOT, 'scripts', 'corpus-check.js');

function tmpDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-corpus-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeDerived(dir, patterns) {
  const file = path.join(dir, 'derived.json');
  fs.writeFileSync(file, JSON.stringify({ patterns }));
  return file;
}

const DERIVED = [{
  category: 'cors-wildcard',
  regex: 'allowAnyOrigin\\s*:\\s*true',
  note: 'stack-specific CORS shape',
}];

describe('insecure-defaults corpus triple agreement', () => {
  it('shipped corpus validates with the expected categories', () => {
    const corpus = validateCorpus(DEFAULT_SKILL_DIR);
    assert.equal(corpus.ok, true, corpus.errors.join('; '));
    assert.equal(corpus.exitCode, 0);
    const ids = corpus.categories.map((c) => c.id);
    for (const id of [
      'env-fallback-secrets', 'hardcoded-default-secrets', 'cors-wildcard',
      'auth-open-by-default', 'debug-and-dev-bypass',
      'tls-verification-off', 'cookie-session-defaults',
      'registration-privilege-defaults', 'network-bind-exposure',
      'security-controls-disabled', 'mongo-mcp-permissive-defaults',
    ]) {
      assert.ok(ids.includes(id), id);
    }
    for (const category of corpus.categories) {
      assert.match(category.cwe, /^CWE-\d+$/);
      assert.ok(category.patterns.length >= 2, category.id);
    }
  });

  it('drift in any artifact is named and exits 1', (t) => {
    const dir = tmpDir(t);
    const skillDir = path.join(dir, 'skill');
    fs.cpSync(DEFAULT_SKILL_DIR, skillDir, { recursive: true });
    fs.rmSync(path.join(skillDir, 'references', 'cors-wildcard.md'));
    const corpus = validateCorpus(skillDir);
    assert.equal(corpus.ok, false);
    assert.equal(corpus.exitCode, 1);
    assert.ok(corpus.errors.some((e) => e.includes('cors-wildcard')),
      corpus.errors.join('; '));
  });

  it('a secure example matching a seed pattern is drift', (t) => {
    const dir = tmpDir(t);
    const skillDir = path.join(dir, 'skill');
    fs.cpSync(DEFAULT_SKILL_DIR, skillDir, { recursive: true });
    const ref = path.join(skillDir, 'references', 'tls-verification-off.md');
    fs.writeFileSync(ref, fs.readFileSync(ref, 'utf8')
      .replace('rejectUnauthorized: true', 'rejectUnauthorized: false'));
    const corpus = validateCorpus(skillDir);
    assert.equal(corpus.ok, false);
    assert.ok(corpus.errors.some((e) => e.includes('secure example')),
      corpus.errors.join('; '));
  });

  it('unreadable corpus is incomplete (10), not clean', (t) => {
    const dir = tmpDir(t);
    const corpus = validateCorpus(path.join(dir, 'missing'));
    assert.equal(corpus.ok, false);
    assert.equal(corpus.unreadable, true);
    assert.equal(corpus.exitCode, 10);
  });
});

describe('corpus scan: unclassified candidates', () => {
  it('collects planted defaults, dedups category:file:line, hides raw text', (t) => {
    const dir = tmpDir(t);
    const target = path.join(dir, 'target');
    fs.mkdirSync(path.join(target, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(target, 'config.ts'), [
      "const jwtSecret = process.env.JWT_SECRET || 'planted-secret-value';",
      "app.use(cors({ origin: '*', credentials: true }));",
      'const client = { rejectUnauthorized: false };',
      '',
    ].join('\n'));
    fs.writeFileSync(path.join(target, 'tests', 'fixture.ts'),
      "export const debug = true;\n");
    fs.writeFileSync(path.join(target, 'clean.ts'),
      "const jwtSecret = requiredEnv('JWT_SECRET');\n");
    const report = scanDefaults(target, {
      derivedPath: writeDerived(dir, DERIVED),
    });
    assert.equal(report.exitCode, 1);
    assert.equal(report.classification, 'unclassified-candidates');
    const keys = report.candidates.map((c) => c.key);
    assert.ok(keys.includes('env-fallback-secrets:config.ts:1'), keys.join(','));
    assert.ok(keys.includes('cors-wildcard:config.ts:2'), keys.join(','));
    assert.ok(keys.includes('tls-verification-off:config.ts:3'), keys.join(','));
    // Two env patterns hit line 1; dedup keeps one candidate, both ids.
    const env = report.candidates.find(
      (c) => c.key === 'env-fallback-secrets:config.ts:1');
    assert.ok(env.patternIds.length >= 2, env.patternIds.join(','));
    const fixture = report.candidates.find((c) => c.file.startsWith('tests/'));
    assert.equal(fixture.scope, 'test-or-example');
    assert.equal(report.candidates.find(
      (c) => c.key === 'cors-wildcard:config.ts:2').scope, 'production');
    assert.ok(!JSON.stringify(report).includes('planted-secret-value'),
      'raw secret literal must never be emitted');
    assert.equal(report.gaps.length, 0);
  });

  it('derived patterns join the sweep and are marked derived', (t) => {
    const dir = tmpDir(t);
    const target = path.join(dir, 'target');
    fs.mkdirSync(target);
    fs.writeFileSync(path.join(target, 'app.ts'),
      'export const opts = { allowAnyOrigin: true };\n');
    const report = scanDefaults(target, {
      derivedPath: writeDerived(dir, DERIVED),
    });
    assert.equal(report.exitCode, 1);
    assert.equal(report.candidates.length, 1);
    assert.deepEqual(report.candidates[0].sources, ['derived']);
    assert.equal(report.derived.patterns, 1);
  });

  it('clean target with derived patterns exits 0', (t) => {
    const dir = tmpDir(t);
    const target = path.join(dir, 'target');
    fs.mkdirSync(target);
    fs.writeFileSync(path.join(target, 'app.ts'),
      "export const opts = { origin: ['https://app.example.com'] };\n");
    const report = scanDefaults(target, {
      derivedPath: writeDerived(dir, DERIVED),
    });
    assert.equal(report.exitCode, 0);
    assert.equal(report.candidates.length, 0);
    assert.ok(report.inspectedFiles >= 1);
  });

  it('missing or empty derived patterns is a named gap (10)', (t) => {
    const dir = tmpDir(t);
    const target = path.join(dir, 'target');
    fs.mkdirSync(target);
    fs.writeFileSync(path.join(target, 'app.ts'), 'export const x = 1;\n');
    const missing = scanDefaults(target, {});
    assert.equal(missing.exitCode, 10);
    assert.ok(missing.gaps.some((g) => g.scope === 'derived-stack-patterns'));
    const empty = scanDefaults(target, {
      derivedPath: writeDerived(dir, []),
    });
    assert.equal(empty.exitCode, 10);
    assert.ok(empty.gaps.some((g) => g.scope === 'derived-stack-patterns'));
  });

  it('zero inspected files is incomplete, never clean', (t) => {
    const dir = tmpDir(t);
    const target = path.join(dir, 'empty');
    fs.mkdirSync(target);
    const report = scanDefaults(target, {
      derivedPath: writeDerived(dir, DERIVED),
    });
    assert.equal(report.inspectedFiles, 0);
    assert.equal(report.exitCode, 10);
  });

  it('unreadable corpus aborts the scan with zero candidates', (t) => {
    const dir = tmpDir(t);
    const target = path.join(dir, 'target');
    fs.mkdirSync(target);
    fs.writeFileSync(path.join(target, 'app.ts'),
      "const s = process.env.API_SECRET || 'x';\n");
    const report = scanDefaults(target, {
      skillDir: path.join(dir, 'no-corpus'),
      derivedPath: writeDerived(dir, DERIVED),
    });
    assert.equal(report.aborted, true);
    assert.equal(report.candidates.length, 0);
    assert.equal(report.exitCode, 10);
    assert.ok(report.gaps.some((g) => g.scope === 'corpus'));
  });

  it('secret-named files are never read', (t) => {
    const dir = tmpDir(t);
    const target = path.join(dir, 'target');
    fs.mkdirSync(target);
    fs.writeFileSync(path.join(target, 'app.ts'), 'export const x = 1;\n');
    fs.writeFileSync(path.join(target, 'secrets.json'),
      '{"password": "should-not-be-read"}\n');
    const report = scanDefaults(target, {
      derivedPath: writeDerived(dir, DERIVED),
    });
    assert.equal(report.candidates.length, 0);
    assert.ok(!JSON.stringify(report).includes('should-not-be-read'));
  });

  it('overlong lines are a named gap, not silently uninspected', (t) => {
    const dir = tmpDir(t);
    const target = path.join(dir, 'target');
    fs.mkdirSync(target);
    fs.writeFileSync(path.join(target, 'bundle.js'),
      'const x = "' + 'a'.repeat(21000) + '";\n');
    const report = scanDefaults(target, {
      derivedPath: writeDerived(dir, DERIVED),
    });
    assert.equal(report.exitCode, 10);
    assert.ok(report.gaps.some((g) => /exceeded/.test(g.reason)),
      JSON.stringify(report.gaps));
  });

  it('malformed derived patterns are invalid input', () => {
    assert.throws(
      () => parseDerived('{"patterns":[{"category":"nope","regex":"x","note":"y"}]}',
        ['cors-wildcard']),
      /category/);
    assert.throws(() => parseDerived('not json', ['cors-wildcard']),
      /not valid JSON/);
    assert.throws(
      () => parseDerived(
        '{"patterns":[{"category":"cors-wildcard","regex":"(","note":"y"}]}',
        ['cors-wildcard']),
      /does not compile/);
    assert.throws(
      () => parseDerived(JSON.stringify({ patterns: [
        { id: 'dup', category: 'cors-wildcard', regex: 'a', note: 'y' },
        { id: 'dup', category: 'cors-wildcard', regex: 'b', note: 'y' },
      ] }), ['cors-wildcard']),
      /duplicated/);
  });
});

describe('corpus-check CLI exit codes', () => {
  const run = (args) => spawnSync(process.execPath, [SCRIPT, ...args],
    { encoding: 'utf8' });

  it('validate on the shipped corpus exits 0', () => {
    const result = run(['validate']);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(JSON.parse(result.stdout).ok, true);
  });

  it('--self-test exits 0', () => {
    const result = run(['--self-test']);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /self-test: ok/);
  });

  it('unknown command and bad root exit 64', () => {
    assert.equal(run(['frobnicate']).status, 64);
    assert.equal(run(['scan', '--root', '/no/such/dir']).status, 64);
    assert.equal(run(['scan', '--bogus']).status, 64);
    assert.equal(run(['validate', '--derived', 'x.json']).status, 64);
  });
});

describe('domain checklist references (P2-10)', () => {
  const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

  it('dimensional reference carries fixture and clean control', () => {
    const text = read(
      'skills/review-business-logic/references/dimensional-money-units.md');
    assert.match(text, /paise/);
    assert.match(text, /NAV/);
    assert.match(text, /basis points/);
    assert.match(text, /Planted-bug fixture \(must flag\)/);
    assert.match(text, /Clean control \(must not flag\)/);
    assert.match(read('skills/review-business-logic/SKILL.md'),
      /dimensional-money-units\.md/);
  });

  it('secret-serialization and bypass references exist and are wired', () => {
    const wired = [
      ['skills/review-privacy-ops/references/secret-serialization.md',
        'skills/review-privacy-ops/SKILL.md', /JSON\.stringify|serialization/i],
      ['skills/review-authz/references/bypass-patterns.md',
        'skills/review-authz/SKILL.md', /parent-resource IDOR/i],
      ['skills/review-api-surface/references/bypass-patterns.md',
        'skills/review-api-surface/SKILL.md', /webhook HMAC/i],
      ['skills/review-frontend/references/bypass-patterns.md',
        'skills/review-frontend/SKILL.md', /indirect XSS/i],
      ['skills/review-injection/references/bypass-patterns.md',
        'skills/review-injection/SKILL.md', /ZIP-slip/],
      ['skills/review-injection/references/source-control-and-framework-mitigations.md',
        'skills/review-injection/SKILL.md', /attacker-controlled/],
    ];
    for (const [reference, skill, pattern] of wired) {
      assert.match(read(reference), pattern, reference);
      assert.ok(read(skill).includes(path.basename(reference)),
        skill + ' must point at ' + reference);
    }
    const tables = read(
      'skills/review-injection/references/source-control-and-framework-mitigations.md');
    for (const stack of ['Mongoose', 'React', 'Phaser', 'Node']) {
      assert.ok(tables.includes(stack), stack);
    }
  });

  it('skill protocol states the refuting-verifier rules', () => {
    const skill = read('skills/review-insecure-defaults/SKILL.md');
    assert.match(skill, /refuted: true/);
    assert.match(skill, /never refutes/);
    assert.match(skill, /incomplete trace is refuted/i);
    assert.match(skill, /category:file:line/);
    assert.match(skill, /derived-stack-patterns/);
    assert.match(skill, /abort the sweep/i);
    assert.match(read('skills/loupe-audit/SKILL.md'),
      /review-insecure-defaults/);
    assert.match(read('skills/loupe-review/SKILL.md'),
      /review-insecure-defaults/);
    assert.match(read('content/ruleset.md'), /Insecure defaults corpus/);
  });
});
