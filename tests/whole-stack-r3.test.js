'use strict';

// Regression tests for whole-stack review round 3 fixes. Each test
// names the finding class it pins; asserted shapes are the
// reviewer's repro shapes (ReDoS patterns are only checked for
// rejection, never executed against a hostile input).

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const lib = require('../scripts/lib');
const securityModel = require('../scripts/security-model');
const { hasNestedQuantifier, validateCorpus } =
  require('../scripts/corpus-check');
const { isBroadPattern, isBroadLine } =
  require('../scripts/scanner-leads');
const { scanSpecifiers, checkDeps } = require('../scripts/check-deps');
const { checkBoundaries } = require('../scripts/boundaries');
const { diffSectionSkips, scanDiff } = require('../scripts/pre-check');
const { auditSkillTree } = require('../scripts/skill-audit');
const designNotes = require('../scripts/design-notes');
const { scopeCovers, hashTree } = require('../scripts/baseline');
const syncAdapters = require('../scripts/sync-adapters');

const tempDirs = [];
function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r3-'));
  tempDirs.push(dir);
  return dir;
}
after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function run(script, args, options = {}) {
  return spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', cwd: options.cwd || ROOT, timeout: 30000 });
}
const inDays = (days) =>
  new Date(Date.now() + days * 864e5).toISOString().slice(0, 10);
const today = () => new Date().toISOString().slice(0, 10);

describe('r3 M1: placeholder owners + future/question confirmation', () => {
  it('every placeholder synonym is no owner', () => {
    for (const owner of ['nobody', 'no one', 'no-one', 'unowned',
      'ownerless', 'vacant', 'to be assigned', 'awaiting assignment',
      'assign later', '—', '–', '(none)', '[none]', 'n.a.', 'nil',
      'unclaimed', 'none yet', 'TBD']) {
      assert.equal(securityModel.validOwner(owner), false, owner);
    }
    for (const owner of ['alice', 'May Chen']) {
      assert.equal(securityModel.validOwner(owner), true, owner);
    }
  });
  it('future/question/negated confirmation is not confirmed', () => {
    for (const text of ['will be confirmed', 'confirmed later',
      'confirmed? No', 'confirmed — no', 'confirmed (no)',
      'Status: will be confirmed.', 'not yet confirmed']) {
      assert.equal(securityModel.isConfirmedText(text), false, text);
    }
    assert.equal(securityModel.isConfirmedText(
      'confirmed by owner'), true);
    assert.equal(securityModel.isConfirmedText(
      'confirmed — no issues found'), true);
  });
  it('nobody + will-be-confirmed exclusion suppresses nothing', () => {
    const entry = {
      text: 'EXC-1 Scope: `src/a.js` category: authz. ' +
        'Owner: nobody. Status: will be confirmed. ' +
        'Review by: ' + inDays(90),
      owner: 'nobody',
      reviewBy: inDays(90),
    };
    assert.equal(securityModel.exclusionSuppresses(
      entry, { file: 'src/a.js', category: 'authz' }, today()), false);
    const resolved = { ...entry, owner: 'alice',
      text: entry.text.replace('nobody', 'alice')
        .replace('will be confirmed', 'confirmed') };
    assert.equal(securityModel.exclusionSuppresses(
      resolved, { file: 'src/a.js', category: 'authz' }, today()),
    true);
  });
});

describe('r3 S1: corpus sequential overlapping quantifiers', () => {
  it('catastrophic sequential shapes are rejected', () => {
    for (const pattern of ['a*'.repeat(8) + 'b', '.*'.repeat(4) + 'x',
      '\\w+\\w+\\w+', 'a*a*a*b', '[a-z]*[a-z]*[a-z]*x',
      '\\d*\\w*\\w*x']) {
      assert.equal(hasNestedQuantifier(pattern), true, pattern);
    }
  });
  it('disjoint neighbours and required separators stay legal', () => {
    for (const pattern of ['\\w+\\s+\\w+', '\\w*\\s*=', 'a*b*c',
      '(abc)+', 'a+?b', 'x{2,3}', '\\s*\\[?\\s{0,8}']) {
      assert.equal(hasNestedQuantifier(pattern), false, pattern);
    }
    const corpus = validateCorpus(
      path.join(ROOT, 'skills', 'review-insecure-defaults'));
    assert.equal(corpus.ok, true, corpus.errors.join('; '));
  });
});

describe('r3 S2: scanner broad spellings', () => {
  const broad = ['(?:.*)', '[\\s\\S]*', '[\\d\\D]*', '[^]*', '.+?',
    '.*?', '(?s:.*)+', '(.)*', 'src/**/**', '.{0,}'];
  it('every broad spelling is broad as pattern and as line', () => {
    for (const pattern of broad) {
      assert.equal(isBroadPattern(pattern), true, pattern);
      assert.equal(isBroadLine('paths = ["' + pattern + '"]'), true,
        pattern);
      assert.equal(isBroadLine('paths: ' + pattern), true, pattern);
    }
    for (const pattern of ['src/generated/**', 'src/*.js',
      'fixtures/example.json', '[^/]*']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
      // Narrow at the line layer too, quoted and unquoted (r4 S8:
      // candidate splitting must not fragment [^/]* into a bare *).
      assert.equal(isBroadLine('paths = ["' + pattern + '"]'), false,
        pattern);
      assert.equal(isBroadLine('paths: ' + pattern), false, pattern);
    }
    // And at the CLI layer: a narrow allowlist is flagged as
    // attack surface but config-audit exits 10 (not-inspected
    // configs), never 1 (broad).
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, '.gitleaks.toml'),
      '[allowlist]\npaths = ["[^/]*", "src/[a-z]*.js"]\n');
    assert.equal(run('scanner-leads.js',
      ['config-audit', '--root', dir]).status, 10);
  });
  it('config-audit exits 1 on each broad spelling', () => {
    const dir = tempDir();
    for (const pattern of broad) {
      fs.writeFileSync(path.join(dir, '.gitleaks.toml'),
        '[allowlist]\npaths = ["' + pattern + '"]\n');
      assert.equal(run('scanner-leads.js',
        ['config-audit', '--root', dir]).status, 1, pattern);
    }
  });
});

describe('r3 S3/Q1: check-deps specifier scan evasions', () => {
  it('comment/template/module/regex evasions are scanned', () => {
    for (const source of [
      "require /*c*/ ('evil')",
      "require//c\n('evil')",
      "import /*c*/ ('evil')",
      "import x from/*c*/'evil'",
      "`${require('evil')}`",
      "module.require('evil')",
      "const r = /'/; require('evil')",
      "const r = /require\\('decoy'\\)/; require('evil')",
    ]) {
      assert.deepEqual(scanSpecifiers(source), ['evil'], source);
    }
  });
  it('strings, division, and member require are not specifiers', () => {
    assert.deepEqual(scanSpecifiers(
      'const s = "require(\'evil\')"; const fs = require(\'node:fs\');'),
    ['node:fs']);
    assert.deepEqual(scanSpecifiers(
      'const x = a / b / c; require(\'node:path\');'), ['node:path']);
    assert.deepEqual(scanSpecifiers("foo.require('evil');"), []);
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, 'scripts'));
    fs.writeFileSync(path.join(dir, 'package.json'),
      JSON.stringify({ name: 'fixture' }));
    fs.writeFileSync(path.join(dir, 'scripts', 'a.js'),
      "const x = require /*c*/ ('left-pad');\n");
    assert.equal(checkDeps(dir).ok, false);
  });
});

describe('r3 S4: boundaries whole-tree allowlist', () => {
  function boundaryRepo() {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, 'src/domain'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'src/infra'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src/domain/a.js'),
      "import { db } from '../infra/db.js';\nexport const a = db;\n");
    fs.writeFileSync(path.join(dir, 'src/infra/db.js'),
      'export const db = {};\n');
    return dir;
  }
  const rule = { id: 'domain-no-infra', from: 'src/domain/**',
    to: 'src/infra/**' };
  it('src/** to src/** and src/** to lib/** are broad gaps', () => {
    for (const [from, to] of [['src/**', 'src/**'],
      ['src/**', 'lib/**'], ['**/src/**', 'src/**/**']]) {
      const report = checkBoundaries(boundaryRepo(), { config: {
        version: 1, rules: [rule],
        allowlist: [{ rule: 'domain-no-infra', from, to,
          reason: 'because', expires: inDays(30) }],
      } });
      assert.ok(report.gaps.some((g) => /broad allowlist/.test(g.reason)),
        from + ' -> ' + to);
      assert.notEqual(report.exitCode, 0);
    }
  });
  it('a narrow allowlist entry is not a broad gap', () => {
    const report = checkBoundaries(boundaryRepo(), { config: {
      version: 1, rules: [rule],
      allowlist: [{ rule: 'domain-no-infra',
        from: 'src/domain/a.js', to: 'src/infra/db.js',
        reason: 'because', expires: inDays(30) }],
    } });
    assert.ok(!report.gaps.some((g) => /broad allowlist/.test(g.reason)));
  });
});

describe('r3 S5: pre-check new symlink/gitlink sections', () => {
  const symlinkDiff = [
    'diff --git a/link b/link', 'new file mode 120000',
    'index 0000000..1234567', '--- /dev/null', '+++ b/link',
    '@@ -0,0 +1 @@', '+/etc/passwd', '',
  ].join('\n');
  const gitlinkDiff = [
    'diff --git a/sub b/sub', 'new file mode 160000',
    'index 0000000..1234567', '--- /dev/null', '+++ b/sub',
    '@@ -0,0 +1 @@', '+Subproject commit ' + 'a'.repeat(40), '',
  ].join('\n');
  it('both sections are skipped as uninspected', () => {
    assert.ok(diffSectionSkips(symlinkDiff)
      .some((s) => s.file === 'link' && /symlink/.test(s.reason)));
    assert.ok(diffSectionSkips(gitlinkDiff)
      .some((s) => s.file === 'sub' && /gitlink/.test(s.reason)));
    assert.ok(scanDiff(symlinkDiff).skipped.length > 0);
    assert.ok(scanDiff(gitlinkDiff).skipped.length > 0);
  });
  it('diff mode exits 10 (incomplete), never clean', () => {
    const dir = tempDir();
    for (const [name, diff] of [['link', symlinkDiff],
      ['sub', gitlinkDiff]]) {
      const file = path.join(dir, name + '.diff');
      fs.writeFileSync(file, diff);
      const result = run('pre-check.js',
        ['diff', '--root', dir, '--diff-file', file]);
      assert.equal(result.status, 10, name + ': ' + result.stdout);
    }
  });
});

describe('r3 Q2: skill-audit CRLF', () => {
  it('a CRLF SKILL.md produces no hidden-character leads', () => {
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, 'SKILL.md'),
      ['---', 'name: clean', 'description: Reads and reports.', '---',
        '', '# Clean', '', 'Plain prose.', ''].join('\r\n'));
    const result = auditSkillTree(dir);
    assert.deepEqual(result.leads, []);
    assert.equal(result.inspected.skills, 1);
    assert.equal(run('skill-audit.js',
      ['scan', '--root', dir]).status, 0);
  });
});

describe('r3 Q3: --flag=--value consumed everywhere', () => {
  it('lib normalization splits the = form', () => {
    assert.deepEqual(lib.normalizeCliArgs(['--root=--dashroot'],
      { valueFlags: ['--root'] }).args, ['--root', '--dashroot']);
    assert.throws(() => lib.normalizeCliArgs(['--root', '--dashroot'],
      { valueFlags: ['--root'] }), /requires a value/);
  });
  it('baseline/design consume the dash root (outcome names it)', () => {
    const dir = tempDir();
    const dashRoot = path.join(dir, '--dashroot');
    fs.mkdirSync(path.join(dashRoot, '.loupe', 'decisions'),
      { recursive: true });
    const bl = run('baseline.js', ['check', '--root=--dashroot'],
      { cwd: dir });
    assert.ok(bl.stderr.includes(
      path.join('--dashroot', '.loupe', 'baseline.json')), bl.stderr);
    const de = run('design.js',
      ['decisions', 'validate', '--root=--dashroot'], { cwd: dir });
    assert.equal(de.status, 10, de.stderr);
    assert.ok(de.stderr.includes(
      path.join('--dashroot', '.loupe', 'decisions')), de.stderr);
  });
  it('check-deps and skill-audit consume it too', () => {
    const dir = tempDir();
    const dashRoot = path.join(dir, '--dashroot');
    fs.mkdirSync(path.join(dashRoot, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(dashRoot, 'package.json'),
      JSON.stringify({ name: 'fixture' }));
    fs.writeFileSync(path.join(dashRoot, 'scripts', 'a.js'),
      "const fs = require('node:fs');\n");
    const skillRoot = path.join(dir, '--skillroot');
    fs.mkdirSync(skillRoot, { recursive: true });
    fs.writeFileSync(path.join(skillRoot, 'SKILL.md'),
      '---\nname: clean\ndescription: Reads.\n---\n\n# Clean\n');
    assert.equal(run('check-deps.js', ['--root=--dashroot'],
      { cwd: dir }).status, 0);
    assert.equal(run('skill-audit.js',
      ['scan', '--root=--skillroot'], { cwd: dir }).status, 0);
    // Boundaries pin asserts the consumed outcome, not just
    // status 0 (r4 S8): the report must name the dash root's
    // config and inspected files.
    fs.mkdirSync(path.join(dashRoot, '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(dashRoot, '.loupe', 'boundaries.json'),
      JSON.stringify({ version: 1, rules: [] }));
    fs.mkdirSync(path.join(dashRoot, 'src'), { recursive: true });
    fs.writeFileSync(path.join(dashRoot, 'src', 'a.js'),
      'export const a = 1;\n');
    const boundariesRun = run('boundaries.js', ['--root=--dashroot'],
      { cwd: dir });
    // Round 25: explicit empty rules is incomplete (10), never clean.
    assert.equal(boundariesRun.status, 10, boundariesRun.stderr);
    const report = JSON.parse(boundariesRun.stdout);
    assert.equal(report.config, '.loupe/boundaries.json');
    assert.ok(report.filesInspected >= 1, boundariesRun.stdout);
  });
});

describe('r3 Q4: fitness script/reference not-executed', () => {
  function fitnessRepo(check) {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, '.loupe'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'scripts', 'check.js'),
      'process.exit(0);\n');
    fs.writeFileSync(path.join(dir, 'README.md'), '# fixture\n');
    fs.writeFileSync(path.join(dir, '.loupe', 'fitness.md'), [
      '# Fitness functions', '',
      '## FF-1 Guarded invariant',
      '- Protects: invariant: the guard stays in place',
      '- Check: ' + check,
      '- Mode: blocking', '',
    ].join('\n'));
    return dir;
  }
  it('script: and reference: exit 10 under --run-fitness', () => {
    for (const check of ['script: scripts/check.js',
      'reference: README.md']) {
      const dir = fitnessRepo(check);
      const ran = designNotes.validateNotes(dir,
        { required: ['fitness'], runFitness: true });
      assert.equal(ran.fitness.entries[0].status, 'not-executed',
        check);
      assert.equal(ran.exitCode, 10, check);
      const referenced = designNotes.validateNotes(dir,
        { required: ['fitness'] });
      assert.equal(referenced.fitness.entries[0].status,
        'referenced', check);
      assert.equal(referenced.exitCode, 0, check);
    }
  });
  it('own registry: every FF heading is an executed command', () => {
    const registry = fs.readFileSync(
      path.join(ROOT, '.loupe', 'fitness.md'), 'utf8');
    const headings = registry.match(/^## FF-\d+ /gm) || [];
    const checks = registry.match(/^- Check: .*$/gm) || [];
    assert.ok(headings.length > 0);
    assert.equal(checks.length, headings.length);
    assert.ok(checks.every((line) =>
      line.startsWith('- Check: command: node ')), checks.join('\n'));
    const report = designNotes.validateNotes(ROOT,
      { required: ['fitness'], runFitness: true });
    assert.equal(report.fitness.entries.length, headings.length);
    assert.equal(report.exitCode, 0,
      JSON.stringify(report.gaps));
  });
});

describe('r3 Q5: eval delta semantics stated consistently', () => {
  it('ruleset, audit skill, and checker header agree', () => {
    const ruleset = fs.readFileSync(
      path.join(ROOT, 'content', 'ruleset.md'), 'utf8');
    const skill = fs.readFileSync(
      path.join(ROOT, 'skills', 'loupe-audit', 'SKILL.md'), 'utf8');
    const header = fs.readFileSync(
      path.join(ROOT, 'scripts', 'eval-check.js'), 'utf8')
      .slice(0, 2000);
    for (const text of [ruleset, skill, header]) {
      assert.match(text, /ceiling/);
      assert.match(text, /regress/);
    }
    assert.doesNotMatch(skill, /ablation delta at\/below zero/);
    assert.doesNotMatch(ruleset, /Δ at\/below zero on effectiveness/);
  });
});

describe('r3 nice: sync-adapters, hashTree, scope, re-exports', () => {
  it('sync pre-checks all targets: symlink refuses, nothing written', () => {
    const dir = tempDir();
    const outside = path.join(tempDir(), 'outside.md');
    fs.mkdirSync(path.join(dir, 'content'), { recursive: true });
    fs.mkdirSync(path.join(dir, '.cursor', 'rules'),
      { recursive: true });
    // Substantive ruleset (r28: a stub source is refused before
    // the target pre-check this test exercises).
    fs.writeFileSync(path.join(dir, 'content', 'ruleset.md'),
      '# Rules\n\nReview carefully and report evidence.\n');
    fs.writeFileSync(path.join(dir, 'AGENTS.md'), 'original\n');
    fs.writeFileSync(outside, 'outside\n');
    fs.symlinkSync(outside,
      path.join(dir, '.cursor', 'rules', 'loupe.mdc'));
    assert.throws(() => syncAdapters.sync(false, dir),
      /symbolic-link/);
    // Pre-check ran before any write: the first target is untouched
    // and the symlink target was never followed.
    assert.equal(fs.readFileSync(path.join(dir, 'AGENTS.md'), 'utf8'),
      'original\n');
    assert.equal(fs.readFileSync(outside, 'utf8'), 'outside\n');
    assert.equal(syncAdapters.main([], dir), 64);
  });
  it('hashTree cap applies to the symlink branch', () => {
    // Symlink-only tree (r4 S8): no regular file can trip the cap
    // for the symlink branch, so this fails if links are uncapped.
    const dir = tempDir();
    for (const name of ['a', 'b', 'c']) {
      fs.symlinkSync(path.join(dir, 'missing-target'),
        path.join(dir, name));
    }
    assert.throws(
      () => hashTree(dir, undefined, undefined, { maxFiles: 2 }),
      /exceeds 2 files/);
    assert.equal(Object.keys(hashTree(dir)).length, 3);
  });
  it('scopeCovers: path segments are not negation words', () => {
    assert.equal(scopeCovers('src/no/a.js', 'src/no/a.js'), true);
    assert.equal(scopeCovers('src/not/a.js', 'src/not/a.js'), true);
    assert.equal(scopeCovers('does NOT cover src/a.js', 'src/a.js'),
      false);
    assert.equal(scopeCovers('except src/a.js', 'src/a.js'), false);
    assert.equal(scopeCovers('does-not-cover src/a.js', 'src/a.js'),
      false);
    assert.equal(scopeCovers('not:src/a.js', 'src/a.js'), false);
  });
  it('findings.js no longer re-exports lib helpers', () => {
    const findings = require('../scripts/findings');
    assert.equal(findings.CONTROL_OR_BIDI, undefined);
    assert.equal(findings.validCalendarDate, undefined);
    assert.equal(findings.isRepoRelativePath, undefined);
  });
});
