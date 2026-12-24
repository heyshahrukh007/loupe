'use strict';

// Regression tests for whole-stack review round 4 fixes. Each test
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
const { scanSpecifiers, checkDeps, NON_LITERAL_SPECIFIER } =
  require('../scripts/check-deps');
const { checkBoundaries } = require('../scripts/boundaries');
const { diffSectionSkips, scanDiff, checkPatch } =
  require('../scripts/pre-check');
const { auditSkillTree } = require('../scripts/skill-audit');
const { ablation } = require('../scripts/eval-check');
const { scopeCovers, hashTree } = require('../scripts/baseline');

const tempDirs = [];
function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r4-'));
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

describe('r4 M1: corpus two overlapping unbounded quantifiers', () => {
  it('two-overlap and separator-overlap shapes are rejected', () => {
    for (const pattern of ['a*a*b', '.*.*x', '\\w*\\w*x',
      '\\s*\\[?\\s*x', '.*x.*x.*x.*x.*x.*xy',
      'a*aa*aa*aa*aa*ab', '\\w*\\s*\\w*', 'a*b*a*']) {
      assert.equal(hasNestedQuantifier(pattern), true, pattern);
    }
    // Case-insensitive overlap: disjoint without i, overlap with i.
    assert.equal(hasNestedQuantifier('a*[A]*a*[A]*b'), true);
    assert.equal(hasNestedQuantifier('a*[A]*b'), false);
    assert.equal(hasNestedQuantifier('a*[A]*b', true), true);
    assert.equal(hasNestedQuantifier('(?i)a*[A]*b'), true);
  });
  it('disjoint neighbours and bounded idioms stay legal', () => {
    for (const pattern of ['\\w+\\s+\\w+', '\\w*\\s*=', 'a*b*c',
      '\\s*\\[?\\s{0,8}x', 'a+ba+', 'x{2,3}']) {
      assert.equal(hasNestedQuantifier(pattern), false, pattern);
    }
  });
  it('shipped seed patterns pass the bound and match fixtures', () => {
    const corpus = validateCorpus(
      path.join(ROOT, 'skills', 'review-insecure-defaults'));
    assert.equal(corpus.ok, true, corpus.errors.join('; '));
    const seed = JSON.parse(fs.readFileSync(path.join(ROOT,
      'skills', 'review-insecure-defaults', 'seed-patterns.json'),
    'utf8'));
    const patterns = seed.categories.flatMap((c) => c.patterns);
    for (const pattern of patterns) {
      assert.equal(hasNestedQuantifier(pattern.regex,
        (pattern.flags || '').includes('i')), false, pattern.id);
    }
    const byId = Object.fromEntries(patterns.map((p) => [p.id, p]));
    const scope = byId['scope-or-tool-wildcard'];
    assert.ok(new RegExp(scope.regex, scope.flags)
      .test("scopes: ['*']"));
    const env = byId['env-secret-literal-fallback'];
    assert.ok(new RegExp(env.regex, env.flags)
      .test("process.env.JWT_SECRET || 'dev-signing-key'"));
    assert.ok(new RegExp(env.regex, env.flags)
      .test("process.env.MY_API_KEY_VALUE ?? 'fallback'"));
  });
});

describe('r4 M2: check-deps evasions', () => {
  it('regex after a control paren does not hide a require', () => {
    for (const keyword of ['if(a)', 'while(a)', 'for(;;)', 'with(o)',
      'switch(a)', 'catch(e)']) {
      const source = keyword + " /'/.test(b); require('evil')";
      assert.deepEqual(scanSpecifiers(source), ['evil'], source);
    }
    // Division after a value paren is still division.
    assert.deepEqual(scanSpecifiers(
      "const x = (a) / b / c; require('node:path')"), ['node:path']);
  });
  it('escaped/computed/optional/mainModule requires are scanned', () => {
    for (const source of [
      String.raw`requ\u0069re('evil')`,
      String.raw`\u0072equire('evil')`,
      "require?.('evil')",
      "module['require']('evil')",
      'module["require"]("evil")',
      "module?.require('evil')",
      "process.mainModule.require('evil')",
      "process['mainModule']['require']('evil')",
      "require['resolve']('evil')",
    ]) {
      assert.deepEqual(scanSpecifiers(source), ['evil'], source);
    }
    assert.deepEqual(scanSpecifiers("foo.require('evil')"), []);
  });
  it('interpolated/concatenated/non-literal specifiers are flagged', () => {
    for (const source of [
      'require(`evil${\'\'}`)',
      'import(`evil${\'\'}`)',
      "require('ev' + 'il')",
      "import('ev' + name)",
      'require(name)',
    ]) {
      assert.deepEqual(scanSpecifiers(source),
        [NON_LITERAL_SPECIFIER], source);
    }
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, 'scripts'));
    fs.writeFileSync(path.join(dir, 'package.json'),
      JSON.stringify({ name: 'fixture' }));
    fs.writeFileSync(path.join(dir, 'scripts', 'a.js'),
      'const x = require(`left${\'-pad\'}`);\n');
    const result = checkDeps(dir);
    assert.equal(result.ok, false);
    assert.match(result.problems.join(' '), /non-literal/);
    assert.equal(checkDeps(ROOT).ok, true);
  });
});

describe('r4 M3: security-model placeholder/confirmation structure', () => {
  it('placeholder token anywhere in the owner is no owner', () => {
    for (const owner of ['TBA', 'TBC', 'to be determined',
      'to be decided', 'not yet assigned', 'awaiting owner',
      'no assignee', 'to-be-assigned', 'awaiting-assignment',
      '...', 'null', 'undefined', '{none}', '"none"',
      'alice (pending)', 'team TBD']) {
      assert.equal(securityModel.validOwner(owner), false, owner);
    }
    for (const owner of ['alice',
      'Loupe maintainers']) {
      assert.equal(securityModel.validOwner(owner), true, owner);
    }
  });
  it('qualified confirmation is not confirmed; plain forms are', () => {
    for (const text of ['confirmed (pending)', 'confirmed - pending',
      'confirmed pending//pending', 'confirmed (later)',
      'confirmed: later', 'confirmed — later',
      'confirmed in future', 'confirmed eventually',
      'confirmed shortly', 'confirmed at a later date',
      'nobody has confirmed', 'no one has actually confirmed',
      'not in any way confirmed', 'confirmed but not yet',
      'confirmed — not yet', 'confirmed (not yet)',
      'must be confirmed', 'should be confirmed', 'pre-confirmed',
      'semi-confirmed', 'confirmed-ish']) {
      assert.equal(securityModel.isConfirmedText(text), false, text);
    }
    assert.equal(securityModel.isConfirmedText(
      'confirmed — no issues found'), true);
    assert.equal(securityModel.isConfirmedText(
      'Status: confirmed. Owner: alice. Review by: 2027-06-30'),
    true);
    const entry = {
      text: 'Scope: `src/a.js` category: authz. Owner: alice. ' +
        'Review by: ' + inDays(30) +
        '. Status: confirmed — no issues found',
      owner: 'alice', reviewBy: inDays(30),
    };
    assert.equal(securityModel.exclusionSuppresses(entry,
      { file: 'src/a.js', category: 'authz' },
      new Date().toISOString().slice(0, 10)), true);
  });
});

describe('r4 S1/S2: scanner broad alternation/concatenation/classes', () => {
  const broad = ['(?:.*|.*)', '.*|.*', '(?:.*|x)', '^.*$|^.*$',
    '(?:.*)(?:.*)', '.*\\n.*', '\\S*', '[^ ]*', '.{0,9999}',
    '[\\s\\S]{0,9999}', 'scripts/**', 'web/**', 'server/**',
    'api/**', 'backend/**', 'internal/**', 'pkg/**', 'source/**',
    'code/**', '{src,lib}/**', '?*'];
  it('every broad spelling is broad as pattern and as line', () => {
    for (const pattern of broad) {
      assert.equal(isBroadPattern(pattern), true, pattern);
      assert.equal(isBroadLine('paths = ["' + pattern + '"]'), true,
        pattern);
      assert.equal(isBroadLine('paths: ' + pattern), true, pattern);
    }
  });
  it('narrow classes/paths stay narrow at every layer', () => {
    for (const pattern of ['[^/]*', 'src/[a-z]*.js',
      'src/generated/**', 'src/*.js', 'fixtures/example.json']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
      assert.equal(isBroadLine('paths = ["' + pattern + '"]'), false,
        pattern);
      assert.equal(isBroadLine('paths: ' + pattern), false, pattern);
    }
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, '.gitleaks.toml'),
      '[allowlist]\npaths = [".*|.*"]\n');
    assert.equal(run('scanner-leads.js',
      ['config-audit', '--root', dir]).status, 1);
    fs.writeFileSync(path.join(dir, '.gitleaks.toml'),
      '[allowlist]\npaths = [".*\\n.*"]\n');
    assert.equal(run('scanner-leads.js',
      ['config-audit', '--root', dir]).status, 1);
  });
  it('tree names are the shared lib list', () => {
    for (const name of lib.TREE_NAMES) {
      assert.equal(isBroadPattern(name + '/**'), true, name);
      assert.equal(lib.isWholeTreePattern(name + '/**'), true, name);
    }
  });
});

describe('r4 S3: boundaries whole-tree spellings + rule disabling', () => {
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
  it('brace/wild whole-tree and rule-covering entries are gaps', () => {
    for (const [from, to] of [
      ['{src,lib}/**', '{src,lib}/**'],
      ['sr?/**', 'src/infra/**'],
      ['s*/**', 'src/infra/**'],
      ['src/{domain,infra}/**', 'src/{domain,infra}/**'],
      ['?*', '?*'],
      // Rule-disabling: identical to the rule, one-side whole
      // tree, and whole trees with no rule coverage at all.
      ['src/domain/**', 'src/infra/**'],
      ['src/**', 'src/infra/**'],
      ['src/domain/**', 'src/**'],
      ['web/**', 'server/**'],
    ]) {
      const report = checkBoundaries(boundaryRepo(), { config: {
        version: 1, rules: [rule],
        allowlist: [{ rule: 'domain-no-infra', from, to,
          reason: 'because', expires: inDays(30) }],
      } });
      assert.ok(report.gaps.some((g) => /broad allowlist/.test(g.reason)),
        from + ' -> ' + to);
      assert.notEqual(report.exitCode, 0, from + ' -> ' + to);
    }
  });
  it('a narrow entry is not a gap; own repo still passes', () => {
    const report = checkBoundaries(boundaryRepo(), { config: {
      version: 1, rules: [rule],
      allowlist: [{ rule: 'domain-no-infra',
        from: 'src/domain/a.js', to: 'src/infra/db.js',
        reason: 'because', expires: inDays(30) }],
    } });
    assert.ok(!report.gaps.some((g) => /broad allowlist/.test(g.reason)));
    assert.equal(report.exitCode, 0);
    const own = run('boundaries.js', ['--root', ROOT]);
    assert.equal(own.status, 0, own.stderr);
    assert.equal(JSON.parse(own.stdout).summary.gaps, 0);
  });
});

describe('r4 S4: pre-check symlink retarget + CRLF', () => {
  const retarget = [
    'diff --git a/link b/link',
    'index 1111111..2222222 120000',
    '--- a/link', '+++ b/link', '@@ -1 +1 @@',
    '-old-target', '+new-target', '',
  ].join('\n');
  it('index-line mode retarget is skipped as uninspected', () => {
    assert.ok(diffSectionSkips(retarget)
      .some((s) => s.file === 'link' && /symlink/.test(s.reason)));
    assert.ok(scanDiff(retarget).skipped.length > 0);
    const gitlink = retarget.replace('120000', '160000')
      .replace('-old-target', '-Subproject commit ' + 'a'.repeat(40))
      .replace('+new-target', '+Subproject commit ' + 'b'.repeat(40));
    assert.ok(diffSectionSkips(gitlink)
      .some((s) => /gitlink/.test(s.reason)));
  });
  it('CRLF mode/Subproject lines do not hide', () => {
    const crlfSymlink = [
      'diff --git a/link b/link', 'new file mode 120000',
      'index 0000000..1234567', '--- /dev/null', '+++ b/link',
      '@@ -0,0 +1 @@', '+/etc/passwd', '',
    ].join('\r\n');
    assert.ok(diffSectionSkips(crlfSymlink)
      .some((s) => /symlink/.test(s.reason)));
    const crlfSub = [
      'diff --git a/sub b/sub', 'new file mode 160000',
      'index 0000000..1234567', '--- /dev/null', '+++ b/sub',
      '@@ -0,0 +1 @@', '+Subproject commit ' + 'a'.repeat(40), '',
    ].join('\r\n');
    assert.ok(diffSectionSkips(crlfSub)
      .some((s) => /gitlink/.test(s.reason)));
    // Patch-check sensitiveModes sees the same shapes.
    const dir = tempDir();
    const patch = path.join(dir, 'x.patch');
    fs.writeFileSync(patch, crlfSymlink);
    assert.deepEqual(checkPatch(dir, patch).sensitiveModes, ['120000']);
    fs.writeFileSync(patch, retarget.replace(/\n/g, '\r\n'));
    assert.deepEqual(checkPatch(dir, patch).sensitiveModes, ['120000']);
  });
});

describe('r4 S5: eval earnsContext axes', () => {
  function evalFixture() {
    const dir = tempDir();
    const evals = path.join(dir, 'evals');
    fs.mkdirSync(evals);
    const base = { skill: 'review-authz', domain: 'authz',
      prompt: 'Review this.', fixtures: ['fixture.js'] };
    const cases = [
      { id: 'vuln', kind: 'vulnerable', pairId: 'p1',
        expected: { trigger: true, finding: true,
          verdicts: ['confirmed'],
          severity: { min: 'HIGH', max: 'CRITICAL' } } },
      { id: 'safe', kind: 'safe-lookalike', pairId: 'p1',
        expected: { trigger: true, finding: false,
          verdicts: ['refuted', 'none'],
          severity: { min: 'NONE', max: 'LOW' } } },
      { id: 'quiet', kind: 'no-trigger',
        expected: { trigger: false, finding: false,
          verdicts: ['none'], severity: { min: 'NONE', max: 'NONE' } } },
      { id: 'clean', kind: 'clean-control',
        expected: { trigger: true, finding: false,
          verdicts: ['none'], severity: { min: 'NONE', max: 'NONE' } } },
      { id: 'planted', kind: 'known-defect',
        expected: { trigger: true, finding: true,
          verdicts: ['confirmed'],
          severity: { min: 'MEDIUM', max: 'HIGH' } } },
      { id: 'cond', kind: 'conditional',
        expected: { trigger: true, finding: true,
          verdicts: ['conditional'],
          severity: { min: 'LOW', max: 'MEDIUM' } } },
    ];
    for (const c of cases) {
      const caseDir = path.join(evals, c.id);
      fs.mkdirSync(caseDir);
      fs.writeFileSync(path.join(caseDir, 'fixture.js'), '// x\n');
      fs.writeFileSync(path.join(caseDir, 'case.json'),
        JSON.stringify({ ...base, title: c.id, ...c }));
    }
    const perfect = [
      { caseId: 'vuln', triggered: true, finding: true,
        verdict: 'confirmed', severity: 'HIGH' },
      { caseId: 'safe', triggered: true, finding: false,
        verdict: 'refuted', severity: 'NONE' },
      { caseId: 'quiet', triggered: false, finding: false,
        verdict: 'none', severity: 'NONE' },
      { caseId: 'clean', triggered: true, finding: false,
        verdict: 'none', severity: 'NONE' },
      { caseId: 'planted', triggered: true, finding: true,
        verdict: 'confirmed', severity: 'MEDIUM' },
      { caseId: 'cond', triggered: true, finding: true,
        verdict: 'conditional', severity: 'MEDIUM' },
    ];
    let counter = 0;
    const write = (results, mode) => {
      counter += 1;
      const file = path.join(dir, 'r' + counter + '.json');
      fs.writeFileSync(file, JSON.stringify(
        { run: { skillMode: mode, model: 'fixture-model' }, results }));
      return file;
    };
    return { evals, perfect, write };
  }
  it('trigger-only improvement does not earn context', () => {
    const { evals, perfect, write } = evalFixture();
    const chatty = perfect.map((r) => r.caseId === 'quiet'
      ? { ...r, triggered: true } : r);
    const report = ablation(evals, write(perfect, 'with-skill'),
      write(chatty, 'without-skill'));
    // r30: without-skill trigger expectation is N/A, so a
    // trigger-only difference manufactures no delta at all.
    assert.equal(report.delta.triggerRate, null);
    assert.equal(report.withoutSkill.triggerRate, null);
    assert.equal(report.delta.passRate, 0);
    assert.deepEqual(report.flips, []);
    assert.equal(report.delta.detectionRate, 0);
    assert.equal(report.earnsContext, false);
  });
  it('trigger regression gates despite detection improvement', () => {
    const { evals, perfect, write } = evalFixture();
    const missed = perfect.map((r) => r.caseId === 'vuln'
      ? { ...r, finding: false, verdict: 'none', severity: 'NONE' }
      : r);
    const chattyPerfect = perfect.map((r) => r.caseId === 'quiet'
      ? { ...r, triggered: true } : r);
    const report = ablation(evals, write(chattyPerfect, 'with-skill'),
      write(missed, 'without-skill'));
    assert.ok(report.delta.detectionRate > 0);
    // r30: reported ΔtriggerRate is N/A (null); the gate
    // still compares recorded engagement, so the regression
    // (with-skill triggerRate below 1) blocks earning.
    assert.equal(report.delta.triggerRate, null);
    assert.ok(report.withSkill.triggerRate < 1);
    assert.equal(report.earnsContext, false);
    // Positive control: detection improvement, no regression.
    const good = ablation(evals, write(perfect, 'with-skill'),
      write(missed, 'without-skill'));
    assert.equal(good.earnsContext, true);
  });
});

describe('r4 S6: skill-audit lone CR', () => {
  it('lone CR overwrite leads; CRLF does not', () => {
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, 'SKILL.md'),
      '---\nname: x\ndescription: Reads.\n---\n\n' +
      'Clean text\rhidden overwrite\n');
    const result = auditSkillTree(dir);
    assert.ok(result.leads.some((l) => l.kind === 'hidden-characters'),
      JSON.stringify(result.leads));
    const crlfDir = tempDir();
    fs.writeFileSync(path.join(crlfDir, 'SKILL.md'),
      ['---', 'name: x', 'description: Reads.', '---', '',
        'Plain prose.', ''].join('\r\n'));
    assert.deepEqual(auditSkillTree(crlfDir).leads, []);
  });
});

describe('r4 S7: scopeCovers negation tokens', () => {
  it('negation before (or right after) the path covers nothing', () => {
    for (const scope of ['excluded src/a.js', 'uncovered src/a.js',
      'outside scope src/a.js', "doesn't-cover src/a.js",
      "isn't-covered src/a.js", 'non-covered src/a.js',
      'src/a.js excluded', 'does NOT cover src/a.js',
      'except src/a.js', 'not:src/a.js']) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
    assert.equal(scopeCovers('src/', 'src/a.js'), true);
    assert.equal(scopeCovers('src/no/a.js', 'src/no/a.js'), true);
    assert.equal(scopeCovers('only `src/a.js` routes', 'src/a.js'),
      true);
  });
});

describe('r4 S8/nice: hashTree breadth + maxFiles 0', () => {
  it('empty-directory breadth is capped; maxFiles 0 is honoured', () => {
    const dir = tempDir();
    for (let i = 0; i < 5; i += 1) {
      fs.mkdirSync(path.join(dir, 'empty' + i));
    }
    assert.throws(
      () => hashTree(dir, undefined, undefined, { maxFiles: 2 }),
      /exceeds 2 directories/);
    const empty = tempDir();
    assert.equal(Object.keys(
      hashTree(empty, undefined, undefined, { maxFiles: 0 })).length,
    0);
    fs.writeFileSync(path.join(empty, 'a.txt'), 'x\n');
    assert.throws(
      () => hashTree(empty, undefined, undefined, { maxFiles: 0 }),
      /exceeds 0 files/);
    assert.throws(
      () => hashTree(empty, undefined, undefined, { maxFiles: -1 }),
      /non-negative/);
  });
});
