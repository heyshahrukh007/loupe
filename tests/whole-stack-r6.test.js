'use strict';

// Regression tests for whole-stack review round 6 fixes. Each
// test names the finding class it pins; asserted shapes are the
// reviewer's repro shapes (ReDoS patterns are only checked for
// rejection, never executed against a hostile input).

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const securityModel = require('../scripts/security-model');
const { hasNestedQuantifier } = require('../scripts/corpus-check');
const { isBroadPattern, isBroadLine } =
  require('../scripts/scanner-leads');
const { scanSpecifiers, NON_LITERAL_SPECIFIER } =
  require('../scripts/check-deps');
const { checkBoundaries } = require('../scripts/boundaries');
const { scopeCovers } = require('../scripts/baseline');

const tempDirs = [];
function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r6-'));
  tempDirs.push(dir);
  return dir;
}
after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function run(script, args) {
  return spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', cwd: ROOT, timeout: 30000 });
}
const inDays = (days) =>
  new Date(Date.now() + days * 864e5).toISOString().slice(0, 10);

describe('r6 M1: check-deps parenthesized/.call loaders', () => {
  it('bare require references are flagged non-literal', () => {
    for (const source of [
      "(require)('evil')",
      "(0, require)('evil')",
      "[require][0]('evil')",
      "require.call(null, 'evil')",
      "require.apply(null, ['evil'])",
      "require?.call(null, 'evil')",
      'const r = require; r(\'evil\')',
    ]) {
      assert.deepEqual(scanSpecifiers(source),
        [NON_LITERAL_SPECIFIER], source);
    }
  });
  it('parenthesized module/process bases are flagged', () => {
    for (const source of [
      "(module).require('evil')",
      "((module))['require']('evil')",
      '(process).mainModule.require(\'evil\')',
      "(module?.require)('evil')",
      'const r = module.require; r(\'evil\')',
    ]) {
      assert.deepEqual(scanSpecifiers(source),
        [NON_LITERAL_SPECIFIER], source);
    }
    // Benign parenthesized members stay ordinary code.
    assert.deepEqual(scanSpecifiers('(module).exports = {};'), []);
    assert.deepEqual(scanSpecifiers('const e = (process).env;'), []);
  });
  it('octal member names decode and capture', () => {
    assert.deepEqual(scanSpecifiers(
      String.raw`module['\162equire']('evil')`), ['evil']);
  });
  it('createRequire uses not immediate-captured are flagged', () => {
    // Renamed destructure: the factory variable is untracked.
    assert.ok(scanSpecifiers(
      "const { createRequire: cr } = require('node:module');" +
      " cr(__filename)('evil')").includes(NON_LITERAL_SPECIFIER));
    // Member factory call captures its specifier.
    assert.deepEqual(scanSpecifiers(
      "const m = require('node:module');" +
      " m.createRequire(__filename)('evil')"),
    ['node:module', 'evil']);
    assert.deepEqual(scanSpecifiers(
      "m['createRequire'](__filename)('evil')"), ['evil']);
    // Bare factory reference.
    assert.deepEqual(scanSpecifiers(
      "const f = createRequire; f(__filename)('evil')"),
    [NON_LITERAL_SPECIFIER]);
    // Immediate factory+loader calls capture, exactly once.
    assert.deepEqual(scanSpecifiers(
      "require('node:module').createRequire(__filename)('evil')"),
    ['node:module', 'evil']);
    assert.deepEqual(scanSpecifiers(
      "createRequire(__filename)('node:fs')"), ['node:fs']);
  });
  it('plain require of a builtin stays clean, own repo passes', () => {
    assert.deepEqual(scanSpecifiers(
      "const fs = require('node:fs');"), ['node:fs']);
    assert.deepEqual(scanSpecifiers(
      'if (require.main === module) main();'), []);
    const own = run('check-deps.js', ['--root', ROOT]);
    assert.equal(own.status, 0, own.stdout + own.stderr);
  });
});

describe('r6 M2: corpus class decode complete', () => {
  it('in-class \\b and \\cX decode in atoms and ranges', () => {
    for (const pattern of [String.raw`[\b-\x7f]*a*b`,
      String.raw`[\b]*\x08*b`, String.raw`[\cA]*\x01*b`,
      String.raw`[\141]*a*b`, String.raw`\cA*\x01*b`]) {
      assert.equal(hasNestedQuantifier(pattern), true, pattern);
    }
  });
  it('\\u{...} does not decode without the u flag', () => {
    // [\u{61}] is {u,{,6,1,}}: overlaps u, disjoint from a.
    assert.equal(hasNestedQuantifier(
      String.raw`[\u{61}]*u*b`), true);
    assert.equal(hasNestedQuantifier(
      String.raw`[\u{61}]*a*b`), false);
    assert.equal(hasNestedQuantifier(
      String.raw`[\x62]*a*b`), false);
  });
});

describe('r6 S1: security-model boundaries + synonyms', () => {
  it('semicolon/abbreviation/date periods do not reset', () => {
    for (const text of [
      'confirmed; pending review resolves',
      'confirmed by Dr. May, pending',
      'confirmed on 2026.12.24, pending',
      'confirmed on 2026.12.24 pending',
    ]) {
      assert.equal(securityModel.isConfirmedText(text), false, text);
    }
  });
  it('new qualifiers do not confirm', () => {
    for (const text of [
      'almost confirmed', 'nearly confirmed', 'barely confirmed',
      'mostly confirmed', 'confirmed subject to review',
      'confirmed in principle', 'confirmed except for the db',
      'confirmed temporarily', 'confirmed for now',
    ]) {
      assert.equal(securityModel.isConfirmedText(text), false, text);
    }
  });
  it('plain confirmed still confirms', () => {
    for (const text of ['Status: confirmed',
      'confirmed — no issues found',
      'confirmed. Owner: May Chen',
      'confirmed. Next review: June']) {
      assert.equal(securityModel.isConfirmedText(text), true, text);
    }
  });
  it('new placeholder owners rejected, names accepted', () => {
    for (const owner of ['anybody', 'somebody', 'everyone',
      'whoever', 'undecided', 'unallocated', 'anonymous', 'na',
      'to be named', 'to be appointed', 'alice (left)',
      'alice (resigned)', 'ex-alice']) {
      assert.equal(securityModel.validOwner(owner), false, owner);
    }
    for (const owner of ['May Chen', 'alice', 'team']) {
      assert.equal(securityModel.validOwner(owner), true, owner);
    }
  });
  it('docs list the full sets as token lists, not substrings', () => {
    const doc = fs.readFileSync(
      path.join(ROOT, 'docs', 'security-model.md'), 'utf8');
    const tokenList = (from, to) => {
      const start = doc.indexOf(from);
      assert.ok(start !== -1, from);
      const end = doc.indexOf(to, start);
      assert.ok(end !== -1, to);
      return new Set(doc.slice(start + from.length, end)
        .split(/[\s/]+/)
        .map((token) => token.replace(/[^a-z0-9]/g, ''))
        .filter(Boolean));
    };
    const qualifiers = tokenList('full qualifier token set is',
      'the phrases');
    for (const token of securityModel.CONFIRMATION_QUALIFIERS) {
      assert.ok(qualifiers.has(token), 'qualifier ' + token);
    }
    const owners = tokenList('full placeholder token set is',
      ', plus an assign');
    for (const token of securityModel.PLACEHOLDER_OWNER_TOKENS) {
      assert.ok(owners.has(token), 'placeholder ' + token);
    }
    const stems = tokenList('a numeric-suffix stem',
      'followed by digits');
    for (const stem of securityModel.PLACEHOLDER_NUMERIC_STEMS) {
      assert.ok(stems.has(stem), 'numeric stem ' + stem);
    }
    const abbreviations = tokenList('abbreviations:', ')');
    for (const token of securityModel.SENTENCE_ABBREVIATIONS) {
      assert.ok(abbreviations.has(token), 'abbreviation ' + token);
    }
    const flat = doc.replace(/\s+/g, ' ');
    for (const phrase of
      securityModel.CONFIRMATION_QUALIFIER_PHRASES) {
      assert.ok(flat.includes('"' + phrase.join(' ') + '"'),
        'phrase ' + phrase.join(' '));
    }
    assert.match(doc, /be\/being\/get\/gets/);
    assert.match(doc, /may\/after\/next/);
  });
});

describe('r6 S2: scanner broad spellings normalize', () => {
  it('escaped slash, ./, single-char class, grouped/brace', () => {
    for (const pattern of [String.raw`src\/.*`,
      String.raw`^src\/.*$`, './src/.*', './*', '[s]rc/**',
      'src[/].*', '(?:src)/.*', '{src,lib}/.*']) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    assert.equal(isBroadLine('paths = ["src\\\\/.*"]'), true);
  });
  it('octal universal ranges and property universals broad', () => {
    for (const pattern of [String.raw`[\0-\177]*`,
      String.raw`[\000-\377]*`, String.raw`\p{Any}*`,
      String.raw`\P{L}*`]) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
  });
  it('narrow patterns stay narrow', () => {
    for (const pattern of [String.raw`[^\x2f]*`, '[^/]*',
      'src/[a-z]*.js', 'fixtures/.*', String.raw`\p{L}*`,
      'src/generated/**', '.{64}']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
    }
  });
});

describe('r6 S3: boundaries brace-branch + *-segment precision', () => {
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
  const reportFor = (rule, from, to) => checkBoundaries(
    boundaryRepo(), {
      config: { version: 1, rules: [rule],
        allowlist: [{ rule: rule.id, from, to,
          reason: 'because', expires: inDays(30) }] },
    });
  const hasBroadGap = (report) =>
    report.gaps.some((g) => /broad allowlist/.test(g.reason));
  it('covering one brace alternative wholesale is a gap', () => {
    const fromRule = { id: 'domain-no-infra', from: '{src/domain,src/app}/**',
      to: 'src/infra/**' };
    assert.ok(hasBroadGap(reportFor(fromRule,
      'src/domain/**', 'src/infra/db.js')));
    const toRule = { id: 'domain-no-infra', from: 'src/domain/**',
      to: '{src/infra,src/db}/**' };
    assert.ok(hasBroadGap(reportFor(toRule,
      'src/domain/a.js', 'src/infra/**')));
  });
  it('*-segment with a literal part stays narrow', () => {
    const rule = { id: 'domain-no-infra', from: 'src/domain/**',
      to: 'src/infra/**' };
    for (const [from, to] of [
      ['**/a.*', '**/db.js'],
      ['src/domain/a.*', 'src/infra/db.js'],
      ['a*.js', 'db.js'],
      ['**/a.js', '**/db.js'],
      ['src/domain/a.js', 'src/infra/db.js'],
    ]) {
      const report = reportFor(rule, from, to);
      assert.ok(!hasBroadGap(report), from + ' -> ' + to);
      assert.equal(report.exitCode, 0, from + ' -> ' + to);
    }
  });
  it('one-side subtree gap on either side (Nice, re-verify)', () => {
    const rule = { id: 'domain-no-infra', from: 'src/domain/**',
      to: 'src/infra/**' };
    for (const [from, to] of [
      ['src/domain/**', 'src/infra/db.js'],
      ['src/domain/a.js', 'src/infra/**'],
    ]) {
      assert.ok(hasBroadGap(reportFor(rule, from, to)),
        from + ' -> ' + to);
    }
    const own = run('boundaries.js', ['--root', ROOT]);
    assert.equal(own.status, 0, own.stderr);
    assert.equal(JSON.parse(own.stdout).summary.gaps, 0);
  });
});

describe('r6 S4: scopeCovers wider negation', () => {
  it('copula window and synonyms cover nothing', () => {
    for (const scope of [
      'src/a.js has been excluded', 'src/a.js got excluded',
      'src/a.js stays excluded', 'src/a.js is currently excluded',
      'src/a.js is also excluded', 'src/a.js — now excluded',
      'exception: src/a.js', 'exemption src/a.js',
      'waive src/a.js', 'drop src/a.js', 'remove src/a.js',
      'src/a.js is exempt', 'src/a.js is waived',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
  });
  it('attached negation overrides a broader prefix', () => {
    assert.equal(scopeCovers('src/ not:src/a.js', 'src/a.js'), false);
    assert.equal(
      scopeCovers('src/ except=src/a.js', 'src/a.js'), false);
  });
  it('positive scopes still cover', () => {
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
    assert.equal(scopeCovers('src/', 'src/a.js'), true);
    assert.equal(scopeCovers('src/a.js is covered', 'src/a.js'), true);
    assert.equal(scopeCovers('src/a.js now covered', 'src/a.js'), true);
  });
});

describe('r6 S5: seed fixtures exceed the old bounds', () => {
  it('long env/variable names beyond {0,32} still match', () => {
    const seed = JSON.parse(fs.readFileSync(path.join(ROOT,
      'skills', 'review-insecure-defaults', 'seed-patterns.json'),
    'utf8'));
    const byId = Object.fromEntries(seed.categories
      .flatMap((c) => c.patterns).map((p) => [p.id, p]));
    // Env-name suffix past the old {0,32} bound (now {0,64}).
    const suffix = '_VALUE_WITH_A_LONG_SUFFIX_NAME_HERE_0123456789';
    assert.ok(suffix.length > 32 && suffix.length <= 64);
    const env = byId['env-secret-literal-fallback'];
    assert.ok(new RegExp(env.regex, env.flags).test(
      "process.env.JWT_SECRET" + suffix + " || 'dev-signing-key'"));
    // Variable-name prefix/suffix around the secret stem.
    const assigned = byId['assigned-secret-literal'];
    assert.ok(new RegExp(assigned.regex, assigned.flags).test(
      "const myVeryLongApplicationPasswordValueForSigning = " +
      "'hunter2-hunter2';"));
    const corpus = run('corpus-check.js', ['validate']);
    assert.equal(corpus.status, 0, corpus.stdout + corpus.stderr);
  });
});
