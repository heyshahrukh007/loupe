'use strict';

// Regression tests for whole-stack review round 5 fixes. Each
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
const { diffSectionSkips, checkPatch } = require('../scripts/pre-check');
const { scopeCovers } = require('../scripts/baseline');

const tempDirs = [];
function tempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r5-'));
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

describe('r5 M1: corpus group-hidden overlapping unbounded', () => {
  it('group-hidden shapes reject like their flat equivalents', () => {
    for (const pattern of ['(?:a*)(?:a*)b', 'a*(?:a*)b',
      '.*(?:x.*)y', '(?:.*)(?:.*)y', '(?:a*|b)a*b',
      'a*(?:b)?a*']) {
      assert.equal(hasNestedQuantifier(pattern), true, pattern);
    }
  });
  it('disjoint separators inside groups stay legal', () => {
    for (const pattern of [String.raw`\s*(?:x.*)y`,
      '(?:a*b)(?:a*b)', String.raw`\w+\s+\w+`,
      String.raw`\s*\[?\s{0,64}`]) {
      assert.equal(hasNestedQuantifier(pattern), false, pattern);
    }
  });
});

describe('r5 M2: corpus class escapes decoded', () => {
  it('hex/unicode class atoms and range endpoints decode', () => {
    for (const pattern of [String.raw`[\x61]*a*b`,
      String.raw`[\u0061]*a*b`,
      String.raw`[\x61-\x63]*a*b`, String.raw`[a-\x63]*a*b`]) {
      assert.equal(hasNestedQuantifier(pattern), true, pattern);
    }
    // \u{...} does not decode without the u flag (r6 M2):
    // [\u{61}] is {u,{,6,1,}}, disjoint from a, overlapping u.
    assert.equal(hasNestedQuantifier(
      String.raw`[\u{61}]*a*b`), false);
    assert.equal(hasNestedQuantifier(
      String.raw`[\u{61}]*u*b`), true);
    // A decoded disjoint class stays legal.
    assert.equal(hasNestedQuantifier(
      String.raw`[\x62]*a*b`), false);
  });
  it('seed patterns stay legal and match their fixtures', () => {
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
      .test("scopes: [          '*']"));
    const env = byId['env-secret-literal-fallback'];
    assert.ok(new RegExp(env.regex, env.flags).test(
      "process.env.JWT_SECRET_VALUE_WITH_A_LONG_SUFFIX_NAME_HERE" +
      " || 'dev-signing-key'"));
    const assigned = byId['assigned-secret-literal'];
    assert.ok(new RegExp(assigned.regex, assigned.flags)
      .test("const myPasswordValue = 'hunter2-hunter2';"));
    const anyFallback = byId['env-secret-any-fallback'];
    assert.ok(new RegExp(anyFallback.regex, anyFallback.flags)
      .test('const apiToken = process.env.API_TOKEN || fallback;'));
    const corpus = run('corpus-check.js', ['validate']);
    assert.equal(corpus.status, 0, corpus.stdout + corpus.stderr);
  });
});

describe('r5 M3: check-deps optional-computed/escape members', () => {
  it('optional-computed and escaped member names are scanned', () => {
    for (const source of [
      "module?.['require']('evil')",
      "process?.['mainModule']?.require('evil')",
      "require?.['resolve']('evil')",
      String.raw`module['requ\u0069re']('evil')`,
      String.raw`module['\x72equire']('evil')`,
      'module[`requ\\u0069re`](\'evil\')',
      String.raw`require['res\u006flve']('evil')`,
    ]) {
      assert.deepEqual(scanSpecifiers(source), ['evil'], source);
    }
  });
  it('non-literal member names on sensitive bases are flagged', () => {
    for (const source of [
      "module['requ'+'ire']('evil')",
      "module[foo]('evil')",
      "process['main'+'Module'].require('evil')",
      "require[foo]('evil')",
      "module.require[foo]('evil')",
    ]) {
      assert.deepEqual(scanSpecifiers(source),
        [NON_LITERAL_SPECIFIER], source);
    }
    // Deeper non-literal members are ordinary code.
    assert.deepEqual(scanSpecifiers('process.env[foo]'), []);
    assert.deepEqual(scanSpecifiers('module.exports[foo] = 1'), []);
    assert.deepEqual(scanSpecifiers("foo[bar]('evil')"), []);
  });
  it('createRequire factory result calls are captured/flagged', () => {
    assert.deepEqual(scanSpecifiers(
      "require('node:module').createRequire(__filename)('evil')"),
    ['node:module', 'evil']);
    assert.deepEqual(scanSpecifiers(
      "createRequire(__filename)('evil')"), ['evil']);
    assert.deepEqual(scanSpecifiers(
      'const r = require(\'node:module\')' +
      '.createRequire(__filename); r(\'evil\')'),
    ['node:module', NON_LITERAL_SPECIFIER]);
    assert.deepEqual(scanSpecifiers(
      "require('node:fs').readFileSync('x')"), ['node:fs']);
  });
  it('for-await control paren keeps regex context', () => {
    assert.deepEqual(scanSpecifiers(
      "for await (x of y) /'/.test(z); require('evil')"), ['evil']);
  });
  it('out-of-range unicode escape does not throw (S5)', () => {
    assert.deepEqual(scanSpecifiers(
      String.raw`const s = '\u{110000}'; require('node:fs')`),
    ['node:fs']);
    assert.doesNotThrow(() => scanSpecifiers(
      String.raw`requ\u{110000}ire('evil')`));
  });
});

describe('r5 S1: security-model synonyms + sentence boundary', () => {
  it('qualified confirmations do not confirm', () => {
    for (const text of [
      'provisionally confirmed', 'tentatively confirmed',
      'conditionally confirmed', 'partially confirmed',
      'confirmed (unverified)', 'confirmed incomplete',
      'confirmed open', 'confirmed expected',
      'confirmed planned', 'confirmed scheduled',
      'confirmed in progress', 'confirmed under review',
      'confirmed to follow', 'confirmed forthcoming',
      'confirmed draft', 'confirmed placeholder',
      'confirmed outstanding', 'confirmed waiting',
      'confirmed if the owner agrees',
      'confirmed unless the owner objects',
      'confirmed after review',
    ]) {
      assert.equal(securityModel.isConfirmedText(text), false, text);
    }
  });
  it('plain and no-issues confirmations still confirm', () => {
    for (const text of ['Status: confirmed',
      'confirmed — no issues found',
      'confirmed. Owner: May Chen',
      'confirmed. Next review: June',
      'Owner: May Chen. Status: confirmed']) {
      assert.equal(securityModel.isConfirmedText(text), true, text);
    }
  });
  it('placeholder owners rejected, Unicode names accepted', () => {
    for (const owner of ['placeholder', 'unconfirmed',
      'provisional', 'dummy', 'example', 'inactive', 'departed',
      't.b.d.', 'tbd123', 'alice (former)',
      'alice — to be confirmed']) {
      assert.equal(securityModel.validOwner(owner), false, owner);
    }
    for (const owner of ['May Chen', 'alice', 'team',
      '田中太郎', 'José García']) {
      assert.equal(securityModel.validOwner(owner), true, owner);
    }
  });
  it('docs list the full token sets', () => {
    const doc = fs.readFileSync(
      path.join(ROOT, 'docs', 'security-model.md'), 'utf8');
    for (const token of securityModel.CONFIRMATION_QUALIFIERS) {
      assert.ok(doc.includes(token), 'qualifier ' + token);
    }
    for (const token of securityModel.PLACEHOLDER_OWNER_TOKENS) {
      assert.ok(doc.includes(token), 'placeholder ' + token);
    }
    assert.match(doc, /may\/after\/next/);
  });
});

describe('r5 S2: scanner optional atoms + universal ranges', () => {
  it('optional atoms beside a broad atom are broad', () => {
    for (const pattern of [String.raw`\s*.*`, String.raw`.*\s*`,
      String.raw`\w*.*`, 'x?.*', '.*x?', '[a-z]*.*', '(?:x)?.*',
      '.{0,63}.*']) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
  });
  it('universal ranges, Go anchors, regex whole-trees broad', () => {
    for (const pattern of [String.raw`[\x00-\xff]*`,
      String.raw`[\x00-\x7f]*`, '[ -~]*', String.raw`\A.*`,
      String.raw`.*\z`, String.raw`\A.*\z`, 'src/.*', 'src/.+',
      '^src/.*$', '(?:src/.*)']) {
      assert.equal(isBroadPattern(pattern), true, pattern);
    }
    assert.equal(isBroadLine('paths = ["src/.*"]'), true);
  });
  it('narrow patterns stay narrow', () => {
    for (const pattern of ['(.)?', '.{64}', '.{64,64}', '[^/]*',
      'src/[a-z]*.js', '.*x', '[a-z]*', 'x?', 'src/generated/**',
      'fixtures/.*', 'src/*.js']) {
      assert.equal(isBroadPattern(pattern), false, pattern);
    }
    assert.equal(isBroadLine('paths = ["src/[a-z]*.js"]'), false);
  });
});

describe('r5 S3: boundaries slash-free + either-side coverage', () => {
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
  const reportFor = (from, to) => checkBoundaries(boundaryRepo(), {
    config: { version: 1, rules: [rule],
      allowlist: [{ rule: 'domain-no-infra', from, to,
        reason: 'because', expires: inDays(30) }] },
  });
  it('slash-free and one-side whole-rule entries are gaps', () => {
    for (const [from, to] of [
      ['*.js', '*.js'], ['*.{js,ts}', '*.{js,ts}'],
      ['domain', 'infra'], ['*.js', 'db.js'],
      ['domain', 'db.js'], ['a.js', 'infra'],
      ['src/domain/**', 'src/infra/db.js'],
      ['src/domain/a.js', 'src/infra/**'],
    ]) {
      const report = reportFor(from, to);
      assert.ok(report.gaps.some((g) => /broad allowlist/.test(g.reason)),
        from + ' -> ' + to);
      assert.notEqual(report.exitCode, 0, from + ' -> ' + to);
    }
  });
  it('narrow entries stay clean, own repo still passes', () => {
    for (const [from, to] of [
      ['**/a.js', '**/db.js'],
      ['src/domain/a.js', 'src/infra/db.js'],
      ['a.js', 'db.js'],
    ]) {
      const report = reportFor(from, to);
      assert.ok(!report.gaps.some((g) =>
        /broad allowlist/.test(g.reason)), from + ' -> ' + to);
      assert.equal(report.exitCode, 0, from + ' -> ' + to);
    }
    const own = run('boundaries.js', ['--root', ROOT]);
    assert.equal(own.status, 0, own.stderr);
    assert.equal(JSON.parse(own.stdout).summary.gaps, 0);
  });
});

describe('r5 S4: scopeCovers negation after the path', () => {
  it('copula/dash/verb/curly negations cover nothing', () => {
    for (const scope of [
      'src/a.js is excluded', 'src/a.js — excluded',
      'src/a.js - excluded', 'src/a.js is not covered',
      'covers src/ but not src/a.js', 'exclude src/a.js',
      'omit src/a.js', 'skip src/a.js', 'ignore src/a.js',
      'out of scope src/a.js', 'doesn’t cover src/a.js',
      'src/a.js excluded', 'except src/a.js',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
  });
  it('positive scopes still cover', () => {
    assert.equal(scopeCovers('src/a.js', 'src/a.js'), true);
    assert.equal(scopeCovers('src/', 'src/a.js'), true);
    assert.equal(scopeCovers('src/a.js is covered', 'src/a.js'), true);
    assert.equal(scopeCovers('src/no/a.js', 'src/no/a.js'), true);
  });
});

describe('r5 Nice: pre-check dedupe + deleted symlink', () => {
  it('gitlink sensitiveModes named once', () => {
    const dir = tempDir();
    const patch = [
      'diff --git a/sub b/sub', 'new file mode 160000',
      'index 0000000..1111111', '--- /dev/null', '+++ b/sub',
      '@@ -0,0 +1 @@', '+Subproject commit ' + 'a'.repeat(40), '',
    ].join('\n');
    const file = path.join(dir, 'x.patch');
    fs.writeFileSync(file, patch);
    assert.deepEqual(checkPatch(dir, file).sensitiveModes, ['160000']);
  });
  it('deleted symlink section is named skipped', () => {
    const deleted = [
      'diff --git a/link b/link', 'deleted file mode 120000',
      'index 1111111..0000000', '--- a/link', '+++ /dev/null',
      '@@ -1 +0,0 @@', '-target', '',
    ].join('\n');
    assert.ok(diffSectionSkips(deleted)
      .some((s) => s.file === 'link' && /symlink/.test(s.reason)));
  });
});
