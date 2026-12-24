'use strict';

// Regression tests for whole-stack review round 7 fixes.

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r7-'));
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

describe('r7 M1: check-deps loader-bearing chains and aliases', () => {
  it('loader members after main/parent/children/constructor capture', () => {
    for (const source of [
      "require.main.require('evil')",
      "require['main'].require('evil')",
      "require?.main.require('evil')",
      "module.parent.require('evil')",
      "process.mainModule.parent.require('evil')",
      "module.constructor._load('evil', module)",
    ]) {
      assert.deepEqual(scanSpecifiers(source), ['evil'], source);
    }
    for (const source of [
      "(module).parent.require('evil')",
      "module.children[0].require('evil')",
    ]) {
      assert.ok(scanSpecifiers(source)
        .includes(NON_LITERAL_SPECIFIER), source);
    }
  });
  it('aliased module/process bases are flagged', () => {
    for (const source of [
      "(module||{}).require('evil')",
      "(process||{}).mainModule.require('evil')",
      "(cond?module:other).require('evil')",
      "const m=module; m.require('evil')",
      "const {mainModule}=process; mainModule.require('evil')",
      "[module][0].require('evil')",
      "const {['createRequire']:cr}=require('node:module');" +
        " cr(__filename)('evil')",
      "const m=require('node:module');" +
        " m['create'+'Require'](__filename)('evil')",
    ]) {
      assert.ok(scanSpecifiers(source)
        .includes(NON_LITERAL_SPECIFIER), source);
    }
  });
  it('legit shapes stay clean', () => {
    assert.deepEqual(scanSpecifiers('require.main.filename'), []);
    assert.deepEqual(scanSpecifiers(
      'if (require.main === module) main();'), []);
    assert.deepEqual(scanSpecifiers('(module).exports = {};'), []);
    assert.deepEqual(scanSpecifiers('const e = (process).env;'), []);
    assert.deepEqual(scanSpecifiers(
      "const fs = require('node:fs');"), ['node:fs']);
    const own = run('check-deps.js', ['--root', ROOT]);
    assert.equal(own.status, 0, own.stdout + own.stderr);
  });
});

describe('r7 M2: scanner capturing-group tree alternation', () => {
  it('grouped tree spellings are broad at both layers', () => {
    for (const pattern of [
      '(src|lib)/.*', '(src|lib)/**', '^(src|lib)/.*$',
      '((?:src|lib))/.*', '(fixtures|lib)/.*', '((?:src))/.*',
      '(?:(?:src))/.*', '(?i:src)/.*', '(?<name>src)/.*',
      '(?:s)rc/.*', String.raw`src[\057].*`,
      String.raw`[\163]rc/**`, String.raw`[\u0073]rc/**`,
      String.raw`\p{Assigned}*`, String.raw`\p{ASCII}*`,
    ]) {
      assert.equal(isBroadPattern(pattern), true, pattern);
      assert.equal(isBroadLine('paths: ["' + pattern + '"]'),
        true, pattern);
    }
  });
  it('narrow grouped spellings stay narrow', () => {
    for (const pattern of ['(fixtures|docs)/.*', 'fixtures/.*',
      'src/*.js', String.raw`\p{L}*`]) {
      assert.equal(isBroadPattern(pattern), false, pattern);
    }
  });
});

describe('r7 S3: corpus outside-class octal + named backref', () => {
  it('octal atoms decode and named backreferences reject', () => {
    for (const pattern of [
      String.raw`\01*\x01*b`, String.raw`\07*\x07*b`,
      String.raw`\077*\?*b`, String.raw`\00*\x00*b`,
      String.raw`(?<x>a)\k<x>*a*b`,
    ]) {
      assert.equal(hasNestedQuantifier(pattern), true, pattern);
    }
    assert.equal(hasNestedQuantifier('a+b+'), false);
  });
});

describe('r7 S4: security-model synonyms', () => {
  it('qualifier synonyms do not confirm', () => {
    for (const text of [
      'non-confirmed', 'half-confirmed', 'partly confirmed',
      'largely confirmed', 'mainly confirmed', 'hardly confirmed',
      'confirmed in part', 'confirmed with exceptions',
      'confirmed excluding the db', 'confirmed with caveats',
      'confirmed assuming the owner agrees',
      'confirmed provided that tests pass',
      'confirmed by Capt. May, pending',
      'confirmed by Lt. May, pending',
      'confirmed by Rev. May, pending',
    ]) {
      assert.equal(securityModel.isConfirmedText(text), false, text);
    }
    for (const text of ['Status: confirmed',
      'confirmed — no issues found']) {
      assert.equal(securityModel.isConfirmedText(text), true, text);
    }
  });
  it('placeholder owner synonyms rejected, names accepted', () => {
    for (const owner of ['noone', 'anon', 'whomever', 'any person',
      'to be chosen', 'to be selected', 'unfilled', 'orphaned',
      'alice (gone)', 'alice (quit)', 'alice (retired)',
      'alice (on leave)', 'alice (away)', 'maybe alice',
      'unknown123', 'nobody123']) {
      assert.equal(securityModel.validOwner(owner), false, owner);
    }
    // Round 26: role/team owners are not accountable owners.
    assert.equal(securityModel.validOwner('team'), false, 'team');
    for (const owner of ['alice', 'May Chen']) {
      assert.equal(securityModel.validOwner(owner), true, owner);
    }
  });
});

describe('r7 S6: boundaries wildcard rule branch', () => {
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
  it('covering one wildcard alternative wholesale is a gap', () => {
    const fromRule = { id: 'domain-no-infra', from: 'src/*/**', to: 'src/infra/**' };
    assert.ok(hasBroadGap(reportFor(fromRule,
      'src/domain/**', 'src/infra/db.js')));
    const toRule = { id: 'domain-no-infra', from: 'src/domain/**', to: 'src/*/**' };
    assert.ok(hasBroadGap(reportFor(toRule,
      'src/domain/a.js', 'src/infra/**')));
    const globRule = { id: 'domain-no-infra', from: '**/domain/**',
      to: 'src/infra/**' };
    assert.ok(hasBroadGap(reportFor(globRule,
      'src/domain/**', 'src/infra/db.js')));
  });
  it('specific file under a wildcard rule stays narrow', () => {
    const rule = { id: 'domain-no-infra', from: 'src/*/**', to: 'src/infra/**' };
    const report = reportFor(rule,
      'src/domain/a.js', 'src/infra/db.js');
    assert.ok(!hasBroadGap(report));
    assert.equal(report.exitCode, 0);
  });
});

describe('r7 S7: scopeCovers modal/synonym negation', () => {
  it('modal and synonym negations cover nothing', () => {
    for (const scope of [
      'src/a.js will be excluded', 'src/a.js shall be excluded',
      'src/a.js must be excluded', 'src/a.js should be excluded',
      'src/a.js to be excluded',
      'src/a.js is going to be excluded',
      'src/a.js became excluded', 'src/a.js is to be excluded',
      'src/a.js is fully excluded',
      'src/a.js is explicitly excluded',
      'src/a.js has recently been excluded',
      'src/a.js is excepted', 'src/a.js is deleted',
      'src/a.js is disregarded', 'src/a.js is carved out',
      'src/a.js is left out', 'src/a.js is bypassed',
      'delete src/a.js', 'disregard src/a.js', 'bypass src/a.js',
      'excepting src/a.js', 'exempting src/a.js',
      'minus src/a.js', 'apart from src/a.js',
      'other than src/a.js',
      'src/ exclude:src/a.js', 'src/ omit:src/a.js',
      'src/ skip:src/a.js', 'src/ ignore:src/a.js',
      'src/ without:src/a.js', 'src/ dropped:src/a.js',
      'src/ removed:src/a.js', 'src/ delete:src/a.js',
    ]) {
      assert.equal(scopeCovers(scope, 'src/a.js'), false, scope);
    }
  });
  it('positive covered scopes still cover', () => {
    for (const scope of ['src/a.js', 'src/',
      'src/a.js is covered', 'src/a.js now covered',
      'src/a.js has been covered']) {
      assert.equal(scopeCovers(scope, 'src/a.js'), true, scope);
    }
  });
});
