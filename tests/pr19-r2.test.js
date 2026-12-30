'use strict';
// PR #19 round-2 regression pins. Each test names the
// finding it closes and fails on the pre-fix code
// (head c548999).
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const SECRET = 'secret' + 'value123';
const tempDirs = [];
function tempDir(prefix = 'loupe-pr19r2-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, body) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, body);
  return file;
}
function runCli(script, args, options = {}) {
  return spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', script), ...args],
    { encoding: 'utf8', ...options });
}
after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('pr19 r2 MUST 1 pre-check combined diff', () => {
  const { parseAddedLines, scanDiff } =
    require('../scripts/pre-check');
  // Real `git diff --cc` shape: diff --cc, index, plain
  // ---/+++ header pair, @@@ hunk, two prefix columns.
  const combined = [
    'diff --cc src/app.js',
    'index 1111111,2222222..3333333',
    '--- a/src/app.js',
    '+++ b/src/app.js',
    '@@@ -1,3 -1,3 +1,6 @@@',
    '  const a = 1;',
    ' +eval(userInput);',
    '++eval(otherInput);',
    '+ eval(thirdInput);',
    '  const b = 2;',
    '',
  ].join('\n');

  it('combined added lines are parsed per prefix column', () => {
    const added = parseAddedLines(combined);
    const texts = (added.get('src/app.js') || [])
      .map((entry) => entry.text);
    assert.deepEqual(texts, [
      'eval(userInput);',
      'eval(otherInput);',
      'eval(thirdInput);',
    ]);
  });

  it('combined diff eval is a lead, not exit-0 clean', () => {
    const report = scanDiff(combined);
    assert.equal(report.invalid, null);
    assert.ok(report.findings.some((finding) =>
      finding.file === 'src/app.js' &&
      finding.kind === 'eval-call'),
    JSON.stringify(report));
    const root = tempDir();
    const diffFile = write(root, 'merge.diff', combined);
    const cli = runCli('pre-check.js',
      ['diff', '--root', root, '--diff-file', diffFile]);
    assert.notEqual(cli.status, 0, cli.stdout + cli.stderr);
    assert.match(cli.stdout + cli.stderr, /eval/);
  });

  it('plain multi-file diff still attributes per file (control)', () => {
    const plain = [
      '--- a/docs.md',
      '+++ b/docs.md',
      '@@ -1,1 +1,2 @@',
      ' hello',
      '+eval(inDocs);',
      '--- a/src/app.js',
      '+++ b/src/app.js',
      '@@ -1,1 +1,2 @@',
      ' const a = 1;',
      '+eval(userInput);',
      '',
    ].join('\n');
    const added = parseAddedLines(plain);
    assert.deepEqual(
      (added.get('src/app.js') || []).map((e) => e.text),
      ['eval(userInput);']);
    assert.deepEqual(
      (added.get('docs.md') || []).map((e) => e.text),
      ['eval(inDocs);']);
  });
});

describe('pr19 r2 MUST 2 fabricated coverage sibling surfaces', () => {
  const doc = (reviewedPaths) => ({
    version: 1, findings: [],
    coverage: { units: [{
      id: 'api/x/a01-2025', surface: 'GET /x',
      trust_boundary: 'tenant', attack_class: 'A01:2025',
      status: 'covered', reviewed_paths: reviewedPaths,
      checks: [{ invariant: 'owner only',
        method: 'source trace', result: 'no_issue_found' }],
    }] },
  });
  function fixture(reviewedPaths) {
    const root = tempDir();
    write(root, 'src/a.js', 'export const a = 1;\n');
    write(root, '.gitignore', '.loupe/\n');
    const findings = write(root, 'findings.json',
      JSON.stringify(doc(reviewedPaths)));
    return { root, findings };
  }

  it('baseline create refuses ghost reviewed_paths', () => {
    const { root, findings } = fixture(['src/ghost.js']);
    const cli = runCli('baseline.js', ['create', '--root', root,
      '--findings', findings, '--allow-unignored']);
    assert.notEqual(cli.status, 0, cli.stdout + cli.stderr);
    assert.match(cli.stdout + cli.stderr, /ghost|reviewed_path/);
    assert.ok(!fs.existsSync(
      path.join(root, '.loupe', 'baseline.json')));
  });

  it('baseline create/check with real paths stay complete (control)', () => {
    const { root, findings } = fixture(['src/a.js']);
    const create = runCli('baseline.js', ['create', '--root', root,
      '--findings', findings, '--allow-unignored']);
    assert.equal(create.status, 0, create.stdout + create.stderr);
    const check = runCli('baseline.js', ['check', '--root', root,
      '--findings', findings, '--allow-tracked-baseline']);
    assert.equal(check.status, 0, check.stdout + check.stderr);
    const report = JSON.parse(check.stdout);
    assert.equal(report.coverage.partial, false);
    assert.equal(report.coverage.coveragePercent, 100);
  });

  it('baseline check with ghost paths is a gap, never complete 100%', () => {
    const { root, findings } = fixture(['src/a.js']);
    assert.equal(runCli('baseline.js', ['create', '--root', root,
      '--findings', findings, '--allow-unignored']).status, 0);
    const ghost = write(root, 'ghost.json',
      JSON.stringify(doc(['src/ghost.js'])));
    const check = runCli('baseline.js', ['check', '--root', root,
      '--findings', ghost, '--allow-tracked-baseline']);
    assert.equal(check.status, 10, check.stdout + check.stderr);
    const report = JSON.parse(check.stdout);
    assert.equal(report.coverage.partial, true);
    assert.notEqual(report.coverage.coveragePercent, 100);
    assert.match(check.stdout, /ghost|reviewed_path/);
  });

  it('SARIF/validate/gate without --root downgrade covered ledger', () => {
    const { root, findings } = fixture(['src/ghost.js']);
    const sarif = runCli('findings-to-sarif.js', [findings]);
    assert.equal(sarif.status, 10, sarif.stdout + sarif.stderr);
    const parsed = JSON.parse(sarif.stdout);
    const coverage =
      parsed.runs[0].properties.loupeCoverage;
    assert.equal(coverage.partial, true);
    assert.notEqual(coverage.coveragePercent, 100);
    assert.match(coverage.header, /partial|unverified/);

    const validate = runCli('validate-findings.js', [findings]);
    assert.equal(validate.status, 10,
      validate.stdout + validate.stderr);
    assert.match(validate.stdout, /incomplete|unverified/);

    const gate = runCli('scanner-leads.js', ['gate', findings]);
    assert.equal(gate.status, 10, gate.stdout + gate.stderr);
    assert.match(gate.stdout, /incomplete/);
    assert.ok(!/"gate": "clean"/.test(gate.stdout));
    void root;
  });

  it('SARIF/validate/gate with --root verify real paths (control)', () => {
    const { root, findings } = fixture(['src/a.js']);
    const sarif = runCli('findings-to-sarif.js',
      [findings, '--root', root]);
    assert.equal(sarif.status, 0, sarif.stdout + sarif.stderr);
    const coverage = JSON.parse(sarif.stdout)
      .runs[0].properties.loupeCoverage;
    assert.equal(coverage.partial, false);
    assert.equal(coverage.coveragePercent, 100);
    assert.equal(runCli('validate-findings.js',
      [findings, '--root', root]).status, 0);
    const gate = runCli('scanner-leads.js',
      ['gate', findings, '--root', root]);
    assert.equal(gate.status, 0, gate.stdout + gate.stderr);
    assert.match(gate.stdout, /"gate": "clean"/);
  });

  it('SARIF/validate/gate with --root reject ghost paths', () => {
    const { root, findings } = fixture(['src/ghost.js']);
    for (const [script, args] of [
      ['findings-to-sarif.js', [findings, '--root', root]],
      ['validate-findings.js', [findings, '--root', root]],
      ['scanner-leads.js', ['gate', findings, '--root', root]],
    ]) {
      const cli = runCli(script, args);
      assert.notEqual(cli.status, 0,
        script + ': ' + cli.stdout + cli.stderr);
      assert.ok(!/"gate": "clean"|complete/.test(
        cli.stdout) || /partial|incomplete/.test(cli.stdout),
      script + ': ' + cli.stdout);
    }
  });

  it('summary library default is unverified, not complete', () => {
    const { summarizeCoverage } =
      require('../scripts/coverage-ledger');
    const summary = summarizeCoverage(doc(['src/ghost.js']));
    assert.equal(summary.partial, true);
    assert.notEqual(summary.coveragePercent, 100);
    const verified = summarizeCoverage(doc(['src/a.js']),
      { pathsVerified: true });
    assert.equal(verified.partial, false);
    assert.equal(verified.coveragePercent, 100);
  });
});

describe('pr19 r2 MUST 3 + SHOULD 4/5 descriptor stash variants', () => {
  const { sanitizeText } = require('../scripts/scanner-leads');

  it('unquoted matrix params with generic names redact', () => {
    for (const text of [
      'loginUrl=https://example.com/cb;id=' + SECRET,
      'loginUrl=https://example.com/cb;b=' + SECRET + '/c',
      'loginUrl="https://example.com/cb;' + SECRET + '"',
      "loginUrl='https://example.com/cb;" + SECRET + "'",
      'loginUrl=https://example.com/cb;' + SECRET,
      '<loginUrl>https://example.com/cb;id=' + SECRET +
        '</loginUrl>',
    ]) {
      const out = sanitizeText(text);
      assert.ok(!out.includes(SECRET), text + ' => ' + out);
    }
  });

  it('protocol-relative userinfo redacts in every shape', () => {
    for (const text of [
      'loginUrl=//user:' + SECRET + '@example.com/cb',
      'loginUrl="//user:' + SECRET + '@example.com/cb"',
      '"loginUrl": "//user:' + SECRET + '@example.com/cb"',
      '<loginUrl>//user:' + SECRET + '@example.com/cb</loginUrl>',
      'callbackUrl=//user:' + SECRET + '@example.com/cb',
    ]) {
      const out = sanitizeText(text);
      assert.ok(!out.includes(SECRET), text + ' => ' + out);
    }
    const { redactUrl } = require('../scripts/supply-chain');
    for (const url of [
      '//user:' + SECRET + '@example.com/pkg.tgz',
      'resolved //user:' + SECRET + '@example.com/pkg.tgz',
    ]) {
      assert.ok(!redactUrl(url).includes(SECRET), url);
    }
  });

  it('path-segment secrets in descriptor URLs redact', () => {
    for (const text of [
      'passwordResetUrl=https://example.com/reset/' + SECRET,
      'loginUrl=https://example.com/token/' + SECRET,
      'loginUrl=https://example.com/' + SECRET + '/login',
      'callbackUrl=https://example.com/auth/' + SECRET,
      'loginUrl=https://example.com/' + SECRET + '.tgz',
    ]) {
      const out = sanitizeText(text);
      assert.ok(!out.includes(SECRET), text + ' => ' + out);
    }
    // Controls stay readable.
    for (const text of [
      'passwordResetUrl=https://example.com/reset',
      'loginUrl=https://example.com/login',
      'loginUrl=https://example.com/auth/login',
    ]) {
      assert.equal(sanitizeText(text), text, text);
    }
  });

  it('bare state/nonce/oauth_state/pkce secret values redact', () => {
    for (const text of [
      'state=' + SECRET,
      'nonce=' + SECRET,
      'oauth_state=' + SECRET,
      'pkce=' + SECRET,
      '"state": "' + SECRET + '"',
      'state: ' + SECRET,
    ]) {
      const out = sanitizeText(text);
      assert.ok(!out.includes(SECRET), text + ' => ' + out);
    }
    for (const text of [
      'state=active',
      'state=pending_review',
      'state=authenticated',
      'nonce=required',
    ]) {
      assert.equal(sanitizeText(text), text, text);
    }
  });

  it('publicKey ssh-ed25519 descriptor stays readable (nice)', () => {
    assert.equal(sanitizeText('publicKey=ssh-ed25519'),
      'publicKey=ssh-ed25519');
    assert.equal(sanitizeText('publicKey=ssh-rsa'),
      'publicKey=ssh-rsa');
  });
});

describe('pr19 r2 SHOULD 4/6 supply-chain redactUrl', () => {
  const { redactUrl } = require('../scripts/supply-chain');
  const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.' +
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV';

  it('dotted and JWT path segments redact', () => {
    for (const url of [
      'https://example.com/' + SECRET + '.tgz',
      'https://example.com/pkg/' + JWT + '/file.tgz',
      'https://example.com/pkg/' + JWT + '.tgz',
    ]) {
      const out = redactUrl(url);
      assert.ok(!out.includes(SECRET) && !out.includes(JWT),
        url + ' => ' + out);
    }
  });

  it('credential-pair names align with scanner-leads', () => {
    // Short value: the bare-token-segment rule (>=12) cannot
    // mask a missing credential-pair name here.
    const SHORT = 'abc12345';
    for (const url of [
      'https://example.com/pkg;auth=' + SHORT,
      'https://example.com/pkg;code=' + SHORT,
      'https://example.com/pkg;state=' + SHORT,
      'https://example.com/pkg;nonce=' + SHORT,
      'https://example.com/pkg;key=' + SHORT,
      'https://example.com/pkg;signature=' + SHORT,
      'https://example.com/pkg;x-amz-signature=' + SHORT,
      'https://example.com/auth/' + SHORT + '/pkg.tgz',
      'https://example.com/code/' + SHORT + '/pkg.tgz',
      'https://example.com/state/' + SHORT + '/pkg.tgz',
      'https://example.com/nonce/' + SHORT + '/pkg.tgz',
      'https://example.com/key/' + SHORT + '/pkg.tgz',
      'https://example.com/signature/' + SHORT + '/pkg.tgz',
      'https://example.com/reset/' + SHORT + '/pkg.tgz',
      'https://example.com/pkg/auth=' + SHORT,
      'https://example.com/pkg/code=' + SHORT,
    ]) {
      const out = redactUrl(url);
      assert.ok(!out.includes(SHORT), url + ' => ' + out);
    }
  });

  it('bare fragment secret redacts, registry controls stay', () => {
    assert.ok(!redactUrl(
      'https://example.com/pkg.tgz#' + SECRET).includes(SECRET));
    for (const url of [
      'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
      'https://example.com/releases/v1.2.3/pkg.tgz',
      'git+https://github.com/org/repo.git#semver:^1.0.0',
      'git+https://github.com/org/repo.git#main',
    ]) {
      assert.equal(redactUrl(url), url, url);
    }
  });
});

describe('pr19 r2 SHOULD 7 semgrep-tripwire secret text', () => {
  const { validateTripwireInput } =
    require('../scripts/semgrep-tripwire');
  const base = {
    id: 'loupe-no-eval-user-input', category: 'injection',
    pattern: 'eval($X)', message: 'eval on traced user input',
    languages: ['javascript'], severity: 'ERROR',
    cwe: 'CWE-94', positive: 'eval(req.query.code);',
    negative: 'eval("1 + 1");',
  };
  it('unquoted credential forms never emit into YAML', () => {
    for (const text of [
      'token: ' + SECRET,
      'password=' + SECRET,
      'Authorization: Token ' + SECRET,
      'fetch("https://example.com/cb?code=' + SECRET + '")',
      'token = ' + SECRET + ';',
    ]) {
      for (const field of ['message', 'pattern', 'positive']) {
        const errors = validateTripwireInput(
          { ...base, [field]: text });
        assert.ok(errors.some((error) =>
          /secret/i.test(error)),
        field + ' ' + text + ': ' + errors.join('; '));
      }
    }
  });
  it('ordinary code stays valid (controls)', () => {
    for (const input of [
      base,
      { ...base, positive: 'const token = getToken(); eval(x);' },
      { ...base, message: 'Bearer token expiry is not checked' },
      { ...base, positive: 'const t = req.headers.authorization;' },
    ]) {
      assert.deepEqual(validateTripwireInput(input), [],
        JSON.stringify(input));
    }
  });
});

describe('pr19 r2 SHOULD 8 symlinkedRoot intermediate', () => {
  const { symlinkedRoot } = require('../scripts/lib');
  it('intermediate symlink component is refused', () => {
    const root = tempDir();
    write(root, 'real/sub/file.js', 'export const a = 1;\n');
    const link = path.join(root, 'link');
    fs.symlinkSync(path.join(root, 'real'), link, 'dir');
    assert.equal(symlinkedRoot(path.join(link, 'sub')), true);
    assert.equal(symlinkedRoot(link), true);
    assert.equal(
      symlinkedRoot(path.join(root, 'real', 'sub')), false);
    assert.equal(symlinkedRoot(root), false);
  });
});

describe('pr19 r2 SHOULD 9 boundaries tsconfig secret dir', () => {
  const { checkBoundaries } = require('../scripts/boundaries');
  it('extends via nested symlinked dir into secret dir is a gap', () => {
    const root = tempDir();
    write(root, 'src/app.js',
      "import { lib } from '@lib/entry';\nexport const a = lib;\n");
    write(root, 'src/lib/entry.js', 'export const lib = 1;\n');
    // Secret-dir config carries aliases that would resolve
    // @lib if read; it must never be read through the link.
    write(root, 'secrets/base.json', JSON.stringify({
      compilerOptions: {
        baseUrl: '../..',
        paths: { '@lib/*': ['src/lib/*'] },
      },
    }));
    fs.mkdirSync(path.join(root, 'configs'), { recursive: true });
    fs.symlinkSync(path.join(root, 'secrets'),
      path.join(root, 'configs', 'link'), 'dir');
    write(root, 'tsconfig.json', JSON.stringify({
      extends: './configs/link/base.json',
    }));
    const report = checkBoundaries(root, {
      config: { version: 1 }, now: new Date('2026-12-30'),
    });
    const gaps = JSON.stringify(report.gaps || report);
    // The secret-dir config is refused by name (its aliases
    // never trusted) and the run is incomplete, never clean.
    assert.match(gaps, /secret-named config not read/i, gaps);
    assert.equal(report.exitCode, 10, gaps);
  });
});

describe('pr19 r2 SHOULD 10 design ADR Findings negation', () => {
  const { parseAdr } = require('../scripts/design');
  const adr = (findingsLine) =>
    '# ADR-0001: One authoritative store\nStatus: accepted\n' +
    'Date: 2026-12-24\nRevisit-when: a second writer appears\n' +
    findingsLine + '\n## Context\nTwo stores diverge.\n\n' +
    '## Decision\nOne authoritative store.\n\n' +
    '## Consequences\nDerived copies may lag.\n\n' +
    '## Confirmation\nReconciliation reports zero divergence.\n';
  it('negated label naming satisfies nothing', () => {
    for (const line of [
      'Findings: none, not D-1',
      'Findings: not D-1',
      'Findings: none',
      'Findings: D-2, not D-1',
    ]) {
      const { adr: parsed, errors } =
        parseAdr('0001-one-store.md', adr(line));
      assert.deepEqual(errors, [], line);
      assert.ok(!parsed.findingIds.includes('D-1'),
        line + ' => ' + parsed.findingIds.join(','));
      assert.ok(!parsed.findingIds.includes('none'), line);
      assert.ok(!parsed.findingIds.includes('not'), line);
    }
  });
  it('plain naming still counts (control)', () => {
    const { adr: parsed, errors } = parseAdr(
      '0001-one-store.md', adr('Findings: D-1, D-2'));
    assert.deepEqual(errors, []);
    assert.deepEqual(parsed.findingIds, ['D-1', 'D-2']);
  });
});

describe('pr19 r2 nice scanner-leads gate --help', () => {
  it('gate --help names the gate usage', () => {
    const cli = runCli('scanner-leads.js', ['gate', '--help']);
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    assert.match(cli.stdout + cli.stderr, /gate/);
    assert.match(cli.stdout + cli.stderr, /findings\.json/);
  });
});
