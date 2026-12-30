'use strict';
// PR #19 round-4 regression pins. Each test names the
// finding it closes and fails on the pre-fix code
// (head 804a9d2), controls excepted.
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const SECRET = 'secret' + 'value123';
const tempDirs = [];
function tempDir(prefix = 'loupe-pr19r4-') {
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

const coveredDoc = (reviewedPaths) => ({
  version: 1, findings: [],
  coverage: { units: [{
    id: 'api/x/a01-2025', surface: 'GET /x',
    trust_boundary: 'tenant', attack_class: 'A01:2025',
    status: 'covered', reviewed_paths: reviewedPaths,
    checks: [{ invariant: 'owner only',
      method: 'source trace', result: 'no_issue_found' }],
  }] },
});
const designDoc = {
  version: 1,
  findings: [{
    kind: 'design', id: 'D-1',
    ruleId: 'dual-write-no-reconciliation',
    axis: 'data-consistency', severity: 'major',
    confidence: 'CONFIRMED', verdict: 'confirmed',
    evidenceKind: { state: 'implemented', source: 'code',
      strength: 'observed' },
    title: 'Orders dual-written without reconciliation',
    flow: 'checkout', component: 'orders-api',
    invariant: 'one authoritative store per order',
    consequence: 'stores diverge silently',
    smallestFix: 'write once and derive the copy',
    reversibility: 'hard-to-reverse',
    blastRadius: 'system', status: 'open',
  }],
};
function linkedRepo() {
  const base = tempDir();
  write(base, 'real/sub/src/a.js', 'export const a = 1;\n');
  write(base, 'real/sub/src/app.js', "app.post('/x', handler);\n");
  write(base, 'real/sub/.gitignore', '.loupe/\n');
  write(base, 'real/sub/package.json',
    JSON.stringify({ name: 'x', version: '1.0.0' }));
  fs.mkdirSync(path.join(base, 'work'), { recursive: true });
  fs.symlinkSync(path.join(base, 'real'),
    path.join(base, 'link'), 'dir');
  return base;
}
// The laundering spelling: lexically resolves to the real
// tree, physically traverses the link.
const laundered = (base) =>
  base + '/link/../real/sub';

describe('pr19 r4 MUST 1 scanner-leads raw --root guard', () => {
  it('every scanner root command refuses link/../real', () => {
    const base = linkedRepo();
    const root = laundered(base);
    const findings = write(base, 'findings.json',
      JSON.stringify(coveredDoc(['src/a.js'])));
    const sarif = write(base, 'scan.sarif', JSON.stringify({
      version: '2.1.0', runs: [{ tool: { driver: {
        name: 'semgrep', rules: [] } }, results: [] }],
    }));
    for (const args of [
      ['ingest', '--root', root],
      ['detect', '--root', root],
      ['config-audit', '--root', root],
      ['canary-fixture', '--root', root],
      ['canary', '--root', root, '--sarif', sarif,
        '--expect-file', 'src/app.js'],
      ['controls', 'validate', '--root', root],
      ['gate', findings, '--root', root],
    ]) {
      const cli = runCli('scanner-leads.js', args);
      assert.equal(cli.status, 64,
        args[0] + ': ' + cli.stdout + cli.stderr);
      assert.match(cli.stdout + cli.stderr, /symlink/i, args[0]);
    }
    // Nothing written through the laundered spelling.
    assert.ok(!fs.existsSync(path.join(base, 'real', 'sub',
      '.loupe', 'canary')));
    // Control: the real spelling completes (detect: no
    // evidence is incomplete 10, never 64).
    const ok = runCli('scanner-leads.js',
      ['detect', '--root', path.join(base, 'real', 'sub')]);
    assert.notEqual(ok.status, 64, ok.stdout + ok.stderr);
  });
});

describe('pr19 r4 MUST 2 validate-system-design --repo guard', () => {
  it('symlinked and laundered --repo refuse 64', () => {
    const base = linkedRepo();
    const report = write(base, 'report.json', JSON.stringify({
      schemaVersion: 1, mode: 'existing', depth: 'standard',
      scope: 'src', inspectedFiles: ['src/a.js'],
      uninspectedFiles: [], findings: [], unknowns: [],
      diagrams: [],
    }));
    for (const repo of [path.join(base, 'link', 'sub'),
      laundered(base)]) {
      const cli = runCli('validate-system-design-report.js',
        ['--repo', repo, '--report', report]);
      assert.equal(cli.status, 64, repo + ': ' +
        cli.stdout + cli.stderr);
      assert.match(cli.stdout + cli.stderr, /symlink/i, repo);
    }
    // README every-checker claim lists this checker.
    const readme = fs.readFileSync(
      path.join(ROOT, 'README.md'), 'utf8');
    const claim = readme.split('\n').find((line) =>
      line.includes('every checker CLI'));
    assert.ok(claim && claim.includes(
      'validate-system-design-report'), claim);
  });
});

describe('pr19 r4 MUST 3 design dir/debt/baseline outside root', () => {
  const adr = '# ADR-0001: One authoritative store\n' +
    'Status: accepted\nDate: 2026-12-24\n' +
    'Revisit-when: a second writer appears\nFindings: D-1\n' +
    '## Context\nTwo stores diverge.\n\n' +
    '## Decision\nOne authoritative store.\n\n' +
    '## Consequences\nDerived copies may lag.\n\n' +
    '## Confirmation\nReconciliation reports zero divergence.\n';
  function fixture() {
    const base = tempDir();
    write(base, 'repo/src/a.js', 'export const a = 1;\n');
    write(base, 'repo/.gitignore', '.loupe/\n');
    write(base, 'outside/decisions/0001-one-store.md', adr);
    write(base, 'outside/decisions/debt.json',
      JSON.stringify({ version: 1, debts: [] }));
    write(base, 'outside/baseline.design.json',
      JSON.stringify({ version: 1, findings: [] }));
    fs.symlinkSync(path.join(base, 'outside'),
      path.join(base, 'link'), 'dir');
    return base;
  }
  it('--dir outside root through intermediate link refuses', () => {
    const base = fixture();
    const repo = path.join(base, 'repo');
    for (const dir of [
      path.join(base, 'link', 'decisions'),
      base + '/link/../outside/decisions',
      '../link/decisions',
      '../link/../outside/decisions',
    ]) {
      const cli = runCli('design.js', ['decisions', 'validate',
        '--root', repo, '--dir', dir]);
      assert.equal(cli.status, 64,
        dir + ': ' + cli.stdout + cli.stderr);
      assert.match(cli.stdout + cli.stderr, /symlink/i, dir);
    }
    // Control: the real outside dir validates.
    const ok = runCli('design.js', ['decisions', 'validate',
      '--root', repo, '--dir',
      path.join(base, 'outside', 'decisions')]);
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  });
  it('--debt/--baseline outside root through link refuse', () => {
    const base = fixture();
    const repo = path.join(base, 'repo');
    const debt = runCli('design.js', ['decisions', 'validate',
      '--root', repo, '--dir',
      path.join(base, 'outside', 'decisions'),
      '--debt', path.join(base, 'link', 'decisions',
        'debt.json')]);
    assert.equal(debt.status, 64, debt.stdout + debt.stderr);
    assert.match(debt.stdout + debt.stderr, /symlink/i);
    const findings = write(base, 'design.json',
      JSON.stringify(designDoc));
    const baseline = runCli('design.js', ['baseline', 'check',
      '--root', repo, '--findings', findings,
      '--baseline', path.join(base, 'link',
        'baseline.design.json')]);
    assert.equal(baseline.status, 64,
      baseline.stdout + baseline.stderr);
    assert.match(baseline.stdout + baseline.stderr, /symlink/i);
  });
});

describe('pr19 r4 SHOULD 4 descriptor/encoded/short pairs', () => {
  const { redactUrl } = require('../scripts/supply-chain');
  const { sanitizeText } = require('../scripts/scanner-leads');
  it('descriptor-last-token names leak no secret-shaped value', () => {
    for (const name of ['secretName', 'tokenType', 'tokenName',
      'apiKeyName', 'authMethod']) {
      const url = 'https://example.com/path/' + name + '=' +
        SECRET;
      assert.ok(!redactUrl(url).includes(SECRET),
        url + ' => ' + redactUrl(url));
      assert.ok(!sanitizeText(url).includes(SECRET),
        url + ' => ' + sanitizeText(url));
    }
    // Descriptor controls stay readable.
    for (const url of [
      'https://example.com/path/tokenType=bearer',
      'https://example.com/path/authMethod=oauth',
      'https://example.com/path/secretName=mysecret',
      'https://example.com/path/passwordPolicy=minimum12chars',
    ]) {
      assert.equal(redactUrl(url), url, url);
    }
  });
  it('encoded name and double-encoded separators redact', () => {
    for (const url of [
      'https://example.com/%74oken=' + SECRET,
      'https://example.com/token%253D' + SECRET,
      'https://example.com/token%252F' + SECRET,
      'https://example.com/%74oken%253D' + SECRET,
    ]) {
      assert.ok(!redactUrl(url).includes(SECRET),
        url + ' => ' + redactUrl(url));
    }
    assert.equal(
      redactUrl('https://example.com/%76ersion=1.2.3'),
      'https://example.com/%76ersion=1.2.3');
  });
  it('short weak credential pair values redact', () => {
    for (const pair of ['code=12345', 'reset=12345',
      'token=abc', 'otp=123']) {
      const url = 'https://example.com/path/' + pair;
      const value = pair.split('=')[1];
      assert.ok(!redactUrl(url).includes('=' + value),
        url + ' => ' + redactUrl(url));
    }
    for (const url of [
      'https://example.com/path/errorCode=404',
      'https://example.com/path/version=1.2.3',
      'https://example.com/path/arch=x64',
    ]) {
      assert.equal(redactUrl(url), url, url);
    }
  });
});

describe('pr19 r4 SHOULD 5/10 bare segment shapes', () => {
  const { redactUrl } = require('../scripts/supply-chain');
  const { sanitizeText } = require('../scripts/scanner-leads');
  it('dated files, SHA, numeric id, UUID, dictionary stay', () => {
    for (const segment of [
      'report2024final.pdf',
      'invoice20240115.pdf',
      'backup20240101.tar.gz',
      '0123456789abcdef0123456789abcdef01234567',
      '123456789012345',
      '550e8400-e29b-41d4-a716-446655440000',
      'internationalizationmanagement',
    ]) {
      const url = 'https://example.com/' + segment;
      assert.equal(redactUrl(url), url, url);
      assert.equal(sanitizeText(url), url, url);
    }
  });
  it('secret segments still redact', () => {
    for (const segment of [
      SECRET,
      SECRET + '.tar.gz',
      'AbCdEfGh1234xYz9',
      'AbCd1234EfGh.pdf',
      'a1b2c3d4e5f6.tgz',
    ]) {
      const url = 'https://example.com/' + segment;
      assert.ok(!redactUrl(url).includes(segment.split('.')[0]),
        url + ' => ' + redactUrl(url));
    }
    // Package-name controls stay readable.
    for (const url of [
      'https://example.com/releases/download/v1.2.3/' +
        'myapp1234567.tgz',
      'https://example.com/packages/typescript502.tgz',
      'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
    ]) {
      assert.equal(redactUrl(url), url, url);
    }
  });
  it('punctuation tail and opener brackets do not launder', () => {
    for (const text of [
      'https://example.com/' + SECRET + ':',
      'https://example.com/' + SECRET + '!',
      'https://example.com/' + SECRET + '|',
      'https://example.com/' + SECRET + '*',
      'https://example.com/' + SECRET + '~',
      'https://example.com/[' + SECRET + ']',
      'https://example.com/{' + SECRET + '}',
      'https://example.com/<' + SECRET + '>',
    ]) {
      assert.ok(!redactUrl(text).includes(SECRET),
        text + ' => ' + redactUrl(text));
      assert.ok(!sanitizeText(text).includes(SECRET),
        text + ' => ' + sanitizeText(text));
    }
  });
});

describe('pr19 r4 SHOULD 6 semgrep secret text', () => {
  const { validateTripwireInput } =
    require('../scripts/semgrep-tripwire');
  const base = {
    id: 'loupe-no-eval-user-input', category: 'injection',
    pattern: 'eval($X)', message: 'eval on traced user input',
    languages: ['javascript'], severity: 'ERROR',
    cwe: 'CWE-94', positive: 'eval(req.query.code);',
    negative: 'eval("1 + 1");',
  };
  it('benign state/code/substring/report messages stay valid', () => {
    for (const message of [
      'state: California is not checked',
      'code: NotFound404 is returned unchecked',
      'author: ' + SECRET + ' wrote this rule',
      'tokenize: ' + SECRET + ' is a lexer step',
      'see https://example.com/report2024final.pdf',
      'see https://example.com/' +
        '0123456789abcdef0123456789abcdef01234567',
      'auth: enabled123 is not checked',
      'token: required for this route',
    ]) {
      assert.deepEqual(
        validateTripwireInput({ ...base, message }), [],
        message);
    }
  });
  it('short otp/signing-key/7-char token reject', () => {
    for (const message of [
      'otp: 123456',
      'signing key: ' + SECRET,
      'token: abc1234',
    ]) {
      const errors = validateTripwireInput(
        { ...base, message });
      assert.ok(errors.some((error) => /secret/i.test(error)),
        message + ': ' + errors.join('; '));
    }
  });
  it('residual separator/XML forms reject', () => {
    for (const message of [
      '<token>' + SECRET + '</token>',
      'token%3D' + SECRET,
      'token\\' + SECRET,
      'token -> ' + SECRET,
      'token|' + SECRET,
    ]) {
      const errors = validateTripwireInput(
        { ...base, message });
      assert.ok(errors.some((error) => /secret/i.test(error)),
        message + ': ' + errors.join('; '));
    }
  });
});

describe('pr19 r4 SHOULD 7 Nest one-line', () => {
  const { inventoryEntryPoints } =
    require('../scripts/entry-points');
  function repo(body) {
    const root = tempDir();
    write(root, 'src/items.controller.ts', body);
    return inventoryEntryPoints(root).entryPoints;
  }
  const byName = (entries) => Object.fromEntries(
    entries.map((e) => [e.method + ' ' + e.name,
      e.classification]));
  it('preceding requireAuth(); does not gate the route', () => {
    const entries = repo(
      "requireAuth(); @Controller('items') " +
      "export class C { @Post('create') create() {} }\n");
    assert.equal(byName(entries)['POST /items/create'],
      'review-required', JSON.stringify(entries));
  });
  it('two controllers on one line keep their prefixes', () => {
    const entries = repo(
      "@Controller('a') export class A { @Post('x') x() {} } " +
      "@Controller('b') export class B { @Post('y') y() {} }\n");
    const names = byName(entries);
    assert.equal(names['POST /a/x'], 'review-required',
      JSON.stringify(entries));
    assert.equal(names['POST /b/y'], 'review-required',
      JSON.stringify(entries));
  });
  it('@UseGuards() empty is not a gate; real guard is', () => {
    const empty = repo(
      "@Controller('items') export class C { " +
      "@UseGuards() @Post('create') create() {} }\n");
    assert.equal(byName(empty)['POST /items/create'],
      'review-required', JSON.stringify(empty));
    const emptyMulti = repo(
      "@Controller('items')\nexport class C {\n" +
      ' @UseGuards()\n @Post(\'create\')\n create() {}\n}\n');
    assert.equal(byName(emptyMulti)['POST /items/create'],
      'review-required', JSON.stringify(emptyMulti));
    const real = repo(
      "@Controller('items') export class C { " +
      "@UseGuards(AuthGuard) @Post('create') create() {} }\n");
    assert.equal(byName(real)['POST /items/create'],
      'authenticated', JSON.stringify(real));
  });
});

describe('pr19 r4 SHOULD 8 ADR negation scope', () => {
  const { parseAdr } = require('../scripts/design');
  const adr = (findingsLine) =>
    '# ADR-0001: One authoritative store\nStatus: accepted\n' +
    'Date: 2026-12-24\nRevisit-when: a second writer appears\n' +
    findingsLine + '\n## Context\nTwo stores diverge.\n\n' +
    '## Decision\nOne authoritative store.\n\n' +
    '## Consequences\nDerived copies may lag.\n\n' +
    '## Confirmation\nReconciliation reports zero divergence.\n';
  const ids = (line) => {
    const { adr: parsed, errors } =
      parseAdr('0001-one-store.md', adr(line));
    assert.deepEqual(errors, [], line);
    return parsed.findingIds;
  };
  it('neither scopes both; not scopes one clause', () => {
    assert.deepEqual(ids('Findings: neither D-1, D-2'), []);
    assert.deepEqual(ids('Findings: neither D-1 nor D-2'), []);
    assert.deepEqual(ids('Findings: not D-1 and D-2'), ['D-2']);
    assert.deepEqual(ids('Findings: not D-1, D-2'), ['D-2']);
  });
  it('excludes/other-than/postposed name nothing', () => {
    for (const line of [
      'Findings: excludes D-1',
      'Findings: other than D-1',
      'Findings: D-1 excluded',
      'Findings: D-1 (not covered)',
      'Findings: D-1 is not covered',
    ]) {
      assert.deepEqual(ids(line), [], line);
    }
    assert.deepEqual(ids('Findings: D-1 (dual-write)'), ['D-1']);
    assert.deepEqual(ids('Findings: D-1, D-2'), ['D-1', 'D-2']);
  });
});

describe('pr19 r4 SHOULD 9 tsconfig diamond extends', () => {
  const { checkBoundaries } = require('../scripts/boundaries');
  it('common parent merges once; branch override preserved', () => {
    const root = tempDir();
    write(root, 'src/app.js',
      "import { lib } from '@lib/entry';\n" +
      "import { util } from '@util/entry';\n" +
      'export const a = lib + util;\n');
    write(root, 'src/lib/entry.js', 'export const lib = 1;\n');
    write(root, 'src/util/entry.js', 'export const util = 1;\n');
    write(root, 'common.json', JSON.stringify({
      compilerOptions: { baseUrl: '.',
        paths: { '@lib/*': ['src/common/*'] } },
    }));
    write(root, 'a.json', JSON.stringify({
      extends: './common.json',
      compilerOptions: { paths: { '@lib/*': ['src/lib/*'] } },
    }));
    write(root, 'b.json', JSON.stringify({
      extends: './common.json',
      compilerOptions: { paths: { '@util/*': ['src/util/*'] } },
    }));
    write(root, 'tsconfig.json', JSON.stringify({
      extends: ['./a.json', './b.json'],
    }));
    const report = checkBoundaries(root, {
      config: { version: 1 }, now: new Date('2026-12-30'),
    });
    assert.equal(report.exitCode, 0, JSON.stringify(report));
  });
});

describe('pr19 r4 SHOULD 11 root-guard pin, every CLI', () => {
  it('all root-taking CLIs refuse link/../real spelling', () => {
    const base = linkedRepo();
    const root = laundered(base);
    const findings = write(base, 'findings.json',
      JSON.stringify(coveredDoc(['src/a.js'])));
    const design = write(base, 'design.json',
      JSON.stringify(designDoc));
    const ledger = write(base, 'ledger.json', JSON.stringify({
      version: 1, scope: { globs: ['src/**'] },
      pr: { baseRef: 'main' },
      rounds: [{ round: 1, blocking: 0 }],
      entries: [{
        id: 'x-1', title: 'X', blocking: true,
        severity: 'HIGH', status: 'fixed',
        firstSeenRound: 1, lastSeenRound: 1,
        history: [{ round: 1, status: 'open' },
          { round: 1, status: 'fixed' }],
        fixPin: { test: 'tests/x.test.js',
          failsOnPreFix: true },
      }],
    }));
    const report = write(base, 'report.json', JSON.stringify({
      schemaVersion: 1, mode: 'existing', depth: 'standard',
      scope: 'src', inspectedFiles: ['src/a.js'],
      uninspectedFiles: [], findings: [], unknowns: [],
      diagrams: [],
    }));
    const recurring = write(base, 'recurring.json',
      JSON.stringify({ version: 1, findings: [1, 2].map((n) => ({
        id: 'F-' + n, severity: 'HIGH',
        confidence: 'CONFIRMED', verdict: 'confirmed',
        category: 'injection', title: 'Eval ' + n,
        file: 'src/app.js', lineStart: 1,
        attackPath: 'GET /run?code=', impact: 'RCE',
        fix: 'remove eval',
        poc: { artifact: '.loupe/poc/f-1.js', bounded: true,
          usesLiveCredentials: false, usesRealData: false,
          marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
        trace: { source: 'GET /invoices/:id id parameter',
          sink: 'invoice query without owner scope',
          precondition: 'attacker holds any valid account' },
      })) }));
    const cases = [
      ['baseline.js', ['create', '--root', root,
        '--findings', findings, '--allow-unignored']],
      ['boundaries.js', ['--root', root]],
      ['check-deps.js', ['--root', root]],
      ['corpus-check.js', ['scan', '--root', root]],
      ['corpus-check.js', ['validate', '--skill-dir', root]],
      ['coverage.js', ['validate', findings, '--root', root]],
      ['design.js', ['baseline', 'create', '--root', root,
        '--findings', design, '--allow-unignored']],
      ['design.js', ['decisions', 'validate', '--root', root]],
      ['design-notes.js', ['validate', '--root', root]],
      ['entry-points.js', ['--root', root]],
      ['eval-check.js', ['validate', '--root', root]],
      ['findings-to-sarif.js', [findings, '--root', root]],
      ['pr-ledger.js', ['check', ledger, '--root', root,
        '--base', 'main']],
      ['pre-check.js', ['files', '--root', root, 'src/app.js']],
      ['scanner-leads.js', ['detect', '--root', root]],
      ['security-model.js', ['check', '--root', root]],
      ['semgrep-tripwire.js', ['--findings', recurring,
        '--category', 'injection',
        '--id', 'loupe-no-eval-user-input',
        '--pattern', 'eval($X)',
        '--message', 'eval on traced user input',
        '--languages', 'javascript',
        '--positive', 'eval(req.query.code);',
        '--negative', 'eval("1 + 1");',
        '--out-dir', '.semgrep/loupe', '--root', root]],
      ['skill-audit.js', ['scan', '--root', root]],
      ['stack-classify.js', ['--root', root]],
      ['structural-diff.js', ['snapshot', '--root', root]],
      ['supply-chain.js', ['scan', '--root', root]],
      ['validate-findings.js', [findings, '--root', root]],
      ['validate-system-design-report.js',
        ['--repo', root, '--report', report]],
    ];
    for (const [script, args] of cases) {
      const cli = runCli(script, args);
      assert.equal(cli.status, 64,
        script + ' ' + args[0] + ': ' +
        cli.stdout + cli.stderr);
      assert.match(cli.stdout + cli.stderr, /symlink/i,
        script + ' ' + args[0]);
    }
  });
});
