'use strict';
// PR #19 round-3 regression pins. Each test names the
// finding it closes and fails on the pre-fix code
// (head 0506509).
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const SECRET = 'secret' + 'value123';
const tempDirs = [];
function tempDir(prefix = 'loupe-pr19r3-') {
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
function linkedRepo() {
  const base = tempDir();
  write(base, 'real/sub/src/a.js', 'export const a = 1;\n');
  write(base, 'real/sub/.gitignore', '.loupe/\n');
  write(base, 'real/sub/package.json',
    JSON.stringify({ name: 'x', version: '1.0.0' }));
  fs.mkdirSync(path.join(base, 'work'), { recursive: true });
  fs.symlinkSync(path.join(base, 'real'),
    path.join(base, 'link'), 'dir');
  return base;
}

describe('pr19 r3 MUST 1 symlinkedRoot relative .. spellings', () => {
  const { symlinkedRoot } = require('../scripts/lib');

  it('component walk judges spelled .. paths', () => {
    const base = linkedRepo();
    const previous = process.cwd();
    process.chdir(path.join(base, 'work'));
    try {
      assert.equal(symlinkedRoot('../link/sub'), true);
      assert.equal(symlinkedRoot('../link'), true);
      assert.equal(symlinkedRoot('./../link/sub'), true);
      assert.equal(symlinkedRoot('../real/../link/sub'), true);
      assert.equal(symlinkedRoot('../link/sub/..'), true);
      // Legitimate .. in real paths stays allowed.
      assert.equal(symlinkedRoot('../real/sub'), false);
      assert.equal(symlinkedRoot('../real/sub/..'), false);
      assert.equal(symlinkedRoot('../real/../real/sub'), false);
      assert.equal(symlinkedRoot('.'), false);
    } finally {
      process.chdir(previous);
    }
  });

  it('coverage/validate/sarif/stack-classify refuse ../link/sub', () => {
    const base = linkedRepo();
    const findings = write(base, 'findings.json',
      JSON.stringify(coveredDoc(['src/a.js'])));
    const cwd = path.join(base, 'work');
    for (const [script, args] of [
      ['coverage.js', ['validate', findings, '--root',
        '../link/sub']],
      ['validate-findings.js', [findings, '--root', '../link/sub']],
      ['findings-to-sarif.js', [findings, '--root', '../link/sub']],
      ['stack-classify.js', ['--root', '../link/sub']],
    ]) {
      const cli = runCli(script, args, { cwd });
      assert.equal(cli.status, 64,
        script + ': ' + cli.stdout + cli.stderr);
      assert.match(cli.stdout + cli.stderr, /symlink/i, script);
    }
    // Control: the real spelling completes.
    const ok = runCli('stack-classify.js',
      ['--root', '../real/sub'], { cwd });
    assert.notEqual(ok.status, 64, ok.stdout + ok.stderr);
  });
});

describe('pr19 r3 MUST 2 sibling root guards adopt symlinkedRoot', () => {
  it('baseline/design/boundaries/security-model refuse link/sub', () => {
    const base = linkedRepo();
    const real = path.join(base, 'real', 'sub');
    const through = path.join(base, 'link', 'sub');
    const findings = write(base, 'findings.json',
      JSON.stringify(coveredDoc(['src/a.js'])));
    const designDoc = write(base, 'design.json', JSON.stringify({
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
    }));
    for (const [script, args] of [
      ['baseline.js', ['create', '--root', through,
        '--findings', findings, '--allow-unignored']],
      ['design.js', ['baseline', 'create', '--root', through,
        '--findings', designDoc, '--allow-unignored']],
      ['boundaries.js', ['--root', through]],
      ['security-model.js', ['check', '--root', through]],
    ]) {
      const cli = runCli(script, args);
      assert.equal(cli.status, 64,
        script + ': ' + cli.stdout + cli.stderr);
      assert.match(cli.stdout + cli.stderr, /symlink/i, script);
    }
    // Nothing was written through the link.
    assert.ok(!fs.existsSync(path.join(real, '.loupe',
      'baseline.json')));
    assert.ok(!fs.existsSync(path.join(real, '.loupe',
      'baseline.design.json')));
  });

  it('other checkers claiming refusal judge intermediate links', () => {
    const base = linkedRepo();
    const through = path.join(base, 'link', 'sub');
    write(base, 'real/sub/src/app.js',
      "app.post('/x', handler);\n");
    for (const [script, args] of [
      ['entry-points.js', ['--root', through]],
      ['pre-check.js', ['files', '--root', through,
        'src/app.js']],
      ['supply-chain.js', ['scan', '--root', through]],
      ['structural-diff.js', ['snapshot', '--root', through]],
      ['design-notes.js', ['validate', '--root', through]],
      ['skill-audit.js', ['scan', '--root', through]],
      ['corpus-check.js', ['scan', '--root', through]],
    ]) {
      const cli = runCli(script, args);
      assert.equal(cli.status, 64,
        script + ': ' + cli.stdout + cli.stderr);
      assert.match(cli.stdout + cli.stderr, /symlink/i, script);
    }
  });
});

describe('pr19 r3 MUST 3 design baseline create incompleteness', () => {
  const designFinding = {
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
    reversibility: 'hard-to-reverse', blastRadius: 'system',
    status: 'open',
  };
  function fixture(extra) {
    const root = tempDir();
    write(root, 'src/a.js', 'export const a = 1;\n');
    write(root, '.gitignore', '.loupe/\n');
    const findings = write(root, 'findings.json', JSON.stringify({
      version: 1, findings: [designFinding], ...extra,
    }));
    return { root, findings };
  }
  const unit = (status, extra = {}) => ({
    id: 'api/x/a01-2025', surface: 'GET /x',
    trust_boundary: 'tenant', attack_class: 'A01:2025',
    status, ...extra,
  });

  it('ghost reviewed_paths refuse 64, nothing written', () => {
    const { root, findings } = fixture({
      coverage: { units: [unit('covered', {
        reviewed_paths: ['src/ghost.js'],
        checks: [{ invariant: 'owner only',
          method: 'source trace', result: 'no_issue_found' }],
      })] },
    });
    const cli = runCli('design.js', ['baseline', 'create',
      '--root', root, '--findings', findings,
      '--allow-unignored', '--allow-incomplete']);
    assert.equal(cli.status, 64, cli.stdout + cli.stderr);
    assert.match(cli.stdout + cli.stderr, /ghost|reviewed_path/);
    assert.ok(!fs.existsSync(path.join(root, '.loupe',
      'baseline.design.json')));
  });

  it('deferred/not_inspected exit 10 unless --allow-incomplete', () => {
    for (const extra of [
      { coverage: { units: [unit('deferred',
        { reason: 'scanner unavailable in CI' })] } },
      { coverage: { units: [], not_inspected: [{
        scope: 'worker/', reason: 'scanner unavailable' }] } },
    ]) {
      const { root, findings } = fixture(extra);
      const cli = runCli('design.js', ['baseline', 'create',
        '--root', root, '--findings', findings,
        '--allow-unignored']);
      assert.equal(cli.status, 10, cli.stdout + cli.stderr);
      assert.ok(!fs.existsSync(path.join(root, '.loupe',
        'baseline.design.json')));
      const allowed = runCli('design.js', ['baseline', 'create',
        '--root', root, '--findings', findings,
        '--allow-unignored', '--allow-incomplete']);
      // Baselined despite incompleteness: written, still 10.
      assert.equal(allowed.status, 10,
        allowed.stdout + allowed.stderr);
      assert.ok(fs.existsSync(path.join(root, '.loupe',
        'baseline.design.json')));
    }
  });

  it('complete design document still creates clean (control)', () => {
    const { root, findings } = fixture({
      coverage: { units: [unit('covered', {
        reviewed_paths: ['src/a.js'],
        checks: [{ invariant: 'owner only',
          method: 'source trace', result: 'no_issue_found' }],
      })] },
    });
    const cli = runCli('design.js', ['baseline', 'create',
      '--root', root, '--findings', findings,
      '--allow-unignored']);
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  });
});

describe('pr19 r3 MUST 4 bare segment punctuation/multi-dot', () => {
  const { sanitizeText } = require('../scripts/scanner-leads');
  const { redactUrl } = require('../scripts/supply-chain');

  it('trailing punctuation does not launder a bare segment', () => {
    for (const text of [
      'https://example.com/' + SECRET + '.',
      'https://example.com/(' + SECRET + ')',
      'https://example.com/' + SECRET + ',',
      'https://example.com/"' + SECRET + '"',
      'see https://example.com/' + SECRET + '.',
      'loginUrl=https://example.com/' + SECRET + '.',
    ]) {
      assert.ok(!sanitizeText(text).includes(SECRET),
        text + ' => ' + sanitizeText(text));
      assert.ok(!redactUrl(text).includes(SECRET),
        text + ' => ' + redactUrl(text));
    }
  });

  it('multi-dot dotted stems redact, registry controls stay', () => {
    for (const url of [
      'https://example.com/' + SECRET + '.tar.gz',
      'https://example.com/' + SECRET + '.min.js',
      'https://example.com/' + SECRET + '..tgz',
    ]) {
      assert.ok(!redactUrl(url).includes(SECRET),
        url + ' => ' + redactUrl(url));
      assert.ok(!sanitizeText(url).includes(SECRET),
        url + ' => ' + sanitizeText(url));
    }
    for (const url of [
      'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
      'https://example.com/releases/v1.2.3/pkg.tgz',
      'https://example.com/releases/download/v1.2.3/' +
        'myapp1234567.tgz',
      'https://example.com/packages/typescript502.tgz',
    ]) {
      assert.equal(redactUrl(url), url, url);
    }
  });
});

describe('pr19 r3 MUST 5 redactUrl credential-pair names', () => {
  const { redactUrl } = require('../scripts/supply-chain');
  it('compound/camel/plural/suffix pair names redact', () => {
    for (const name of [
      '_token', 'refresh_token', 'id_token', 'sessionId',
      'jsessionid', 'csrf', 'xsrf', 'bearer', 'otp',
      'token2', 'tokens', 'myToken', 'tokenValue',
      'csrfToken', 'accessToken', 'apiKey', 'x-api-key',
      'session_id', 'otpCode', 'bearerToken', 'secretKey',
    ]) {
      const url = 'https://example.com/path/' + name + '=' +
        'abc12345';
      assert.ok(!redactUrl(url).includes('abc12345'),
        url + ' => ' + redactUrl(url));
    }
  });
  it('benign pairs stay readable (controls)', () => {
    for (const url of [
      'https://example.com/path/version=1.2.3',
      'https://example.com/path/arch=x64',
      'https://example.com/path/passwordPolicy=minimum12chars',
      'https://example.com/path/tokenType=bearer',
      'https://example.com/path/errorCode=404',
    ]) {
      assert.equal(redactUrl(url), url, url);
    }
  });
});

describe('pr19 r3 MUST 6 compound/XML state', () => {
  const { sanitizeText } = require('../scripts/scanner-leads');
  it('stateValue/state_value/_state and XML state redact', () => {
    for (const text of [
      'stateValue=' + SECRET,
      'state_value=' + SECRET,
      '_state=' + SECRET,
      '<state>' + SECRET + '</state>',
      '<stateValue>' + SECRET + '</stateValue>',
      '<nonce>' + SECRET + '</nonce>',
    ]) {
      assert.ok(!sanitizeText(text).includes(SECRET),
        text + ' => ' + sanitizeText(text));
    }
  });
  it('prose state controls stay readable', () => {
    for (const text of [
      'state=active', 'state=pending_review',
      'state=authenticated', 'nonce=required',
      '<state>active</state>',
    ]) {
      assert.equal(sanitizeText(text), text, text);
    }
  });
});

describe('pr19 r3 MUST 7 octopus combined diff', () => {
  const { parseAddedLines, scanDiff } =
    require('../scripts/pre-check');
  const octopus = [
    'diff --combined src/app.js',
    'index 111,222,333..444',
    '--- a/src/app.js',
    '+++ b/src/app.js',
    '@@@@ -1,3 -1,3 -1,3 +1,7 @@@@',
    '   const a = 1;',
    '  +eval(oneInput);',
    ' + eval(twoInput);',
    '+  eval(threeInput);',
    '+++eval(allInput);',
    '---eval(removedInput);',
    '   const b = 2;',
    '',
  ].join('\n');

  it('three-parent added lines parse per prefix column', () => {
    const added = parseAddedLines(octopus);
    assert.deepEqual(
      (added.get('src/app.js') || []).map((e) => e.text),
      ['eval(oneInput);', 'eval(twoInput);',
        'eval(threeInput);', 'eval(allInput);']);
  });

  it('octopus eval beside a clean file is not exit 0', () => {
    const clean = [
      'diff --git a/docs.md b/docs.md',
      '--- a/docs.md',
      '+++ b/docs.md',
      '@@ -1,1 +1,2 @@',
      ' hello',
      '+world',
      '',
    ].join('\n');
    const report = scanDiff(clean + octopus);
    assert.equal(report.invalid, null);
    assert.ok(report.findings.some((finding) =>
      finding.file === 'src/app.js' &&
      finding.kind === 'eval-call'), JSON.stringify(report));
    const root = tempDir();
    const diffFile = write(root, 'merge.diff', clean + octopus);
    const cli = runCli('pre-check.js',
      ['diff', '--root', root, '--diff-file', diffFile]);
    assert.notEqual(cli.status, 0, cli.stdout + cli.stderr);
  });
});

describe('pr19 r3 SHOULD 8 encoding spellings', () => {
  const { sanitizeText } = require('../scripts/scanner-leads');
  const { redactUrl } = require('../scripts/supply-chain');
  it('redactUrl encoded separators and backslash URL', () => {
    for (const url of [
      'https://example.com/token%2F' + SECRET,
      'https://example.com/token%3D' + SECRET,
      'https://example.com/cb%3Btoken%3D' + SECRET,
      'https:\\\\example.com\\token\\' + SECRET,
      'https://example.com\\token\\' + SECRET,
    ]) {
      assert.ok(!redactUrl(url).includes(SECRET),
        url + ' => ' + redactUrl(url));
    }
  });
  it('sanitize XML entity userinfo', () => {
    for (const text of [
      'https:&#47;&#47;user:' + SECRET + '@example.com/',
      '&#47;&#47;user:' + SECRET + '@example.com/',
      'https:&#x2f;&#x2f;user:' + SECRET + '@example.com/',
    ]) {
      assert.ok(!sanitizeText(text).includes(SECRET),
        text + ' => ' + sanitizeText(text));
    }
  });
});

describe('pr19 r3 SHOULD 9/10 short and shape-only values', () => {
  const { sanitizeText } = require('../scripts/scanner-leads');
  const { redactUrl } = require('../scripts/supply-chain');
  it('keyword-segment values redact at shorter length', () => {
    for (const url of [
      'https://example.com/reset/123456',
      'https://example.com/token/Ab1Cd2',
      'https://example.com/x-api-key/abcdefghij',
      'https://example.com/otp/abcdefghij',
    ]) {
      assert.ok(!redactUrl(url).includes(url.split('/').pop()),
        url + ' => ' + redactUrl(url));
    }
    assert.equal(redactUrl('https://example.com/reset/password'),
      'https://example.com/reset/password');
  });
  it('letters/digits-only state/nonce assignments redact', () => {
    for (const text of [
      'state=abcdefghijklmnop',
      'nonce=abcdefghijklmnop',
      'state=123456789012',
      'nonce=123456789012',
      'oauth_state=abcdefghijklmnop',
    ]) {
      assert.ok(!sanitizeText(text).includes(
        text.split('=')[1]), text + ' => ' + sanitizeText(text));
    }
    assert.equal(sanitizeText('state=authenticated'),
      'state=authenticated');
    assert.equal(sanitizeText('nonce=required'), 'nonce=required');
  });
  it('long letters-only and base64 bare segments redact', () => {
    for (const url of [
      'https://example.com/abcdefghijklmnopqrstuvwx',
      'https://example.com/AbCdEfGh1234+xyz==',
      'https://example.com/AbCdEfGh1234+/xyz==/file',
    ]) {
      const out = redactUrl(url);
      assert.ok(!out.includes('abcdefghijklmnopqrstuvwx') &&
        !out.includes('AbCdEfGh1234'), url + ' => ' + out);
    }
  });
});

describe('pr19 r3 SHOULD 11 over-redaction controls', () => {
  const { sanitizeText } = require('../scripts/scanner-leads');
  const { redactUrl } = require('../scripts/supply-chain');
  it('terminal-segment routes stay readable', () => {
    for (const url of [
      'https://example.com/auth/callback',
      'https://example.com/auth/authorize',
      'https://example.com/reset/password',
      'https://example.com/code/callback',
      'https://example.com/state/california',
      'https://example.com/key/rotation',
      'https://example.com/oauth2callback',
      'https://example.com/releases/download/v1.2.3/' +
        'myapp1234567.tgz',
      'https://example.com/packages/typescript502.tgz',
    ]) {
      assert.equal(redactUrl(url), url, url);
      assert.equal(sanitizeText(url), url, url);
    }
  });
  it('oauth_state bracket and descriptor value stay clean', () => {
    assert.equal(sanitizeText('oauth_state=' + SECRET),
      'oauth_state=[redacted]');
    assert.equal(sanitizeText('oauth_state=[redacted]'),
      'oauth_state=[redacted]');
    assert.equal(
      sanitizeText('passwordPolicy=minimum12chars'),
      'passwordPolicy=minimum12chars');
  });
});

describe('pr19 r3 SHOULD 12 semgrep residual secret text', () => {
  const { validateTripwireInput } =
    require('../scripts/semgrep-tripwire');
  const base = {
    id: 'loupe-no-eval-user-input', category: 'injection',
    pattern: 'eval($X)', message: 'eval on traced user input',
    languages: ['javascript'], severity: 'ERROR',
    cwe: 'CWE-94', positive: 'eval(req.query.code);',
    negative: 'eval("1 + 1");',
  };
  it('backtick/colon/url/is/arrow credential forms reject', () => {
    for (const text of [
      'token=`' + SECRET + '`',
      'csrf: ' + SECRET,
      'otp: ' + SECRET,
      'nonce: ' + SECRET,
      'state: ' + SECRET,
      'code: ' + SECRET,
      'bearer: ' + SECRET,
      'fetch("https://example.com/token/' + SECRET + '")',
      'fetch("https://example.com/' + SECRET + '")',
      'token is ' + SECRET,
      'token=>' + SECRET,
    ]) {
      const errors = validateTripwireInput(
        { ...base, message: text });
      assert.ok(errors.some((error) => /secret/i.test(error)),
        text + ': ' + errors.join('; '));
    }
  });
  it('benign auth/code values stay valid (controls)', () => {
    for (const input of [
      { ...base, message: 'auth: enabled123 is not checked' },
      { ...base, positive: 'fetch("/cb?code=example1");' },
      { ...base, message: 'token: required for this route' },
      base,
    ]) {
      assert.deepEqual(validateTripwireInput(input), [],
        JSON.stringify(input));
    }
  });
});

describe('pr19 r3 SHOULD 13 ADR negation synonyms/scope', () => {
  const { parseAdr } = require('../scripts/design');
  const adr = (findingsLine) =>
    '# ADR-0001: One authoritative store\nStatus: accepted\n' +
    'Date: 2026-12-24\nRevisit-when: a second writer appears\n' +
    findingsLine + '\n## Context\nTwo stores diverge.\n\n' +
    '## Decision\nOne authoritative store.\n\n' +
    '## Consequences\nDerived copies may lag.\n\n' +
    '## Confirmation\nReconciliation reports zero divergence.\n';
  it('neither/nor, unrelated to, n/a name nothing', () => {
    for (const line of [
      'Findings: neither D-1 nor D-2',
      'Findings: unrelated to D-1',
      'Findings: n/a',
      'Findings: N/A',
    ]) {
      const { adr: parsed, errors } =
        parseAdr('0001-one-store.md', adr(line));
      assert.deepEqual(errors, [], line);
      assert.deepEqual(parsed.findingIds, [], line);
    }
  });
  it('negation does not latch past the clause', () => {
    const { adr: parsed, errors } = parseAdr(
      '0001-one-store.md', adr('Findings: not D-1, D-2'));
    assert.deepEqual(errors, []);
    assert.deepEqual(parsed.findingIds, ['D-2']);
    const second = parseAdr('0001-one-store.md',
      adr('Findings: D-2, not D-1'));
    assert.deepEqual(second.adr.findingIds, ['D-2']);
  });
});

describe('pr19 r3 SHOULD 14 entry-points Nest/disabled gate', () => {
  const { inventoryEntryPoints } =
    require('../scripts/entry-points');
  function repo(files) {
    const root = tempDir();
    for (const [name, body] of Object.entries(files)) {
      write(root, name, body);
    }
    return root;
  }
  it('one-line Nest controller routes are inventoried', () => {
    const root = repo({
      'src/items.controller.ts':
        "@Controller('items') export class ItemsController { " +
        '@UseGuards(AuthGuard) @Post(\'create\') create() {} ' +
        "@Get('list') list() {} }\n",
    });
    const entries = inventoryEntryPoints(root).entryPoints;
    const labels = entries.map((e) => e.method + ' ' + e.name);
    assert.ok(labels.includes('POST /items/create'),
      JSON.stringify(entries));
    assert.ok(labels.includes('GET /items/list'),
      JSON.stringify(entries));
    const post = entries.find((e) =>
      e.method === 'POST' && e.name === '/items/create');
    assert.equal(post.classification, 'authenticated',
      JSON.stringify(post));
  });
  it('requireAuth(false)/({enabled:false}) is review-required', () => {
    const root = repo({
      'src/routes.js': [
        "app.post('/x', requireAuth(false), handler);",
        "app.post('/y', requireAuth({ enabled: false }), handler);",
        "app.post('/z', requireAuth(), handler);",
        "app.post('/w', requireAuth, handler);",
        '',
      ].join('\n'),
    });
    const byName = Object.fromEntries(
      inventoryEntryPoints(root).entryPoints
        .map((e) => [e.name, e.classification]));
    assert.equal(byName['/x'], 'review-required');
    assert.equal(byName['/y'], 'review-required');
    assert.equal(byName['/z'], 'authenticated');
    assert.equal(byName['/w'], 'authenticated');
  });
});

describe('pr19 r3 SHOULD 15 tsconfig extends array', () => {
  const { checkBoundaries } = require('../scripts/boundaries');
  function fixture(extendsValue, extra = {}) {
    const root = tempDir();
    write(root, 'src/app.js',
      "import { lib } from '@lib/entry';\n" +
      "import { util } from '@util/entry';\n" +
      'export const a = lib + util;\n');
    write(root, 'src/lib/entry.js', 'export const lib = 1;\n');
    write(root, 'src/util/entry.js', 'export const util = 1;\n');
    write(root, 'base.json', JSON.stringify({
      compilerOptions: { baseUrl: '.',
        paths: { '@lib/*': ['src/lib/*'] } },
    }));
    write(root, 'base2.json', JSON.stringify({
      compilerOptions: { baseUrl: '.',
        paths: { '@util/*': ['src/util/*'] } },
    }));
    for (const [name, body] of Object.entries(extra)) {
      write(root, name, body);
    }
    write(root, 'tsconfig.json',
      JSON.stringify({ extends: extendsValue }));
    return root;
  }
  it('array extends merges every parent with same guards', () => {
    const root = fixture(['./base.json', './base2.json']);
    const report = checkBoundaries(root, {
      config: { version: 1 }, now: new Date('2026-12-30'),
    });
    assert.equal(report.exitCode, 0, JSON.stringify(report));
  });
  it('array entry escaping/secret/package stays a gap', () => {
    for (const extendsValue of [
      ['./base.json', '../outside.json'],
      ['./base.json', '@tsconfig/node20/tsconfig.json'],
      ['./base.json', './secrets/base.json'],
    ]) {
      const root = fixture(extendsValue, {
        'secrets/base.json': JSON.stringify({
          compilerOptions: { baseUrl: '..',
            paths: { '@util/*': ['src/util/*'] } },
        }),
      });
      const report = checkBoundaries(root, {
        config: { version: 1 }, now: new Date('2026-12-30'),
      });
      assert.equal(report.exitCode, 10,
        JSON.stringify(extendsValue) + ' ' +
        JSON.stringify(report.gaps || report));
      assert.match(JSON.stringify(report.gaps || report),
        /tsconfig extends|secret-named config/i);
    }
  });
});
