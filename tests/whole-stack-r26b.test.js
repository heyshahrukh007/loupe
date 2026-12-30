'use strict';
// Round 26 Group B regression pins: sensitive GET/MCP
// surfaces and dynamic registration (M1), boundary
// alias/CSS/Markdown/HTML/loader/vm/JSDoc/CoffeeScript/
// Python/JSON-$ref edges and omitted rules (M2), pre-check
// secret/danger shapes, classifyPath shared secret
// definition and secret-path walkers (M3), pr-status
// credential params and message autolinks (M4). Every pin
// carries a legit control that must stay clean.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const entryPoints = require('../scripts/entry-points');
const boundaries = require('../scripts/boundaries');
const preCheck = require('../scripts/pre-check');
const prStatus = require('../scripts/pr-status');

const tempDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r26b-'));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, text) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}
process.on('exit', () => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
const CLEAN_ROUTE = "app.post('/clean', requireAdmin, handler);\n";
function entryReport(extraFiles) {
  const root = tmp();
  write(root, 'src/a.js', CLEAN_ROUTE);
  for (const [file, text] of Object.entries(extraFiles)) {
    write(root, file, text);
  }
  return entryPoints.inventoryEntryPoints(root);
}

test('M1 sensitive GET routes and MCP read tools', () => {
  for (const route of ['/shell', '/exec', '/swagger',
    '/phpinfo', '/graphql']) {
    const entries = entryPoints.scanFile('src/a.js',
      "app.get('" + route + "', handler);");
    assert.equal(entries.length, 1, route);
    assert.equal(entries[0].sensitiveRead, true, route);
    assert.equal(entries[0].classification, 'review-required',
      route);
  }
  const gated = entryPoints.scanFile('src/a.js',
    "app.get('/shell', requireAdmin, handler);");
  assert.equal(gated[0].classification, 'admin');
  assert.deepEqual(entryPoints.scanFile('src/a.js',
    "app.get('/products', listProducts);"), []);

  for (const tool of ['http_get', 'query_db', 'search_web',
    'browse', 'read']) {
    const entries = entryPoints.scanFile('src/mcp-server.js',
      "server.tool('" + tool + "', {}, async () => {});");
    assert.equal(entries.length, 1, tool);
    assert.equal(entries[0].sensitiveRead, true, tool);
    assert.equal(entries[0].classification, 'review-required',
      tool);
  }
  assert.deepEqual(entryPoints.scanFile('src/mcp-server.js',
    "server.tool('get_product', {}, async () => {});"), []);
});

test('M1 dynamic registration gaps beside a clean route', () => {
  const gapShapes = [
    'server.tool(name, {}, async () => {});',
    "app[m]('/pay', handler);",
    'app.post(...args);',
    "app.post('/pay', ...handlers);",
    "app.post('/pay', requireAdmin, ...handlers);",
    'eval("app.post(\'/pay\', handler)");',
    "new Function('register()')();",
  ];
  for (const code of gapShapes) {
    const report = entryReport({ 'src/b.js': code + '\n' });
    assert.equal(report.exitCode, 10, code);
    assert.ok(report.gaps.some((gap) =>
      /dynamic registration/.test(gap.reason)), code);
  }
  // Recoverable literal forms inventory like direct calls:
  // ungated is review-required, gated is clean.
  const recoverable = [
    (gate) => 'app["po" + "st"] (\'/pay\', ' + gate + 'handler);'
      .replace('] (', ']('),
    (gate) => "(app.post)('/pay', " + gate + 'handler);',
    (gate) => 'const { post } = app; post(\'/pay\', ' +
      gate + 'handler);',
    (gate) => "app.post.bind(app)('/pay', " + gate + 'handler);',
    (gate) => "app.post.call(app, '/pay', " + gate + 'handler);',
    (gate) => "app.post.apply(app, ['/pay', " + gate + 'handler]);',
    (gate) => "Reflect.apply(app.post, app, ['/pay', " +
      gate + 'handler]);',
  ];
  for (const make of recoverable) {
    const ungated = entryReport({ 'src/b.js': make('') + '\n' });
    assert.equal(ungated.exitCode, 1, make(''));
    assert.ok(ungated.entryPoints.some((entry) =>
      entry.label === 'POST /pay' &&
      entry.classification === 'review-required'), make(''));
    const gated = entryReport({
      'src/b.js': make('requireAdmin, ') + '\n' });
    assert.equal(gated.exitCode, 0, make('requireAdmin, '));
  }
});

const RULE = { version: 1, rules: [{ id: 'domain-no-infra',
  from: 'src/domain/**', to: 'src/infra/**' }] };
const INFRA = {
  'src/infra/db.js': 'export default 1;\n',
  'src/infra/b.css': 'body {}\n',
  'src/infra/bg.png': 'x',
  'src/infra/data.json': '{}\n',
  'src/infra/schema.json': '{}\n',
  'src/infra/worker.js': '',
  'src/domain/local.js': 'export default 2;\n',
  'src/domain/local.css': 'body {}\n',
  'src/domain/local.png': 'x',
};
function boundaryReport(files, config = RULE) {
  const root = tmp();
  for (const [file, text] of Object.entries({ ...INFRA, ...files })) {
    write(root, file, text);
  }
  write(root, '.loupe/boundaries.json', JSON.stringify(config));
  return boundaries.checkBoundaries(root);
}

test('M2 boundary alias specifiers resolve or gap', () => {
  for (const specifier of ['@infra/db.js', '~infra/db.js',
    '$lib/infra/db.js', 'src/infra/db.js', 'infra/db.js']) {
    const report = boundaryReport({
      'src/domain/a.js': "import x from '" + specifier + "';\n",
    });
    assert.equal(report.exitCode, 1, specifier);
  }
  // Scoped and bare packages with no repo directory stay
  // external.
  for (const specifier of ['@scope/pkg', 'lodash/fp']) {
    const report = boundaryReport({
      'src/domain/a.js': "import x from '" + specifier + "';\n",
    });
    assert.equal(report.exitCode, 0, specifier);
    assert.equal(report.externalDependencies.length, 1, specifier);
  }
  // Alias naming a repo directory but no file is a gap.
  const missing = boundaryReport({
    'src/domain/a.js': "import x from '~infra/missing.js';\n",
  });
  assert.equal(missing.exitCode, 10);
});

test('M2 css url, markdown, html link edges', () => {
  assert.equal(boundaryReport({
    'src/domain/a.css': '.a { background: url(../infra/bg.png); }\n',
  }).exitCode, 1);
  assert.equal(boundaryReport({
    'src/domain/a.css':
      '.a { background: url(./local.png); }\n' +
      '.b { background: url(data:image/png;base64,xx); }\n',
  }).exitCode, 0);

  for (const doc of [
    '[x](../infra/db.js)\n',
    '![x](../infra/bg.png)\n',
    '[x][ref]\n\n[ref]: ../infra/db.js\n',
    '[x](../infra/db.js#section)\n',
  ]) {
    assert.equal(boundaryReport({
      'src/domain/doc.md': doc,
      'src/domain/a.js': 'export const a = 1;\n',
    }).exitCode, 1, doc);
  }
  assert.equal(boundaryReport({
    'src/domain/doc.md':
      '[x](#section) [y](https://example.com/x)\n',
    'src/domain/a.js': 'export const a = 1;\n',
  }).exitCode, 0);

  assert.equal(boundaryReport({
    'src/domain/page.html':
      '<link rel="stylesheet" href="../infra/b.css">\n',
  }).exitCode, 1);
  assert.equal(boundaryReport({
    'src/domain/page.html':
      '<link rel="stylesheet" href="./local.css">\n',
  }).exitCode, 0);
});

test('M2 loader, vm, reference lib, JSDoc edges', () => {
  const crossings = [
    "const cp = require('child_process');\n" +
      "cp.fork('../infra/worker.js');\n",
    "spawn('node', ['../infra/worker.js']);\n",
    "execFile('node', ['../infra/worker.js']);\n",
    "fs.readFileSync('../infra/data.json', 'utf8');\n",
    "/// <reference lib=\"../infra/db\" />\nexport const a = 1;\n",
    "/** @type {import('../infra/db.js').Db} */\nconst x = 1;\n",
  ];
  for (const code of crossings) {
    const file = code.startsWith('///')
      ? 'src/domain/a.ts' : 'src/domain/a.js';
    assert.equal(boundaryReport({ [file]: code }).exitCode, 1,
      code);
  }
  const vm = boundaryReport({
    'src/domain/a.js': 'vm.runInNewContext(code);\n',
  });
  assert.equal(vm.exitCode, 10);
  assert.ok(vm.gaps.some((gap) => /vm-code/.test(gap.reason)));

  const clean = [
    "spawn('ls', ['-la']);\n",
    "spawn('node', ['./local.js']);\n",
    "fs.readFileSync('./local.js', 'utf8');\n",
    'vm.createContext({});\n',
    "/** @type {import('./local.js').Db} */\nconst x = 1;\n",
  ];
  for (const code of clean) {
    assert.equal(boundaryReport({
      'src/domain/a.js': code,
    }).exitCode, 0, code);
  }
  assert.equal(boundaryReport({
    'src/domain/a.ts':
      '/// <reference lib="dom" />\nexport const a = 1;\n',
  }).exitCode, 0);
});

test('M2 coffee/python gaps, JSON $ref, omitted rules', () => {
  const coffee = boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
    'src/domain/b.coffee': "db = require '../infra/db'\n",
  });
  assert.equal(coffee.exitCode, 10);
  assert.ok(coffee.gaps.some((gap) =>
    /CoffeeScript/.test(gap.reason)));
  assert.equal(boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
    'src/domain/b.coffee': 'square = (x) -> x * x\n',
  }).exitCode, 0);

  const python = boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
    'src/domain/b.py': 'from infra import db\n',
  });
  assert.equal(python.exitCode, 10);
  assert.ok(python.gaps.some((gap) => /Python/.test(gap.reason)));
  assert.equal(boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
    'src/domain/b.py': 'def add(a, b):\n    return a + b\n',
  }).exitCode, 0);

  assert.equal(boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
    'src/domain/schema.json': '{"$ref": "../infra/schema.json"}',
  }).exitCode, 1);
  assert.equal(boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
    'src/domain/schema.json': '{"$ref": "#/definitions/x"}',
  }).exitCode, 0);

  const omitted = boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
  }, { version: 1 });
  assert.equal(omitted.exitCode, 10);
  assert.ok(omitted.gaps.some((gap) =>
    /omits rules/.test(gap.reason)));
  assert.equal(boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
  }, { version: 1, rules: [] }).exitCode, 10);
  assert.equal(boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
  }).exitCode, 0);
});

test('M3 pre-check secret shapes', () => {
  const kinds = (file, text) =>
    preCheck.scanLines(file, [{ line: 1, text }])
      .map((finding) => finding.kind);
  const bearer48 = ['A1'].join('').repeat(24);
  assert.ok(kinds('src/a.js', 'Bearer ' + bearer48)
    .includes('authorization-bearer'));
  const shortBasic = Buffer.from('u:p').toString('base64');
  assert.ok(kinds('src/a.js',
    'Authorization: Basic ' + shortBasic)
    .includes('authorization-basic'));
  assert.ok(kinds('src/a.js',
    'const url = "redis://:secret123@cache.example.com:6379";')
    .includes('url-credentials'));
  assert.ok(kinds('src/a.js',
    'AccountKey=' + 'A1b2'.repeat(20) + '==')
    .includes('azure-account-key'));
  assert.ok(kinds('src/a.js', 'const k = "SK' + 'a1'.repeat(16) +
    '";').includes('twilio-api-key'));
  assert.ok(kinds('src/a.js', 'const k = "npm_' +
    'A1'.repeat(10) + '";').includes('npm-token'));
  assert.ok(kinds('src/a.js', 'const k = "pypi-' +
    'A1-_'.repeat(10) + '";').includes('pypi-token'));
  assert.ok(kinds('src/a.js', 'const k = "dckr_pat_' +
    'A1-_'.repeat(7) + '";').includes('docker-pat'));
  assert.ok(kinds('src/a.js',
    "const apiKey = parts.join('');")
    .includes('secret-parts-join-assembly'));

  // Controls: prose/placeholder/no-credential shapes stay clean.
  assert.deepEqual(kinds('src/a.js', 'Bearer token required'), []);
  assert.deepEqual(kinds('src/a.js',
    'Authorization: Basic ' +
    Buffer.from('user:pass').toString('base64')), []);
  assert.deepEqual(kinds('src/a.js',
    'const url = "redis://cache.example.com:6379";'), []);
  assert.deepEqual(kinds('src/a.js', 'AccountKey=example'), []);
  assert.deepEqual(kinds('src/a.js',
    "const label = parts.join(' ');"), []);
});

test('M3 pre-check danger shapes', () => {
  const kinds = (file, text) =>
    preCheck.scanLines(file, [{ line: 1, text }])
      .map((finding) => finding.kind);
  const danger = [
    ['src/a.js', 'el.outerHTML = x;', 'outer-html-assignment'],
    ['src/a.js', "el.insertAdjacentHTML('beforeend', x);",
      'insert-adjacent-html'],
    ['src/a.js', 'exec(cmd);', 'exec-call'],
    ['src/a.js', 'spawn(cmd, { shell: true });', 'shell-true'],
    ['src/a.js', "db.query('SELECT * FROM t WHERE id=' + id);",
      'sql-string-interpolation'],
    ['src/a.js', 'db.query(`SELECT * FROM t WHERE id=${id}`);',
      'sql-string-interpolation'],
    ['src/a.py', 'subprocess.run(cmd, shell=flag)', 'shell-true'],
    ['src/a.py', 'exec(code)', 'exec-call'],
    ['src/a.py', 'mark_safe(html)', 'mark-safe'],
    ['src/a.py', 'Environment(autoescape=False)',
      'autoescape-off'],
    ['src/a.php', 'unserialize($data);', 'php-unserialize'],
    ['src/a.rb', 'Marshal.load(data)', 'ruby-marshal-load'],
    ['src/a.js', "cors({ origin: '*', credentials: true })",
      'cors-wildcard-credentials'],
    ['src/a.js', "jwt.sign(payload, key, { algorithm: 'none' })",
      'jwt-none-alg'],
    ['src/a.py', 'DEBUG = True', 'debug-enabled'],
    ['src/a.js', 'const config = { debug: true };',
      'debug-enabled'],
    ['src/a.py', 'shelve.open("store")', 'shelve-open'],
  ];
  for (const [file, text, kind] of danger) {
    assert.ok(kinds(file, text).includes(kind), text);
  }
  const clean = [
    ['src/a.js', 'el.textContent = x;'],
    ['src/a.js', 'regex.exec(text);'],
    ['src/a.js', 'spawn(cmd, { shell: false });'],
    ['src/a.js', "db.query('SELECT * FROM t WHERE id=?', [id]);"],
    ['src/a.py', 'subprocess.run(cmd, shell=False)'],
    ['src/a.py', 'Environment(autoescape=True)'],
    ['src/a.js',
      "cors({ origin: 'https://app.example', credentials: true })"],
    ['src/a.js', "jwt.sign(payload, key, { algorithm: 'HS256' })"],
    ['src/a.py', 'DEBUG = False'],
    ['src/a.js', 'const config = { debug: false };'],
  ];
  for (const [file, text] of clean) {
    assert.deepEqual(kinds(file, text), [], text);
  }
});

test('M3 classifyPath dumps and shared secret definition', () => {
  for (const name of ['backup.sql', 'dump.sql', 'prod.db',
    'gh/hosts.yml', 'google-services.json', 'vault', 'otp',
    'keychain', 'truststore', '.password-store/entry',
    'config/.env/prod', 'a/id_rsa/b']) {
    assert.equal(preCheck.classifyPath(name), 'secret', name);
  }
  assert.equal(preCheck.classifyPath('schema.sql'), 'included');
  assert.equal(preCheck.classifyPath('src/otp.js'), 'included');
  assert.equal(preCheck.classifyPath('src/vault.ts'), 'included');
  assert.equal(preCheck.classifyPath('.loupe/guidance.md'),
    'included');
  assert.equal(preCheck.classifyPath('.loupe/baseline.json'),
    'excluded');
  assert.equal(preCheck.classifyPath('vendor/lib.js'), 'excluded');
});

test('M3 secret-path walkers skip and name the gap', () => {
  for (const secretFile of ['secrets/app.js',
    '.ssh/handler.js']) {
    const report = entryReport({
      [secretFile]: "app.post('/pay', handler);\n",
    });
    assert.equal(report.exitCode, 10, secretFile);
    assert.ok(!report.entryPoints.some((entry) =>
      entry.label === 'POST /pay'), secretFile);
    assert.ok(report.gaps.some((gap) =>
      /secret path not inspected/.test(gap.reason)), secretFile);

    const boundary = boundaryReport({
      'src/domain/a.js': 'export const a = 1;\n',
      [secretFile]: "import x from '../src/infra/db.js';\n",
    });
    assert.equal(boundary.exitCode, 10, secretFile);
    assert.ok(boundary.gaps.some((gap) =>
      /secret path not inspected/.test(gap.reason)), secretFile);
  }
  assert.equal(entryReport({}).exitCode, 0);
});

test('M4 pr-status credential params and message autolinks', () => {
  for (const param of ['X-Amz-Signature', 'X-Amz-Credential',
    'AWSAccessKeyId', 'code', 'sid', 'otp', 'private']) {
    const url = 'https://example.test/review?' + param + '=value1';
    assert.equal(prStatus.isValidReviewUrl(url), false, param);
    assert.ok(!prStatus.redactReviewUrl(url).includes('value1'),
      param);
    const fragment = 'https://example.test/review#' + param +
      '=value1';
    assert.equal(prStatus.isValidReviewUrl(fragment), false,
      '#' + param);
    assert.ok(!prStatus.redactReviewUrl(fragment)
      .includes('value1'), '#' + param);
  }
  assert.equal(prStatus.isValidReviewUrl(
    'https://github.com/a/b/pull/1?page=2'), true);

  const failed = prStatus.buildChrome({ state: 'failed', round: 1,
    message: 'see https://evil.test/x and www.evil.test and ' +
      '[click][ref] [ref]: https://evil.test/y' });
  assert.ok(!failed.includes('https://evil.test'), failed);
  assert.ok(!failed.includes('www.evil.test'), failed);
  assert.ok(!failed.includes('[click]'), failed);
  assert.ok(failed.includes('click'), failed);
  const plain = prStatus.buildChrome({ state: 'failed', round: 1,
    message: 'scanner timed out' });
  assert.ok(plain.includes('scanner timed out'), plain);
});
