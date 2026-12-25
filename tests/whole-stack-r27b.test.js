'use strict';
// Round 27 Group B regression pins: non-literal/forEach/
// Reflect.get/comma/registrar registration and sensitive
// routes + MCP tools (M1), boundary HTML/Markdown-HTML/
// $ref/YAML/literate-coffee/pyi/backslash/URL-encoded/
// shell-string edges and gaps (M2), pre-check lowercase
// bearer, execSync, CORS reflect/regex, string timers,
// secret assembly, Azure SAS, Twilio SID and .db3/.bak
// classification (M3), pr-status credential params (M8).
// Every pin carries a legit control that must stay clean.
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r27b-'));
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

test('M1 non-literal, forEach and registrar gaps', () => {
  const gapShapes = [
    'app.post(path, handler);',
    'app.post(r.path, handler);',
    "app.post('/pay' + suffix, handler);",
    'app.post(`/pay/${id}`, handler);',
    'routes.forEach(r => app.post(r.path, handler));',
    'routes.forEach(([m, p, h]) => app[m](p, h));',
    "routes.forEach(r => app.post('/pay', requireAdmin, handler));",
    "Reflect.get(app, method)('/pay', handler);",
    "Reflect.get(app, 'post')(path, handler);",
    '(0, app.post)(path, handler);',
    "require('./routes')(app);",
    "const register = require('./routes'); register(app);",
    "import register from './routes.js'; register(app);",
  ];
  for (const code of gapShapes) {
    const report = entryReport({ 'src/b.js': code + '\n' });
    assert.equal(report.exitCode, 10, code);
    assert.ok(report.gaps.some((gap) =>
      /dynamic registration/.test(gap.reason)), code);
  }
  // Controls: literal gated route, HTTP client, a forEach
  // that registers nothing, generic computed dispatch, a
  // config factory and a bare require stay clean.
  for (const code of [
    "app.post('/pay', requireAdmin, handler);",
    'axios.post(url, data);',
    'items.forEach(x => console.log(x));',
    'handlers[action](req);',
    "Reflect.get(handlers, 'pay')(req);",
    "require('./config')(app);",
    "require('./routes');",
    "app.use('/api', router);",
  ]) {
    assert.equal(entryReport({ 'src/b.js': code + '\n' })
      .exitCode, 0, code);
  }
});

test('M1 Reflect.get and comma forms inventory', () => {
  const recoverable = [
    (gate) => "Reflect.get(app, 'post')('/pay', " +
      gate + 'handler);',
    (gate) => "(0, app.post)('/pay', " + gate + 'handler);',
    (gate) => '(0,app.post)(\'/pay\', ' + gate + 'handler);',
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

test('M1 sensitive routes and MCP tools', () => {
  for (const route of ['/terminal', '/cmd', '/run', '/eval',
    '/api-docs', '/graphiql', '/playground', '/dump',
    '/%73hell']) {
    const entries = entryPoints.scanFile('src/a.js',
      "app.get('" + route + "', handler);");
    assert.equal(entries.length, 1, route);
    assert.equal(entries[0].sensitiveRead, true, route);
    assert.equal(entries[0].classification, 'review-required',
      route);
  }
  const gated = entryPoints.scanFile('src/a.js',
    "app.get('/terminal', requireAdmin, handler);");
  assert.equal(gated[0].classification, 'admin');
  for (const route of ['/products', '/runner', '/docs',
    '/evaluation']) {
    assert.deepEqual(entryPoints.scanFile('src/a.js',
      "app.get('" + route + "', handler);"), [], route);
  }

  for (const tool of ['curl', 'wget', 'db_query', 'query',
    'search', 'command', 'terminal', 'fs_read', 'request',
    'api_call']) {
    const entries = entryPoints.scanFile('src/mcp-server.js',
      "server.tool('" + tool + "', {}, async () => {});");
    assert.equal(entries.length, 1, tool);
    assert.equal(entries[0].sensitiveRead, true, tool);
    assert.equal(entries[0].classification, 'review-required',
      tool);
  }
  for (const tool of ['get_product', 'search_products',
    'query_products', 'request_status']) {
    assert.deepEqual(entryPoints.scanFile('src/mcp-server.js',
      "server.tool('" + tool + "', {}, async () => {});"),
    [], tool);
  }
});

const RULE = { version: 1, rules: [{ id: 'domain-no-infra',
  from: 'src/domain/**', to: 'src/infra/**' }] };
const INFRA = {
  'src/infra/db.js': 'export default 1;\n',
  'src/infra/bg.png': 'x',
  'src/infra/schema.json': '{}\n',
  'src/infra/schema.yaml': 'x: 1\n',
  'src/infra/worker.js': '',
  'src/domain/local.js': 'export default 2;\n',
  'src/domain/local.png': 'x',
  'src/domain/local.yaml': 'x: 1\n',
};
function boundaryReport(files) {
  const root = tmp();
  for (const [file, text] of Object.entries({ ...INFRA, ...files })) {
    write(root, file, text);
  }
  write(root, '.loupe/boundaries.json', JSON.stringify(RULE));
  return boundaries.checkBoundaries(root);
}

test('M2 html attribute and markdown html edges', () => {
  const crossings = [
    '<img src="../infra/bg.png">',
    '<img srcset="../infra/bg.png 1x, ./local.png 2x">',
    '<source srcset="../infra/bg.png 2x">',
    '<iframe src="../infra/db.js"></iframe>',
    '<form action="../infra/db.js"></form>',
    '<a href="../infra/db.js">x</a>',
    '<object data="../infra/db.js"></object>',
    '<svg><use href="../infra/bg.png#x"/></svg>',
    '<svg><use xlink:href="../infra/bg.png#x"/></svg>',
  ];
  for (const html of crossings) {
    assert.equal(boundaryReport({
      'src/domain/page.html': html + '\n',
    }).exitCode, 1, html);
  }
  // Controls: local asset, remote link, absolute site
  // routes, fragment use and a data: srcset candidate.
  assert.equal(boundaryReport({
    'src/domain/page.html':
      '<img src="./local.png">' +
      '<img srcset="data:image/png;base64,AAA 1x, ' +
      './local.png 2x">' +
      '<a href="https://example.com/x">x</a>' +
      '<a href="/about">about</a>' +
      '<form action="/submit"></form>' +
      '<svg><use href="#icon"/></svg>\n',
  }).exitCode, 0);

  for (const doc of [
    '<a href="../infra/db.js">x</a>\n',
    '<img src="../infra/bg.png">\n',
  ]) {
    assert.equal(boundaryReport({
      'src/domain/doc.md': doc,
      'src/domain/a.js': 'export const a = 1;\n',
    }).exitCode, 1, doc);
  }
  assert.equal(boundaryReport({
    'src/domain/doc.md':
      '<a href="https://example.com/x">x</a> [y](#section)\n',
    'src/domain/a.js': 'export const a = 1;\n',
  }).exitCode, 0);
});

test('M2 json/yaml refs and coffee/pyi gaps', () => {
  for (const key of ['$ref', '$dynamicRef', '$recursiveRef']) {
    assert.equal(boundaryReport({
      'src/domain/a.js': 'export const a = 1;\n',
      'src/domain/schema.json':
        '{"' + key + '": "../infra/schema.json"}',
    }).exitCode, 1, key);
  }
  assert.equal(boundaryReport({
    'src/domain/a.js': 'export const a = 1;\n',
    'src/domain/schema.json': '{"$dynamicRef": "#/defs/x"}',
  }).exitCode, 0);

  for (const [file, text] of [
    ['src/domain/schema.yaml', 'x:\n  $ref: "../infra/schema.yaml"\n'],
    ['src/domain/schema.yml', '$ref: ../infra/schema.json\n'],
    ['src/domain/schema.yaml', "$dynamicRef: '../infra/schema.yaml'\n"],
  ]) {
    assert.equal(boundaryReport({
      'src/domain/a.js': 'export const a = 1;\n',
      [file]: text,
    }).exitCode, 1, text);
  }
  for (const text of ['$ref: "./local.yaml"\n',
    '$ref: "#/definitions/x"\n',
    '$ref: "https://example.com/schema.yaml"\n']) {
    assert.equal(boundaryReport({
      'src/domain/a.js': 'export const a = 1;\n',
      'src/domain/schema.yaml': text,
    }).exitCode, 0, text);
  }

  const gaps = [
    ['src/domain/b.litcoffee', "db = require '../infra/db'\n",
      /CoffeeScript/],
    ['src/domain/b.coffee.md',
      "# T\n\n    db = require '../infra/db'\n", /CoffeeScript/],
    ['src/domain/b.pyi', 'from infra import db\n', /Python/],
  ];
  for (const [file, text, reason] of gaps) {
    const report = boundaryReport({
      'src/domain/a.js': 'export const a = 1;\n',
      [file]: text,
    });
    assert.equal(report.exitCode, 10, file);
    assert.ok(report.gaps.some((gap) => reason.test(gap.reason)),
      file);
  }
  for (const [file, text] of [
    ['src/domain/b.litcoffee', 'square = (x) -> x * x\n'],
    ['src/domain/b.coffee.md', '# T\n\n    square = (x) -> x * x\n'],
    ['src/domain/b.pyi', 'def add(a: int) -> int: ...\n'],
  ]) {
    assert.equal(boundaryReport({
      'src/domain/a.js': 'export const a = 1;\n',
      [file]: text,
    }).exitCode, 0, file);
  }
});

test('M2 backslash and url-encoded specifiers', () => {
  const crossings = [
    String.raw`import x from '..\\infra\\db.js';` + '\n',
    "import x from '../%69nfra/db.js';\n",
    "import x from '..%2finfra%2fdb.js';\n",
    "import x from '..%5cinfra%5cdb.js';\n",
  ];
  for (const code of crossings) {
    assert.equal(boundaryReport({
      'src/domain/a.js': code,
    }).exitCode, 1, code);
  }
  assert.equal(boundaryReport({
    'src/domain/page.html':
      String.raw`<img src="..\infra\bg.png">` + '\n',
  }).exitCode, 1);
  assert.equal(boundaryReport({
    'src/domain/page.html': '<img src="../%69nfra/bg.png">\n',
  }).exitCode, 1);
  // Controls: encoded local target and a bare package.
  assert.equal(boundaryReport({
    'src/domain/a.js': "import x from './%6cocal.js';\n",
  }).exitCode, 0);
  const external = boundaryReport({
    'src/domain/a.js': "import x from 'lodash/fp';\n",
  });
  assert.equal(external.exitCode, 0);
  assert.equal(external.externalDependencies.length, 1);
});

test('M2 exec/spawn shell-string node targets', () => {
  const crossings = [
    "exec('node ../infra/worker.js');\n",
    "execSync('node ../infra/worker.js --flag');\n",
    "spawn('node ../infra/worker.js', { shell: true });\n",
    "cp.exec('node ../infra/worker.js');\n",
  ];
  for (const code of crossings) {
    assert.equal(boundaryReport({
      'src/domain/a.js': code,
    }).exitCode, 1, code);
  }
  const dynamic = [
    "exec('node ' + target);\n",
    'exec(cmd);\n',
    'execSync(cmd);\n',
    'spawn(cmd, { shell: true });\n',
  ];
  for (const code of dynamic) {
    const report = boundaryReport({ 'src/domain/a.js': code });
    assert.equal(report.exitCode, 10, code);
    assert.ok(report.gaps.some((gap) =>
      /exec-shell/.test(gap.reason)), code);
  }
  for (const code of [
    "exec('node ./local.js');\n",
    "exec('ls -la');\n",
    "exec('node --version');\n",
    'spawn(cmd, args);\n',
    'spawn(cmd, { shell: false });\n',
    'regex.exec(text);\n',
  ]) {
    assert.equal(boundaryReport({
      'src/domain/a.js': code,
    }).exitCode, 0, code);
  }
});

test('M3 pre-check bearer, azure sas, twilio sid', () => {
  const kinds = (text) =>
    preCheck.scanLines('src/a.js', [{ line: 1, text }])
      .map((finding) => finding.kind);
  const token = 'A1'.repeat(24);
  assert.ok(kinds('bearer ' + token)
    .includes('authorization-bearer'));
  assert.ok(kinds('authorization: bearer ' + token)
    .includes('authorization-bearer'));
  assert.deepEqual(kinds('bearer token required'), []);

  const sig = 'A1b2%2F'.repeat(8);
  assert.ok(kinds('SharedAccessSignature=sr=hub&sig=' + sig +
    '&se=123').includes('azure-sas-signature'));
  assert.deepEqual(
    kinds('SharedAccessSignature=sr=hub&se=123'), []);
  assert.deepEqual(kinds('sig=' + 'A1'.repeat(20)), []);

  assert.ok(kinds('const sid = "AC' + 'a1'.repeat(16) + '";')
    .includes('twilio-account-sid'));
  assert.deepEqual(kinds('const sid = "AC123";'), []);
  assert.deepEqual(
    kinds('const x = "AC' + 'g1'.repeat(16) + '";'), []);
});

test('M3 pre-check execSync, cors, string timer', () => {
  const kinds = (text) =>
    preCheck.scanLines('src/a.js', [{ line: 1, text }])
      .map((finding) => finding.kind);
  for (const text of ['execSync(cmd);', "execSync('ls');",
    'cp.execSync(cmd);']) {
    assert.ok(kinds(text).includes('exec-sync-call'), text);
  }
  assert.deepEqual(kinds('regex.exec(text);'), []);

  for (const text of [
    'cors({ origin: true, credentials: true })',
    'cors({ credentials: true, origin: true })',
    'cors({ origin: /example\\.com$/, credentials: true })',
  ]) {
    assert.ok(kinds(text).includes('cors-wildcard-credentials'),
      text);
  }
  for (const text of [
    'cors({ origin: true })',
    "cors({ origin: 'https://app.example', credentials: true })",
    'cors({ origin: /example\\.com$/, credentials: false })',
  ]) {
    assert.deepEqual(kinds(text), [], text);
  }

  assert.ok(kinds("setTimeout('doPay()', 100);")
    .includes('set-timeout-string'));
  assert.ok(kinds('setTimeout(`doPay()`, 100);')
    .includes('set-timeout-string'));
  assert.deepEqual(kinds('setTimeout(doPay, 100);'), []);
  assert.deepEqual(kinds('setTimeout(() => doPay(), 100);'), []);
});

test('M3 pre-check secret assembly forms', () => {
  const kinds = (text) =>
    preCheck.scanLines('src/a.js', [{ line: 1, text }])
      .map((finding) => finding.kind);
  const assembly = [
    ["const apiKey = 'sk-' + part;", 'secret-concat-assembly'],
    ['const apiKey = prefix + suffix;', 'secret-concat-assembly'],
    ['const apiKey = `sk-${part}`;', 'secret-template-assembly'],
    ['const secret = atob(encoded);', 'secret-base64-assembly'],
    ["const secret = atob('c2VjcmV0');", 'secret-base64-assembly'],
    ["const token = Buffer.from(encoded, 'base64').toString();",
      'secret-base64-assembly'],
    ["const token = Buffer.from('dG9rZW4=', 'base64');",
      'secret-base64-assembly'],
  ];
  for (const [text, kind] of assembly) {
    assert.ok(kinds(text).includes(kind), text);
  }
  for (const text of [
    "const label = 'hello ' + name;",
    'const label = `hello ${name}`;',
    "const label = atob('aGVsbG8=');",
    "const label = Buffer.from('aGVsbG8=', 'base64');",
    'const token = count + 1;',
  ]) {
    assert.deepEqual(kinds(text), [], text);
  }
});

test('M3 classifyPath db3 and bak are secret', () => {
  for (const name of ['data.db3', 'db.bak', 'src/data.db3',
    'backup.bak']) {
    assert.equal(preCheck.classifyPath(name), 'secret', name);
  }
  assert.equal(preCheck.classifyPath('schema.sql'), 'included');
  assert.equal(preCheck.classifyPath('notes.txt'), 'included');
  assert.equal(preCheck.classifyPath('src/otp.js'), 'included');
});

test('M8 pr-status credential params reject and redact', () => {
  for (const param of ['private_key', 'otp_code',
    'code_verifier', 'privateKey', 'otpCode', 'codeVerifier']) {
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
});
