'use strict';
// Round 24 Group B regression pins: ignored gate results (M1),
// gate-after-handler token/spread/inline forms (M2), uninventoried
// sensitive/MCP/framework surfaces (M3), template/MDX/HTML
// boundary imports (M4), pre-check staged/unstaged asymmetry
// (M5), pr-ledger foreign-remote base (M6), contract-diff
// __proto__/surface collision (M7), contract Ponytail M2-M4,
// boundaries #imports array fallback (S6). Every pin carries a
// legit control that must keep classifying/resolving clean.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const entryPoints = require('../scripts/entry-points');
const boundaries = require('../scripts/boundaries');
const prLedger = require('../scripts/pr-ledger');
const contract = require('../scripts/contract-diff');

const tempDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r24b-'));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, text) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}
const onlyClass = (src, file = 'src/a.js') => {
  const entries = entryPoints.scanFile(file, src);
  assert.equal(entries.length, 1, JSON.stringify(entries));
  return entries[0].classification;
};
process.on('exit', () => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('M1 ignored gate/predicate results never authenticate', () => {
  const review = [
    "app.post('/webhooks/x', async (req, res) => { " +
      'const ok = verifySignature(req); doCredit(); });',
    "app.post('/pay', async (req, res) => { " +
      'const ok = isAdmin(req); doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'const ok = isAdmin(req); console.log(ok); doPay(); });',
    "app.post('/webhooks/x', async (req, res) => { " +
      'if (verifySignature(req)) {} doCredit(); });',
    "app.post('/webhooks/x', async (req, res) => { " +
      'if (verifySignature(req)) console.log(1); doCredit(); });',
    "app.post('/webhooks/x', async (req, res) => { " +
      'verifySignature(req) || doCredit(); });',
    "app.post('/pay', async (req, res) => { " +
      'requireAdmin(req) || doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      "isAdmin(req) ? console.log('y') : console.log('n'); " +
      'doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      "isAdmin(req) ? console.log('y') : doPay(); });",
    "app.post('/pay', async (req, res) => { " +
      "isAdmin(req) && console.log('y'); doPay(); });",
    "app.post('/pay', async (req, res) => { " +
      "!isAdmin(req) && console.log('n'); doPay(); });",
    "app.post('/pay', async (req, res) => { " +
      'while (!isAdmin(req)) { break; } doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'switch (isAdmin(req)) { default: break; } doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'try { requireAdmin(req); } catch (e) {} doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'try { requireAdmin(req); } catch (e) { console.log(e); } ' +
      'doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'await requireAdmin(req).catch(() => {}); doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'req.requireAdmin?.(); doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'requireAdmin?.(req); doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'await doPay(); requireAdmin(req); });',
    // Checked only after the mutation is checked too late.
    "app.post('/pay', async (req, res) => { " +
      'const ok = isAdmin(req); doPay(); ' +
      'if (!ok) return res.sendStatus(403); });',
  ];
  for (const src of review) {
    assert.equal(onlyClass(src), 'review-required', src);
  }
  // Checked/blocking controls still classify.
  assert.equal(onlyClass(
    "app.post('/webhooks/x', async (req, res) => { " +
    'const ok = verifySignature(req); ' +
    'if (!ok) return res.sendStatus(401); doCredit(); });'),
    'internal');
  assert.equal(onlyClass(
    "app.post('/pay', async (req, res) => { " +
    'const ok = isAdmin(req); if (ok) { doPay(); } ' +
    'else { return res.sendStatus(403); } });'), 'admin');
  assert.equal(onlyClass(
    "app.post('/pay', async (req, res) => { " +
    'isAdmin(req) ? doPay() : res.sendStatus(403); });'), 'admin');
  assert.equal(onlyClass(
    "app.post('/pay', async (req, res) => { " +
    'isAdmin(req) && doPay(); });'), 'admin');
  assert.equal(onlyClass(
    "app.post('/pay', async (req, res) => { " +
    'try { requireAdmin(req); } catch (e) { ' +
    'return res.sendStatus(403); } doPay(); });'), 'admin');
  assert.equal(onlyClass(
    "app.post('/pay', async (req, res) => { " +
    'await requireAdmin(req).catch((e) => { throw e; }); ' +
    'doPay(); });'), 'admin');
  assert.equal(onlyClass(
    "app.post('/pay', async (req, res) => { " +
    'while (!isAdmin(req)) { return res.sendStatus(403); } ' +
    'doPay(); });'), 'admin');
  assert.equal(onlyClass(
    "app.post('/pay', async (req, res) => { " +
    'switch (isAdmin(req)) { case true: doPay(); break; ' +
    'default: return res.sendStatus(403); } });'), 'admin');
  assert.equal(onlyClass(
    "app.post('/pay', async (req, res) => { " +
    'validate(req); const u = await getUser(req); ' +
    'requireAdmin(req); doPay(); });'), 'admin');
});

test('M2 middleware-substring handlers, inline mutation, spread', () => {
  for (const name of ['validateAndPay', 'sessionPay',
    'authorCreate', 'uploadAvatar', 'cachePurge', 'auditExport',
    'parseAndSave']) {
    assert.equal(onlyClass(
      "app.post('/x', " + name + ', requireAdmin);'),
      'review-required', name);
  }
  assert.equal(onlyClass(
    "app.post('/x', async (req, res, next) => { doPay(); " +
    'next(); }, requireAdmin, handler);'), 'review-required');
  assert.equal(onlyClass(
    "app.post('/x', ...[payHandler, requireAdmin]);"),
    'review-required');
  assert.equal(onlyClass(
    "app.post('/x', [...[payHandler], requireAdmin]);"),
    'review-required');
  // Known pure middleware before a gate still counts, including
  // shared-base and per-site known names (Ponytail S6).
  for (const mw of ['validateBody', 'csrfProtection',
    'auditLogger', 'cacheMiddleware', 'parseJson',
    'uploadMiddleware', 'cors()', 'session()', 'helmet()',
    'rateLimit()', 'bodyParser.json()', 'upload.single("f")',
    'passport.initialize()']) {
    assert.equal(onlyClass(
      "app.post('/x', " + mw + ', requireAuth, handler);'),
      'authenticated', mw);
  }
  assert.equal(onlyClass(
    "app.post('/x', async (req, res, next) => { validate(req); " +
    'next(); }, requireAuth, handler);'), 'authenticated');
  assert.equal(onlyClass(
    "app.post('/x', ...[requireAdmin, payHandler]);"), 'admin');
  // Mount of only known middleware + gate is not a handler.
  assert.deepEqual(entryPoints.scanFile('src/a.js',
    "app.use('/x', session(), requireAuth);"), []);
  assert.deepEqual(entryPoints.scanFile('src/a.js',
    "app.use('/x', passport.initialize(), requireAuth);"), []);
});

test('M3 sensitive reads and MCP write verbs are inventoried', () => {
  const routes = ['/user/:id', '/customer', '/order',
    '/employee', '/patients', '/salary', '/payroll', '/medical',
    '/bank', '/tax', '/ssn', '/passport', '/messages', '/emails',
    '/contacts', '/password', '/children', '/location', '/kyc'];
  for (const route of routes) {
    const entries = entryPoints.scanFile('src/a.js',
      "app.get('" + route + "', handler);");
    assert.equal(entries.length, 1, route);
    assert.equal(entries[0].sensitiveRead, true, route);
    assert.equal(entries[0].classification, 'review-required',
      route);
  }
  assert.equal(onlyClass(
    "app.get('/salary', requireAuth, handler);"), 'authenticated');
  assert.deepEqual(entryPoints.scanFile('src/a.js',
    "app.get('/products', listProducts);"), []);

  const tools = ['impersonate_user', 'reset_password',
    'invoke_function', 'dispatch_job', 'trigger_workflow',
    'upload_file', 'escalate_privilege', 'shell_exec',
    'sql_query', 'claim_reward', 'redeem_points'];
  for (const tool of tools) {
    const entries = entryPoints.scanFile('src/mcp-server.js',
      "server.tool('" + tool + "', {}, async () => {});");
    assert.equal(entries.length, 1, tool);
    assert.equal(entries[0].stateChanging, true, tool);
    assert.equal(entries[0].classification, 'review-required',
      tool);
  }
  assert.equal(onlyClass(
    "server.tool('shell_exec', {}, async () => { " +
    "requireScope('shell:execute'); });", 'src/mcp-server.js'),
    'authenticated');
  assert.deepEqual(entryPoints.scanFile('src/mcp-server.js',
    "server.tool('get_record', {}, async () => {});"), []);
});

test('M3 framework surfaces beside a clean route are inventoried', () => {
  const cases = [
    ['app/routes/transfer.tsx',
      'export async function action() { transfer(); }',
      'review-required'],
    ['src/lambda.js',
      'exports.handler = async (event) => { transfer(); };',
      'review-required'],
    ['src/trpc.js',
      'export const r = router({ transfer: ' +
      'publicProcedure.mutation(async () => { transfer(); }) });',
      'review-required'],
    ['src/ws.js',
      "wss.on('connection', (ws) => { transfer(); });",
      'review-required'],
    ['src/queue.js',
      "channel.consume('jobs', async (msg) => { transfer(msg); });",
      'internal'],
    ['src/worker.js',
      'export default { async fetch(request) { transfer(); } };',
      'review-required'],
    ['src/bun.js', 'Bun.serve({ fetch(req) { transfer(); } });',
      'review-required'],
    ['src/deno.js',
      'Deno.serve(async (req) => { transfer(); });',
      'review-required'],
    ['api/transfer.js',
      'export default function handler(req, res) { transfer(); }',
      'review-required'],
    ['src/firebase.js',
      'export const api = onRequest((req, res) => { transfer(); });',
      'review-required'],
    ['src/server-fn.js',
      "const transfer = createServerFn({ method: 'POST' })" +
      '.handler(async () => { doTransfer(); });',
      'review-required'],
    ['src/graphql.js',
      'const resolvers = { Mutation: { ' +
      'transfer: async () => { doTransfer(); } } };',
      'review-required'],
  ];
  for (const [file, src, expected] of cases) {
    const root = tmp();
    write(root, 'src/clean.js',
      "app.post('/clean', requireAuth, handler);\n");
    write(root, file, src + '\n');
    const report = entryPoints.inventoryEntryPoints(root);
    assert.ok(report.entryPoints.some((entry) =>
      entry.file === file &&
      entry.classification === expected),
      file + ' ' + JSON.stringify(report.entryPoints));
    if (expected === 'review-required') {
      assert.equal(report.exitCode, 1, file);
    }
  }
  // Gated framework controls classify by their gate/procedure.
  assert.equal(onlyClass(
    'export async function action() { requireAdmin(); ' +
    'transfer(); }', 'app/routes/transfer.tsx'), 'admin');
  assert.equal(onlyClass(
    'export const r = router({ purge: ' +
    'adminProcedure.mutation(async () => {}) });',
    'src/trpc.js'), 'admin');
  assert.equal(onlyClass(
    'const resolvers = { Mutation: { transfer: async () => { ' +
    'requireAdmin(); doTransfer(); } } };', 'src/graphql.js'),
    'admin');
  // Method-shorthand resolvers are inventoried too.
  assert.equal(onlyClass(
    'const resolvers = { Mutation: { ' +
    'transfer(parent, args) { doTransfer(); } } };',
    'src/graphql.js'), 'review-required');
  // GraphQL SDL in a template literal is not a resolver map.
  assert.deepEqual(entryPoints.scanFile('src/graphql.js',
    'const typeDefs = gql`type Mutation { transfer: Boolean }`;'),
    []);
});

const boundaryConfig = { config: { version: 1, rules: [
  { id: 'domain-no-infra', from: 'src/domain/**',
    to: 'src/infrastructure/**' }] } };

test('M4 template dynamic imports are boundary edges', () => {
  const root = tmp();
  write(root, 'src/domain/A.svelte',
    '<script>export let data;</script>' +
    "{#await import('../infrastructure/db.js') then m}" +
    '<p>{m}</p>{/await}\n');
  write(root, 'src/domain/B.astro',
    '---\nconst title = "x";\n---\n' +
    "<div>{await import('../infrastructure/db.js')}</div>\n");
  write(root, 'src/domain/C.vue',
    '<template><button @click="import(' +
    "'../infrastructure/db.js')\">x</button></template>\n");
  write(root, 'src/infrastructure/db.js', 'export const x = 1;\n');
  const report = boundaries.checkBoundaries(root, boundaryConfig);
  assert.equal(report.exitCode, 1, JSON.stringify(report.gaps));
  assert.equal(report.edges, 3);
  for (const file of ['src/domain/A.svelte', 'src/domain/B.astro',
    'src/domain/C.vue']) {
    assert.ok(report.findings.some((finding) =>
      finding.location && finding.location.file === file), file);
  }
  // Non-literal template import is a named gap, never silent.
  const dynamic = tmp();
  write(dynamic, 'src/domain/A.svelte',
    '{#await import(name) then m}{/await}\n');
  write(dynamic, 'src/domain/b.js', 'export const y = 1;\n');
  const dynamicReport =
    boundaries.checkBoundaries(dynamic, boundaryConfig);
  assert.equal(dynamicReport.exitCode, 10);
  assert.ok(dynamicReport.gaps.some((gap) =>
    /dynamic/.test(gap.reason)),
    JSON.stringify(dynamicReport.gaps));
  // Import-shaped prose / plain attributes are not edges.
  assert.deepEqual(boundaries.parseSpecifiers(
    "<p>import y from '../infrastructure/db.js'</p>",
    'src/A.svelte').specifiers, []);
  assert.deepEqual(boundaries.parseSpecifiers(
    '<template><div title="import(\'./fake.js\')">hi</div>' +
    '</template>', 'src/A.vue').specifiers, []);
});

test('M4 MDX and HTML module scripts are scanned', () => {
  const root = tmp();
  write(root, 'src/domain/page.mdx',
    "import { x } from '../infrastructure/db.js';\n\n# Hi\n");
  write(root, 'src/domain/page.html',
    '<script type="module">' +
    "import { x } from '../infrastructure/db.js';</script>\n");
  write(root, 'src/infrastructure/db.js', 'export const x = 1;\n');
  const report = boundaries.checkBoundaries(root, boundaryConfig);
  assert.equal(report.exitCode, 1, JSON.stringify(report.gaps));
  assert.equal(report.filesInspected, 3);
  assert.equal(report.edges, 2);
  // Fenced MDX examples and HTML prose are not edges.
  assert.deepEqual(boundaries.parseSpecifiers(
    '# Hi\n\n```js\nimport y from \'./fake.js\';\n```\n',
    'src/page.mdx').specifiers, []);
  assert.deepEqual(boundaries.parseSpecifiers(
    "<p>import y from './fake.js'</p>", 'src/page.html')
    .specifiers, []);
});

function gitRepo() {
  const root = tmp();
  const git = (args) => spawnSync('git', ['-C', root, ...args],
    { encoding: 'utf8' });
  git(['init', '-q']);
  git(['config', 'user.email', 'fixture@example.invalid']);
  git(['config', 'user.name', 'Fixture']);
  write(root, 'a.js', 'module.exports = 1;\n');
  write(root, 'b.js', 'module.exports = 2;\n');
  git(['add', '.']);
  git(['commit', '-qm', 'init']);
  return { root, git };
}
function runPreCheck(root, args) {
  return spawnSync(process.execPath,
    [path.join(__dirname, '..', 'scripts', 'pre-check.js'),
      'diff', '--root', root, ...args],
    { encoding: 'utf8' });
}

test('M5 pre-check names the opposite staged/unstaged half', () => {
  // Staged only: --staged is clean.
  const stagedOnly = gitRepo();
  write(stagedOnly.root, 'a.js', 'module.exports = 10;\n');
  stagedOnly.git(['add', 'a.js']);
  assert.equal(runPreCheck(stagedOnly.root, ['--staged']).status, 0);
  // Staged + unstaged: --staged names the unstaged file (10).
  write(stagedOnly.root, 'b.js', 'module.exports = 20;\n');
  const stagedRun = runPreCheck(stagedOnly.root, ['--staged']);
  assert.equal(stagedRun.status, 10, stagedRun.stdout);
  assert.ok(JSON.parse(stagedRun.stdout).skipped.some((entry) =>
    entry.file === 'b.js' && /unstaged/.test(entry.reason)));
  // Same tree, plain diff names the staged file (10).
  const plainRun = runPreCheck(stagedOnly.root, []);
  assert.equal(plainRun.status, 10, plainRun.stdout);
  assert.ok(JSON.parse(plainRun.stdout).skipped.some((entry) =>
    entry.file === 'a.js' && /staged/.test(entry.reason)));
  // Unstaged only: plain diff is clean.
  const unstagedOnly = gitRepo();
  write(unstagedOnly.root, 'a.js', 'module.exports = 10;\n');
  assert.equal(runPreCheck(unstagedOnly.root, []).status, 0);
});

test('M6 foreign remote never matches the recorded base', () => {
  assert.equal(prLedger.normalizeRefName('refs/remotes/evil/main'),
    'refs/remotes/evil/main');
  assert.equal(prLedger.normalizeRefName('refs/remotes/origin/main'),
    'main');
  assert.equal(prLedger.normalizeRefName('origin/main'), 'main');
  assert.equal(
    prLedger.normalizeRefName('refs/remotes/upstream/main',
      'upstream'), 'main');
  const { root, git } = gitRepo();
  git(['branch', '-M', 'main']);
  git(['update-ref', 'refs/remotes/evil/main', 'HEAD']);
  git(['update-ref', 'refs/remotes/origin/main', 'HEAD']);
  git(['update-ref', 'refs/remotes/upstream/main', 'HEAD']);
  const doc = (baseRef) => ({ pr: { baseRef }, rounds: [] });
  assert.throws(() => prLedger.validateBaseAgainstLedger(
    root, 'refs/remotes/evil/main', doc('main')),
    /does not match/);
  // Origin, bare, heads, and recorded-remote controls pass.
  prLedger.validateBaseAgainstLedger(root, 'origin/main',
    doc('main'));
  prLedger.validateBaseAgainstLedger(
    root, 'refs/remotes/origin/main', doc('main'));
  prLedger.validateBaseAgainstLedger(root, 'refs/heads/main',
    doc('main'));
  // Round 25: a slashed recorded baseRef is a branch name, not a
  // recorded remote; only the explicit refs/remotes form records
  // the remote.
  assert.throws(() => prLedger.validateBaseAgainstLedger(
    root, 'refs/remotes/upstream/main', doc('upstream/main')),
    /does not match/);
  prLedger.validateBaseAgainstLedger(root, 'upstream/main',
    doc('refs/remotes/upstream/main'));
});

const TOOL = { name: 't',
  inputSchema: { type: 'object', properties: {} } };

test('M7 __proto__ surface and dotted-key collision diff', () => {
  const protoAdded = contract.diffContracts({ tools: [TOOL] },
    JSON.parse('{"tools":[{"name":"t","inputSchema":' +
      '{"type":"object","properties":{}}}],' +
      '"__proto__":{"a":1}}'));
  assert.ok(protoAdded.breaking.some((change) =>
    change.path === 'surface:__proto__'),
    JSON.stringify(protoAdded.breaking));
  // r28: name-only tools are malformed; the identical-surface
  // control carries a valid inputSchema.
  const protoSame = contract.diffContracts(
    JSON.parse('{"tools":[{"name":"t","inputSchema":' +
      '{"type":"object"}}],"__proto__":{"a":1}}'),
    JSON.parse('{"tools":[{"name":"t","inputSchema":' +
      '{"type":"object"}}],"__proto__":{"a":1}}'));
  assert.deepEqual(protoSame.breaking, []);
  const collision = contract.diffContracts(
    { tools: [TOOL], 'result.prompts': [1] },
    { tools: [TOOL], result: { prompts: [1] } });
  assert.equal(collision.breaking.length, 2,
    JSON.stringify(collision.breaking));
  assert.ok(collision.breaking.some((change) =>
    change.path === 'surface:"result.prompts"'));
  assert.ok(collision.breaking.some((change) =>
    change.path === 'surface:result.prompts'));
  // Identical nested surface control stays clean.
  const identical = contract.diffContracts(
    { tools: [TOOL], result: { prompts: [1] } },
    { tools: [TOOL], result: { prompts: [1] } });
  assert.deepEqual(identical.breaking, []);
});

test('contract Ponytail M2 output guarantee via declaration', () => {
  const out = (schema) => ({ tools: [{ name: 't',
    outputSchema: schema }] });
  const dropped = contract.diffContracts(
    out({ type: 'object', required: ['x'], properties: {} }),
    out({ type: 'object',
      properties: { x: { type: 'string' } } }));
  assert.ok(dropped.breaking.some((change) =>
    change.kind === 'output-guarantee-weakened'),
    JSON.stringify(dropped.breaking));
  const kept = contract.diffContracts(
    out({ type: 'object', required: ['x'], properties: {} }),
    out({ type: 'object', required: ['x'],
      properties: { x: { type: 'string' } } }));
  assert.deepEqual(kept.breaking, []);
});

test('contract Ponytail M3 governing-schema interaction', () => {
  const inp = (schema) => ({ tools: [{ name: 't',
    inputSchema: schema }] });
  const out = (schema) => ({ tools: [{ name: 't',
    outputSchema: schema }] });
  // Narrowing via declaration breaks (additional + pattern).
  for (const [oldS, newS] of [
    [{ additionalProperties: { type: 'string' }, properties: {} },
      { additionalProperties: { type: 'string' },
        properties: { x: { type: 'integer' } } }],
    [{ patternProperties: { '^x': { type: 'string' } },
        properties: {} },
      { patternProperties: { '^x': { type: 'string' } },
        properties: { x1: { type: 'integer' } } }],
  ]) {
    const report = contract.diffContracts(inp(oldS), inp(newS));
    assert.ok(report.breaking.some((change) =>
      change.kind === 'declared-property-narrows-governed'),
      JSON.stringify(report.breaking));
  }
  // Declaring compatibly with the governing schema is clean.
  const declaredSame = contract.diffContracts(
    inp({ additionalProperties: { type: 'string' },
      properties: {} }),
    inp({ additionalProperties: { type: 'string' },
      properties: { x: { type: 'string' } } }));
  assert.deepEqual(declaredSame.breaking, []);
  // Removal still governed compatibly is not false-breaking.
  const removedGoverned = contract.diffContracts(
    inp({ additionalProperties: { type: 'string' },
      properties: { x: { type: 'string' } } }),
    inp({ additionalProperties: { type: 'string' },
      properties: {} }));
  assert.deepEqual(removedGoverned.breaking, []);
  assert.ok(removedGoverned.compatible.some((change) =>
    change.kind === 'field-removed-governed'));
  // Removal into a disjoint governing schema, or a closed one,
  // still breaks; removal with no governing schema breaks too.
  for (const [oldS, newS] of [
    [{ additionalProperties: { type: 'string' },
        properties: { x: { type: 'integer' } } },
      { additionalProperties: { type: 'string' },
        properties: {} }],
    [{ additionalProperties: false,
        properties: { x: { type: 'string' } } },
      { additionalProperties: false, properties: {} }],
    [{ properties: { x: { type: 'string' } } },
      { properties: {} }],
  ]) {
    const report = contract.diffContracts(inp(oldS), inp(newS));
    assert.ok(report.breaking.some((change) =>
      change.kind === 'field-removed'),
      JSON.stringify(report.breaking));
  }
  // Output widening via declaration against the governing
  // schema breaks as well.
  const outputWidened = contract.diffContracts(
    out({ additionalProperties: { type: 'integer' },
      properties: {} }),
    out({ additionalProperties: { type: 'integer' },
      properties: { x: { type: 'number' } } }));
  assert.equal(outputWidened.summary.breaking, 1);
});

test('contract Ponytail M4 integer redundant beside number', () => {
  // r28: tool schemas must be object-typed; the numeric type
  // sets ride as a property schema.
  const inp = (schema) => ({ tools: [{ name: 't',
    inputSchema: { type: 'object', properties: { x: schema } } }] });
  const out = (schema) => ({ tools: [{ name: 't',
    inputSchema: { type: 'object', properties: {} },
    outputSchema: { type: 'object',
      properties: { x: schema } } }] });
  for (const [oldS, newS] of [
    [{ type: ['number', 'integer'] }, { type: ['number'] }],
    [{ type: ['number'] }, { type: ['number', 'integer'] }],
  ]) {
    assert.deepEqual(
      contract.diffContracts(inp(oldS), inp(newS)).breaking, []);
    assert.deepEqual(
      contract.diffContracts(out(oldS), out(newS)).breaking, []);
    assert.deepEqual(
      contract.diffContracts(inp(oldS), inp(newS)).compatible, []);
  }
  // Real narrowing/widening controls still judged.
  assert.equal(contract.diffContracts(
    inp({ type: 'number' }), inp({ type: 'integer' }))
    .summary.breaking, 1);
  assert.equal(contract.diffContracts(
    out({ type: 'integer' }), out({ type: 'number' }))
    .summary.breaking, 1);
});

test('boundaries S6 #imports array fallback missing first is gap', () => {
  const root = tmp();
  write(root, 'package.json', JSON.stringify({ imports: {
    '#db': ['./src/infrastructure/missing.js',
      './src/domain/db.js'],
  } }));
  write(root, 'src/domain/a.js', "import { db } from '#db';\n");
  write(root, 'src/domain/db.js', 'export const db = 1;\n');
  const report = boundaries.checkBoundaries(root, boundaryConfig);
  assert.equal(report.exitCode, 10, JSON.stringify(report));
  assert.ok(report.gaps.some((gap) =>
    /array fallback/.test(gap.reason)),
    JSON.stringify(report.gaps));
  // First target present: the edge is judged normally.
  const present = tmp();
  write(present, 'package.json', JSON.stringify({ imports: {
    '#db': ['./src/infrastructure/db.js', './src/domain/db.js'],
  } }));
  write(present, 'src/domain/a.js', "import { db } from '#db';\n");
  write(present, 'src/domain/db.js', 'export const db = 1;\n');
  write(present, 'src/infrastructure/db.js',
    'export const db = 1;\n');
  const presentReport =
    boundaries.checkBoundaries(present, boundaryConfig);
  assert.equal(presentReport.exitCode, 1);
  assert.deepEqual(presentReport.gaps, []);
  // Condition-object control still resolves.
  const conditional = tmp();
  write(conditional, 'package.json', JSON.stringify({ imports: {
    '#db': { node: './src/infrastructure/db.js',
      default: './src/domain/db.js' },
  } }));
  write(conditional, 'src/domain/a.js',
    "import { db } from '#db';\n");
  write(conditional, 'src/domain/db.js', 'export const db = 1;\n');
  write(conditional, 'src/infrastructure/db.js',
    'export const db = 1;\n');
  const conditionalReport =
    boundaries.checkBoundaries(conditional, boundaryConfig);
  assert.equal(conditionalReport.exitCode, 1);
  assert.deepEqual(conditionalReport.gaps, []);
});
