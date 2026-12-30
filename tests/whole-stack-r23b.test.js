'use strict';
// Round 23 Part B regression pins: gate-after-handler (M1),
// ignored predicate (M2), discarded webhook verify (M3), MCP
// write verbs (M4), package.json #imports (M5), sensitive
// reads (S1), Astro/Svelte/Vue server surface (S2), Svelte/
// Astro boundary imports (S3), backslash specifiers (S4).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const entryPoints = require('../scripts/entry-points');
const boundaries = require('../scripts/boundaries');

const tempDirs = [];
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r23b-'));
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

test('M1 gate after terminating handler does not authenticate', () => {
  const review = [
    "app.post('/transfer', handler, requireAdmin);",
    "app.use('/x', handler, requireAuth);",
    "app.post('/x', transferFunds, requireAdmin);",
    "app.post('/x', [handler, requireAdmin]);",
    "router.route('/x').post(handler, requireAdmin);",
    "app.post('/x', async (req, res) => { doPay(); }, requireAdmin);",
    "app.post('/x', handler, { preHandler: requireAdmin });",
    // File-level gate registered after a mount handler.
    "app.use(handler, requireAuth);\napp.post('/x', handler);",
    "app.use('/admin', handler, requireAdmin);\n" +
      "app.post('/admin/purge', handler);",
  ];
  for (const src of review) {
    const entries = entryPoints.scanFile('src/a.js', src);
    assert.ok(entries.length >= 1, src);
    assert.equal(entries[entries.length - 1].classification,
      'review-required', src);
  }
  // Gate before handler still counts, including after known
  // middleware and next-calling inline middleware.
  assert.equal(onlyClass(
    "app.post('/transfer', requireAdmin, handler);"), 'admin');
  assert.equal(onlyClass(
    "app.use('/x', requireAuth, handler);"), 'authenticated');
  assert.equal(onlyClass(
    "app.post('/x', cors(), validateBody, requireAuth, handler);"),
    'authenticated');
  assert.equal(onlyClass(
    "app.post('/x', async (req, res, next) => { next(); }, " +
    'requireAuth, handler);'), 'authenticated');
  assert.equal(onlyClass(
    "app.post('/x', { preHandler: requireAuth }, handler);"),
    'authenticated');
  assert.equal(onlyClass(
    "app.use(requireAuth);\napp.post('/x', handler);"),
    'authenticated');
});

test('M2 predicate whose branch does not block is ignored', () => {
  const review = [
    "app.post('/pay', async (req, res) => { " +
      "if (!isAdmin(req)) { console.log('no'); } doPay(); });",
    "app.post('/pay', async (req, res) => { " +
      'if (!isAdmin(req)) {} doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      "if (!isOwner(req)) console.log('no'); doPay(); });",
    "app.post('/pay', async (req, res) => { " +
      'if (!isAuthenticated(req)) { log(req); } doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'if (ownerId !== req.user.id) { console.log(1); } doPay(); });',
    // A return inside a nested branch may never run.
    "app.post('/pay', async (req, res) => { " +
      'if (!isAdmin(req)) { if (req.x) return; } doPay(); });',
    // Bare discarded predicate statement.
    "app.post('/pay', async (req, res) => { isAdmin(req); doPay(); });",
  ];
  for (const src of review) {
    assert.equal(onlyClass(src), 'review-required', src);
  }
  const admin = [
    "app.post('/pay', async (req, res) => { " +
      'if (!isAdmin(req)) return res.sendStatus(403); doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'if (!isAdmin(req)) { throw new Error("no"); } doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'if (!isAdmin(req)) { res.status(403).end(); return; } ' +
      'doPay(); });',
    "app.post('/pay', async (req, res, next) => { " +
      'if (!isAdmin(req)) return next(new Error("no")); doPay(); });',
    "app.post('/pay', async (req, res) => { " +
      'if (isAdmin(req)) { doPay(); } else { ' +
      'return res.sendStatus(403); } });',
  ];
  for (const src of admin) {
    assert.equal(onlyClass(src), 'admin', src);
  }
  assert.equal(onlyClass(
    "app.post('/pay', async (req, res) => { " +
    'if (ownerId !== req.user.id) return res.sendStatus(403); ' +
    'doPay(); });'), 'owner-scoped');
  // Python shape: log-only branch vs blocking return.
  const py = (body) => "@app.post('/x')\ndef x():\n" + body;
  assert.equal(onlyClass(py(
    '    if not isAdmin(user):\n        print("no")\n' +
    '    transfer()\n'), 'src/a.py'), 'review-required');
  assert.equal(onlyClass(py(
    '    if not isAdmin(user):\n        return {"error": 403}\n' +
    '    transfer()\n'), 'src/a.py'), 'admin');
});

test('M3 discarded webhook verification does not authenticate', () => {
  const review = [
    "app.post('/webhooks/x', async (req, res) => { " +
      'verifySignature(req); doCredit(); });',
    "app.post('/webhooks/x', async (req, res) => { " +
      'await verifySignature(req); doCredit(); });',
    "app.post('/webhooks/x', async (req, res) => { " +
      'validateSignature(req); doCredit(); });',
    "app.post('/webhooks/x', async (req, res) => { " +
      'crypto.timingSafeEqual(a, b); doCredit(); });',
  ];
  for (const src of review) {
    assert.equal(onlyClass(src), 'review-required', src);
  }
  const internal = [
    "app.post('/webhooks/x', async (req, res) => { " +
      'if (!verifySignature(req)) return res.sendStatus(401); ' +
      'doCredit(); });',
    "app.post('/webhooks/x', async (req, res) => { " +
      'const ok = verifySignature(req); ' +
      'if (!ok) return res.sendStatus(401); doCredit(); });',
    "app.post('/webhooks/x', async (req, res) => { " +
      'await verifyOrThrow(req); doCredit(); });',
    "app.post('/webhooks/x', async (req, res) => { " +
      'verifySignatureOrThrow(req); doCredit(); });',
    "app.post('/webhooks/x', async (req, res) => { " +
      'const event = stripe.webhooks.constructEvent(' +
      'req.body, sig, secret); doCredit(event); });',
  ];
  for (const src of internal) {
    assert.equal(onlyClass(src), 'internal', src);
  }
});

test('M4 MCP execution/lifecycle write verbs are inventoried', () => {
  const verbs = ['execute', 'run', 'deploy', 'eval', 'publish',
    'import', 'sync', 'migrate', 'archive', 'restore', 'void',
    'mint'];
  const src = verbs.map((verb) =>
    "server.tool('" + verb + "_thing', {}, async () => {});")
    .join('\n') + '\n' +
    "server.tool('execute_shell_command', {}, async () => {});\n" +
    "server.tool('run_sql_query', {}, async () => {});\n" +
    "server.tool('deploy_production', {}, async () => {});\n";
  const entries = entryPoints.scanFile('src/mcp-server.js', src);
  assert.equal(entries.length, verbs.length + 3,
    JSON.stringify(entries.map((entry) => entry.name)));
  for (const entry of entries) {
    assert.equal(entry.stateChanging, true, entry.name);
    assert.equal(entry.classification, 'review-required', entry.name);
  }
  // A gated write tool still classifies by its gate.
  assert.equal(onlyClass(
    "server.tool('execute_shell_command', {}, async () => { " +
    "requireScope('shell:execute'); });", 'src/mcp-server.js'),
    'authenticated');
  // Read tools are not false-positived by the new verbs.
  assert.deepEqual(entryPoints.scanFile('src/mcp-server.js', [
    "server.tool('get_record', {}, async () => {});",
    "server.tool('list_records', {}, async () => {});",
    "server.tool('read_record', {}, async () => {});",
    "server.tool('search_records', {}, async () => {});",
    "server.tool('runbook_get', {}, async () => {});",
    "server.tool('address_lookup', {}, async () => {});",
  ].join('\n')), []);
});

test('S1 users/customers/orders/employees/session reads sensitive', () => {
  for (const route of ['/users', '/customers', '/orders',
    '/employees', '/session', '/sessions', '/api/users/:id']) {
    const entries = entryPoints.scanFile('src/a.js',
      "app.get('" + route + "', handler);");
    assert.equal(entries.length, 1, route);
    assert.equal(entries[0].sensitiveRead, true, route);
    assert.equal(entries[0].classification, 'review-required', route);
  }
  assert.equal(onlyClass("app.get('/users', requireAuth, handler);"),
    'authenticated');
  assert.deepEqual(entryPoints.scanFile('src/a.js',
    "app.get('/products', listProducts);"), []);
  const tool = entryPoints.scanFile('src/mcp-server.js',
    "server.tool('list_users', {}, async () => {});");
  assert.equal(tool.length, 1);
  assert.equal(tool[0].sensitiveRead, true);
});

test('S2 Astro/SvelteKit/Next server endpoints are inventoried', () => {
  assert.equal(onlyClass(
    '---\nexport async function POST() { transfer(); }\n---\n' +
    "<html><body>app.post('/fake', handler)</body></html>",
    'src/pages/api/transfer.astro'), 'review-required');
  assert.equal(onlyClass(
    '---\nexport const POST = async () => { ' +
    'requireAuth(); transfer(); };\n---\n<html/>',
    'src/pages/api/transfer.astro'), 'authenticated');
  assert.equal(onlyClass(
    'export const POST: APIRoute = async () => { transfer(); };',
    'src/pages/api/transfer.ts'), 'review-required');
  assert.equal(onlyClass(
    'export async function POST() { transfer(); }',
    'src/routes/api/+server.ts'), 'review-required');
  assert.equal(onlyClass(
    'export const actions = { default: async () => { ' +
    'transfer(); } };',
    'src/routes/+page.server.ts'), 'review-required');
  assert.equal(onlyClass(
    'export async function load() { ' +
    'return { users: await db.users.findMany() }; }',
    'src/routes/+page.server.ts'), 'review-required');
  assert.equal(onlyClass(
    'export default function handler(req, res) { transfer(); }',
    'pages/api/transfer.ts'), 'review-required');
  // Component templates do not register phantom routes, and
  // component files are inspected (counted, no silent gap).
  assert.deepEqual(entryPoints.scanFile('src/routes/+page.svelte',
    "<script>export let data;</script>" +
    "<h1>app.post('/fake', handler)</h1>"), []);
  assert.deepEqual(entryPoints.scanFile('src/Comp.vue',
    "<template><div>app.post('/fake', h)</div></template>" +
    '<script setup>const x = 1;</script>'), []);
  const root = tmp();
  write(root, 'src/pages/api/transfer.astro',
    '---\nexport async function POST() { transfer(); }\n---\n<html/>');
  write(root, 'src/Comp.svelte',
    '<script>export let data;</script><h1>hi</h1>');
  write(root, 'src/Comp.vue',
    '<template><div>hi</div></template><script>const x = 1;</script>');
  write(root, 'src/a.js', "app.post('/x', requireAuth, handler);\n");
  const report = entryPoints.inventoryEntryPoints(root);
  assert.equal(report.filesInspected, 4);
  assert.deepEqual(report.gaps, []);
  assert.equal(report.exitCode, 1);
  assert.ok(report.entryPoints.some((entry) =>
    entry.file === 'src/pages/api/transfer.astro' &&
    entry.method === 'POST'));
});

const boundaryConfig = { config: { version: 1, rules: [
  { id: 'domain-no-infra', from: 'src/domain/**',
    to: 'src/infrastructure/**' }] } };

test('M5 package.json #imports resolve (exact, pattern, conditions)', () => {
  const root = tmp();
  write(root, 'package.json', JSON.stringify({ imports: {
    '#infra/*': './src/infrastructure/*',
    '#db': './src/infrastructure/db.js',
    '#cfg': { node: './src/infrastructure/db.js',
      default: './src/infrastructure/db.js' },
  } }));
  write(root, 'src/domain/a.js',
    "import { db } from '#infra/db.js';\n");
  write(root, 'src/domain/b.js',
    "import { db } from '#db?query=1';\n");
  write(root, 'src/domain/c.js',
    "import { db } from '#cfg';\n");
  write(root, 'src/domain/d.js',
    "import { x } from '../infrastructure/db.js#hash';\n");
  write(root, 'src/infrastructure/db.js', 'export const db = 1;\n');
  const report = boundaries.checkBoundaries(root, boundaryConfig);
  assert.equal(report.exitCode, 1, JSON.stringify(report.gaps));
  assert.equal(report.edges, 4);
  assert.deepEqual(report.gaps, []);
  // No imports map / unknown key: named gap, never external.
  const bare = tmp();
  write(bare, 'src/domain/a.js',
    "import { db } from '#infra/db.js';\n");
  write(bare, 'src/infrastructure/db.js', 'export const db = 1;\n');
  const bareReport = boundaries.checkBoundaries(bare, boundaryConfig);
  assert.equal(bareReport.exitCode, 10);
  assert.ok(bareReport.gaps.some((gap) =>
    /imports map/.test(gap.reason)), JSON.stringify(bareReport.gaps));
  assert.deepEqual(bareReport.externalDependencies, []);
  const unknown = tmp();
  write(unknown, 'package.json', JSON.stringify({ imports: {
    '#other': './src/other.js' } }));
  write(unknown, 'src/domain/a.js',
    "import { db } from '#infra/db.js';\n");
  write(unknown, 'src/other.js', 'export const x = 1;\n');
  const unknownReport =
    boundaries.checkBoundaries(unknown, boundaryConfig);
  assert.equal(unknownReport.exitCode, 10);
  assert.ok(unknownReport.gaps.some((gap) =>
    /not in package\.json imports map/.test(gap.reason)));
  // Normal specifiers with query/hash and externals still work.
  const normal = tmp();
  write(normal, 'src/domain/a.js',
    "import fs from 'node:fs';\n" +
    "import { x } from './b.js?query=1';\n");
  write(normal, 'src/domain/b.js', 'export const x = 1;\n');
  const normalReport =
    boundaries.checkBoundaries(normal, boundaryConfig);
  assert.equal(normalReport.exitCode, 0,
    JSON.stringify(normalReport.gaps));
  assert.deepEqual(normalReport.externalDependencies, ['node:fs']);
});

test('S3 Svelte script and Astro frontmatter imports are edges', () => {
  const root = tmp();
  write(root, 'src/domain/Comp.svelte', [
    '<script>',
    "import { x } from '../infrastructure/db.js';",
    '</script>',
    '<h1>hi</h1>',
    '',
  ].join('\n'));
  write(root, 'src/domain/Page.astro', [
    '---',
    "import { x } from '../infrastructure/db.js';",
    '---',
    '<html><body>hi</body></html>',
    '',
  ].join('\n'));
  write(root, 'src/domain/Client.astro', [
    '<html><body><script>',
    "import { x } from '../infrastructure/db.js';",
    '</script></body></html>',
    '',
  ].join('\n'));
  // Import-shaped template text is not an edge.
  write(root, 'src/domain/Plain.svelte',
    '<script>export let data;</script>' +
    "<p>import y from '../infrastructure/db.js'</p>");
  write(root, 'src/infrastructure/db.js', 'export const x = 1;\n');
  const report = boundaries.checkBoundaries(root, boundaryConfig);
  assert.equal(report.exitCode, 1, JSON.stringify(report.gaps));
  assert.equal(report.filesInspected, 5);
  assert.equal(report.edges, 3);
  for (const file of ['src/domain/Comp.svelte',
    'src/domain/Page.astro', 'src/domain/Client.astro']) {
    assert.ok(report.findings.some((finding) =>
      finding.location && finding.location.file === file), file);
  }
  assert.deepEqual(report.gaps, []);
});

test('S4 backslash specifiers resolve normalized, never external', () => {
  const root = tmp();
  write(root, 'src/domain/a.js',
    "const db = require('..\\\\infrastructure\\\\db.js');\n");
  write(root, 'src/domain/b.js',
    "const cfg = require('..\\\\infrastructure\\\\config.json');\n");
  write(root, 'src/infrastructure/db.js', 'module.exports = 1;\n');
  write(root, 'src/infrastructure/config.json', '{}\n');
  const report = boundaries.checkBoundaries(root, boundaryConfig);
  assert.equal(report.exitCode, 1, JSON.stringify(report.gaps));
  assert.equal(report.edges, 2);
  assert.deepEqual(report.externalDependencies, []);
  assert.deepEqual(report.gaps, []);
  // Unresolvable backslash target is a named gap.
  const missing = tmp();
  write(missing, 'src/domain/a.js',
    "const db = require('..\\\\infrastructure\\\\nope.js');\n");
  write(missing, 'src/domain/b.js', 'export const x = 1;\n');
  const missingReport =
    boundaries.checkBoundaries(missing, boundaryConfig);
  assert.equal(missingReport.exitCode, 10);
  assert.ok(missingReport.gaps.some((gap) =>
    /unresolved specifier/.test(gap.reason)));
  assert.deepEqual(missingReport.externalDependencies, []);
});
