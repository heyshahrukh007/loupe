const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { inventoryEntryPoints, scanFile } = require('../scripts/entry-points');
const { validateFindings } = require('../scripts/findings');
const { toSarif } = require('../scripts/findings-to-sarif');

const tempDirs = [];
function tempRepo(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-entry-points-'));
  tempDirs.push(root);
  for (const [relative, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, relative)), { recursive: true });
    fs.writeFileSync(path.join(root, relative), body);
  }
  return root;
}
after(() => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
});
function byLabel(report) {
  return Object.fromEntries(report.entryPoints.map((e) => [e.label, e]));
}
function runCli(argv) {
  return spawnSync(process.execPath,
    [path.join(__dirname, '..', 'scripts', 'entry-points.js'), ...argv],
    { encoding: 'utf8' });
}

describe('entry-point inventory: HTTP routes', () => {
  it('classifies Express routes by visible auth signal', () => {
    const root = tempRepo({
      'src/routes.js': [
        "const router = require('express').Router();",
        "router.post('/transfer', requireAuth, transferHandler);",
        "router.delete('/admin/users/:id', requireAdmin, deleteUser);",
        "router.put('/profile', requireAuth, async (req, res) => {",
        '  if (!isOwner(req.user, profile)) return res.sendStatus(403);',
        '});',
        "router.post('/internal/reconcile', internalOnly, reconcile);",
        "router.post('/login', loginHandler);",
        "router.post('/signup', publicRoute, signupHandler);",
        "router.get('/health', (req, res) => res.send('ok'));",
        "router.get('/about', (req, res) => res.send('hi'));",
        '',
      ].join('\n'),
    });
    const report = inventoryEntryPoints(root);
    const entries = byLabel(report);
    assert.equal(entries['POST /transfer'].classification, 'authenticated');
    assert.equal(entries['POST /transfer'].stateChanging, true);
    assert.equal(entries['DELETE /admin/users/:id'].classification, 'admin');
    assert.equal(entries['PUT /profile'].classification, 'owner-scoped');
    assert.equal(entries['POST /internal/reconcile'].classification, 'internal');
    assert.equal(entries['POST /login'].classification, 'unauthenticated');
    assert.equal(entries['POST /signup'].classification, 'unauthenticated');
    assert.equal(entries['GET /health'], undefined, 'plain reads are out of scope');
    assert.equal(entries['GET /about'], undefined);
    assert.equal(report.exitCode, 0);
    assert.equal(report.summary.reviewRequired, 0);
  });

  it('ambiguous auth is review-required and gates with exit 1', () => {
    const root = tempRepo({
      'src/routes.js': "router.post('/mystery', mysteryHandler);\n",
    });
    const report = inventoryEntryPoints(root);
    assert.equal(report.entryPoints[0].classification, 'review-required');
    assert.match(report.entryPoints[0].reason, /never assume safe/);
    assert.equal(report.exitCode, 1);
  });

  it('conflicting public marker and auth gate is review-required', () => {
    const entries = scanFile('src/routes.js',
      "router.post('/both', publicRoute, requireAuth, handler);\n");
    assert.equal(entries[0].classification, 'review-required');
    assert.match(entries[0].reason, /conflicting/);
  });

  it('a file-level gate covers routes registered after it, not before', () => {
    const root = tempRepo({
      'src/app.js': [
        "app.post('/before', handler);",
        'app.use(requireAuth);',
        "app.post('/after', handler);",
        '',
      ].join('\n'),
    });
    const entries = byLabel(inventoryEntryPoints(root));
    assert.equal(entries['POST /before'].classification, 'review-required');
    assert.equal(entries['POST /after'].classification, 'authenticated');
    assert.match(entries['POST /after'].evidence.join(' '), /file-level gate/);
  });

  it('one handler gate does not bleed into the next route', () => {
    const root = tempRepo({
      'src/routes.js': [
        "router.post('/guarded', requireAdmin, handler);",
        "router.post('/next', handler);",
        '',
      ].join('\n'),
    });
    const entries = byLabel(inventoryEntryPoints(root));
    assert.equal(entries['POST /guarded'].classification, 'admin');
    assert.equal(entries['POST /next'].classification, 'review-required');
  });

  it('inventories sensitive reads, skips plain reads', () => {
    const root = tempRepo({
      'src/routes.js': [
        "router.get('/account/balance', requireAuth, balanceHandler);",
        "router.get('/ledger/export', requireAuth, exportHandler);",
        "router.get('/admin/reports', requireAdmin, reportHandler);",
        "router.get('/products', listProducts);",
        '',
      ].join('\n'),
    });
    const entries = byLabel(inventoryEntryPoints(root));
    assert.equal(entries['GET /account/balance'].sensitiveRead, true);
    assert.equal(entries['GET /account/balance'].stateChanging, false);
    assert.equal(entries['GET /ledger/export'].classification, 'authenticated');
    assert.equal(entries['GET /admin/reports'].classification, 'admin');
    assert.equal(entries['GET /products'], undefined);
  });

  it('handles route chains, Nest decorators, and Next.js handlers', () => {
    const root = tempRepo({
      'src/chain.js': "router.route('/items/:id').delete(requireAuth, deleteItem);\n",
      'src/items.controller.ts': [
        '@Controller()',
        'export class ItemsController {',
        '  @UseGuards(AuthGuard)',
        "  @Post('items')",
        '  create() {}',
        '}',
        '',
      ].join('\n'),
      'app/api/transfer/route.ts': [
        'export async function POST(req) {',
        '  const session = await requireAuth(req);',
        '}',
        '',
      ].join('\n'),
    });
    const entries = byLabel(inventoryEntryPoints(root));
    assert.equal(entries['DELETE /items/:id'].classification, 'authenticated');
    assert.equal(entries['POST /items'].classification, 'authenticated');
    assert.equal(entries['POST app/api/transfer/route.ts'].classification, 'authenticated');
  });

  it('recognises custom router identifiers and path-scoped gates', () => {
    const root = tempRepo({
      'src/routes.js': [
        "app.use('/admin', requireAdmin);",
        "userRouter.post('/settings', requireAuth, handler);",
        "app.post('/admin/purge', handler);",
        "app.post('/public-ish', handler);",
        "router.post('/optional', async (req, res) => { const s = await auth(); });",
        '',
      ].join('\n'),
    });
    const entries = byLabel(inventoryEntryPoints(root));
    assert.equal(entries['POST /settings'].classification, 'authenticated');
    assert.equal(entries['POST /admin/purge'].classification, 'admin');
    assert.equal(entries['POST /public-ish'].classification, 'review-required',
      'path-scoped admin gate must not cover unrelated routes');
    assert.equal(entries['POST /optional'].classification, 'review-required',
      'bare auth() may be optional-auth; not a gate signal');
  });

  it('duplicate registrations get distinct stable ids', () => {
    const root = tempRepo({
      'src/routes.js': [
        "if (flag) router.post('/dup', requireAuth, handlerA);",
        "else router.post('/dup', requireAuth, handlerB);",
        '',
      ].join('\n'),
    });
    const ids = inventoryEntryPoints(root).entryPoints.map((e) => e.id);
    assert.equal(new Set(ids).size, 2);
    assert.match(ids[1], /-2$/);
  });

  it('handles formatter-style multi-line registrations', () => {
    const root = tempRepo({
      'src/routes.js': [
        'router.post(',
        "  '/multiline',",
        '  requireAuth,',
        '  handler,',
        ');',
        '',
      ].join('\n'),
      'src/mcp-server.js': [
        'server.tool(',
        "  'entry_create',",
        '  {},',
        "  async () => { requireScope('ledger:write'); },",
        ');',
        "server.tool('settings_get', {}, async () => ({}));",
        '',
      ].join('\n'),
    });
    const entries = byLabel(inventoryEntryPoints(root));
    assert.equal(entries['POST /multiline'].classification, 'authenticated');
    assert.equal(entries.entry_create.classification, 'authenticated');
    assert.equal(entries.settings_get.stateChanging, false,
      'settings_get is a sensitive read, not a write');
    assert.equal(entries.settings_get.sensitiveRead, true);
  });

  it('ignores commented-out routes and test files', () => {
    const root = tempRepo({
      'src/routes.js': [
        "// router.post('/commented', handler);",
        "router.post('/real', requireAuth, handler);",
        '',
      ].join('\n'),
      'src/routes.test.js': "router.post('/fixture', handler);\n",
    });
    const report = inventoryEntryPoints(root);
    assert.deepEqual(report.entryPoints.map((e) => e.label), ['POST /real']);
  });
});

describe('entry-point inventory: webhooks, MCP tools, jobs', () => {
  it('signed webhook is internal; unsigned webhook is review-required', () => {
    const root = tempRepo({
      'src/webhooks.js': [
        "router.post('/webhooks/payments', async (req, res) => {",
        '  const event = stripe.webhooks.constructEvent(req.body, sig, secret);',
        '});',
        "router.post('/webhooks/unsigned', async (req, res) => { apply(req.body); });",
        '',
      ].join('\n'),
    });
    const entries = byLabel(inventoryEntryPoints(root));
    assert.equal(entries['POST /webhooks/payments'].kind, 'webhook');
    assert.equal(entries['POST /webhooks/payments'].classification, 'internal');
    assert.equal(entries['POST /webhooks/unsigned'].kind, 'webhook');
    assert.equal(entries['POST /webhooks/unsigned'].classification, 'review-required');
  });

  it('inventories MCP write tools and sensitive reads, skips plain reads', () => {
    const root = tempRepo({
      'src/mcp-server.js': [
        "server.tool('ledger_create_entry', {}, async () => { requireScope('ledger:write'); });",
        "server.tool('ledger_delete_entry', {}, async () => { purge(); });",
        "server.tool('ledger_get_balance', {}, async () => { return balance(); });",
        "server.tool('ping', { annotations: { readOnlyHint: true } }, async () => 'pong');",
        '',
      ].join('\n'),
    });
    const entries = byLabel(inventoryEntryPoints(root));
    assert.equal(entries.ledger_create_entry.kind, 'mcp-tool');
    assert.equal(entries.ledger_create_entry.classification, 'authenticated');
    assert.equal(entries.ledger_create_entry.stateChanging, true);
    assert.equal(entries.ledger_delete_entry.classification, 'review-required');
    assert.equal(entries.ledger_get_balance.sensitiveRead, true);
    assert.equal(entries.ledger_get_balance.classification, 'review-required');
    assert.equal(entries.ping, undefined);
  });

  it('inventories MCP manifest objects only in MCP-looking files', () => {
    const root = tempRepo({
      'src/mcp/tools.js': [
        'export const tools = [{',
        "  name: 'account_export',",
        '  description: "Export the account",',
        '  inputSchema: { type: "object" },',
        '}];',
        '',
      ].join('\n'),
      'src/config.js': [
        'export const widgets = [{',
        "  name: 'account_export',",
        '  inputSchema: { type: "object" },',
        '}];',
        '',
      ].join('\n'),
    });
    const report = inventoryEntryPoints(root);
    assert.equal(report.entryPoints.length, 1);
    assert.equal(report.entryPoints[0].file, 'src/mcp/tools.js');
  });

  it('inventories cron, queue workers, and job intervals as internal', () => {
    const root = tempRepo({
      'src/jobs.js': [
        "cron.schedule('0 3 * * *', runNightlyReconcile);",
        "new Worker('email-queue', processEmail);",
        'setInterval(pollInbox, 60000);',
        '',
      ].join('\n'),
      'src/ui.js': 'setInterval(tickClock, 1000);\n',
    });
    const report = inventoryEntryPoints(root);
    const jobs = report.entryPoints.filter((e) => e.kind === 'job');
    assert.equal(jobs.length, 3);
    assert.ok(jobs.every((e) => e.classification === 'internal' && e.stateChanging));
  });
});

describe('entry-point inventory: honesty and CLI contract', () => {
  it('zero files inspected is incomplete (10), never clean', () => {
    const root = tempRepo({ 'README.md': '# nothing\n' });
    const report = inventoryEntryPoints(root);
    assert.equal(report.filesInspected, 0);
    assert.equal(report.exitCode, 10);
    assert.match(report.gaps[0].reason, /zero source files/);
  });

  it('files inspected but no entry points detected is incomplete (10)', () => {
    const root = tempRepo({ 'src/util.js': 'export const add = (a, b) => a + b;\n' });
    const report = inventoryEntryPoints(root);
    assert.equal(report.filesInspected, 1);
    assert.equal(report.exitCode, 10);
    assert.match(report.gaps[0].reason, /no entry points detected/);
  });

  it('oversized files and symlinked directories are named gaps', () => {
    const root = tempRepo({
      'src/routes.js': "router.post('/x', requireAuth, handler);\n",
      'src/huge.js': 'x'.repeat(1024 * 1024 + 1),
    });
    fs.mkdirSync(path.join(root, 'elsewhere'));
    fs.symlinkSync(path.join(root, 'elsewhere'), path.join(root, 'linked'));
    const report = inventoryEntryPoints(root);
    assert.equal(report.exitCode, 10);
    assert.ok(report.gaps.some((g) => g.scope === 'src/huge.js'));
    assert.ok(report.gaps.some((g) => g.scope === 'linked'));
  });

  it('CLI: JSON on stdout, --out writes the file, bad usage is 64', () => {
    const root = tempRepo({
      'src/routes.js': "router.post('/x', requireAuth, handler);\n",
    });
    const ok = runCli(['--root', root]);
    assert.equal(ok.status, 0);
    const parsed = JSON.parse(ok.stdout);
    assert.equal(parsed.heuristic, true);
    assert.ok(parsed.limits.length >= 3);
    assert.equal(parsed.summary.total, 1);

    const out = path.join(root, '.loupe', 'entry-points.json');
    const written = runCli(['--root', root, '--out', out]);
    assert.equal(written.status, 0);
    assert.equal(JSON.parse(fs.readFileSync(out, 'utf8')).summary.total, 1);

    assert.equal(runCli(['--bogus']).status, 64);
    assert.equal(runCli(['--root', path.join(root, 'missing')]).status, 64);
    assert.equal(runCli(['--self-test']).status, 0);
  });

  it('entry ids are stable across runs', () => {
    const root = tempRepo({
      'src/routes.js': "router.post('/x', requireAuth, handler);\n",
    });
    const first = inventoryEntryPoints(root).entryPoints[0].id;
    const second = inventoryEntryPoints(root).entryPoints[0].id;
    assert.equal(first, second);
    assert.match(first, /^ep-[0-9a-f]{12}$/);
  });
});

describe('findings entryPoint field', () => {
  const finding = {
    id: 'F-1', severity: 'HIGH', confidence: 'CONFIRMED', verdict: 'confirmed',
    category: 'authz', title: 'Transfer without ownership check',
    file: 'src/routes.js', lineStart: 3, entryPoint: 'POST /transfer',
    attackPath: 'POST /transfer with another user id',
    impact: 'Funds moved from another account', fix: 'Check ownership server-side',
    poc: { artifact: '.loupe/poc/f-1.js', bounded: true,
      usesLiveCredentials: false, usesRealData: false,
      marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
    trace: { source: 'GET /invoices/:id id parameter',
      sink: 'invoice query without owner scope',
      precondition: 'attacker holds any valid account' },
  };

  it('validates and rides into SARIF properties', () => {
    assert.deepEqual(validateFindings({ version: 1, findings: [finding] }), []);
    const sarif = toSarif({ version: 1, findings: [finding] });
    const result = sarif.runs[0].results[0];
    assert.equal(result.properties.entryPoint, 'POST /transfer');
  });

  it('rejects empty, oversized, and control-character entryPoint values', () => {
    for (const entryPoint of ['', '   ', 'x'.repeat(501), 'POST /\u202e/transfer', 42]) {
      const errors = validateFindings({
        version: 1, findings: [{ ...finding, entryPoint }],
      });
      assert.ok(errors.some((e) => e.includes('entryPoint')), String(entryPoint));
    }
  });
});
