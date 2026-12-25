const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  evaluate,
  parseRequest,
  validateFinding,
  listFiles,
} = require('./lib/system-design-eval');

const fixtures = path.join(__dirname, 'fixtures', 'system-design');

function fixture(name) {
  return path.join(fixtures, name);
}

function subset(small, big) {
  return small.every((item) => big.includes(item));
}

describe('System Design behavioral evaluation', () => {
  it('identifies modular-monolith entry points, one deployable, and order ownership', () => {
    const result = evaluate(fixture('modular-monolith'), '/loupe-design existing standard');
    assert.ok(result.entryPoints.includes('src/index.js'));
    assert.deepEqual(result.deployables.filter((d) => d.kind === 'service').map((d) => d.name), ['shop']);
    assert.ok(result.modules.includes('orders') || result.inspectedFiles.includes('src/services/orders.js'));
    assert.ok(result.dataOwnership.some((row) => row.table === 'orders' && row.owner === 'src/db/orders.js'));
    assert.ok(result.dependencies.some((d) => d.from === 'src/index.js' && d.to === 'src/routes/orders.js' && d.classification === 'verified'));
    assert.equal(result.proposedModel, null);
    assert.ok(result.recommendations[0].includes('modular monolith'));
    assert.equal(result.deployables.some((d) => /kubernetes/i.test(d.name)), false);
  });

  it('maps independently deployed services and HTTP communication', () => {
    const result = evaluate(fixture('multi-service'), '/loupe-architecture');
    const services = result.deployables.filter((d) => d.kind === 'service').map((d) => d.name).sort();
    assert.deepEqual(services, ['api', 'billing', 'worker']);
    assert.ok(result.dependencies.some((d) => d.from === 'api/index.js' && d.to === 'billing' && d.kind === 'http' && d.classification === 'verified'));
    assert.ok(result.dataOwnership.some((row) => row.table === 'invoices' && row.owner === 'billing/index.js'));
    assert.ok(result.entryPoints.includes('api/index.js'));
    const billingFlow = evaluate(fixture('multi-service'), '/loupe-flow billing');
    assert.ok(billingFlow.flows[0].steps.includes('billing/index.js'));
    assert.equal(billingFlow.flows[0].classification, 'verified');
    const apiFlow = evaluate(fixture('multi-service'), '/loupe-flow api');
    assert.ok(apiFlow.inspectedFiles.includes('billing/index.js'));
    assert.ok(apiFlow.flows[0].steps.includes('billing/index.js'));
    assert.equal(apiFlow.flows[0].classification, 'verified');
  });

  it('traces request and background event flows', () => {
    const requestFlow = evaluate(fixture('narrow-api'), '/loupe-flow orders');
    assert.equal(requestFlow.request.depth, 'focused');
    assert.ok(requestFlow.flows[0].steps.includes('src/routes/orders.js'));
    assert.ok(requestFlow.flows[0].steps.includes('src/db/orders.js'));
    assert.equal(requestFlow.flows[0].classification, 'verified');

    const eventFlow = evaluate(fixture('event-driven'), { command: 'loupe-flow', mode: 'existing', depth: 'focused', target: 'fulfillment', report: 'standard' });
    assert.ok(eventFlow.dependencies.some((d) => d.kind === 'event' && d.to === 'src/workers/order-fulfillment.js'));
    assert.ok(eventFlow.dataOwnership.some((row) => row.table === 'shipments'));
    assert.ok(eventFlow.inspectedFiles.includes('src/api/orders.js'));
    assert.ok(eventFlow.flows[0].steps.includes('src/api/orders.js'));
    assert.equal(eventFlow.inspectedFiles.includes('src/workers/invoice-created.js'), false);
    assert.equal(eventFlow.flows[0].steps.includes('src/workers/invoice-created.js'), false);
    const produced = evaluate(fixture('event-driven'), '/loupe-design existing standard');
    assert.ok(produced.dependencies.some((d) => d.kind === 'event' && d.from === 'src/api/orders.js'));

    const ordersFlow = evaluate(fixture('event-driven'), '/loupe-flow orders');
    assert.ok(ordersFlow.inspectedFiles.includes('src/workers/order-fulfillment.js'));
    assert.ok(ordersFlow.flows[0].steps.includes('src/workers/order-fulfillment.js'));
    assert.equal(ordersFlow.inspectedFiles.includes('src/workers/invoice-created.js'), false);
    assert.equal(ordersFlow.flows[0].steps.includes('src/workers/invoice-created.js'), false);
    assert.equal(ordersFlow.flows[0].classification, 'verified');
    for (let i = 1; i <= 8; i++) {
      const noise = 'src/workers/noise-' + i + '.js';
      assert.equal(ordersFlow.inspectedFiles.includes(noise), false, noise);
      assert.equal(ordersFlow.reads.includes(noise), false, noise);
    }

    const billingOnly = evaluate(fixture('event-driven'), '/loupe-flow invoice');
    assert.ok(billingOnly.flows[0].steps.includes('src/workers/invoice-created.js'));
    assert.equal(billingOnly.flows[0].classification, 'unknown');

    const invoiceFlow = evaluate(fixture('event-driven'), '/loupe-flow InvoiceCreated');
    assert.ok(invoiceFlow.inspectedFiles.includes('src/workers/invoice-created.js'));
    assert.ok(invoiceFlow.flows[0].steps.includes('src/workers/invoice-created.js'));
    assert.equal(invoiceFlow.inspectedFiles.includes('src/workers/order-fulfillment.js'), false);
    assert.equal(invoiceFlow.flows[0].classification, 'unknown');
    for (let i = 1; i <= 8; i++) {
      const noise = 'src/workers/noise-' + i + '.js';
      assert.equal(invoiceFlow.reads.includes(noise), false, noise);
    }

    const architecture = evaluate(fixture('event-driven'), '/loupe-architecture');
    assert.ok(architecture.flows[0].steps.includes('src/api/orders.js'));
    assert.equal(parseRequest('/loupe-design existing orders').depth, 'focused');
  });

  it('keeps TypeScript request and event flows in reported steps', () => {
    const requestFlow = evaluate(fixture('ts-flow'), '/loupe-flow orders');
    assert.ok(requestFlow.flows[0].steps.includes('src/routes/orders.ts'));
    assert.ok(requestFlow.flows[0].steps.includes('src/services/orders.ts'));
    assert.ok(requestFlow.flows[0].steps.includes('src/db/orders.ts'));
    assert.ok(requestFlow.flows[0].steps.includes('src/workers/order-fulfillment.ts'));
    assert.equal(requestFlow.flows[0].classification, 'verified');
    assert.equal(requestFlow.reads.includes('src/workers/noise-1.ts'), false);
    assert.equal(requestFlow.reads.includes('src/workers/noise-2.ts'), false);

    const eventFlow = evaluate(fixture('ts-flow'), '/loupe-flow fulfillment');
    assert.ok(eventFlow.flows[0].steps.includes('src/workers/order-fulfillment.ts'));
    assert.ok(eventFlow.flows[0].steps.includes('src/services/orders.ts'));
    assert.equal(eventFlow.flows[0].classification, 'verified');

    const tsxFlow = evaluate(fixture('tsx-flow'), '/loupe-flow orders');
    assert.ok(tsxFlow.flows[0].steps.includes('src/routes/orders.tsx'));
    assert.ok(tsxFlow.flows[0].steps.includes('src/services/orders.jsx'));
    assert.ok(tsxFlow.flows[0].steps.includes('src/domain/orders.tsx'));
    assert.equal(tsxFlow.flows[0].classification, 'verified');

    const httpFlow = evaluate(fixture('ts-http'), '/loupe-flow api');
    assert.ok(httpFlow.flows[0].steps.includes('api/index.ts'));
    assert.ok(httpFlow.flows[0].steps.includes('billing/index.ts'));
    assert.equal(httpFlow.flows[0].classification, 'verified');
  });

  it('finds event publishers and subscribers when filenames omit the event name', () => {
    const flow = evaluate(fixture('event-opaque'), '/loupe-flow orders');
    assert.ok(flow.inspectedFiles.includes('src/workers/runner.js'));
    assert.ok(flow.flows[0].steps.includes('src/workers/runner.js'));
    assert.equal(flow.flows[0].classification, 'verified');

    const readCounts = new Map();
    const originalReadFileSync = fs.readFileSync;
    const fixtureRoot = path.resolve(fixture('event-opaque')) + path.sep;
    fs.readFileSync = function (file, ...args) {
      const absolute = path.resolve(String(file));
      if (absolute.startsWith(fixtureRoot)) {
        const rel = path.relative(fixtureRoot, absolute).split(path.sep).join('/');
        readCounts.set(rel, (readCounts.get(rel) || 0) + 1);
      }
      return originalReadFileSync.call(this, file, ...args);
    };

    let namedEvent;
    try {
      namedEvent = evaluate(fixture('event-opaque'), '/loupe-flow OrderPlaced');
    } finally {
      fs.readFileSync = originalReadFileSync;
    }

    for (const rel of ['src/api/orders.js', 'src/workers/runner.js', 'src/workers/sidecar.js']) {
      assert.ok(namedEvent.inspectedFiles.includes(rel), rel);
      assert.ok(namedEvent.flows[0].steps.includes(rel), rel);
    }
    for (const rel of ['src/workers/noise-1.js', 'src/workers/noise-2.js']) {
      assert.ok(namedEvent.reads.includes(rel), rel);
      assert.equal(namedEvent.inspectedFiles.includes(rel), false, rel);
      assert.equal(namedEvent.flows[0].steps.includes(rel), false, rel);
    }
    assert.equal(namedEvent.flows[0].classification, 'verified');
    assert.equal(namedEvent.reads.includes('src/index.js'), false);
    for (const [rel, count] of readCounts) assert.equal(count, 1, rel + ' read ' + count + ' times');

    const partialEvent = evaluate(fixture('event-opaque'), '/loupe-flow Placed');
    assert.ok(partialEvent.flows[0].steps.includes('src/api/orders.js'));
    assert.ok(partialEvent.flows[0].steps.includes('src/workers/runner.js'));
    assert.ok(partialEvent.flows[0].steps.includes('src/workers/sidecar.js'));
    assert.equal(partialEvent.flows[0].classification, 'verified');
  });

  it('treats missing infrastructure docs as unknown, not Kubernetes', () => {
    const result = evaluate(fixture('missing-infra'), '/loupe-design existing standard');
    assert.ok(result.unknowns.some((u) => u.topic === 'production-topology' && u.classification === 'unknown'));
    assert.ok(result.unknowns.some((u) => u.topic === 'deployment'));
    assert.equal(result.deployables.length, 0);
    assert.equal(result.docConflicts.length, 0);
    assert.equal(result.inspectedFiles.some((f) => f.startsWith('k8s/')), false);
  });

  it('prefers implementation over outdated architecture docs', () => {
    const result = evaluate(fixture('outdated-docs'), '/loupe-design existing standard');
    assert.ok(result.docConflicts.length >= 1);
    assert.ok(result.dependencies.some((d) => d.to === 'src/billing.js' && d.kind === 'import' && d.classification === 'verified'));
    assert.deepEqual(result.deployables.filter((d) => d.kind === 'service').map((d) => d.name), ['shop']);
    assert.equal(result.deployables.some((d) => d.name === 'billing'), false);
    const architecture = evaluate(fixture('outdated-docs'), '/loupe-architecture');
    assert.ok(architecture.flows[0].steps.includes('src/billing.js'));
    assert.ok(architecture.flows[0].steps.includes('src/catalog.js'));
    assert.equal(architecture.flows[0].classification, 'verified');
  });

  it('keeps focused inspection on the named orders path', () => {
    const focused = evaluate(fixture('narrow-api'), '/loupe-design existing focused orders');
    assert.ok(focused.inspectedFiles.includes('src/routes/orders.js'));
    assert.ok(focused.inspectedFiles.includes('src/services/orders.js'));
    assert.ok(focused.inspectedFiles.includes('src/db/orders.js'));
    for (const unrelated of ['src/routes/catalog.js', 'src/routes/billing.js', 'src/routes/admin.js', 'src/routes/reports.js', 'src/routes/search.js', 'k8s/deploy.yaml']) {
      assert.equal(focused.inspectedFiles.includes(unrelated), false, unrelated);
    }
    assert.ok(focused.unknowns.some((u) => u.topic === 'uninspected-dependencies'));
    assert.equal(focused.referencesLoaded.includes('scale-reliability.md'), false);
    assert.equal(focused.referencesLoaded.includes('discovery-mapping.md'), false);
    for (const unrelated of ['src/routes/catalog.js', 'src/routes/billing.js', 'src/routes/admin.js', 'src/routes/reports.js', 'src/routes/search.js', 'src/index.js', 'k8s/deploy.yaml', 'README.md', 'package.json', 'docker-compose.yml']) {
      assert.equal(focused.reads.includes(unrelated), false, unrelated);
    }
  });

  it('uses different inspection scopes for the same request at each depth', () => {
    const focused = evaluate(fixture('narrow-api'), '/loupe-design existing focused orders');
    const standard = evaluate(fixture('narrow-api'), '/loupe-design existing standard orders');
    const deep = evaluate(fixture('narrow-api'), '/loupe-design existing deep orders');
    assert.ok(focused.inspectedFiles.length < standard.inspectedFiles.length);
    assert.ok(standard.inspectedFiles.length < deep.inspectedFiles.length);
    assert.ok(subset(focused.inspectedFiles, standard.inspectedFiles) || focused.inspectedFiles.every((f) => /orders/.test(f)));
    assert.equal(standard.inspectedFiles.includes('k8s/deploy.yaml'), false);
    assert.equal(deep.inspectedFiles.includes('k8s/deploy.yaml'), true);
    assert.equal(deep.referencesLoaded.includes('scale-reliability.md'), true);
    assert.equal(standard.referencesLoaded.includes('scale-reliability.md'), false);
    assert.deepEqual(deep.deployables.filter((item) => item.evidence === 'k8s/deploy.yaml').map((item) => item.name), ['shop']);

    const namedStandard = evaluate(fixture('narrow-api'), '/loupe-design existing standard orders');
    for (const unrelated of ['src/routes/catalog.js', 'src/routes/billing.js', 'src/routes/admin.js', 'src/routes/reports.js', 'src/routes/search.js']) {
      assert.equal(namedStandard.flows[0].steps.includes(unrelated), false, unrelated);
    }
    assert.ok(namedStandard.flows[0].steps.includes('src/routes/orders.js'));
  });

  it('keeps mode, depth, and report independent', () => {
    const a = parseRequest('/loupe-design existing focused summary');
    const b = parseRequest('/loupe-design compare deep detailed');
    const c = parseRequest('/loupe-architecture');
    const d = parseRequest('/loupe-flow orders');
    assert.deepEqual([a.mode, a.depth, a.report], ['existing', 'focused', 'summary']);
    assert.equal(a.ambiguous, true);
    assert.deepEqual([b.mode, b.depth, b.report], ['compare', 'deep', 'detailed']);
    const greenfield = parseRequest('/loupe-design greenfield deep detailed');
    assert.deepEqual([greenfield.mode, greenfield.depth, greenfield.report], ['greenfield', 'deep', 'detailed']);
    assert.equal(c.mode, 'existing');
    assert.equal(c.depth, 'standard');
    assert.equal(d.depth, 'focused');
    assert.equal(d.mode, 'existing');
  });

  it('asks for clarification instead of guessing an ambiguous or missing focused target', () => {
    const result = evaluate(fixture('modular-monolith'), '/loupe-design');
    assert.match(result.clarification, /one concise question/i);
    assert.deepEqual(result.inspectedFiles, []);

    assert.match(result.clarification, /existing design, evaluate a proposed design, create a greenfield design, or compare/i);
    const ambiguous = evaluate(fixture('narrow-api'), '/loupe-design existing focused summary');
    assert.match(ambiguous.clarification, /one concise question/i);
    assert.match(ambiguous.clarification, /which API, component, module, service, or flow/i);
    assert.deepEqual(ambiguous.inspectedFiles, []);

    const missingDesignTarget = evaluate(fixture('narrow-api'), '/loupe-design existing focused ghost-component');
    assert.match(missingDesignTarget.clarification, /couldn't identify "ghost-component"/i);
    assert.deepEqual(missingDesignTarget.inspectedFiles, []);
    assert.equal(missingDesignTarget.reads.includes('src/index.js'), false);

    const missingFlowTarget = evaluate(fixture('narrow-api'), '/loupe-flow ghost-event');
    assert.match(missingFlowTarget.clarification, /couldn't identify "ghost-event"/i);
    assert.deepEqual(missingFlowTarget.inspectedFiles, []);
    assert.equal(missingFlowTarget.reads.includes('src/index.js'), false);
  });

  it('does not invent a proposal in existing mode or an implementation in proposed mode', () => {
    const existing = evaluate(fixture('modular-monolith'), '/loupe-design existing standard');
    assert.equal(existing.proposedModel, null);
    assert.equal(existing.comparison, null);

    const proposed = evaluate(fixture('proposed-design'), '/loupe-design proposed standard');
    assert.ok(proposed.proposedModel);
    assert.equal(proposed.actualModel, null);
    assert.equal(proposed.comparison, null);
    assert.equal(proposed.inspectedFiles.includes('src/index.js'), false);
    assert.equal(proposed.flows[0].classification, 'unknown');

    const mixed = evaluate(fixture('compare-billing'), '/loupe-design proposed standard');
    assert.ok(mixed.proposedModel.docs.includes('DESIGN.md'));
    assert.equal(mixed.proposedModel.docs.some((rel) => rel.startsWith('src/')), false);
    assert.equal(mixed.inspectedFiles.some((rel) => rel.startsWith('src/')), false);
    assert.equal(mixed.reads.some((rel) => rel.startsWith('src/')), false);
    assert.equal(mixed.actualModel, null);
    assert.equal(mixed.comparison, null);
  });

  it('keeps focused greenfield design on the named capability and core product brief', () => {
    const focused = evaluate(fixture('greenfield-brief'), '/loupe-design greenfield focused payments');
    assert.ok(focused.inspectedFiles.includes('PRODUCT_BRIEF.md'));
    assert.ok(focused.inspectedFiles.includes('CONSTRAINTS.md'));
    assert.ok(focused.inspectedFiles.includes('capabilities/payments.md'));
    assert.equal(focused.inspectedFiles.includes('capabilities/reporting.md'), false);
    assert.equal(focused.inspectedFiles.includes('src/index.js'), false);
    assert.equal(focused.reads.includes('src/index.js'), false);
    assert.equal(focused.reads.includes('capabilities/reporting.md'), false);
    assert.ok(focused.uninspectedFiles.includes('capabilities/reporting.md'));

    const missing = evaluate(fixture('greenfield-brief'), '/loupe-design greenfield focused inventory');
    assert.match(missing.clarification, /couldn't identify "inventory" in the supplied product brief or design documents/i);
    assert.deepEqual(missing.inspectedFiles, []);
    assert.equal(missing.reads.includes('src/index.js'), false);
    assert.equal(missing.reads.includes('capabilities/payments.md'), false);
    assert.equal(missing.reads.includes('capabilities/reporting.md'), false);

    const temporary = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'loupe-greenfield-focused-'));
    try {
      fs.cpSync(fixture('greenfield-brief'), temporary, { recursive: true });
      fs.mkdirSync(path.join(temporary, 'docs', 'design'), { recursive: true });
      fs.writeFileSync(path.join(temporary, 'docs', 'design', 'payments.md'), '# Payments design\nPayment capability design input.\n');
      fs.writeFileSync(path.join(temporary, 'docs', 'user-guide-payments.md'), '# Payments user guide\nEnd-user support instructions.\n');
      fs.mkdirSync(path.join(temporary, 'docs', 'user-guide'), { recursive: true });
      fs.writeFileSync(path.join(temporary, 'docs', 'user-guide', 'payments.md'), '# Payments guide\nEnd-user instructions.\n');
      fs.writeFileSync(path.join(temporary, 'appendix.md'), '# Appendix\nThis unrelated note mentions invoice processing and billing reconciliation.\n');

      const scoped = evaluate(temporary, '/loupe-design greenfield focused payments');
      assert.ok(scoped.inspectedFiles.includes('capabilities/payments.md'));
      assert.ok(scoped.inspectedFiles.includes('docs/design/payments.md'));
      assert.equal(scoped.inspectedFiles.includes('docs/user-guide-payments.md'), false);
      assert.equal(scoped.reads.includes('docs/user-guide-payments.md'), false);
      assert.equal(scoped.inspectedFiles.includes('docs/user-guide/payments.md'), false);
      assert.equal(scoped.reads.includes('docs/user-guide/payments.md'), false);

      const undiscoverable = evaluate(temporary, '/loupe-design greenfield focused invoice');
      assert.match(undiscoverable.clarification, /couldn't identify "invoice" in the supplied product brief or design documents/i);
      assert.equal(undiscoverable.reads.includes('appendix.md'), false);
      assert.equal(undiscoverable.reads.includes('capabilities/reporting.md'), false);
      assert.equal(undiscoverable.reads.includes('capabilities/payments.md'), false);
    } finally {
      fs.rmSync(temporary, { recursive: true, force: true });
    }
  });

  it('prefers an explicit nested product brief over a root README for focused greenfield design', () => {
    const temporary = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'loupe-greenfield-canonical-'));
    try {
      fs.cpSync(fixture('greenfield-brief'), temporary, { recursive: true });
      fs.mkdirSync(path.join(temporary, 'docs'), { recursive: true });
      fs.renameSync(
        path.join(temporary, 'PRODUCT_BRIEF.md'),
        path.join(temporary, 'docs', 'PRODUCT_BRIEF.md'),
      );
      fs.writeFileSync(
        path.join(temporary, 'README.md'),
        '# Repository README\nGeneric repository overview without product requirements.\n',
      );

      const result = evaluate(temporary, '/loupe-design greenfield focused payments');
      assert.ok(result.inspectedFiles.includes('docs/PRODUCT_BRIEF.md'));
      assert.ok(result.inspectedFiles.includes('CONSTRAINTS.md'));
      assert.ok(result.inspectedFiles.includes('capabilities/payments.md'));
      assert.equal(result.inspectedFiles.includes('README.md'), false);
      assert.equal(result.reads.includes('README.md'), false);
      assert.ok(result.reads.includes('docs/PRODUCT_BRIEF.md'));
    } finally {
      fs.rmSync(temporary, { recursive: true, force: true });
    }
  });

  it('creates a greenfield design from only the canonical brief and constraints at standard depth', () => {
    const result = evaluate(fixture('greenfield-brief'), '/loupe-design greenfield standard');
    assert.equal(result.request.mode, 'greenfield');
    assert.deepEqual([...result.inspectedFiles].sort(), ['CONSTRAINTS.md', 'PRODUCT_BRIEF.md']);
    assert.equal(result.reads.includes('capabilities/payments.md'), false);
    assert.equal(result.reads.includes('capabilities/reporting.md'), false);
    assert.equal(result.inspectedFiles.includes('src/index.js'), false);
    assert.equal(result.reads.includes('src/index.js'), false);
    assert.equal(result.actualModel, null);
    assert.equal(result.proposedModel, null);
    assert.equal(result.greenfieldModel.classification, 'greenfield-requirement-inputs');
    assert.ok(result.referencesLoaded.includes('greenfield-design.md'));
    assert.equal(result.greenfieldModel.architectureGenerationRequired, true);
    assert.equal(result.report.labelsArchitectureAsProposed, true);
    assert.equal(result.report.productionReadinessClaimed, false);
    assert.ok(result.report.sections.includes('requirements'));
    assert.ok(result.report.sections.includes('architecture-options'));
    assert.ok(result.report.sections.includes('validation-plan'));

    const deep = evaluate(fixture('greenfield-brief'), '/loupe-design greenfield deep');
    assert.ok(deep.inspectedFiles.includes('PRODUCT_BRIEF.md'));
    assert.ok(deep.inspectedFiles.includes('CONSTRAINTS.md'));
    assert.ok(deep.inspectedFiles.includes('capabilities/payments.md'));
    assert.ok(deep.inspectedFiles.includes('capabilities/reporting.md'));
    assert.equal(deep.inspectedFiles.includes('src/index.js'), false);
    assert.equal(deep.reads.includes('src/index.js'), false);
  });

  it('limits deep greenfield discovery to design-oriented supporting documents', () => {
    const temporary = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'loupe-greenfield-deep-'));
    try {
      fs.cpSync(fixture('greenfield-brief'), temporary, { recursive: true });
      const supportingFiles = [
        ['ARCHITECTURE.md', '# Architecture\nProposed system boundaries and component responsibilities.\n'],
        ['docs/architecture/system-overview.md', '# System overview\nProposed components and trust boundaries.\n'],
        ['docs/adr/ADR-001-tenant-isolation.md', '# ADR-001\nChoose organization-scoped data ownership.\n'],
        ['docs/rfc/RFC-002-event-delivery.md', '# RFC-002\nDescribe event delivery alternatives.\n'],
        ['docs/contracts/openapi.yaml', 'openapi: 3.1.0\ninfo:\n  title: Proposed API\n'],
        ['docs/data-models/entities.json', '{ "entities": ["Organization", "Project"] }\n'],
        ['THREAT_MODEL.md', '# Threat model\nTrust boundaries and abuse cases.\n'],
        ['docs/user-guide.md', '# User guide\nEnd-user instructions only.\n'],
        ['docs/operations/runbook.md', '# Runbook\nOperational procedures unrelated to product design.\n'],
        ['docs/system-design/host-validation.md', '# Host validation\nInstructions for testing the design agent.\n'],
        ['CHANGELOG.md', '# Changelog\nRepository release history.\n'],
        ['notes.md', '# Notes\nUnrelated working notes.\n'],
      ];
      for (const [rel, contents] of supportingFiles) {
        const absolute = path.join(temporary, rel);
        fs.mkdirSync(path.dirname(absolute), { recursive: true });
        fs.writeFileSync(absolute, contents);
      }

      const deep = evaluate(temporary, '/loupe-design greenfield deep');
      for (const rel of [
        'PRODUCT_BRIEF.md',
        'CONSTRAINTS.md',
        'capabilities/payments.md',
        'capabilities/reporting.md',
        'ARCHITECTURE.md',
        'docs/architecture/system-overview.md',
        'docs/adr/ADR-001-tenant-isolation.md',
        'docs/rfc/RFC-002-event-delivery.md',
        'docs/contracts/openapi.yaml',
        'docs/data-models/entities.json',
        'THREAT_MODEL.md',
      ]) {
        assert.ok(deep.inspectedFiles.includes(rel), rel + ' should be inspected at deep depth');
      }
      for (const rel of [
        'docs/user-guide.md',
        'docs/operations/runbook.md',
        'docs/system-design/host-validation.md',
        'CHANGELOG.md',
        'notes.md',
        'src/index.js',
      ]) {
        assert.equal(deep.inspectedFiles.includes(rel), false, rel + ' should remain out of scope');
        assert.equal(deep.reads.includes(rel), false, rel + ' should not be read');
      }
    } finally {
      fs.rmSync(temporary, { recursive: true, force: true });
    }
  });

  it('aligns deep greenfield supporting directories and excludes output/credential trees', () => {
    const temporary = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'loupe-greenfield-align-'));
    try {
      fs.cpSync(fixture('greenfield-brief'), temporary, { recursive: true });
      const included = [
        'features/payments.md', 'feature/reporting.md', 'modules/billing.md',
        'services/orders.md', 'proposals/search.md', 'module/payments.md',
        'service/billing.md', 'architecture/accreditation.md',
        'architecture/otp-design.md',
      ];
      const excluded = [
        'out/design/payments.md', 'dist/design/payments.md',
        'docker/config.json', 'creds.json', 'prod.tfstate', 'passcode.md',
        'architecture/mycreds.md', 'architecture/adminpass.md',
        'contracts/hosts.yml', 'architecture/db-pass/prod.md',
        'architecture/mycred.md', 'architecture/hosts.yml.txt',
        'architecture/otp.json',
      ];
      for (const rel of [...included, ...excluded]) {
        const absolute = path.join(temporary, rel);
        fs.mkdirSync(path.dirname(absolute), { recursive: true });
        fs.writeFileSync(absolute, '# Document\nDesign or material contents here.\n');
      }
      const deep = evaluate(temporary, '/loupe-design greenfield deep');
      for (const rel of included) {
        assert.ok(deep.inspectedFiles.includes(rel), rel + ' should be inspected at deep depth');
      }
      for (const rel of excluded) {
        assert.equal(deep.inspectedFiles.includes(rel), false, rel + ' should remain out of scope');
        assert.equal(deep.reads.includes(rel), false, rel + ' should not be read');
      }
    } finally {
      fs.rmSync(temporary, { recursive: true, force: true });
    }
  });

  it('does not expand focused greenfield scope through brief content into source code', () => {
    const temporary = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'loupe-greenfield-scope-'));
    try {
      const files = {
        'PRODUCT_BRIEF.md': '# Brief\nPayments require("./src/secret") and publish("payment.done") via https://billing\n',
        'CONSTRAINTS.md': '# Constraints\n',
        'capabilities/payments.md': '# Payments\nimport "../src/secret"\n',
        'src/secret.js': 'module.exports = {};\n',
        'src/billing.js': 'module.exports = {};\n',
        'workers/consumer.js': 'subscribe("payment.done");\n',
        'config/credentials.json': '{}\n',
      };
      for (const [rel, contents] of Object.entries(files)) {
        const absolute = path.join(temporary, rel);
        fs.mkdirSync(path.dirname(absolute), { recursive: true });
        fs.writeFileSync(absolute, contents);
      }
      const focused = evaluate(temporary, '/loupe-design greenfield focused payments');
      assert.deepEqual([...focused.inspectedFiles].sort(),
        ['CONSTRAINTS.md', 'PRODUCT_BRIEF.md', 'capabilities/payments.md']);
      for (const rel of ['src/secret.js', 'src/billing.js', 'workers/consumer.js', 'config/credentials.json']) {
        assert.equal(focused.reads.includes(rel), false, rel + ' should not be read');
      }
    } finally {
      fs.rmSync(temporary, { recursive: true, force: true });
    }
  });

  it('asks for a brief instead of designing from nothing at any greenfield depth', () => {
    const temporary = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'loupe-greenfield-nobrief-'));
    try {
      fs.mkdirSync(path.join(temporary, 'capabilities'), { recursive: true });
      fs.writeFileSync(path.join(temporary, 'capabilities', 'payments.md'), '# Payments\n');
      for (const request of [
        '/loupe-design greenfield standard',
        '/loupe-design greenfield deep',
        '/loupe-design greenfield focused payments',
      ]) {
        const result = evaluate(temporary, request);
        assert.match(result.clarification, /product goal or where is the product brief/i, request);
        assert.deepEqual(result.inspectedFiles, []);
      }
    } finally {
      fs.rmSync(temporary, { recursive: true, force: true });
    }
  });

  it('keeps deep greenfield out of data, integration config, dependencies and fixtures', () => {
    const temporary = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'loupe-greenfield-deep-scope-'));
    try {
      const files = {
        'PRODUCT_BRIEF.md': '# Brief\nPayments platform.\n',
        'CONSTRAINTS.md': '# Constraints\n',
        'data/users.json': '{}\n',
        'data/secrets.json': '{}\n',
        'integrations/stripe.yaml': 'api_key: example\n',
        'api/config.json': '{}\n',
        'api/prod-credentials.json': '{}\n',
        'src/api/openapi.json': '{}\n',
        'node_modules/pkg/architecture/x.md': '# Dependency\n',
        'vendor/pkg/spec.yaml': 'spec: true\n',
        'tests/fixtures/design/data.json': '{}\n',
        'docs/api-spec/payments.md': '# Payments API\n',
        'docs/api-spec/openapi.json': '{}\n',
        'docs/data-models/entities.json': '{}\n',
      };
      for (const [rel, contents] of Object.entries(files)) {
        const absolute = path.join(temporary, rel);
        fs.mkdirSync(path.dirname(absolute), { recursive: true });
        fs.writeFileSync(absolute, contents);
      }
      const deep = evaluate(temporary, '/loupe-design greenfield deep');
      for (const rel of ['docs/api-spec/payments.md', 'docs/api-spec/openapi.json', 'docs/data-models/entities.json']) {
        assert.ok(deep.inspectedFiles.includes(rel), rel + ' should be inspected');
      }
      for (const rel of Object.keys(files)) {
        if (['PRODUCT_BRIEF.md', 'CONSTRAINTS.md', 'docs/api-spec/payments.md',
          'docs/api-spec/openapi.json', 'docs/data-models/entities.json'].includes(rel)) continue;
        assert.equal(deep.inspectedFiles.includes(rel), false, rel + ' should stay out of scope');
        assert.equal(deep.reads.includes(rel), false, rel + ' should not be read');
      }
      const focused = evaluate(temporary, '/loupe-design greenfield focused payments');
      assert.ok(focused.inspectedFiles.includes('docs/api-spec/payments.md'));
    } finally {
      fs.rmSync(temporary, { recursive: true, force: true });
    }
  });

  it('does not resolve a focused greenfield target by substring inside unrelated words', () => {
    const temporary = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'loupe-greenfield-substring-'));
    try {
      fs.writeFileSync(path.join(temporary, 'PRODUCT_BRIEF.md'),
        '# Brief\nStarting education at the border.\n');
      fs.writeFileSync(path.join(temporary, 'CONSTRAINTS.md'), '# Constraints\n');
      const result = evaluate(temporary, '/loupe-design greenfield focused art');
      assert.match(result.clarification, /couldn't identify "art"/i);
    } finally {
      fs.rmSync(temporary, { recursive: true, force: true });
    }
  });

  it('does not read source through greenfield flow expansion or sensitive design paths', () => {
    const temporary = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'loupe-greenfield-flow-'));
    try {
      const files = {
        'PRODUCT_BRIEF.md': '# Brief\nPayments publish("payments.done") via https://billing\n',
        'CONSTRAINTS.md': '# Constraints\n',
        'capabilities/payments.md': '# Payments\nimport x from "../src/secret";\n',
        'src/secret.js': 'module.exports = {};\n',
        'src/billing.js': 'module.exports = {};\n',
        'workers/consumer.js': 'subscribe("payments.done");\n',
        'secrets/design/architecture.md': '# Secret design\n',
        'private/api/openapi.yaml': 'openapi: 3.1.0\n',
        '__tests__/design/architecture.md': '# Fixture design\n',
        'examples/architecture/demo.md': '# Example\n',
        'design/token.md': '# Token\n',
        'design/api-key.md': '# Key\n',
        'schemas/users.json': '{}\n',
        'contracts/payments.json': '{}\n',
      };
      for (const [rel, contents] of Object.entries(files)) {
        const absolute = path.join(temporary, rel);
        fs.mkdirSync(path.dirname(absolute), { recursive: true });
        fs.writeFileSync(absolute, contents);
      }
      const focused = evaluate(temporary, '/loupe-design greenfield focused payments');
      for (const rel of ['src/secret.js', 'src/billing.js', 'workers/consumer.js']) {
        assert.equal(focused.reads.includes(rel), false, rel + ' should not be read');
      }
      const deep = evaluate(temporary, '/loupe-design greenfield deep payments');
      for (const rel of ['secrets/design/architecture.md', 'private/api/openapi.yaml',
        '__tests__/design/architecture.md', 'examples/architecture/demo.md',
        'design/token.md', 'design/api-key.md', 'src/secret.js']) {
        assert.equal(deep.reads.includes(rel), false, rel + ' should not be read at deep depth');
      }
      assert.ok(deep.inspectedFiles.includes('schemas/users.json'));
      assert.ok(deep.inspectedFiles.includes('contracts/payments.json'));
    } finally {
      fs.rmSync(temporary, { recursive: true, force: true });
    }
  });

  it('models compare intent and implementation independently before reconciling', () => {
    const result = evaluate(fixture('compare-billing'), '/loupe-design compare standard');
    assert.ok(result.proposedModel.claims.some((c) => c.id === 'independent-billing'));
    assert.ok(result.actualModel.dependencies.some((d) => d.to === 'src/billing.js'));
    const billing = result.comparison.find((row) => /independently/.test(row.intent));
    assert.equal(billing.classification, 'implemented differently');
    const outbox = result.comparison.find((row) => /outbox/.test(row.intent));
    assert.equal(outbox.classification, 'not evidenced');
  });

  it('reuses inventory entries instead of reading the same source twice', () => {
    const inventory = { byPath: {}, reused: 0, created: 0 };
    const reads = new Set();
    evaluate(fixture('modular-monolith'), '/loupe-design existing standard', { inventory, reads });
    const firstReads = reads.size;
    const firstCreated = inventory.created;
    evaluate(fixture('modular-monolith'), '/loupe-design existing standard', { inventory, reads });
    assert.equal(reads.size, firstReads);
    assert.equal(inventory.created, firstCreated);
    assert.ok(inventory.reused >= firstCreated);

    const orig = fs.readFileSync;
    let diskReads = 0;
    fs.readFileSync = function (...args) {
      diskReads += 1;
      return orig.apply(this, args);
    };
    try {
      evaluate(fixture('modular-monolith'), '/loupe-design existing standard', { inventory, reads });
      assert.equal(diskReads, 0);
    } finally {
      fs.readFileSync = orig;
    }
  });

  it('changes report sections by level and gates ER/deployment diagrams', () => {
    const summary = evaluate(fixture('modular-monolith'), '/loupe-design existing standard summary');
    const standard = evaluate(fixture('modular-monolith'), '/loupe-design existing standard');
    const detailedMissing = evaluate(fixture('missing-infra'), '/loupe-design existing deep detailed');
    const detailedDeploy = evaluate(fixture('narrow-api'), '/loupe-design existing deep detailed');
    assert.deepEqual(summary.report.sections, ['assessment', 'top-concerns', 'unknowns', 'next-steps']);
    assert.ok(standard.report.sections.includes('inspection-limits'));
    assert.ok(standard.report.sections.includes('unknowns'));
    assert.ok(detailedDeploy.report.sections.includes('migration'));
    assert.ok(standard.report.diagrams.some((d) => d.type === 'er'));
    assert.equal(detailedMissing.report.diagrams.some((d) => d.type === 'er'), false);
    assert.equal(detailedMissing.report.diagrams.some((d) => d.type === 'deployment'), false);
    assert.equal(detailedDeploy.report.diagrams.some((d) => d.type === 'deployment'), true);
    assert.equal(summary.report.hidesUninspected, false);
  });

  it('rejects fabricated evidence and unsupported conclusions', () => {
    const root = fixture('modular-monolith');
    const files = listFiles(root);
    const inspected = evaluate(root, '/loupe-design existing standard').inspectedFiles;
    const base = {
      id: 'SD-001',
      category: 'reliability',
      title: 'Retry amplification',
      severity: 'medium',
      confidence: 'low',
      classification: 'verified',
      sources: [{ path: 'src/services/orders.js', line: 2 }],
      observation: 'orders service writes through db helper',
      impact: 'failed writes can drop orders',
      qualityAttribute: 'reliability',
      recommendation: 'record write failures',
      tradeoffs: 'more logging volume',
      validation: 'inject a db failure',
      status: 'open',
    };
    assert.deepEqual(validateFinding(base, { files, inspectedFiles: inspected, lineCount: () => 10 }), []);

    const fabricated = validateFinding({
      ...base,
      sources: [{ path: 'src/secret/k8s.yaml', line: 99 }],
    }, { files, inspectedFiles: inspected, lineCount: () => 10 });
    assert.ok(fabricated.some((e) => /fabricated path|not inspected/.test(e)));

    const inferred = validateFinding({
      ...base,
      classification: 'inferred',
      supportingObservations: [],
    }, { files, inspectedFiles: inspected });
    assert.ok(inferred.some((e) => /supporting observations/.test(e)));

    const absence = validateFinding({
      ...base,
      absenceClaim: true,
    }, { files, inspectedFiles: inspected, inspectionComplete: false });
    assert.ok(absence.some((e) => /proof of absence/.test(e)));

    const taste = validateFinding({
      ...base,
      bestPracticeOnly: true,
    }, { files, inspectedFiles: inspected });
    assert.ok(taste.some((e) => /best-practice/.test(e)));
  });

  it('does not claim uninspected files as verified inventory', () => {
    const result = evaluate(fixture('narrow-api'), '/loupe-design existing focused orders');
    for (const rel of result.uninspectedFiles) {
      assert.equal(Boolean(result.inventory.byPath[rel]), false, rel);
    }
    for (const rel of result.inspectedFiles) {
      assert.equal(result.inventory.byPath[rel].classification, 'verified');
      assert.equal(result.inventory.byPath[rel].inspectionStatus, 'inspected');
    }
  });

  it('keeps security, install, and slash-command workflows present', () => {
    const root = path.join(__dirname, '..');
    for (const rel of [
      'skills/loupe-review/SKILL.md',
      'skills/loupe-audit/SKILL.md',
      'skills/loupe-pr/SKILL.md',
      'skills/loupe-design/SKILL.md',
      'skills/loupe-architecture/SKILL.md',
      'skills/loupe-flow/SKILL.md',
      'scripts/install.js',
      'scripts/uninstall.js',
    ]) {
      assert.equal(fs.existsSync(path.join(root, rel)), true, rel);
    }
    const skill = fs.readFileSync(path.join(root, 'skills', 'loupe-system-design', 'SKILL.md'), 'utf8');
    assert.match(skill, /Do not invent a proposed design/);
    assert.match(skill, /Do not claim that design is implemented/);
    assert.match(skill, /greenfield/);
    assert.match(skill, /architecture options/i);
    assert.equal(fs.existsSync(path.join(root, 'skills', 'loupe-system-design', 'references', 'greenfield-design.md')), true);
    assert.match(skill, /Disclose uninspected dependencies/);
    const arch = fs.readFileSync(path.join(root, 'skills', 'loupe-architecture', 'SKILL.md'), 'utf8');
    const flow = fs.readFileSync(path.join(root, 'skills', 'loupe-flow', 'SKILL.md'), 'utf8');
    assert.match(arch, /Default depth is standard/);
    assert.match(flow, /Default depth is focused/);
    const designSkill = fs.readFileSync(path.join(root, 'skills', 'loupe-design', 'SKILL.md'), 'utf8');
    assert.match(designSkill, /greenfield/i);
    const designCommand = fs.readFileSync(path.join(root, 'commands', 'loupe-design.md'), 'utf8');
    assert.match(designCommand, /ask one concise question/i);
    assert.match(designCommand, /greenfield/i);
    assert.doesNotMatch(designCommand, /infer mode from context/);
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
    assert.equal(Object.keys(pkg.dependencies || {}).length, 0);
  });
});
