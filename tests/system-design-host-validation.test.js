const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { validateReport, countPhysicalLines } = require('../scripts/validate-system-design-report');

function fixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-host-report-'));
  for (const [rel, content] of [
    ['src/routes/orders.js', 'function getOrders() {\n  return [];\n}\n'],
    ['src/services/orders.js', 'module.exports = {};\n'],
    ['src/db/orders.js', 'module.exports = {};\n'],
    ['src/routes/reports.js', 'module.exports = {};\n'],
    ['requirements/BRIEF.md', '# Product brief\nThe system manages organizations and projects for small teams.\n'],
    ['requirements/CONSTRAINTS.md', '# Constraints\nSingle region deployment for the first release.\n'],
  ]) {
    const file = path.join(root, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
  }
  return root;
}

function validReport() {
  return {
    schemaVersion: 1,
    mode: 'existing',
    depth: 'focused',
    scope: 'orders',
    inspectedFiles: ['src/routes/orders.js', 'src/services/orders.js'],
    uninspectedFiles: ['src/routes/reports.js'],
    findings: [{
      id: 'SD-001',
      category: 'reliability',
      title: 'Example evidence-backed finding',
      severity: 'medium',
      confidence: 'high',
      classification: 'verified',
      sources: [{ path: 'src/routes/orders.js', line: 1 }],
      observation: 'The route calls the orders service.',
      impact: 'The request depends on the service result.',
      qualityAttribute: 'reliability',
      recommendation: 'Keep the request boundary covered by a regression test.',
      tradeoffs: 'The test adds small maintenance overhead.',
      validation: 'Run the route test with a service failure.',
      status: 'open',
    }],
    unknowns: [{ topic: 'production', reason: 'No production deployment config is present.' }],
    diagrams: [],
  };
}

function validGreenfieldReport() {
  return {
    schemaVersion: 1,
    mode: 'greenfield',
    depth: 'standard',
    scope: 'multi-tenant project workspace',
    inspectedFiles: ['requirements/BRIEF.md', 'requirements/CONSTRAINTS.md'],
    uninspectedFiles: [],
    findings: [],
    unknowns: [],
    diagrams: [],
    design: {
      readiness: 'ready-with-open-decisions',
      readinessRationale: 'A coherent blueprint exists; one architecture decision remains proposed.',
      recommendedArchitecture: {
        chosenOptionId: 'OPT-1',
        summary: 'A web client uses an application API and project domain module backed by a relational datastore.',
        components: [
          { id: 'CMP-WEB', name: 'Web client', responsibility: 'Present project and task workflows to organization members.' },
          { id: 'CMP-PROJECTS', name: 'Project domain', responsibility: 'Enforce project and task business rules and organization ownership.' },
          { id: 'CMP-DB', name: 'Relational datastore', responsibility: 'Persist organization, project and task state.' },
        ],
        relationships: [
          { id: 'REL-WEB-API', from: 'CMP-WEB', to: 'CMP-PROJECTS', interaction: 'HTTPS API request', purpose: 'Submit and retrieve project workflows.' },
          { id: 'REL-PROJECTS-DB', from: 'CMP-PROJECTS', to: 'CMP-DB', interaction: 'SQL transaction', purpose: 'Persist organization-scoped project data.' },
        ],
        dataOwnership: [
          { id: 'DATA-PROJECTS', ownerComponentId: 'CMP-PROJECTS', data: 'Projects, tasks and project membership references.' },
        ],
      },
      requirements: [{
        id: 'FR-001',
        statement: 'Organization members can create projects.',
        priority: 'must',
        status: 'addressed',
        coverage: 'Project capability and organization membership boundary are designed.',
        coveredBy: ['CMP-PROJECTS', 'REL-PROJECTS-DB'],
        validation: 'Contract and authorization tests cover project creation.',
        source: { kind: 'file', path: 'requirements/BRIEF.md', heading: 'Product brief' },
      }],
      options: [
        { id: 'OPT-1', name: 'Modular monolith', summary: 'One deployable with explicit domain modules.', tradeoffs: 'Simpler operations; requires module boundaries.' },
        { id: 'OPT-2', name: 'Independent services', summary: 'Multiple independently deployed services.', tradeoffs: 'Independent scaling; higher distributed-system overhead.' },
      ],
      decisions: [{
        id: 'ADR-001',
        title: 'Start with a modular monolith',
        choice: 'One deployable with explicit modules.',
        rationale: 'The brief does not establish independent deployment needs.',
        alternativesConsidered: ['Independent services'],
        requirementIds: ['FR-001'],
        status: 'proposed',
      }],
      assumptions: [],
      openQuestions: [],
      validationPlan: [{
        id: 'VAL-001',
        area: 'authorization',
        method: 'Test cross-organization project access attempts.',
        successCriteria: 'A user cannot access another organization\'s project without membership.', requirementIds: ['FR-001'],
      }],
      implementationSlices: [{
        id: 'SLICE-001',
        name: 'Organization and project foundation',
        outcome: 'Users can create an organization and a project inside it.',
        acceptanceCriteria: ['Project is scoped to its organization.', 'Unauthorized cross-tenant access is rejected.'], requirementIds: ['FR-001'],
        dependsOn: [],
      }],
    },
  };
}

describe('live-host System Design report contract', () => {
  it('accepts a greenfield design with traceable requirements, options, decisions and validation', () => {
    const root = fixture();
    try {
      const errors = validateReport(validGreenfieldReport(), { repoRoot: root, mode: 'greenfield', depth: 'standard' });
      assert.deepEqual(errors, []);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects a greenfield report without a concrete architecture or selected option', () => {
    const root = fixture();
    try {
      const missingArchitecture = validGreenfieldReport();
      delete missingArchitecture.design.recommendedArchitecture;
      assert.ok(validateReport(missingArchitecture, { repoRoot: root }).some((item) =>
        /recommendedArchitecture object/.test(item)));

      const noSelection = validGreenfieldReport();
      noSelection.design.recommendedArchitecture.chosenOptionId = 'OPT-MISSING';
      assert.ok(validateReport(noSelection, { repoRoot: root }).some((item) =>
        /chosenOptionId must reference an existing option/.test(item)));

      const brokenLink = validGreenfieldReport();
      brokenLink.design.recommendedArchitecture.relationships[0].to = 'CMP-DOES-NOT-EXIST';
      assert.ok(validateReport(brokenLink, { repoRoot: root }).some((item) =>
        /references unknown component/.test(item)));

      const missingRelationships = validGreenfieldReport();
      missingRelationships.design.recommendedArchitecture.relationships = [];
      delete missingRelationships.design.recommendedArchitecture.relationshipsRationale;
      assert.ok(validateReport(missingRelationships, { repoRoot: root }).some((item) =>
        /relationships must describe interactions between components/.test(item)));

      const missingDataOwnership = validGreenfieldReport();
      missingDataOwnership.design.recommendedArchitecture.dataOwnership = [];
      delete missingDataOwnership.design.recommendedArchitecture.dataOwnershipRationale;
      assert.ok(validateReport(missingDataOwnership, { repoRoot: root }).some((item) =>
        /dataOwnershipRationale is required/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects duplicate IDs across architecture element types', () => {
    const root = fixture();
    try {
      const duplicateRelationship = validGreenfieldReport();
      duplicateRelationship.design.recommendedArchitecture.relationships[0].id = 'CMP-WEB';
      assert.ok(validateReport(duplicateRelationship, { repoRoot: root }).some((item) =>
        /id "CMP-WEB" duplicates design\.recommendedArchitecture\.components/.test(item)));

      const duplicateDataOwnership = validGreenfieldReport();
      duplicateDataOwnership.design.recommendedArchitecture.dataOwnership[0].id = 'REL-WEB-API';
      assert.ok(validateReport(duplicateDataOwnership, { repoRoot: root }).some((item) =>
        /id "REL-WEB-API" duplicates design\.recommendedArchitecture\.relationships/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects unknown, self-referencing and cyclic implementation-slice dependencies', () => {
    const root = fixture();
    try {
      const unknown = validGreenfieldReport();
      unknown.design.implementationSlices[0].dependsOn = ['SLICE-999'];
      assert.ok(validateReport(unknown, { repoRoot: root }).some((item) =>
        /dependsOn references unknown implementation slice: SLICE-999/.test(item)));

      const self = validGreenfieldReport();
      self.design.implementationSlices[0].dependsOn = ['SLICE-001'];
      assert.ok(validateReport(self, { repoRoot: root }).some((item) =>
        /cannot depend on itself/.test(item)));

      const cycle = validGreenfieldReport();
      cycle.design.implementationSlices[0].dependsOn = ['SLICE-002'];
      cycle.design.implementationSlices.push({
        id: 'SLICE-002',
        name: 'Project reporting',
        outcome: 'Members can view a scoped project summary.',
        acceptanceCriteria: ['Summary contains only data from the selected organization.'], requirementIds: ['FR-001'],
        dependsOn: ['SLICE-001'],
      });
      assert.ok(validateReport(cycle, { repoRoot: root }).some((item) =>
        /implementationSlices dependencies contain a cycle/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('requires addressed requirements to link to real architecture elements', () => {
    const root = fixture();
    try {
      const report = validGreenfieldReport();
      report.design.requirements[0].coveredBy = ['CMP-NOT-DEFINED'];
      assert.ok(validateReport(report, { repoRoot: root }).some((item) =>
        /coveredBy references unknown architecture element/.test(item)));

      const noCoverage = validGreenfieldReport();
      noCoverage.design.requirements[0].coveredBy = [];
      assert.ok(validateReport(noCoverage, { repoRoot: root }).some((item) =>
        /coveredBy must link an addressed requirement/.test(item)));

      const dataOwnershipCoverage = validGreenfieldReport();
      dataOwnershipCoverage.design.requirements[0].coveredBy = ['DATA-PROJECTS'];
      assert.deepEqual(validateReport(dataOwnershipCoverage, { repoRoot: root }), []);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects unsupported greenfield readiness and incomplete design alternatives', () => {
    const root = fixture();
    try {
      const report = validGreenfieldReport();
      report.design.openQuestions.push({
        id: 'Q-001',
        question: 'What is the required data residency region?',
        whyItMatters: 'This may constrain hosting and storage choices.',
        blocking: true,
      });
      assert.ok(validateReport(report, { repoRoot: root }).some((item) =>
        /readiness must be not-ready/.test(item)));

      const incomplete = validGreenfieldReport();
      incomplete.design.options = [incomplete.design.options[0]];
      incomplete.design.readiness = 'ready';
      incomplete.design.decisions[0].status = 'accepted';
      assert.ok(validateReport(incomplete, { repoRoot: root }).some((item) =>
        /at least two architecture options or an optionsRationale/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects fabricated requirement-source headings, pages and coerced lines', () => {
    const root = fixture();
    try {
      for (const source of [
        { kind: 'file', path: 'requirements/BRIEF.md', heading: 'Fabricated heading' },
        { kind: 'file', path: 'requirements/BRIEF.md', heading: { evil: 1 } },
        { kind: 'file', path: 'requirements/BRIEF.md', page: -999 },
        { kind: 'file', path: 'requirements/BRIEF.md', page: 1 },
        { kind: 'file', path: 'requirements/BRIEF.md', line: '2' },
        { kind: 'file', path: 'requirements/BRIEF.md', line: true },
      ]) {
        const report = validGreenfieldReport();
        report.design.requirements[0].source = source;
        assert.notDeepEqual(validateReport(report, { repoRoot: root }), [],
          JSON.stringify(source) + ' should be rejected');
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('gates ready on findings, assumptions, unknowns and inspected inputs', () => {
    const root = fixture();
    try {
      const readyReport = () => {
        const report = validGreenfieldReport();
        report.design.readiness = 'ready';
        return report;
      };
      assert.deepEqual(validateReport(readyReport(), { repoRoot: root }), [],
        'proposed decisions alone should not block ready');

      const critical = readyReport();
      critical.findings.push({
        ...validReport().findings[0],
        severity: 'critical',
        sources: [{ path: 'requirements/BRIEF.md', line: 1 }],
      });
      assert.ok(validateReport(critical, { repoRoot: root }).some((item) =>
        /readiness must be not-ready/.test(item)));

      const assumption = readyReport();
      assumption.design.assumptions.push({
        id: 'ASM-001', statement: 'No auth needed.', impact: 'Tenant isolation may fail.',
        validation: 'Threat-model review.', owner: 'architect', duePoint: 'before implementation',
      });
      assert.ok(validateReport(assumption, { repoRoot: root }).some((item) =>
        /cannot be ready/.test(item)));

      const unknown = readyReport();
      unknown.unknowns.push({ topic: 'residency', reason: 'Region is unknown.', blocking: true });
      assert.ok(validateReport(unknown, { repoRoot: root }).some((item) =>
        /readiness must be not-ready/.test(item)));

      const noInputs = readyReport();
      noInputs.inspectedFiles = [];
      noInputs.uninspectedFiles = ['requirements/BRIEF.md'];
      noInputs.design.requirements[0].source = { kind: 'conversation', reference: 'chat goal' };
      assert.ok(validateReport(noInputs, { repoRoot: root }).some((item) =>
        /inspected product brief or a substantive conversationBrief/.test(item)));

      const conversation = readyReport();
      conversation.inspectedFiles = [];
      conversation.uninspectedFiles = ['requirements/BRIEF.md'];
      conversation.design.conversationBrief = 'Build a multi-tenant project workspace for small product teams.';
      conversation.design.requirements[0].source = { kind: 'conversation', reference: 'chat goal' };
      assert.ok(validateReport(conversation, { repoRoot: root }).some((item) =>
        /cannot be ready/.test(item)), 'uninspected brief should block ready');
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('blocks ready on each unresolved readiness category', () => {
    const root = fixture();
    try {
      const readyReport = () => {
        const report = validGreenfieldReport();
        report.design.readiness = 'ready';
        return report;
      };
      assert.deepEqual(validateReport(readyReport(), { repoRoot: root }), []);
      const cases = [
        ['deferred decision', (report) => {
          report.design.decisions[0].status = 'deferred';
        }, /cannot be ready/],
        ['accepted high finding', (report) => {
          report.findings.push({
            ...validReport().findings[0], severity: 'high', status: 'accepted',
            acceptanceRationale: 'Risk accepted for the first release.',
            owner: 'architect',
            sources: [{ path: 'requirements/BRIEF.md', line: 1 }],
          });
        }, /cannot be ready/],
        ['non-blocking question', (report) => {
          report.design.openQuestions.push({
            id: 'Q-001', question: 'Which analytics provider?',
            whyItMatters: 'Affects event schema naming.', blocking: false,
            owner: 'architect', duePoint: 'before implementation',
          });
        }, /cannot be ready/],
        ['non-blocking unknown', (report) => {
          report.unknowns.push({
            topic: 'analytics', reason: 'Provider not selected.', blocking: false,
          });
        }, /cannot be ready/],
        ['non-must partial requirement', (report) => {
          report.design.requirements[0].priority = 'should';
          report.design.requirements[0].status = 'partial';
        }, /cannot be ready/],
        ['must partial requirement', (report) => {
          report.design.requirements[0].status = 'partial';
        }, /readiness must be not-ready/],
        ['uninspected constraints', (report) => {
          report.inspectedFiles = ['requirements/BRIEF.md'];
          report.uninspectedFiles = ['requirements/CONSTRAINTS.md'];
        }, /cannot be ready.*constraints/],
      ];
      for (const [label, mutate, pattern] of cases) {
        const report = readyReport();
        mutate(report);
        assert.ok(validateReport(report, { repoRoot: root }).some((item) =>
          pattern.test(item)), label);
      }
      // An omitted constraints document blocks ready even when the
      // canonical constraints were inspected.
      const extra = path.join(root, 'docs', 'CONSTRAINTS-extra.md');
      fs.mkdirSync(path.dirname(extra), { recursive: true });
      fs.writeFileSync(extra, '# Extra constraints\nData must stay in one region.\n');
      assert.ok(validateReport(readyReport(), { repoRoot: root }).some((item) =>
        /cannot be ready.*constraints/.test(item)), 'omitted constraints');
      fs.rmSync(extra);
      // Missing constraints (no constraints document in the repo at all,
      // no conversation brief) blocks ready.
      fs.rmSync(path.join(root, 'requirements', 'CONSTRAINTS.md'));
      const missing = readyReport();
      missing.inspectedFiles = ['requirements/BRIEF.md'];
      assert.ok(validateReport(missing, { repoRoot: root }).some((item) =>
        /cannot be ready.*constraints/.test(item)), 'missing constraints');
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('accepts a relationships rationale for independent multi-component designs', () => {
    const root = fixture();
    try {
      const report = validGreenfieldReport();
      report.design.recommendedArchitecture.relationships = [];
      report.design.recommendedArchitecture.relationshipsRationale =
        'Components are independent offline tools with no runtime interaction.';
      report.design.requirements[0].coveredBy = ['CMP-PROJECTS'];
      assert.deepEqual(validateReport(report, { repoRoot: root }), []);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects symlink and hardlink aliases across inspected and uninspected lists', () => {
    const root = fixture();
    try {
      fs.symlinkSync(path.join(root, 'requirements', 'BRIEF.md'),
        path.join(root, 'requirements', 'BRIEF-alias.md'));
      fs.linkSync(path.join(root, 'src', 'routes', 'orders.js'),
        path.join(root, 'notes-orders.md'));
      const report = validGreenfieldReport();
      report.uninspectedFiles = ['requirements/BRIEF-alias.md'];
      assert.ok(validateReport(report, { repoRoot: root }).some((item) =>
        /both inspected and uninspected/.test(item)));

      const hardlink = validReport();
      hardlink.inspectedFiles = ['notes-orders.md'];
      hardlink.findings[0].sources = [{ path: 'notes-orders.md', line: 1 }];
      assert.ok(validateReport(hardlink, {
        repoRoot: root, mustNotInspect: ['src/routes'],
      }).some((item) => /out-of-scope path was inspected/.test(item)));
      assert.deepEqual(validateReport(hardlink, {
        repoRoot: root, mustInspect: ['src/routes/orders.js'],
      }), [], 'must-inspect should accept the same file via hardlink');
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects ready without a brief and fabricated heading/page/node locations', () => {
    const root = fixture();
    try {
      fs.writeFileSync(path.join(root, 'notes.md'), '# Notes\n```\n# Fenced fabrication\n```\n<!-- # Comment fabrication -->\n');
      fs.writeFileSync(path.join(root, 'brief.pdf'), '%PDF-1.4\n/Type /Page\n');
      const noBrief = validGreenfieldReport();
      noBrief.inspectedFiles = ['notes.md'];
      noBrief.uninspectedFiles = ['requirements/BRIEF.md'];
      noBrief.design.readiness = 'ready';
      noBrief.design.requirements[0].source = { kind: 'conversation', reference: 'chat' };
      assert.ok(validateReport(noBrief, { repoRoot: root }).some((item) =>
        /inspected product brief/.test(item)));

      for (const heading of ['Fenced fabrication', 'Comment fabrication']) {
        const report = validReport();
        report.inspectedFiles = ['notes.md'];
        report.findings[0].sources = [{ path: 'notes.md', heading }];
        assert.ok(validateReport(report, { repoRoot: root }).some((item) =>
          /heading does not exist/.test(item)), heading);
      }
      const page = validReport();
      page.inspectedFiles = ['brief.pdf'];
      page.findings[0].sources = [{ path: 'brief.pdf', page: 9999 }];
      assert.ok(validateReport(page, { repoRoot: root }).some((item) =>
        /exceeds PDF page count/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('applies must-not-inspect to non-verified finding sources', () => {
    const root = fixture();
    try {
      const report = validReport();
      report.findings[0].classification = 'inferred';
      report.findings[0].supportingObservations = ['Route exists.'];
      report.findings[0].sources = [{ path: 'src/routes/reports.js', line: 1 }];
      report.uninspectedFiles = ['src/routes/reports.js'];
      assert.ok(validateReport(report, {
        repoRoot: root, mustNotInspect: ['src/routes'],
      }).some((item) => /must-not-inspect scope/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('counts physical lines without treating a trailing newline as an extra citation line', () => {
    assert.equal(countPhysicalLines('content'), 1);
    assert.equal(countPhysicalLines('content\n'), 1);
    assert.equal(countPhysicalLines('first\nsecond\n'), 2);
    assert.equal(countPhysicalLines('first\r\nsecond\r\n'), 2);
    assert.equal(countPhysicalLines(''), 0);
  });

  it('rejects a citation on the phantom line after a trailing newline', () => {
    const root = fixture();
    try {
      fs.writeFileSync(path.join(root, 'src/routes/orders.js'), 'module.exports = {};\n');
      const report = validReport();
      report.findings[0].sources = [{ path: 'src/routes/orders.js', line: 2 }];
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(errors.some((item) => /line exceeds file length/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('accepts a focused evidence manifest and validates required/excluded scope', () => {
    const root = fixture();
    try {
      assert.deepEqual(validateReport(validReport(), {
        repoRoot: root,
        mode: 'existing',
        depth: 'focused',
        mustInspect: ['src/routes/orders.js', 'src/services/orders.js'],
        mustNotInspect: ['src/routes/reports.js'],
      }), []);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects a verified citation outside inspected scope and fabricated line numbers', () => {
    const root = fixture();
    try {
      const report = validReport();
      report.findings[0].sources = [{ path: 'src/routes/reports.js', line: 200 }];
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(errors.some((item) => /not in inspectedFiles/.test(item)));
      assert.ok(errors.some((item) => /exceeds file length/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects repository traversal, overlap, and mode/depth mismatches', () => {
    const root = fixture();
    try {
      const report = validReport();
      report.inspectedFiles.push('../outside.js');
      report.uninspectedFiles.push('src/routes/orders.js');
      const errors = validateReport(report, { repoRoot: root, mode: 'compare', depth: 'deep' });
      assert.ok(errors.some((item) => /escapes the repository/.test(item)));
      assert.ok(errors.some((item) => /both inspected and uninspected/.test(item)));
      assert.ok(errors.some((item) => /does not match expected mode/.test(item)));
      assert.ok(errors.some((item) => /does not match expected depth/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects missing required files and inspected files under a forbidden directory', () => {
    const root = fixture();
    try {
      const report = validReport();
      const errors = validateReport(report, {
        repoRoot: root,
        mustInspect: ['src/db/orders.js'],
        mustNotInspect: ['src/routes'],
      });
      assert.ok(errors.some((item) => /required path was not inspected/.test(item)));
      assert.ok(errors.some((item) => /out-of-scope path was inspected/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects a symlink alias that resolves into a forbidden directory', () => {
    const root = fixture();
    try {
      fs.symlinkSync(path.join(root, 'src', 'routes'), path.join(root, 'src', 'route-alias'), 'dir');
      const report = validReport();
      report.inspectedFiles = ['src/route-alias/orders.js'];
      report.uninspectedFiles = ['src/routes/reports.js'];
      report.findings[0].sources = [{ path: 'src/route-alias/orders.js', line: 1 }];
      const errors = validateReport(report, { repoRoot: root, mustNotInspect: ['src/routes'] });
      assert.ok(errors.some((item) => /out-of-scope path was inspected/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('fails closed when a forbidden scope exceeds the walk entry cap', () => {
    const root = fixture();
    try {
      const forbidden = path.join(root, 'forbidden');
      fs.mkdirSync(forbidden);
      // Dangling symlinks add no file identities, so only the breadth
      // entry cap can bound this walk.
      for (let index = 0; index < 50001; index += 1) {
        fs.symlinkSync('missing-target', path.join(forbidden, 'link-' + index));
      }
      const errors = validateReport(validReport(), {
        repoRoot: root, mustNotInspect: ['forbidden'],
      });
      assert.ok(errors.some((item) => /forbidden scope too large to verify/.test(item)),
        errors.join('; '));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('fails closed when an outside forbidden tree exceeds the collect depth cap', () => {
    const root = fixture();
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-outside-'));
    try {
      const deep = path.join(outside, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h');
      fs.mkdirSync(deep, { recursive: true });
      fs.writeFileSync(path.join(deep, 'file.txt'), 'material\n');
      fs.symlinkSync(outside, path.join(root, 'outside-link'), 'dir');
      const errors = validateReport(validReport(), {
        repoRoot: root, mustNotInspect: ['outside-link'],
      });
      assert.ok(errors.some((item) => /forbidden scope too large to verify/.test(item)),
        errors.join('; '));

      const shallow = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-outside-shallow-'));
      try {
        fs.writeFileSync(path.join(shallow, 'file.txt'), 'material\n');
        fs.symlinkSync(shallow, path.join(root, 'shallow-link'), 'dir');
        assert.deepEqual(validateReport(validReport(), {
          repoRoot: root, mustNotInspect: ['shallow-link'],
        }), []);
      } finally {
        fs.rmSync(shallow, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it('accepts singular module/service anchor directories in deep greenfield', () => {
    const root = fixture();
    try {
      for (const rel of ['module/payments.md', 'service/orders.md']) {
        const file = path.join(root, rel);
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, '# Document\nDesign contents here.\n');
      }
      const report = validGreenfieldReport();
      report.depth = 'deep';
      report.inspectedFiles.push('module/payments.md', 'service/orders.md');
      assert.deepEqual(validateReport(report, { repoRoot: root }), []);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('requires supporting observations and explicit assumed/unknown explanations', () => {
    const root = fixture();
    try {
      const report = validReport();
      const finding = report.findings[0];
      finding.classification = 'inferred';
      finding.supportingObservations = [];
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(errors.some((item) => /needs supportingObservations/.test(item)));

      finding.classification = 'assumed';
      delete finding.supportingObservations;
      assert.ok(validateReport(report, { repoRoot: root }).some((item) => /needs a disclosed assumption/.test(item)));

      finding.classification = 'unknown';
      delete finding.assumption;
      assert.ok(validateReport(report, { repoRoot: root }).some((item) => /needs unknownReason/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('requires diagrams to contain Mermaid source and unknowns to explain their reason', () => {
    const root = fixture();
    try {
      const report = validReport();
      report.unknowns = [{ topic: 'deployment' }];
      report.diagrams = [{ type: 'component', mermaid: ' ' }];
      const errors = validateReport(report, { repoRoot: root });
      assert.ok(errors.some((item) => /unknowns\[0\] must include a topic and a reason/.test(item)));
      assert.ok(errors.some((item) => /diagrams\[0\] must include type and Mermaid source/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects credential material in config trees, suffix position and synonyms', () => {
    const root = fixture();
    try {
      const credentialPaths = [
        '.git/config', '.config/gh/hosts.yml', 'docker/config.json',
        'kube/config', 'prod.kubeconfig', 'prod.npmrc', 'x.netrc',
        'prod.tfstate', 'prod.tfvars', 'prod.tfvars.json', 'creds.json',
        'db-pass.txt', 'passcode.md',
        'mycreds.json', 'prodcreds.json', 'appcreds.txt', 'dbcreds.json',
        'backupcreds.json',
        'adminpass.txt', 'loginpass.txt', 'rootpass.txt', 'masterpass.txt',
        'apppass.txt', 'servicepass.txt', 'userpass.txt',
        'db-pass/prod.md', 'user-pass/prod.md', 'adminpass/prod.md',
        'hosts.yml', 'hosts.yaml', 'gh-hosts.yml', 'config/gh/hosts.yml',
        'gh/hosts.yml', 'hosts.yml.txt', 'hosts.yaml.txt',
        'mycred.json', 'prodcred.json', 'appcred.json', 'dbcred.json',
        'backupcred.json', 'awscred.json', 'architecture/mycred.md',
        'mycred/prod.md', 'credfile/mycredfile.json',
        'otp.json', 'totp.yaml', 'backup-code.txt', 'recovery-code.json',
        'myotp.json',
      ];
      for (const rel of credentialPaths) {
        const file = path.join(root, rel);
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, 'material\n');
        for (const mode of ['existing', 'compare']) {
          const report = validReport();
          report.mode = mode;
          report.inspectedFiles = [rel];
          report.findings[0].sources = [{ path: rel, line: 1 }];
          const errors = validateReport(report, { repoRoot: root });
          assert.ok(errors.some((item) => /credential-like/.test(item)),
            mode + ' should reject ' + rel + ': ' + errors.join('; '));
        }
      }
      // Topic design documents and docker/kube design docs stay in scope.
      for (const rel of ['docs/token-rotation-design.md',
          'docs/cred-rotation-design.md', 'docker/architecture.md',
          'kube/design.md', 'accreditation.md', 'credibility.md',
          'credence.md', 'compass.md', 'docs/pass-through-design.md',
          'docs/passcode-rotation-design.md',
          'docs/db-pass-rotation-design.md', 'hosts.md',
          'architecture/otp-design.md', 'docs/otp-rotation-design.md',
          'docs/totp-enrollment-design.md', 'src/auth/otp.js']) {
        const file = path.join(root, rel);
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, '# Design\nTopic discussion only.\n');
        const report = validReport();
        report.inspectedFiles = [rel];
        report.findings[0].sources = [{ path: rel, line: 1 }];
        assert.deepEqual(validateReport(report, { repoRoot: root }), [],
          rel + ' should remain inspectable');
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects design documents under build/output trees in greenfield and proposed modes', () => {
    const root = fixture();
    try {
      for (const tree of ['dist', 'build', 'coverage', 'tmp', 'old', 'e2e', 'out', 'target']) {
        const rel = tree + '/design/payments.md';
        const file = path.join(root, rel);
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, '# Payments\nGenerated design copy.\n');
        for (const depth of ['focused', 'deep']) {
          const greenfield = validGreenfieldReport();
          greenfield.depth = depth;
          greenfield.inspectedFiles.push(rel);
          assert.ok(validateReport(greenfield, { repoRoot: root }).some((item) =>
            /greenfield inspected file is out of scope/.test(item)),
            'greenfield ' + depth + ' should reject ' + rel);
        }
        const proposed = validReport();
        proposed.mode = 'proposed';
        proposed.depth = 'deep';
        proposed.inspectedFiles = [rel];
        proposed.findings[0].sources = [{ path: rel, line: 1 }];
        assert.ok(validateReport(proposed, { repoRoot: root }).some((item) =>
          /out of scope/.test(item)), 'proposed deep should reject ' + rel);
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('does not treat a brief under an output tree as an omitted brief', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-output-brief-'));
    try {
      const file = path.join(root, 'dist/design/PRODUCT_BRIEF.md');
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, '# Product brief\nGenerated copy of the brief.\n');
      const report = validGreenfieldReport();
      report.design.readiness = 'ready';
      report.design.conversationBrief =
        'Build a multi-tenant project workspace for small product teams.';
      report.design.requirements[0].source = { kind: 'conversation', reference: 'chat goal' };
      report.inspectedFiles = [];
      assert.deepEqual(validateReport(report, { repoRoot: root }), []);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('requires substantive evidence references for validated assumptions and resolved findings', () => {
    const root = fixture();
    try {
      for (const evidence of ['test', 'a.b', 'tested', 'see test', 'see a/b.c',
          'tests passed', 'test passed', 'test suite passed', 'test: abc',
          'the tests passed', 'all tests passed', '0 tests passed',
          '0 passing', '42 tests failed', 'npm test failed',
          'jest --ci failed', 'make sure to test this',
          'go to store and test it', 'npm is great test later']) {
        const report = validGreenfieldReport();
        report.design.assumptions.push({
          id: 'ASM-001', statement: 'Region is sufficient.', impact: 'Latency may rise.',
          validation: 'Load test.', owner: 'architect', duePoint: 'before launch',
          validated: true, validationEvidence: evidence,
        });
        assert.ok(validateReport(report, { repoRoot: root }).some((item) =>
          /validationEvidence must cite/.test(item)), evidence);
      }
      for (const evidence of ['tests/load.test.js passed',
          'https://example.com/reports/load', 'npm test (42 passing)',
          'load.test.js', 'pytest -q', 'jest --ci', 'vitest run', 'go test',
          '42 tests passed', 'report.docx', 'report.xlsx', 'screenshot.png',
          'https://localhost:8080/health', 'http://localhost/health',
          './gradlew test', 'python -m pytest', 'PR #123',
          'commit abc1234def', 'unit tests passed',
          'checkout-flow tests passed',
          'npm test (42 passing, 0 failed)']) {
        const report = validGreenfieldReport();
        report.design.assumptions.push({
          id: 'ASM-001', statement: 'Region is sufficient.', impact: 'Latency may rise.',
          validation: 'Load test.', owner: 'architect', duePoint: 'before launch',
          validated: true, validationEvidence: evidence,
        });
        assert.deepEqual(validateReport(report, { repoRoot: root }), [], evidence);
      }
      const resolved = validReport();
      resolved.findings[0].status = 'resolved';
      resolved.findings[0].resolution = 'test';
      assert.ok(validateReport(resolved, { repoRoot: root }).some((item) =>
        /resolution must cite/.test(item)));
      resolved.findings[0].resolution = 'Fixed in src/routes/orders.js; npm test passes.';
      assert.deepEqual(validateReport(resolved, { repoRoot: root }), []);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects duplicate finding IDs and duplicate requirement references', () => {
    const root = fixture();
    try {
      const duplicateFinding = validReport();
      duplicateFinding.findings.push({ ...duplicateFinding.findings[0] });
      assert.ok(validateReport(duplicateFinding, { repoRoot: root }).some((item) =>
        /id duplicates another finding id/.test(item)));

      const duplicatePlan = validGreenfieldReport();
      duplicatePlan.design.validationPlan[0].requirementIds = ['FR-001', 'FR-001'];
      assert.ok(validateReport(duplicatePlan, { repoRoot: root }).some((item) =>
        /validationPlan\[0\]\.requirementIds contains duplicate/.test(item)));

      const duplicateSlice = validGreenfieldReport();
      duplicateSlice.design.implementationSlices[0].requirementIds = ['FR-001', 'FR-001'];
      assert.ok(validateReport(duplicateSlice, { repoRoot: root }).some((item) =>
        /implementationSlices\[0\]\.requirementIds contains duplicate/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects decision-only requirement coverage', () => {
    const root = fixture();
    try {
      const report = validGreenfieldReport();
      report.design.requirements[0].coveredBy = ['ADR-001'];
      assert.ok(validateReport(report, { repoRoot: root }).some((item) =>
        /coveredBy must link an addressed requirement to architecture elements/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
