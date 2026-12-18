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
    ['requirements/BRIEF.md', '# Product brief\nThe system manages organizations and projects.\n'],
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
    inspectedFiles: ['requirements/BRIEF.md'],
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
        successCriteria: 'A user cannot access another organization\'s project without membership.',
      }],
      implementationSlices: [{
        id: 'SLICE-001',
        name: 'Organization and project foundation',
        outcome: 'Users can create an organization and a project inside it.',
        acceptanceCriteria: ['Project is scoped to its organization.', 'Unauthorized cross-tenant access is rejected.'],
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
        acceptanceCriteria: ['Summary contains only data from the selected organization.'],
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
      assert.ok(errors.some((item) => /unknowns\[0\] must include a reason/.test(item)));
      assert.ok(errors.some((item) => /diagrams\[0\] must include type and Mermaid source/.test(item)));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
