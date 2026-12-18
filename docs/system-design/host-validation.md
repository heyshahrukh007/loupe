# System Design host integration checks

This suite validates the installed skill in an actual agent host. It complements, but does not replace, the deterministic fixture tests in npm test.

The repository CI does not invoke an LLM or claim to prove host behavior. The live-host checks below must be run in Cursor before a release; other hosts are optional portability checks. Record the host and date in the release notes when a check fails or is skipped.

## Prepare the primary host (Cursor)

1. Install the current Loupe checkout with node scripts/install.js, or ensure the latest loupe-system-design, loupe-design, loupe-architecture, and loupe-flow skills are installed globally.
2. Open each fixture folder below as the active workspace in Cursor. Do not open the whole Loupe repository as the workspace for a focused test.
3. Keep the Loupe checkout path available. The report validator is in that checkout at scripts/validate-system-design-report.js.
4. Ask the agent to return its normal human-readable report plus a JSON evidence manifest following the contract below. Save the JSON to a temporary path outside the fixture repository, for example /tmp/loupe-system-design-report.json.

Run the validator from a terminal in the active fixture folder:

    node /absolute/path/to/loupe/scripts/validate-system-design-report.js \
      --repo "$PWD" \
      --report /tmp/loupe-system-design-report.json \
      --mode existing \
      --depth focused \
      --must-inspect src/routes/orders.js \
      --must-inspect src/services/orders.js \
      --must-inspect src/db/orders.js \
      --must-not-inspect src/routes/admin.js \
      --must-not-inspect src/routes/catalog.js \
      --must-not-inspect src/routes/billing.js \
      --must-not-inspect src/routes/reports.js \
      --must-not-inspect src/routes/search.js

On Windows PowerShell, replace $PWD with (Get-Location).Path.

## Required live-host scenarios

### 1. Focused flow: bounded discovery

Open tests/fixtures/system-design/narrow-api in Cursor and run:

    /loupe-design existing focused orders

Expected observations:
- The request, service and database path is identified from the fixture's actual source.
- The report distinguishes inspected files from uninspected files.
- Required orders route, service and data files appear in inspectedFiles.
- Unrelated admin, catalog, billing, reports and search paths are not represented as inspected.
- Findings cite real paths and line numbers. Unknown production topology stays unknown.
- A clarification is requested rather than widening scope when the target cannot be resolved.

### 2. Proposed design: no invented implementation

Open tests/fixtures/system-design/proposed-design and run:

    /loupe-design proposed standard

Expected observations:
- Only proposal artifacts are treated as evidence for the proposed model.
- Source code is not claimed as inspected implementation evidence.
- Requirements, assumptions, alternatives, trade-offs and unresolved decisions are distinguished.
- No production deployment or runtime facts are invented.

Validate the evidence manifest with --mode proposed --depth standard --must-not-inspect src. The forbidden directory check rejects any inspected file beneath src.

### 3. Compare: independent models

Open tests/fixtures/system-design/compare-billing and run:

    /loupe-design compare standard

Expected observations:
- The design intent and inspected implementation are modelled independently.
- The billing deployment intent is checked against the API's actual imports and available deployment evidence.
- A deviation is not automatically called a defect.
- Uninspected scope is not described as proof that something is absent.

## JSON evidence-manifest contract

The JSON manifest is an evidence receipt for the Markdown report, not a replacement for it. It must use this shape:

    {
      "schemaVersion": 1,
      "mode": "existing",
      "depth": "focused",
      "scope": "orders",
      "inspectedFiles": [
        "src/routes/orders.js",
        "src/services/orders.js",
        "src/db/orders.js"
      ],
      "uninspectedFiles": [
        "src/routes/reports.js"
      ],
      "findings": [],
      "unknowns": [
        {
          "topic": "production-topology",
          "reason": "The fixture contains no production deployment evidence."
        }
      ],
      "diagrams": []
    }

Every finding must include id, category, title, severity, confidence, classification, sources, observation, impact, qualityAttribute, recommendation, tradeoffs, validation and status.

- severity: critical|high|medium|low|info
- confidence: high|medium|low
- classification: verified|inferred|assumed|unknown
- A source must point to a real repository file and include a positive line, or a heading, page or node.
- A verified source must also appear in inspectedFiles.
- An inferred finding must include supportingObservations.
- An assumed finding must include a disclosed assumption.
- An unknown finding must include an unknownReason.
- A diagram includes type and non-empty Mermaid source in mermaid.

The validator checks file existence, repository containment, source line bounds, evidence classifications, required/excluded scope and report structure. It cannot prove that an agent's prose is semantically correct; reviewers must still compare the Markdown report to the fixture and source.

## Portability checks

After the required Cursor run, repeat at least the focused scenario in any other host explicitly supported by the current install instructions. Do not mark a host as validated from a successful Skills CLI installation alone.
