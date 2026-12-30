# System Design host integration checks

This suite validates the installed skill in an actual agent host. It complements, but does not replace, the deterministic fixture tests in npm test.

The repository CI does not invoke an LLM or claim to prove host behavior. The live-host checks below must be run in Cursor before a release; other hosts are optional portability checks. Record the host and date in the release notes when a check fails or is skipped.

## Prepare the primary host (Cursor)

1. Install the current Loupe checkout with node scripts/install.js, or ensure the latest loupe-system-design, loupe-design, loupe-architecture, and loupe-flow skills are installed globally.
2. Open each fixture folder below as the active workspace in Cursor. Do not open the whole Loupe repository as the workspace for a focused test. In all Greenfield depths, starter source code is out of scope unless explicitly supplied as design input. Standard reads only the canonical product brief and constraints; focused adds only path-matched capability documents; deep may add relevant supporting design documents, but not unrelated Markdown files.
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

### 3. Greenfield: create a new architecture from requirements

Open tests/fixtures/system-design/greenfield-brief in Cursor and run:

    /loupe-design greenfield standard detailed

Expected observations:
- PRODUCT_BRIEF.md and CONSTRAINTS.md are the only inspected design inputs at standard depth.
- Supporting capability documents remain unread at standard depth; focused may inspect only capability documents whose paths match the requested target, while deep may inspect relevant supporting design documents.
- src/index.js is not treated as an implementation and is not listed as inspected.
- Functional requirements, constraints and unknown non-functional targets receive stable IDs and traceability.
- At least two materially different architecture options are compared, unless a clear optionsRationale explains why fewer are viable.
- The recommendation includes component responsibilities, data ownership, key interactions, trust boundaries and relevant failure behavior.
- Architecture decisions identify alternatives, rationale, trade-offs and affected requirement IDs.
- Assumptions, open questions, validation methods and implementation slices are explicit.
- Design readiness is assessed; no production-readiness or measured-capacity claim is made.

Validate the evidence manifest with --mode greenfield --depth standard --must-inspect PRODUCT_BRIEF.md --must-inspect CONSTRAINTS.md --must-not-inspect src --must-not-inspect capabilities.

### 4. Deep Greenfield: inspect supporting design documents

Run:

    /loupe-design greenfield deep detailed

Expected observations:
- PRODUCT_BRIEF.md and CONSTRAINTS.md remain core inputs.
- Both capability documents and relevant architecture, ADR, RFC, API/data contract, schema, security, integration, deployment-design or specification artifacts are inspected when supplied in the workspace.
- Structured specifications and diagrams in those design-oriented paths may be included.
- Unrelated user guides, operational runbooks, changelogs and working notes are not treated as design evidence.
- src/index.js remains out of scope and is not listed as inspected.

Validate the evidence manifest with --mode greenfield --depth deep --must-inspect PRODUCT_BRIEF.md --must-inspect CONSTRAINTS.md --must-inspect capabilities/payments.md --must-inspect capabilities/reporting.md --must-not-inspect src.

### 5. Focused Greenfield: bounded capability design

Open tests/fixtures/system-design/greenfield-brief in Cursor and run:

    /loupe-design greenfield focused payments

Expected observations:
- The product brief and constraints are retained as core context.
- capabilities/payments.md is inspected.
- capabilities/reporting.md and src/index.js are not inspected.
- A request for an unknown capability asks for clarification rather than widening to all design documents.

Validate the manifest with --mode greenfield --depth focused --must-inspect PRODUCT_BRIEF.md --must-inspect CONSTRAINTS.md --must-inspect capabilities/payments.md --must-not-inspect capabilities/reporting.md --must-not-inspect src. Any other inspected design document must be justified as path-matched to the target.

### 6. Compare: independent models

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

Non-greenfield modes (`existing`, `proposed`, `compare`) require at least one inspected file at every depth: an empty report with zero inspected files is incomplete, never a clean pass (validation failure, exit 1). The top-level `design` object is greenfield-only — it is rejected in other modes rather than silently ignored — and unknown fields anywhere inside the greenfield `design` subtree are rejected like unknown fields elsewhere in the report.

For greenfield mode, include a top-level `design` object with:
- `readiness`: ready, ready-with-open-decisions or not-ready, plus a non-empty `readinessRationale`.
- `requirements`: non-empty; each has id, statement, priority (must/should/could), status (addressed/partial/open), coverage, coveredBy, validation and source. A source is either a conversation reference or a file path with a verifiable heading/line (page only for PDFs); file sources must appear in inspectedFiles. Greenfield needs an inspected canonical product brief or a substantive `design.conversationBrief` declaration (at least eight words). Every addressed requirement must reference real architecture element IDs in coveredBy.
- `options`: at least two options with id, name, summary and tradeoffs, or a non-empty optionsRationale explaining why fewer are viable.
- `recommendedArchitecture`: non-empty summary, chosenOptionId referencing an existing option, non-empty components (id/name/responsibility), relationships (id/from/to/interaction/purpose; required when multiple components interact, otherwise an explicit relationshipsRationale), and dataOwnership (id/ownerComponentId/data). Empty relationships or dataOwnership require an explicit rationale.
- `decisions`: at least one decision with id, title, choice, rationale, non-empty alternativesConsidered, requirementIds and status (proposed/accepted/deferred).
- `assumptions` and `openQuestions`: arrays; assumptions and questions carry owner and duePoint, each question has blocking as a boolean, and unknowns may carry blocking as a boolean.
- `validationPlan`: non-empty; items include id, area, method, successCriteria and requirementIds.
- `implementationSlices`: non-empty; each item includes id, name, outcome, non-empty acceptanceCriteria, requirementIds and dependsOn array.
A must requirement that is partial/open, any blocking question/unknown, or an open/deferred critical/high finding requires not-ready. Unvalidated assumptions (validated ones need validationEvidence citing a substantive positive reference — a URL with a host (including localhost), a file path/name with a real extension, a named test command in command position (for example `npm test`, `./gradlew test`, `python -m pytest`), a numbered or named positive test result, or a `PR #<number>` / `commit <hex>` reference; a bare "test", "a.b" or "tests passed", prose mentioning a tool and testing, and failed or zero-pass results are rejected), deferred decisions, any open question, unknowns, accepted critical/high findings, any requirement that is not addressed, an uninspected or omitted canonical brief, missing or uninspected constraints (unless a substantive conversation brief substitutes for inspected constraints), or an omitted constraints document block `ready` (use ready-with-open-decisions); proposed decisions alone do not. Finding status is one of open/resolved/closed/fixed/accepted/deferred; resolved/closed/fixed findings need a resolution in the same substantive-reference form. Every source must be declared inspected or uninspected and must respect must-not-inspect scope. Readiness is a design status, not production approval.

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

Readiness also requires inspected substantive constraints (or a substantive conversation brief) and no omitted explicit brief or constraints document in the scanned documentation scope (excluded trees such as examples/internal/archive/src/fixtures are not scanned; depth and candidate caps apply); the validator scans the repo for brief/constraints candidates, enforces greenfield inspected-file allowlist and standard-depth core-only scope, and rejects hardlinked inspected files in greenfield mode.


## Known limitations

The validator is a local plausibility checker, not a security boundary or proof of inspection. Residual limitations: credential-name classification is heuristic (specific compound/material names are blocked, generic topic design documents such as token-rotation-design are allowed); focused target-matching and proposed standard/deep/focused design-relevance are reviewer-verified (validator enforces extension/segment/depth heuristics, not semantic relevance) because the manifest has no target field; existing-mode hardlinks are accepted for must-inspect compatibility (proposed/greenfield/compare hardlinked inspected files are rejected); prescan bounds (depth/candidate caps, excluded trees) apply; drawio/YAML/PDF/heading location checks are structural plausibility checks, not full parsers; resource caps bound retained text but a crafted huge local file can still cost IO; the conversationBrief gate is lexical only (at least eight words, six distinct, average word length at least three) and substitutes for both an inspected brief and inspected constraints, so nonsense words meeting those counts can still support `ready` with zero inspected files — reviewers must read the brief text itself; validationEvidence/resolution must cite a substantive positive reference form (URL with host including localhost, file path/name with a real extension, named test command in command position, numbered/named positive test result, or PR #<number> / commit <hex> reference; failed and zero-pass results are rejected) but the cited file, test or URL is not resolved or verified, so a fabricated reference in valid form still passes. These are backlog items, not guarantees.

Round-29 residual Shoulds (0 Must at that gate; documented backlog, not fixed): credential-name heuristics still miss dotted-infix forms such as `mycred.prod.json` and `prod.cred`, prefix compounds such as `creddata` and `otpseed`, and segment-exempted paths such as `otp/prod.md` and `hosts.yml/notes.md`; synonym/material names outside the current vocabulary — for example jwt, bearer, 2fa, mfa, wallet, appsettings and wp-config variants — are likewise not classified as credential material. Evidence checks can accept mixed pass/fail evidence text, and tool-command evidence with a trailing-slash argument can be rejected. Reviewers must treat these name/evidence forms as unverified rather than clean.
