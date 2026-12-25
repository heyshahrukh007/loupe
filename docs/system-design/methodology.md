# Loupe System Design methodology

Loupe System Design reconstructs, evaluates, compares, or creates software architecture from source repositories and supplied design artifacts. It supports existing, proposed, greenfield and compare modes.

Mode, analysis depth, and report level are independent. Default depth is **standard**. Default report is **standard**.

## Principles

- Evidence before conclusions; requirements before technology selection.
- Trade-offs before recommendations.
- Explicit uncertainty rather than invented details.
- Read-only by default.
- Reuse existing Loupe domain skills rather than duplicating them.
- Inspect the smallest scope that can still support an accurate conclusion.
- Separate a design proposal from verified implementation and production evidence.

## Modes

**Existing:** inspect repository structure, runtime wiring, data access, communication, infrastructure and operations only as far as the selected depth requires. Do not invent a proposed design.

**Proposed:** evaluate or critique an architecture already described in PRDs, RFCs, diagrams or briefs. Extract its requirements, assumptions, design choices and unresolved decisions. Do not silently replace the proposal with a different architecture and do not claim it is implemented.

**Greenfield:** create a new architecture from the product goal, requirements and constraints when no existing implementation or selected architecture is the subject. Follow [greenfield-design](../../skills/loupe-system-design/references/greenfield-design.md). Build a requirement register, identify material NFR gaps, compare viable options, recommend a design, record decisions and assumptions, check requirement coverage, assign design readiness, and provide validation and implementation slices. Do not treat absent source code as implementation evidence.

**Compare:** build proposed and actual models independently; reconcile components, data ownership, communication, deployment and requirements. Reuse inspected implementation evidence instead of rediscovering the repository. A deviation is not automatically a defect.

If mode or scope is ambiguous, ask one concise question. Greenfield asks for the product goal only when it is missing from both the conversation and supplied artifacts.

## Depth

**Focused:** start from a named API, component, module, service, flow, or bounded design area. Trace that path and its direct dependencies. Skip unrelated docs and infrastructure. Disclose uninspected dependencies. In greenfield mode, focus on the named product capability or bounded domain and state which wider architecture concerns are deferred. Greenfield focused discovery uses the canonical brief and constraints plus target-matching capability paths only; it does not search every document's contents to locate a target.

**Standard:** architecture docs and structure, major components and boundaries, relevant data ownership and critical flows, relevant infrastructure and integrations, applicable quality attributes, useful diagrams, prioritized findings. In greenfield mode, include requirements, alternatives, recommended blueprint, major decisions, key unknowns and an implementation/validation outline. Standard Greenfield input selection uses only the canonical product brief and constraints; focused adds only capability documents identified by the requested path; deep adds supporting artifacts in architecture/design, ADR/RFC, requirements/specification, API/contract, data-model/schema, domain/capability, integration-design, event-design, security/threat-model or deployment/infrastructure-design paths, plus explicitly named architecture, API, data-model, security, ADR/RFC or specification artifacts. Relevant structured specs and diagrams can be included. A Markdown extension alone does not qualify a document as design input.

**Deep:** broad discovery of services, data, integrations, infrastructure, deployment, observability, scale, reliability, operations, bottlenecks, and failure boundaries where applicable, plus alternatives, migration implications, and a validation strategy. In greenfield mode, add detailed component/data/API/event design, security and trust boundaries, failure behavior, deployment/operations, cost drivers and acceptance tests where requirements support them.

The same existing-system request must inspect less at focused than at standard, and not more at standard than at deep. Depth is independent of mode and report level.

`/loupe-flow` defaults to focused. `/loupe-architecture` defaults to existing + standard. Do not force deep analysis unless the user asks or a material unknown blocks a correct conclusion.

## Token efficiency

Discovery is staged: structure and docs first, then only the surfaces the request implies, then relevant dependency tracing. References load by task. One in-session evidence inventory is reused for mapping, flows, evaluation, compare, and the report. Reports use summary, standard, or detailed shape and should not repeat the same evidence.

Prompt instructions cannot force a host to skip file reads. A host that auto-opens every linked reference can still over-read. This repository does not measure token counts, and it does not claim exact savings.

CI uses a deterministic fixture evaluator (`tests/system-design-behavior.test.js`) for inspection scope, evidence classification, modes, and report shape. It does not call an LLM or an external evaluation service. Agent behavior on a live host can still differ from that evaluator.

## Evidence and design status

For existing-system analysis, verified, inferred, assumed and unknown have distinct meanings. Every finding separates severity (impact) from confidence (evidence strength). Uninspected items are not verified.

For greenfield, requirements and supplied constraints are inputs; architecture choices are proposals. Distinguish supplied, derived, assumed and unknown inputs. Mark decisions proposed, accepted or deferred. Never label a proposed component, API, schema, deployment or diagram as verified implementation.

Design readiness is not production readiness:
- **ready** means requirements needed for the stated next step are sufficiently clear, the brief (and constraints, unless a substantive conversation brief substitutes) was inspected or supplied in conversation with no omitted explicit brief/constraints document, every requirement is addressed, and no blocking must requirement, blocking or other open question, unknown, deferred decision, open/deferred or accepted critical/high finding, or unvalidated assumption remains. Proposed decisions alone do not block `ready`.
- **ready-with-open-decisions** means work can proceed with named non-blocking decisions or assumptions tracked.
- **not-ready** means a partial/open must requirement, blocking question or unknown, or open/deferred critical/high finding prevents a responsible recommendation.

A greenfield design marked ready still requires implementation, review, and appropriate testing before production approval.

## Non-goals

The capability does not run load tests, query cloud accounts, inspect live production telemetry, modify application code or deploy infrastructure. Greenfield capacity, cost and availability statements remain assumptions or scenarios unless validated with measured inputs and evidence.

Readiness also requires inspected substantive constraints (or a substantive conversation brief) and no omitted explicit brief or constraints document in the scanned documentation scope (excluded trees such as examples/internal/archive/src/fixtures are not scanned; depth and candidate caps apply); the validator scans the repo for brief/constraints candidates, enforces greenfield inspected-file allowlist and standard-depth core-only scope, and rejects hardlinked inspected files in greenfield mode.
