# Loupe System Design methodology

Loupe System Design reconstructs and evaluates software architecture from source repositories and supplied design artifacts. It supports existing, proposed and compare modes.

Mode, analysis depth, and report level are independent. Default depth is **standard**. Default report is **standard**.

## Principles
- Evidence before conclusions; requirements before technology selection.
- Trade-offs before recommendations.
- Explicit uncertainty rather than invented details.
- Read-only analysis by default.
- Reuse existing Loupe domain skills rather than duplicating them.
- Inspect the smallest scope that can still support an accurate conclusion.

## Modes
**Existing:** inspect repository structure, runtime wiring, data access, communication, infrastructure and operations only as far as the selected depth requires. Do not invent a proposed design.

**Proposed:** extract requirements and constraints from PRDs, RFCs, diagrams and briefs; evaluate design options and unresolved decisions. Inspect a repository only if one is in scope. Do not claim the proposal is implemented.

**Compare:** build proposed and actual models independently; reconcile components, data ownership, communication, deployment and requirements. Reuse inspected implementation evidence instead of rediscovering the repository. A deviation is not automatically a defect.

If mode or scope is ambiguous, ask one concise question.

## Depth
**Focused:** start from a named API, component, module, service, or flow. Trace that path and its direct dependencies. Skip unrelated docs and infrastructure. Disclose uninspected dependencies.

**Standard:** architecture docs and structure, major components and boundaries, relevant data ownership and critical flows, relevant infrastructure and integrations, applicable quality attributes, useful diagrams, prioritized findings.

**Deep:** broad discovery of services, data, integrations, infrastructure, deployment, observability, scale, reliability, operations, bottlenecks, and failure boundaries where applicable, plus alternatives, migration implications, and a validation strategy.

The same request must inspect less at focused than at standard, and not more at standard than at deep. Depth is independent of mode and report level.

`/loupe-flow` defaults to focused. `/loupe-architecture` defaults to standard. Do not force deep analysis unless the user asks or a material unknown blocks a correct conclusion.

## Token efficiency
Discovery is staged: structure and docs first, then only the surfaces the request implies, then relevant dependency tracing. References load by task. One in-session evidence inventory is reused for mapping, flows, evaluation, compare, and the report. Reports use summary, standard, or detailed shape and should not repeat the same evidence.

Prompt instructions cannot force a host to skip file reads. A host that auto-opens every linked reference can still over-read. This repository does not measure token counts, and it does not claim exact savings.

CI uses a deterministic fixture evaluator (`tests/system-design-behavior.test.js`) for inspection scope, evidence classification, and report shape. It does not call an LLM or an external evaluation service. Agent behavior on a live host can still differ from that evaluator.

## Evidence
Verified, inferred, assumed and unknown have distinct meanings. Every finding separates severity (impact) from confidence (evidence strength). Uninspected items are not verified.

## Non-goals
The initial capability does not run load tests, query cloud accounts, inspect live production telemetry, modify application code or deploy infrastructure.
