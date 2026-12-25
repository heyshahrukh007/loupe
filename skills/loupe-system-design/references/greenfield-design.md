# Greenfield system design

Load this reference only when System Design mode is `greenfield`. Greenfield creates a new architecture from product requirements; it is not a repository reconstruction and is not a critique of an already-selected proposal.

## 1. Establish the brief and scope

Use the user's conversation, PRD, business brief, workflows, diagrams and constraints as inputs. Identify:
- Product purpose, business outcomes, users, actors and system boundary.
- Core user journeys and business capabilities.
- Functional requirements, business rules and acceptance criteria.
- Constraints: existing systems, integrations, platforms, data residency, technology mandates, budget, delivery window and team capabilities when supplied.
- Explicit exclusions and known dependencies.

If the product goal or target system is missing, ask one concise question before designing. Greenfield input scope follows analysis depth: focused uses the canonical brief and constraints plus capability documents whose paths match the named target; standard uses only the canonical product brief and constraints; deep adds supporting artifacts from clearly scoped architecture/design, ADR/RFC, requirements/specification, API/contract, data-model/schema, domain/capability, integration-design, event-design, security/threat-model or deployment/infrastructure-design paths, plus explicitly named architecture, API, data-model, security, ADR/RFC or specification files. Relevant structured specifications and diagrams in those scopes can also be included. A `.md` extension alone does not make a file relevant. Do not broaden standard scope by reading every Markdown file. For focused capability design, retain only the canonical product brief and constraints document plus capability documents whose paths identify the target. Do not scan unrelated document contents to discover a match; ask for a document or path when the named capability cannot be located from the bounded inputs. Do not send a large questionnaire. Ask the highest-impact unanswered question first. If the user requests a best-effort design, continue with clearly disclosed assumptions instead of blocking.

## 2. Build a traceable requirement register

Assign stable IDs:
- `FR-###` for functional requirements.
- `NFR-###` for quality attributes and operational requirements.
- `CON-###` for constraints.
- `BR-###` for business rules when they need independent traceability.

For each requirement record its statement, source, priority (must/should/could), acceptance criteria, proposed design coverage, validation method and status (addressed/partial/open). Normalize duplicates and expose contradictions; do not silently resolve conflicting stakeholder requirements.

Trace each must-have requirement to one or more proposed components, relationships or data rules (a decision alone is not coverage), or an explicit gap. Record stable element IDs in the requirement's `coveredBy` list; do not use a free-text coverage sentence as the only link. A diagram label alone is not proof of coverage.

## 3. Identify non-functional requirements and unknowns

Evaluate only quality attributes material to the product, including:
- Performance and workload shape (users, concurrency, RPS/events, peak factor, payloads, read/write mix and data growth).
- Availability, resilience, graceful degradation and dependency failure behavior.
- Security, identity, authorization, privacy, retention and relevant compliance.
- Recovery objectives (RTO/RPO), backup/restore and disaster recovery.
- Operability, observability, support model and deployment constraints.
- Cost envelope, regional constraints and team operational capacity.

Never invent numerical targets, regulatory obligations, traffic, data volumes or budgets. Mark each as supplied, derived, assumed or unknown. Ask about a missing item only when it can materially change the architecture. Otherwise record the unknown and explain the design consequence.

## 4. Compare architecture options before choosing

Create materially different options when alternatives are viable. Prefer meaningful structural choices (for example, modular monolith versus independently deployed services) over superficial technology swaps.

For each option compare:
- Requirement fit and major gaps.
- Complexity, delivery effort and operational burden.
- Security and trust boundaries.
- Performance/scaling characteristics and failure modes.
- Data consistency and integration implications.
- Cost drivers and migration or exit implications.

Usually show at least two options. If one option is the only viable choice, explain the constraint that rules out alternatives. Do not prescribe microservices, Kafka, Redis, Kubernetes, event sourcing, a cache or a vector database by default.

State the selected option in `recommendedArchitecture.chosenOptionId` and explain why it is the best fit for the supplied requirements and constraints. The recommendation must include a summary, component inventory (stable ID, name, responsibility), relationships between components (stable ID, endpoints, interaction, purpose), and data ownership (stable ID, owning component, data). When relationships or data ownership genuinely do not apply, explain why explicitly. Every addressed requirement must link through `coveredBy` to at least one real architecture element ID — a component, relationship or data-ownership ID (a decision ID alone is not coverage). Do not present an illustrative cost or capacity as a measured estimate.

## 5. Produce the architecture design

At the selected depth, define only what the available requirements can support. A greenfield report is incomplete without a concrete `recommendedArchitecture` object and explicit option selection:
- Context and system boundary, actors and external dependencies.
- Application, component and deployment boundaries with clear responsibilities.
- Data ownership, entities and important invariants.
- API contracts, events and integrations, including auth, validation, errors, pagination, versioning, timeouts and idempotency where relevant.
- Sync/async decisions, transaction boundaries, consistency expectations, retries, ordering and dead-letter handling where relevant.
- Authentication, authorization, tenant isolation, secrets and trust boundaries.
- Deployment topology, environments, configuration, CI/CD and rollback approach.
- Logging, metrics, tracing, alerts and operational ownership.
- Relevant capacity assumptions, bottlenecks, resilience and recovery approach.

Mark every diagram and contract as proposed. Do not imply that code, infrastructure, service boundaries or deployment topology already exist. Avoid over-designing details that require unresolved business decisions.

## 6. Record decisions, assumptions and unresolved questions

For each consequential architecture decision, create a decision record with:
- Stable ID and title.
- Decision/selected option.
- Requirement IDs affected.
- Rationale and alternatives considered.
- Trade-offs and consequences.
- Status: proposed, accepted or deferred.
- Validation needed before implementation or launch.

For each assumption state its reason, impact if wrong, owner, due point, and how/when it must be validated. For each open question state why it matters, its owner, due point, and whether it blocks design readiness. Do not hide an unresolved decision inside narrative prose.

## 7. Validate consistency and readiness

Run a design consistency pass:
- Every must-have requirement is addressed or explicitly open.
- Requirement coverage maps to components, flows, contracts or decisions.
- Each component has a responsibility and clear owner for its data.
- Every external or cross-trust-boundary interaction has an authentication/authorization story.
- APIs and events have producers, consumers, payload ownership and failure behavior where applicable.
- Transactions, consistency, retries and idempotency do not contradict each other.
- Security, privacy, tenant isolation and data lifecycle are considered where relevant.
- NFRs map to design choices and a validation method.
- Diagrams agree with the written design and do not add unsupported components.
- Risks, assumptions and missing measurements are visible.

Assign one design-readiness status:
- **ready** — requirements needed to begin implementation planning are sufficiently clear; the brief (and constraints, unless a substantive conversation brief substitutes for inspected constraints) was inspected or supplied in conversation with no omitted explicit brief/constraints document, every requirement is addressed, and no blocking must requirement, blocking or other open question, unknown, deferred decision, open/deferred or accepted critical/high finding, or unvalidated assumption remains. Proposed decisions alone do not block `ready`.
- **ready-with-open-decisions** — a coherent design can proceed, but named non-blocking decisions or assumptions still need owners and due points.
- **not-ready** — a partial/open must requirement, blocking question or unknown, or open/deferred critical/high finding prevents a responsible design recommendation.

Readiness means design completeness for the stated next step. It is not production approval, proof of correctness, a security certification or a substitute for implementation and testing. State what evidence is still required before production.

## 8. Build the implementation and validation plan

Organize implementation into dependency-aware slices that deliver testable vertical outcomes. For each slice provide scope, dependencies, acceptance criteria and test coverage. Include the appropriate unit, integration, contract, end-to-end, security, performance, resilience, backup/restore and operational validation. Do not promise performance or reliability targets until measured.

## Report shape

- **Summary:** product goal, recommended architecture, rationale, readiness status, top risks and blocking unknowns.
- **Standard:** requirement register, quality attributes, compared options, recommended architecture, component/data/integration design at a high level, key decisions, assumptions, open questions, validation plan and implementation slices.
- **Detailed:** standard content plus deeper API/event/data contracts, trust boundaries and threat considerations, consistency and failure behavior, deployment/observability/recovery design, cost drivers, requirement traceability and acceptance tests.

Keep sections proportional to scope. State when a detail is intentionally deferred. Never fill gaps with invented requirements or unjustified technology choices.
