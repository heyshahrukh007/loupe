# System Design output examples

Examples are illustrative. They are not findings about a real repository and they are not verified production architecture.

## Invocations

```text
/loupe-design existing focused summary
/loupe-design existing standard
/loupe-design existing deep detailed
/loupe-design proposed standard
/loupe-design greenfield standard
/loupe-design greenfield deep detailed
/loupe-design compare deep detailed
/loupe-architecture
/loupe-flow orders
```

Mode, depth, and report stay independent. `/loupe-architecture` defaults to existing + standard. `/loupe-flow` defaults to existing + focused. If mode or the named flow is missing, ask one concise question.

## Greenfield system design

Request: `/loupe-design greenfield standard`

Input: a product brief for a multi-tenant project-management SaaS with organization workspaces, projects, tasks, subscriptions, notifications and reporting. No implementation repository is supplied.

A greenfield evidence manifest includes a concrete recommendation, not only prose or diagrams:

```json
{
  "design": {
    "recommendedArchitecture": {
      "chosenOptionId": "OPT-1",
      "summary": "A concise description of the selected architecture.",
      "components": [
        { "id": "CMP-API", "name": "Application API", "responsibility": "Owns authenticated application workflows." },
        { "id": "CMP-DB", "name": "Primary database", "responsibility": "Persists application state." }
      ],
      "relationships": [
        { "id": "REL-API-DB", "from": "CMP-API", "to": "CMP-DB", "interaction": "SQL", "purpose": "Read and write application state." }
      ],
      "dataOwnership": [
        { "id": "DATA-CORE", "ownerComponentId": "CMP-API", "data": "Core business records." }
      ]
    },
    "requirements": [
      {
        "id": "FR-001",
        "status": "addressed",
        "coveredBy": ["CMP-API", "REL-API-DB"]
      }
    ]
  }
}
```

The full manifest contract also requires source references, option comparisons, decisions, assumptions, questions, validation and implementation slices. This abbreviated example illustrates architecture structure and requirement traceability only.

A sound greenfield report should:

1. Normalize the brief into stable functional, quality-attribute and constraint requirements, each with priority and acceptance criteria.
2. Identify missing workload, availability, recovery, privacy, region, budget and team-operability inputs. Do not invent numeric targets.
3. Compare viable architecture options (for example, a modular monolith and independently deployed services) using requirement fit, complexity, security, scaling, reliability, cost drivers and operational burden.
4. Recommend one option and explain the trade-offs and conditions that would change the recommendation.
5. Define system boundaries, actors, components, data ownership, key entities, trust boundaries and important API/event flows at the requested depth.
6. Record architecture decisions, alternatives considered, assumptions, open questions and requirement traceability.
7. Assign design readiness: `ready`, `ready-with-open-decisions` or `not-ready`, with reasons and blockers.
8. Provide a validation plan and dependency-aware implementation slices with acceptance criteria.

Do not draw an existing deployment or imply that code exists. Label all generated diagrams, schemas and contracts as proposed. Design readiness is not production readiness.

### Example decision record

- **ADR-001 — Start with a modular monolith**
- Status: Proposed
- Requirements: FR-001, FR-004, NFR-003
- Choice: One deployable application with explicit domain modules and owned data boundaries.
- Alternatives: Independently deployed services; serverless functions.
- Rationale: The brief does not establish independent team ownership, deployment cadence or scale boundaries that justify distributed operations.
- Trade-offs: Simpler delivery and transactions now; requires module boundaries and a future extraction strategy.
- Validation: Prototype the highest-risk workflow and revisit when team ownership or workload evidence changes.

This is an illustrative decision, not a default recommendation for every project.

## Focused analysis

Request: `/loupe-design existing focused orders`

Inspect the orders route, its service, and the orders data helper. Leave catalog, billing, admin, reports, and search unread unless a dependency on the orders path requires them. Disclose those uninspected modules. Do not load scale/reliability notes for this narrow path.

## Architecture assessment

Illustrative standard assessment for a modular shop:

- One deployable `shop` process and a Postgres datastore are evidenced by compose.
- Catalog and orders are modules in that process, not independently deployed services.
- Orders writes the `orders` table.
- Production topology beyond the checked-in compose file is unknown.

This is an example shape, not a claim about any inspected system.

## Evidence-backed finding

**SD-001 — Retry policy may amplify downstream failure**
- Category: reliability
- Severity: Medium; confidence: Medium; evidence: Inferred.
- Sources: `src/clients/billing.js` lines 12-28
- Observation: client wrapper configures retry behavior; resolved library defaults have not been verified.
- Impact: during dependency outage, retries may amplify load.
- Recommendation: verify defaults and configure bounded attempts, backoff and an overall deadline.
- Trade-offs: tighter retries can increase user-visible errors during brief blips.
- Validation: inspect resolved package version and simulate dependency failure.

Severity is impact. Confidence is evidence strength. They are not the same score.

## Unknown or incomplete evidence

README says production runs on Kubernetes. The repository has no Deployment, compose, or Dockerfile. Classification: unknown. Do not report Kubernetes as verified topology. Missing files are not proof that production has no cluster; they are proof that this repository does not show one.

## Architecture comparison

Compare mode models the proposal and the implementation separately, then reconciles them.

| Design intent | Observed implementation | Classification |
|---|---|---|
| Publish domain events after committed writes | Outbox table and publisher found | Implemented as intended |
| Cache product reads | No cache use found in inspected request path | Not evidenced in inspected scope |
| Independently deploy billing | Billing package imported by API process | Implemented differently; verify deployment scope |

Do not classify an item as absent unless the inspection scope is complete enough. Existing mode must not invent this proposal. Proposed mode must not treat the intent column as live implementation.

## Mermaid diagrams

Illustrative component sketch. Solid edges need inspected imports or calls. Dashed edges stay marked inferred or unknown.

```mermaid
flowchart LR
  Client[Client] -->|HTTPS verified| API[Shop process]
  API -->|in-process verified| Orders[Orders module]
  Orders -->|SQL verified| DB[(Orders table)]
  API -.->|Queue edge unknown| Worker[Fulfillment worker]
```

Generate an ER diagram only with schema evidence. Generate a deployment diagram only with deployment evidence. Do not draw Kubernetes from a README claim alone.

## Report levels

A summary report stops at assessment, top concerns, unknowns, and next steps. Standard reports add an overview, inspection limits and important unknowns, useful diagrams, prioritized findings, and open questions. Detailed reports add flow breakdowns, trade-offs, applicable scale/reliability notes, and validation and migration plans. Greenfield reports use the corresponding requirement/decision/readiness sections from the greenfield reference. Cite the same source once. Uninspected areas must not be presented as a complete picture. A shorter report still keeps material risks.

## Capacity estimate

If supplied inputs are 120 average requests/second and peak multiplier 4, estimated peak is 480 requests/second. This is a scenario, not measured capacity. Load testing is required to establish throughput and latency.
