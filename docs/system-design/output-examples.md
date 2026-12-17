# System Design output examples

Examples are illustrative. They are not findings about a real repository and they are not verified production architecture.

## Invocations

```text
/loupe-design existing focused summary
/loupe-design existing standard
/loupe-design existing deep detailed
/loupe-design proposed standard
/loupe-design compare deep detailed
/loupe-architecture
/loupe-flow orders
```

Mode, depth, and report stay independent. `/loupe-architecture` defaults to existing + standard. `/loupe-flow` defaults to existing + focused. If mode or the named flow is missing, ask one concise question.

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

A summary report stops at assessment, top concerns, unknowns, and next steps. Standard reports add an overview, inspection limits and important unknowns, useful diagrams, prioritized findings, and open questions. Detailed reports add flow breakdowns, trade-offs, applicable scale/reliability notes, and validation and migration plans. Cite the same source once. Uninspected areas must not be presented as a complete picture. A shorter report still keeps material risks.

## Capacity estimate

If supplied inputs are 120 average requests/second and peak multiplier 4, estimated peak is 480 requests/second. This is a scenario, not measured capacity. Load testing is required to establish throughput and latency.
