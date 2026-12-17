# Discovery and architecture mapping

Load this reference for mapping, `/loupe-architecture`, standard discovery, or deep discovery. Focused and `/loupe-flow` work should load it only when the requested path still needs an architecture map.

## Stage 1: Initial discovery
Inspect repository structure, README and relevant architecture documentation, package manifests and workspace configuration, and application entry points. Proposed mode starts from supplied artifacts and uses Stage 1 on a repository only if one is in scope.

## Stage 2: Targeted discovery
Based on the request, inspect only applicable API routes and middleware, services and repositories, database schemas and migrations, queues/workers/events/schedulers, external integrations, and infrastructure or deployment configuration.

Depth bounds Stage 2:
- **focused** — only surfaces on the named path and directly relevant dependencies. Skip unrelated docs, modules, and infrastructure. Disclose what was left uninspected.
- **standard** — major components, boundaries, relevant data ownership, critical flows, and relevant infrastructure or integrations that exist for the asked system.
- **deep** — also observability, distributed failure, operational surfaces, bottlenecks, and failure boundaries that affect the assessment.

The same request must inspect a smaller set at focused than at standard, and a smaller or equal set at standard than at deep. Reuse inventory entries instead of reading the same source again. Stop when the asked conclusion is supported.

Do not walk every listed surface just because it exists.

## Stage 3: Dependency tracing
Follow only relevant execution paths. Expand inspection when a dependency changes the architectural conclusion, a critical flow cannot be established, a trust or failure boundary remains unclear, or evidence is insufficient to validate a finding.

## Stage 4: Evaluation
Load only the references this request needs. Stop when the asked question is evidence-backed.

## Inventory
Reuse one inventory across mapping, flows, evaluation, compare, and the report. For each item record source path and relevant line ranges, component or service name, responsibility, dependencies, data ownership, communication method, evidence classification, and inspection status. Record responsibility only when supported. Do not mark an uninspected item verified.

## C4-style model
Use context (actors/system boundary), container/runtime (deployable apps and stores), component (meaningful modules) and code detail only when useful. Do not generate every level automatically.

A folder tree is not an architecture diagram. Confirm relationships through imports, runtime wiring, API calls, event contracts, configuration and deployment definitions. Distinguish libraries from separately deployed services. Do not infer production topology from local compose files alone.

## Completion check
Answer what starts the app, what deploys independently, where state lives, how units communicate, where deployment/configuration are defined and what remains unknown — limited to the asked scope. If a repository, cloud account or runtime is inaccessible, state the limitation.
