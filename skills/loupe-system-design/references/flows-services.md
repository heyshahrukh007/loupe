# Flow tracing and service/API design

Load this reference for `/loupe-flow`, a named request/event/job path, or service and API-contract questions. Trace from the evidence inventory. Do not rediscover the whole repository.

## Trace critical flows
For requests, trace ingress → authn/authz boundary → validation/orchestration → domain operations → state reads/writes → outbound calls/events → response and side effects.

For background/event flows, trace producer → broker/topic/queue → consumer → handler → state change → downstream side effect. Match event topics case-insensitively, including a user-supplied topic prefix. When path matching cannot identify a hop, build the bounded topic index over event-capable API/service and worker/consumer paths and collect every matching publisher/consumer in that candidate scope. Reuse each source read from the index; disclose the scanned scope and any excluded event-capable directories. Record retry, dead-letter, ordering and idempotency only when evidenced.

For each flow capture trigger, ordered components, protocol, sync/async behavior, state read/written, transaction boundaries, failure/retry behavior and evidence gaps. Follow calls until the relevant boundary; do not infer an entire flow from one route. Stop when the requested flow is established or a remaining hop is marked unknown.

## Service boundaries
Evaluate cohesion, coupling, business capability, data ownership, independent deployment/scaling needs, duplicated rules, shared database writes, synchronous chains and operational overhead when they apply to the asked scope. A modular monolith may be preferable when distributed deployment or ownership does not justify network complexity.

## API contracts
Review semantics, validation, error contracts, pagination/limits, versioning, backward compatibility, idempotency, authz ownership, rate limits and timeouts for the APIs in scope.

For each in-scope interaction identify protocol, caller/callee, timeout, retry, payload size, consistency expectation and failure behavior when evidenced. Async messaging adds eventual consistency, replay, ordering, schema evolution and operational costs; recommend it only when justified. When a contract actually changes, diff before/after snapshots with `scripts/contract-diff.js` (breaking vs compatible from existing clients' perspective; breaking needs a versioning/deprecation/shim decision) — see [c4-quality-scenarios](c4-quality-scenarios.md).
