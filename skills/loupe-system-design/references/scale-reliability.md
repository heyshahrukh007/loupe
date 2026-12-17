# Scalability, distributed systems and reliability

Load this reference only for scale, reliability, or failure questions, or for deep analysis. Do not load it for a narrow flow or mapping request that does not raise those questions.

Prefer measured/supplied concurrency, RPS/events, peak factor, read/write mix, payload size, data volume/growth, latency objectives, availability targets and geography. If absent, list unknowns; illustrative scenarios must be labelled.

Identify hot paths, fan-out, serial dependencies, CPU/memory/network/disk/database constraints, horizontal scaling assumptions, connection pools, worker concurrency, queue backlogs, cache freshness/invalidation, pagination, batching and backpressure. Tie recommendations to defensible bottlenecks. Avoid premature caching/sharding.

A rough in-flight estimate is RPS × average response time in seconds. State assumptions and units; it is not a load-test result.

Evaluate consistency, transaction boundaries, delivery semantics, duplicates, ordering, idempotency, schema evolution, outbox/inbox and saga/workflow compensation where relevant. Do not claim exactly-once business processing based only on broker guarantees.

Evaluate bounded retries/backoff/jitter, deadlines, retry amplification, circuit breakers/bulkheads where justified, health/readiness, graceful shutdown, redundancy/failure domains, backup/restore, RTO/RPO, rollback and graceful degradation. Ask for missing SLO/RTO/RPO targets; never invent them.

Reuse inventory evidence for the in-scope paths. Expand inspection only when a failure boundary or bottleneck remains unproven.
