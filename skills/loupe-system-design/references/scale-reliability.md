# Scalability, distributed systems and reliability

Load this reference only for scale, reliability, or failure questions, or for deep analysis. Do not load it for a narrow flow or mapping request that does not raise those questions.

Prefer measured/supplied concurrency, RPS/events, peak factor, read/write mix, payload size, data volume/growth, latency objectives, availability targets and geography. If absent, list unknowns; illustrative scenarios must be labelled.

Identify hot paths, fan-out, serial dependencies, CPU/memory/network/disk/database constraints, horizontal scaling assumptions, connection pools, worker concurrency, queue backlogs, cache freshness/invalidation, pagination, batching and backpressure. Tie recommendations to defensible bottlenecks. Avoid premature caching/sharding.

A rough in-flight estimate is RPS × average response time in seconds. State assumptions and units; it is not a load-test result.

Evaluate consistency, transaction boundaries, delivery semantics, duplicates, ordering, idempotency, schema evolution, outbox/inbox and saga/workflow compensation where relevant. Do not claim exactly-once business processing based only on broker guarantees. Do not prescribe a saga (or any named pattern) as the default answer: name the invariant, the failure it must survive, and the smallest mechanism that holds it — sometimes that is one transaction and a reconciliation job.

Evaluate bounded retries/backoff/jitter, deadlines, retry amplification, circuit breakers/bulkheads where justified, health/readiness, graceful shutdown, redundancy/failure domains, backup/restore, RTO/RPO, rollback and graceful degradation. Ask for missing SLO/RTO/RPO targets; never invent them.

Reuse inventory evidence for the in-scope paths. Expand inspection only when a failure boundary or bottleneck remains unproven.

## Reliability pack

When reliability is in scope (deep analysis, a critical flow, a
migration, or a launch/readiness question), work the pack below and
record it in `.loupe/reliability.md`. Shape is validated by
`node <loupe>/scripts/design-notes.js validate --root .`
(exit 0 valid · 10 required note missing/zero inspected · 64 invalid).
A section that genuinely cannot apply carries one justified
`N/A: <why this cannot apply here>` line — a bare skip is a silent
gap, and the validator rejects it. No numeric risk scoring: no RPN
multiplication, no pillar/maturity scores. Calibrate qualitatively,
and treat a catastrophic failure mode (data loss, tenant breach,
unrecoverable state) as **non-compensable** — strength elsewhere
does not average it down, and it calibrates at least `major` on the
design scale.

### Header gate (before any table)

State, in the note header: **Profile** (deployment shape, tier,
region count — evidenced or marked uncertain), **Critical flows**
(the few flows whose failure hurts; the pack is scoped to them, not
to every route), **State owner** (which component owns each piece
of authoritative state), and **Invariants** (what must stay true
under failure, in words or `INV-n` citations). Justified N/As for
pack sections belong here too, so a reader sees the scope decision
before the tables. Without a profile and critical flows, the rest
of the pack is generic advice; stop and establish them first.

### FMEA-lite, per critical flow and dependency

One row per failure mode worth naming, for each critical flow and
each dependency it touches:

```text
- <flow/dependency> | Failure mode: ... | Cause: ... | Effect: ... |
  Prevention: ... | Detection: ... | Recovery: ... | Blast radius: ...
```

Walk at least these modes and keep the ones that can bite:
dependency **down**, **slow** (timeout/retry amplification),
**wrong** (bad data, stale reads served as fresh); **quota
exhausted**; **duplicate/replay** delivery; **partial write**
(some steps commit, later steps fail); **stale cache** (and who
notices); **bad deploy** (config, flag, schema, or code);
**restore failure** (backup exists but cannot be restored in
time, or restores corrupt state). For each kept row: prevention
is what makes it rarer, detection is the signal a human or alert
actually sees (not "logs exist"), recovery is the concrete path
back (replay, reconcile, roll forward, restore) with its owner,
and blast radius names who/what is affected. A row whose effect
is catastrophic is non-compensable: it needs prevention *and*
detection *and* a rehearsed recovery, or it is a design finding
(`failure-recovery` or `recoverability` gate) regardless of how
unlikely it feels. Likelihood is argued in words with evidence,
never multiplied into a score.

### Capacity, quota and cost cliffs

Hard quotas fail suddenly, not gradually, so table them:

```text
- Resource: ... | Limit: ... | Current/estimate: ... |
  Time to exhaust: ... | Decision/trigger: ...
```

Cover the quotas the stack actually has — hosted-platform limits
(e.g. Render-style service/connection caps), cache/command budgets
(e.g. Upstash-style monthly command caps), database storage and
connection limits (e.g. Mongo-style tier caps), CI minutes,
egress/bandwidth, bundle-size budgets, third-party API rate and
monthly quotas. Each row: the hard limit and its source, current
usage or a labelled estimate, time-to-exhaust at the stated
growth assumption, and the decision or trigger it ends in (alert
threshold, upgrade decision, shedding behaviour when hit). An
estimate that ends in no decision is decoration. What happens
*at* the cliff matters as much as when: hard stop, throttling,
silent data loss, or a surprise bill are different findings.
Quota exhaustion is also an FMEA row when a critical flow
depends on it.

### Data-flow and consistency review

For each critical flow's state, answer in the note:
**Authoritative** store per entity (one owner; two writers is a
finding until reconciled), **Derived** copies and how they are
rebuilt, **Transaction boundary** (what commits atomically, what
does not), **Dual writes** (any write to two stores without a
transaction/outbox/reconciliation is a `data-consistency`
finding), **Ordering** guarantees actually relied on,
**Idempotency** (key, scope, retention — replay must be safe, not
just unlikely), **Reconciliation** (job, cadence, alarm on
divergence, who repairs), **Deletion propagation** (tombstones,
derived copies, backups, caches — a delete that resurrects is a
sensitive-data/deletion gate defect), and **Crash between steps**
(name the step boundary and what the next run sees). Prefer
write-once-derive-rest over dual-write-and-hope; where eventual
consistency is accepted, name the window, who can observe it,
and the threatened quality scenario.

### Migration and rollout gate

Schema/data/contract migrations ship as **expand → dual-write or
backfill → verify → switch → contract**, never as one step that
old and new code cannot both survive:

- **Expand**: additive change old code ignores.
- **Backfill**: resumable and checkpointed (restarting it is
  safe), throttled so it cannot starve production, with a
  progress signal.
- **Verify**: counts/checksums/sampled reads prove the new shape
  before anything depends on it.
- **Switch**: read/write path flips behind a flag with a named
  **owner, kill switch, and expiry** — a flag with no expiry is
  permanent branching. Dual-write during the window names which
  side is authoritative.
- **Contract**: old shape dropped only after the switch is proven
  and the rollback window has closed.
- **Rollback or roll-forward**: decide before shipping, per step.
  Rollback that loses writes made after the switch is not
  rollback; say so and plan roll-forward instead.

A migration with no verify step, an unresumable backfill, or a
contract step in the same release as the switch is a
`migration-safety` finding (migration is a non-compensable gate).

### Operability PRR-lite

A production-readiness pass small enough to actually run, recorded
in the note: 1–2 **SLIs** per critical flow (user-visible success,
not CPU), **symptom alerts** on those SLIs (alert on what users
feel; cause alerts are diagnostics), a **runbook** link per alert
(first action, not a wiki home page), a **restore drill** (backup
restored, timed, dated — an untested backup is a hypothesis),
**quota alerts** before the cliffs above, and a named **owner**
for the flow. Missing restore evidence on a flow that owns
authoritative state is a recoverability-gate finding, not a note.

Findings from the pack use the `kind:"design"` envelope and name
the threatened quality scenario (`.loupe/quality-scenarios.md`)
when one exists; see
[c4-quality-scenarios](c4-quality-scenarios.md).
