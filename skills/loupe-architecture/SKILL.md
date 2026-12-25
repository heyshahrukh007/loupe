---
name: loupe-architecture
description: >
  Reconstruct and document architecture with Loupe. Use for /loupe-architecture.
disable-model-invocation: true
license: MIT
---

# Loupe architecture

Follow the installed `loupe-system-design` skill in existing mode. Default depth is standard unless the user asks focused or deep. Map only evidence-backed architecture. Material findings use the `kind:"design"` envelope with a fresh-eyes design verifier (only confirmed open blocker/major gates; no numeric scorecard gates; non-compensable gates for correctness, tenant authorization, sensitive-data/deletion, migration, recoverability). Invariant conflicts are Preserve / Layer on top / Revise, escalated to the human; accepted trade-offs link an ADR in `.loupe/decisions/`. Name handoffs (security pass, Ponytail, `db-a-plus`) instead of double-reporting, and do not reward a cache/queue/replica/region by vocabulary alone.

Check declared module boundaries deterministically before mapping by eye: run `node <loupe>/scripts/boundaries.js --root .` (import graph, cycle detection, rules from the committed `.loupe/boundaries.json`, Ca/Ce/Instability per top-level module). Crossings and cycles are confirmed `kind:"design"` findings — a new crossing is a design finding, known ones are counted via the design baseline, not re-reported. Allowlist exceptions need a reason and an expiry; expired ones stop suppressing. Zone-of-pain candidates are needs-evidence guidance, never blocking. Zero inspected or unresolved/dynamic specifiers are gaps (exit 10), never clean. Boundary config changes inside a PR are policy changes: loosening a rule in the same PR does not suppress that PR's crossings without owner confirmation outside it. Details: `docs/boundaries.md`.

Architecture for the record is C4 L1/L2 notes (`.loupe/c4-context.md`, `.loupe/c4-container.md`, Mermaid, evidence-cited or marked uncertain — material modelling uncertainty stops and asks, never draw unsupported architecture) plus 3–5 measurable quality scenarios (`.loupe/quality-scenarios.md`); an incremental C4 diff is itself a design finding, and findings name the threatened scenario. Reliability in scope runs the reliability pack (`.loupe/reliability.md`: header gate, FMEA-lite, quota/cost cliffs, consistency, migration gate, PRR-lite; no RPN/pillar scores). Validate with `scripts/design-notes.js validate --root .`; contract changes diff with `scripts/contract-diff.js` (breaking needs a versioning/deprecation/shim decision). Details: `docs/reliability-c4-contracts.md`.

Accepted decisions get executable checks: the committed `.loupe/fitness.md` registry (`FF-n` entries protecting an ADR, `INV-n`, or invariant, with a blocking/tracked check) is validated — and with `--run-fitness --i-trust-this-repo`
(trusted repos only: it executes repo scripts), node-script checks
executed — by `scripts/design-notes.js validate --root . --require fitness`; drift, including an accepted ADR no entry protects, is a fingerprinted design finding (blocking 1, tracked 10). Structural growth triggers incremental review: `scripts/structural-diff.js snapshot|diff` gates on new entry points, weakened auth classification, and new boundary crossings; Ca/Ce/Instability trend (`boundaries.js --trend <old-report.json>`) is evidence, never a gate. Delegated review gets a bounded context packet (scope + out-of-scope, quoted invariants/fitness entries, boundary rules, evidence bar, fixed-field return, budget whose breach is a named gap). Details: `docs/fitness-supply-chain-structural.md`.
