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
