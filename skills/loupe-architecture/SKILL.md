---
name: loupe-architecture
description: >
  Reconstruct and document architecture with Loupe. Use for /loupe-architecture.
disable-model-invocation: true
license: MIT
---

# Loupe architecture

Follow the installed `loupe-system-design` skill in existing mode. Default depth is standard unless the user asks focused or deep. Map only evidence-backed architecture. Material findings use the `kind:"design"` envelope with a fresh-eyes design verifier (only confirmed open blocker/major gates; no numeric scorecard gates; non-compensable gates for correctness, tenant authorization, sensitive-data/deletion, migration, recoverability). Invariant conflicts are Preserve / Layer on top / Revise, escalated to the human; accepted trade-offs link an ADR in `.loupe/decisions/`. Name handoffs (security pass, Ponytail, `db-a-plus`) instead of double-reporting, and do not reward a cache/queue/replica/region by vocabulary alone.
