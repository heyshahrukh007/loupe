---
name: loupe-design
description: >
  Loupe system design analysis. Use for /loupe-design,
  /loupe-design existing, /loupe-design proposed, /loupe-design compare,
  or depth focused|standard|deep. Default depth is standard.
disable-model-invocation: true
license: MIT
---

# Loupe design

Follow the installed `loupe-system-design` skill. Modes: existing, proposed, compare. Analysis depth: focused, standard, or deep. Default depth and default report are both standard. Mode, depth, and report stay independent. Findings use the `kind:"design"` envelope (blocker|major|minor|note, evidence kind, flow/component/invariant) with design-verifier verdicts confirmed/refuted/needs-evidence/tradeoff-accepted/debt-recorded — only confirmed open blocker/major gates, with no numeric scorecard gates and non-compensable correctness/tenant-authorization/sensitive-data-deletion/migration/recoverability gates. Invariant conflicts: Preserve / Layer on top / Revise, escalated to the human. Design baseline `.loupe/baseline.design.json` gates only new/worsened; accepted trade-offs must link an ADR; expired acceptance returns to open.
