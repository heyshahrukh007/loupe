---
name: loupe-design
description: >
  Loupe system design analysis. Use for /loupe-design,
  /loupe-design existing, /loupe-design proposed, /loupe-design greenfield, /loupe-design compare,
  or depth focused|standard|deep. Default depth is standard.
disable-model-invocation: true
license: MIT
---

# Loupe design

Follow the installed `loupe-system-design` skill. Modes: existing, proposed, greenfield, compare. Analysis depth: focused, standard, or deep. Default depth and default report are both standard. Mode, depth, and report stay independent. Findings use the `kind:"design"` envelope (blocker|major|minor|note, evidence kind, flow/component/invariant) with design-verifier verdicts confirmed/refuted/needs-evidence/tradeoff-accepted/debt-recorded — only confirmed open blocker/major gates, with no numeric scorecard gates and non-compensable correctness/tenant-authorization/sensitive-data-deletion/migration/recoverability gates. Invariant conflicts: Preserve / Layer on top / Revise, escalated to the human. Design baseline `.loupe/baseline.design.json` gates only new/worsened; accepted trade-offs must link an ADR; expired acceptance returns to open. Reliability in scope runs the reliability pack (`.loupe/reliability.md`: profile/critical-flow header gate, FMEA-lite, capacity/quota/cost cliffs, data-flow/consistency, migration/rollout gate, operability PRR-lite; qualitative, no RPN, catastrophic modes non-compensable). Architecture for the record is evidence-cited-or-uncertain C4 L1/L2 notes plus 3–5 measurable quality scenarios findings name as threatened; validate with `scripts/design-notes.js`, diff contracts with `scripts/contract-diff.js` (breaking needs a versioning/deprecation/shim decision; oasdiff recommended externally for OpenAPI, never vendored).
