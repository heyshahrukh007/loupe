---
name: loupe-flow
description: >
  Trace a critical system flow with Loupe. Use for /loupe-flow.
disable-model-invocation: true
license: MIT
---

# Loupe flow

Follow the installed `loupe-system-design` skill. Default depth is focused. Load the flow-tracing reference; do not rediscover the whole repository. Material findings use the `kind:"design"` envelope with design-verifier verdicts (only confirmed open blocker/major gates; no numeric scorecard gates); invariant conflicts are Preserve / Layer on top / Revise, escalated to the human, and handoffs to the security pass or Ponytail are named instead of double-reported. For a critical flow, run the reliability pack slice that applies (FMEA-lite rows for the flow and its dependencies, consistency/crash-between-steps, quota cliffs) and name the threatened quality scenario; no RPN scoring, catastrophic modes non-compensable.
