---
name: loupe-audit
description: >
  Full audit via Ponytail quality + Loupe security: load ponytail-audit, then
  threat model / domain walk / coverage matrix. Use for "full audit",
  /loupe-audit, /loupe-review ultra. Quality-only → ponytail-audit.
license: MIT
---

# Loupe audit (Ponytail + security)

**Umbrella:** `/loupe-audit` is a **full** audit. Run **Ponytail quality** then **Loupe security** domain walk. Quality-only → `ponytail-audit`.

**Mode:** read-only. Prefer Ponytail session level **full**. Push back on unjustified scope (ultra). Fixes → Ponytail.

Skip Ponytail only if the user explicitly asks for **security-only**.

## 0. Ponytail quality (required)

1. Load and follow vendored `ponytail-audit` (`vendor/ponytail/skills/ponytail-audit/SKILL.md`, or the installed `ponytail-audit` skill).
2. Same scope the user named for this audit.
3. Keep its findings; do not drop them when moving to security domains.

## 1. Loupe security walk

1. `review-audit-process` (scope, architecture, threat model, coverage, report sections)
2. Applicable domains one at a time:

`review-authz` → `db-a-plus` → `review-business-logic` → `review-injection` → `review-api-surface` → `review-supply-config` → `review-integrations` → `review-frontend` → `review-transport` → `review-dos` → `review-privacy-ops` → `review-advanced` → `review-assurance`

3. Finalize via `review-audit-process` report sections.

Same Loupe evidence bar (source→sink, confidence, severity). Prefer structured audit report over GitHub spam unless asked for PR comments. Report **Ponytail quality** and **Loupe security** as separate sections.
