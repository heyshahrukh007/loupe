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

## 2. Second check, baseline, machine-readable output

After the domain walk, before finalizing (details:
`docs/findings-baseline-sarif.md`):

1. **Independent second check:** every CRITICAL/HIGH/MEDIUM finding is re-traced
   by a verifier agent that did not find it. Verdict per finding:
   `confirmed` / `unclear` / `conditional` (name the external fact) /
   `refuted` (give the reason). Only confirmed findings enter the main
   report; conditional keep their condition attached; unclear go in
   their own section (never baselined or exported); refuted go in a
   separate section with reasons. If no independent verifier can be
   spawned, say the check was not independent.
2. **findings.json:** write the run's findings under `.loupe/` (private, like the baseline) in the machine-readable
   schema and validate: `node <loupe>/scripts/validate-findings.js .loupe/findings.json`.
   SARIF for code scanning: `node <loupe>/scripts/findings-to-sarif.js .loupe/findings.json --out .loupe/loupe.sarif`.
3. **Baseline:** a full audit ends by writing the baseline so later
   reviews report only what is new:
   `node <loupe>/scripts/baseline.js create --root . --findings .loupe/findings.json`
   The baseline lists unfixed defects — it stays private under the
   gitignored `.loupe/`; never commit or share it.
   Incremental re-audit: `node <loupe>/scripts/baseline.js check --root .` (files-only first)
   and re-review only changed/added files; untouched findings carry over.
