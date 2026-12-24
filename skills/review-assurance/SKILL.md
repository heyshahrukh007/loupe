---
name: review-assurance
description: >-
  Security assurance: test/dev env bypasses, regression analysis, security test
  coverage, SAST/scanner triage, runtime verification, control consistency,
  false-positive elimination. Use when reviewing tests, CI scans, or audit quality.
---

# Review: Assurance

Report via `code-review` finding format. Scanner hit ≠ confirmed vuln without reachability.

## Test/dev env (§65)

Test endpoints, fixtures, seed creds, mock auth, bypass flags, dev routes — must not ship to prod.

## Regression (§66)

Recent changes to auth, authz, migrations, deps, infra, API — controls removed/weakened/bypassed/inconsistently duplicated?

## Security test coverage (§67)

Tests for: auth, authz, tenant, ownership, priv esc, validation, injection, upload, SSRF, CSRF, webhook, rate limit, replay, race, invariants. Negative attacker cases, not happy-path only.

## Automated tools (§68)

Dep/secret/SAST/IaC/container scans = leads. Validate: affected code → reachability → exploitability → mitigation → impact.

Scanner SARIF is ingested as leads (`scripts/scanner-leads.js ingest`,
deduped CWE+sink; Loupe never bundles/installs/runs a scanner, never
live-verifies a secret, no DAST default). No scanner evidence = a
coverage `not_inspected` note, never a blocker, never clean. Trust
scanner silence only after a canary check (known-bad fixture must be
flagged; silence = broken, not clean) and a scanner-config audit
(allowlists/exclusions are attack surface; a broad one trips, and a
config change in the change under review suppresses nothing in it).
Triage each lead with the five questions: reachable? →
attacker-controlled source? → security decision? → control on the
path (consult `.loupe/controls.json`, cite file:line)? →
scope/variants? Confirmed leads attach as `scannerEvidence` only
after the trace; refuted leads record an `outcome`
(`false-positive` ≠ `accepted-risk` ≠ `mitigated` ≠ `used-in-tests`),
refutation, expiry, and control citation into the baseline rejected
list (re-raised only if the control code changes or expiry passes;
`falsePositiveShare` per category shows where hunting rules need
fixing). A recurring confirmed class gets a Semgrep tripwire
(`scripts/semgrep-tripwire.js`, target opts in). Details:
`docs/scanner-leads-fp-loop.md`.

## Runtime verification (§70)

When safe isolated env exists: auth/session, authz, tenant isolation, webhooks, uploads, SSRF — controlled non-destructive tests.

## Control consistency (§71)

Authz not duplicated inconsistently across layers. Centralize or verify all paths.

## False positives (§77)

Challenge: dangerous function without path; validation elsewhere; scanner without reachability; theoretical timing.

## Property coverage (§76)

Map security properties to enforcement points; note gaps.

## Deduplication (§73)

Same root cause = one finding with variants listed.

## Property-based testing candidates

Where an invariant is stateable without reimplementing the code —
amount parse/format round-trip, ledger totals preserved under any
operation sequence, save/load round-trip, idempotent import/webhook
replay, state-machine forbidden states — propose a property-based
test for the target repo (fast-check is the usual TypeScript
candidate; Loupe never bundles or installs it). Name the property
with units, the generator domain including ugly edges, where it
lives, and seed/replay discipline. Triage counterexamples in order:
generator bug → property bug → oracle bug → real defect (a finding
with a ready regression pin) → flaky. Never weaken a property or
generator to go green without recording the bucket. Full shape:
[`references/property-based-testing.md`](references/property-based-testing.md).

## Checklist gate

Open [`checklist.md`](checklist.md) for audit sign-off, CI security config, or missing security tests.
