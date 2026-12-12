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

## Checklist gate

Open [`checklist.md`](checklist.md) for audit sign-off, CI security config, or missing security tests.
