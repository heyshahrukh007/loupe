---
name: review-advanced
description: >-
  Advanced analysis: negative-path testing, parser differentials, Unicode
  canonicalization, timing side-channels. Use when comparing parsers across
  layers, security-sensitive string compare, or failure-path behavior.
---

# Review: Advanced Analysis

Report via `code-review` finding format. Don't claim timing vulns without realistic observability.

## Auth→authz chain (§56)

Every protected resource: Identity → session valid → user status → tenant → role → ownership → action → business-state. Any missing layer = evaluate.

## Negative paths (§57)

For sensitive ops ask: no auth, expired session, disabled user, removed role, tenant change, deleted resource, replay, malformed input, concurrent requests, lying external service, unexpected DB data.

## Parser differential (§58)

Same data parsed by CDN/proxy/app, WAF/app, JSON/ORM, URL/HTTP client, FS/archive, browser/backend, JWT lib/authz. Look: normalization, encoding, duplicate params/headers, Unicode, case, path/URL parse mismatch.

## Unicode (§59)

Usernames, emails, domains, filenames, paths, IDs, tenant names, URLs — normalization, homoglyphs, case folding, punycode/IDN. Canonicalize before security decisions.

## Timing (§60)

Password/token/HMAC compare, existence checks, enumeration, authz timing. Use constant-time for secrets. Prove observability before reporting.

## Overlap

Path/URL issues → `review-injection`. Auth chain → `review-authz`.

## Checklist gate

Open [`checklist.md`](checklist.md) for auth bypass hunts, i18n identifiers, or multi-hop HTTP parsing.
