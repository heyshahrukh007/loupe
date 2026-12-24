---
name: review-api-surface
description: >-
  API boundary review: CSRF, CORS, cookies/sessions, mass assignment, GraphQL,
  WebSocket/SSE, webhooks, rate limits, data exposure. Use for REST/GraphQL/WS
  routes, browser credentialed requests, or webhook handlers.
---

# Review: API Surface

Report via `code-review` finding format. CORS ≠ authorization.

## Per-endpoint bar

Authn + authz + input validation + output filtering + rate/size limits + safe errors.

| Check | Fail if |
|---|---|
| BOLA/BFLA | object/function level missing (see `review-authz`) |
| Mass assign | body → ORM update without allowlist; `role`/`tenantId`/`status`/`balance` writable |
| Data exposure | response leaks fields, internal IDs, secrets, other users' data |
| Undocumented | debug/admin/version-bypass routes in prod |
| Verb confusion | method override header changes semantics |

## Browser security

| Check | Fail if |
|---|---|
| CSRF | state-changing cookie-auth endpoint without token/SameSite/Origin check |
| CORS | `*` or reflected Origin with credentials; null origin trusted |
| Cookies | missing Secure/HttpOnly/SameSite; overly broad Domain |

## GraphQL

Resolver + object + field authz. Depth/complexity limits. Introspection in prod. Alias/batch abuse. Sensitive fields on types.

## WebSocket / SSE

Auth on connect + subscribe + per-message. Tenant isolation. Origin check. Revoked session rejected. Message size/connection limits.

## Webhooks (inbound)

Signature + timestamp + replay/idempotency. Never trust payload `userId`/`tenantId`/`amount`/`status` without verify. Source IP alone insufficient.

## Checklist gate

Open [`checklist.md`](checklist.md) only if diff touches route handlers, CORS/CSRF middleware, cookie config, GraphQL schema, WS, or webhook verify — and short checks aren't enough.

## References

Webhook HMAC plumbing (raw body, empty secret, replay window) and Mongoose mass assignment: load [`references/bypass-patterns.md`](references/bypass-patterns.md).
