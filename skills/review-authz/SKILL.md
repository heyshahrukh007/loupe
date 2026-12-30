---
name: review-authz
description: >-
  Authn, session, OAuth/OIDC, authorization, ownership, IDOR/BOLA/BFLA, tenant
  isolation, security invariants. Use when reviewing auth middleware, sessions,
  permissions, multi-tenant access, or identity from client input.
---

# Review: Authz

Report via `code-review` finding format. Trace full path; one route's authz ≠ all paths.

## Authn (session/JWT/OAuth)

| Check | Fail if |
|---|---|
| Identity source | `userId`, `role`, `tenantId`, `isAdmin` from client body/header without server verify |
| Passwords | plaintext, weak hash, no lockout/rate limit |
| Sessions | no rotation on login; fixation; logout/password-change doesn't invalidate |
| JWT | no sig/exp/aud/iss check; alg confusion; refresh not rotated/revoked |
| OAuth/OIDC | missing state/nonce/PKCE; open redirect; redirect URI not allowlisted |

## Authorization (every sensitive op)

Who? Which resource? Which tenant? Which state? Which conditions?

| Check | Fail if |
|---|---|
| IDOR/BOLA | resource ID in URL/body without ownership/tenant check |
| BFLA | action allowed without role/policy (e.g. delete, admin, export) |
| Alt paths | same resource via admin API, job, GraphQL, WS, export, service call — unchecked |
| Escalation | user sets `role`, `permissions`, `tenantId`, `ownerId` on create/update |

## Multi-tenant

Chain: authenticated user → tenant membership → resource ownership → operation.

Never trust client `tenantId`/subdomain/host without membership verify. Test mentally: Tenant A → Tenant B resource (user, admin, API key, job, webhook, export, search, storage URL).

## Invariants

For critical resources: define invariant → find all paths affecting it → enforcement points → bypass paths. Examples: revoked cred can't auth; disabled user blocked; client can't pick effective tenant; deleted record not reachable via alt endpoint.

## Access-path enum

Per sensitive resource list every path: REST methods, admin, download/export, GraphQL, WS, worker, CLI. Authz on one ≠ others.

## Checklist gate

Open [`checklist.md`](checklist.md) only if diff touches auth middleware, policy engines, tenant filters, OAuth, or ownership helpers and short checks above aren't enough.

## References

Parent-resource IDOR (child checked, parent not) and session-revocation gaps (logout/password/role change vs issued credentials): load [`references/bypass-patterns.md`](references/bypass-patterns.md).
