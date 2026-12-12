---
name: review-transport
description: >-
  HTTP transport security: request smuggling/desync, Host/X-Forwarded headers,
  cache poisoning, password-reset link generation. Use behind CDN, reverse proxy,
  load balancer, or multi-hop HTTP.
---

# Review: HTTP Transport

Report via `code-review` finding format. Relevant when CDN/WAF/proxy → app chain exists.

## Request smuggling (§39)

Parser discrepancies on Content-Length vs Transfer-Encoding across CDN→WAF→proxy→LB→app. HTTP/1.1 vs HTTP/2/3 normalization, header ambiguity, connection reuse.

## Host & forwarded headers (§40)

Host, X-Forwarded-Host/Proto/For influence on: password-reset links, email links, redirects, tenant selection, authz, cache keys, generated URLs.

| Fail if |
|---|
| Host header trusted for URL generation without allowlist |
| Cache key omits Vary/auth; authenticated response cached publicly |
| Cache deception via path normalization |

## Overlap

Open redirects → `review-frontend`. SSRF → `review-injection`. Tenant from subdomain → `review-authz`.

## Checklist gate

Open [`checklist.md`](checklist.md) if infra has reverse proxy/CDN or code reads Host/X-Forwarded headers.
