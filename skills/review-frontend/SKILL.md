---
name: review-frontend
description: >-
  Frontend and browser security: open redirects, clickjacking, CSP, postMessage,
  DOM XSS, localStorage tokens, client-side auth assumptions. Use for React/Vue
  UI, browser APIs, or redirect/callback URL handling.
---

# Review: Frontend & Browser

Report via `code-review` finding format. **Hiding a button is not authorization** — enforce server-side.

## Open redirects (§41)

Audit `Location`, callback, returnUrl, next, redirect_uri, login continuation. Fail: attacker URL in redirect without allowlist.

## Clickjacking & headers (§42)

CSP `frame-ancestors`, X-Frame-Options, HSTS, Referrer-Policy, Permissions-Policy, nosniff. Credentialed pages frameable = fail.

## postMessage (§43)

Validate `origin`, source, message schema, auth context. Never trust message body alone.

## DOM & client storage (§44)

| Check | Fail if |
|---|---|
| XSS | unsanitized HTML; dangerous DOM APIs (see `review-injection`) |
| Tokens | JWT/session in localStorage accessible to XSS |
| Config | API keys, internal URLs in bundle/env exposed to client |
| Authz | UI-only permission checks; hidden controls still callable via API |
| Source maps | prod maps expose secrets/internal paths |

## Overlap

XSS sinks → `review-injection`. CSRF/cookies → `review-api-surface`. OAuth redirects → `review-authz`.

## Checklist gate

Open [`checklist.md`](checklist.md) if diff touches redirects, CSP, postMessage, client storage, or SPA auth guards.

## References

Indirect XSS carriers (URL schemes, Markdown, SVG, `postMessage`, embedded game/iframe content): load [`references/bypass-patterns.md`](references/bypass-patterns.md).
