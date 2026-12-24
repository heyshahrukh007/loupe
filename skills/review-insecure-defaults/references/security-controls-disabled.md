# `security-controls-disabled` — protective controls switched off

CWE-693. Header/CSRF/rate-limit middleware installed and then
disabled in config — often to unblock an embed, a webhook, or a
load test — while the routes it protected keep their assumptions.
The finding is the gap between what the control was for and what
still relies on it.

## Report when

- CSP is off on pages rendering user content; frame protection off
  on credentialed pages; HSTS off on a site served over HTTPS.
- CSRF protection is off while cookie-authenticated mutations exist
  and no token/origin/SameSite story replaces it.
- Rate limiting is off (or defaults off) on login, OTP, password
  reset, or other credential-guessing surfaces.

## Skip when

- The control is replaced by an equivalent at another layer (CDN
  headers, gateway rate limit, token auth that makes CSRF moot) —
  cite the replacement and its scope.
- The disabled control never applied to this surface (CSP on a
  JSON-only API with no HTML rendering) — say why it cannot bite.
- The off switch is scoped to one route that needs it (a webhook
  exempt from CSRF, signature-verified instead), not global.

## Vulnerable

```ts
app.use(helmet({ contentSecurityPolicy: false }));
export const csrfProtection = false;
export const rateLimit = false;
```

## Secure

```ts
app.use(helmet({
  contentSecurityPolicy: { directives: { defaultSrc: ["'self'"] } },
}));
export const csrfProtection = true;
export const rateLimit = { windowMs: 60_000, max: 100 };
```

Verifier sink to cite: one route/page that relied on the disabled
control, and the absence of a replacement on that path.
