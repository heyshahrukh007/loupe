# `cookie-session-defaults` — permissive cookie/session attributes

CWE-614. Session cookies whose attributes default permissive:
not `Secure` (travels over HTTP), not `HttpOnly` (readable by any
script, so XSS becomes session theft), or `SameSite=None` without
the cross-site need that justifies it. Framework defaults vary by
version and wrapper — read what this code actually sets.

## Report when

- The cookie carries a session id or auth token and `secure` or
  `httpOnly` is off, or unset where the framework default is off.
- `SameSite=None` is set on an auth cookie without `Secure` and a
  stated cross-site embedding need.
- Session lifetime/rotation defaults are effectively unbounded
  (no expiry, no rotation on login or privilege change) — pair with
  the session-revocation bypass reference in `review-authz`.

## Skip when

- The cookie holds a non-sensitive preference the page script must
  read (theme, locale) and no auth decision trusts it.
- Attributes are set by a wrapper/middleware after this config —
  cite where the final `Set-Cookie` header is produced.
- `SameSite=None; Secure` is required for a documented embedded
  flow and CSRF is covered by tokens/origin checks on mutations.

## Vulnerable

```ts
res.cookie('session', sessionId, {
  secure: false,
  httpOnly: false,
  sameSite: 'none',
});
```

## Secure

```ts
res.cookie('session', sessionId, {
  secure: true,
  httpOnly: true,
  sameSite: 'lax',
});
```

Verifier sink to cite: the `Set-Cookie` header on the login/session
response and what the cookie authenticates.
