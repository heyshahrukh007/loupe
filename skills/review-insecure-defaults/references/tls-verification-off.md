# `tls-verification-off` — certificate verification disabled

CWE-295. An outbound TLS connection that accepts any certificate:
the encryption remains, the authentication of the peer does not, so
a network attacker becomes the database, payment API, or webhook
target. Usually added to silence a local/self-signed error and then
copied into production config.

## Report when

- The connection carries credentials, tokens, personal/financial
  data, or responses the app trusts for decisions.
- The switch is process-wide (`NODE_TLS_REJECT_UNAUTHORIZED=0`) or
  set in shared client defaults, so every caller inherits it.
- It is gated on an env var whose absence means "off" rather than
  "verify".

## Skip when

- The peer is a local development service with a self-signed cert,
  the code cannot ship, and no real credential crosses it.
- Verification is replaced by pinning the expected CA/certificate
  for that peer — cite the `ca`/pin configuration.
- The endpoint is public, read-only, and its response is treated as
  untrusted input with no decision resting on its authenticity.

## Vulnerable

```ts
const client = new ApiClient({
  baseUrl: 'https://payments.example.com',
  rejectUnauthorized: false,
});
```

## Secure

```ts
const client = new ApiClient({
  baseUrl: 'https://payments.example.com',
  rejectUnauthorized: true,
});
```

Verifier sink to cite: the request made over the unverified
connection and what credential or trusted response crosses it.
