# API bypass patterns: webhook HMAC and mass assignment

## Webhook HMAC verification

Signature checks fail in the plumbing, not the algorithm:

- **Parsed before verified**: the framework JSON-parses and
  re-serializes the body, so the HMAC is computed over different
  bytes than the provider signed — or verification is skipped
  because it "never matched". Verify over the raw body.
- **Empty/missing secret verifies**: the secret env var is unset and
  the fallback is `''` or a known default, so anyone can sign.
  Pair with `review-insecure-defaults` (`env-fallback-secrets`).
- **Non-constant-time compare**, or comparison of hex strings with
  early exit; use the platform timing-safe equality on equal-length
  buffers.
- **No replay window**: a captured valid payload replays forever.
  Check the signed timestamp against a tolerance and make the
  handler idempotent on the provider event id.
- **Algorithm/encoding confusion**: accepting `sha1=` alongside
  `sha256=`, trusting an unsigned field to select the secret, or
  verifying only when a signature header is present.
- **Rotation gap**: only the new secret is accepted (events drop)
  or the old secret is accepted forever after rotation.

Report when: an unsigned, wrongly-signed, or replayed payload can
drive a state change (payment credited, subscription changed) —
name the state change. Skip when: raw-body verification with a
required secret, timing-safe compare, timestamp tolerance, and
event-id idempotency are all on the path; cite each.

## Mass assignment (Mongoose-shaped)

The request body becomes the update: `Model.updateOne(filter, req.body)`,
`new Model(req.body)`, `Object.assign(doc, req.body)`,
`{ $set: req.body }`. Fields the contract never offered — `role`,
`ownerId`, `tenantId`, `balance`, `emailVerified`, `status` —
become writable because the schema has them.

- Schema `strict: true` (the Mongoose default) drops undeclared
  paths but does **not** protect declared sensitive paths; the
  allowlist must be per-endpoint, not per-schema.
- Nested paths and dotted keys (`profile.role`, `$set` operators,
  `__proto__`-shaped keys) slip past shallow allowlists that copy
  top-level keys only.
- Create paths checked, update paths not (or the reverse); admin
  DTO reused on a self-service route.
- MCP tool arguments passed through to the same update helper —
  tool schema is a contract, not an allowlist enforcement.

Report when: a caller-controlled field outside the endpoint's
contract can persist on a security-relevant path. Skip when: the
handler builds the update from named, validated fields (allowlist
DTO) on every variant path. Fix shape: explicit field list +
type/range validation per field; regression test posts a forbidden
field and asserts it did not persist.
