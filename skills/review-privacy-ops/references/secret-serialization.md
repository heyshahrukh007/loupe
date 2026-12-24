# Secret serialization: secrets leaking through output shapes

Secrets rarely leak through a line that says "print the secret".
They leak through serialization: a whole object stringified, spread,
logged, traced, or returned, carrying fields nobody listed. Review
the *shape* that leaves the process, not just the fields named.

## Leak paths to trace

| Path | Shape to hunt |
|---|---|
| JSON responses | `res.json(user)`, returning an ORM document, spread `{...record}` after adding public fields |
| Logs | structured logger given a whole config/request/user object; error objects with `cause`/config attached |
| Error responses | exception message or stack echoing connection strings, headers, env |
| Tracing spans | span attributes/tags set from request headers, tool arguments, provider payloads |
| MCP/tool results | tool returns the stored record including token/scope fields to the calling model |
| ORM serialization | Mongoose `toJSON`/`toObject` without a transform; virtuals or getters exposing hashes; Prisma `select` omitted so every column returns |
| Exports/reports | CSV/JSON export built from the raw document instead of an allowlisted row shape |
| Client state | server props/hydration payload embedding env or session internals |

## Report when

- A secret-shaped field (password hash, token, API key, session id,
  webhook secret, connection string) is reachable in an output shape
  an unauthorized party can read — name the field, the serializer,
  and the reader.
- Redaction is denylist-based (`delete obj.password`) on an object
  whose fields grow over time; the next secret field ships by
  default. Allowlist DTOs are the fix shape.
- Logger redaction paths do not cover the nested shape actually
  logged (`req.headers.authorization` vs `headers.authorization`),
  or error serialization includes request/config objects.

## Skip when

- The output shape is an explicit allowlist (DTO, `select`, schema
  transform) and a test pins the returned keys.
- The value is a public identifier (publishable key, client id) and
  grants nothing alone — say what it grants.
- The sink is a private, access-controlled audit store designed to
  hold the field, with retention to match.

Fix shape: build the output from named fields at the boundary;
never serialize the stored object and subtract. Regression test:
assert the serialized keys exactly, so a new secret field fails CI
instead of shipping.
