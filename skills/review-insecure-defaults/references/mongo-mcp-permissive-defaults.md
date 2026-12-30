# `mongo-mcp-permissive-defaults` — permissive Mongo/MCP defaults

CWE-862. Data-layer and tool-layer defaults that widen what a caller
can do: Mongoose schemas accepting undeclared fields, `$where`
JavaScript evaluation, MCP/API scopes or tool allowlists defaulting
to the wildcard, connections/tools writable by default. Each turns a
narrow grant into a broad one without any single line looking wrong.

## Report when

- A schema with `strict: false` (or an update path bypassing schema
  filtering) persists request bodies — attacker-chosen paths such as
  role/owner/balance fields land in documents.
- `$where` (or raw aggregation with user-built stages) evaluates
  caller-influenced JavaScript/expressions server-side.
- An MCP server or API token defaults to wildcard scope/tools, or a
  read path inherits write/purge tools because `readOnly` defaults
  false; check what a freshly issued token can call.

## Skip when

- `strict: false` is the TypeScript compiler option, not a schema —
  a different candidate; kill it at step 3 with the file's role.
- The wildcard scope is narrowed per-token at issuance and the
  default is unreachable for issued credentials — cite issuance.
- The writable default is on a scratch/derived store whose contents
  no security decision trusts.

## Vulnerable

```ts
const accountSchema = new Schema(fields, { strict: false });
export const mcpDefaults = { scopes: ['*'], readOnly: false };
```

## Secure

```ts
const accountSchema = new Schema(fields, { strict: true });
export const mcpDefaults = { scopes: ['records:read'], readOnly: true };
```

Verifier sink to cite: the write/tool call the permissive default
allows (persisted field, evaluated query, purge tool) and whose
credential reaches it.
