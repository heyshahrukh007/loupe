# Source control and framework-mitigated patterns

Two tables that prevent the two classic review errors: flagging a
sink whose source no attacker controls, and flagging a pattern the
framework already neutralizes — while missing the escape hatch
where it does not.

## Server-controlled vs attacker-controlled sources

| Source | Controlled by | Review consequence |
|---|---|---|
| Env vars, deploy config, feature flags set by operators | Server/operator | Not an SSRF/injection source by itself; an insecure *default* for it is `review-insecure-defaults`, not injection |
| Tenant/admin-editable settings stored in DB | Privileged user, possibly a different tenant | Attacker-controlled for everyone below that privilege; trace who can write it |
| DB fields written earlier from user input (names, URLs, notes) | Attacker, stored | Stored-source: second-order injection/XSS when later used in queries, HTML, shell, or outbound requests |
| Request body/query/path, uploaded file names and contents | Attacker | Primary sources; every sink needs validation/encoding for its context |
| Headers | Split: `Host`, `X-Forwarded-*`, `Referer`, `User-Agent` are caller-set unless a trusted proxy overwrites them; proxy-set headers are server-controlled only behind that proxy | Name the proxy that sanitizes, or treat as attacker input |
| Webhook payloads | Provider, *after* signature verification; attacker before it | Unverified payload = attacker input (see `review-api-surface` bypass reference) |
| MCP tool arguments / LLM output | Model, influenced by whoever can prompt or poison its context | Never authorization; validate like request input, scope like a credential |
| Provider API responses | Third party | Trusted for shape only after schema validation; a compromised/odd response must not become a query, path, or redirect unchecked |
| Filenames from archives/imports | Attacker | Path traversal source (ZIP-slip reference in this skill) |

Rule: a finding names the source's controller and the boundary
crossed. "User input reaches X" where the input is operator config
is a false positive; "config reaches X" where a tenant can edit
that config is a missed finding.

## Framework-mitigated patterns (flag the escape hatch, not the pattern)

| Stack | Mitigated by default | Escape hatch to flag |
|---|---|---|
| Mongoose/MongoDB | Query values are parameterized; `{ name: input }` cannot break out of the value position | Operator injection when a whole object is accepted (`{ $gt: '' }` as a "string" field), `$where` JavaScript, user-built aggregation stages, raw driver queries with string-built filters |
| React | JSX text interpolation is escaped | `dangerouslySetInnerHTML`, `javascript:`/`data:` URLs in `href`, unsanitized Markdown HTML, `postMessage` handlers without origin checks (frontend bypass reference) |
| Phaser / canvas games | Canvas text rendering does not parse HTML | DOM-element overlays using `innerHTML` with player-supplied strings, unsandboxed iframes for untrusted content, SDK callbacks trusted for score/reward authorization |
| Node.js process | `execFile`/`spawn` with an argument array does not invoke a shell | `exec`/`spawn(..., { shell: true })` with interpolated input, argument injection via leading `-` flags even without a shell |
| Express-style routing | Route params are decoded strings, not code | Redirects to caller-supplied URLs without allowlist, `res.send` of unsanitized HTML, static file serving with caller-controlled paths |
| TypeScript | Types constrain shape at compile time | Types are erased at runtime: an `as` cast or unchecked `req.body` typed as a DTO validates nothing — runtime validation is the control |

Report when: the escape hatch is used with an attacker-controlled
source (table above) reaching the sink. Skip when: only the
mitigated pattern is present — say which mitigation covers it, so
the next reviewer does not re-flag it. "The framework handles it"
without naming the mechanism and checking for the escape hatch is a
rationalization to reject.
