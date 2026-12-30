---
name: review-injection
description: >-
  Source-to-sink review: SQL/NoSQL/command injection, XSS, SSRF, file upload,
  path traversal, deserialization. Use when user input reaches queries, shell,
  HTML, redirects, HTTP clients, filesystem, or parsers.
---

# Review: Injection

Report via `code-review` finding format. Trace: SOURCE → validate/sanitize → auth/authz → SINK → impact.

## Sources

HTTP body/query, headers, cookies, WS/GraphQL, files, filenames, URLs, webhook payloads, DB fields used in queries, env from untrusted config.

## Sinks (trace each)

SQL/NoSQL, shell, filesystem, HTML/DOM, templates, redirects, outbound HTTP, LDAP/XML/XPath, eval/dynamic import, regex (ReDoS), deserializers, cloud APIs.

## Quick checks

| Area | Fail if |
|---|---|
| SQL | raw string concat; unsafe `ORDER BY`/identifiers; ORM escape hatch without bind |
| NoSQL | `$where`, operator injection via object merge, dynamic filter from user object |
| Command | user input in `exec`/`spawn`/shell string |
| XSS | unsanitized user HTML in `innerHTML`/`dangerouslySetInnerHTML`/templates; no context encoding |
| SSRF | server fetches user URL without allowlist; no block private IP/metadata; redirect follow |
| Upload | extension-only check; no magic bytes; executable stored web-accessible; zip/symlink bomb |
| Path | `../` before canonicalize+authz; user controls base path or symlink target |
| Deserialize | unsafe YAML/XML/object parse on attacker data → RCE/pollution |

## SSRF chain (cloud)

User URL → server fetch → metadata/credentials → cloud API → privilege escalation. Mandatory when cloud exists.

## Upload → RCE paths

Polyglot, SVG script, archive traversal, image/doc parser bugs, SSRF via processor, public bucket + executable MIME.

## Checklist gate

Open [`checklist.md`](checklist.md) only if diff hits query builders, outbound fetch, upload handlers, path join, template render, or deserialize — and short checks aren't enough.

## References

Archive extraction (ZIP-slip, link entries): [`references/bypass-patterns.md`](references/bypass-patterns.md). Who controls each source, and which TS/Node/Mongo/React/Phaser patterns the framework already mitigates (flag the escape hatch): [`references/source-control-and-framework-mitigations.md`](references/source-control-and-framework-mitigations.md).
