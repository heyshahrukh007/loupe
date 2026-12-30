---
name: review-privacy-ops
description: >-
  Logging, audit trails, error handling, privacy and data exposure. Use when
  reviewing log statements, error responses, PII handling, exports, or data
  lifecycle (collection through deletion).
---

# Review: Privacy & Ops

Report via `code-review` finding format. Logs are not authz unless explicitly designed.

## Logging & audit (§45)

Log: auth events, authz failures, privilege changes, API key ops, sensitive access, exports, admin actions.

| Fail if |
|---|
| Missing audit on security-critical actions |
| User-controlled log fields → injection/forgery |
| Passwords, tokens, full PII in logs |
| Missing actor, target, timestamp, outcome |

## Error handling (§46)

Prod errors leak: stack traces, SQL, paths, dep versions, secrets, env, auth details. Errors must not bypass transactions, skip audit, or return partial unauthorized data.

## Privacy & exposure (§53)

Map: collection → processing → storage → transmission → logging → export → deletion.

| Fail if |
|---|
| Excessive PII in API responses/lists |
| Retention/deletion not enforced |
| Export includes other users' data |
| Soft-delete still exposed via alt endpoint |

## Overlap

Secrets in logs → `review-supply-config`. API over-exposure → `review-api-surface`.

## Checklist gate

Open [`checklist.md`](checklist.md) if diff touches logging, error middleware, export, or PII fields.

## References

Whole-object serialization (JSON responses, logs, errors, tracing spans, MCP results, ORM `toJSON`): load [`references/secret-serialization.md`](references/secret-serialization.md). Allowlist output shapes; denylist redaction on growing objects is a finding.
