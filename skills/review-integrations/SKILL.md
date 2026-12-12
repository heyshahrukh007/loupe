---
name: review-integrations
description: >-
  Third-party integrations, mobile clients, AI/LLM agents and RAG. Use for
  external APIs, OAuth providers, LLM tool calls, prompt handling, mobile deep
  links, or SDK callbacks.
---

# Review: Integrations

Report via `code-review` finding format. Never trust third-party payload or LLM output as authorization.

## Third-party (§63)

Per integration: who authenticates, credentials, trust direction, data crossing boundary, trigger party, compromise impact.

Audit: cred scopes, webhooks, callbacks, retries, replay, signatures, timeout, SSRF, leakage, tenant mapping.

## Mobile (§62)

Token storage, deep/universal links, custom URL schemes, cert pinning/validation, local storage, biometrics, API authz, debug builds, logging, clipboard, exported components. **No client-only authz.**

## AI / LLM (§61)

| Area | Check |
|---|---|
| Prompt injection | direct, indirect, RAG doc, uploaded file, web content |
| Excessive agency | LLM can email/exec/DB/pay/API/delete without authz boundary |
| Data | secrets in prompts; cross-tenant RAG; vector DB isolation; provider logging |
| Tools | actor → authz → scope → validate → action → audit; LLM instruction ≠ authz |

## Overlap

Webhooks → `review-api-surface`. SSRF → `review-injection`. OAuth → `review-authz`.

## Checklist gate

Open [`checklist.md`](checklist.md) if diff touches external SDK, LLM tools, RAG, or mobile auth/storage.
