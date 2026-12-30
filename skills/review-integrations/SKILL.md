---
name: review-integrations
description: >-
  Third-party integrations, mobile clients, AI/LLM agents, MCP tools, RAG,
  agentic CI, and skill self-audit before install. Use for external APIs,
  OAuth providers, LLM tool calls, prompt handling, MCP servers, agents in
  CI workflows, auditing a skill/plugin before installing it, mobile deep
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

## MCP / agent audit

Open [`references/mcp-agent-audit.md`](references/mcp-agent-audit.md)
when recon finds an MCP server, agent tool-calling, or RAG surface:
overpermissioning and write scope (per-tool least privilege, negative
tests with read-scoped credentials, destructive tools gated by
unforgeable confirmation), injection via tool results and repo files,
agent-supplied value injection (model arguments are untrusted input;
actor derived from the credential, never from an argument), exfil
paths (read tools + any outbound channel), tool-schema sharp edges
(scoundrel / lazy / confused adversaries), excessive agency, and
context-file trust — README/SECURITY claims are claims to verify at
file:line, not facts. **LLM Top 10 tags (`LLM01:2025`, edition
pinned) only when recon finds the surface**; no surface, no LLM tags
or coverage units.

## Agentic actions in CI

Open [`references/agentic-actions-ci.md`](references/agentic-actions-ci.md)
when CI runs an agent or untrusted text reaches a powered job:
expression injection into prompts, `pull_request_target` + PR-head
checkout, dangerous sandbox configs, wildcard allowlists, token
scope, cache/artifact poisoning. Safe-patterns table (`${{ }}` in
`run:`/prompt vs `if:`/`env:`); pinning flagged only when the job
holds secrets/OIDC/write/deploy power. A HIGH needs five elements
(entry point, payload, mechanism, impact, PoC sketch) or it is
MEDIUM. External-attacker model; zero findings is a valid result.

## Skill self-audit (before install)

Open [`references/skill-self-audit.md`](references/skill-self-audit.md)
before installing or trusting any skill/plugin: deterministic
structural leads first
(`node <loupe>/scripts/skill-audit.js scan --root <skill-dir>` —
frontmatter hooks, load-time shell, install scripts, escaping
symlinks, image-metadata instructions, hidden characters, broad
allowlists; exit 0/1/10/64, zero inspected is incomplete), permission
tier 0–3 from structural reach, then intent analysis —
performing-vs-discussing injection, description/instructions
alignment, config/memory poisoning. A clean scan is never the
verdict.

## Overlap

Webhooks → `review-api-surface`. SSRF → `review-injection`. OAuth → `review-authz`.
General workflow hygiene → `review-supply-config` (agentic CI here is the agent slice).
Lifecycle/parity + spec-to-code → `review-audit-process`.

## Checklist gate

Open [`checklist.md`](checklist.md) if diff touches external SDK, LLM tools, MCP tools, agent CI, a skill being installed, RAG, or mobile auth/storage.
