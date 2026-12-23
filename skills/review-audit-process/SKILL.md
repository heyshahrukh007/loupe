---
name: review-audit-process
description: >-
  Full audit orchestration: scope discovery, architecture, threat model, attack
  surface inventory, evidence ledger, coverage matrix, final report, completion
  criteria. Use for comprehensive security audit or audit planning.
---

# Review: Audit Process

Report via `code-review` finding/remediation format. Breadth first, depth where risk requires.

## Phase 0 — Scope

Inventory: apps, packages, services, workers, CLI, infra, envs. Inspect manifests, lockfiles, Docker/k8s/Terraform, CI, OpenAPI/GraphQL schemas, migrations. Never silently skip dirs.

| Output | Fields |
|---|---|
| Component inventory | Component, type, tech, security relevance |
| Coverage | Component, audited, reason skipped |

## Phase 1 — Architecture

Reconstruct from code (not README alone): clients → CDN/WAF → LB → API → auth → authz → logic → DB/queue/storage/external. Flag doc vs actual discrepancies.

## Phase 2 — Threat model

Actors: anonymous, authenticated user, tenant peer, admin, support, API key, compromised third party, insider. Assets: creds, PII, money, secrets, tenant data. Trust boundaries: client/server, service/service, tenant, admin.

## Phase 3–4 — Requirements & attack surface

Declared API inventory vs discovered (grep routes, GraphQL, WS, jobs, webhooks, admin). Compare inventories.

## Evidence ledger (§69)

Per area: scope, files, surfaces, properties checked, evidence, tests, findings, N/A, not verifiable, skipped + reason. No absence-of-evidence = safe.

## Orchestration (§89–90)

Track states: component DISCOVERED→CLOSED; finding CANDIDATE→FINALIZED; invariant IDENTIFIED→STATUS. Escalate depth on auth bypass, tenant break, secret leak, RCE, SSRF+cloud, payment abuse, LLM tool auth fail.

## Final report (§85)

Executive summary | Scope | Architecture | Threat model | Attack surface | Findings by severity | Attack chains | Invariants status | Coverage matrix | Remediation P0–P3 | Residual risk (unverified, runtime-only, needs creds).

## Completion (§86)

Not complete until: structure inventoried, arch+threat model done, API inventories compared, all applicable domain skills walked, coverage matrix filled, residual risk stated.

## Checklist gate

Open [`checklist.md`](checklist.md) for full audit or when building coverage matrix / handoff.

## Lifecycle/parity + spec-to-code

Open [`references/lifecycle-parity-spec.md`](references/lifecycle-parity-spec.md)
for full audits and whenever a spec/contract is in scope. Parity:
from the entry-point inventory, line up create/read/update/delete
(plus export/bulk/admin/MCP equivalents) per resource and compare
authn/owner/scope/validation/audit guards in a matrix — asymmetries
are candidates, traced before they are findings, legitimate
differences recorded with the control at file:line. Spec-to-code:
split compound requirements, verdict each atom
`implemented|partial|contradicted|absent|stronger-than-spec|undecidable`
(partial is usually the serious one), reverse-sweep undocumented
behaviour, and run two refuters (code-side + spec-side) before
reporting. Findings record `specVerdict: {verdict, requirement,
source}`; `undecidable` never carries a confirmed verdict.
