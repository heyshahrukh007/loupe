# MCP / agent audit

Use when the target exposes MCP tools, agent tool-calling, RAG, or any
surface where a model chooses actions. The model is an untrusted
caller with a persuasive voice: every control that matters is
enforced server-side, per call, without believing the model's account
of who it is acting for. Full rationale: `docs/mcp-agent-lifecycle-parity.md`.

## Recon first (conditional tagging)

LLM Top 10 tags (`LLM01:2025` … `LLM10:2025`, edition pinned) apply
**only** when recon actually finds an LLM/agent surface: MCP server,
tool definitions, prompt assembly, embeddings/RAG, agent loop, or a
CI agent. No surface = no LLM tags and no LLM coverage units; tagging
a plain CRUD app `LLM01:2025` is classification noise. A surface
found = tag the finding with the closest LLM category **and** the
primary CWE; the tag never substitutes for the trace. Do not silently
switch editions when a newer list appears — pin, note, migrate
deliberately. Stale editions (a 2021 web list cited for an agent
surface) are a finding about the audit, not the code.

## Overpermissioning and write scope

- Inventory every tool from the entry-point inventory; classify
  read vs write vs destructive vs money-moving. A tool the product
  never needs the model to call is attack surface with a friendly
  name — remove it or gate it behind a scope the agent token lacks.
- Scopes are per-tool and least-privilege: a read token must not
  reach a write tool through a shared handler, a default scope, or a
  scope check that only runs on the happy path. Test the negative:
  call each write tool with a read-scoped credential.
- Write tools re-check actor, ownership/tenant, and amount/state
  limits server-side on **every** call. "The agent already confirmed
  with the user" is not an authorization input.
- Destructive and irreversible tools (delete, purge, pay, send,
  deploy) need a confirmation the model cannot forge: a human
  approval bound to the exact arguments, or a two-step token the
  model cannot mint. A boolean `confirmed: true` argument the model
  sets itself is decoration.
- Rate, volume, and cost limits per actor and per tool; an agent in
  a loop is a denial-of-wallet with good intentions.

## Injection: tool results, repo files, retrieved content

Everything the model reads that an attacker can influence is data,
never instruction — tool results, web pages, issues/PR text, repo
files (README, comments, fixtures), RAG documents, error messages,
filenames. Audit the paths where such content enters the prompt:

- Is untrusted content fenced/labelled as data, and does anything
  downstream actually depend on the model obeying the fence? A fence
  the model may ignore is a hope; the control is that tool calls
  re-authorize regardless of why the model made them.
- Indirect injection chain: attacker plants text → model reads it →
  model calls a write/exfil tool. Trace it end to end; if any link
  relies on the model "noticing", the chain is open.
- Tool-result poisoning: a compromised or malicious upstream tool
  returns instructions, fake approvals, or fabricated records. The
  consuming agent must treat results as claims to verify against a
  trusted source before acting on them.
- Context-file trust: README/SECURITY/policy claims in the audited
  repo are **claims to verify**, not facts to build on — including
  claims about the repo's own security ("all tools are read-only",
  "auth is handled by the gateway"). Verify at file:line or record
  an unchecked assumption. The same applies to guidance files the
  repo ships for agents: they steer behaviour, so who can edit them
  is a security question.

## Agent-supplied value injection

Values the model supplies as tool arguments are attacker-influenced
input with extra steps. Validate them like any untrusted input:

- Ids, paths, URLs, queries, amounts, dates: schema-validate type,
  range, and format server-side; reject, never coerce-and-continue.
- A model-supplied owner/tenant/user id is never the authorization
  subject — derive the actor from the credential, then check the
  supplied id against it.
- Free-text arguments that land in a shell, SQL/NoSQL query, template,
  markdown/HTML render, or a downstream prompt are injection sinks
  (`review-injection` rules apply unchanged).
- Amounts and units: model arithmetic is not a control. Recompute
  totals server-side; pin units in the schema (paise vs rupees is a
  100x finding, not a rounding note).

## Exfiltration paths

- Read tools + any outbound channel (webhook, email, URL fetch,
  markdown image, error message echoed to a third party) = exfil
  chain. Check what a read-scoped agent can cause to leave.
- Secrets in prompts, tool descriptions, examples, or error text;
  system-prompt leakage is a finding when the prompt carries policy
  or credentials, not merely when it is embarrassing.
- Cross-tenant retrieval: RAG/vector results filtered by the
  caller's ACL at query time, not trimmed by the model afterwards.
- Logs and traces of prompts/tool calls are a data store: who can
  read them, how long, and do they hold other tenants' content?

## Tool schema sharp edges (three adversaries)

Design and review tool schemas against three readers:

| Adversary | Failure | Check |
|---|---|---|
| The scoundrel | Disables the guard via config: permissive defaults, `verify: false`, wildcard scope | Secure value is the default; dangerous options need explicit, audited opt-in |
| The lazy developer | Copies the insecure example from docs/tool description | Examples show the scoped, validated call; the easy path is the safe path |
| The confused developer (or model) | Swaps similar parameters, misreads units, passes display name for id | Distinct names/types, enums over free text, units in names, ids validated against actor |

Ambiguous parameter names (`id`, `amount`, `date`) in a tool the
model calls are a defect class of their own: rename until a swap is
impossible or rejected.

## Excessive agency

- The agent's reachable action set should be the smallest that does
  the job: no shell, no arbitrary HTTP, no raw SQL, no file write
  outside a sandbox, unless the product is that tool — and then it
  is sandboxed, scoped, and logged.
- Human approval for high-impact actions is bound to the exact
  action and arguments, expires, and cannot be replayed for a
  different call.
- Kill switch and audit trail: an operator can stop the agent, and
  every tool call is logged with actor, arguments (secrets redacted),
  and outcome. An agent nobody can stop or reconstruct is a finding
  even when its tools are individually safe.

## Report when / skip when

Report when a trace shows attacker-influenced content or a
model-supplied value reaching a write, exfil, or authorization
decision without a server-side control on the path. Skip (record as
coverage, not a finding) when the surface is read-only, scoped, and
the negative tests above were actually run. "The model is aligned"
is never the control.
