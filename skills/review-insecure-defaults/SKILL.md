---
name: review-insecure-defaults
description: >-
  Insecure-defaults sweep: env-var secret fallbacks, hardcoded default
  credentials, CORS wildcard, auth open by default, debug/dev bypasses,
  TLS verification off, permissive cookie/session defaults, registration
  privilege defaults, network bind exposure, disabled security controls,
  permissive Mongo/MCP defaults. Use when config, env handling, auth
  defaults, or framework options are in scope, or on every full audit.
---

# Review: Insecure Defaults

Report via `code-review` finding format. The defect class: **the value
that runs when nobody configured anything is the insecure one** — a
fallback secret, a wildcard, a switch defaulting off. Deployment
usually supplies the safe value, which is exactly why these survive
review: the dangerous branch is the one nobody exercised.

This skill is a corpus, three artifacts that must agree category for
category (checked by `scripts/corpus-check.js validate`):

- this file's workflow table (one row per category),
- `seed-patterns.json` (candidate patterns per category),
- `references/<category>.md` (Report-when / Skip-when, vulnerable and
  secure examples; the vulnerable example must match a seed pattern,
  the secure one must match none).

If the corpus is unreadable or fails validation, **abort the sweep**
and record a coverage gap. Do not reconstruct categories from memory —
a guessed corpus reports its own recall as coverage.

## Workflow

| Category | Sweep for | Reference |
|---|---|---|
| `env-fallback-secrets` | secret env vars with literal or weak fallbacks | references/env-fallback-secrets.md |
| `hardcoded-default-secrets` | secret literals assigned in code/config | references/hardcoded-default-secrets.md |
| `cors-wildcard` | wildcard or reflect-any CORS, bare `cors()` | references/cors-wildcard.md |
| `auth-open-by-default` | auth switches off, anonymous by default, privileged default role | references/auth-open-by-default.md |
| `debug-and-dev-bypass` | debug on, dev/mock bypasses, `NODE_ENV !== 'production'` gates | references/debug-and-dev-bypass.md |
| `tls-verification-off` | `rejectUnauthorized: false` and friends | references/tls-verification-off.md |
| `cookie-session-defaults` | `secure`/`httpOnly` off, `SameSite=None` without reason | references/cookie-session-defaults.md |
| `registration-privilege-defaults` | signup role/verified/approval defaults | references/registration-privilege-defaults.md |
| `network-bind-exposure` | `0.0.0.0` / `::` listeners, esp. admin/internal/MCP | references/network-bind-exposure.md |
| `security-controls-disabled` | CSP/CSRF/rate-limit/frame/HSTS switched off | references/security-controls-disabled.md |
| `mongo-mcp-permissive-defaults` | schema `strict: false`, `$where`, wildcard scopes/tools, writable-by-default | references/mongo-mcp-permissive-defaults.md |

1. **Validate the corpus** before sweeping:
   `node <loupe>/scripts/corpus-check.js validate`
   (exit 10 = corpus unreadable → abort with a gap; exit 1 = drift →
   fix the corpus or record the gap, never sweep a drifted corpus and
   call it coverage).
2. **Derive stack patterns.** Seed patterns cover generic TS/Node/
   Mongo/MCP shapes; the target's own config shapes are where its
   defaults live. Inspect how this stack declares defaults — framework
   config objects, env schema/validation, MCP tool registration and
   scope defaults, Mongoose schema options, session/cookie setup,
   feature-flag defaults — and write derived patterns for the shapes
   you find:
   `{"patterns":[{"category":"<corpus category>","regex":"...","note":"why this is a candidate"}]}`
   Derived patterns are **required**. An empty derived list is a named
   coverage gap (`derived-stack-patterns` in `not_inspected`/gaps),
   never a clean result: it means the sweep only looked for generic
   shapes in a codebase whose defaults are stack-shaped.
3. **Collect candidates, unclassified.** Run
   `node <loupe>/scripts/corpus-check.js scan --root . --derived <file> --out .loupe/default-candidates.json`
   (or grep the seed + derived patterns by hand). Collection assigns
   **no severity and no verdict** — a hit is a candidate at
   `category:file:line`, deduplicated on that key. Do not pre-filter
   by how serious a hit looks; filtering is the verifier's job, and
   recall lost at collection is invisible later. Candidates in tests,
   fixtures, and examples are collected and tagged
   `test-or-example`; killing them is step 1 of verification, not a
   reason to never see them.
4. **Verify each candidate with the refuting protocol** (below),
   loading the category reference for Report-when / Skip-when.
5. **Report survivors** in the finding format, tagged with the
   category's CWE (in `seed-patterns.json`) and the sink cited at
   step 4. Refuted candidates go in the refuted section with the
   killing step named; incomplete traces are refuted as incomplete
   and, when the missing code is outside the reviewed scope, also
   recorded as a coverage gap.

## Refuting-verifier protocol

The verifier is not the collector (finder ≠ verifier where the host
allows it) and starts from **`refuted: true`**. The candidate must
earn its way out; the verifier's job is to kill it. Run the killing
steps **in order** and stop at the first one that kills:

1. **Reachable in production?** Test/fixture/example-only code, dead
   code, a script that never ships, a branch the build strips —
   killed. "Probably not deployed" is not a kill; name the evidence
   (build config, entry-point inventory, packaging) or move on.
2. **Is the insecure value the one that runs?** A later override, an
   env schema that rejects the fallback, config layering that always
   replaces it, a wrapper that forces the safe value — killed, with
   the overriding file:line cited. An override that itself depends
   on an env var being set does not kill; that is step 5.
3. **Actually insecure?** Some defaults are safe in context: wildcard
   CORS on a public, credential-free, read-only response; `0.0.0.0`
   on the public web port inside a container; `strict: false` in a
   TypeScript compiler config. The category reference's Skip-when
   list is the bar — match a skip condition with evidence, or move on.
4. **Reaches a security decision?** Trace the value to the sink and
   cite it file:line: the signature check using the fallback secret,
   the `Access-Control-Allow-Origin` header on a credentialed
   response, the TLS connection to the payment/database host, the
   `Set-Cookie` attributes on the session cookie, the role written
   for a self-registered account, the scope check an MCP write tool
   passes. No sink, no finding — an insecure value nothing reads is
   dead config (note it, do not report it as a vulnerability).
5. **Deployment always supplies the variable?** This **lowers
   severity; it never refutes.** The fallback still ships: a preview
   environment, a new region, a rotated secret name, a misspelled
   env var, or a self-hosted install takes the insecure branch, and a
   fallback secret in source is known to everyone with repo access
   forever. Record the deployment evidence, set severity for the
   realistic trigger, and keep the finding.

An **incomplete trace is refuted**: if any step cannot be answered
from the code in scope, the candidate does not become a finding on
suspicion. Record which step was unanswerable; if the answer lives in
code that was not inspected, that is a coverage gap, and the run is
partial.

Dedup key is `category:file:line` end to end — one candidate, one
verdict. The same root default appearing at several lines is several
candidates but one family: report the family once with every site,
and run the variant sweep (`docs/variant-sweep-pr-drive.md`) after
any fix.

## Rationalizations to Reject

- "Production sets that env var" — step 5: severity input, never a
  refutation. Show the schema that *rejects* a missing var, or the
  fallback is live code.
- "It's only a dev default" — prove the production build cannot take
  that branch (step 1/2 evidence), especially for
  `NODE_ENV !== 'production'`, which is true when `NODE_ENV` is unset.
- "The framework default is fine" — name the framework version's
  actual default and where this code inherits it; defaults change
  between versions and wrappers override them.
- "CORS `*` is harmless" — only with the Skip-when evidence: no
  credentials, no sensitive data, no state change. Reflect-any origin
  (`origin: true`) is never the harmless case.
- "Nobody would run it that way" — defaults are run exactly that way
  by the next environment, installer, or teammate. That is the class.

## Checklist gate

Open [`checklist.md`](checklist.md) when the sweep is manual (no
script run) or when reviewing the verifier's verdicts before
reporting.
