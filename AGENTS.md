# Loupe — engineering review on top of Ponytail

Loupe is the umbrella install: it vendors and activates **Ponytail** (default level **full**) for lean coding, then adds **security review** and **system design** skills.

- **Ponytail** owns always-on lean work and `/ponytail lite|full|ultra|off`. Quality-only: `/ponytail-review`, `/ponytail-audit`.
- **Loupe** `/loupe-review` / `/loupe-audit` run **Ponytail quality + Loupe security** (domain `review-*` / `db-a-plus`). Read-only unless asked to fix (then follow Ponytail). Say **security-only** to skip Ponytail on a Loupe command.
- **System Design**: `/loupe-design existing|proposed|compare` analyzes implemented architecture, evaluates proposed designs or compares both. Depth `focused|standard|deep` is independent of mode; default standard. `/loupe-architecture` maps architecture; `/loupe-flow` traces critical flows. Read-only by default.
- **`/loupe-pr`** runs the PR review lifecycle (default **review-only**: one GitHub review, no code changes). Pass **`drive`** to fix/reply/re-review/approve. No merge unless asked.
- When a PR is in scope, post the Loupe status loader (`scripts/pr-status.js start`) **immediately** — before diff read or analysis — and `complete`/`fail` when the review finishes.

Do not install Loupe session hooks alongside Ponytail. Use `node scripts/install.js`.

## When to use Loupe vs Ponytail review

| Ask | Use |
|-----|-----|
| Existing architecture analysis | `loupe-system-design` / `/loupe-design existing` |
| Proposed architecture evaluation | `loupe-system-design` / `/loupe-design proposed` |
| Design vs implementation comparison | `loupe-system-design` / `/loupe-design compare` |

## Review routing

| Ask | Use |
|-----|-----|
| Quality only (correctness, tests, lean) | `ponytail-review` / `ponytail-audit` |
| One-shot full review (quality + security) | `loupe-review` / `loupe-audit` |
| Security depth only | `loupe-review` / `loupe-audit` + **security-only** |
| PR review on GitHub (comment only) | `loupe-pr` |
| PR review + fix until clean | `loupe-pr` + **drive** |

## Review depth (Loupe commands only)

| Depth | Behavior |
|-------|----------|
| **lite** | Ponytail quality + ≤2 Loupe domain skills; name the deeper option in one line |
| **full** | Ponytail quality + S/M/L Loupe skill budget (≤15→2, 16–60→3, 61+→4); GitHub inline post when a PR exists |
| **ultra** | Ponytail audit + Loupe full-audit walk; push back on unjustified scope |

Pass depth as `/loupe-review lite` (or full/ultra). Not a session mode.

## System Design evidence

Use source paths/line ranges, document headings/pages or diagram nodes. Classify verified, inferred, assumed or unknown; absence of evidence is not proof of absence. Keep severity separate from confidence.

## Evidence

No finding from keywords/scanners alone. Trace source → sink with auth/authz on path. For HIGH/CRITICAL, trace variants (alt routes, methods, jobs, admin, GraphQL, WS). Never report CANDIDATE as confirmed without path proof.

Report everything found, at every severity — never pre-filter hunting by severity (recall silently collapses; filtering is for presentation, e.g. inline comments). Coverage that did not happen is a **gap**, listed separately from findings: a missing/failed check is not a clean result, and a run with gaps is partial, never "no issues found". Every pass claim names its evidence level: `source` (code read) | `build` (built/harness) | `runtime` (observed deployed).

## Priority (depth here first)

1. authn/session → 2. authz/ownership/tenant → 3. privileged ops/invariants → 4. secrets/financial/sensitive data → 5. input→sink → 6. integrations/webhooks → 7. cloud/CI/container → 8. races/state → 9. transport/browser → 10. DoS/abuse → 11. privacy/logging → 12. assurance/hardening

## Severity

| Level | Bar |
|-------|-----|
| CRITICAL | RCE, mass cred compromise, full tenant bypass, auth bypass, catastrophic cloud |
| HIGH | priv esc, auth RCE, serious data exposure, cross-tenant access, exploitable SSRF |
| MEDIUM | limited unauthorized access, stored XSS w/ reach, workflow abuse, moderate DoS |
| LOW | minor disclosure, defense-in-depth gap |
| INFO | hardening, architecture note |

## Finding format (chat / audit)

```text
## [SEVERITY] Title
Confidence: CONFIRMED | LIKELY | POSSIBLE | Evidence level: source | build | runtime
Verdict (second check, CRITICAL/HIGH/MEDIUM): confirmed | unclear | conditional (state condition) | refuted (state reason)
Invariant: INV-n from SECURITY_MODEL.md, when one is broken
Standards: CWE-<n> primary · A01:2025 (edition-pinned) · API1:2023 on API surfaces · LLM01:2025 only with an LLM/agent surface · or not_applicable
Entry point: the route/tool/job/webhook an attacker reaches it through
Category | Component | Files | Functions
Preconditions | Attacker input | Attack path
Boundary/invariant violated | Root cause | Evidence
Impact | Exploit scenario | Why controls fail
Fix (specific, minimal) | Defense-in-depth | Regression test
```

## PR inline comments

When posting to GitHub: plain English a teammate can skim — what goes wrong + how to fix (one or two short sentences). No severity labels, skill names, or unexplained jargon. Only HIGH/MEDIUM or clear bugs. Zero issues → `No issues on changed lines.`

## Never cut

Validation at trust boundaries, ownership checks, security evidence, accessibility when UI is in scope, anything the user asked for.

## Rationalizations to Reject

Each of these is a claim needing a file:line control on the path, or it stays a finding/gap: "the framework handles it" · "only admins can reach that" (prove the gate is server-side on every variant) · "the client validates it" · "it's internal-only" (name the network boundary) · "the scanner was clean" (what did it inspect?) · "we accepted that risk" (show the unexpired accepted-risk entry).

## Security model, baseline, second check, SARIF

If the repo has `SECURITY_MODEL.md` (root and/or component files), resolve it before reviewing (`scripts/security-model.js resolve --root . --for <path>`, root → component) and run its stale-reference check. Cite broken invariants as `INV-n` in findings. Only a resolved exclusion (confirmed + owner + unexpired review-by + matching scope) suppresses a finding; unresolved exclusions suppress nothing — placeholder owners are judged structurally — any placeholder token anywhere in the owner (none/tbd/tba/tbc/pending/awaiting/unassigned/unowned/nobody/no/null/undefined, an assign* form) is no owner — and confirmation likewise: any negation/future/pending/modal/qualifier token near "confirmed" ("confirmed (pending)", "nobody has confirmed", "must be confirmed", "pre-confirmed") is not confirmed ("confirmed — no issues found" is); err wide, write plain "Status: confirmed" with a named owner and date. Accepted risks carry review-by dates; expired ones are surfaced for re-decision, never silently renewed. A suspected invariant break is reported as a finding, never written into the model as an accepted risk. Model changes inside a PR are policy changes: an exclusion added in the same PR does not suppress that PR's findings without owner confirmation outside the PR. Details: `docs/security-model.md`.

Full audits write a private `.loupe/baseline.json` (gitignored; it lists
unfixed defects — never commit or share it). Reviews/PRs treat baselined
findings as known: counted, not re-reported, never merge-blocking.
CRITICAL/HIGH/MEDIUM findings get an independent verifier (finder ≠ verifier)
who first restates the claim (defect, root cause, trigger, impact, threat
model — Step 0; unrestatable = unclear), then re-traces: standard depth for
single-boundary MEDIUM, deep (variants + chain check) for CRITICAL/HIGH,
auth/tenant/money/crypto, invariant breaks, or conditional claims.
Confirmed findings are posted/reported as issues, conditional with
their condition, unclear chat-only, refuted never posted. Machine-readable
output: `findings.json` (findings + separate coverage `gaps`) +
`scripts/validate-findings.js` + `scripts/findings-to-sarif.js` (SARIF 2.1.0).
Checker exit codes: 0 clean · 1 findings/gate · 10 incomplete (gaps, zero
items inspected, overdue policy review) · 64 invalid. Details:
`docs/findings-baseline-sarif.md`.

## Standards tagging and coverage honesty

Tag every finding: one primary `CWE-<n>` (optional secondaries) and
one edition-pinned OWASP id (`A01:2025`; `API1:2023` on API surfaces;
`LLM01:2025` only when an LLM/agent surface exists), or explicit
`not_applicable` — bare unpinned ids (`A03`) are ambiguous across
editions and rejected. Tagging is classification, not evidence, and
"A01 clean" means nothing without coverage. Record coverage in the
findings document's `coverage` ledger: units of entry surface × trust
boundary × attack class (edition-pinned ids as the class axis, stable
slug ids; statuses planned/in_progress/blocked/covered/candidate/
deferred/out_of_scope/not_applicable). `covered` requires non-empty
`reviewed_paths` plus a check naming invariant/method/result
(validator-enforced); decisions (blocked/deferred/out_of_scope/
not_applicable) carry a reason; anything not looked at — missing or
failed scanner, unreadable surface — goes in `not_inspected` (a
missing scanner is not a clean result). A fresh-eyes coverage critic
hunts missing units/sibling paths before finalizing. Any unfinished
unit, `not_inspected` entry, or gap makes the report header say
partial, never "no issues found"; a coverage percentage is shown only
next to the deferred/blocked list, never alone. Check with
`scripts/coverage.js validate|summary` (0 complete · 1 gated partial ·
10 partial/no ledger · 64 invalid). Adding tags to a baselined finding
keeps it known; changing/dropping its classification un-knows it.
Details: `docs/standards-coverage.md`.

## Audit context and entry points

Before hunting on unfamiliar code: inventory the entry points
(`scripts/entry-points.js --root . --out .loupe/entry-points.json` —
mutating routes, MCP write tools, jobs/cron, webhooks, sensitive
reads, classified unauthenticated/authenticated/owner-scoped/admin/
internal/review-required; ambiguous auth is review-required, never
assumed safe; zero inspected is incomplete, exit 10), then write the
no-findings context dossier `.loupe/audit-context.md` as a hard gate:
entry points with the `INV-n` invariants each must uphold, assumptions
& guarantees scoped to entry points/money/auth (no per-function
fan-out), unverified assumptions as grep-able `UNCHECKED-ASSUMPTION:`
lines with file:line, open questions ranked as hunting leads.
Delegated context gathering returns fixed fields, not prose. Findings
name their `entryPoint`. Details: `docs/audit-context-entry-points.md`.

## Design findings, design baseline, decision records

System-design findings use the `kind:"design"` half of the findings.json envelope: axis, severity `blocker|major|minor|note` (never the security scale), confidence, evidence kind (`proposed|implemented|retired` × `code|document|runtime|deployment` × `unverified|assumed|documented|observed`), flow, component, invariant, consequence, smallest fix, reversibility, blast radius, status (`open|accepted-tradeoff|deferred-debt|needs-evidence|resolved|refuted`), decision ref, revisit trigger, expiry. Identity is ruleId + component/flow + invariant, not wording or line. Severity is calibrated qualitatively (impact × blast radius × irreversibility × time-to-hit, discounted by detectability/evidence) with **no numeric scorecard gates**; correctness, tenant authorization, sensitive-data/deletion, migration, and recoverability are non-compensable gates that strength elsewhere cannot average down. Do not reward adding a cache, queue, replica, or region by vocabulary alone — a component earns its place only with a measured constraint, the invariant it protects, an owner, its cost, and its failure behaviour. A fresh-eyes design verifier (finder ≠ verifier) returns `confirmed|refuted|needs-evidence|tradeoff-accepted|debt-recorded`; only confirmed open blocker/major gates. Invariant conflicts are presented as **Preserve / Layer on top / Revise** with when each is right, escalated to the human. Handoffs are named, not double-reported: exploitable defects to the security pass, code simplicity to Ponytail, schema depth to `db-a-plus`. Design backlog lives in a separate private `.loupe/baseline.design.json` (`scripts/design.js baseline create|check`): gate only new/worsened, expired acceptance returns to open and never silently renews, and an accepted trade-off must link an accepted ADR in `.loupe/decisions/` (MADR-minimal + revisit trigger + finding ids) or it is suppression. Decision debt records interest/principal/frequency/trigger/status; unnameable interest is a note, not debt. SARIF exports design findings only as a separate "Loupe Design" run (confirmed, locatable; no security-severity; trade-offs/ADRs/needs-evidence excluded). Details: `docs/design-findings.md`.

## Boundary and cycle checks

On JS/TS code, module boundaries are checked deterministically with `scripts/boundaries.js --root .`: it builds the import graph (import/export-from/require/dynamic-import specifiers, relative + tsconfig/jsconfig paths/baseUrl resolution), detects import cycles, enforces declared rules from the committed policy file `.loupe/boundaries.json` (glob-ish from/to patterns, `peer:true` sibling isolation such as `games/* ↛ games/*`, `domain ↛ infrastructure`, `mcp ↛ web`), and reports Ca/Ce/Instability coupling metrics per top-level module as trend-ready JSON. Crossings and cycles are confirmed `kind:"design"` findings (findings.json-compatible report, `--findings-out`/`--sarif-out` through the "Loupe Design" SARIF run); incrementally, a new boundary crossing is a design finding and known crossings are counted via the design baseline, not re-reported. Allowlist exceptions require a reason and an expiry; expired exceptions stop suppressing and return to open, and a broad allowlist entry (either side matching everything, a whole source tree on either side such as `src/**` → `src/infra/**` / `web/**` → `server/**` including brace/wild spellings, or an entry covering a whole declared rule) is a named gap, never clean; whole-tree names are the shared `TREE_NAMES` list in `scripts/lib.js`, the same list scanner-leads uses. Zone-of-pain candidates (many dependents, low instability) are minor needs-evidence guidance for a human to judge, never auto-blocking; Abstractness/Distance are not computed (no numeric scorecard gates). Exit codes 0 clean · 1 confirmed crossings/cycles · 10 incomplete (zero files/modules inspected, unresolved or non-literal dynamic specifiers, symlinks not followed, scan caps — named gaps, never clean) · 64 invalid. Boundary config changes inside a PR are policy changes: loosening a rule in the same PR does not suppress that PR's crossings without owner confirmation outside it. Details: `docs/boundaries.md`.

## Variant sweep and PR-drive ledger

After any confirmed finding is fixed — and before finalizing a review/audit finding — run a **variant sweep**: name the root cause, match only the known bug first (`git grep -n -e '<pattern>' -- .` must find the original site), then generalize **one axis at a time** (`identifier|route|method|caller|entry-point|auth-state|tenant|data-shape|sink`), triage every hit with the evidence bar, and loop until a full pass finds nothing new. One sweep stays narrow (**≤40 files**; split wider hunts). Record `variant_query: {patterns, axes, filesScanned, outcome}` on the finding/ledger entry so the sweep is reproducible (`none_found` with a query is evidence; "we looked" is not), and link each variant with `variantOf` (immediate original fingerprint) + `family` (root fingerprint) in findings.json; the original may already be fixed and absent. PR drive keeps its cross-round memory in the private, gitignored `.loupe/pr-ledger.json` (never commit or quote it): stable ids, status `open|fixed|rejected|deferred` with reasons (deferred also a `revisitWhen` trigger), append-only per-round history, declared scope globs, per-round blocking counts. A `rejected` entry is re-opened only with **new evidence** recorded on the transition — a fresh reviewer is not new evidence. Every fix carries a **fix pin**: a regression test that **fails on the pre-fix code** (for the right reason) and passes after, recorded in the ledger, or an explicit waiver named as incomplete. Before reporting a round, run `scripts/pr-ledger.js check .loupe/pr-ledger.json --root . --base <base-ref>`: oscillation detectors (blocking non-decreasing 3 rounds, same entry open 3 rounds, entry fixed twice) stop the loop and escalate to the human; the scope guard keeps diff + untracked files inside the declared globs; converged means latest round zero blocking, no open entries, no detector, scope clean (deferrals/waivers make it partial). At the round cap without convergence, report **capped, NOT converged**, list what remains, and never approve. Finalize strips drive residue (scratch/debug files, repro scripts, debug logging, commented-out code, drive-added TODOs, stray JSON outside `.loupe/`) and re-runs the scope guard as proof. Exit 0 converged · 1 gate (oscillation/scope/open blocking/capped) · 10 incomplete · 64 invalid. Details: `docs/variant-sweep-pr-drive.md`.

## Insecure defaults corpus and domain checklists

Insecure defaults (the value that runs when nobody configured anything) are swept as a corpus, not from memory: `review-insecure-defaults` keeps one category set in three artifacts that must agree — workflow rows in its `SKILL.md`, candidate patterns in `seed-patterns.json`, and `references/<category>.md` with Report-when/Skip-when plus vulnerable/secure examples (the vulnerable example must match a seed pattern, the secure one none) — proven by `scripts/corpus-check.js validate`. Categories cover env-fallback and hardcoded secrets, CORS wildcard, auth open by default, debug/dev bypasses, TLS verification off, cookie/session defaults, registration privilege defaults, network bind exposure, disabled security controls, and permissive Mongo/MCP defaults. The sweep (`corpus-check.js scan --root . --derived <file>`) collects candidates **unclassified** at `category:file:line` (dedup key; pattern ids only, never raw matched text — a hit may sit on a secret); derived stack patterns from the target's own config shapes are required, and an empty derived list is a named coverage gap (`derived-stack-patterns`), never clean; seed/derived patterns outside the catastrophic-backtracking bound (quantified groups containing quantifiers/alternation, backreferences, two overlapping unbounded quantifiers in one run such as `a*a*b` or `.*.*x`; a separator pins a run only when disjoint from it, so `.*x.*` is rejected and `\s*\[?\s{0,8}` is the bounded legal idiom) are rejected conservatively — merge overlapping quantifiers into one. The bound is not a proof of safety. An unreadable or drifted corpus aborts the sweep with a gap; categories are never guessed. Each candidate is verified by a refuting verifier who starts at **refuted** and runs the killing steps in order, stopping at the first kill: reachable in production? → insecure value is the one that runs? → actually insecure (reference Skip-when)? → reaches a security decision (cite the sink file:line)? → deployment always supplies the variable? (lowers severity, **never refutes**). An incomplete trace is refuted as incomplete, with uninspected code recorded as a gap. Domain references carry the non-obvious checks: dimensional money/time units (paise↔rupees, NAV×units, %/bps, ms/s; planted-bug fixture + clean control) in `review-business-logic`, secret serialization in `review-privacy-ops`, bypass patterns (parent-resource IDOR, session revocation, webhook HMAC, Mongoose mass assignment, indirect XSS, ZIP-slip) in `review-authz`/`review-api-surface`/`review-frontend`/`review-injection`, and the server-vs-attacker-controlled source table plus framework-mitigated patterns (TS/Node/Mongo/React/Phaser — flag the escape hatch, not the pattern) in `review-injection`. Details: `docs/insecure-defaults-corpus.md`.

## Scanner leads, false-positive loop, Semgrep tripwire

Scanner output is **leads, never findings**: user-supplied SARIF (`scanner-evidence/*.sarif` or `--sarif`, produced by the user's own CI — Loupe never bundles, installs, or runs a scanner, never live-verifies a flagged secret, and never runs DAST by default) is ingested by `scripts/scanner-leads.js ingest`, normalized (rule, CWE when present, canonical `file:line`, sanitized message; snippet text never read, secrets redacted, escaping locations dropped and counted) and deduplicated by **CWE + sink**. Absence of scanner evidence is a coverage `not_inspected` note (exit 10), never a blocker and never clean; installed-scanner detection (`detect`: semgrep/gitleaks/osv-scanner/zizmor on PATH) is report-only. Scanner silence is trusted only after a **canary** check (known-bad fixture under `.loupe/canary/` must be flagged; silence = broken config/scope, not clean) and a **hostile scanner-config audit** (`config-audit`: `.gitleaks.toml` allowlists, semgrep exclusions, ignored-vuln lists are attack surface at file:line; a broad allowlist trips the gate — judged structurally — any broad alternation branch, a concatenation of broad atoms, grouped/lazy/universal-class spellings (`(?:.*)`, `.*?`, `[\s\S]*`, `[^]*`, `\S*`, `.{0,9999}`, `src/**/**`), and whole-tree globs for the shared `TREE_NAMES` list (`scripts/**`, `web/**`, `api/**`; `[^/]*` stays narrow) — and a scanner-config change inside a PR does not suppress that PR's leads without owner confirmation outside it). Every lead gets **five-question triage** in order — reachable? → attacker-controlled source? → security decision? → control on the path (consult the `.loupe/controls.json` registry of known sanitizers/guards, validated by `controls validate`, and cite the control at file:line on this path)? → scope/variants? — stopping at the first kill. Confirmed leads attach to a finding as `scannerEvidence` only after a Loupe trace confirms/conditions/refutes them (validator-enforced; the finding stands on the trace, not the scanner). Refuted leads are recorded with an `outcome` — `false-positive` (claim never true, control cited) ≠ `accepted-risk` (claim true, owner accepts until expiry, never refuted) ≠ `mitigated` (compensating control cited) ≠ `used-in-tests` — plus refutation, scope, and expiry, and persist in the private baseline's `rejected` list with a hash of the cited control lines: they stay suppressed only while that control code is unchanged and unexpired, and re-raise on control change, expiry, or a fresh confirmed re-filing (`baseline.js check` reports `rejectedSuppressed`/`rejectedReraise` and the `falsePositiveShare` per category; SARIF exports outcome findings with `suppressions[]` justifications). CI gate: `scripts/scanner-leads.js gate findings.json` (1 confirmed/conditional at/above floor, 10 partial, 64 invalid; refuted never gates). A confirmed finding class that recurs (≥2 in a category) gets a **Semgrep tripwire** (`scripts/semgrep-tripwire.js`: rule YAML + positive/negative fixtures, target opts in via `--out-dir`; Loupe never runs Semgrep as core, and a tripwire hit is still just a lead). Details: `docs/scanner-leads-fp-loop.md`.

## Tiered PoC, fix-verification, pre-check, guidance, effort, patch-file mode

Proof is tiered: CRITICAL/HIGH `confirmed` requires a bounded `poc` artifact (private `.loupe/poc/`, synthetic accounts/data only — `usesLiveCredentials: false`, `usesRealData: false` — one named output `marker`, `reproducesOnBaseline: true`) or an explicit `pocWaiver {reason}` that demotes confidence below CONFIRMED (validator-enforced; poc + waiver together rejected); MEDIUM/LOW `confirmed` requires an exact `trace {source, sink, precondition}`. SARIF propagates the proof summary, waiver reason, trace, and fix-verification summary — never the artifact path or marker. A baselined CRITICAL/HIGH finding closes only on a `fixVerification` record (top-level `fixVerifications` by fingerprint, or embedded): `pocBefore: reproduced` (anti-gaming — blocked-after without reproduced-before is rejected), `pocAfter: blocked` on the same marker, `variantsTried >= 2`, `siblingPathsChecked: true`, and a `regressionTest` with `failsOnPreFix: true` (Loupe proposes the test, never silently commits it outside drive mode). Absence from a fresh document, diff inspection, and scanner-green are not closure: the baseline reports `closurePending` with the missing pieces and exits 10; MEDIUM-and-below absence still closes, an incomplete record pends any severity. Before hunting, run the model-free pre-check (`scripts/pre-check.js diff|files|guidance|patch-check`, zero-dep, bounded, exit 0/1/10/64): added-lines live-key scan reporting file/line/kind, never the value (never live-verified), dangerous-pattern leads in code files, and the inclusion taxonomy — `secret` files are never sent to a model but are key-scanned locally, `excluded` (vendored/generated/binary/lockfile/private) is named in `skipped`, a new or retargeted symlink (mode 120000, including the `index abc..def 120000` form) or gitlink/submodule (mode 160000) section is skipped as uninspected (CRLF patches included; patch-check names the same sensitive modes), and any skip makes the run incomplete, never clean. Per-repo guidance `.loupe/guidance.md` (committed, allowlisted) resolves root → component with nearer winning, 16 KB/file and 32 KB total budgets, and symlink/bidi/live-key refusal; guidance is claims to weigh and never lowers Loupe's evidence bar. **Effort tiers** `low|standard|deep` control context built (low skips the architecture map/dossier on familiar code, deep adds chain check + negative PoC); pre-check, the independent verifier, tiered proof, and variant sweep are invariants at every tier. **Patch-file mode** for repos Loupe should not push to: panel-reviewed `.patch` files validated by `pre-check.js patch-check` (bounded, no binary/unsafe paths, read-only `git apply --check`, sensitive paths named for owner confirmation), never auto-applied — a human applies, like merging. No hooks/SDK machinery. Details: `docs/poc-fix-verification.md`.

## MCP/agent audit, agentic CI, skill self-audit, parity, spec-to-code

When recon finds an MCP/agent/RAG surface or an agent in CI, the model is an untrusted caller: tools are inventoried and classified read/write/destructive, write scope is per-tool least privilege proven by negative tests (a read-scoped credential must fail on write tools), destructive tools need human confirmation the model cannot forge or replay, and every tool call re-authorizes server-side — injection via tool results, repo files, and retrieved content is stopped by that re-authorization, never by hoping the model notices. Agent-supplied argument values are untrusted input (actor derived from the credential, never from an argument; amounts recomputed server-side); exfiltration is traced as read-tools-plus-outbound-channel chains; tool schemas are checked against the scoundrel (disables the guard via config), the lazy developer (copies the insecure example), and the confused developer/model (swaps similar parameters). Context-file claims (README/SECURITY/guidance) are claims to verify at file:line, including about the repo's own security. `LLM01:2025`-style tags and LLM coverage units exist only when that surface exists — no surface, no LLM tags; editions are pinned and never silently switched. Agentic CI is judged under an external-attacker model: expression injection of untrusted `${{ }}` into prompts or `run:` (safe shapes are `if:`/`env:`), `pull_request_target` executing PR-head code, sandbox configs that confine nothing, and wildcard allowlists are findings; action pinning is flagged only when the job holds secrets/OIDC/write/deploy power; a HIGH names entry point, payload, mechanism, impact, and PoC sketch or it is MEDIUM; zero findings is a valid result. Skills are audited before install: `scripts/skill-audit.js scan --root <skill-dir>` gives deterministic structural leads (frontmatter hooks, load-time shell, install scripts, escaping symlinks, PNG metadata instructions, hidden characters, broad allowlists — kind/file/line only, never matched text; permission tier 0–3 from reach; exit 0/1/10/64, zero inspected is incomplete), then intent analysis decides — performing-vs-discussing injection, description/instructions alignment, config/memory poisoning; a clean scan is never the verdict. The lifecycle/parity pass lines up create/read/update/delete (plus export/bulk/admin/MCP equivalents) per resource from the entry-point inventory in a guard matrix — asymmetries are candidates traced to a sink, legitimate differences record the control at file:line, blank cells are partial coverage. Spec-to-code splits compound requirements and verdicts each atom `implemented|partial|contradicted|absent|stronger-than-spec|undecidable` (partial is usually the serious one), reverse-sweeps undocumented behaviour, and survives two refuters (code-side + spec-side) before reporting; findings record `specVerdict: {verdict, requirement, source}` (validator-enforced, `undecidable` never confirmed, baseline/SARIF propagated, changing/dropping a recorded verdict un-knows). Details: `docs/mcp-agent-lifecycle-parity.md`.

## Eval harness, stack routing, dual-OR hunters, property-based testing

Skill prose is measured, not assumed: `evals/` holds fixture pairs (real finding vs safe look-alike — safe code must not draw High — conditional banded below High, no-trigger, a known-defect canary, and a clean control whose any finding is a measured false positive), each case machine-readable (`case.json`: skill, fixture files, expected trigger/finding/verdicts/severity band) and checked by zero-dependency `scripts/eval-check.js validate|score|ablation --self-test` (exit 0/1/10/64; zero cases or a missing kind/pair-half is loud incomplete, never a pass; fixtures are review targets, never executed, no real secrets). Trigger-rate (engages when it should, quiet on typo-class work) and effectiveness (detection in-band + safe cases clean) are separate claims, reported side by side and never averaged. A skill change claims improvement only with a with/without-skill ablation Δ over the same cases; the skill earns its context only when at least one effectiveness axis (detection, safe) improves (Δ>0) and no gating axis (trigger, detection, safe) regresses (Δ<0); passRate Δ is reported but never gates and a trigger-only improvement earns nothing — a ceiling-equal axis (100% with and without, Δ=0) is neutral and must not fail a genuine improvement elsewhere, while all-effectiveness-Δ≤0 means the skill is not earning its context. Every skill carries a `SPEC.md` maintenance contract (intent/scope/evidence model/eval expectations/known limitations, template `docs/skill-spec-template.md`); a skill with no seeded case names that gap in its SPEC. Routing is deterministic: `scripts/stack-classify.js --root .` derives signals from file/dir names and dependency names (`.env` by presence only, contents never read; nothing executed) and prints routed packs plus a covers / doesn't-cover matrix for every pack — unselected is a blind spot to name (absence of signal ≠ absence of surface), and zero files/no signals/malformed manifest is incomplete (10), not "nothing to review". High-stakes scopes only (auth/tenant/money core, pre-release, recent escape) may run **dual-OR hunters**: two independent hunters, neither sees the other's list, findings unioned into the verifier and deduped by root cause at roughly 2× hunting cost, reason named in the report; dual-OR raises recall and never replaces the verifier. Property-based testing is recommended, never bundled: where an invariant is stateable (amount parse/format round-trip, ledger totals under any sequence, save/load, idempotent replay, forbidden states), propose a candidate for the target repo (fast-check for TS) naming property+units, generator domain with ugly edges, home, and seed/replay; counterexample triage runs generator bug → property bug → oracle bug → real defect (finding + regression pin) → flaky, and weakening a property/generator to go green without recording the bucket is suppressing a finding. Details: `docs/eval-harness.md`, `skills/review-assurance/references/property-based-testing.md`.

## Reliability pack, C4/quality scenarios, contract diff

Reliability in scope (deep analysis, critical flow, migration, readiness) runs the reliability pack recorded in `.loupe/reliability.md`: a profile + critical-flow header gate (state owner, invariants, justified N/As — a bare skip is a silent gap), FMEA-lite per critical flow/dependency (failure mode/cause/effect/prevention/detection/recovery/blast radius; dependency down/slow/wrong, quota exhausted, duplicate/replay, partial write, stale cache, bad deploy, restore failure), a capacity/quota/cost-cliff table (hard quotas with time-to-exhaust — platform/cache/database caps, CI minutes, egress, bundle budgets — every estimate ending in a decision/trigger), a data-flow and consistency review (authoritative vs derived, transaction boundary, dual writes, ordering, idempotency, reconciliation, deletion propagation, crash-between-steps), a migration/rollout gate (expand → dual-write/backfill resumable → verify → switch behind a flag with owner/kill/expiry → contract; rollback vs roll-forward decided per step), and operability PRR-lite (1–2 SLIs, symptom alerts, runbook, timed restore drill, quota alerts, owner). Qualitative only: **no RPN multiplication, no pillar/maturity scores**, catastrophic modes are non-compensable, and no saga or pattern is prescribed by default. Architecture for the record is C4 L1/L2 notes (`.loupe/c4-context.md`, `.loupe/c4-container.md`, Mermaid) with every element/relationship evidence-cited or marked uncertain — material modelling uncertainty stops and asks, unsupported architecture is never drawn as fact — plus 3–5 measurable quality scenarios (`.loupe/quality-scenarios.md`: source/stimulus/artifact/environment/response/response-measure) that design findings name as threatened; an incremental C4 diff is itself a design finding. The optional arc42 drawer (`.loupe/architecture-notes.md`) is twelve headings with omitted sections marked, never a full arc42/ATAM. Validate with `scripts/design-notes.js validate --root .` (0 valid · 10 missing/zero inspected · 64 invalid). Contract changes (MCP tools, JSON Schema) diff deterministically with `scripts/contract-diff.js --old <before.json> --new <after.json>`: breaking vs compatible from existing clients' perspective (removed/renamed tool/field, newly required input, narrowed input enum, widened output enum, changed default/error/auth-scope), breaking emitted as a `kind:"design"` finding needing a recorded versioning/deprecation/shim decision; for OpenAPI recommend oasdiff externally, never vendor it. Details: `docs/reliability-c4-contracts.md`.

## Fitness functions, supply-chain subset, structural diff, ASVS/CVSS

Accepted decisions get executable checks: `.loupe/fitness.md` is the committed fitness registry (`## FF-n` entries naming what they protect — `ADR-####`, `INV-n`, or `invariant: ...` — an executable or referenced check, and `Mode: blocking|tracked`), validated by `scripts/design-notes.js validate --root . --require fitness [--run-fitness --i-trust-this-repo]` (validation never executes; `--run-fitness` executes repo scripts,
so it requires `--i-trust-this-repo`, warns loudly, and uses a
scrubbed environment — trusted repos only; it runs only `command: node <repo-relative .js>` checks with no shell, everything else is referenced and reported not-executed, never silently passed). Drift — missing/failed check, stale ADR/invariant, an accepted ADR no fitness entry protects — is a fingerprinted `kind:"design"` finding for the design baseline; blocking drift exits 1, tracked drift 10 (reported, never clean, never gating), malformed 64. `scripts/design.js decisions validate` stale-checks ADR confirmation references (backticked paths, `scripts/...`, `node <path>`, `npm run <script>` must still exist). Weakening the registry inside the change under review is a policy change and does not suppress that change's drift. Supply chain is measured, not narrated: `scripts/supply-chain.js scan --root . [--osv <osv.json>]` parses package-lock v1/v2/v3 and a documented pnpm-lock subset itself, offline and zero-dependency — install/build scripts, missing integrity, non-registry sources, publisher concentration from offline `node_modules` metadata (absent metadata is `not_inspected`, not zero), duplicate versions. Advisories arrive only as user-supplied OSV JSON (never a network query by default; absence is a named gap); reachability is direct-imported / direct-declared / transitive-only, an advisory on a direct package is flagged for the reachable-path trace (CVE ≠ confirmed without it), and a transitive-only advisory is guidance to trace the parent chain — never a finding, never dismissed. Verdicts clean/flagged/unassessable; **zero measured refuses clean** (0/1/10/64). Structural growth triggers incremental audit: `scripts/structural-diff.js snapshot|diff` composes the entry-point inventory and boundary report (private snapshot, never commit it) and gates on new entry points, weakened auth classification, and new boundary crossings (1), with gaps/zero-inspected incomplete (10); Ca/Ce/Instability trend (`boundaries.js --trend <old-report.json>`) is evidence for judgement, never a gate. Delegated review gets a bounded context packet: scope + out-of-scope, quoted `INV-n`/`FF-n`, boundary rules and coupling numbers, evidence bar, fixed-field return schema, and a budget whose breach is a named gap. Findings may carry optional `standards.asvs` chapter tags (`{version: "4.0.3"|"5.0", chapter: "V<n>", requirement: null|<id>}` — chapter only, no level or conformance claim), `standards.cvss` (`{version: "4.0", vector, baseScore, justification}` — only evidence-justified, base-vector shape + severity-band consistency validated, score not recomputed), and `standards.opencre` ids (identifiers only, no crosswalk claim); SARIF exports ASVS tags and the full standards block while `security-severity` stays the fixed Loupe band map, and retagging un-knows a baselined finding. Details: `docs/fitness-supply-chain-structural.md`.
