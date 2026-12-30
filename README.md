# Loupe

<p align="center">
  <img src="assets/loupe-mark-animated.svg" width="56" height="56" alt="Loupe mark" />
</p>

<p align="center">
  <strong>Trace the path. Post only real issues.</strong><br />
  <em>A closer look, without the noise.</em>
</p>

[![CI](https://github.com/heyshahrukh007/loupe/actions/workflows/ci.yml/badge.svg)](https://github.com/heyshahrukh007/loupe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Evidence-led engineering review for AI agents: code quality, security and system design. **Signal over noise**.

**Install Loupe → get Ponytail (full) + Loupe review and architecture skills.**

Loupe vendors [Ponytail](https://github.com/DietrichGebert/ponytail) for lean always-on coding, then adds evidence-based security review and system design analysis.

| | Ponytail | Loupe |
|---|----------|-------|
| Job | Always-on lean coding; quality-only review | Full review/audit = Ponytail quality + Loupe security |
| Commands | `/ponytail`, `/ponytail-review`, `/ponytail-audit` | `/loupe-review`, `/loupe-audit`, `/loupe-pr`, `/loupe-design`, `/loupe-help` |

Primary install is **git clone with submodules** (not npm). The umbrella installer needs `vendor/ponytail`.

## Quick install (Cursor)

Requires **Node.js 22 or newer** (declared in `package.json` `engines`; CI tests Node 22, older Node is unsupported).

```bash
git clone --recurse-submodules https://github.com/heyshahrukh007/loupe.git
cd loupe
node scripts/install.js
```

That installs **Ponytail hooks** with **`defaultMode: full`**, installs **Loupe skills**, and removes any Loupe session hooks so they do not fight Ponytail. Open a **new chat**.

Uninstall: `node scripts/uninstall.js`

### Troubleshooting

If install says Ponytail is missing:

```bash
git submodule update --init --recursive
```

If install exits **64** naming your `hooks.json`, that file is
malformed input: it must be strict JSON (JSONC comments/trailing
commas are not supported) containing a `hooks` object whose
entries are arrays. Fix the file as the error describes and
re-run; nothing was changed. A malformed entry *inside* an
otherwise valid hooks array (for example `{"command": 123}`,
`123`, `"x"`, or `null`) is different: install warns on stderr
naming each such foreign entry (`hooks.<event>[<index>]`),
preserves it unchanged, and still exits **0** — Cursor may not
run that entry, so fix or remove it in `hooks.json`. A
non-numeric top-level `version` (for example `"version": "1"`)
is warned about the same way, preserved unchanged, and still
exits **0**; fix it to a numeric version, since Cursor may
not load the file at all.

## Commands

| Command | Owner | Purpose |
|---------|--------|---------|
| `/ponytail`, `/ponytail lite\|full\|ultra\|off` | Ponytail | Always-on lean coding level |
| `/ponytail-review`, `/ponytail-audit` | Ponytail | Quality only |
| `/loupe` | Loupe | Status/help pointer — not a session mode (Ponytail owns levels) |
| `/loupe-review`, `/loupe-audit` | Loupe | One-shot full: Ponytail quality + Loupe security |
| `/loupe-pr` | Loupe | PR lifecycle (default review-only; `drive` to fix/re-review/approve) |
| `/loupe-design existing\|proposed\|greenfield\|compare` | Loupe | Analyze implementation, evaluate a proposal, create a new architecture, or compare intent with implementation |
| `/loupe-design focused\|standard\|deep` | Loupe | Analysis depth, independent of mode; default `standard` |
| `/loupe-architecture` | Loupe | Generate evidence-backed architecture maps (default depth standard) |
| `/loupe-flow` | Loupe | Trace a critical request, event or background flow (default depth focused) |
| `/loupe-help` | Loupe | Reference |

## Skills

- `loupe`, `loupe-review`, `loupe-audit`, `loupe-help`, `loupe-pr`, `loupe-system-design`, `loupe-design`, `loupe-architecture`, `loupe-flow`
- Domain: `review-*`, `db-a-plus`

24 skills in total (`db-a-plus`, nine `loupe*`, fourteen `review-*`). Uninstall does not auto-remove skills; [INSTALL.md](./INSTALL.md) lists all 24 for `npx skills remove`.

Skills-only (no hooks): `npx skills add heyshahrukh007/loupe -g`

System Design is read-only by default and emits evidence-backed findings or explicitly proposed architecture designs and Mermaid/Markdown documentation. Modes: existing, proposed, greenfield and compare. Default depth and report are standard. Greenfield design creates a new architecture from requirements, compares options, records decisions and assumptions, checks readiness, and provides a validation/implementation plan. It does not run load tests or inspect live cloud environments. Invocation examples live in [output examples](./docs/system-design/output-examples.md).

Full audits write a **private baseline** (`.loupe/baseline.json`, gitignored — it lists unfixed defects, never commit it) so later reviews report only new findings; CRITICAL/HIGH/MEDIUM findings get an **independent second check** (finder ≠ verifier); findings export as **findings.json / SARIF** for code scanning. See [docs/findings-baseline-sarif.md](./docs/findings-baseline-sarif.md).

Audits start from the surface: an **entry-point inventory**
(`scripts/entry-points.js` — mutating routes, MCP write tools,
jobs/cron, webhooks, sensitive reads, classified by visible auth;
ambiguous auth is review-required, never assumed safe) and a
no-findings **audit-context dossier** (`.loupe/audit-context.md`)
with grep-able `UNCHECKED-ASSUMPTION:` lines and ranked open
questions as hunting leads, before any hunting on unfamiliar code.
See [docs/audit-context-entry-points.md](./docs/audit-context-entry-points.md).

Findings carry **standards tags** (primary `CWE-<n>` plus edition-pinned OWASP ids — `A01:2025`, `API1:2023` on API surfaces, `LLM01:2025` only with an LLM/agent surface, or explicit `not_applicable`; bare unpinned ids are rejected) and runs record a **coverage ledger** (entry surface × trust boundary × attack class, where `covered` requires reviewed paths plus a named check, and anything not looked at lands in `not_inspected`). A fresh-eyes coverage critic hunts missing units; any deferred/blocked unit makes the report header say **partial**, never "no issues found", and a coverage percentage is only shown next to the deferred/blocked list. SARIF exports both layers: CWE `taxonomies`/`relationships` and GitHub `external/cwe/cwe-<n>` tags with `security-severity` and `precision`. See [docs/standards-coverage.md](./docs/standards-coverage.md).

Repositories can state their own policy in **`SECURITY_MODEL.md`** (root and/or component files): `INV-n` invariants findings cite, exclusions that suppress only when owner-confirmed and unexpired, and accepted risks with review-by dates. Loupe resolves root → component, checks for stale references and hidden characters, and surfaces expired risks on incremental runs. See [docs/security-model.md](./docs/security-model.md).

**Secret-named citations and symlinked roots.** A bare secret stem (`credentials`, `passwords`, `secret`, `token`, `api_key`, `passphrase`, `mnemonic`, `wallet`, `otp`, `jwt`, `magic-link`, `recovery-codes`, `seed-phrase`, `auth`, `pin`, `cvv`, `psk`, `session`, `cookie`, `key`, `seed`, `bearer`, `shadow`, `totp`, `mfa`, `2fa`, `passcode`, `private`, `salt`, `signing-key`, `encryption-key`, `master-key`, `auth-key`, `key-pair`, `ssh-key`, `deploy-key`, `verification-code`, `confirmation-code`, `otp-code`, `one-time-code`, any `*-code` stem such as `backup-code`/`auth-code`/`session-code` — while `error-code`/`status-code`/`source-code` documents stay citable — and kin) on a document/data/shell/backup extension (`.md`, `.markdown`, `.html`, `.htm`, `.css`, `.scss`, `.sql`, `.sh`, `.bash`, `.zsh`, `.fish`, `.ps1`, `.bat`, `.cmd`, `.txt`, `.json`, `.yaml`/`.yml`, `.bak`, `.old`, `.log`, `.csv`, `.zip`, `.config`, `.dist` as in `auth.dist`, `.sqlite3` as in `auth.sqlite3`, ...) is treated as a credential dump: it is never cited in findings/SARIF (exports show `[redacted-path]`), never read for content, and hashes only as a content-free `secret:present:<mode>` marker (mode included, so a chmod is detected; directories likewise record `dir:present:<mode>` in the baseline). Suffixed source names that merely discuss secrets stay citable (`password-policy.md`, `token-guide.md`, `auth-token.js`, `credential-store.js`, `src/auth/session.ts`), as do bare stems on code extensions (`src/token.rs`); the design-token exception is `token`/`tokens` with a design prefix (`design-`, `my-`, `brand-`, `color-`, `spacing-`, `theme-`, `app-`, `base-`, `core-`, `global-`, `semantic-`, `component-`, `palette-`, `auth-`, and kin) on `.css`/`.scss`/`.sass`/`.less`/`.stylus`/`.postcss` (plus `tokens.css.map`, exact tails only — `tokens.css.txt`, `my-tokens.css.bak`, and kin stay secret), which is a design-token file (`tokens.css`, `design-tokens.css`, `my-tokens.css`, `spacing-tokens.scss`, `auth-tokens.css`), as are `tokens`/`design-tokens`/`theme-tokens`/`my-tokens`/`brand-tokens`/`color-tokens` on `.json`/`.yaml`/`.toml`; `src/auth/tokens.css` (likewise `app`/`lib`/`frontend`/`components`/`packages`/`ui`/`web`/`client` `auth/tokens.css`) in a source tree is likewise citable, while a bare `auth/tokens.css` store, `credentials.scss`, and a bare `password.html`/`credentials.html` stay secret (suffixed pages such as `password-login.html`, `forgot-`/`reset-`/`change-`/`login-`/`signin-`/`enter-`/`create-`/`set-`/`update-`/`confirm-`/`new-`/`recover-`/`recovery-password.html`, `forgot-password.asp`, `signup-auth.html`, and `auth-login.html` are citable). Percent-encoded spellings are judged decoded at bounded levels, quadruple encoding and a fullwidth percent included (`src/%63redentials.json` is `credentials.json`). A `--root` where any component is a symlink is refused with exit 64 by every checker CLI (baseline, design, boundaries, security-model, coverage, stack-classify, scanner-leads, validate-findings, findings-to-sarif, entry-points, pre-check, supply-chain, structural-diff, check-deps, corpus-check, design-notes, eval-check, pr-ledger, skill-audit, semgrep-tripwire, and validate-system-design-report (--repo) alike) — following it would inspect a tree the caller did not name; the shared lib `symlinkedRoot` helper judges every existing component however it is spelled (`link`, `link/`, `link/.`, `link/sub`, `link/sub/..`, and relative `../link/sub`), so pass the real directory as `--root` — on macOS that means `/private/tmp/...` or `--root "$(realpath .)"`, not a `/tmp/...` spelling through the system link.

Design findings use a `kind:"design"` envelope (axis, `blocker|major|minor|note` severity, evidence kind, flow/component/invariant, consequence, smallest fix, reversibility, blast radius, status) with a fresh-eyes design verifier — only confirmed open blocker/major gates, there are no numeric scorecard gates, and correctness, tenant authorization, sensitive-data/deletion, migration, and recoverability are non-compensable gates. Invariant conflicts are presented as Preserve / Layer on top / Revise and escalated to the human. The design backlog lives in a separate private `.loupe/baseline.design.json` (`scripts/design.js baseline create|check`) that gates only new/worsened findings; expired acceptance returns to open, and an accepted trade-off must link an accepted ADR in `.loupe/decisions/` (MADR-minimal records plus a decision-debt register). SARIF exports design findings only as a separate "Loupe Design" run with no security-severity. See [docs/design-findings.md](./docs/design-findings.md).

Module boundaries are checked deterministically: `scripts/boundaries.js` builds the JS/TS import graph, detects import cycles, enforces declared rules from the committed policy file `.loupe/boundaries.json` (e.g. `domain ↛ infrastructure`, `games/*` peer isolation, `mcp ↛ web`; allowlist exceptions need a reason and an expiry, and expired exceptions stop suppressing), and reports Ca/Ce/Instability coupling metrics per top-level module. Crossings and cycles are confirmed `kind:"design"` findings (findings.json + "Loupe Design" SARIF run; the design baseline gates only new crossings); zone-of-pain candidates are needs-evidence guidance that never blocks, and no Abstractness/Distance scorecard is computed. Zero inspected files or unresolved/dynamic specifiers are named gaps (exit 10), never clean. See [docs/boundaries.md](./docs/boundaries.md).

Every confirmed fix gets a **variant sweep** before the round is reported: root cause first, match only the known bug, then generalize one axis at a time (identifier, route, method, caller, entry point, auth state, tenant, data shape, sink), triaging every hit and looping until nothing new — one sweep stays narrow (≤40 files). The sweep is recorded as a reproducible `variant_query` (git grep patterns, axes, files scanned, outcome) and variants link to the original's fingerprint family (`variantOf`/`family`) in findings.json, the baseline, and SARIF. The PR drive keeps cross-round memory in a private `.loupe/pr-ledger.json` (`scripts/pr-ledger.js validate|check`): stable ids, `open|fixed|rejected|deferred` with reasons and revisit triggers, append-only history, declared scope globs, and per-round blocking counts. Rejected entries re-open only with new evidence; every fix carries a **fix pin** (a regression test that fails on the pre-fix code) or an explicit waiver; oscillation detectors (blocking non-decreasing 3 rounds, same entry open 3 rounds, fixed twice) escalate instead of looping; a mechanical scope guard keeps the diff inside the declared globs; hitting the round cap reports **capped, NOT converged**, never clean; and finalize strips drive residue before approval. See [docs/variant-sweep-pr-drive.md](./docs/variant-sweep-pr-drive.md).

Insecure defaults are swept as a **corpus** (`review-insecure-defaults`): one category set — env-fallback/hardcoded secrets, CORS wildcard, auth open by default, debug/dev bypasses, TLS verification off, cookie/session defaults, registration privilege defaults, network bind exposure, disabled security controls, permissive Mongo/MCP defaults — kept in three artifacts that must agree (workflow rows, `seed-patterns.json`, per-category references with Report-when/Skip-when and vulnerable/secure examples), proven by `scripts/corpus-check.js validate`. The sweep collects candidates **unclassified** at `category:file:line` (pattern ids only, never raw matched text), requires derived stack patterns from the target's own config shapes (empty = named coverage gap, never clean), and aborts rather than guessing when the corpus is unreadable. A refuting verifier then starts each candidate at refuted and runs the killing steps in order — reachable in production, insecure value actually runs, actually insecure, reaches a security decision (cite the sink), deployment supplies the variable (lowers severity, never refutes); an incomplete trace is refuted. Domain references add dimensional money/time-unit checks (paise↔rupees, NAV×units, %/bps, ms/s), secret-serialization, bypass patterns (parent-resource IDOR, session revocation, webhook HMAC, Mongoose mass assignment, indirect XSS, ZIP-slip), and server-vs-attacker-controlled / framework-mitigated tables for TS/Node/Mongo/React/Phaser. See [docs/insecure-defaults-corpus.md](./docs/insecure-defaults-corpus.md).

Scanner output enters as **leads, never findings**: user-supplied SARIF (`scanner-evidence/*.sarif`, produced by your own CI — Loupe never bundles, installs, or runs a scanner, never live-verifies a secret, and never runs DAST by default) is ingested and deduplicated by CWE + sink (`scripts/scanner-leads.js ingest`), with no evidence recorded as a coverage `not_inspected` note rather than a blocker or a clean result. Scanner silence is trusted only after a **canary** check (a known-bad fixture must be flagged) and a **hostile scanner-config audit** (allowlists/exclusions are attack surface; a broad one trips, and a config change in a PR does not suppress that PR's leads). Leads get five-question triage (reachable → attacker-controlled source → security decision → control on the path, consulting the `.loupe/controls.json` registry and citing file:line → scope/variants); confirmed leads attach as `scannerEvidence` only after a Loupe trace, and refuted leads are recorded with an outcome (`false-positive` ≠ `accepted-risk` ≠ `mitigated` ≠ `used-in-tests`), refutation, scope, and expiry in the baseline's rejected list — suppressed only while the cited control code is unchanged and unexpired, with the false-positive share reported per category and SARIF `suppressions[]` carrying the justification. A recurring confirmed class gets an opt-in **Semgrep tripwire** rule + fixtures (`scripts/semgrep-tripwire.js`; Loupe never runs Semgrep). See [docs/scanner-leads-fp-loop.md](./docs/scanner-leads-fp-loop.md).

Proof is **tiered**: CRITICAL/HIGH confirmed findings carry a bounded PoC artifact (synthetic data only, no live credentials, named marker, reproduces on the pre-fix baseline) or an explicit `pocWaiver` that demotes confidence; MEDIUM/LOW carry an exact source→sink trace with its precondition. A baselined CRITICAL/HIGH finding closes only on a `fixVerification` record — PoC reproduced before, blocked after, variants and sibling paths swept, regression test failing on pre-fix code — never on absence, diff inspection, or scanner-green (`closurePending`). A model-free **pre-check** (`scripts/pre-check.js`) scans added diff lines for live keys (file/line/kind, never the value; secret-named files are never sent to a model but are key-scanned locally) and dangerous patterns, resolves per-repo `.loupe/guidance.md` (root → component, size-budgeted, symlink refusal), and validates panel-reviewed `.patch` files that Loupe never auto-applies. **Effort tiers** (`low|standard|deep`) trim context (low skips the architecture map), never the verifier or the proof. See [docs/poc-fix-verification.md](./docs/poc-fix-verification.md).

Agent surfaces get their own audit slice: **MCP/agent review** (`review-integrations` references — per-tool write scope proven by negative tests, injection via tool results and repo files stopped by server-side re-authorization rather than model goodwill, agent-supplied values treated as untrusted input, exfil chains, tool-schema sharp edges for the scoundrel/lazy/confused adversaries, context-file claims verified at file:line; `LLM01:2025` tags only when recon finds the surface), **agentic-actions CI** (expression injection into prompts, `pull_request_target` + PR-head checkout, sandbox and wildcard-allowlist scope, pinning flagged only with secrets/OIDC/write/deploy power, a five-element HIGH bar), and **skill self-audit before install** (`scripts/skill-audit.js` — deterministic structural leads for frontmatter hooks, load-time shell, install scripts, escaping symlinks, PNG-metadata instructions and hidden characters, a 0–3 permission tier, then intent analysis: performing-vs-discussing injection, description alignment, memory/config poisoning). A **lifecycle/parity pass** lines up create/read/update/delete and tool equivalents in a guard matrix from the entry-point inventory, and **spec-to-code verdicts** (`implemented|partial|contradicted|absent|stronger-than-spec|undecidable`, compound requirements split, reverse sweep, two refuters) ride on findings as validator-enforced `specVerdict`. See [docs/mcp-agent-lifecycle-parity.md](./docs/mcp-agent-lifecycle-parity.md).

Skill prose is **measured, not assumed**: `evals/` holds fixture pairs (real finding vs safe look-alike — safe code must not draw High — conditional banded below High, no-trigger, a known-defect canary, a clean control) scored by `scripts/eval-check.js validate|score|ablation` with **trigger-rate and effectiveness as separate claims** and a with/without-skill ablation delta before any skill change claims improvement; zero cases fails loudly (exit 10). Every skill carries a `SPEC.md` maintenance contract (intent/scope/evidence model/eval expectations/known limitations). Routing is deterministic: `scripts/stack-classify.js --root .` derives signals from the tree (`.env` by presence only, never read) and prints routed packs with a covers / doesn't-cover matrix — unselected packs are named blind spots, not coverage. High-stakes scopes may run **dual-OR hunters** (two independent hunters, union into the verifier, ~2x cost, never a verifier substitute), and property-based testing is recommended for target repos (round-trip, ledger invariants, save/load; fast-check for TS) but never bundled. See [docs/eval-harness.md](./docs/eval-harness.md).

Reliability gets a pack, architecture gets a record, contracts get a diff. The **reliability pack** (`.loupe/reliability.md`) starts from a profile + critical-flow header gate (state owner, invariants, justified N/As), then FMEA-lite per critical flow/dependency (down/slow/wrong, quota exhausted, duplicate/replay, partial write, stale cache, bad deploy, restore failure — qualitative, no RPN, catastrophic modes non-compensable), a capacity/quota/cost-cliff table where every estimate ends in a decision/trigger, a data-flow/consistency review, a migration/rollout gate (expand → backfill → verify → switch → contract), and operability PRR-lite (1–2 SLIs, symptom alerts, runbook, restore drill, quota alerts, owner). Architecture for the record is **C4 L1/L2 notes** (`.loupe/c4-context.md`, `.loupe/c4-container.md`, Mermaid, evidence-cited or marked uncertain — material modelling uncertainty stops and asks) plus **3–5 measurable quality scenarios** findings name as threatened; an incremental C4 diff is itself a design finding, and the optional arc42 drawer is headings with omitted sections marked, never a full arc42/ATAM. `scripts/design-notes.js validate` shape-checks the notes (0/10/64). Contract changes diff with `scripts/contract-diff.js` over MCP tool manifests / JSON Schema snapshots — breaking vs compatible from existing clients' perspective (removed/renamed tool/field, newly required input, narrowed input enum, widened output enum, changed default/error/auth-scope), breaking emitted as a `kind:"design"` finding needing a versioning/deprecation/shim decision; oasdiff is recommended externally for OpenAPI, never vendored. See [docs/reliability-c4-contracts.md](./docs/reliability-c4-contracts.md).

Decisions get executable checks, dependencies get measured, and structural growth triggers re-audit. The committed **fitness registry** (`.loupe/fitness.md`) ties each accepted ADR/invariant to a blocking or tracked check (`scripts/design-notes.js validate --require fitness [--run-fitness --i-trust-this-repo]`; drift — including an accepted ADR nobody checks — is a fingerprinted design finding, and ADR confirmation references are stale-checked). `scripts/supply-chain.js scan` parses package-lock/pnpm-lock itself, offline and zero-dependency: install scripts, missing integrity, non-registry sources, publisher concentration, and user-supplied OSV advisories judged by import reachability (transitive-only is guidance, never dismissed; zero measured refuses clean). `scripts/structural-diff.js snapshot|diff` gates incremental audit on new entry points, weakened auth classification, and new boundary crossings, with Ca/Ce/Instability trend as evidence. Findings may carry ASVS chapter tags and an evidence-justified CVSS v4.0 vector — classification only, no conformance claim, SARIF security-severity stays the Loupe band map. See [docs/fitness-supply-chain-structural.md](./docs/fitness-supply-chain-structural.md), which also cross-references the full adoption program slice by slice.

## Docs

- [INSTALL.md](./INSTALL.md) — hosts and advanced options
- [CHANGELOG.md](./CHANGELOG.md) — release history and breaking changes
- [System Design methodology](./docs/system-design/methodology.md)
- [System Design output examples](./docs/system-design/output-examples.md)
- [docs/brand.md](./docs/brand.md) — identity, colors, PR status voice
- [docs/findings-baseline-sarif.md](./docs/findings-baseline-sarif.md) — findings.json, private audit baseline, independent second check, SARIF export
- [docs/standards-coverage.md](./docs/standards-coverage.md) — CWE/OWASP standards tagging, coverage ledger, coverage critic, partial reporting
- [docs/design-findings.md](./docs/design-findings.md) — `kind:"design"` findings envelope, design baseline, ADR-lite + decision-debt register, Loupe Design SARIF run
- [docs/boundaries.md](./docs/boundaries.md) — boundary/cycle checker, `.loupe/boundaries.json` rules + expiring allowlist, coupling metrics
- [docs/variant-sweep-pr-drive.md](./docs/variant-sweep-pr-drive.md) — variant sweep (`variant_query`, fingerprint families), PR-drive ledger, oscillation detectors, scope guard, fix pins, capped reporting, residue strip
- [docs/security-model.md](./docs/security-model.md) — SECURITY_MODEL.md policy/invariant layer, exclusions, accepted-risk expiry
- [docs/audit-context-entry-points.md](./docs/audit-context-entry-points.md) — entry-point inventory and audit-context dossier before hunting
- [docs/insecure-defaults-corpus.md](./docs/insecure-defaults-corpus.md) — insecure-defaults corpus (workflow/seeds/references triple), unclassified candidate sweep, refuting verifier, domain checklists
- [docs/poc-fix-verification.md](./docs/poc-fix-verification.md) — tiered PoC/waiver + trace, fix-verification baseline closure, model-free pre-check (added-lines live-key scan), per-repo guidance, effort tiers, patch-file mode
- [docs/scanner-leads-fp-loop.md](./docs/scanner-leads-fp-loop.md) — scanner SARIF as leads (CWE+sink dedupe, canary, hostile config audit, five-question triage), outcome vocabulary, FP feedback loop in the baseline, controls registry, gate, Semgrep tripwire
- [docs/mcp-agent-lifecycle-parity.md](./docs/mcp-agent-lifecycle-parity.md) — MCP/agent audit, agentic-actions CI, skill self-audit (`scripts/skill-audit.js`), lifecycle/parity matrix, spec-to-code `specVerdict`
- [docs/eval-harness.md](./docs/eval-harness.md) — eval fixture pairs + `scripts/eval-check.js` (trigger-rate vs effectiveness, ablation delta), per-skill SPEC.md contracts, `scripts/stack-classify.js` routing matrix, dual-OR hunters, property-based-testing candidates
- [docs/fitness-supply-chain-structural.md](./docs/fitness-supply-chain-structural.md) — fitness registry + MADR confirmation (`scripts/design-notes.js --require fitness`), supply-chain subset (`scripts/supply-chain.js`), structural diff + coupling trend (`scripts/structural-diff.js`), ASVS/CVSS/OpenCRE tagging, adoption-program completeness table
- [docs/reliability-c4-contracts.md](./docs/reliability-c4-contracts.md) — reliability pack (FMEA-lite, quota/cost cliffs, migration gate, PRR-lite), C4 L1/L2 notes + quality scenarios (`scripts/design-notes.js`), contract snapshot diff (`scripts/contract-diff.js`)
- [docs/skill-spec-template.md](./docs/skill-spec-template.md) — per-skill SPEC.md maintenance-contract template
- PR loader: `node scripts/pr-status.js start|stage|complete|fail <pr>`
- [docs/vendor-ponytail.md](./docs/vendor-ponytail.md) — submodule bump
- [docs/agent-portability.md](./docs/agent-portability.md) — running Loupe across agent hosts
- [docs/cursor-hooks.md](./docs/cursor-hooks.md) — Cursor session hooks (`scripts/cursor-hooks.js install|uninstall`)
- [docs/sync-adapters.md](./docs/sync-adapters.md) — adapter sync from `content/ruleset.md` (`scripts/sync-adapters.js [--check]`)
- [docs/pr-status.md](./docs/pr-status.md) — PR status loader (`scripts/pr-status.js start|stage|complete|fail`)
- [docs/RELEASE.md](./docs/RELEASE.md) — release checklist
- [SECURITY.md](./SECURITY.md) — vulnerability reports
- [CONTRIBUTING.md](./CONTRIBUTING.md) — contribution guide

## License

MIT. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE) (Ponytail under `vendor/ponytail` remains MIT © Dietrich Gebert).
