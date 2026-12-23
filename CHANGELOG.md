# Changelog

## Unreleased

- Standards tagging + coverage honesty: findings gain an optional-but-strict `standards` block (primary `CWE-<n>` + optional secondaries, edition-pinned OWASP Top 10:2025 `A01:2025`, API Top 10:2023 `API1:2023` on API surfaces, LLM Top 10 2025 `LLM01:2025` only with an LLM/agent surface, explicit `not_applicable` allowed; bare unpinned ids rejected; curated ~45-entry CWE short-name table, full dictionary not vendored). SARIF exports both layers — `run.taxonomies[]` + rule `relationships[]` for CWE and GitHub `properties.tags` (`security`, `external/cwe/cwe-<n>`, OWASP tags) with `security-severity` and confidence-derived `precision`; rules are now per category × severity × confidence × standards signature, so ruleIds gained a confidence suffix (e.g. `loupe/authz-29ba2f/high-confirmed`). Findings documents gain a top-level coverage ledger-lite (`coverage` block) (`not_inspected` list + units of entry surface × trust boundary × attack class with stable ids and planned/in_progress/blocked/covered/candidate/deferred/out_of_scope/not_applicable statuses; `covered` requires non-empty `reviewed_paths` plus a check naming invariant/method/result, validator-enforced) checked by zero-dependency `scripts/coverage.js validate|summary [--gate]` (exit 0/1/10/64; no ledger is incomplete). Deferred/blocked/not-inspected coverage makes reports partial, never "no issues found", and a coverage percentage is only shown next to the deferred/blocked list; audit/review/PR skills and the ruleset gained tagging, ledger, `not_inspected`, and coverage-critic discipline. Baseline interplay: adding tags to a baselined finding keeps it known, changing/dropping its classification un-knows it, coverage changes never un-know, and partial-coverage documents cannot create a baseline without `--allow-incomplete`. Only standard identifiers and short names are used, in Loupe's own words; see docs/standards-coverage.md and NOTICE for OWASP/CWE attribution and license fencing.

- Audit-context dossier + entry-point inventory: audits on unfamiliar code now start with `scripts/entry-points.js` (zero-dependency heuristic inventory of mutating HTTP routes, MCP write tools, jobs/cron, webhooks, and sensitive reads, classified unauthenticated/authenticated/owner-scoped/admin/internal/review-required — ambiguous auth is review-required, never assumed safe; JSON output, `--self-test`, exit codes 0/1/10/64, zero-inspected fails incomplete) and a no-findings context dossier (`.loupe/audit-context.md`) as a hard gate before hunting: assumptions & guarantees scoped to entry points/money/auth, grep-able `UNCHECKED-ASSUMPTION:` lines with file:line, open questions ranked as hunting leads, schema-shaped subagent returns. Findings gain an optional `entryPoint` label (findings.json, SARIF properties, baseline records). Ideas adapted in Loupe's own words from Trail of Bits' skills (CC-BY-SA-4.0; no text copied). See docs/audit-context-entry-points.md and NOTICE.

- SECURITY_MODEL.md support: Loupe resolves root → component policy files (`scripts/security-model.js resolve|check`), findings cite `INV-n` invariants (`invariants` in findings.json, SARIF properties, baseline records), and a zero-dependency stale-reference check flags backticked paths/symbols that no longer exist, hidden/bidi characters, and symlinked/escaping policy files. Only resolved exclusions (confirmed + owner + unexpired review-by + matching scope) suppress a finding; accepted risks carry review-by dates and expiry is surfaced by `baseline.js check`; a suspected invariant break is reported, never recorded as an accepted risk. Design adapted from Sentry's Apache-2.0 security-model skill; see docs/security-model.md and NOTICE. Loupe ships its own SECURITY_MODEL.md.
- Standards bundle: "Rationalizations to Reject" sections and a no-severity-prefilter rule in the audit/review/PR skills and ruleset; findings-vs-gaps separation (`gaps` in findings.json, partial-run reporting) and per-finding evidence level (`source|build|runtime`); shared checker exit-code contract (0 clean / 1 findings / 10 incomplete / 64 invalid) across validate-findings, findings-to-sarif, baseline, and security-model, with `--self-test` on each and zero-inspected-items failing incomplete; verifier Step-0 claim restatement with standard/deep routing; differential-review guidance in loupe-pr (risk not size, blame removed security code). Ideas adapted in Loupe's own words from Trail of Bits' skills (CC-BY-SA-4.0; no text copied). Note the exit-code change: invalid usage/input in these CLIs now exits 64 (was 1/2), and recorded coverage gaps exit 10.

- Baseline + incremental audit: full audits write a private `.loupe/baseline.json` (stable finding fingerprints + per-file content hashes); reviews/PRs count baselined findings as known instead of re-reporting or blocking on them; incremental audit re-reviews only changed/added files. `scripts/baseline.js` create/check with `--fail-on-new` CI gate. Baseline lists unfixed defects — keep it gitignored, never commit it.
- Independent second check: CRITICAL/HIGH/MEDIUM findings are re-traced by a verifier agent that did not find them; verdicts confirmed/unclear/conditional/refuted gate what reaches the report or PR.
- Machine-readable findings: `findings.json` schema, `scripts/validate-findings.js`, and `scripts/findings-to-sarif.js` (SARIF 2.1.0 for GitHub code scanning). Design ideas adapted from Cloudflare's MIT security-audit-skill; no code copied. See docs/findings-baseline-sarif.md.

## 1.1.0

- Fix Windows Skills CLI install: spawn npx.cmd with shell so install.js does not fail with EINVAL.
- System Design: loupe-system-design plus slash skills loupe-design, loupe-architecture, loupe-flow.
- /loupe-design existing|proposed|compare, /loupe-architecture, /loupe-flow.
- Generated design notes stay under ignored .loupe/system-design/.
- System Design analysis depth focused|standard|deep (default standard), independent of mode; staged discovery, in-session evidence reuse, and summary/standard/detailed reports.
- Default standard reports list inspection limits and important unknowns so skipped surfaces are not treated as a complete picture.
- Compare reconciliation runs only in compare mode.
- System Design fixture evaluator covers inspection scope, evidence classification, modes, depths, and report levels without an LLM or external service.
- Restore the Ponytail default mode that existed before Loupe installation; preserve later user edits and retain Ponytail mode when using --keep-ponytail.
- Serialize Loupe-managed Cursor hook updates with a local lock and atomic file replacement; preserve foreign hook entries.
- Route Loupe's bundled Ponytail hook install/uninstall through the same safe updater instead of bypassing it with the upstream script.
- Report Skills CLI installation failures as partial installs with a non-zero exit status.
- Add a report evidence-manifest validator and a primary-host System Design integration runbook for focused, proposed and compare scenarios.
- System Design host validation remains an explicit Cursor/release check; fixture CI does not claim to run an LLM.
- Use physical line counts for source citations; validate physical line bounds.
- Preserve installs on configuration failure during reinstall.

## 1.0.0

- Umbrella install: vendors Ponytail; node scripts/install.js installs Ponytail hooks with defaultMode: full + Loupe skills.
- Security skills: loupe, loupe-review, loupe-audit, loupe-help, loupe-pr, review-*, db-a-plus.
- /loupe-review /loupe-audit: Ponytail quality + Loupe security (security-only to skip Ponytail).
- /loupe-pr: PR lifecycle (default review-only; drive to fix/re-review/approve).
- PR status loader: scripts/pr-status.js start → stage → complete/fail (posts immediately at review start).
- Final findings review: scripts/pr-review.js with branded compact chrome (28px mark).
- Brand identity: Figma mark/lockup, docs/brand.md, human-readable PR comments.
- Loupe session hooks demoted (advanced only); Ponytail owns always-on.
