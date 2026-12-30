# Changelog

## Unreleased

- Add /loupe-design greenfield to create new architecture proposals from product briefs and constraints, including requirement traceability, architecture options, decision records, assumptions, readiness, validation and implementation planning.
- Extend System Design host validation and report-manifest validation for greenfield designs; CI fixtures do not invoke an LLM or claim to prove design correctness.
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
