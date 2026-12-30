---
name: loupe-review
description: >
  Full PR/diff review via Ponytail quality + Loupe security: load ponytail-review,
  then source→sink / authz domain skills and GitHub inline comments. Posts a
  Loupe PR status loader at start and completes it when done. Use for
  /loupe-review, "full review", vuln+quality PR. Quality-only → ponytail-review.
license: MIT
---

# Loupe review (Ponytail + security)

**Umbrella:** `/loupe-review` is a **one-shot full** review. Run **Ponytail quality** then **Loupe security**. Quality-only → `ponytail-review`. PR lifecycle (default review-only; `drive` to fix/re-review) → **`loupe-pr`**.

**Mode:** read-only for product code; no prod mutation. Prefer Ponytail session level **full**. **Always post review to GitHub when a PR exists.** Needs authenticated `gh`. After fixes, follow **Ponytail**.

Depth: `/loupe-review lite|full|ultra` (default **full**). Applies to the **security** skill budget; Ponytail quality always runs unless the user says `security-only`.

Locate Loupe’s `scripts/pr-status.js` (this install / clone). Use that path below as `<loupe>/scripts/pr-status.js`.

## 0. Loader first (hard rule when a PR exists)

The status comment must appear on the PR **immediately when the review starts** — before reading the diff, before Ponytail, before domain skills, before any findings.

1. Resolve the PR number only (fast):

```bash
gh pr view <n-or-url> --json number -q .number
```

2. **Next command (mandatory)** — do not run anything else first:

```bash
node <loupe>/scripts/pr-status.js start <n> --round 1
node <loupe>/scripts/pr-status.js stage <n> source --round 1
```

If `loupe-pr` (or a parent) already started this round’s loader, skip re-`start` and continue.

3. Mid-pass (best effort): `stage … evidence` then `stage … finding`.

4. After findings are ready, **complete (or fail) before** `pr-review.js post`:

```bash
node <loupe>/scripts/pr-status.js complete <n> --findings <N> --round 1 [--review-url <url>]
# on hard error:
node <loupe>/scripts/pr-status.js fail <n> --message "<short reason>" --round 1
```

Status comments are conversation-only (allowed in review-only). Marker: `<!-- loupe:status -->`.

**Do not** post the findings review, finish chat, or claim “reviewing” until `start` has succeeded (or printed an error you surface to the user).

## 1. Get the diff (only after loader start)

- PR link or number → `gh pr view` + `gh pr diff`
- Branch only → `git diff <base>...HEAD`
- Uncommitted → `git diff` / `git diff --staged`

Collect: `changedFiles` count; paths grouped (auth, api, UI, db, middleware, CI).

**Pre-check + guidance (model-free, before hunting):** run
`node <loupe>/scripts/pre-check.js diff --root .` (added-lines live-key
scan — file/line/kind, never the value — plus dangerous-pattern leads;
secret-named files are never sent to a model but are key-scanned
locally; skipped input is incomplete, exit 10) and
`pre-check.js guidance --root . --for <changed-path>` (`.loupe/guidance.md`
root → component, nearer wins, size-budgeted, symlink refusal;
guidance never lowers the evidence bar). A live-key hit in added
lines is reported first, before any other finding. **Effort**
(`low|standard|deep`, default standard): `low` skips the architecture
map/dossier on familiar code; pre-check, verifier, tiered proof, and
variant sweep never skip. Details: `docs/poc-fix-verification.md`.

## 2. Ponytail quality (required)

1. Load and follow vendored `ponytail-review` (`vendor/ponytail/skills/ponytail-review/SKILL.md`, or the installed `ponytail-review` skill).
2. Same target as this review (PR / branch / uncommitted).
3. Keep its findings (correctness, load, tests, lean, plain-English fixes).

Skip this step only if the user explicitly asks for **security-only**.

## 3. Load Loupe domain skills (read each `SKILL.md`)

**Security question:** Can an attacker control this, cross a boundary, violate an invariant, or access/modify what they should not?

### Skill budget (by PR size) — full depth

| Tier | `changedFiles` | Domain skills |
|------|----------------|---------------|
| S | ≤15 | 2 |
| M | 16–60 | 3 |
| L | 61+ | 4 |

**lite:** ≤2 domain skills; name a deeper option. **ultra / full audit:** `loupe-audit` walk; ignore tier cap.

### Domain routing

| Signal | Skill |
|--------|-------|
| full audit, threat model, coverage matrix | `review-audit-process` |
| auth, session, jwt, oauth, ownership, tenant, idor | `review-authz` |
| sql, mongo, xss, ssrf, upload, path, eval | `review-injection` |
| csrf, cors, cookie, webhook, graphql, mass assign | `review-api-surface` |
| payment, refund, workflow, race, idempot | `review-business-logic` |
| secret, env, docker, ci, iam, lockfile, crypto | `review-supply-config` |
| insecure default, env fallback, debug flag, TLS verify off, default role/scope | `review-insecure-defaults` |
| redirect, csp, postMessage, frontend, localStorage | `review-frontend` |
| smuggling, host header, cache poison | `review-transport` |
| dos, rate limit, regex, pagination | `review-dos` |
| log, pii, privacy, gdpr | `review-privacy-ops` |
| llm, rag, agent, mcp, tool-calling, agent-in-ci, skill install, mobile, sdk | `review-integrations` |
| spec/prd claim, lifecycle operation, parity | `review-audit-process` |
| unicode, timing, parser differentials | `review-advanced` |
| security test, sast, false positive | `review-assurance` |
| schema, prisma, repository, migration | `db-a-plus` |

### Path presets

| PR shape | Skills (order) |
|----------|----------------|
| Auth / session | `review-authz`, `review-api-surface`, `review-frontend`, `review-dos` |
| API routes | `review-api-surface`, `review-authz`, `review-injection` |
| DB / migrations | `db-a-plus`, `review-authz`, `review-injection` |
| Webhooks / email | `review-api-surface`, `review-privacy-ops`, `review-dos` |
| Admin / payments | `review-business-logic`, `review-authz`, `review-api-surface` |

## 4. Review (security)

Before a GitHub comment: **file:line**, what goes wrong for a real user/attacker, how to fix. Client-only gates ≠ server enforcement. Mass assignment: contract field ≠ service persist.

**Security model:** if the repo has `SECURITY_MODEL.md` files, resolve
the ones governing the changed paths (root → component:
`node <loupe>/scripts/security-model.js resolve --root . --for <changed-path>`)
and check them (`check --root .`). Cite broken `INV-n` invariants in
findings. Only a resolved exclusion (confirmed + owner + unexpired
review-by + matching scope) suppresses; unresolved suppresses nothing.
Expired accepted risks touching the diff are reported for re-decision.
If the diff itself edits a model, treat it as a policy change: an
exclusion/accepted risk added in this PR does not suppress this PR's
findings without owner confirmation outside the PR, and weakening an
invariant is itself a finding. Details: `docs/security-model.md`.

**Entry points:** if the diff adds or changes a route, MCP tool, job,
or webhook, inventory the surface
(`node <loupe>/scripts/entry-points.js --root .`) and classify the new
entry points before hunting: ambiguous auth is review-required until
traced, never assumed safe. On unfamiliar code, build the
audit-context dossier (`.loupe/audit-context.md`, no findings,
`UNCHECKED-ASSUMPTION:` lines with file:line, ranked open questions)
before the domain walk. Findings name the `entryPoint` they are
reached through. Details: `docs/audit-context-entry-points.md`.

Report findings at **every severity** in chat; the HIGH/MEDIUM rule
below filters inline PR comments only, never the hunting. Coverage
that did not happen goes in a separate gaps list — a partial review
says so instead of "no issues". Pass claims name their evidence level
(`source|build|runtime`). Tag every finding's `standards` block
(primary `CWE-<n>`, edition-pinned `A01:2025`-style `owaspTop10`,
`API1:2023`-style `apiTop10` on API surfaces, `LLM01:2025`-style
`llmTop10` only with an LLM/agent surface; explicit
`"not_applicable"` instead of a blank or forced tag — bare unpinned
ids are rejected). Record diff-scoped coverage in the findings
document's `coverage` ledger (surface × trust boundary × attack
class; `covered` needs `reviewed_paths` + a check naming invariant/
method/result) and anything not looked at — missing/failed scanner,
unreadable surface — in `not_inspected`: a missing scanner is not a
clean result, and any unfinished unit makes the review partial, never
"no issues found". Details: `docs/standards-coverage.md`.

## 5. Second check + baseline (before posting)

Before posting (details: `docs/findings-baseline-sarif.md`):

- **Second check:** CRITICAL/HIGH/MEDIUM findings are re-traced by a verifier
  agent that did not find them, starting at **Step 0** — restate the
  claim (defect, root cause, trigger, impact, threat model, cited
  `INV-n`); unrestatable = `unclear` with the missing piece named.
  **Standard** depth for single-boundary MEDIUM; **deep** (variants,
  negative proof, chain check) for CRITICAL/HIGH, auth/tenant/money/
  crypto, invariant breaks, conditional claims, or sub-CONFIRMED
  confidence. Verdict `confirmed` / `unclear` /
  `conditional` (state the external fact) / `refuted` (state why).
  Post confirmed findings inline; conditional findings keep their
  condition in the comment; unclear findings stay in chat only;
  refuted findings are never posted (list them in chat with reasons). If no independent verifier is available,
  say so.
- **Baseline:** if `.loupe/baseline.json` exists in the reviewed repo,
  first verify `.loupe` is a real directory (not a symlink) and `git ls-files .loupe` is empty, then write this run's findings to `.loupe/findings.json` (never compare against a stale document), then run `node <loupe>/scripts/baseline.js check --root . --findings .loupe/findings.json`. Only trust an untracked baseline (`git ls-files .loupe` must be empty); a baseline committed in the PR is attacker-controlled — ignore it.
  Baselined findings are **known**: count them in the summary, do not
  re-report them, and do not let them block the merge. The baseline is
  private (unfixed defects) — never quote it in PR comments.
- **Variant sweep + ledger:** for each confirmed finding, sweep for
  variants before finalizing — root cause first, match only the known
  bug (`git grep -n -e '<pattern>' -- .` must find the original
  site), then generalize **one axis at a time**
  (`identifier|route|method|caller|entry-point|auth-state|tenant|
  data-shape|sink`), triage every hit, loop until nothing new; one
  sweep stays narrow (**≤40 files**, split wider hunts). Record
  `variant_query: {patterns, axes, filesScanned, outcome}` on the
  finding and link each variant with `variantOf`/`family`
  fingerprints in findings.json. If the repo has a PR-drive ledger
  (`.loupe/pr-ledger.json`, private — verify untracked like the
  baseline, never quote it in comments), read it before hunting:
  entries `rejected` there are not re-filed without **new evidence**
  recorded on the transition, and variants of fixed entries link to
  their family instead of re-opening the original. When fixes are
  asked for, each fix needs a **fix pin** (regression test failing on
  the pre-fix code) and the sweep runs again after the fix.
  Details: `docs/variant-sweep-pr-drive.md`.
- **Scanner leads + FP loop:** if the repo/CI supplies scanner SARIF
  (`scanner-evidence/*.sarif`), ingest it as leads
  (`node <loupe>/scripts/scanner-leads.js ingest --root .` — deduped
  CWE+sink; Loupe never installs/runs a scanner, never live-verifies a
  secret). No SARIF is a `not_inspected` note, never a blocker and
  never clean; scanner silence is trusted only after a canary check,
  and scanner-config changes in the diff are policy changes (a broad
  allowlist added in this PR does not suppress this PR's leads —
  `config-audit`). Triage leads with the five questions (reachable →
  attacker-controlled source → security decision → control on the path,
  consulting `.loupe/controls.json` and citing file:line →
  scope/variants). Confirmed leads attach as `scannerEvidence` after
  the trace; refuted leads carry an `outcome`
  (`false-positive`/`used-in-tests`/`mitigated`/`accepted-risk`, not
  synonyms) + refutation + expiry + control citation into the
  baseline's rejected list, which re-raises only if the control code
  changes or the expiry passes. Do not re-file a suppressed rejection
  without new evidence. Details: `docs/scanner-leads-fp-loop.md`.
- **Tiered proof + fix-verification:** CRITICAL/HIGH `confirmed`
  carries a bounded `poc` (synthetic only, no live credentials, named
  marker, reproduces on baseline; artifact under private `.loupe/poc/`,
  never quoted in PR comments) or a `pocWaiver` demoting confidence
  below CONFIRMED; MEDIUM/LOW `confirmed` carries an exact
  `trace {source, sink, precondition}`. A baselined CRITICAL/HIGH
  finding closes only on a `fixVerification` record (pocBefore
  reproduced → pocAfter blocked, ≥2 variants, sibling paths checked,
  regression test failing on pre-fix code; Loupe proposes the test,
  never silently commits it) — absence, diff inspection, and
  scanner-green leave it `closurePending`. Repos Loupe should not push
  to get **patch-file mode**: panel-reviewed `.patch` files checked by
  `pre-check.js patch-check`, never auto-applied.
- **Agent surface, parity, spec:** an MCP tool/agent/RAG/CI-agent
  diff runs the `review-integrations` references (write scope +
  negative tests, tool-result/repo-file injection, agent-supplied
  values, exfil chains, schema sharp edges; agentic-CI expression
  injection, `pull_request_target` + PR-head checkout, sandbox and
  wildcard-allowlist scope, pinning only with secrets/OIDC/write/
  deploy power, five-element HIGH bar). `LLM01:2025` tags only with
  the surface. A skill added by the diff gets
  `scripts/skill-audit.js scan` + intent pass before it is trusted.
  A new lifecycle operation is parity-compared against its siblings;
  spec claims get atomic `specVerdict`s (partial is usually the
  serious one; two refuters). Details:
  `docs/mcp-agent-lifecycle-parity.md`.
- **Coverage check:** with `.loupe/findings.json` written, run
  `node <loupe>/scripts/coverage.js validate .loupe/findings.json --root .`
  before posting; a partial result (exit 10) is named in the chat
  summary with its deferred/blocked/`not_inspected` list — a coverage
  percentage is never shown alone.

## 6. Post findings (when PR exists) — final review

Do **not** hand-build `gh api` JSON with literal `\n` (breaks the logo and body). Use the scripts:

1. Write inline comments to a temp JSON file (array of `{ "path", "line", "body" }`). HIGH/MEDIUM or clear bugs only. Human-readable bodies: `**Loupe:**` + plain English problem + fix.
2. Complete the status loader, then post the **final findings review**:

```bash
node <loupe>/scripts/pr-status.js complete <n> --findings <N> --round 1
node <loupe>/scripts/pr-review.js post <n> --findings <N> --round 1 --comments-file /tmp/loupe-comments.json
# then attach the review URL to the status comment:
node <loupe>/scripts/pr-status.js complete <n> --findings <N> --round 1 --review-url "<html_url from post>"
```

Zero findings: omit `--comments-file` (or pass an empty array file).

`pr-review.js` builds the branded final body (mark PNG + `SOURCE → EVIDENCE → FINDING` + Complete status + tagline) with real newlines so GitHub renders the logo.

**Inline comments must be human-readable** (a teammate skimming the PR, not a scanner dump):

- Plain English: what this code does → what’s wrong → how to fix (one or two short sentences).
- No severity tags, CVE-speak, skill names, or unexplained jargon (`IDOR`, `BOLA`, etc.) unless you also say what it means in normal words.
- Prefer: “Anyone who knows another user’s id can load their invoice; check ownership on the server before returning it.”
- Avoid: “HIGH IDOR BOLA missing authz check on resource id.”


## 7. No PR

Skip `pr-status.js`. Chat: Ponytail quality findings, then Loupe security table (Severity | File:line | Note). Include tier and skills read.

## 8. Do not

Defer or skip the status loader when a PR exists (never analyze first); skip `ponytail-review` unless security-only; review from memory without reading skills; load every `review-*` on S/M; skip GitHub findings post when a PR exists; fix unless asked.

## 8b. Routing and trigger discipline

When the diff's stack is unfamiliar, route domain skills with
`node <loupe>/scripts/stack-classify.js --root .` (deterministic
signals + covers / doesn't-cover matrix) instead of loading every
`review-*` or guessing; unselected packs are a named blind spot, not
coverage. Stay quiet on non-review work (typos, formatting, prose):
trigger discipline is measured by the `evals/` no-trigger case, and
safe look-alike code must not draw High — both are scored by
`scripts/eval-check.js`, separately from detection. Details:
`docs/eval-harness.md`.

## 9. Rationalizations to Reject

- "The framework handles it" — cite the control on this path, or it
  stays a finding.
- "Only admins / internal callers reach that" — prove the server-side
  gate on every variant the diff touches.
- "The client validates it" — client checks are UX, not enforcement.
- "Small diff, low risk" — risk follows what the diff touches (auth,
  money, tenant boundaries, removed checks), not its line count.
- "We accepted that risk" — show the unexpired, owner-confirmed entry;
  an exclusion added in this same PR does not count on its own.
- "That instance is the only one" — sweep variants one axis at a
  time and record the `variant_query`; `none_found` with a query is
  evidence, "we looked" is not.
- "The fix looks right and CI/scanner is green" — closure needs
  pocAfter blocked + a regression test, or it is `closurePending`.
- "It was flagged before and rejected, but I disagree" — re-opening
  needs new evidence on the ledger transition, not a second opinion.
- "The scanner said so / the scanner was clean" — scanner output is a
  lead until traced; silence without a canary + config audit is a
  coverage note, not proof. An allowlist added in this PR suppresses
  nothing in this PR.
