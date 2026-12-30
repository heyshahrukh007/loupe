# Loupe — engineering review on top of Ponytail

Loupe is the umbrella install: it vendors and activates **Ponytail** (default level **full**) for lean coding, then adds **security review** and **system design** skills.

- **Ponytail** owns always-on lean work and `/ponytail lite|full|ultra|off`. Quality-only: `/ponytail-review`, `/ponytail-audit`.
- **Loupe** `/loupe-review` / `/loupe-audit` run **Ponytail quality + Loupe security** (domain `review-*` / `db-a-plus`). Read-only unless asked to fix (then follow Ponytail). Say **security-only** to skip Ponytail on a Loupe command.
- **System Design**: `/loupe-design existing|proposed|greenfield|compare` analyzes implemented architecture, evaluates proposed designs, creates a new architecture from a brief, or compares intent with implementation. Depth `focused|standard|deep` is independent of mode; default standard. `/loupe-architecture` maps architecture; `/loupe-flow` traces critical flows. Read-only by default.
- **`/loupe-pr`** runs the PR review lifecycle (default **review-only**: one GitHub review, no code changes). Pass **`drive`** to fix/reply/re-review/approve. No merge unless asked.
- When a PR is in scope, post the Loupe status loader (`scripts/pr-status.js start`) **immediately** — before diff read or analysis — and `complete`/`fail` when the review finishes.

Do not install Loupe session hooks alongside Ponytail. Use `node scripts/install.js`.

## When to use Loupe vs Ponytail review

| Ask | Use |
|-----|-----|
| Existing architecture analysis | `loupe-system-design` / `/loupe-design existing` |
| Proposed architecture evaluation | `loupe-system-design` / `/loupe-design proposed` |
| New architecture from a brief | `loupe-system-design` / `/loupe-design greenfield` |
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
Confidence: CONFIRMED | LIKELY | POSSIBLE
Verdict (second check, CRITICAL/HIGH/MEDIUM): confirmed | unclear | conditional (state condition) | refuted (state reason)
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

## Baseline, second check, SARIF

Full audits write a private `.loupe/baseline.json` (gitignored; it lists
unfixed defects — never commit or share it). Reviews/PRs treat baselined
findings as known: counted, not re-reported, never merge-blocking.
CRITICAL/HIGH/MEDIUM findings get an independent verifier (finder ≠ verifier);
confirmed findings are posted/reported as issues, conditional with
their condition, unclear chat-only, refuted never posted. Machine-readable
output: `findings.json` + `scripts/validate-findings.js` +
`scripts/findings-to-sarif.js` (SARIF 2.1.0). Details:
`docs/findings-baseline-sarif.md`.
