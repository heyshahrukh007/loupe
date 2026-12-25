# Variant sweep + PR-drive hardening

Two mechanisms that plug into the existing machinery (findings.json,
fingerprints, the comment-free drive loop). Ideas implemented in
Loupe's own words from Trail of Bits' skills (CC-BY-SA-4.0; no text
copied — see NOTICE). Zero new dependencies.

## Variant sweep (mandatory after a fix)

Fixing the one reported instance and stopping is how the same defect
ships again through a sibling route. After any confirmed finding is
fixed in a PR drive — and after a confirmed finding in a review or
audit, before finalizing — run a variant sweep:

1. **Root cause first.** Name the defect class and the missing
   control, not the line ("invoice reads skip the owner check"), in
   one sentence. A sweep without a root cause is a keyword search.
2. **Match only the known bug.** First query reproduces the original:
   the exact sink/helper/pattern of the fixed instance
   (`git grep -n -e '<pattern>' -- <paths>`). Confirm the query finds
   the original site (pre-fix) — a query that cannot find the known
   bug proves nothing about variants.
3. **Generalize one axis at a time.** Widen exactly one dimension per
   step, re-triage, then widen the next: `identifier` (renamed
   variables/functions), `route`, `method`, `caller`, `entry-point`
   (job/webhook/admin/GraphQL/WS sibling), `auth-state`, `tenant`,
   `data-shape`, `sink`. One axis at a time keeps each step's false
   positives attributable; widening everything at once drowns triage.
4. **Triage every hit** with the usual evidence bar (source → sink,
   auth on path, second check at MEDIUM+). A grep hit is a lead,
   never a finding.
5. **Loop until nothing new.** A step that surfaces a new variant
   restarts at step 2 with that variant as a known bug. The sweep
   ends when a full pass over the axes finds nothing new.
6. **Stay narrow.** One sweep inspects 1–40 files
   (`filesScanned` is validated as an integer 1–40; 0 is
   invalid for either outcome — a sweep that scanned zero
   files is no sweep). A wider hunt is split into
   further sweeps, each with its own recorded query — narrow and
   triaged beats broad and skimmed.

### Recording the sweep in findings.json

The original finding (or the ledger entry, below) records the sweep
so anyone can re-run it:

```json
"variant_query": {
  "patterns": ["findInvoiceById", "invoice\\.findOne"],
  "axes": ["route", "entry-point"],
  "filesScanned": 23,
  "outcome": "variants_found"
}
```

- `patterns`: 1–20 unique `git grep` patterns (≤500 chars, never
  starting with `-`, so a recorded pattern cannot become a grep
  option when re-run). Re-run as `git grep -n -e '<pattern>' -- .`.
- `axes`: each axis generalized, from the list in step 3.
- `filesScanned`: integer **1–40** (0 is rejected whatever the
  outcome; split a hunt wider than 40 into further sweeps).
- `outcome`: `variants_found` | `none_found`. `none_found` with the
  recorded query is evidence; "we looked" without a query is not.

Each variant finding links back to the original's fingerprint family:

```json
"variantOf": "loupe-0123456789abcdef",
"family": "loupe-0123456789abcdef"
```

- `variantOf` is the fingerprint (`loupe-<16 hex>`, see
  `scripts/findings.js`) of the immediate original; `family` is the
  root original's fingerprint and is required with `variantOf`. The
  original may already be fixed and absent from the document — the
  fingerprint link stands on its own.
- A root finding may declare `family` as its own fingerprint.
- When parent and variant are in one document, the validator checks
  the family matches the parent's root and the chain does not cycle.
- Variant links travel into the private baseline and SARIF result
  properties (`variantOf`/`family`); adding a link to a baselined
  finding is annotation, changing/dropping a recorded family
  reclassifies it and un-knows it, like an invariants change.

## PR-drive ledger

The drive loop's memory lives in one private file in the reviewed
repo, `.loupe/pr-ledger.json` (gitignored like the baseline; it lists
unfixed defects and rejected findings — never commit it, never quote
it in PR comments; `check` escalates if git tracks it). One ledger
per PR drive; chat is not the record.

```json
{
  "version": 1,
  "pr": { "number": 42, "baseRef": "main", "headRef": "fix/invoices" },
  "maxRounds": 10,
  "scope": { "globs": ["src/invoices/**", "tests/invoices/**"] },
  "rounds": [
    { "round": 1, "blocking": 2, "headSha": "0123abc" },
    { "round": 2, "blocking": 0 }
  ],
  "entries": [
    {
      "id": "authz-invoice-owner",
      "fingerprint": "loupe-0123456789abcdef",
      "title": "Invoice read lacks owner check",
      "blocking": true,
      "severity": "HIGH",
      "file": "src/invoices/read.js",
      "status": "fixed",
      "firstSeenRound": 1,
      "lastSeenRound": 2,
      "history": [
        { "round": 1, "status": "open" },
        { "round": 2, "status": "fixed" }
      ],
      "fixPin": { "test": "tests/invoices/read.test.js",
                  "failsOnPreFix": true,
                  "command": "npm test" },
      "variant_query": { "patterns": ["findInvoiceById"],
                         "axes": ["route"], "filesScanned": 9,
                         "outcome": "none_found" }
    },
    {
      "id": "authz-invoice-list",
      "title": "Invoice list lacks owner filter",
      "blocking": true,
      "status": "rejected",
      "reason": "list query is owner-scoped at src/invoices/list.js:31",
      "firstSeenRound": 1,
      "lastSeenRound": 1,
      "history": [
        { "round": 1, "status": "open" },
        { "round": 1, "status": "rejected" }
      ]
    }
  ]
}
```

Rules the validator enforces (`scripts/pr-ledger.js validate`):

- **Stable ids**, derived once from category + subject, never
  renumbered; optional `fingerprint` ties an entry to findings.json.
- **Status** `open | fixed | rejected | deferred`. Rejected and
  deferred require a `reason`; deferred also requires `revisitWhen`
  (a deferral without a trigger is a burial).
- **Append-only history**: per-round `{round, status}` transitions,
  round-ordered, consistent with `firstSeenRound`/`lastSeenRound`
  and the current status. Rounds are sequential from 1; each round
  records its end-of-round `blocking` count.
- **Rejected stays rejected.** Re-opening a rejected entry requires
  `newEvidence` on the transition naming what changed (new code, new
  route, control removed). Re-filing the same claim because a fresh
  reviewer has not seen the rejection is exactly what the ledger
  exists to prevent — reviewers read the ledger before hunting.
- **Fixed means pinned** (below). Re-opening a fixed entry is a
  regression and requires a note saying what came back.
- Variant fields (`variantOf`, `family`, `variant_query`) validate
  exactly as in findings.json.

### Fix pins

Every fix carries a **fix pin**: a regression test that **fails on
the pre-fix code** and passes after. Procedure: write the test, run
it against the pre-fix code (the parent commit, or the fix stashed)
and confirm it fails for the right reason — the defect, not a typo
or a missing fixture — then apply the fix and confirm it passes.
Record `fixPin: {test, failsOnPreFix: true, command?}`. A test that
has only ever passed proves nothing about the defect.

Docs/config-only fixes with no testable behaviour may record an
explicit `fixPinWaiver` reason instead; `check` reports waivers as
incomplete (exit 10) so they are named, never silent.

### Oscillation detectors, scope guard, convergence

Before reporting any round, run the mechanical gate:

```bash
node <loupe>/scripts/pr-ledger.js check .loupe/pr-ledger.json \
  --root . --base <base-ref>
```

- **Blocking non-decreasing for 3 rounds** (and still > 0): the loop
  is not converging. Stop and escalate to the human with the ledger
  summary; do not start another round hoping.
- **Same entry open for 3 rounds**: fix it, reject it with a reason,
  defer it with a trigger, or escalate. Carrying it silently is not
  an option.
- **Fixed twice**: an entry fixed, regressed, and fixed again means
  the root cause or the fix pin is wrong. Escalate and run a variant
  sweep before another fix attempt.
- **Scope guard**: changed files (`git diff <base>` — committed,
  staged, and unstaged — plus untracked files) must match the
  declared `scope.globs` (`**` crosses directories, `*`/`?` stay in
  one segment, a pattern without `/` matches root level only, so
  write `**/*.md` for Markdown anywhere; `!src/secret.js`
  excludes that path from an otherwise in-scope tree, and at
  least one positive glob is required). An invalid scope
  (a doubled `!!` or spaced `! ` negation, a lone `!`,
  duplicate globs, no positive glob) is a named gap in the
  analysis itself and never converges, and a changed file
  must be one canonical repository-relative spelling —
  `src/../etc/passwd`, `src/./a.js`, `src//a.js`,
  `./src/a.js`, or a percent-encoded separator/dot is a
  scope violation, not the in-scope file it spells.
  Declare scope at drive
  start from the PR's intent; widening it mid-drive is a decision to
  name in chat, not a silent edit. Out-of-scope files include
  residue (below). A scope glob matching everything (`**`, `**/**`,
  `*/**`, `*`, and wild-segment spellings like `**/?*` / `**/*?`)
  is a gap and never converges, glob star counts are bounded
  against ReDoS-shaped patterns, and unknown ledger fields are
  rejected, not ignored. `--base` is cross-checked against the
  ledger: `pr.baseRef` must name that ref (`origin/main` for
  `main`, or an explicitly recorded remote, e.g.
  `refs/remotes/upstream/main` checked as `upstream/main`) or
  resolve to the same commit. A slashed recorded branch
  (`feature/main`) is a branch name, not a recorded remote:
  `refs/remotes/feature/main` never matches it unless the
  remote was recorded explicitly. Only `origin` or the recorded remote may
  stand in for the recorded base: `refs/remotes/evil/main`
  never matches a recorded `main`, even at the same commit —
  stripping any remote would let a foreign remote's branch pose
  as the base. Recording `pr.baseRef: "HEAD"` is itself
  invalid (64) — it names the head, not a base. `--base HEAD`
  against
  a `main` base diffs the head against itself, empties the
  scope, and is invalid (exit 64) — and the latest recorded
  round `headSha` must match `HEAD`, or the ledger describes a
  different head than the one being checked (exit 64; record a
  new round). Omitting `pr.baseRef` or the latest round's
  `headSha` does not dodge the cross-check: each omission is a
  named incomplete gap and the drive never converges (exit 10)
  until both are recorded. `--root` must be
  the repository
  toplevel (a subdirectory root would hide files outside it;
  exit 64), skip-worktree / assume-unchanged files are named
  gaps because `git diff` cannot see their modifications —
  including inside a submodule, where gitignored content
  and hidden-index (skip-worktree / assume-unchanged)
  files are invisible to the submodule's own status
  exactly as at the top level, so the submodule is named
  in `dirtySubmodules` and convergence is a gap
  (exit 10), recursively for nested submodules — scope
  violation filenames are bidi-sanitized in output, and git is
  invoked with dangerous repo config (`core.fsmonitor`,
  `core.hooksPath`, external diff/pager, `ext::` transport)
  neutralized — a crafted `.git/config` must not execute during
  the check.
- **Converged** only when the latest round reports zero blocking, no
  entry is open, no detector fired, the scope guard ran clean,
  and `pr.baseRef` plus the latest round's `headSha` are
  recorded (missing either is incomplete, never converged).
  Deferrals and fix-pin waivers make a converged drive **partial**
  (exit 10) and are named in the report.
- **Loud non-convergence**: at `maxRounds` (default 10) without
  convergence the result is `capped, NOT converged` — report exactly
  that, list what remains open, and ask the human whether to
  continue. A capped drive is never reported as clean, and approval
  never follows a capped drive.

Exit codes (shared Loupe checker contract): 0 converged/clean ·
1 gate (oscillation, scope violation, open blocking, capped) ·
10 incomplete (no rounds recorded, scope guard not run, deferrals /
waivers / open non-blocking entries) · 64 invalid. A ledger with zero
rounds inspected is incomplete, never clean. `--self-test` runs the
built-in fixtures.

### Finalize: residue strip

Before the final round is reported (and before approval in drive
mode), strip everything the drive created that is not the fix:

- scratch/debug files, reproduction scripts, and temporary fixtures;
- debug logging, commented-out code, and TODO/FIXME markers added
  during the drive;
- stray findings/comments JSON outside `.loupe/` (the private ledger,
  baseline, and findings stay under gitignored `.loupe/`);
- test data, snapshots, or generated files the fix does not need.

Then re-run the scope guard: untracked residue is an out-of-scope
file until deleted or declared, so a clean `check` after the strip
is the proof the strip happened. Read the final diff once end to end
— residue that matches a declared glob still shows there.

## Where this is wired

- `loupe-pr` (main): ledger lifecycle in drive mode, variant sweep
  after each fix, detectors + scope guard before reporting a round,
  capped reporting, fix pins, residue strip before approval.
- `loupe-review`: read the ledger before hunting (rejected entries
  need new evidence), record `variant_query` and family links on
  variant findings.
- `loupe-audit`: sweep variants of confirmed findings before
  finalizing; family links in findings.json.
- Ruleset (`content/ruleset.md`, synced): the short form every host
  sees.
