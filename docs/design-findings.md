# Design findings, design baseline, decision records

Security findings answer "can an attacker break this?" Design findings
answer "will this shape keep working as it changes, fails, and grows?"
They share the `findings.json` envelope (one document per run) but not
the vocabulary, baseline, or SARIF run. Ideas here are Loupe's own
implementation of widely used architecture-review mechanisms
(invariant-conflict handling, evidence-kind classification,
non-compensable gates, MADR-style decision records — MADR is dual
MIT/CC0, so its minimal template shape is safe to follow); no text was
copied from any source. See NOTICE.

## The envelope: `kind: "design"`

```json
{
  "version": 1,
  "findings": [
    {
      "kind": "design",
      "id": "D-1",
      "ruleId": "dual-write-without-reconciliation",
      "axis": "data-consistency",
      "severity": "major",
      "confidence": "CONFIRMED",
      "verdict": "confirmed",
      "evidenceKind": { "state": "implemented", "source": "code", "strength": "observed" },
      "title": "Orders dual-written to two stores with no reconciliation",
      "flow": "checkout",
      "component": "orders-api",
      "invariant": "one authoritative store per order",
      "consequence": "Stores diverge silently; support cannot tell which is right",
      "smallestFix": "Write once; derive the second copy, or add a reconciliation job that alarms on divergence",
      "reversibility": "hard-to-reverse",
      "blastRadius": "system",
      "status": "open",
      "location": { "file": "src/orders.js", "lineStart": 42 }
    }
  ]
}
```

| Field | Values / rule |
|-------|---------------|
| `kind` | `"design"` (absent or `"security"` is a security finding; anything else is rejected) |
| `ruleId` | Lowercase slug naming the defect class, e.g. `dual-write-without-reconciliation`; part of identity |
| `axis` | `correctness` · `boundaries-ownership` · `data-consistency` · `failure-recovery` · `contract-compatibility` · `migration-safety` · `evolvability` · `operability` · `cost-proportionality` |
| `severity` | `blocker` · `major` · `minor` · `note` — the design scale, never the security scale |
| `confidence` | `CONFIRMED` · `LIKELY` · `POSSIBLE` (evidence strength, kept separate from severity) |
| `evidenceKind` | `{state, source, strength}` — state `proposed`/`implemented`/`retired` × source `code`/`document`/`runtime`/`deployment` × strength `unverified`/`assumed`/`documented`/`observed`. A proposed design read in a document is not an implemented design observed at runtime; say which you are judging |
| `flow` / `component` | The critical flow and component the finding is about; part of identity |
| `invariant` | The design invariant broken, in words (or an `INV-n` citation when one exists); part of identity |
| `consequence` | What goes wrong, for whom, and when it bites |
| `smallestFix` | The smallest change that restores the invariant — not a rewrite programme |
| `reversibility` | `reversible` · `hard-to-reverse` · `irreversible` |
| `blastRadius` | `local` · `component` · `system` · `all-tenants` |
| `status` | `open` · `accepted-tradeoff` · `deferred-debt` · `needs-evidence` · `resolved` · `refuted` |
| `verdict` | Design verifier result (below); required at `major`+, optional for `minor`/`note` |
| `gate` | Optional non-compensable gate (below) |
| `decisionRef` | `ADR-0007`-style link; required for `accepted-tradeoff` |
| `revisitWhen` | The trigger that reopens the decision; required for accepted trade-offs and deferred debt |
| `expiresAt` | ISO date; required for accepted trade-offs and deferred debt — expiry returns the finding to `open` |
| `location` | Optional `{file, lineStart, lineEnd?}`; only confirmed locatable findings reach SARIF |

Fingerprint identity is `ruleId + component/flow + invariant` — not
wording, severity, or line number. Rewording the title, moving the
code, or re-calibrating severity keeps the same finding; pointing the
same rule at a different component or invariant is a different finding.

## Severity calibration and non-compensable gates

Severity is calibrated qualitatively: impact × blast radius ×
irreversibility × time-to-hit, discounted by detectability and
evidence strength. There are **no numeric scorecard gates** — no 0–10
axis scores, no averaged architecture grade, no RPN multiplication.
A scorecard is false precision: it lets a fatal flaw hide inside a
good average and rewards vocabulary (adding a cache, queue, replica,
or region earns nothing without a measured constraint, the invariant
it protects, an owner, its cost, and its failure behaviour).

Five gates are **non-compensable**: `correctness`,
`tenant-authorization`, `sensitive-data-deletion`, `migration`, and
`recoverability`. A confirmed defect on a gate (`gate` field set)
calibrates at least `major` — strength elsewhere cannot average it
down — and the validator enforces that floor. Calibration rules the
validator also enforces mechanically:

- A confirmed `blocker`/`major` rests on `documented` or `observed`
  evidence. `assumed`/`unverified` evidence is a `needs-evidence`
  hypothesis, not a gate.
- Status and verdict must agree: an `accepted-tradeoff` carries
  verdict `tradeoff-accepted`, `deferred-debt` carries
  `debt-recorded`, and an `open` finding carries neither.

## Design verifier

The finder does not grade their own design claim. A fresh-eyes
verifier restates the claim (invariant, flow, consequence, evidence
kind), then checks the rubric:

1. Is the invariant real and material — does something actually
   depend on it, or is it a preference dressed as a rule?
2. Is the evidence observed/documented, or assumed? Assumed evidence
   downgrades to `needs-evidence`, naming the missing observation.
3. Is there a simpler alternative or a compensating control the
   finder missed?
4. Is severity calibrated against blast radius, reversibility, and
   time-to-hit — and is a non-compensable gate involved?
5. Is the smallest fix actually sufficient, and actually smallest?
6. For trade-offs/debt: are trigger, expiry, interest, and principal
   explicit?

Verdicts: `confirmed` · `refuted` · `needs-evidence` ·
`tradeoff-accepted` · `debt-recorded`. **Only a confirmed,
effectively-open `blocker`/`major` gates.** Needs-evidence findings
make the run incomplete (exit 10), never clean.

### Invariant conflicts: Preserve / Layer / Revise

When a change conflicts with an accepted ADR, a module boundary, a
data-flow direction, or an API contract shape, do not silently pick a
side. Present the three options with when each is right, and escalate
the choice to the human (merge is theirs):

- **Preserve** — the invariant stands; the change is reshaped to fit
  it. Right when the invariant protects a gate (correctness, tenant
  authorization, deletion, migration, recoverability).
- **Layer on top** — keep the invariant and add a compensating layer
  (adapter, derived copy, reconciliation) that contains the conflict.
  Right when both needs are real and the layer's cost is named.
- **Revise** — the invariant itself is wrong or outgrown; supersede
  the ADR with a new decision record. Right when evidence shows the
  original premise no longer holds. Revising without a new ADR is
  drift, not a decision.

### Handoff rules (no double-reporting)

The design pass names what it defers instead of re-reporting it:
exploitable defects go to the security pass (security severity,
source → sink), code-level simplicity goes to Ponytail, schema/query
depth goes to `db-a-plus`. A design finding may cite the handoff
("tenant-authorization gate; exploitability verified by the security
pass") but the same defect is not filed twice on two scales.

## Design baseline: `.loupe/baseline.design.json`

Separate from the security baseline — design backlog is not security
amnesty, and the two never suppress each other.

```bash
node <loupe>/scripts/design.js baseline create --root . --findings .loupe/findings.json
node <loupe>/scripts/design.js baseline check  --root . --findings .loupe/findings.json --fail-on-new
```

- Only decided findings are baselined: confirmed `open`,
  `accepted-tradeoff`, `deferred-debt`. Needs-evidence hypotheses
  never become "known" (creating a baseline over them exits 10
  unless `--allow-incomplete`); refuted/resolved drop out.
- `check` reports `known` (counted, not re-reported), `new`,
  `worsened` (severity/confidence/blast/reversibility raised, gate or
  axis changed, previously accepted/recorded now open or confirmed,
  acceptance expiry extended under the same ADR), `resolved`,
  `needsEvidence`, `expiredAcceptances`, and `gating`.
- **Gate only new/worsened**: `--fail-on-new` exits 1 only when a
  new or worsened finding is a confirmed open `blocker`/`major`.
  Known backlog never blocks; that is what makes the baseline a
  backlog instead of a wall.
- **Expired acceptance returns to open.** When `expiresAt` passes, an
  accepted trade-off or deferred debt is effectively `open` again:
  it shows in `expiredAcceptances`, worsens against the baseline,
  and the run is incomplete (exit 10) until a human re-decides —
  re-verify it `confirmed` (then it gates) or accept it again under
  a new ADR/expiry. Extending `expiresAt` under the same ADR is
  silent renewal and un-knows the finding.
- Same private-store rules as the security baseline: `.loupe/` stays
  gitignored, tracked baselines are refused, symlinked directories
  are refused, `--out` stays inside `--root`. A findings document
  with no design findings cannot create a design baseline (exit 10;
  `--allow-empty` overrides) — a checker that inspected zero design
  findings must not report clean.
- `--now <ISO date>` pins the expiry clock for reproducible checks,
  but a `--now` in the past is **refused** (exit 64): backdating
  revives expired acceptances silently. Inject a clock through the
  library API in tests instead. Acceptance/debt `expiresAt` must be
  **within 2 years** of the validation date, and unknown fields in
  design findings and the design baseline are rejected, not
  ignored.

## Decision records: `.loupe/decisions/`

### ADR-lite

One MADR-minimal record per architecturally significant decision.
ADRs supersede, never expire; the revisit trigger is the expiry
mechanism. Trivial decisions get no ADR.

```markdown
# ADR-0007: One authoritative store per order
Status: accepted
Date: 2026-12-24
Supersedes: ADR-0003
Revisit-when: a second writer for orders appears
Findings: D-1, loupe-design-0123456789abcdef

## Context
What forces are at play; what breaks if we choose wrong.

## Decision
What we chose, in one or two sentences.

## Consequences
What becomes easier, what becomes harder, what we now owe.

## Confirmation
How we will know the decision still holds (a check, a metric, a test).
```

Rules the validator enforces: filename `NNNN-short-title.md` matching
the `ADR-NNNN` heading; `Status` one of
`proposed|accepted|rejected|deprecated|superseded`; ISO `Date`;
non-empty Context/Decision/Consequences (deferral-only text —
"See discussion", "Coming soon", "In discussion", "Draft",
"See ticket" — is placeholder, and sections collapsed inside
`<details>` are not content); accepted ADRs need a
non-empty Confirmation and a real `Revisit-when` trigger
("when needed", "someday", "eventually", "if required",
"as needed", "when appropriate" are invalid); supersession
links resolve and are reciprocal; the ADR must name the finding it
accepts. The naming spellings authors actually write all count: a
plain, bulleted (`- Findings: D-1`), or bold (`**Findings:** D-1`)
label, with ids backticked (``Findings: `D-1` ``), bracketed
(`Findings: [D-1]`), or followed by a parenthetical note
(`Findings: D-1 (dual-write)`), and prose acceptance in the record
("This accepts finding D-1"). A bare mention with no label or
acceptance verb, a negated, hedged (perhaps/probably/likely/
supposedly/technically/basically/in principle), temporary/
provisional/tentative, revoked or later-rejected, superseded,
formerly/historically/used-to, conditional (once approved,
unless costs rise, provided costs/approval, subject to
approval/legal sign-off/change, on trial basis, on a
temporary/provisional/interim basis, with reservations/
caveats/conditions/strings attached/misgivings, as a
stopgap, as a temporary fix/workaround/experiment/trial,
in the meantime/meanwhile, until we revisit/reviewed,
not permanently/finally, semi-permanently,
experimentally, in theory, ostensibly, half-heartedly,
by default/in practice/de facto and their hyphenated/
joined spellings (by-default/in-practice/de-facto/
defacto), in effect, for (all) practical purposes, as
things/it/matters stand(s), in reality (de-facto
acceptance is no deliberate decision), frequency/
generality hedges (generally speaking, in general, as a
(general) rule, typically/normally/ordinarily/usually/
commonly/often, in most cases, for the most part),
qualified durations (semi indefinitely, semi-/pseudo-
permanently, indefinitely-/permanently-/forever-/
forevermore-/once-and-for-all-/for-good-ish),
approximators (more or less, pretty much, all things/
everything considered, roughly/approximately),
present-time bounds (currently/presently, as of now/
today, right now, at the moment/this time, for the
present), for now, pending/subject to
review and an unbounded duration beside pending in
either order (indefinitely/permanently/forever pending;
a does-not-name error, not placeholder-only),
for the moment, at present, reluctantly/under protest,
until further notice,
pending confirmation, short-term, for the time being, at
this stage, `(provisional)`/`[draft]`, assuming approval,
after review, effective next quarter, starting next year,
agree/accept later, may revisit tomorrow), obligatory
(must accept), proposed (propose
accepting), optional (accepting is an option), approximate
(sort of/almost/nearly), inline-code, third-party (the
vendor/team/board accepts, they accept),
expected/hoped/considered, template, strikethrough, or
few/rarely acceptance, or naming a different
finding (`D-999`) names nothing. Unqualified acceptance
still names: plain, unconditionally, without
reservations or caveats/strings attached, permanently,
on a permanent basis, for good, indefinitely/forever/
forevermore/in perpetuity (unbounded durations, like
permanent, are not hedges), and once and for all /
once-and-for-all at either end of the sentence (a
permanent acceptance, not a once-approved condition;
the -ish spelling is the qualified hedge above, and a
permanent phrase beside pending review still names
nothing). An `accepted-tradeoff` finding
must link an ADR that exists and is `accepted` and names it —
checked on baseline create/check — because an acceptance without
a decision record is just suppression.

### Decision-debt register

`.loupe/decisions/debt.json` records debt that is real but not yet
due:

```json
{
  "version": 1,
  "debts": [
    {
      "id": "debt-orders-dual-write",
      "title": "Orders dual-write reconciliation",
      "interest": "support manually reconciles divergent orders ~weekly",
      "principal": "M",
      "frequency": "weekly",
      "trigger": "second writer for orders, or divergence alarm fires",
      "dueDate": "2027-03-31",
      "status": "open",
      "findingIds": ["D-1"]
    }
  ]
}
```

`interest` is the observable recurring cost — if nobody can name it,
it is a note, not debt. `principal` is the one-off pay-down cost
(`S|M|L`); `frequency` is how often interest is paid
(`daily|weekly|monthly|per-release|per-change|rare`); `trigger` and
`dueDate` say when it comes due; `status` is
`open|paid|accepted|dropped`. Prioritise qualitatively by
interest × frequency + risk against principal, with catastrophic
gate debt non-compensable — no numeric debt score gates anything.

Debt-register rules the validator enforces:

- `title`, `interest`, and `trigger` must be substantive, but short
  real names pass: a title `API`, a trigger `Q3`, interest `5h`.
  Placeholder/deferral text (`x`, `TODO`, `someday`, `when needed`)
  records no debt.
- The `trigger` is the primary due mechanism and `dueDate` its
  backstop. Unlocking the longer backstop needs more than a
  substantive field: the trigger must name an event with real
  substance — at least two distinct words totalling 8+ characters
  with one word of 4+ letters (`platform migration`, `second
  writer`), a single 12+-letter word, or 4+ CJK characters of
  substance (CJK placeholder text such as `待定事项` names no
  event and does not unlock it on length alone). Then
  the backstop may sit up to **5 years** out (exactly 5 years
  passes, 5 years + 1 day refuses; a platform migration three
  years away is a real horizon). Short real names (`API`, `Q3`,
  `5h`, a two-character trigger like `ef`) pass as fields but do
  not unlock it, and placeholder/deferral trigger text does not
  either: both keep the usual **2-year** horizon (exactly 2 years
  passes, +1 day refuses), and the error names which branch
  refused — too-thin trigger, placeholder trigger, or a date
  beyond even the 5-year backstop (`9999-12-31` is forever
  wearing a date costume either way).
- Only an **open** debt past its `dueDate` is overdue (incomplete,
  exit 10). `paid`, `accepted`, and `dropped` are decisions that
  resolve the entry; a past `dueDate` on one of those is history,
  not a debt that stays overdue forever.
- A `deferred-debt` finding must be backed by an open, current
  register entry naming it in `findingIds`. A shared entry may
  also name findings outside the document being checked
  (`["D-1", "D-2"]` audited for `D-1` only): the backing entry
  must name a finding in the document, but its other ids need not
  resolve against a partial audit.

```bash
node <loupe>/scripts/design.js decisions validate --root .
```

Exit 0 valid · 10 zero decision records inspected (incomplete, not
clean) · 64 invalid (including a nonexistent `--root`, in every
subcommand — never a raw `ENOENT`, never incomplete).
`Supersedes:`/`Superseded-by:` references normalize like titles
and `decisionRef` links (`ADR-2` is `ADR-0002`), so the
reciprocal pair resolves. Symlinked decision files/directories
are refused: decision records suppress findings, so they are
policy.

## SARIF: separate "Loupe Design" run

`scripts/findings-to-sarif.js` exports design findings as a second
SARIF run whose driver is `Loupe Design`, only when at least one
qualifies. Included: confirmed, effectively-open, locatable
(`location` present) `blocker`→`error`, `major`→`warning`,
`minor`→`note`. Excluded: accepted trade-offs, recorded debt,
needs-evidence hypotheses, refuted/resolved findings, `note`
severity, unlocatable flow-level findings, and ADRs themselves. The
design run carries **no `security-severity`** — design severity is
not a security score, and trade-offs must not pollute code scanning.

## Exit codes

Shared Loupe checker contract: 0 clean · 1 gate tripped
(`--fail-on-new` with new/worsened gating findings) · 10 incomplete
(needs-evidence, expired acceptance, zero inspected) · 64 invalid
usage/input. `scripts/design.js --self-test` runs known-bad fixtures
through the baseline, ADR, and debt validators.
