# Standards tagging and coverage honesty

Two honesty mechanisms on top of the findings machinery in
[findings-baseline-sarif.md](./findings-baseline-sarif.md): every finding
can say which standard category it belongs to, and every run can say
what it did **not** look at. Tagging without coverage is how "A01
clean" gets claimed for a surface nobody opened; coverage without
tagging cannot name the attack classes it covered. They ship together.

Only identifiers and short category names are used, in Loupe's own
words. No OWASP or CWE descriptive text is reproduced: OWASP material
is CC BY-SA, so verbatim or closely adapted text would have to be
fenced in a marked CC BY-SA file and could not be relicensed MIT.
Loupe instead keeps IDs + short names + its own paraphrases, with
attribution in [NOTICE](../NOTICE). If you add quoted standards text,
fence it the same way — never fold it into MIT files.

## Standards tagging

A finding may carry a `standards` block. New audit/review runs must
tag every finding; the validator keeps the block optional so documents
written before tagging existed stay valid, but when the block is
present it must be complete and strict:

```json
"standards": {
  "cwe": "CWE-862",
  "cweSecondary": ["CWE-863"],
  "owaspTop10": "A01:2025",
  "apiTop10": "API1:2023"
}
```

| Field | Rule |
|-------|------|
| `cwe` | Required in the block: one primary `CWE-<n>` id, or `"not_applicable"` |
| `cweSecondary` | Optional, at most 5 unique `CWE-<n>` ids, different from the primary |
| `owaspTop10` | Required in the block: one edition-pinned `A01:2025`–`A10:2025` id, or `"not_applicable"` |
| `apiTop10` | Optional; for API surfaces: `API1:2023`–`API10:2023`, or `"not_applicable"` |
| `llmTop10` | Optional; only when recon found an LLM/agent surface: `LLM01:2025`–`LLM10:2025`, or `"not_applicable"` |

Rules that keep tags honest:

- **Pin the edition in every tag.** Categories renumber between
  editions (Injection was A03 in 2021, A05 in 2025; SSRF folded into
  A01 in 2025), so a bare `A03` is ambiguous and the validator rejects
  it, as it rejects ids from other editions. Do not silently switch
  editions mid-ledger; a new edition is a deliberate migration.
- **`not_applicable` is a decision; a missing tag is an omission.**
  A finding with no sensible CWE or Top 10 home says so explicitly
  instead of leaving the field blank or forcing a wrong category.
- **One primary CWE.** The primary is the weakness that, fixed, kills
  the finding; secondaries are related weaknesses, not a tag cloud.
  Any well-formed `CWE-<n>` validates; Loupe carries a curated
  short-name table (~45 ids in `scripts/standards.js`) for reports and
  SARIF taxa and deliberately does not vendor the full dictionary.
- **Tagging is classification, not evidence.** A tag never upgrades
  severity or confidence, and a category with no findings says nothing
  without coverage evidence (below).
- Unknown fields inside `standards` are rejected: a typo would
  otherwise silently drop the tag.

Category ids (short names are Loupe's wording for the label):

- OWASP Top 10:2025 — `A01:2025` broken access control ·
  `A02:2025` security misconfiguration · `A03:2025` software supply
  chain failures · `A04:2025` cryptographic failures · `A05:2025`
  injection · `A06:2025` insecure design · `A07:2025` authentication
  failures · `A08:2025` software or data integrity failures ·
  `A09:2025` security logging and alerting failures · `A10:2025`
  mishandling of exceptional conditions.
- OWASP API Security Top 10:2023 — `API1:2023` broken object level
  authorization · `API2:2023` broken authentication · `API3:2023`
  broken object property level authorization · `API4:2023`
  unrestricted resource consumption · `API5:2023` broken function
  level authorization · `API6:2023` unrestricted access to sensitive
  business flows · `API7:2023` server side request forgery ·
  `API8:2023` security misconfiguration · `API9:2023` improper
  inventory management · `API10:2023` unsafe consumption of APIs.
- OWASP Top 10 for LLM Applications 2025 (conditional, LLM/agent
  surfaces only) — `LLM01:2025` prompt injection · `LLM02:2025`
  sensitive information disclosure · `LLM03:2025` supply chain ·
  `LLM04:2025` data and model poisoning · `LLM05:2025` improper
  output handling · `LLM06:2025` excessive agency · `LLM07:2025`
  system prompt leakage · `LLM08:2025` vector and embedding
  weaknesses · `LLM09:2025` misinformation · `LLM10:2025` unbounded
  consumption.

### SARIF: two layers

`scripts/findings-to-sarif.js` emits both layers because consumers
read different ones:

- **Spec layer:** `run.taxonomies[]` declares the CWE taxonomy (only
  the CWEs the run cites, with short names) and each rule carries
  `relationships[]` into it (`kinds: ["relevant"]`).
- **GitHub layer:** GitHub code scanning ignores taxonomies, so rules
  also carry `properties.tags` — `security`, `external/cwe/cwe-862`
  (renders the CWE chip), plus `owasp-top10/a01-2025`-style tags —
  `security-severity`, and `precision` mapped from Loupe confidence
  (`CONFIRMED`→high, `LIKELY`→medium, `POSSIBLE`→low).

GitHub reads security-severity, precision, and tags from the **rule**,
while Loupe severity/confidence/tags are per finding, so rules are
minted per category × severity × confidence × standards signature
with stable ruleIds (e.g. `loupe/authz-29ba2f/high-confirmed`, plus a
short signature hash when tagged). A rule never mixes findings whose
exported values would differ. `partialFingerprints` are unchanged:
tagging does not change a finding's fingerprint identity.

## Coverage ledger-lite

The findings document may carry a top-level `coverage` block (the
block uses snake_case field names):

```json
"coverage": {
  "not_inspected": [
    { "scope": "worker/", "reason": "scanner absent; generated code not read" }
  ],
  "units": [
    {
      "id": "get-invoices-id/tenant/a01-2025",
      "surface": "GET /invoices/:id",
      "trust_boundary": "tenant",
      "attack_class": "A01:2025",
      "status": "covered",
      "reviewed_paths": ["src/invoices.js"],
      "checks": [
        { "invariant": "invoice reads are owner-only",
          "method": "source trace route to query",
          "result": "finding_raised" }
      ]
    },
    {
      "id": "post-transfer/owner/api6-2023",
      "surface": "POST /transfer",
      "trust_boundary": "owner",
      "attack_class": "API6:2023",
      "status": "deferred",
      "reason": "business-flow abuse pass scheduled next run"
    }
  ]
}
```

A **unit** is entry surface × trust boundary × attack class. The
attack-class axis reuses the edition-pinned OWASP ids above, so
tagging pays twice. Surfaces come from the entry-point inventory
([audit-context-entry-points.md](./audit-context-entry-points.md));
boundaries are the ones the security model names (tenant, owner,
admin, internal, …). Unit ids are stable slugs derived from the
triple (`unitId()` in `scripts/coverage.js`) — the same unit keeps its
id across runs; never renumber, and a duplicate id or duplicate triple
is rejected (the triple key is a JSON tuple, so a `|` in a surface
cannot collide with another triple; Unicode/CJK surfaces keep a
slug-shaped id with a stable hash suffix instead of colliding).
Placeholder identity is invalid: `surface`/`trust_boundary` of
`TODO`/`tbd` and `reviewed_paths` like `TODO`/`tbd.js` name no
real unit or reviewed file. A path with a directory and an
extension is a real filename however placeholder-shaped its
stem (`src/todo.js`, `src/Placeholder.tsx`,
`example/demo/pending.js`), as are bare `Placeholder.tsx` /
`unknown.js` and compounds like `todo-list` / `coming-soon`;
only a bare exact marker stem or a bare undecided word with
no extension is a placeholder path. Prose fields (surface, trust_boundary, invariant,
method, scope, reason, check prose) may use "todo"/
"placeholder"/"fixme" as a domain noun, singular included
("todo items are owner-scoped", `POST /api/todo-items`,
"todo deletion requires owner", "placeholder profile
image is public", "placeholder text is escaped before
rendering", "fixme comments are not shipped", "fixme
reports are triaged weekly", and in check prose "todo
deletion requires owner approval" -- a named subject
requiring an actor's approval is a control claim, while
a bare "requires owner approval" defers); marker
spellings (`TODO: check ...`, hyphenated `place-holder`,
`to-do: check`, `fix-me`), bare meta phrases
("placeholder text", "fixme comments"), and
marker-beside-noun forms stay placeholders. Status words
are domain nouns the same way in surface/scope/invariant
fields only ("pending orders are owner-scoped", "pending
payments are not marked paid", "unknown devices require
step-up authentication", "unverified users cannot post",
money nouns included ("pending balance cannot be spent",
"pending withdrawal requires owner approval", pending
deposits/payouts/funds/settlements),
`GET /api/pending-orders`, `GET /api/unknown-devices`,
`GET /api/unverified-users`, `GET /api/in-progress-orders`,
`GET /api/wip-items`, `GET /api/coming-soon`,
`GET /api/pending-balances`, `GET /api/pending-withdrawals`
validate
like todo-items/draft-posts); a bare pending/unknown, a
bare noun phrase ("pending orders", "pending balance"),
and the meta heads
("pending review" -- singular review/approval/
confirmation/decision/evidence/check/verification/
signoff/status never rescue) stay placeholders, and a
reason field never rescues them: a deferral reason
("pending review", "pending orders are owner-scoped" as
a reason) explains no decision. Bare/filler
invariants name no check either: a reference with no
claim ("see ticket", "as discussed", "see previous",
"identical", "example invariant", "sample invariant"),
a generic
assurance with no specific subject ("standard checks
apply", "usual invariant holds", "meets requirements",
"nothing suspicious", "no vulns", "issue-free",
"risk-free", "bulletproof", "rock solid", "good to go",
"lgtm"), a generic subject with only a handled/works/
exist predicate ("security is handled", "auth is
handled", "access control works", "permissions work",
"validation works", "defenses in place", "safeguards
exist"), a generic check outcome ("audit passed",
"scan clean", "tests pass"), or a bare attestation
standing alone ("verified", "looks fine", "works as
intended", "passed"/"reviewed"/"checked"/"tested",
"we checked"/"we reviewed"/"we verified", "signed off",
"double-checked", "manually verified", "carefully
checked", "properly secured", "adequately handled",
"appropriately handled",
"everything is fine", "nothing to report", "clean"/
"secure"/"safe", "properly handled", "in place",
"controls in place", "security controls apply", "best
practices followed", "industry standard", "common
sense", "obvious", "trust me", "ditto", "same as
before", "unchanged", "existing invariant", and kin)
is placeholder evidence; a specific claim naming a
subject ("verified email is required before posting",
"clean shutdown drains in-flight requests", "secure
cookie flag is set", "security headers are set on every
response", "auth tokens expire after one hour", "access
control denies cross-tenant reads", "permissions are
owner-scoped", "validation rejects oversized payloads",
"password policy meets requirements for length and
rotation", "existing invariant: tenant
isolation holds") still validates.
Secret-shaped values in any ledger text — including
`PHPSESSID=`/`passphrase=` assignments and a `Basic <value>`
credential (prose like "Basic authentication flow" stays
valid) — are invalid with the value redacted.

Statuses: `planned`, `in_progress`, `blocked`, `covered`,
`candidate`, `deferred`, `out_of_scope`, `not_applicable`.

- **`covered` is an evidence claim.** It requires non-empty
  `reviewed_paths` (canonical repository-relative paths, never
  private/secret paths — `.loupe/`, `.git/`, `.aws/`, `.ssh/`,
  `.docker/` (e.g. `.docker/config.json`), `.azure/` (e.g.
  `.azure/accessTokens.json`), `.env`, credentials/secrets,
  access-token files, or key files cannot mint coverage) and at
  least
  one check naming `invariant`, `method`, and `result`
  (`no_issue_found` | `finding_raised` | `inconclusive`). An
  inconclusive check cannot support `covered`, and a
  placeholder invariant/method (`TODO`, `tbd`, `tbd123`, `later`,
  `wip - later`, `unknown - check`, `pending review`,
  `under review`, `awaiting review`/`awaiting signoff`,
  `unknown`, `not checked`, `will check`, `unreviewed`,
  `unchecked`, `not reviewed`, `no check`, `skip`/`skipped`,
  `deferred`, `wip`, `assumed`, `none`, `xxx`, `xxxx`, `n/a`,
  `review pending`, `still undecided`, `not verified`,
  `needs review`, `waiting for review`, `in review`,
  `being reviewed`, `on hold`, `no evidence`,
  `example text`) is invalid
  evidence, not a check. The validator enforces
  all of this — "looked at it, seemed fine" is not coverage.
  `coverage.js validate|summary --root <repo>` verifies every
  covered unit's `reviewed_paths` exist as regular files in
  that tree (exit 64 otherwise): covered over a nonexistent
  path is fabricated coverage. A ledger with covered units
  invoked without `--root` is refused (64) — no covered
  verdict is issued on unverified `reviewed_paths`. Every
  sibling surface follows the same rule: baseline create/check
  verify against their `--root` (ghost paths refuse create at
  64, gap check at 10), and `validate-findings.js`,
  `findings-to-sarif.js`, and the scanner-leads `gate` accept
  `--root <repo>` to verify — without it a covered ledger is
  partial/unverified (exit 10, percentage `null`), never
  complete, clean, or 100%. A check result
  of `finding_raised` in a document with no **non-refuted**
  security findings is invalid (and partial in summaries) —
  a refuted finding does not satisfy a raised check; the
  raised finding is missing or the result is wrong. Duplicate-triple
  detection normalizes case and whitespace.
- **Decisions carry reasons.** `blocked`, `deferred`, `out_of_scope`,
  and `not_applicable` require a real `reason`; a placeholder
  (`tbd`, `TODO`, `unknown`, `n/a - TBD`, `will decide`,
  `not yet`, `none`, `xxx`) is invalid and reads as partial in
  summaries, never as a decision. Terse `n/a` and `later` stay
  valid only as decided-away reasons, never as check evidence.
  An empty or otherwise invalid ledger summarizes as
  partial/invalid (`invalid_coverage_ledger`), never complete:
  the summary mirrors validation.
- **`not_inspected` is for coverage that did not happen** outside the
  unit grid: a missing/failed scanner, an unreadable surface, evidence
  that could not be obtained. A missing scanner is not a clean result.
  Its `reason` is placeholder-checked like every other evidence
  field (`awaiting review` / `review pending` / `tbd` explains
  nothing), and its `scope` is placeholder- and secret-checked
  too: a placeholder scope names no surface, and a
  secret/private path scope (`.env`, `src/credentials.json`,
  `gh/hosts.yaml`, `docker/config.json`) is invalid and must
  not ride into exports (ordinary surfaces like `GET /y` or
  `token refresh flow` stay valid). It complements the older top-level `gaps` list;
  both mean partial.
- **Partial is a header, not a footnote.** Any `planned` /
  `in_progress` / `candidate` / `blocked` / `deferred` unit, any
  `not_inspected` entry, any recorded gap, or any finding with an
  `unclear` verdict makes the run partial:
  the report header says **partial** and lists what is missing. A
  partial run never says "no issues found".
- **A coverage percentage is never shown alone** — only next to the
  deferred/blocked/not-inspected list it excludes. 100% of a trivial
  ledger is still trivial. `scripts/coverage.js summary --root <repo>` always emits
  the percentage in the same object as those lists (and `null`, not a
  fake 100, when no unit is applicable), plus the honest
  denominator: `denominator`/`applicableUnits`, `decidedAway`
  (not_applicable + out_of_scope), and `coveredOfTotalPercent`.
  A ledger that decided most units away and covered a sliver
  is partial (`mostly_decided_away`), not 100% complete.

### Coverage critic

Before finalizing an audit, a fresh-eyes **coverage critic** (not the
agent that built the ledger) attacks the ledger itself: which entry
surfaces from the inventory have no unit, which sibling paths
(alternate routes, jobs, admin variants) are missing, which
attack classes were never paired with a boundary they apply to, and
which `covered` units rest on thin checks. Missing units are added as
`planned`/`deferred` with reasons — surfacing them makes the run
honestly partial instead of silently incomplete. If no independent
critic can be spawned, say the critic step was not independent.

### Checking coverage

```bash
node <loupe>/scripts/coverage.js validate .loupe/findings.json --root .
node <loupe>/scripts/coverage.js summary  .loupe/findings.json --root .
node <loupe>/scripts/coverage.js validate .loupe/findings.json --gate --root .
```

Exit codes follow the shared checker contract: 0 complete, 1 partial
under `--gate` (CI gate), 10 partial/incomplete, 64 invalid.
A ledger whose units are all decisions (`not_applicable` /
`out_of_scope`) with **zero covered units** is partial
(`no_covered_units`): deciding not to look everywhere is not
coverage. `--allow-no-covered` is the recorded exception for a
surface that genuinely has nothing to cover; it makes that one
reason not partial, and nothing else. Unknown fields in the
coverage ledger (units, checks, `not_inspected` entries) are
rejected, not ignored — a typo'd field must not silently drop a
unit's evidence. A
document with **no coverage ledger at all** exits 10 here — absence of
a ledger is not proof of coverage — while remaining a valid findings
document for older tooling. `validate-findings.js`,
`findings-to-sarif.js`, and `baseline.js` also exit 10 when a document
records partial coverage; SARIF carries the summary in
`run.properties.loupeCoverage`.

## Baseline interplay

Tagging and coverage must not silently un-know baselined findings:

- **Adding tags** to a finding baselined before tagging existed is
  annotation, not escalation: it stays known. (Otherwise adopting
  tagging would flood the next review with every known finding.)
- **Changing the classification signature** of an already-tagged
  finding — primary CWE or any OWASP id added, changed, or dropped —
  reclassifies what the defect is, so the finding becomes new again,
  the same precedent as an invariants-citation change. Secondary-CWE
  changes are annotation and do not un-know.
- **Coverage state is run scope, not finding identity:** ledger
  changes never un-know a finding. But a partial-coverage document
  cannot create a baseline (exit 10) unless `--allow-incomplete` is
  passed, for the same reason gaps could not: baselining an incomplete
  audit would mark uninspected surfaces as known.
