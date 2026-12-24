# Audit context dossier and entry-point inventory

Two steps run **before** hunting on unfamiliar code. Hunting first and
understanding later is how audits produce confident findings about code
that was never reachable, and miss the surface that actually matters.

1. **Entry-point inventory** — what can outside input reach?
2. **Audit-context dossier** — what does this system assume, guarantee,
   and leave unchecked, per entry point?

Both feed the domain walk in `loupe-audit`; the dossier's open
questions become the ranked hunting leads. Findings cite the entry
point they are reached through (`entryPoint` in findings.json) and the
`INV-n` invariant they break, when one exists (see
[security-model.md](./security-model.md)).

Design adapted in Loupe's own words from Trail of Bits' skills
(CC-BY-SA-4.0; ideas only, no text copied). See NOTICE.

## 1. Entry-point inventory (audit step 1)

```bash
node <loupe>/scripts/entry-points.js --root . --out .loupe/entry-points.json
```

A zero-dependency heuristic scan of source text for the places outside
input can change state or read sensitive data:

| Kind | Detected |
|------|----------|
| `http-route` | Mutating routes (`POST`/`PUT`/`PATCH`/`DELETE`/`ALL`) in Express/Fastify-style calls, `router.route()` chains, Nest `@Post()`-style decorators, Next.js `route.ts` handlers |
| `webhook` | Routes whose path or handler says webhook |
| `mcp-tool` | `server.tool()` / `registerTool()` / `addTool()` registrations and MCP manifest objects, when the name or annotations say write, or the read is sensitive |
| `job` | `cron.schedule`, `scheduleJob`, `CronJob`, `@Cron`, queue `process`/`Worker`, `agenda.define`, `setInterval` in job/worker files |

Plain non-sensitive reads are out of scope. **Sensitive reads** are in
scope: `GET` routes and MCP read tools whose path/name/handler matches
balance, export, admin, invoice, ledger, account, download, statement,
transaction, profile, settings, token, secret, billing, payment,
wallet, credential, or report keywords. A gate name assigned
`false` (`isAdmin: false`, `requireAdmin: false`,
`internalOnly: false`) is not a gate, and a write-named MCP tool
(`purge_records`) cannot hide behind its own
`readOnlyHint: true` annotation.

Each entry point is classified by the auth signal visible at the
registration site (including a file-level gate registered before it,
and owner/admin checks in the inline handler):

| Classification | Meaning |
|----------------|---------|
| `unauthenticated` | Explicitly marked public, or a conventionally public path (login, health, …) with no gate visible |
| `authenticated` | Auth/scope gate on the path; ownership not visible here |
| `owner-scoped` | Owner check on the path |
| `admin` | Admin gate on the path |
| `internal` | Internal/service gate, signature-verified webhook, or a scheduled job |
| `review-required` | **Ambiguous.** No signal, or conflicting signals. Classify by tracing; never assume safe |

Ambiguous auth is `review-required`, never assumed safe — and never
assumed unsafe either: global middleware in another file, a gateway,
or platform auth is invisible to a source-text scan. The inventory's
job is to make the auditor trace those entry points first, not to
verdict them.

Exit codes follow the shared checker contract: `0` complete with
nothing review-required · `1` complete but review-required entries
need classification · `10` incomplete (zero files or zero entry points
inspected, unreadable/oversized files, symlinked directories — each
named in `gaps`) · `64` invalid usage. A checker that inspected zero
items fails incomplete, never passes.

### Honest limits

The JSON carries a `limits` array; in short: this is a heuristic over
source text, not a parser. Dynamic or generated registration can be
missed (including dynamic Fastify `route({ method, url })`
objects — literal method/url objects are detected — routes
registered through project-specific wrappers, and MCP write tools
whose names carry no write verb or annotation); Nest
`@Controller()` literal prefixes are resolved from the last
prefix seen in the file (dynamic prefixes and controller-level
guards in another file are not); multiline registrations
(`router.route('/x')` chained on the next line, a receiver split
across lines) and bare `scheduleJob(...)` are detected; auth
enforced in another file
is invisible; test files, fixtures, vendored/build output, symlinked
directories, and secret-named files are not inspected; sensitive
reads match a keyword list. Treat the inventory as the starting map
for tracing, and record anything it could not see as a coverage
gap — missing is not clean.

## 2. Audit-context dossier (hard gate before hunting)

On unfamiliar code, the context phase is a **gate**: no findings are
filed until the dossier exists. The dossier itself contains **no
findings** — it is the map the hunt is planned from. (A defect spotted
while mapping is noted as an open question, then proven or refuted
during the hunt like everything else.)

Write it to `.loupe/audit-context.md` in the audited repo (private,
like the baseline; gitignored). Format:

```markdown
# Audit context — <repo> @ <commit or date>

## Scope and evidence
- Scope: <paths/components in, and explicitly out>
- Inspected: <entry-points.json summary, SECURITY_MODEL.md files resolved>
- Not inspected: <gaps, with reasons — never silently empty>

## System in one paragraph
<What it does, who the actors are, where money/auth/tenant data lives.
Claims from README/docs are claims to verify, not facts.>

## Entry points
<From the inventory: each state-changing entry point and sensitive
read, its classification, and how review-required ones were resolved
by tracing. Cite INV-n invariants each entry point must uphold.>

## Assumptions and guarantees
Scoped to entry points, money, and auth paths — not a per-function
fan-out over the whole codebase. For each in-scope entry point:
- Assumes: <what it trusts about input, caller, ordering, units>
- Guarantees: <what it promises callers/downstream, and where enforced>
- UNCHECKED-ASSUMPTION: <assumption nobody verified> (file:line)

## Trust boundaries
<Where untrusted data becomes trusted, which control does it, and the
escape hatches that bypass that control.>

## Open questions (ranked hunting leads)
1. <Question> — why it matters, which entry point/invariant it touches,
   what evidence would settle it.
2. ...

## Coverage plan
<Which domains walk which entry points; what is deferred and why.>
```

Rules that make the dossier work:

- **`UNCHECKED-ASSUMPTION:` is a grep-able token.** Every assumption
  the context phase could not verify is written with that exact token
  and a `file:line`, so `grep -rn 'UNCHECKED-ASSUMPTION:' .loupe/`
  lists the audit's known unknowns. An unchecked assumption is a
  hunting lead, not a finding and not a pass.
- **Scope assumptions to entry points, money, and auth.** A
  per-function fan-out over every helper costs more than it returns;
  depth belongs where state changes or sensitive data leaves.
- **Open questions are ranked leads**, each naming the entry point or
  invariant it touches and the evidence that would settle it. The
  domain walk starts from the top of this list.
- **Cite `INV-n` invariants** from `SECURITY_MODEL.md` per entry
  point. No model = a named coverage gap in the dossier, not invented
  invariants.
- **Subagent returns are schema-shaped.** When context gathering is
  delegated, each subagent returns fixed fields — entry points found,
  assumptions, guarantees, `UNCHECKED-ASSUMPTION:` lines with
  `file:line`, open questions — not a wall of prose the lead must
  re-mine. Anything outside the schema is dropped or re-asked.
- **The dossier is dated and scoped.** It describes one commit/scope;
  an incremental re-audit updates the sections its changed files
  touch and re-checks the unchecked assumptions on those paths.

## How the pieces connect

```text
entry-points.js ──► .loupe/entry-points.json ──► dossier Entry points
SECURITY_MODEL.md ──► INV-n invariants ────────► dossier + findings
dossier open questions ──► ranked leads ───────► domain walk
finding ──► entryPoint label + invariants ─────► findings.json / SARIF / baseline
```

A finding that cannot name the entry point an attacker reaches it
through has not finished its source→sink trace.
