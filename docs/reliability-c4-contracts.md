# Reliability pack, C4/quality scenarios, contract diff

Three design-review mechanisms that share one idea: architecture
claims should be written down in a checkable shape, scoped to the
flows that can actually hurt, and judged qualitatively — no RPN
multiplication, no pillar/maturity scores, no full arc42 document,
no full ATAM evaluation, no saga (or any pattern) prescribed by
default. Catastrophic failure modes are non-compensable: strength
elsewhere does not average them down. Wording is Loupe's own;
attribution and license fencing are in NOTICE.

## Reliability pack: `.loupe/reliability.md`

Worked when reliability is in scope (deep analysis, a critical
flow, a migration, a launch/readiness question); the method lives
in `skills/loupe-system-design/references/scale-reliability.md`.

- **Header gate first**: Profile, Critical flows, State owner,
  Invariants, and justified N/As — before any table, so the pack
  is scoped to what can hurt. A section that cannot apply carries
  one `N/A: <why this cannot apply here>` line; a bare skip is a
  silent gap.
- **FMEA-lite** per critical flow/dependency: one row per failure
  mode (`Failure mode / Cause / Effect / Prevention / Detection /
  Recovery / Blast radius`), walking at least dependency
  down/slow/wrong, quota exhausted, duplicate/replay, partial
  write, stale cache, bad deploy, and restore failure. Detection
  is a signal someone actually sees; recovery names its owner. A
  catastrophic row needs prevention, detection, and a rehearsed
  recovery, or it is a design finding regardless of felt
  likelihood. Likelihood is argued in words, never scored.
- **Capacity, quota and cost cliffs**: hard quotas tabled with
  limit, current/estimate, time-to-exhaust, and the
  decision/trigger each estimate ends in — hosted-platform caps,
  cache/command budgets, database storage/connections, CI
  minutes, egress, bundle budgets, third-party quotas. What
  happens *at* the cliff (hard stop, throttle, data loss,
  surprise bill) is part of the row.
- **Data-flow and consistency review**: authoritative vs derived
  stores, transaction boundary, dual writes (a finding without
  transaction/outbox/reconciliation), ordering, idempotency,
  reconciliation, deletion propagation, crash-between-steps.
- **Migration and rollout gate**: expand → dual-write/backfill
  (resumable, checkpointed, throttled) → verify → switch (flag
  with owner, kill switch, expiry) → contract, with rollback vs
  roll-forward decided per step before shipping. No verify step,
  an unresumable backfill, or contract in the switch release is a
  `migration-safety` finding.
- **Operability PRR-lite**: 1–2 SLIs per critical flow, symptom
  alerts, a runbook per alert, a timed/dated restore drill, quota
  alerts, a named owner. Missing restore evidence on a flow that
  owns authoritative state is a recoverability-gate finding.

## C4 L1/L2 notes and the arc42 drawer

- `.loupe/c4-context.md` (level 1: system, users, external
  systems) and `.loupe/c4-container.md` (level 2: deployable
  units, technology where evidenced, communication) in Mermaid
  source, each with `## Elements`, `## Relationships`, and
  `## Modelling uncertainty`. Levels 3/4 only when a question
  needs them.
- **Modelling-uncertainty gate**: every element/relationship is
  evidence-cited (`evidence: <path:line or document>`) or marked
  `uncertain: <why>`. Evidence must cite something checkable — a
  path/line-ish reference, a URL, a named record (`ADR-n`,
  `INV-n`), or a named source (interview, contract, dashboard,
  logs); any non-TBD prose (`evidence: trust me`) is shape-only
  honesty and is invalid. Material uncertainty stops the run with a
  question to the human; unsupported architecture is never drawn
  as fact.
- **Incremental diff is a design finding**: a change that adds,
  removes, or rewires an element/relationship updates the note in
  the same change, and the delta is reviewed (new external
  dependency, new synchronous hop on a critical flow, second
  state owner, boundary crossing). Code diverging from the note
  without an update is drift; report which side is wrong.
- `.loupe/architecture-notes.md` may use arc42's twelve headings
  as a drawer. Sections that do not earn their keep are marked
  `Omitted: <why>`; decisions stay as ADRs in `.loupe/decisions/`
  and C4 notes stay the context/building-block/deployment
  evidence — the drawer links, it does not duplicate. No full
  arc42 document, no full ATAM.

## Quality scenarios: `.loupe/quality-scenarios.md`

3–5 measurable scenarios in ATAM-lite form — Source, Stimulus,
Artifact, Environment, Response, Response measure (the measure
carries a number plus a unit or comparator — `99% within 2 s`,
`< 200 ms`, `at most 5 errors`; "fast enough" and a bare digit
like "level 3" are invalid). Chosen from
critical flows and the non-compensable gates first. Design
findings name the threatened scenario (`QS-n`) in their
consequence when one exists; a finding threatening no scenario
and breaking no invariant is probably a preference. FMEA recovery
claims no scenario measures are hypotheses.

## Validator: `scripts/design-notes.js`

```bash
node <loupe>/scripts/design-notes.js validate --root . [--json]
  [--require context,container,scenarios,reliability]
  [--allow-partial]
node <loupe>/scripts/design-notes.js --self-test
```

Zero-dependency shape/honesty check over the four required notes
(the arc42 drawer is validated when present): C4 headings,
Mermaid fence, evidence-or-uncertain on every element and
relationship, scenario count/fields/measurable measure,
reliability header gate and labelled sections, justified N/As,
arc42 headings with omitted sections marked. Numeric RPN and
pillar/maturity scoring are rejected. Symlinked notes are
refused, reads are bounded. An explicitly empty `--require`
(`--require=,`) is invalid usage (64): it gates on nothing and
must not validate clean. Exit 0 valid · 10 incomplete
(required note missing, zero notes inspected; `--allow-partial`
reports a missing-required-note gap without failing **only when
at least one note was inspected** — with zero notes inspected
it still exits 10, because a partial pass over nothing
inspected nothing) · 64 invalid shape/usage. The
validator checks shape, not truth: a cited path still has to
support the claim, which is the design verifier's job.

## Contract snapshot diff: `scripts/contract-diff.js`

```bash
node <loupe>/scripts/contract-diff.js --old before.json \
  --new after.json [--json] [--report-only] [--allow-empty]
node <loupe>/scripts/contract-diff.js --self-test
```

Zero-dependency diff of MCP tool manifests (`{tools:[...]}`,
optionally under `result`, or a bare tool array) and JSON Schema
snapshots (`{schemas|definitions|$defs:{...}}`,
`{components:{schemas:{...}}}`, one bare schema, or a hybrid root
schema beside one of those containers — the normal 2020-12 shape
`{$schema,$id,type:object,properties:{id:{$ref:"#/$defs/Id"}},
required:["id"],$defs:{Id:{...}}}`, its draft-07 `definitions`
twin, and the `components.schemas` twin — all judged
input-shaped). A hybrid document diffs as the bare root schema
plus the container's named schemas: adding an optional root
property or a root description is compatible, adding an unused
named schema is compatible, and removing a required root
property or narrowing the root type still breaks. Annotation
keywords (`title`/`description`/`examples`/`$comment`) beside a
container are root annotations; a container alone is a schema
map, not a root schema, and a named schema literally called
`(root)` beside a root schema is invalid (64, duplicate name).
Changes are classified from existing clients' perspective:

| Breaking (needs a decision) | Compatible |
|---|---|
| tool/schema/field removed or renamed (identical-schema rename detected) | tool/schema added |
| newly required input (added or optional → required) | optional input added, input requirement relaxed |
| narrowed input enum/type/constraints (`additionalProperties` closed, format/pattern/bounds tightened) | widened input enum/type, loosened input constraints |
| widened output enum/type, output field removed or guarantee weakened (including required-but-undeclared → declared-optional, which drops the always-present guarantee), output schema removed | output field added, output guarantee strengthened |
| narrowing via declaration: declaring a property whose schema breaks clients the explicit `additionalProperties`/`patternProperties` governing schema allowed (or widening output against it) | declaring compatibly with the governing schema; removing a declaration still governed compatibly by `additionalProperties`/`patternProperties` (not false-breaking — removal into a disjoint or closed (`additionalProperties: false`) governing schema still breaks) |
| changed/added/removed default | description wording (verify semantics) |
| changed error contract, changed auth scope, any annotation-hint flip (readOnly/destructive/idempotent/openWorld), `$id`/`$schema` identity change | schema `deprecated` marking, description added/removed/changed |
| `$ref`/composition/`propertyNames` change (compatibility unprovable from the snapshot) | |
| unknown tool field or custom annotation hint added/removed/changed (`security`, `permissions`, `execution`, `version`, `deprecated`, `_meta`, `rateLimit`, ...), unknown schema keyword change | tool title wording |
| narrowing keyword added on input (`unevaluatedProperties: false`, `dependentRequired`, `patternProperties`, `contains`/`prefixItems`, `if`/`then`, ...) — including as the only key of a bare schema snapshot | the same keyword removed/loosened on input, or added on output (narrowed output) |

Deprecation has two different homes and they are not the same
change: the JSON Schema `deprecated` annotation has defined
semantics (the field still works), so marking it is compatible;
a tool-level `deprecated` field is not part of the MCP tool
shape, clients may read it as disabled/removed, and it stays in
the unknown-tool-field row above — breaking until classified.
Semantic no-ops are not changes: for `additionalProperties`,
`items`, and `propertyNames`, absent, `true`, and `{}` all mean
"anything allowed", so absent → `true` diffs clean in either
direction and `{type: string}` → `true` is an ordinary widening
(compatible on input, breaking on output), while `false` stays
distinct. `integer` beside `number` is redundant
(`["number", "integer"]` accepts exactly what `["number"]`
accepts), so dropping or adding it is not a type change;
`number` → `integer` alone still narrows. Malformed shapes (`type: 123`, `enum: "a"`, a non-schema property
value, `{tools: "broken"}`, malformed `errors`/`scopes`/`auth`)
and duplicate JSON keys are invalid (64), never compatible
widenings or last-wins; a document carrying both `tools` and
`result.tools` is invalid (64), since one surface would be
silently dropped; unknown top-level surfaces beside the
measured one (`prompts`, `resources`, `result.prompts`,
`components.responses`, `__proto__`, ...) are breaking until
classified when they appear, disappear, empty, or change —
surface keys are segment-encoded, so a literal `"result.prompts"`
top-level key never collides with nested `result.prompts` (the
report quotes the literal dotted key), and a `__proto__` surface
is stored in a null-prototype map, never swallowed — the JSON-RPC envelope
(`jsonrpc`, `id`) and MCP list pagination (`result.nextCursor`)
are not contract surfaces, so a captured `tools/list` response
diffs as just its tools; every declared alias surface is diffed
(`inputSchema` and `parameters` together, `errors` and
`x-errors` together, `scopes`/`requiredScopes`/`x-auth-scopes`/
`auth` together — a priority pick must not hide a change in the
other alias, while a lone alias rename with the same value is
one surface); boolean `propertyNames` changes count. One aspect gets one
classification: `minimum: 0` → `exclusiveMinimum: 0` is a single
narrowing (the effective bound is compared, not each key), and a
`const`/enum/type swap is a single breaking change, never
breaking-plus-compatible at the same path. Snapshot values that
may be secrets — default, enum/const, pattern/format, `$ref`,
`$id`/`$schema`, auth scopes, error codes — are reported by
count, never echoed.
Direction matters: the same enum edit is compatible on input and
breaking on output. A breaking change is not automatically wrong;
it needs a recorded **versioning, deprecation-window, or shim
decision** (ADR) before shipping, or a compatible redesign. Each
breaking change is also emitted in the JSON report as a
`kind:"design"` finding (axis `contract-compatibility`, severity
`major`, verdict `confirmed`) so it flows through the design
verifier and baseline; accepting it without a decision record is
suppression, exactly like any accepted trade-off.

Exit 0 no breaking change (or `--report-only`) · 1 breaking · 10
incomplete (zero items inspected, or one side empty without
`--allow-empty` — a broken capture diffs as all-added/all-removed)
· 64 invalid usage/input. Symlinked or oversized snapshots are
refused.

This is deliberately not an OpenAPI differ. For OpenAPI
documents, run **oasdiff** (or an equivalent) externally in the
target repo's CI; Loupe recommends it and never vendors, bundles,
or requires it. A full OpenAPI/Swagger document fed here anyway
diffs only its `components.schemas`/`definitions`: the `info`
block is metadata and is ignored (an `info.version` bump alone
is not a contract change — `info` beside a `components.schemas`
container without the `openapi`/`swagger` marker is ignored the
same way, while `info` beside any other shape stays an
unclassified surface). Additive `tags`/`externalDocs`
documentation metadata in that same context is compatible:
adding the well-formed block, or adding tag entries to an
existing list, does not change the client contract, and the
report names the move accurately — `metadata-added` for a new
block/entry, `metadata-reordered` for a pure tag reorder, and
`metadata-extended` when an existing tag or `externalDocs`
block only gains documentation fields such as a description.
Removing or changing existing `tags`/`externalDocs`, adding a
malformed block, and `tags`/`externalDocs` beside any other
shape stay breaking until classified, as do `paths`,
`servers`, `security`, the `openapi`/`swagger` version key,
`x-tagGroups`, `jsonSchemaDialects`, and every other
top-level surface, exactly like the unknown surfaces above
(classifying `x-tagGroups`/`jsonSchemaDialects` as additive
metadata is a named backlog item, not current behaviour).
An OpenAPI-shaped document with no diffable schemas at all —
inline-only `info`/`paths`, `components` without `schemas`,
or an empty `components.schemas` — is recognized but inspects
zero items, so it exits 10 incomplete consistently, never 64
unrecognized for one spelling and never a clean pass. An
unused local `$defs`/`definitions` entry added inside a
schema (for example nested in a tool `inputSchema`/
`outputSchema`, referenced by nothing in that schema) is
compatible (`unused-defs-added`); a used, changed, or removed
definition is still judged.
