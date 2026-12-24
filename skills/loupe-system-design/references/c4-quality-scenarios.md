# C4 notes, arc42 drawer, quality scenarios, contract diff

Load this reference when mapping architecture for the record
(`/loupe-architecture`, standard/deep design work), when quality
attributes need measurable form, or when a change touches an API,
MCP tool, or schema contract. Notes live under `.loupe/` in the
inspected repo and are shape-checked by
`node <loupe>/scripts/design-notes.js validate --root .`
(exit 0 valid · 10 required note missing/zero inspected · 64
invalid; `--require context,container,scenarios,reliability`
scopes the gate, `--allow-partial` reports gaps without failing).
The validator checks honesty markers, not truth — evidence still
has to be real.

## Modelling-uncertainty gate

Do not infer architecture the evidence does not support. Every
element and relationship in a C4 note is either **evidence-cited**
(`evidence: <path:line or document>`) or marked
**`uncertain: <why>`**. If an uncertainty is material — it changes
a finding, a boundary, or a recommendation — stop and ask the
human instead of drawing it as fact; if it is not material, mark
it uncertain and continue. A diagram that looks complete but is
partly invented is worse than a smaller honest one: later reviews
trust it. Uninspected areas are named in a
`## Modelling uncertainty` section, never silently omitted.

## C4 level 1/2 notes

Two notes, Mermaid source, updated incrementally:

- `.loupe/c4-context.md` — `# C4 Context`: the system, its users
  (people/roles), and external systems it talks to. No internals.
- `.loupe/c4-container.md` — `# C4 Container`: deployable/runnable
  units inside the system (web app, API, worker, database, queue)
  with technology where evidenced, and how they communicate.

Each note carries a Mermaid fence (`flowchart`/`graph` or
`C4Context`/`C4Container`), `## Elements`,
`## Relationships` (both ends named with `->`, protocol/sync
semantics where evidenced), and `## Modelling uncertainty`.
Element bullets name kind and responsibility:
`- Orders API (container: Node service) — evidence: src/server.js:1`.
Levels 3/4 (components/code) are drawn only when a question needs
them; do not generate every C4 level by default.

**Incremental diff is a design finding.** When a change adds,
removes, or rewires an element/relationship, the note update is
part of the change, and the delta itself gets reviewed: a new
external dependency, a new synchronous hop on a critical flow, a
container gaining a second state owner, or a relationship that
crosses a declared boundary is a `kind:"design"` finding (or a
named handoff), not just a diagram edit. Conversely, code that
diverges from the committed note without updating it is drift:
report which side is wrong instead of quietly redrawing.

## arc42 drawer (optional, headings only)

`.loupe/architecture-notes.md` may use arc42's twelve headings as
a drawer for architecture notes — a filing system, not a
deliverable: 1. Introduction and goals · 2. Constraints ·
3. Context and scope · 4. Solution strategy · 5. Building block
view · 6. Runtime view · 7. Deployment view · 8. Cross-cutting
concepts · 9. Architecture decisions · 10. Quality requirements ·
11. Risks and technical debt · 12. Glossary. Write the sections
that earn their keep; mark the rest `Omitted: <why>` under their
heading so an empty drawer is a decision, not an oversight. The
validator enforces this when the file exists. Do not write a full
arc42 document, and do not run a full ATAM evaluation: Loupe
adopts the headings and the scenario discipline below, not the
ceremony. Decisions themselves live as ADRs in
`.loupe/decisions/`; section 9 links them, it does not duplicate
them. C4 notes cover sections 3/5/7 evidence; link, don't copy.

## Quality scenarios

`.loupe/quality-scenarios.md` holds **3–5** scenarios — fewer is a
slogan, more is a wish list. Each is measurable, in ATAM-lite form:

```text
## QS-1 Checkout survives payment-vendor outage
- Source: payment vendor
- Stimulus: vendor API unavailable for 30 min at peak
- Artifact: checkout flow
- Environment: production, peak traffic
- Response: orders queue with a clear user message; no order lost
- Response measure: ≥99% of checkouts complete or queue within 2 s;
  zero orders lost; queue drains within 15 min of vendor recovery
```

Source, stimulus, artifact, environment, response, and a response
measure carrying a number/bound are all required (validator-
enforced). Pick scenarios from the critical flows and the
non-compensable gates first (correctness, tenant authorization,
sensitive-data/deletion, migration, recoverability), then the
quality attribute the current work puts at risk. A scenario nobody
would act on failing is deleted, not kept for coverage.
**Design findings name the threatened scenario** (`QS-n`) in their
consequence when one exists; a finding that threatens no scenario
and breaks no invariant is probably a preference. Scenarios are
also the acceptance shape for reliability-pack rows: an FMEA
recovery claim that no scenario measures is a hypothesis.

## Contract snapshot diff

When a change touches an MCP tool manifest or a JSON Schema
contract, snapshot before/after and diff deterministically:

```bash
node <loupe>/scripts/contract-diff.js --old .loupe/contracts/before.json \
  --new .loupe/contracts/after.json [--json] [--report-only]
```

Classification is from **existing clients'** perspective. Breaking:
removed/renamed tool, schema, or field; newly required input;
narrowed input enum/type/constraints; widened output enum/type
(exhaustive consumers break); changed default; changed error
contract; changed auth scope; read-only/destructive effect flip;
composition/`$ref` changes compatibility cannot be proven from.
Compatible: added tool/optional input/output field, widened input,
narrowed output guarantee strengthened, description wording.
Direction matters — the same enum edit is compatible on input and
breaking on output. Exit 0 no breaking · 1 breaking · 10
incomplete (zero inspected, or one side empty without
`--allow-empty`) · 64 invalid.

A breaking change is not automatically wrong; it needs a recorded
**versioning, deprecation-window, or shim decision** (ADR) before
shipping, or a compatible redesign. Each breaking change is
emitted as a `kind:"design"` finding (axis
`contract-compatibility`) in the JSON report, so it flows through
the design verifier/baseline like any other design finding.
Bare JSON Schema snapshots are judged input-shaped; say so when
the snapshot is actually a response contract and prefer wrapping
it as a tool output schema. For **OpenAPI** documents, recommend
running **oasdiff** (or an equivalent) externally in the target
repo's CI — Loupe never vendors or bundles it, and this differ
does not parse OpenAPI.
