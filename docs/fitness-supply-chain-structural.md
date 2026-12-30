# Fitness functions, supply-chain subset, structural diff, ASVS/CVSS

The final adoption slice: decisions get executable checks, the
dependency tree gets measured instead of narrated, structural
growth triggers incremental audit, and findings can carry ASVS
chapter tags and an evidence-justified CVSS vector without turning
either into a conformance claim. Everything is zero-dependency and
offline; Loupe never queries a registry or advisory service.

## Fitness functions + MADR confirmation (P3-1)

An accepted ADR states how the decision is confirmed; a fitness
registry is where that confirmation actually runs or is referenced,
so drift is caught by a run instead of rediscovered by a reviewer.
The registry is a committed policy file, `.loupe/fitness.md`:

```markdown
# Fitness functions

## FF-1 Zero runtime dependencies
- Protects: invariant: scripts use Node builtins only
- Check: command: node scripts/supply-chain.js --self-test
- Mode: blocking

## FF-2 One authoritative store
- Protects: ADR-0007
- Check: script: scripts/reconcile.js
- Mode: blocking

## FF-3 Auth invariants hold
- Protects: INV-3
- Check: reference: .github/workflows/ci.yml
- Mode: tracked
```

- `Protects:` names an `ADR-####`, an `INV-n` from
  `SECURITY_MODEL.md`, or a free-text `invariant: ...`.
- Field labels may be plain (`- Protects: ...`), bold
  (`- **Protects:** ...` / `- **Protects**: ...`), or checkbox
  bullets (`- [ ] Protects: ...`); all three spellings parse
  as the same field.
- `Check:` is `command: ...`, `script: <path>`, or
  `reference: <path>`. Validation never executes anything; it
  proves the target exists (script/reference file, `node <path>`
  script, or a package-manager script defined in
  `package.json`: `npm run <name>` / `npm test`,
  `pnpm run <name>` / `pnpm <name>` / `pnpm test`,
  `yarn run <name>` / `yarn <name>` / `yarn test`, or
  `bun run <name>` — a bare manager verb such as
  `pnpm install` is not a script name, and `bun test` is
  bun's own test runner, not the `package.json` test script,
  so both stay unknown shapes).
  Only `command: node <script>` is an executable check form:
  package-manager, `script:`, and `reference:` checks are
  shape-validated only, in every mode. `command: node
  check.ts` is likewise not a validated form (only
  `.js`/`.mjs`/`.cjs` node scripts are): it gaps
  not-executed (exit 10) until compiled or wrapped in a
  `.js` check — a named backlog gap, never a clean pass.
- `Mode: blocking` gates; `Mode: tracked` reports drift as
  incomplete (exit 10) and never gates. Tracked is for checks a
  team is still earning trust in — it is not a silent skip, because
  tracked drift is never reported clean.
- `--run-fitness` **executes only `command: node <script>` checks
  from the repo under audit** — the registry names those scripts, so
  a hostile repo's registry is a code execution vector. It does not
  execute `npm`/`script:`/`reference:` checks: those stay
  shape-validated only and gap (exit 10) under `--run-fitness`
  rather than passing. It therefore requires the explicit
  acknowledgement `--i-trust-this-repo`, prints a loud warning
  naming that only `command: node <script>` checks execute, and
  runs with a scrubbed environment (no inherited tokens/secrets).
  Only use it on
  repos you trust; validation without it never executes anything.
  With it, only `command: node <repo-relative .js> [safe args]` checks
  execute (no shell, bounded time/output). Every other check is
  reported `not-executed`, never silently passed: arbitrary shell
  from a registry file is not something a validator runs. That
  includes package-manager script checks
  (`npm`/`pnpm`/`yarn`/`bun` forms above) and
  `script:`/`reference:` entries: under `--run-fitness` they are
  `not-executed` and the run exits **10** (incomplete) — write
  the check as `command: node <script>` to have it executed.
  Without `--run-fitness`, `script:`/`reference:`/package-manager entries
  stay `referenced` (target existence proven, nothing run) —
  except an accepted ADR protected **only** by tracked
  `reference:`/`script:` entries: a non-gating, non-executed
  reference does not confirm a decision, so that is a named gap /
  `not-executed` (exit 10), never referenced-clean. A blocking or
  command entry protecting the same ADR clears it; tracked or
  reference protection of a plain invariant stays referenced. An
  unknown command shape (`curl ... | sh`, `make ...`) cannot be
  shape/existence-validated, so it is a named gap (`not-executed`,
  exit 10) with or without `--run-fitness`, never referenced-clean;
  the gap wording is mode-accurate — plain validate says it does
  not execute checks and cannot shape-validate that command
  shape (it does not blame a `--run-fitness` flag that is not in
  use), while a `--run-fitness` gap says only
  `command: node <script>` checks execute there.
  Duplicate registry fields (a second `Mode:` downgrading blocking
  to tracked) and duplicate ADR numbers are invalid; fenced or
  HTML-commented bullets/statuses do not count, and a required
  note that exists only inside `<!-- ... -->` is missing, not
  valid (comments are stripped before sections/bullets parse).
  `check-deps.js`
  scans `scripts/**` and `hooks/**` code files
  (`.js/.mjs/.cjs/.ts/.mts/.cts/.jsx/.tsx`, case-insensitive)
  recursively, validates
  `node:` specifiers against the real builtin list, refuses
  relative imports escaping the repo root or resolving into
  `node_modules`/another unscanned code tree (a relative JSON
  data file is data, not code; an unknown/non-data extension
  like `.txt`/`.coffee` is executed as JavaScript by Node and
  is a problem, and a directory load is resolved through its
  `package.json` `main`/index entry and classified recursively),
  symlinks, and oversized files,
  checks `bundledDependencies`/`overrides`, flags
  `eval`/`Function`/`Reflect.get`/`Module.prototype.require`
  loader reaches plus their exec siblings — string timers
  (`setTimeout('...')`), `constructor.constructor` chains and
  plain `.constructor(...)` calls (`f.constructor('...')()`;
  `obj.constructor.name` stays clean),
  computed global access (`global['ev'+'al']`), `node:vm`, and
  `require.cache`/`require.extensions` poisoning writes — and
  exits 10 on zero scripts inspected. Duplicate JSON keys in
  `package.json` are invalid (64), never last-wins. Unknown
  fields in snapshot/report documents are rejected, not ignored.

```bash
node scripts/design-notes.js validate --root . --require fitness
# trusted repos only: executes the registry's node checks
node scripts/design-notes.js validate --root . --require fitness --run-fitness --i-trust-this-repo
```

Drift — a missing check target, a failed run, an ADR that is
missing or no longer accepted, an `INV-n` absent from the security
model, and **an accepted ADR no fitness entry protects** — is
emitted as a fingerprinted `kind:"design"` finding (axis
`evolvability`) for the design baseline, so known drift is counted
and new drift gates. Blocking drift exits 1, tracked drift 10,
malformed registry 64.

The MADR side tightens too: `scripts/design.js decisions validate`
now stale-checks confirmation references — a backticked repo path,
a `scripts/...` path, a `node <path>` command, or an
`npm run <script>` named in an accepted ADR's `## Confirmation`
must still exist, or the confirmation is stale and the decision is
effectively unchecked. Prose-only confirmation stays valid there;
the fitness registry is where it must gain a runnable or referenced
check. An open decision-debt entry past its `dueDate` does not
validate clean either: `decisions validate` reports it as a
problem and exits 10 (incomplete) until it is paid, re-decided, or
re-dated with the reason recorded. Loupe ships its own `.loupe/fitness.md` whose entries run real
repo checks (zero-dependency assertion via `scripts/check-deps.js`
— which scans through optional/computed members
(`module?.['require']`, `require?.['resolve']`), string-escaped
member names including octal (`module['requ\u0069re']`,
`module['\162equire']`), non-literal member names on
module/process/require bases (flagged, never assumed safe),
loader uses outside a recognized direct shape (a bare
`require` reference — `(require)('x')`, `(0, require)('x')`,
`[require][0]('x')`, `require.call/apply`; a parenthesized
module/process base — `(module).require`,
`((module))['require']`, `(process).mainModule.require`,
`(module?.require)('x')`; only `require('...')`,
`require.resolve('...')`, and the `require.main === module`
isMain comparison are recognized (aliased `require.main`
flags); loader-bearing chains after it
(`require.main.require`, `module.parent.require`,
`module.constructor._load`), aliased module/process bases
(`const m = module`), and computed-destructure factory keys
are captured or flagged; eval/Function/string-timer/vm
code-compiling reaches are flagged as loader reaches),
and any `createRequire` identifier/member use (bare,
`m.createRequire`, `m['createRequire']`, destructured or
renamed) that is not an immediate factory call whose result
is immediately called with a captured specifier — the loader
variable is never tracked, so plain `require('node:...')` is
the supported shape — and regex literals after control
parens including `for await` — the
boundaries check on this repo, registry self-validation, ruleset
sync) — not tool self-tests — and passes it with checks executed.

Incremental runs: when a diff touches a component an ADR or
invariant protects, run the registry (`--run-fitness
--i-trust-this-repo`, trusted repos only) for the
affected entries and treat new drift findings like any new design
finding — fix, or supersede the decision in the same change.
Weakening the registry inside the change under review (deleting an
entry, flipping blocking to tracked) is a policy change and does
not suppress that change's drift without owner confirmation
outside it, same as boundary rules and security-model exclusions.

## Supply-chain subset (P3-2)

```bash
node scripts/supply-chain.js scan --root . [--lockfile <path>] \
  [--osv <osv.json>] [--boundaries-report <report.json>] [--json]
```

Loupe parses the lockfile itself — `package-lock.json` v1/v2/v3
and a documented subset of `pnpm-lock.yaml` (`packages:` /
`snapshots:` keys with `resolution.integrity`, `dev`,
`requiresBuild`, plus importer dependency names). It is not a YAML
parser and says so in the report limits. Yarn/bun lockfiles are not
measured; absence of a supported lockfile is `not_inspected`,
never clean. Malformed input is never dropped into a clean
measurement: a non-object package-lock entry (or non-object
`packages`/`dependencies`) is invalid (64); a non-object
`dependencies` field or non-string range in `package.json`, an
unparseable pnpm `packages:`/`snapshots:` key, and a pnpm
snapshots entry with no `packages:` counterpart are named gaps
(10). Import-reachability bounds are named gaps when hit too —
the 20,000 source-file cap, directories deeper than 100 levels,
source files over 1 MiB, and unreadable files/directories — so a
capped walk never reads as "nothing imports it".

Measured, not narrated. The report separates `measured` counts
(packages, unique names, direct declared/imported, duplicate
versions, install-script packages, installed metadata read) from
flags and guidance, and the verdict is one of:

- `clean` (0) — packages measured > 0, an OSV file supplied, no
  flags, no gaps, and no guidance awaiting a human trace.
- `flagged` (1) — at least one measured flag.
- `unassessable` (10) — zero measured, no lockfile, advisories not
  inspected, or another named gap. **Zero measured refuses clean**,
  including a genuinely zero-dependency repo: record that as
  `not_applicable` in coverage with the manifest as evidence; the
  scanner will not call an empty measurement a pass.

Flags: install/build scripts (`hasInstallScript` /
`requiresBuild` in the lockfile, or preinstall/install/postinstall
in offline `node_modules` metadata), registry tarballs without an
integrity hash, non-registry resolved sources (git/file/alternate
registry bypass registry integrity and provenance), publisher
concentration (one publisher ≥ 50% of ≥ 10 packages measured from
offline metadata — without metadata it is `not_inspected`, not
zero), and advisories matching a direct package.

Advisories arrive only as a user-supplied OSV JSON file
(`{vulns: [...]}`, a bare array, or querybatch
`{results: [{vulns: [...]}]}`, produced by the user's own tooling).
Loupe never queries a network advisory service by default, and no
OSV file means advisory status is a named gap. Matching is by
affected package name, narrowed by an explicit versions list or
simple introduced/fixed semver events; a version/range shape the
subset cannot decide is reported undecidable, never assumed safe.

Reachability is import evidence, in three levels:
`direct-imported` (named by a source import/require, or by a
boundaries report's `externalDependencies`), `direct-declared`
(in package.json, not imported), and `transitive-only`. An
advisory on a direct package is flagged for the reachable-path
trace — a CVE is still not a confirmed vulnerability without that
trace. An advisory on a transitive-only package is guidance to
trace the parent chain, not a finding; it is also never dismissed,
because dynamic loading and framework wiring are invisible to this
subset and "unused" is not provable from specifiers. Whether a
flag is acceptable risk is narrative judgement recorded with
evidence; it is not derived from the counts.

## Structural baseline diff + coupling trend (P3-4)

```bash
node scripts/structural-diff.js snapshot --root . \
  --out .loupe/structural-baseline.json
node scripts/structural-diff.js diff --old <before.json> \
  --new <after.json> [--json]
node scripts/boundaries.js --root . --trend <old-boundary-report.json>
```

A snapshot composes the entry-point inventory and the boundary
report: entry points (label/kind/classification/file), confirmed
boundary/cycle findings by rule/component/invariant identity, and
per-module Ca/Ce/Instability. Snapshots list attack surface; keep
them private like other `.loupe/` baselines and never commit them.

The diff's **incremental triggers** (exit 1) are new entry points,
weakened auth classification (admin → authenticated →
unauthenticated; `review-required` ranks with unauthenticated —
unknown auth is not stronger than none), and new boundary
crossings. Each trigger names its action: classify auth and add a
coverage unit before the new surface is baselined; prove a weaker
gate is intended; treat the crossing as a confirmed design finding
until fixed or accepted via ADR. Removed entry points, resolved
crossings, and strengthened classifications are reported without
gating. Gaps or zero inspected in either snapshot make the diff
incomplete (10), never "no structural change". `filesInspected`
must name positive counts for both scans (`{}` is invalid, a zero
count is incomplete), and duplicate entry-point identities within
a snapshot keep the **weakest** classification and are named as a
gap — duplicates never collapse silently; duplicate boundary
crossings and duplicate module names gap the same way (modules
keep first metrics, never last-wins). Snapshot identity text is
never truncated at the display bound: long labels/invariants keep
a prefix plus a hash of the full value, so two crossings differing
only after char 500 are different crossings. A crafted snapshot
claiming `filesInspected > 0` with no entry points/modules and no
gaps is inconsistent and diffs incomplete (10), not clean.
Duplicate JSON keys in a snapshot are invalid (64). Entry-point
identity
is file+kind+label from a heuristic inventory, so a renamed route
reads as removed+new — erring toward re-audit, never toward
silence.

Coupling trend (`boundaries.js --trend`, and inside the structural
diff) reports per-module Ca/Ce/Instability deltas plus new/removed
modules. A trend is evidence for a human judgement — is this module
accreting dependents faster than it is being stabilized? — and
never a gate by itself; no threshold here blocks anything, and
Abstractness/Distance remain deliberately uncomputed.

### Bounded context packets for subagents

Delegated review fails when the packet is either a whole repo
(unbounded, unfocused) or a bare file list (no invariants to judge
against). A bounded context packet names, and only names:

- **Scope**: the entry points / components / files in bounds, from
  the inventory and structural snapshot, with an explicit
  out-of-scope list.
- **Invariants**: the `INV-n` and fitness entries (`FF-n`) the
  scope must uphold, quoted, not paraphrased.
- **Boundaries**: the declared boundary rules touching the scope
  and the current coupling numbers for its modules.
- **Evidence bar**: what counts as confirmed here (trace, PoC tier,
  variant sweep) and the finding format to return.
- **Return schema**: fixed fields — findings with fingerprints,
  coverage units touched, gaps/`not_inspected`, and what was
  deliberately not looked at. Prose summaries are not a return.
- **Budget**: file/line bounds (one sweep ≤ 40 files) and the stop
  rule — hitting a bound is a named gap, not a silent truncation.

The packet is assembled from committed artifacts (security model,
fitness registry, boundaries config, structural snapshot), so two
reviewers given the same packet judge against the same invariants,
and a packet that cannot be assembled is itself a finding about
missing architecture record.

## ASVS chapter tags, CVSS, OpenCRE (P3-5)

Findings' `standards` block gains three optional, strict fields.
All three are classification only: none is evidence, coverage, a
conformance claim, or a crosswalk claim, and the validator rejects
fields that would smuggle one in.

```json
"standards": {
  "cwe": "CWE-862",
  "owaspTop10": "A01:2025",
  "asvs": [{ "version": "5.0", "chapter": "V8", "requirement": null }],
  "cvss": {
    "version": "4.0",
    "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "baseScore": 9.3,
    "justification": "unauthenticated remote path traced end to end"
  },
  "opencre": ["123-456"]
}
```

- `asvs`: 1–5 `{version, chapter, requirement}` tags. Version is
  edition-pinned (`4.0.3` chapters V1–V14, `5.0` chapters V1–V17);
  `requirement` is `null` unless the reviewer is confident of the
  exact requirement id, whose chapter component must match the
  tagged chapter. No level, no requirement text, no "ASVS
  compliant" language anywhere: a chapter tag says where a finding
  sits, not that anything conforms. SARIF exports
  `owasp-asvs/<version>-<chapter>` tags plus the full block in
  result properties.
- `cvss`: optional, and only when evidence justifies it — the
  `justification` naming that evidence is required, because a score
  without evidence is decoration. The validator checks the v4.0
  base vector shape (each base metric exactly once, allowed
  values; threat/environmental metrics are not recorded), that
  `baseScore` is 0.0–10.0 with one decimal, and that it sits in
  the Loupe severity band (CRITICAL 9.0–10.0, HIGH 7.0–8.9,
  MEDIUM 4.0–6.9, LOW 0.1–3.9, INFO 0.0). It deliberately does
  **not** recompute the v4.0 score: the macro-vector lookup is not
  a simple formula, so a score the vector does not support is a
  review error the justification must make checkable, not a
  validator proof. A score outside its severity band means one of
  the two is wrong — fix the severity or drop the vector.
- `opencre`: 1–5 CRE ids (`123-456`), identifiers only. Loupe
  checks the shape and makes no crosswalk claim in either
  direction; mapping correctness is the reviewer's, stated in the
  finding text if it matters.

SARIF propagation is decided and tested: ASVS tags and the full
`standards` block (including CVSS) export, while the rule
`security-severity` stays the fixed Loupe severity band map
(CRITICAL 9.5, HIGH 8.0, MEDIUM 5.5, LOW 3.0, INFO 1.0) — GitHub
ordering follows Loupe severity, not a self-assessed score. Adding
or changing any of these tags changes the standards signature, so
a baselined finding whose classification changes un-knows, exactly
like CWE/OWASP retagging.

### Severity calibration anchors

CVSS and Loupe severity calibrate against the same anchors; when
they disagree, the trace decides, not the arithmetic:

- **CRITICAL / 9.0+**: unauthenticated or mass-impact compromise —
  RCE, full tenant bypass, mass credential exposure.
- **HIGH / 7.0–8.9**: authenticated privilege escalation, serious
  data exposure, cross-tenant access, exploitable SSRF.
- **MEDIUM / 4.0–6.9**: limited unauthorized access, stored XSS
  with reach, workflow abuse, moderate DoS.
- **LOW / 0.1–3.9**: minor disclosure, defense-in-depth gap with a
  working control in front of it.
- **INFO / 0.0**: hardening or architecture note; a CVSS block on
  an INFO finding is almost always decoration — drop it.

## Adoption program completeness

Cross-reference for merge review: every P1/P2/P3 item in the
adoption report shipped across the stacked slices. Slice ids (S1–S13)
are program-internal labels, **not PR numbers**: the stack landed as
PRs #4–#17 (S1 spans the P0 baseline PR and the policy/invariant PR;
from S2 on, roughly one slice per PR in stack order). Each PR is
independently reviewable and the merge order is the stack order.

| Slice | Shipped |
|---|---|
| S1 | Baseline + incremental audit, independent second check, findings.json + SARIF; SECURITY_MODEL.md policy layer, rationalizations, evidence levels, checker exit-code contract |
| S2 | Audit-context dossier + entry-point inventory |
| S3 | Standards tagging (CWE/OWASP edition-pinned) + coverage ledger honesty |
| S4 | Design-findings envelope, design baseline, ADR-lite + decision-debt register |
| S5 | Boundary/cycle checker, `.loupe/boundaries.json`, Ca/Ce/Instability metrics |
| S6 | Variant sweep + PR-drive ledger, fix pins, oscillation detectors |
| S7 | Insecure-defaults corpus + domain checklists |
| S8 | Scanner-lead ingestion, FP feedback loop, Semgrep tripwire, controls registry |
| S9 | Tiered PoC, fix-verification closure, pre-check, guidance, effort tiers, patch-file mode |
| S10 | MCP/agent audit, agentic CI, skill self-audit, lifecycle parity, spec-to-code |
| S11 | Eval harness, SPEC contracts, stack routing, dual-OR hunters, property-based testing shape |
| S12 | Reliability pack, C4/quality scenarios, contract snapshot diff |
| S13 (this slice) | Fitness/MADR confirmation, supply-chain subset, structural diff + coupling trend, ASVS/CVSS/OpenCRE tagging |

Deliberately not adopted, across the whole program: numeric
scorecard gates (RPN multiplication, pillar/maturity scores,
Abstractness/Distance thresholds), bundled scanners or DAST,
network advisory/registry queries by default, compliance or
conformance claims from tags, stale standard editions, and
auto-merge/auto-approval machinery. Each slice's docs name its own
not-adopted list; this table is the index, not a substitute.

## Limits

- Fitness execution is node-script checks only; other ecosystems'
  checks are referenced and must be run by their own CI, with the
  reference proving the wiring exists.
- The supply-chain subset measures lockfiles and offline metadata;
  it does not verify provenance attestations, registry account
  security, or tarball contents.
- Structural identity is heuristic (kind+label); the diff errs
  toward re-audit on renames.
- ASVS/CVSS/OpenCRE tags are classification; conformance, score
  recomputation, and crosswalk correctness are explicitly out of
  scope for the validator.

Supply-chain honesty additions: CDN `<script src>` and CSS
`@import` loads, Astro frontmatter imports, `.npmrc` foreign
registry/auth (values redacted; URL redaction covers userinfo
including passwords containing an unencoded `@`, matrix
params such as `;token=<redacted>`, credential pairs/keyword
segments in the path, bare token-shaped (including
dotted/JWT) path segments, every query value, and
secret-shaped bare fragment values; protocol-relative
userinfo redacts too), root install scripts,
override/resolution redirects whose target or version is absent
from the lockfile, extra/nested lockfiles, extra installed
`node_modules` packages, and installed `prepare` scripts all
flag or gap — none read clean. Structural snapshots reject
future `generatedAt`, a new snapshot older than the old, and
instability inconsistent with Ca/Ce; `owner-scoped -> internal`
is a weakening trigger. Fitness entries at `### FF-` level,
placeholder `Protects:`, unknown fields, and check args escaping
the repo (`--root=/etc`, `--out=../../`) are refused. ADR
placeholder (TBD) sections/Confirmation/Revisit triggers, future
dates, and `.mdx`/`.MD` decision files are invalid/inventoried,
never silent.

Round-26 honesty additions: fitness `Owner:` is validated
against the shared owner rule and surfaced on the entry
(placeholder/unknown owners are invalid), `Protects: invariant:`
and ADR sections/Revisit use the shared placeholder definition
(awaiting review, WIP, later, tbd123, lorem ipsum, `never`),
`node --eval`/`-e` fitness commands are invalid, and `FF-0` /
level-1 `FF-` entries are inventoried as errors. Supply-chain
also measures HTML link/img/iframe CDN and `data:` loads,
CSS `@import url(...)` bare packages, SCSS `@use`/`@forward`,
`.yarnrc.yml` registry/scopes/auth, Deno import maps and
`deno.lock`, HTML import maps, root
`prepublish`/`prepublishOnly`/`postpack` scripts, `npm:` alias
redirects in dependencies, unmeasured peer dependencies (gap),
installed packages with no `package.json`, nested
`node_modules` install scripts, and pnpm
patched/only-built plus `trustedDependencies` build trust.
Structural diff names an instability jump of 0.5 or more (and
duplicate modules) as a gap, never a clean diff.

Round-27 honesty additions: supply-chain also measures Deno
`scopes` and workspace-member import maps, HTML import-map
`scopes`, `.yarnrc.yml` `npmAuthIdent` (redacted), `catalog:`
dependencies (clean only when the pnpm-workspace catalog range
is what the lockfile measures), npm workspace members locked
as `link: true` to an in-tree path (unmeasured-contents gap
like pnpm workspace/link, never a non-registry flag; a link
resolved outside the tree — including a percent-encoded
traversal spelling — still flags, a link with no resolved
target is a named gap, and canonical link spellings such
as `packages/foo/` or `packages//foo` dedupe against the
member entry instead of reading as a second version; a
link whose canonical target is not exactly a same-named
member entry -- `packages/foo/../../outside`,
`packages/../outside`, `packages\..\outside`,
`outside/foo`, `packages/foo2`, `PACKAGES/foo` -- is
still an unmeasured-contents gap, worded by its
canonical target as a non-member in-tree link, never
claimed as an in-tree member; a scheme-prefixed
spelling of the same in-tree path -- resolved
`file:packages/foo`, `link:packages/foo`,
`workspace:packages/foo`, or `portal:packages/foo` --
canonicalises to the bare path, so a proven member
keeps the in-tree-member gap wording with no
non-registry flag and no duplicate beside the member
entry, a non-member scheme-prefixed target keeps the
non-member gap wording, and a scheme prefix over a
traversal/absolute/URL/version-range target
(`file:../outside`, `link:/abs/path`, `workspace:*`)
still flags; a query/fragment/version suffix on the
path -- `file:packages/foo?x=1`, `packages/foo#frag`,
`workspace:packages/foo@1.0.0` or `@^1.0.0` --
canonicalises to the bare path the same way, so a
proven member keeps the in-tree-member gap with no
flag or duplicate however the suffix is spelled, a
non-member suffix target keeps the non-member gap, a
non-version `@` suffix (`packages/foo@bar`) is part of
the path, and a traversal/absolute/URL target still
flags, suffix or not),
root `prepack`, nested
`.pnpm/` store install scripts, `resolutions` `npm:` alias
redirects (with or without a version), `bunfig.toml` registry
redirects, and HTML video/source/audio/embed/object/form/
meta-refresh/base CDN loads plus inline `<style>` `@import`.
`check-deps` scans root vite/webpack/babel tool configs for
bare imports, names `bunfig.toml`/`.yarnrc.yml`/`.yarnrc` and
tsconfig/jsconfig `paths`/`extends` carriers as gaps, and
captures `window.requirejs` / `importShim` loader specifiers.
Stack routing adds content signals for bcrypt, Stripe.js,
OpenAI, Anthropic, Supabase, Firebase, KafkaJS, Redis,
GraphQL execution, Twilio and SendGrid.
