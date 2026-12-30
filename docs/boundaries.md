# Boundary / cycle checker

`scripts/boundaries.js` is the deterministic half of system-design
review: it parses import / export-from / `require` / dynamic-import
specifiers in JS/TS sources (`.js .mjs .cjs .jsx .ts .tsx .mts .cts`),
Vue/Svelte SFC `<script>` blocks and template expressions
(`{#await import(...)}`, `@click="import(...)"`), Astro
frontmatter/`<script>` blocks and template expressions
(`{await import(...)}`), MDX ESM statements/`<script>` blocks,
and HTML `<script>` blocks,
blocks, builds the module graph, detects import cycles, checks declared
boundary rules, and reports coupling metrics. A boundary crossing or
cycle is observed in the graph, not inferred, so findings are
`kind:"design"` with verdict `confirmed` (see
[design-findings.md](./design-findings.md)) — the verifier's job is
deciding what to do about a crossing, not whether it exists.

```bash
node scripts/boundaries.js --root .
node scripts/boundaries.js --root . --out .loupe/boundaries-report.json \
  --findings-out .loupe/findings.json --sarif-out .loupe/loupe.sarif
node scripts/boundaries.js --self-test
```

Exit codes follow the shared Loupe checker contract: **0** clean
(zone-of-pain guidance may still be present; it never blocks), **1**
confirmed boundary/cycle findings, **10** incomplete (zero
files/modules inspected, or coverage gaps), **64** invalid
usage/input. A confirmed finding outranks incompleteness: exit 1 is
reported even when gaps also exist, and the gaps stay in the report.

The report JSON is findings.json-compatible (`version`, `findings`,
`gaps`) and adds the graph summary, allowed exceptions, expired and
unused allowlist entries, external dependencies, and trend-ready
coupling metrics, plus a `configHash` so incremental runs can tell
when the policy itself changed. `--findings-out` writes the plain findings envelope
for the design baseline (`scripts/design.js baseline check
--fail-on-new` gates only new/worsened crossings, which is the
incremental mode: a **new boundary crossing is a design finding**,
known ones are counted, not re-reported). `--sarif-out` exports
through the existing exporter, so confirmed locatable findings land
in the separate "Loupe Design" SARIF run with no security-severity.

## Declaring rules: `.loupe/boundaries.json`

Boundary rules are policy, like `SECURITY_MODEL.md`: commit the file
(the rest of `.loupe/` stays gitignored; Loupe's own `.gitignore`
carves out exactly four committed policy files — `boundaries.json`,
`controls.json`, `guidance.md`, and `fitness.md` — everything else
under `.loupe/` is private), review changes to it as policy
changes, and never let a change under review loosen its own rules to
suppress its findings. A symlinked config is refused — policy must
not be redirectable.

```json
{
  "version": 1,
  "include": ["src/**"],
  "exclude": ["**/*.generated.ts"],
  "cycles": { "severity": "major" },
  "rules": [
    { "id": "domain-no-infra", "from": "src/domain/**",
      "to": "src/infrastructure/**", "severity": "major" },
    { "id": "games-peer-isolation", "from": "games/*/**",
      "to": "games/*/**", "peer": true },
    { "id": "mcp-no-web", "from": "src/mcp/**", "to": "src/web/**" }
  ],
  "allowlist": [
    { "rule": "domain-no-infra", "from": "src/domain/legacy.js",
      "to": "src/infrastructure/db.js",
      "reason": "migration tracked in ADR-0007",
      "expires": "2026-12-31" }
  ],
  "modules": [{ "name": "domain", "pattern": "src/domain/**" }]
}
```

- Patterns are glob-ish: `*` stays within a path segment, `**`
  crosses segments (as a whole segment only), `?` is one
  non-separator character, `{a,b}` alternates. Patterns must be
  spelled canonically: `./src/domain/**`, `src//domain/**`,
  `src/./domain/**`, `src/domain/` and `src/domain//` are config
  errors (exit 64), because the loose spellings match nothing and
  would silently disable the rule they declare. A pattern also matches everything under it
  (`src/domain` covers `src/domain/order.js`), and a slash-free
  pattern matches that segment anywhere (`domain` covers
  `src/domain/order.js`).
- A **peer rule** forbids crossing between different values of the
  first `*` capture: `games/*/**` with `"peer": true` lets a game
  import itself but no sibling game.
- Rule severity is on the design scale (`blocker|major|minor|note`,
  default `major`). The checker exits 1 on any confirmed crossing;
  severity calibrates the design-baseline gate (only confirmed
  blocker/major gates there).
- **Allowlist exceptions require a reason and an expiry.** An
  exception without either is a config error, not a suppression.
  The expiry must be **within 2 years** of the validation date: a
  far-future expiry is permanent suppression wearing a date, and is
  a config error. A broad allowlist entry — either side matching
  everything (`**`, `?*`), a whole source tree on **either** side
  (`src/**` → `src/infra/**`, `src/domain/**` → `src/**`,
  `web/**` → `server/**`, brace/wild spellings `{src,lib}/**`,
  `sr?/**`, `s*/**`), or an entry covering a whole declared rule
  on **either** side (identical to the rule,
  `src/{domain,infra}/**` on both sides of a domain→infra rule,
  or one whole side alone: `src/domain/**` → `src/infra/db.js`
  and `src/domain/a.js` → `src/infra/**` are gaps exactly like
  the both-sides entry — the narrow other side does not save
  it; covering any one declared brace alternative wholesale
  also covers the rule, so against a `{src/domain,src/app}/**`
  rule side, `src/domain/**` → `src/infra/db.js` is a gap).
  Slash-free patterns match that segment anywhere, so
  `domain` → `infra`, `*.js` → `db.js`, `a.js` → `infra`, and
  `*.{js,ts}` cover a rule side; a `*`-segment with a literal
  part covers only its subset (`**/a.*` → `**/db.js`,
  `src/domain/a.*` → `src/infra/db.js`, `a*.js` → `db.js`
  stay narrow), as does a specific file on both sides
  (`src/domain/a.js` → `src/infra/db.js`, `**/a.js` →
  `**/db.js`). A broad entry disables the rule
  instead of excepting one crossing — and an
  `include`/`exclude` narrowing that removes any source files
  from the scan — with or without declared rules, since removed
  files also hide cycles — are named gaps (exit 10), never a
  clean pass. Unknown config,
  rule, allowlist, module, and metrics fields are rejected.
  Expired exceptions stop suppressing and the violation returns —
  acceptance never silently renews — and expired/unused entries are
  listed in the report for re-decision. `"rule": "cycle"` excepts
  only the specific edge(s) its `from`/`to` pair names: those edges
  are removed and cycles recomputed on what remains, so one narrow
  entry cannot suppress a whole strongly connected component that
  contains a second cycle. `"rule": "*"`
  matches any rule. Whole-tree names are the shared list in
  `scripts/lib.js` (`TREE_NAMES`: src, app, apps, lib, packages,
  services, scripts, tests, hooks, server, backend, source,
  code, internal, pkg, web, api, client, frontend), the same
  list scanner-leads uses for broad scanner allowlists.
- `cycles: false` disables cycle detection (say why in the commit;
  a disabled check is a coverage decision). With no config file at
  all, only cycles and metrics run, and the report says so. An
  explicit empty rules list (`"rules": []`) — or a config
  that omits `rules` entirely — is incomplete
  (exit 10): a declared policy that checks no boundary is not
  a clean pass.

## Coupling metrics and the zone of pain

Per top-level module (declared via `modules`, else `src/<segment>`
or the first path segment) the report carries trend-ready JSON:
**Ca** (modules that depend on this one), **Ce** (modules this one
depends on), and **Instability** `Ce / (Ca + Ce)`. Trend them against
the design baseline; a module drifting stable-and-depended-upon is a
conversation, not a gate.

A module with many dependents and low instability (defaults
`Ca >= 3`, `instability <= 0.2`, tunable under
`metrics.zoneOfPain`) is a **zone-of-pain candidate**: if it is
concrete and still changing, every change ripples; if it is a stable
abstraction or deliberately frozen, it is fine. The metric cannot
tell which, so the finding is `minor` + `needs-evidence` guidance
for a human to judge — it never affects the exit code and never
reaches SARIF. **Abstractness and Distance are deliberately not
computed**: in TypeScript, structural interfaces make abstractness
ill-defined, and a distance threshold would be exactly the numeric
scorecard gate Loupe rejects.

## Resolution and honest limits

Relative specifiers resolve with extension and `/index` probing,
including the TypeScript ESM convention (`./foo.js` naming
`./foo.ts`) and a simple `package.json` `main`/`module` directory
entry. Bare specifiers resolve through root `tsconfig.json` /
`jsconfig.json` `paths` + `baseUrl` (simple `extends` chains
followed; every config in the chain must be a regular,
non-symlinked, in-repository file under the size cap and not
secret-named — a refused parent is a named gap and its aliases
stay unresolved, as is a cyclic or over-deep chain; the
`package.json` `main`/`module` probe is likewise size-capped
and cycle-guarded); anything else bare is an external dependency, counted and
listed, never a gap. `#subpath` specifiers resolve through the
nearest `package.json` `imports` map (exact keys, `/*` patterns,
condition objects, and fallback arrays; targets relative to that
`package.json`) — a `#` specifier with no matching entry is an
unresolved gap, never an external dependency. In a fallback
array, a missing first target is a named gap, not a safe re-edge
to a later fallback: the first target names where the import is
meant to land, and silently resolving to the fallback can move
an edge across a boundary or hide that the intended target
vanished. Fix the first target or remove it. Backslash separators
(`require('..\\infrastructure\\db.js')`) normalize to slashes before
resolution, and query/hash suffixes strip without eating a leading
`#` (`#infra/db.js?query`, `./db.js#hash`). Asset specifiers
(`.json`, `.css`, images, …) are leaves.

This is a specifier scanner, not a compiler. Named limits, also
carried in every report:

- Non-literal dynamic specifiers (`import(name)`,
  `` import(`./${x}`) ``, `require(expr)`) and unresolved specifiers
  are **named gaps** (exit 10 when nothing worse): their edges are
  not checked, and the run is partial, never clean.
- Re-export barrels contribute only the edges they declare; the
  checker does not chase re-exports to their origin, so a boundary
  rule sees the barrel crossing, which is usually the crossing that
  matters.
- Bundler aliases beyond tsconfig paths/baseUrl and package.json
  `imports` (`#subpath`) maps, and package `exports` maps, are not
  resolved. Unresolved `@/...` and `~/...` alias specifiers are
  named gaps, never external dependencies (scoped packages
  such as `@scope/pkg` stay external). Bare/alias specifiers
  naming a repository directory (`@infra/db.js`,
  `~infra/db.js`, `$lib/infra/db.js`, `src/infra/db.js`,
  `infra/db.js`) resolve to that tree or gap — they never
  read as external packages hiding a crossing.
  Per-package tsconfigs in a monorepo are not read (root config
  only); `#imports` uses the nearest `package.json`, as Node does,
  and one condition target (node/import/require/default order).
- Type-only imports (`import type`, `export type … from`,
  `typeof import(...)`) count as boundary edges but are excluded
  from cycle detection — they are erased at runtime.
- Relative asset imports (`../infrastructure/config.json`, a
  native `.node` addon, wasm, styles) are boundary edges checked
  against declared rules exactly like code imports; they are
  leaves for cycle/coupling purposes. Package assets
  (`pkg/style.css`) are external. Member/webpack loaders
  (`obj.require(...)`, `__webpack_require__(...)`), chained
  `Module._load` targets
  (`require('node:module')._load('../infra/db.js', module,
  false)` and the `['_load']` bracket spelling), and
  test-framework module references (`jest.mock(...)`,
  `vi.mock(...)`, `vitest.mock(...)`,
  `jest.requireActual(...)`, `vi.importActual(...)`, and
  the `doMock`/`requireMock`/`unmock`/`setMock` spellings,
  dot, bracket, or computed-concatenated
  (`jest['do' + 'Mock'](...)`)) are edges like
  `require`/`import` of the same specifier — a domain
  file naming an infrastructure module through any of
  them crosses a domain→infrastructure rule, and a
  non-literal target is a named gap. Dependency-injection
  test loaders are the same edge through every aliasing
  spelling: `proxyquire(...)`, `require('proxyquire')(...)`,
  `require('proxyquire').noCallThru()(...)`,
  `require('mock-require')(...)`, a plain/object/array
  alias (`const pq = proxyquire; pq(...)`,
  `const o = { pq: proxyquire }; o.pq(...)`,
  `const [pq] = [proxyquire]; pq(...)`),
  `proxyquire.call/apply(...)`,
  `Reflect.apply(proxyquire, ...)`, a destructured or
  aliased jest (`const { mock } = jest; mock(...)`,
  `const j = jest; j.mock(...)`), `rewiremock.proxy(...)`,
  a namespace import called directly or through its
  default (`import * as pq from 'proxyquire'; pq(...)`,
  `pq.default(...)`), a container read
  (`const a = [proxyquire]; a[0](...)`,
  `const pq = a[0]; pq(...)`,
  `Object.assign({}, { pq: proxyquire }).pq(...)`,
  `Object.values({ f: proxyquire })[0](...)`), a decided
  selection (`const pq = true ? proxyquire : verify;
  pq(...)`), a bind/curried chain
  (`proxyquire.bind(null)(...)`,
  `require('proxyquire').noCallThru()
  .noPreserveCache()(...)`), and a jest member alias or
  invocation (`const m = jest.mock; m(...)`,
  `let m; m = jest.mock; m(...)`,
  `jest.mock.call(null, ...)`,
  and cache-busting loaders (`import-fresh`, `decache`,
  `clear-module`, `require-uncached`, `fresh-require`)
  through alias, ESM default/namespace, or in place
  (`require('import-fresh')(...)`), and runtime
  TS/ESM loaders (`createJiti(base)(...)` and the
  loader it returns, including `.import(...)`; the
  jiti default export called directly or as a factory
  with a base filename/URL; `importx(specifier,
  parent)` through named/default/namespace/alias or
  in place; `tsImport(specifier, base)` from
  `tsx/esm/api` (base `import.meta.url`) and
  `tsx/cjs/api` (base `__filename`) through
  named/aliased/namespace/default/direct-require
  forms — the second argument is the base, the first
  is the loaded specifier); cross-domain
  targets exit 1, same-domain stay clean, non-literal
  targets are named gaps,
  `Reflect.apply(jest.mock, null, [...])`);
  same-domain targets stay clean and non-literal targets
  are named gaps. `require` itself is a loader through
  the same spellings: a bound specifier
  (`require.bind(null, spec)()`,
  `jiti.bind(null, spec)()`,
  `importx.bind(null, spec, parent)()`,
  `tsImport.bind(null, spec, base)()`, a
  `createRequire(base)` result bound the same way, and
  a bound alias `const load = jiti.bind(null, spec);
  load()`), a container read (`[require][0](spec)`,
  `const o = { r: require }; o.r(spec)`), and an alias
  (`const r = require; r(spec)`,
  `const r = createRequire(__filename); r(spec)`)
  cross a domain→infrastructure rule exactly like
  `require(spec)`; a non-literal specifier through any
  of them (`r(name)`, `require.call(null, name)`,
  `require.apply(null, [name])`,
  `Reflect.apply(require, null, [name])`) is a named
  gap (exit 10), and the gap names the loader
  (`non-literal require/jiti/importx/tsImport
  specifier`), never a blanket test-mock label. The
  same loader spellings include logical-assignment
  aliases (`let r; r ??= require; r(spec)`,
  `o.r ??= require; o.r(spec)`), an identity IIFE
  (`const r = (x => x)(require); r(spec)`), and
  search/copying container reads
  (`[require].find(() => true)(spec)`,
  `[require].flatMap(x => [x])[0](spec)`), with
  dynamic forms (`r(name)`, `o.r(name)`) as named
  gaps. AMD dependency arrays are loaders through
  the same spellings too (`define(['./a'], …)`,
  `define('name', ['./a'], …)`,
  `define.bind(null, ['./a'], f)()`,
  `[define][0](['./a'], f)`; a non-literal entry such
  as `define.bind(null, [name], f)()` is a named
  `amd` gap, and a factory/object form with no
  dependency array names no module), worker targets
  (`new Worker(new URL('./w.js', import.meta.url))`), worker
  `importScripts('../infra/x.js')` literal arguments (every
  argument is an edge), Vue/Svelte SFC `<script>` block imports
  (including `<script src="…">`) and template-expression dynamic
  imports (Svelte `{#await import('./x.js')}`, Vue
  `@click="import('./x.js')"` and mustaches — import-shaped prose
  and plain attribute text are not edges), Astro
  frontmatter/`<script>` imports and template-expression dynamic
  imports (`{await import('./x.js')}`), MDX ESM import/export
  statements and `<script>` blocks (fenced examples are not
  edges), and HTML module/classic `<script>` block imports and
  `<script src="…">` are edges; non-literal forms and unclosed
  script/frontmatter blocks are named gaps. CSS
  `@import`/`@use`/`@forward` and `url(…)` asset references
  (in `.css`/`.scss` files and `<style>` blocks), `.md` ESM
  imports, Markdown link/image/reference targets and inline
  HTML `<a href="…">` (pure `#anchor` links are leaves), and
  HTML `<link href="…">`, `<img src/srcset>`, `<iframe src>`,
  `<form action>`, `<a href>`, `<object data>` and SVG
  `<use href>`/`xlink:href` are edges like code imports
  (fenced examples are not; backslash and percent-encoded
  specifiers decode before resolution);
  triple-slash `/// <reference path="…">` (and path-shaped
  `lib="…"`, while `lib="dom"` is a builtin leaf) and JSDoc
  `{import('…')}` type imports are edges, not comments;
  `child_process.fork` (non-literal target is a gap),
  literal `spawn`/`execFile` node targets,
  `exec`/`spawn` shell-string node targets
  (`exec('node ../infra/worker.js')`; a non-literal shell
  string is a gap) and literal `fs.readFileSync` targets
  are edges; `eval`/`Function`/`vm.runInNewContext`
  are dynamic-code gaps, and literal
  `process.dlopen` / `serviceWorker.register` /
  `import.meta.resolve` targets are edges with non-literal
  targets as gaps. CoffeeScript `require` (including
  `.litcoffee`/`.coffee.md`) and Python `from … import`
  (including `.pyi`) beside clean JS are named gaps; a JSON
  `$ref`/`$dynamicRef`/`$recursiveRef` or YAML `$ref` to
  another file is an edge (internal `#/…` anchors
  are leaves).
- An edge to a target that exists but was not inspected (a skip
  directory such as `fixtures/`, include/exclude narrowing, a
  secret/decl name) is a named gap (exit 10), never a silent
  drop; a concatenated specifier
  (`require('../infra/' + 'db.js')`) is a non-literal gap.
- `node_modules`, vendored code, build output, `fixtures/`,
  declaration files, and secret paths (`secrets/`, `.ssh/`,
  the shared `isSecretCitationPath`) are not inspected —
  secret paths are named gaps, never silently skipped;
  symlinks are never followed (a symlinked directory is a named
  gap). Scan caps (files, per-file bytes, total bytes, edges) are
  named gaps when hit, never silent truncation.
- `import`/`export … from` declarations are recognized at statement
  starts (top level, as the language requires); specifier-shaped text
  inside comments, strings, templates, and
  regex literals is masked out before scanning; JSX text containing
  apostrophes can mask the rest of its line (imports do not live
  there in practice).

## Optional: full dependency-cruiser

dependency-cruiser (MIT) is the model for this check, **not a
dependency** — Loupe stays zero-dependency and implements the subset
above itself. Repos that want the full external tool can generate a
starting config from the same rules:

```bash
node scripts/boundaries.js --root . \
  --dependency-cruiser-out .dependency-cruiser.js
```

Peer-isolation rules and allowlist exceptions are not translated
(the generated file says so); express exceptions with
`from.pathNot` / `to.pathNot` if you adopt the tool. The generator
refuses to overwrite an existing config without `--force`.
