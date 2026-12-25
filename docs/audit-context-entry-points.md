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
| `http-route` | Mutating routes (`POST`/`PUT`/`PATCH`/`DELETE`/`ALL`) in Express/Fastify-style calls on **any receiver** (`r.delete(...)`, `expressApp.post(...)`, `v1.post(...)` — renamed routers included; obvious HTTP clients/caches excluded by name), array paths (`app.get(['/a', '/admin'])` inventories each), every route on a line, `router.route()` chains (every chained method), mount handlers (`app.use('/transfer', handler)`), Flask/FastAPI decorators in Python files (`@app.route('/admin', methods=['POST'])` — Python files run only the Python parser, so `@app.post` is inventoried once), Nest `@Post()`-style decorators, Next.js `route.ts`/`app/api` and `pages/api` default-export handlers, Nuxt/Nitro `defineEventHandler` and `server/api|routes` default-export handlers, SvelteKit `+server.ts` method exports and `+page.server.ts` `load`/`actions`, Astro endpoint exports (`export async function POST`, `export const POST: APIRoute = ...`) in `.astro` frontmatter and under `pages/`; `.svelte`/`.vue` `<script>` blocks and `.astro` frontmatter are inspected (template text blanked), never silently skipped |
| `webhook` | Routes whose path or handler says webhook |
| `mcp-tool` | `server.tool()` / `registerTool()` / `addTool()` registrations — including the FastMCP object form `addTool({ name: 'delete_user', parameters, execute })` — and MCP manifest objects, when the name or annotations say write (write verbs include `save`/`destroy`/`withdraw` and the execution/lifecycle verbs `execute`/`run`/`deploy`/`eval`/`publish`/`import`/`sync`/`migrate`/`archive`/`restore`/`void`/`mint` — token-matched, so `runbook_get` stays a read), or the read is sensitive |
| `job` | `cron.schedule`, `scheduleJob`, `CronJob`, `@Cron`, queue `process`/`Worker`, queue `channel.consume`/`queue.consume`, `agenda.define`, `setInterval` in job/worker files |
| framework surfaces | Remix `action`/`loader` in `routes/`, Lambda `exports.handler`/`export handler`, tRPC `public`/`protected`/`admin`/`authed`/`authenticated`/`privateProcedure` `.mutation`/`.query`, WebSocket `connection`/`upgrade` handlers, Cloudflare `export default { fetch }` and `addEventListener('fetch')`, `Bun.serve`/`Deno.serve`, Vercel `api/*.js` default exports, Firebase `onRequest`, TanStack `createServerFn`, and GraphQL `Mutation`/`Query`/`Subscription` resolver maps — inventoried beside clean routes, never silent (ungated is `review-required`; queue consumers are `job`/`internal`) |

Plain non-sensitive reads are out of scope. **Sensitive reads** are in
scope: `GET` routes and MCP read tools whose path/name/handler matches
balance, export, admin, invoice, ledger, account, download, statement,
transaction, profile, settings, token, secret, billing, payment,
wallet, credential, report, users, customers, orders, employees, or session keywords — including singular/other name-token forms (`/user/:id`, `/customer`, `/order`, `/employee`, `/patients`, `/salary`, `/payroll`, `/medical`, `/bank`, `/tax`, `/ssn`, `/passport`, `/messages`, `/emails`, `/contacts`, `/password`, `/children`, `/location`, `/kyc`, `/debug`, `/.env`, `/keys`,
`/audit-log`, `/internal/metrics`, `/shell`, `/exec`,
`/swagger`, `/phpinfo`, `/graphql`, `/terminal`, `/cmd`,
`/run`, `/eval`, `/api-docs`, `/graphiql`, `/playground`,
`/dump`, and percent-encoded forms such as `/%73hell`).
MCP `fetch_url`/`read_file`,
`http_get`/`query_db`/`search_web`/`browse`/`read` and
`curl`/`wget`/`db_query`/`query`/`search`/`command`/
`terminal`/`fs_read`/`request`/`api_call`
tools inventory as sensitive (SSRF/file-read surfaces;
`search_products`/`query_products` stay plain reads).
The ES module `export` declaration keyword is syntax,
not a data export: a plain Next/SvelteKit file-route
read (`export async function GET` in
`src/app/api/catalog/route.ts`, `export function GET`
in `src/routes/api/ping/+server.js`) is out of scope
like `app.get('/health')`, while a data-export name
token (`/export`, an `exportData` handler) stays a
sensitive read. A `search`/`query`/`read`/`request`
path segment is sensitive in every framework
(`GET /search`, `app/api/search/route.ts`,
`routes/api/search/+server.js`), and a download
content type (`text/csv` with parameters such as
`text/csv; charset=utf-8`, `application/csv`,
`text/x-csv`, `application/octet-stream`,
spreadsheet/PDF/ZIP including an Excel type bound to a
variable above the handler, `Content-Disposition:
attachment`) makes a file-route `GET` a sensitive read
like `/export`. Export-list and indirect file handlers
(`export { handler as GET }`, `const GET = handler;
export { GET }`, `export const { GET } = handlers;`,
`export const GET = handlers.GET;`, an
`export { GET }` re-export from a handler module)
inventory like the declaration spellings, judged at
the handler definition where it is visible; a plain
defined catalog read stays out of scope. A recognisable body mutation (`db.delete()`) makes a
neutral-named tool — or a `GET` route — state-changing.
Django `views.py` view functions taking `request` inventory
even without a decorator (routing lives in `urls.py`);
route registrations in `.mdx`/`.html`/`.coffee` files are
named gaps beside clean routes. Dynamic registration beside
a clean route is never silent: `app.post(path, …)` with a
non-literal path, `app[m](p, …)`, registration inside
`routes.forEach(…)`, a `require('./routes')(app)` registrar
invocation, spread route args (`app.post(...args)`),
`server.tool(name, …)` and `eval`/`Function` registration
are named gaps, while recoverable literal forms —
`app["po"+"st"]('/pay', …)`, `(app.post)('/pay', …)`,
`(0, app.post)('/pay', …)`, a destructured/aliased `post`,
`app.post.bind/call/apply`, `Reflect.apply(app.post, …)`
and `Reflect.get(app, 'post')('/pay', …)`
with a literal path — inventory and classify like direct
calls. Secret paths (`secrets/`, `.ssh/`, the shared
`isSecretCitationPath`) are never read; a handler under one
is a named gap, not inventoried code. MCP write verbs also include `impersonate`/`reset`/`invoke`/`dispatch`/`trigger`/`upload`/`escalate`/`exec`/`sql`/`claim`/`redeem` (`impersonate_user`, `shell_exec`, `sql_query`, `claim_reward`, …). A gate name assigned a
falsy value (`{requireLogin: false}`, `{withAuth: false}`,
`{requireAdmin: null}`, `{requireAdmin: 'false'}`) is not a gate
for any auth-ish name; neither is a dead (`if (false) {
requireAdmin(); }`) or conditional (`if (process.env.AUTH)
app.use(requireAuth)`) gate. A file-level gate counts only on
the same receiver as the route (or the app-like receiver
conventionally mounting its router — `otherRouter.use(...)`
never gates `app` routes) with a literal scope covering the
route: array scopes must cover it, and a variable scope
(`app.use(adminPath, requireAdmin)`) covers nothing provably.
A write-named MCP tool
(`purge_records`) cannot hide behind its own
`readOnlyHint: true` annotation. Gate presence is not gate
execution: optional-auth factories
(`authMiddleware({required:false})`,
`requireAuth({optional:true})`), key-only mentions
(`{requireAuth: true}`), a bare gate reference inside the
handler body, an or-expression (`requireAuth || handler`), a
gate in an uncalled nested function, a gate after an
unconditional `return`, and a Python `# requireAuth` comment
never classify a route as gated — the gate must plausibly run
on the handler path (middleware argument, decorator,
`Depends(requireAuth)`, or a call in the handler). Argument
order matters the same way: a gate registered after the
terminating handler (`app.post('/transfer', handler,
requireAdmin)`, `app.use('/x', handler, requireAuth)`) runs
too late and does not authenticate; a gate before the handler
(after known middleware such as `cors()`/`validateBody`) does.
A predicate whose branch does not block
(`if (!isAdmin(req)) { console.log('no'); } doPay()`, empty or
log-only owner/auth checks) is ignored — the negated branch
must hard-block with `return`/`throw` — a no-return
`res.sendStatus(403)`/`res.json(...)`/`next(err)` falls
through into the mutation after the check, including the
`if`/`else` sendStatus-without-return form — and a positive
branch counts only when its `else` hard-blocks. A discarded
verification result (`verifySignature(req); doCredit()`,
including `await`ed and `timingSafeEqual` forms) likewise does
not authenticate a webhook; checked forms
(`if (!verifySignature(req)) return 401`, `await
verifyOrThrow(req)`, assigned `constructEvent`) do. Ignored
gate forms never authenticate either: an assigned-then-unchecked
result (`const ok = isAdmin(req); doPay()`), `if
(verifySignature(req)) {}` with no blocking `else`,
`verifySignature(req) || doCredit()`, `requireAdmin(req) ||
doPay()`, log-only ternary/`&&` checks, `while`/`switch` checks
that break past the gate, `try`/`catch` and `.catch(() => {})`
that swallow the gate, optional calls (`req.requireAdmin?.()`),
middleware-substring handler names (`validateAndPay`,
`sessionPay`, `authorCreate`, `uploadAvatar`, `cachePurge`,
`auditExport`, `parseAndSave` — camelCase-token matching, a
mutation-verb token means handler, while known pure middleware
such as `validateBody`/`csrfProtection`/`upload.single` before a
gate still counts), inline next-calling functions that mutate
first (`async (req, res, next) => { doPay(); next(); }`), spread
handler arrays (`...[payHandler, requireAdmin]`), and a gate that
runs only after a recognisable mutation (`await doPay();
requireAdmin(req)`). The same holds for destructured/member/
object/array-assigned predicate results left unchecked
(`const {ok} = isAdmin(req)`, `req.ok = isAdmin(req)`),
predicate `.then`/`.finally`, a mutation in `try`/`finally`
or in `catch` (even followed by `throw`),
`.then(onOk, onErr)` with a mutating error handler,
`.then().catch(mutate)`, `Promise.allSettled`/`any`/`race`
and `Promise.all(...).catch(swallow)`, a gate defined and
never invoked, reassignment of the checked result
(`ok = true`, `ok = checkOther(req)`), inverted assignments
(`const ok = !isAdmin(req)` / `=== false` checked as `!ok`),
`console.assert`, and discarded `console.log(isAdmin(req))` /
`!isAdmin(req);` / `isAdmin(req) === true;` / comma
expressions. Predicate-scoped: throwing gates
(`requireAdmin(req)`) still count bare and through
`.then(success)`. Checked/blocking forms of each still
classify. A gate that calls `next()` exactly on the
denied path is likewise no gate: `req.user || next()`,
`!req.user && next()`, `req.user ? verify() : next()`,
`if (user) verify(); else next()`, and the same
expression assigned (`const x = req.user || next()`)
proceed for the rejected request, as do `yield next()`,
`throw next()`, a template interpolation or `eval`
string that calls it, `with ({ f: next }) f()`, a class
constructor that calls it, `next.call.call(next)`,
`[next][0].call(null)`, a `new Map([[k, next]]).get(k)()`
read, `for (const f of new Set([next])) f()`,
`Object.keys({ f: next }).forEach(k => ({ f: next })[k]())`,
decided function-value guards (`typeof next ===
'function' && next()`, `'call' in next && next()`,
`next.length >= 0 && next()`, `~0 && next()`), and
`new Promise(r => r(next()))`. Evaluated and respelled
forms likewise never gate: `[next()].length`,
`({x: next()})`, `Array.from([next], f => f())`,
`next['call'](null)` and `next?.["call"]?.(null)`,
`new Proxy(next, {})()`, `Object.freeze(next)()` /
`Object.seal(next)()`, `[next].slice()[0]()` /
`[next].concat()[0]()`,
`new Set([next]).values().next().value()`,
`({["f"]: next}).f()`, a class static block
(`class A { static { next(); } }`),
`Reflect.construct(next, [])` (including through a
bound alias), `new Function("next", "next()")(next)`,
`eval("next")()`, `Function.prototype.call.call(next)`,
and `await Promise.resolve(next())`. The same holds
for an effect-free statement beside `next()` — a
literal/template/regex/object/array expression
(`"hello"; next();`, `` `hi`; next(); ``,
`/re/; next();`, `({}); next();`, `[]; next();`),
a bare reference/member read, or a function/class
definition checks nothing, exactly like `123;` —
for an assignment-expression call
(`(x = next)()`, `[x = next][0]()`), a class-method
invocation (`class A { m() { next(); } }
new A().m();`, the static/getter/field spellings),
a Proxy whose apply trap calls through
(`new Proxy(next, { apply(t) { return t(); } })()`)
or a revocable proxy (`Proxy.revocable(next, {})
.proxy()`, through an alias or destructuring), a
copying-array container read
(`[next].toReversed()[0]()`, `toSorted`, `with`,
`toSpliced`, `reverse`, `sort`, `fill`), and a
Function/eval alias (`const F = Function;
F("next()")();`, `const E = eval; E("next()");`,
`globalThis.Function("next()")();`,
`const { Function: F } = globalThis; F(...)();`).
Denied-path aliases keep their meaning through
computed/optional/destructured spellings too
(`if (!req["user"]) next();`,
`const u = req?.user; if (!u) next();`,
`const { user: u } = req; if (!u) next();`). Decided
conditions (`JSON.parse("{}") && next()`,
`if (1 === 1) next()`, `if ("a" === "a") next()`) and
denied-path aliases (`const ok = req.user;
if (!ok) next()`,
`if (typeof req.user === "undefined") next()`) proceed
for the rejected request too. The checked mirrors
(`if (req.user) next()`, `req.user && next()`,
`!req.user || next()`, `false ? next() : verify()`)
still classify. An invoked selection that may pick
`next` likewise never gates (`(x ??= next)()`,
`(x ||= next)()`, `(x &&= next)()`,
`(a ? next : verify)()`, `(a || next)()`,
`(a && next)()`, `(a ?? next)()`, destructuring
assignment `let x; [x] = [next]; x();` /
`({ x } = { x: next }); x();`), while a selection
decided by auth presence stays checked
(`(req.user ? next : verify)()`). Class inheritance,
private methods, and prototype assignment carry the
member they name (`class B extends A {} new B().m()`,
`class A { #m() { next(); } go() { this.#m(); } }`,
`A.prototype.m = () => next(); new A().m();`).
Denied-path aliases include optional subfields,
concatenated computed keys, and reflective reads
(`if (!req.user?.id) next();`,
`if (!req["us" + "er"]) next();`,
`const u = Reflect.get(req, "user"); if (!u) next();`).
Copying containers keep their elements
(`[[next]].flat()[0]()`,
`[next].filter(() => true)[0]()`,
`[next].map(x => x)[0]()`, `[next].splice(0)[0]()`),
effect-free word operators check nothing beside
`next()` (`"x" in y; next();`, `x instanceof y;
next();`), and indirect code execution runs the code
it names (`(0, eval)("next()")`, `eval?.("next()")`,
`Function?.("next()")()`,
`Reflect.construct(Function, ["next()"])()`,
`Function.call(null, "next()")()`,
`eval.call(null, "next()")`,
`(() => {}).constructor("next()")()`,
`next.constructor("next()")()`, async/generator
constructor chains,
`require("vm").runInThisContext("next()")`).
`(verify(), next)()` is the checked mirror of
`verify(); next();`; `(send(), next)()` and
`(next(), verify)()` still proceed. Member logical
assignment (`o.f ??= next; o.f();`, `||=`/`&&=` alike),
parameter and destructuring defaults
(`function f(cb = next) { cb(); } f();`,
`let [a = next] = []; a();`, `let { f = next } = {};`),
nested/rest destructuring (`let [[a]] = [[next]];`,
`let { x: { y } } = { x: { y: next } };`,
`const [...r] = [next]; r[0]();`), a proceeding class
constructor (`class A { constructor() { next(); } }
new A();`), prototype definition
(`Object.defineProperty(A.prototype, "m",
{ value: () => next() }); new A().m();`,
`Reflect.set(A.prototype, "m", () => next());`),
denied-path presence probes (`if (!req.user.id)
next();`, `if (!req.headers.authorization) next();`,
`if (!("user" in req)) next();`,
`if (!Object.hasOwn(req, "user")) next();`),
search/copying container reads
(`[next].flatMap(x => [x])[0]()`,
`[next].find(() => true)()`, `findLast` alike), bound
and destructured code execution
(`Function.bind(null, "next()")()()`,
`eval.bind(null, "next()")()`,
`const { runInThisContext } = require("vm");
runInThisContext("next()");`,
`setTimeout("next()", 0)` / `setInterval` string code,
`Reflect.getPrototypeOf(() => {}).constructor
("next()")()`, `Object.getPrototypeOf(async () => {})
.constructor("next()")()`,
`import("vm").then(m => m.runInThisContext
("next()"))`), and an effect-free predicate selecting
`next` (`("x" in y) || next();`,
`!("x" in y) && next();`) likewise never gate; the
checked mirrors (`verify(), next(), verify();`,
`function f(cb = verify) { cb(); } f(); next();`,
`[verify].find(() => true)(); next();`) still
classify. Gate-body analysis is budgeted (step,
recursion-depth, logical/ternary-chain,
literal-length, member-chain, and comma/operand
caps): deeply nested if/try statements, long
`&&`/ternary/concatenation chains, deep bracket
nesting (2000 parentheses around a call), long
template-interpolation runs, a string/template/regex
literal of thousands of characters beside `next()`,
an `x.y.y.y…` member chain of thousands of reads, and
a long array/object literal beside `next()`
(`[1, …×5000]; next();`, `({ a: 1, …×10000 });
next();`) that exceed the budget fail closed to
`review-required` with a named analysis gap, never
`authenticated` and never a crash.
Framework session auth in the handler — NextAuth
`auth()`/`getServerSession()`, Clerk `auth()`, Supabase
`auth.getUser()` — classifies `authenticated` only
with an explicit guard on the bound result that
returns a 401 or throws before the mutation
(`if (!session) return res.status(401).send()`);
the bare call, a send-without-return guard, or a
guard after the mutation stays `review-required`.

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
inspected, unreadable/oversized files, symlinked directories and
symlinked source files — each named in `gaps`) · `64` invalid usage. A checker that inspected zero
items fails incomplete, never passes.

### Honest limits

The JSON carries a `limits` array; in short: this is a heuristic over
source text, not a parser. Dynamic or generated registration can be
missed (including dynamic Fastify `route({ method, url })`
objects — literal method/url objects are detected — routes
registered through project-specific wrappers, and MCP write tools
whose names carry no write verb or annotation); Nest
`@Controller()` literal and array prefixes are resolved from the
last prefix seen in the file — each array prefix
(`@Controller(['admin', 'internal'])`) is inventoried, dynamic
prefixes are named `<dynamic>`, and controller-level guards in
another file are not resolved; multiline registrations
(`router.route('/x')` chained on the next line, a receiver or
method split across lines, `app.post` with the path on the next
line) and bare `scheduleJob(...)` are detected; mounting
(`app.use(router)`) is not traced; auth enforced in another file
is invisible; test files, fixtures, vendored/build output, symlinked
directories and source files, and secret-named files are not
inspected (symlinks are named gaps); sensitive
reads match a keyword list. JS/TS, Python, Astro frontmatter,
and Svelte/Vue `<script>` blocks are scanned:
server-language files in other languages (Go
`http.HandleFunc`, Ruby/Rails, PHP, Java, Rust, …) beside clean
JS are **named gaps** (exit 10), never a clean pass — trace
those handlers manually. Treat the inventory as the starting map
for tracing, and record anything it could not see as a coverage
gap — missing is not clean. Framework detection is likewise
name/shape based: dynamic or generated registration, GraphQL SDL
type definitions (not resolvers), and resolvers/procedures
assembled through variables, spread, or differently named
framework wrappers can be missed — when a framework is present
but no framework entry point appears, trace that surface by hand
and record it as a coverage gap. Mutation-before-gate recognition
is name-token based, so an opaquely named mutation before a gate
can still be missed.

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
