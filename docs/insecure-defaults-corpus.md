# Insecure-defaults corpus and domain checklists

Loupe's domain knowledge used to live only as prose checklists, which
drift: a category gets added to a skill, the patterns an agent greps
for stay in its head, and the examples rot. This slice gives one
domain — insecure defaults — a corpus architecture where the three
artifacts must agree, and adds the bypass/dimensional/serialization
references the other domain skills were missing. All wording and
patterns are Loupe's own; see NOTICE for the idea sources.

## The corpus: three artifacts, one category set

`skills/review-insecure-defaults/` holds, per category:

| Artifact | Contents |
|---|---|
| `SKILL.md` workflow table | One row per category: what to sweep for, pointer to the reference |
| `seed-patterns.json` | Candidate regex patterns per category, each with a note saying why a hit is a candidate, plus the category's primary CWE |
| `references/<category>.md` | Report-when / Skip-when, a vulnerable example, a secure example, the sink the verifier must cite |

Categories are derived for TS/Node/Mongo/MCP stacks:
`env-fallback-secrets`, `hardcoded-default-secrets`, `cors-wildcard`,
`auth-open-by-default`, `debug-and-dev-bypass`,
`tls-verification-off`, `cookie-session-defaults`,
`registration-privilege-defaults`, `network-bind-exposure`,
`security-controls-disabled`, `mongo-mcp-permissive-defaults`.

`scripts/corpus-check.js validate` proves the triple agrees:

- the category sets in workflow rows, seed JSON, and reference files
  are identical (drift in any direction is named);
- every pattern compiles, has a slug id and a note, uses no
  stateful `g`/`y` flags, and stays inside the
  catastrophic-backtracking bound: a quantified group containing
  a quantifier or an alternation at any nesting depth
  (`((a+))+$`, `(a|aa)+$`, `(a?)+$`), backreferences, and two
  overlapping unbounded quantifiers in one run (`a*a*b`,
  `.*.*x`, `\w*\w*x` — two already hang) are rejected. Groups
  are not opaque: inner unbounded atoms flatten into the
  enclosing run per branch, so `(?:a*)(?:a*)b`, `a*(?:a*)b`,
  `.*(?:x.*)y`, and `(?:.*)(?:.*)y` reject like `a*a*b` /
  `.*x.*y`, and class escapes decode (`[\x61]*a*b`,
  `[\u0061]*a*b`, `[\141]*a*b` are `[a]*a*b`; in-class `\b`
  is backspace and `\cA` is `\x01`, so `[\b-\x7f]*a*b`,
  `[\b]*\x08*b`, and `[\cA]*\x01*b` reject; `\u{...}` does
  not decode — patterns compile without the `u` flag, so
  `[\u{61}]` is the class `{u,{,6,1,}}` and `[\u{61}]*u*b`
  rejects while `[\u{61}]*a*b` is legal). A
  required separator pins a run only when disjoint from it
  (`\w+\s+\w+` and `\s*(?:x.*)y` are legal, `.*x.*` and
  `a*aa*` are not); a separator inside a skippable group pins
  nothing (`a*(?:b)?a*` rejects); an
  optional atom pins nothing, so `\s*\[?\s*` is rejected and
  the bounded `\s*\[?\s{0,64}` is the legal idiom (a finite
  bound ≤64 is a constant partition count; shipped seed bounds
  use `{0,64}`, including the env-name suffix and the
  `\w{0,64}(secret|…)\w{0,64}` variable-name shapes). Overlap is
  case-insensitive under the `i` flag; at most 12 unbounded
  quantifiers per pattern. Unquantified repetition of an
  ambiguous alternation is bounded too: more than four
  `(?:a|aa)`-shaped groups in one run (separated only by optional
  atoms or overlapping separators) reject, because spelling the
  repetition out partitions a run exactly like `(a|aa)+`; a
  required disjoint separator between groups pins each one and
  resets the run, and disjoint branches (`(admin|owner)`) never
  count. This is a bound, not a proof of
  safety: a pattern inside it can still be slow on adversarial
  input, just not by these shapes. Patterns are
  auditor-authored probes — merge overlapping quantifiers into
  one rather than argue disjointness;
- every reference has Report-when / Skip-when / Vulnerable / Secure
  sections;
- the vulnerable example matches at least one of its category's seed
  patterns and the secure example matches none — so seeds cannot
  silently broaden until they flag the secure shape, and references
  cannot drift away from what the sweep actually looks for.

Exit codes follow the shared checker contract: 0 agrees, 1 drift,
10 corpus unreadable (abort — categories are never guessed from
memory), 64 invalid usage. `node scripts/corpus-check.js --self-test`
exercises the shipped corpus plus planted/clean fixtures.

## The sweep: collect unclassified, then refute

```bash
node scripts/corpus-check.js validate
node scripts/corpus-check.js scan --root . \
  --derived .loupe/derived-defaults.json \
  --out .loupe/default-candidates.json
```

Collection assigns no severity and no verdict. A candidate is a
pattern hit at `category:file:line` (the dedup key end to end),
tagged `production` or `test-or-example`, carrying pattern ids only —
raw matched text is never emitted, because a hit may sit on a secret
literal. Exit 1 means candidates were collected (not that findings
exist); exit 10 means the sweep is incomplete.

**Derived stack patterns are required.** Seed patterns cover generic
shapes; a target's defaults live in its own config shapes (framework
config objects, env schema, MCP tool registration, Mongoose schema
options, feature-flag defaults). The auditor derives patterns for
those shapes and passes them with `--derived`:

```json
{"patterns": [{"category": "auth-open-by-default",
               "regex": "allowGuestCheckout\\s*:\\s*true",
               "note": "guest checkout defaults on in this stack"}]}
```

Missing or empty derived patterns are a named coverage gap
(`derived-stack-patterns`), recorded in `not_inspected`/gaps — the
sweep is partial, never clean. One trivial pattern does not
satisfy the requirement either: a derived pattern that matches
nothing (`(?!)`-style empty language), matches the
empty string (`.*`), or carries fewer than four literal
characters (`x`) is rejected as invalid input (exit 64) — it
must match a witness synthesized from the pattern itself. An
`example` line is checked too (it must match), but it never
waives the trivial/literal/witness checks: regex `a` with
example `aaaa` is still trivial. The scan probes line by
line, so a derived pattern that names a newline (a regex
joining two lines, or a multiline `example`) can never fire:
it is rejected as invalid input (exit 64) with guidance to
rewrite it as a single-line pattern with a single-line
example, instead of satisfying derived-stack coverage while
matching nothing. A generic literal does not satisfy it
either (`abcd`, `test`, `password`, `a+b+c+d+`, `[a][b][c][d]`):
a derived pattern must be stack-shaped — a config-key, env-key
(`JWT_SECRET`), assignment, call, or dotted-path shape, or a
longer specific literal (12+ contiguous characters, or an 8+
identifier with camel/underscore/digit structure). A malformed
derived file is
invalid input (exit 64); an unreadable or drifted corpus aborts
the scan with zero candidates (exit 10) rather than sweeping
from memory. The scan covers JS/TS plus Python, Ruby, Go, Java,
PHP, shell, ini/cfg/conf, XML, Terraform, SQL, properties, and
named files such as `Dockerfile`, `Makefile`, and `Jenkinsfile`
(with the usual file/byte caps); code-like files outside that
set (including `.html`, `.jsonc`, `.mdx`, `.hcl`, `.json5`,
`.plist`, `web.config`, `*.yaml.bak`, `*.js.map`) are named
gaps, never silently unscanned. Skipped `vendor/`, `dist/`,
`build/`, `out/`, `.next/`, `coverage/`, `.turbo/`, and
`.cache/` trees — which can carry shipped first-party
defaults — are named gaps too, as are declaration files
(`.d.ts`); only `.git/`, `node_modules/`, and `.loupe/` are
excluded by design. Zero inspected files, symlinks, unreadable files, and
scan caps are gaps, as with the other Loupe checkers.
Secret-named files (`.env*`, key material) are never read, and
the skip is named as a gap. Corpus and `--derived` reads are
bounded (1 MiB) and refuse symlinks.

## The refuting verifier

Each candidate starts **refuted** and must earn its way out. The
verifier (not the collector, where the host allows) runs the killing
steps in order and stops at the first kill:

1. **Reachable in production?** Test/example/dead/unshipped code is
   killed, with build/packaging/entry-point evidence.
2. **Is the insecure value the one that runs?** A later override or
   a schema that rejects the fallback kills it, cited file:line. An
   env-dependent override is step 5, not a kill.
3. **Actually insecure?** Matched against the category reference's
   Skip-when list with evidence (wildcard CORS on public
   credential-free data, `0.0.0.0` on the public container port,
   `strict: false` in a TypeScript config).
4. **Reaches a security decision?** The value is traced to its sink
   and the sink is cited: signature check, credentialed CORS
   response, TLS peer, `Set-Cookie` attributes, role written at
   signup, scope check an MCP write tool passes. No sink, no finding.
5. **Deployment always supplies the variable?** Lowers severity,
   **never refutes** — preview environments, renamed secrets, and
   self-hosted installs take the fallback branch, and a fallback
   secret in source is known to every reader of the repo.

An incomplete trace is refuted as incomplete; if the missing answer
lives in uninspected code, that is also a coverage gap and the run
is partial. Survivors are reported with the category CWE and the
cited sink; a family of sites is reported once with every location,
and fixes get the variant sweep.

## Domain checklists added alongside (P2-10)

References under the relevant `review-*` skills, each with
report/skip bars in Loupe's own words:

| Reference | Covers |
|---|---|
| `review-business-logic/references/dimensional-money-units.md` | Money/time unit propagation: paise↔rupees, NAV×units, %/bps/fraction, ms/s; planted-bug fixture (must flag) + clean control (must not). Deliberately not scripted — unit semantics are not regex-decidable; the fixture pair is the eval control for any future script |
| `review-privacy-ops/references/secret-serialization.md` | Secrets leaking via whole-object serialization: JSON responses, logs, errors, tracing spans, MCP results, ORM `toJSON`; allowlist DTOs over denylist redaction |
| `review-authz/references/bypass-patterns.md` | Parent-resource IDOR; session-revocation gaps (logout/password/role change vs issued credentials) |
| `review-api-surface/references/bypass-patterns.md` | Webhook HMAC plumbing (raw body, empty secret, replay); Mongoose mass assignment |
| `review-frontend/references/bypass-patterns.md` | Indirect XSS: URL schemes, Markdown, SVG, `postMessage`, embedded game/iframe content |
| `review-injection/references/bypass-patterns.md` | Archive extraction (ZIP-slip, link entries, caps) |
| `review-injection/references/source-control-and-framework-mitigations.md` | Server- vs attacker-controlled source table; framework-mitigated patterns for TS/Node/Mongo/React/Phaser — flag the escape hatch, not the pattern |

## Limits

Seed patterns are line-shaped heuristics over source and config
text, not a parser, and derived patterns are held to the same
line shape (newline patterns are rejected, above): multi-line
config objects, computed defaults,
and defaults inherited from library versions are found by the
derived patterns and the verifier's trace, not by seeds alone. A
clean scan means "no seed or derived pattern hit in the files
inspected", and the report says exactly that. Files named
`seed-patterns.json` are treated as corpus data and not inspected,
secret paths (the shared `isSecretCitationPath` definition:
`gh/hosts.yml`, `google-services.json`, `vault.json`, `.aws/`
and other secret directories) are never read or descended, and
lines longer than 20,000
characters are probed only up to the cut (recorded as a gap).
Patterns are executed as regular expressions, so a corpus or derived
file is trusted input: only run patterns you or the auditor wrote,
never patterns supplied by the repository under review.

Scan coverage honesty: template/config/text files outside the scan
extension set (.ejs/.hbs/.handlebars/.pug/.jinja/.jinja2/.twig/
.erb/.jsp/.asp/.aspx/.coffee/.litcoffee/.inc/.php5/.pyi/.rbw/
.psm1/.psd1/.txt/.md, `.dockerfile`/`.mk`/`.cmake`/`.sbt`/
`.cr`/`.wat`/`.pyw`/`.ipynb`/`.lock`/`.sum`/`.mod` (`go.mod`),
editor backups (`a.js~`, `a.js.orig`), `schema.prisma`,
`.nix`/`.bzl`/`.star`, key material (`.agekey`/`.asc`/`.gpg`),
extensionless `config`, `app.config`, `a.sh.txt`), `third_party/`/`tmp/` trees, and
nested `node_modules/`/`.git/`/`.loupe/` trees
are named gaps beside a clean file — only the root copies of
those trees are excluded by design.
