# Changelog

## Unreleased

- Add /loupe-design greenfield to create new architecture proposals from product briefs and constraints, including requirement traceability, architecture options, decision records, assumptions, readiness, validation and implementation planning.
- Extend System Design host validation and report-manifest validation for greenfield designs; CI fixtures do not invoke an LLM or claim to prove design correctness.
- PR #19 round-4 fixes: scanner-leads judges the raw
  `--root` spelling before resolving it, so `link/../real`
  no longer launders an intermediate link in any scanner
  root command (gate included); validate-system-design-report
  refuses a symlinked `--repo` like every other checker;
  design decisions/baseline refuse `--dir`/`--debt`/
  `--baseline` paths outside the root that traverse an
  intermediate symlink; descriptor-named pairs
  (`secretName`/`tokenType`/`authMethod=<secret>`) redact
  secret-shaped values while descriptor controls stay
  readable, encoded names (`%74oken=`) and double-encoded
  separators (`token%253D`, `token%252F`) redact, and short
  credential pairs (`code=12345`, `token=abc`, `otp=123`)
  redact; dated files (`report2024final.pdf`,
  `invoice20240115.pdf`, `backup20240101.tar.gz`), a 40-hex
  commit SHA, numeric ids, UUIDs, and long dictionary words
  stay readable while secret segments (12-13 char dotted
  stems, punctuation tails `:!|*~`, bracket openers) redact;
  semgrep tripwire keeps `state: California`,
  `code: NotFound404`, `author:`/`tokenize:` substrings, and
  report/SHA messages valid while rejecting `otp: 123456`,
  `signing key: <v>`, a 7-char `token:`, and residual
  `<token><v></token>` / `token%3D<v>` / `token\<v>` /
  `token -> <v>` / `token|<v>` forms; one-line Nest routes
  are not gated by a preceding `requireAuth();`, two
  controllers on one line keep their prefixes, and empty
  `@UseGuards()` is not a gate; ADR negation scopes
  `neither D-1, D-2` to both ids while `not D-1 and D-2`
  names D-2, and `excludes`/`other than`/postposed
  `excluded`/`(not covered)`/`is not covered` name nothing;
  tsconfig diamond `extends` merges the common parent once
  so branch overrides survive. The root-guard pin now
  covers every root-taking CLI with the laundering
  `link/../real` spelling.
- PR #19 round-3 fixes: `symlinkedRoot` walks the spelled
  path so relative `../link/sub` refuses, and every checker
  CLI claiming symlinked-root refusal adopts it (baseline,
  design, boundaries, and security-model included; on macOS
  pass `/private/tmp/...` or `$(realpath .)`, not
  `/tmp/...`); design baseline create mirrors baseline.js
  incompleteness (ghost `reviewed_paths` refuse 64, other
  incompleteness exits 10 unless `--allow-incomplete`);
  URL redaction is one shared lib pass (credential pairs by
  name token, short keyword-segment values, bare segments
  however punctuated, multi-dot stems, encoded/backslash
  spellings) with terminal-route controls
  (`/auth/callback`, `/state/california`) readable;
  compound/XML `state` values redact; octopus combined
  diffs parse per parent column; semgrep tripwire rejects
  backtick/colon/URL/`is`/`=>` credential forms while
  `auth: enabled123` and `?code=example1` stay valid; ADR
  negation scopes to its clause (`neither/nor`,
  `unrelated to`, `n/a` name nothing, `not D-1, D-2` names
  D-2); one-line Nest controllers inventory and disabled
  gates (`requireAuth(false)`) classify review-required;
  tsconfig `extends` array form merges with the same guards
  (package extends stays a named gap).
- PR #19 round-2 fixes: pre-check parses combined (`diff --cc`)
  hunks after their own `---`/`+++` header pair instead of
  dropping ` +`/`++`/`+ ` added lines; fabricated coverage no
  longer validates complete on sibling surfaces (baseline
  create/check verify `reviewed_paths` against `--root`;
  validate-findings, findings-to-sarif, and the scanner-leads
  gate take `--root` and otherwise downgrade a covered ledger
  to partial/unverified, exit 10, percentage `null`);
  scanner-leads descriptor stash captures unquoted matrix
  params and redacts protocol-relative userinfo, credential
  path segments, and secret-shaped `state`/`nonce`/`oauth_state`/
  `pkce` assignments; supply-chain `redactUrl` aligns credential
  pair names and redacts dotted/JWT segments and secret-shaped
  bare fragments; semgrep tripwire rejects unquoted credential
  assignments, `Authorization: Token`, and URL credential
  params; `symlinkedRoot` judges every existing component;
  boundaries judges tsconfig `extends` secret checks on the
  realpath too; a negated ADR `Findings:` label names nothing;
  `publicKey=ssh-ed25519` stays readable and
  `scanner-leads.js gate --help` prints gate usage.
- PR #19 round-1 fixes: system-design reports with zero inspected files no longer pass outside greenfield and the design object is greenfield-only with unknown-field rejection; scanner-leads descriptor stash redacts URL-embedded secrets and publicKey blobs; coverage refuses a covered verdict without `--root` (skills now pass it); pre-check attributes plain multi-file diffs per file; boundaries guards the tsconfig extends chain and the package.json main/module probe; supply-chain URL redaction covers matrix params, bare token segments, and passwords containing `@`.

### Breaking changes (read before upgrading)

This unreleased stack deliberately tightens contracts; each item
below can change exit codes or invalidate previously accepted input:

- **Exit code 64** is now the invalid-usage/input code across all
  checker CLIs (was 1/2 in places); recorded coverage gaps exit 10.
- **Install malformed `hooks.json` exits 64** (was 1): JSONC
  comments/trailing commas, a non-object config, `hooks` not an
  object, or a `hooks.<event>` that is not an array is invalid
  input to fix and re-run (nothing is changed); other install
  refusals/failures stay exit 1.
- **Contract-diff malformed root schema is invalid (64)** even
  when the root schema is only added or removed beside a
  `$defs`/`definitions`/`schemas`/`components.schemas`
  container (was classified schema-added/removed); a named
  schema literally called `(root)` beside a root schema is
  likewise invalid (duplicate name).
- **Owners must be named people**: team/crew/org/company/
  role-title/placeholder owners (Payments Team, Acme Corp,
  Chief Technology Officer, todo) are invalid; a team may
  be named only beside a named person.
- **Design acceptance**: accepted-tradeoff must link an
  accepted, non-superseded ADR naming the finding;
  deferred-debt requires a live debt-register entry with
  `findingIds`, substantive title/interest/trigger and a
  due date inside the horizon (5 years with a substantive
  trigger); past-due open debt is overdue.
- **Symlinked `--root`** (any existing component, final or
  intermediate — `link/sub` and relative `../link/sub`
  included) is refused (64) by every checker CLI; pass the
  real directory (on macOS `/private/tmp/...` or
  `$(realpath .)`, not `/tmp/...`).
  validate-system-design-report's `--repo` is refused the
  same way. (Rounds 2-4 tightened this: intermediate
  components were allowed, then sibling checkers judged
  only the final component, then a resolved spelling
  laundered `link/../real`.)
- **pr-ledger convergence**: source/secret/executable
  ignored files inside artifact trees are named gaps
  (canonical bundle output excepted).
- **Install** refuses compound hook commands with an
  uninspected segment and vendor code reaching outside
  the vendored tree in any loader spelling.
- **Eval ablation** `delta.triggerRate` is `null`
  (without-skill trigger expectation is N/A); identical
  findings give all-zero deltas and no flips.
- **SARIF ruleIds gained a confidence suffix**
  (e.g. `loupe/authz-29ba2f/high-confirmed`); code-scanning alert
  identity changes once on upgrade.
- **Tiered proof is validator-enforced**: CRITICAL/HIGH `confirmed`
  findings without a bounded `poc`/`pocWaiver`, and MEDIUM/LOW
  `confirmed` without a `trace`, are now invalid — old findings.json
  files may fail validation until proof is recorded.
- **Unknown fields are rejected** in findings/baseline/design/
  coverage/ledger/snapshot/report documents (previously ignored);
  exporters pick known fields only.
- **Expiry horizon**: every expiry (outcome, design acceptance,
  allowlist, controls, security-model review-by) must be ≤2 years
  out (design-debt due dates use the horizon above); far-future expiries (e.g. 2999) are invalid, and expired
  outcomes export to SARIF unsuppressed.
- **CLI convention**: `--help` exits 0, `--flag=value` works,
  duplicate flags and `--self-test` with extra args exit 64, and a
  value flag followed by another flag is rejected (use
  `--flag=value` for values starting with `--`).
- **Coverage**: a ledger with zero covered units is partial
  (`no_covered_units`) unless `--allow-no-covered` is passed.
  A ledger with covered units invoked without `--root` is
  refused (64) by `coverage.js`: no covered verdict on
  unverified `reviewed_paths`; pass `--root <repo>` (the
  audit/pr/review skills now do). Round 2 extends the rule to
  every sibling surface: `baseline.js create` refuses ghost
  `reviewed_paths` (64, nothing written) and `check` gaps on
  them (10); `validate-findings.js`, `findings-to-sarif.js`,
  and `scanner-leads.js gate` accept `--root <repo>` — with
  ghost paths they exit 64, and without `--root` a covered
  ledger is partial/unverified (exit 10, percentage `null`),
  never complete/clean/100%. Callers that gated or exported
  without `--root` and read exit 0 will now read 10 until
  they pass it.
- **System-design report**: zero inspected files fails
  validation in existing/proposed/compare at every depth;
  a `design` object outside greenfield is rejected, and
  unknown fields inside the greenfield design subtree are
  rejected.
- **Scanner redaction**: a blob under `publicKey` redacts
  (only descriptor shapes stay readable), and query/fragment/
  matrix/userinfo secrets inside descriptor URL values
  redact while the base stays readable.
- **Design baseline**: any expiry extension or acceptance-status
  change vs the baseline un-knows the finding (no silent renewal,
  including accepted→deferred flips); gaps make `design.js baseline
  check` exit 10.
- **PR ledger**: broad scope globs (`**`, `**/**`, `*/**`, `*`) are
  gaps, HIGH+ entries cannot be `blocking: false`, and deferral
  headers now say NOT fully converged.
- **`--run-fitness` requires `--i-trust-this-repo`** (it executes
  repo scripts; scrubbed environment, loud warning).
- **Backdated `--now`/`--today` are refused**; **eval ablation**
  earns context only when an effectiveness axis improves and no
  gating axis (trigger/detection/safe) regresses — passRate never
  gates, a trigger-only gain earns nothing (a ceiling-equal axis
  is neutral); **boundaries** `cycles: false`,
  broad allowlists (either side matching everything, a whole
  tree on either side, or an entry covering a whole rule on
  either side — slash-free patterns match anywhere), and
  exclude/include-of-target are gaps, never clean;
  **scanner-leads `config-audit`** exits 10 while configs outside
  the audited list are uninspected (never clean), and
  **fitness `npm`/`script:`/`reference:` checks** under
  `--run-fitness` are not-executed (exit 10) — only
  `command: node <script>` executes; **contract-diff** opening `additionalProperties` on
  output is breaking; **supply-chain** OSV matching now honors
  ecosystem and event order (some previously matched advisories no
  longer match, some reintroduced-range ones now do).
- Invalid-input exit codes in the system-design report validator
  moved 1→64 (validation failure stays 1).
- **pr-status duplicate cleanup**: when several own
  status comments exist, all but the PATCHed one are
  deleted (best-effort; failures are reported in
  `cleanup.failed` and on stderr, never silently).
- **Cursor hooks**: only anchored home/system/brew/scoop
  node layouts are recognized as own and stripped on
  install/uninstall; foreign pathed-node commands
  mimicking the Loupe layout are NOT recognized and
  survive — check for duplicates after reinstalling from
  a moved checkout.
- **Sync adapters** refuse stub/non-body rulesets
  (TODO/lorem/placeholder heads, fenced stubs, bare
  pipe-to-shell) with 64 instead of syncing them.
- **Design debt horizon**: a 5-year due-date backstop
  requires a substantive trigger (see
  docs/design-findings.md); thin triggers cap at 2 years.
- **pr-ledger canonical exception** is a closed grammar:
  suspicious-token or non-canonical files inside artifact
  trees are named gaps even under `dist/`/`build/`.
- **Baseline markers and PoC existence**: secret files now
  record `secret:present:<mode>` (was `secret:present`) and
  every directory records a `dir:present:<mode>` entry, so
  a chmod on a secret file or directory — and an added
  empty directory — is a detected change. A crafted
  baseline that puts a content hash on a secret path, or
  the secret marker on a non-secret path, is invalid.
  `baseline.js create` refuses a finding whose `poc`
  artifact does not exist as a regular file in the repo
  (missing, symlinked, or under a symlinked directory;
  the path is redacted in the error), and
  `variant_query.filesScanned` must be an integer 1–40
  for either outcome (0 was accepted; a sweep that scanned
  zero files is no sweep). **One-time re-baseline churn:**
  the first `check` against a pre-upgrade baseline reports
  every directory as added and every secret marker as
  changed; re-create the baseline once after upgrading
  instead of treating that churn as new findings.
- **Install child-process allowlist is exact**: vendored
  hook code may spawn only the exact command spellings,
  argv templates, and spawn options in
  `docs/vendor-ponytail.md` (git/ps/cp/powershell.exe/
  `process.execPath` shapes). A Ponytail bump — or a
  locally modified vendor tree — that changes any call
  shape is refused at install until the allowlist, that
  doc, and its tests are updated together; there is no
  override flag.
- **Scanner custom and generic configs are audited**:
  `config-audit` and `ingest` now also discover custom
  scanner configs (scope and workaround in
  `docs/scanner-leads-fp-loop.md`); a broad exclusion in
  one (e.g. `custom-scanner.yml`) trips the gate
  (exit 1) exactly like one in `.semgrep.yml`. Discovery
  also sweeps generic root/one-level-down YAML/TOML and
  root-level JSON configs, not only scanner-named files,
  so a broad exclusion-shaped entry in a generic config
  trips the same gate even when the file was never a
  scanner config. Known non-scanner basenames (codecov,
  dependabot, compose, mkdocs, and kin) are excluded
  from that generic sweep; an unknown generic config can
  still false-positive — tracked in Known limitations
  below; narrow the entry, there is no override flag.
- **Security-model policy parsing**: exclusions, invariants,
  and accepted risks inside HTML comments or `<details>`
  blocks, and under negated headings ("Not exclusions"),
  are not policy and suppress nothing — nor are ones
  hidden in `<template>`/`<script>` blocks or a hidden
  element (`<div hidden>`, `display:none`), including
  multiline/nested blocks and proposed/draft/pending/
  formerly headings. Qualifier/revocation tokens negate
  the scope, category, or confirmation they qualify
  (one shared token set with `outcomeScope`: "category:
  authz — excluded", "`src/a.js` was covered" resolve
  nothing). A bare scope name (`Scope: admin`) is a path
  restriction, never dropped to category-only, and
  category forms `category=authz`, ``category=`authz` ``,
  `category=""`, and `category: -` parse as restrictions
  (an empty category is unresolved, not path-only); in a
  nested model a bare filename scope resolves beside the
  model (`auth.js` in `src/SECURITY_MODEL.md` is
  `src/auth.js`, not the root file); an anchored glob
  scope (`src/admin/**`) matches, an unanchored glob
  (`**/*.js`) is unresolved. Models relying on the old
  reading lose that suppression on upgrade. Details:
  `docs/security-model.md`.
- **Eval fixtures and ablation model**: a fixture with
  any hardlink — any second link name for its inode,
  whether another fixture (same case or another case), a
  `case.json`, the skill's own files, or any file outside
  the case — is invalid (exit 64); fixtures must be
  independent files, the only name for their inode. An
  ablation whose with/without runs record different
  `run.model` values is a named gap (exit 10) and earns
  no context, however positive the delta; a missing or
  empty `run.model` on either side is the same named gap
  and likewise earns nothing (an unrecorded model cannot
  prove the delta compares one model) — record the model
  on both runs and re-run both sides on one model.
- **Coverage placeholders and secrets**: `FIXME` is a
  placeholder marker exactly like `TODO`, anywhere in a
  coverage unit's `surface`/`trust_boundary`/`reason`,
  its `reviewed_paths`, or a check's
  `invariant`/`method` — such a ledger is invalid, not
  covered. Secret-shaped values (live-key shapes, bearer
  tokens, credential assignments, credential URLs)
  pasted into `surface`/`trust_boundary` or a check's
  `invariant`/`method` are likewise invalid, and
  `reviewed_paths`/`not_inspected` scopes naming
  secret/private paths (`.loupe/`, `.git/`, `.env`,
  credentials/key files) claim no coverage; ordinary
  prose about secrets ("token refresh flow") stays
  valid, and placeholder/secret errors redact the value.
- **Baseline PoC artifact**: `baseline.js create` refuses
  a `poc` artifact that is empty (or whitespace-only) or
  under an ephemeral tree (`.git`/`node_modules`/`dist`/
  `build`/`.next`/`coverage`/`.turbo`, any path
  component) — build/third-party output is not proof.
  The artifact's hash is recorded in the baseline `files`
  map even under `.loupe/`, so deleting or editing the
  PoC after baselining is a detected change that
  un-knows/pends the finding. The artifact is **not**
  required to contain the marker literally (that check
  was dropped): `marker` remains required and is the
  output judged reproduced/blocked before/after, however
  the PoC constructs it.
- **Round-37 verdict tightenings**: security-model
  exclusions hidden by opacity/utility classes/
  noscript/iframe/title/object/xmp/head/offscreen/
  zero-font/transparent forms, or under cancelled/
  historical/rescinded/unapproved/under-review/future/
  deactivated (and kin) headings, are not policy; a
  negated category (`category: not authz`, `excluding
  authz`, `non-authz`) is unresolved and never widens
  to path-only. Scanner broad-exclusion keys in many
  spellings/forms trip the gate, and sonar/bandit/
  `.eslintignore` configs are audited. Entry-points
  unconditional `next()` after a fallthrough 401
  (try/switch/constant loops/iteration/alias/Promise/
  emitter/callback forms) is review-required;
  boundaries DI loaders (proxyquireStrict, mock-require,
  rewiremock, mockery, computed/Object.assign stubs)
  cross-domain; sync wrapped/pathed download-exec and
  package-runner bare lines refuse; pr-status path/
  matrix credential pairs are invalid/redacted;
  coverage secret assignments in reason/id/scope are
  invalid; eval placeholder model names earn nothing
  (missing-model gap, exit 10); skill-audit documented
  settings exec/bypass/MCP/env shapes lead; supply
  prerelease locked versions must satisfy the npm
  prerelease tuple rule and empty `||` alternatives
  flag; design ADR non-acceptance prose does not name
  an owner. Models/configs/ledgers relying on the old
  reading lose that pass on upgrade.
- **Placeholder, SARIF, and sanitize widening**:
  `coming soon`/`insert …`/`FIXME` placeholder forms
  are invalid in every field judged by the shared
  placeholder rule, not only in coverage ledgers;
  SARIF export redacts traversal-shaped URIs instead
  of echoing them; sanitize/redaction covers more
  credential forms (XML/zip/7z/rar/net-user/
  npm-authToken shapes). Inputs or outputs relying
  on the old pass-through/echo change on upgrade.
- **Round-38 verdict tightenings**: security-model
  exclusions hidden, under negated headings, or with
  symbol-negated categories are not policy; scanner
  broad-exclusion keys and config files in more
  spellings are audited and trip the gate;
  placeholder disposition text is invalid and
  suppresses nothing; PoC artifacts under ephemeral
  trees are refused in more forms; entry-points
  `next()` forms after a fallthrough rejection are
  review-required; boundaries DI aliasing is
  cross-domain; sync download-exec forms refuse;
  pr-status nested credential pairs are invalid/
  redacted; coverage Bearer/session/jwt secret
  shapes are invalid; hedged ADR acceptance does
  not name or accept a finding; skill-audit env/MCP
  strings lead; supply-chain invalid version ranges
  flag. Models/configs/ledgers relying on the old
  reading lose that pass on upgrade.
- **Round-39 verdict tightenings**: security-model
  exclusions hidden, under dead/negated headings, or
  with negated/mixed category or scope restrictions
  are not policy in more forms; scanner
  broad-exclusion keys and config files in more
  spellings are audited and trip the gate; PoC
  artifacts under ephemeral trees are refused in
  more forms; entry-points `next()` forms after a
  fallthrough rejection are review-required;
  boundaries DI aliasing is cross-domain; sync
  download-exec forms refuse; pr-status credential
  pairs are invalid/redacted in more nestings;
  coverage secret shapes are invalid; hedged ADR
  acceptance does not name or accept a finding;
  skill-audit env/MCP strings lead; supply-chain
  invalid version ranges flag; eval placeholder
  models earn nothing; contract-diff breaking
  changes, cursor own-hook recognition, and stack
  routing tighten in sibling forms. Models/configs/
  ledgers relying on the old reading lose that pass
  on upgrade.
- **Round-40 install/docs contract**: Node.js 22 or
  newer is now the declared floor (`package.json`
  `engines`, README, INSTALL; CI tests Node 22 — older
  Node is unsupported, not merely untested). Install
  refuses Ponytail template hook commands carrying
  `--env-file`/`--env-file-if-exists`,
  `--experimental-policy`, `--conditions`,
  `--permission`/`--experimental-permission`, or
  `--allow-fs-*` flags (they change what the hook loads
  or may touch outside the inspected script path).
  Cursor own-hook recognition now also strips the
  `env node ...`, `/usr/bin/env node ...`, and
  `node -- <script>` spellings of Loupe/Ponytail hooks
  on install/uninstall (an env assignment such as
  `env NODE_OPTIONS=... node ...` stays foreign), so a
  hand-edited own hook in those forms no longer
  duplicates. A `hooks.json` with comments or trailing
  commas (JSONC) is still refused, now with an error
  naming the file and the remedy (remove them; strict
  JSON only). The uninstall hint and INSTALL now list
  all 24 skills for `npx skills remove` (`db-a-plus`,
  nine `loupe*`, fourteen `review-*`); skills remain
  not auto-removed.

- **Round-41 verdict tightenings**: security-model
  exclusions hidden, under dead/negated headings, or
  with negated/mixed category or scope restrictions
  are not policy in more sibling forms; scanner
  broad-exclusion keys and config files in more
  spellings are audited and trip the gate; PoC
  artifacts under ephemeral trees are refused in
  more forms; entry-points `next()` forms after a
  fallthrough rejection are review-required;
  boundaries DI aliasing is cross-domain; sync
  download-exec forms refuse; pr-status credential
  pairs are invalid/redacted in more nestings;
  coverage secret shapes are invalid; hedged ADR
  acceptance does not name or accept a finding;
  skill-audit env/MCP strings lead; supply-chain
  invalid version ranges flag; eval placeholder
  models earn nothing; contract-diff, cursor
  own-hook recognition, and stack routing tighten
  in sibling forms. Models/configs/ledgers relying
  on the old reading lose that pass on upgrade.
  Legit shapes stay valid and are not tightened by
  this round: real placeholder-shaped coverage
  paths (`src/todo.js`, `src/todo-list.js`,
  `Placeholder.tsx`) and todo-noun invariants
  (`todo items are owner-scoped`), npm workspace
  links to in-tree members (a named gap, never a
  non-registry flag; outside-tree links still
  flag), and framework session auth
  (NextAuth/Clerk `auth()`, `getServerSession()`,
  Supabase `auth.getUser()`) with an explicit
  401 return/throw guard on the bound result
  before the mutation. Node.js 22 remains the
  declared floor and the 24-skill install/
  uninstall contract is unchanged.

### Whole-stack hardening round 33 (review round 33)

- Group A: fake-subject rescues reject with determiners/
  intervening nouns/new adjectives, nonsense subjects
  with control verbs rescue nothing; waiver/greenlight/
  nod/assent/concurrence/vetting/dispensation deferrals
  are placeholders; collective/company/title/mailbox/
  un-approved owners reject; upkeep/servicing/repair/
  quarantine/hibernation/cold-storage/caretaker/readonly
  scope states revoke, bare confirmed+read-only does not
  confirm; redaction covers body/payload/bytes suffixes,
  discussion-colon/was forms, or/&/followed-by lists and
  plural heads; backup/data-tail and code-stem secret
  names are secret, more design-token/auth pages citable;
  any wrapper-arg control alias and truthy-string dead
  ternary reject. Tests: `tests/whole-stack-r33a.test.js`.
- Group B: sync stub phrases raise the substance bar,
  bare pipe-to-shell/sh-c/irm lines are not body wherever
  they sit (prose exemption kept, fenced bare curl
  documented); pr-status credential URL parameters match
  by component/suffix with `;` pair parsing in validation
  and redaction; cursor compound hooks with a foreign
  segment are foreign (user segment never stripped),
  `..` breaks pathed-node anchors, nodenv/hostedtoolcache/
  `--no-warnings` layouts own, duplicate CLI action 64;
  `docs/pr-status.md` documents `cleanup.failed`.
  Tests: `tests/whole-stack-r33b.test.js`.
- Group C: entry 401-fallthrough spellings (else-if/
  ternary/&&/||/switch/deny/comma/writeHead/next(err)),
  JS Map/nullish/await/Reflect/Function/eval/prototype/
  Proxy/optional/bracket/globalThis binding laundering,
  and Python get/getattr/vars/globals/eval/or/and/iter/
  copy/wraps/staticmethod plus discarded-response/assert/
  try-except/while-False gate bodies are review-required;
  pr-ledger digit-suffix suspicious tokens, arbitrary
  source maps and manifest laundering are named gaps;
  install escaped-quote compound segments refuse,
  vendor vm/worker/child_process/module._load/eval/
  Function/timer-string/binding reaches refuse;
  skill-audit names symlinked root, CJK placeholder
  triggers do not unlock the design horizon, semgrep
  CWE range sanity. Tests: `tests/whole-stack-r33c.test.js`.

### Whole-stack hardening round 34 (review round 34)

- Group A: fake adjective before any control subject,
  determiners and nonsense verification verbs rescue
  nothing; article deferrals (needs the waiver) are
  placeholders; directorate/desk/hotline/taskforce,
  help@, more company suffixes and un-vetted owners
  reject; upkeep phrases generated across prepositions,
  clemency disposal revokes; redaction hex/b64/header/
  session-value suffixes, management/policy heads,
  more list separators, plural/were forms; any *-code
  doc stem and .dist/.sqlite3 tails secret; any
  wrapper-arg control alias and dead []/({}) ternary
  reject. Tests: `tests/whole-stack-r34a.test.js`.
- Group B: entry deferred/comma/do-while/label/switch
  401 fallthrough and JS/Python laundering siblings
  (at/pop/assign/values/eval/Set/generator/WeakMap/
  Proxy/logical-assign; pop/setdefault/itemgetter/
  dict/property/exec/type/getattr/reduce, early-return/
  finally/while gate discards) are review-required;
  pr-ledger payload-class tokens, executable extensions
  and secret-shaped names in artifact trees are named
  gaps; install vendor child-process argv, bracket
  loaders and constructor code-gen refuse (real vendored
  git/ps/powershell shapes allowlisted constrained);
  boundaries Module._load and jest/vi mock loaders are
  edges, never clean. Tests:
  `tests/whole-stack-r34b.test.js`,
  `tests/whole-stack-r34b2.test.js`.
- Group C: pr-status cookie/pin/pat/magic-link/ticket/
  assertion credential params invalid and redacted;
  sync process-substitution/eval-download/python-exec/
  base64-pipe/certutil lines and to-be-written/in-
  progress/not-ready/XXX/draft stubs refuse, whole-fence
  exclusion documented; cursor dot/encoded/traversal
  anchors foreign, uninstall wording "No recognized
  Loupe hooks". Tests: `tests/whole-stack-r34c.test.js`.

### Whole-stack hardening round 35 (review round 35)

- Group A: HTML-commented/collapsed exclusions and
  negated headings are not policy; nested-model scopes
  resolve relative to the model; category scopes do not
  truncate, anchored globs match, unanchored globs are
  unresolved; baseline secret/dir markers carry mode,
  PoC artifacts must exist at baseline create, variant
  filesScanned >= 1, crafted baseline marker invariants
  enforced with redacted errors; OAuth/SAML/psk and
  CLI -p redaction; scanner ingest discovers custom
  configs, dedupe upgrades level. Tests:
  `tests/whole-stack-r35a.test.js`.
- Group B: contract $ref siblings inhibit unevaluated
  canonicalization/drops, secret-shaped field names
  redacted; skill-audit unicode-escaped load-time keys
  and JPEG metadata/trailing text lead; supply declared
  vs locked and resolved identity mismatch flag,
  malformed integrity flags; pr-status totp/mfa/recovery
  credential params; entry Promise/async deferred next;
  boundaries node:test/jest unstable mock loaders;
  sync node fetch-eval; design ADR long negation and
  indented-code naming; eval model mismatch earns
  nothing, cross-case fixture hardlinks invalid;
  coverage placeholder errors redact values. Tests:
  `tests/whole-stack-r35b.test.js`,
  `tests/whole-stack-r35b2.test.js`.
- Install allowlist tightened to exact vendored shapes
  (git/ps/cp/powershell.exe argv templates, shell/env/
  cwd restrictions); cp disclosed as write-capable in
  `docs/vendor-ponytail.md`. Tests:
  `tests/whole-stack-r35c.test.js`.
- Known limitations add: entry-points heuristic growth
  (11,480 lines) false-positive/maintainability risk.

### Whole-stack hardening round 36 (review round 36)

- Security-model hidden template/script/hidden-div and
  multiline/nested details are not policy; proposed/
  draft/pending/formerly headings closed; bare path and
  category-form scope restrictions parse, empty category
  unresolved; baseline PoC must be non-empty, live
  outside ephemeral trees, hash recorded
  so deletion/edit un-knows; placeholder errors redact
  everywhere; sanitize JSON/XML/CLI credential forms;
  scanner discovery scanner-named dirs, one-line JSON,
  skip-dirs keys, cap flooding gaps exit 10.
- pr-status fused credential params and secret-shaped
  values invalid/redacted; entry Promise/helper/interval
  deferred next; boundaries optional-chain/proxyquire/
  rewire/mockRequire/testdouble loaders; sync deno/bun/
  env/import/setTimeout/powershell/npx download-exec;
  semgrep secret finding IDs rejected redacted.
- skill-audit YAML merge/explicit/tagged hooks, escaped
  allowed-tools, permission grants, frontmatter MCP;
  JPEG APPn/DQT text leads; supply comparator/or/hyphen
  ranges and integrity digest lengths; design ADR
  question/denied/future acceptance; eval missing model
  earns nothing, any fixture hardlink invalid; coverage
  FIXME and secret-shaped fields.
- Breaking/docs disclosure for baseline PoC/mode
  markers and re-baseline churn, install allowlist,
  scanner discovery, security-model and eval contracts.
  Tests: whole-stack-r36a/b/b2.

### Whole-stack hardening round 37 (review round 37)

- Security-model hidden/non-rendered forms and
  qualifier/revocation headings are not policy; negated
  category never widens; sanitize XML/zip/7z/rar/
  net-user/npm-authToken forms; scanner exclusion-key
  spellings/forms, sonar/bandit/.eslintignore audited,
  known non-scanner basenames excluded from generic
  sweep; PoC literal-marker containment dropped;
  placeholder fixme/coming-soon/insert forms; CWE
  range tags do not mint an id; SARIF traversal URIs
  redacted.
- Entry unconditional next after fallthrough 401;
  boundaries DI-loader spellings; sync wrapped/pathed
  download-exec and package runners; pr-status path/
  matrix credential pairs; coverage secret fields;
  eval placeholder models earn nothing.
- Design ADR non-acceptance prose; stack gin/echo and
  Spring Boot routing, angular/vue/svelte signals;
  skill-audit settings bypass/helper/MCP/env shapes;
  supply prerelease tuple rule and empty `||`.
- Breaking/docs disclosure updated; Known limitations
  moved after all round sections. Tests:
  whole-stack-r37a/b/b2.

### Whole-stack hardening round 38 (review round 38)

- Security-model hidden/style-block forms and
  dead/example headings are not policy; symbol-negated
  category/scope suppress nothing; sanitize compound
  XML and unzip/sqlcmd/rar/chpasswd forms; scanner
  exclusion vocabulary and eslint/trivy/sonar/osv
  files; placeholder disposition reasons/owners;
  PoC ephemeral/third-party trees refused.
- Entry unconditional next siblings; boundaries DI
  aliasing; sync interpreter/wrapped download-exec;
  pr-status nested/encoded credentials.
- Coverage Bearer/session/jwt secrets, labelled prose
  stays valid; ADR hedged/revoked/conditional/
  third-party acceptance; skill env/MCP-string/
  terminal-profile leads; supply invalid ranges and
  npm: alias mismatch; eval placeholder suffixes;
  Nuxt/SvelteKit/Next stack routing.
- Breaking/Known-limitations disclosure updated.
  Tests: whole-stack-r38a/b/b2.

### Whole-stack hardening round 39 (review round 39)

- Security-model style-selector engine, hidden zero
  forms, dead/example headings, symbol negation;
  sanitize stem-judged XML/CLI; scanner stem
  vocabulary and eslint TS configs; placeholder
  templates; PoC ephemeral shape rule; home-path
  SARIF/normalizeUri.
- Entry truthiness/container/IIFE next forms;
  boundaries general loader-expression evaluator;
  sync php/lua/bitsadmin/regsvr32/clone-build;
  pr-status encoded/JSON/Bearer credentials.
- Coverage connect.sid/pwd/otp/JSON/space secrets;
  ADR hedge/revoke/third-party/inline-code; skill
  exec-env/MCP/VSCode env; supply garbage ranges;
  eval placeholder kin; fullstack JS routing.
- Breaking/Known-limitations updated. Tests:
  whole-stack-r39a/b/b2.

### Whole-stack hardening round 40 (review round 40)

- HTML-entity hidden policy, demo/dead headings with
  confusable folding, scope symbol negation, sanitize
  seed/signtool forms, scanner keys, placeholder
  kin, PoC trees, home-path SARIF.
- Entry denied-path truthiness and framework auth
  guards; entry performance (own repo ~10s);
  cache-busting loaders; sync osascript/powershell/
  docker/ssh/nc; pr-status whitespace/Bearer/bare
  secret/double-encoded credentials.
- Coverage real todo paths and PHPSESSID/passphrase/
  Basic secrets; ADR hedges; skill MCP/env; npm
  workspace links unflagged; eval placeholders;
  contract narrowing; pr-ledger negation/HEAD;
  semgrep secret fields; mobile stack routing.
- Node >=22 engines, 24-skill uninstall, JSONC
  error, cursor env/node-- own hooks, template
  flag refusal. Tests: whole-stack-r40a/b/b2/c.

### Whole-stack hardening round 41 (review round 41)

- Spaced/glyph scope negation overrides broader
  prefixes (baseline + security-model); separator-
  confirmed prototype confirms nothing; sanitize
  XML csrf/databaseUrl/connectionString/dsn and
  plink -pw; SARIF PowerShell-env URIs and /root/,
  %APPDATA% text; placeholder filler reasons/owners
  suppress nothing; no-semicolon entity and calc()
  zero-area clip-path hide policy. Shoulds:
  white_list keys, PoC output trees, quoted demo
  headings, benign policy assignments preserved,
  home broad patterns.
- Entry container/Proxy/freeze/Set/computed/static-
  block/Function/eval/decided-condition/auth-alias
  next forms review-required; analysis budget fails
  closed (nested/chain hostile inputs <1s, named
  gap, never authenticated, no stack overflow);
  boundaries createJiti/jiti/importx loaders.
- Design temporary/reservations hedges name
  nothing; pr-ledger invalid scope and non-canonical
  changedFiles never converge; supply link gaps and
  encoded-traversal flags; eval generic model names
  earn nothing; coverage singular todo/placeholder
  noun phrases valid, bare markers invalid.
  Tests: whole-stack-r41a/b/b2/c/cov.

### Whole-stack hardening round 42 (review round 42)

- Negation glyph shape family (cross/ban/dash/
  combining-overlay) negates scope; any-separator
  confirmed-qualifier confirms nothing; sanitize
  XML service-url/conn/private and CLI login/upload
  families; filler reasons/owners suppress nothing.
  Shoulds: heading separators, absolute-home broad
  patterns, PoC suffix/output trees, benign
  descriptor preservation, hidden classes, scanner
  off/none/all/files/folders keys.
- Entry effect-free statements credit no auth;
  assignment-call, class-method, computed/optional
  auth-alias, Proxy apply/revocable, copying-array,
  Function/eval-alias next forms review-required;
  ES export keyword no longer makes file-route
  GETs sensitive; budget gaps named consistently;
  boundaries tsx tsImport loader.
- Design hedge families name nothing (by default/
  in practice hedges; indefinitely names); eval
  descriptor model names earn nothing; coverage
  filler invariants invalid, fixme/todo/placeholder
  noun phrases widened; supply link labels canonical.
  Tests: whole-stack-r42a/b/b2.
- Group C: contract-diff hybrid root schema beside
  `$defs`/`definitions`/`schemas`/`components.schemas`
  diffs as root plus named schemas (optional root field /
  root description / unused named schema compatible;
  required-field removal and root type narrowing still
  break; identical hybrids clean); full OpenAPI/Swagger
  `info` metadata ignored (`info.version` bump alone
  clean, `paths`/version key still breaking surfaces,
  oasdiff still the OpenAPI differ); fitness
  `--run-fitness` messages state only
  `command: node <script>` executes and
  npm/`script:`/`reference:` checks are shape-validated
  only and gap (exit 10); install malformed/JSONC
  `hooks.json` exits 64 (was 1). Tests:
  `tests/whole-stack-r42c.test.js`.

### Whole-stack hardening round 43 (review round 43)

- Negation glyph shape family completed; deleted/
  strikethrough text is not policy (confirmation,
  headings, scope); illustrative/uncertain qualifier
  kin break confirmation and close headings;
  confusable pending spellings fold; one credential
  name-shape rule across assignment/JSON/XML;
  CLI flags redact every occurrence plus login kin;
  filler dismissal reasons and role owners suppress
  nothing. Shoulds: UNC/credential-tree broad,
  served PoC trees and artifact suffixes, hidden
  class shapes, bare scanner keys, descriptor
  preservation, escaped brace literals.
- Entry logical-assignment/destructuring/selection
  calls, class inheritance/private/prototype methods,
  denied-path alias kin, flat/filter/map/splice
  containers, indirect Function/eval/vm forms
  review-required; long literals/chains fail closed
  with named budget gap fast; effect-free in/
  instanceof credit no auth; /search sensitive in
  every framework spelling, csv/export-list GETs
  inventoried. Boundaries require as first-class
  loader (bind/container/call forms), dynamic
  require specifiers gap exit 10, loader-named gaps.
- Design de-facto/frequency/qualified-duration
  hedges name nothing, once-and-for-all names;
  eval descriptor model families earn nothing;
  coverage attestation filler invalid, pending/
  unknown/unverified domain nouns rescue in
  surface/scope/invariant (never reason); supply
  scheme-prefixed member links canonicalise.
  Tests: whole-stack-r43a/b/b2.
- Group C: contract-diff additive OpenAPI `tags`/
  `externalDocs` documentation metadata beside an OpenAPI
  document or `components.schemas` container is compatible
  (adding the well-formed block or a tag entry; a loosening,
  not a breaking change — removing/changing existing
  metadata, malformed metadata, and `paths`/`servers`/
  `security`/version-key surfaces stay breaking); install
  and Cursor hook updates warn on stderr naming each
  malformed foreign entry inside a valid hooks array
  (`{"command":123}`, `123`, `"x"`, `null`), preserve it
  unchanged, and still exit 0; fitness not-executed gap
  wording is mode-accurate (plain validate no longer
  mentions `--run-fitness` for an unvalidatable command
  shape such as `command: make perf`). Tests:
  `tests/whole-stack-r43c.test.js`.

### Whole-stack hardening round 44 (review round 44)

- Negation glyph kin, deleted-rendering policy,
  qualifier adjective morphology, confusable
  completion, credential/PII name rule all shapes,
  CLI config kin, filler reasons, role-owner shape.
  Shoulds: credential-tree broad, served PoC trees/
  package suffixes, hidden utility classes, scanner
  verb keys, comma-less braces literal.
- Entry member/default/nested/rest assignment,
  constructor + defineProperty/Reflect.set prototype,
  denied-path kin, find/flatMap containers, bind/vm/
  string-timer/getPrototypeOf code forms, in-selection
  guard, long array/object budget fail-closed;
  boundaries alias siblings + AMD define loader;
  pr-ledger submodule-internal hidden content gaps;
  csv charset + indirect exported handlers inventoried.
- Design approximator/present-time/qualified-
  permanence hedges name nothing; eval bare
  descriptors earn nothing; coverage attestation
  filler invalid, money nouns rescue; supply
  suffix canonicalisation. Tests: r44a/b/b2.
- Group C: contract-diff an OpenAPI-shaped document with no
  diffable schemas (inline-only `info`/`paths`, `components`
  without `schemas`, empty `components.schemas`) exits 10
  zero-inspected consistently, never 64 unrecognized for one
  spelling; an unused local `$defs`/`definitions` addition
  inside a tool `inputSchema`/`outputSchema` is compatible
  (`unused-defs-added`; used/changed/removed definitions
  still judged); tag reorder / description-add are named
  accurately (`metadata-reordered` / `metadata-extended`,
  not `metadata-added`). Fitness `pnpm`/`yarn`/`bun` script
  checks shape-validate against `package.json` scripts like
  `npm` (bare manager verbs and `bun test` stay unknown
  shapes), and bold field labels (`- **Protects:**`) and
  checkbox bullets parse as the same fields instead of a
  misleading missing-Mode error. Stack-classify malformed
  `composer.json` (strict JSON), `pyproject.toml`/`Cargo.toml`
  (basic TOML shape), and `go.mod` (directive shape) are
  named gaps (exit 10) like a malformed `package.json`.
  Design-notes `--allow-partial` with zero notes inspected
  still exits 10, now documented. Install/Cursor hook updates
  warn on a non-numeric top-level `version` (`"1"`), preserve
  it unchanged, and still exit 0. Tests:
  `tests/whole-stack-r44c.test.js`.

### Whole-stack hardening round 32 (review round 32)

- Group A: fake-subject placeholder rescues reject,
  sanction/blessing/go-ahead/approve deferrals are
  placeholders; collective/company/title/mailbox owners
  reject (Alice Security/Bob Team reject, separated
  named persons pass); warrant/exemption/approbation/
  blessing disposal and maintenance/dormant/inactive/
  caretaker scope states revoke, read-only binds to the
  claim predicate; redaction covers snake/camel suffix,
  double-prefix, discussion-compound and then/plus list
  forms, prose verbatim; totp/mfa/passcode/private/salt
  doc stems secret, fullwidth percent judged decoded,
  design-token json/yaml/toml citable with exact tails
  only, more auth pages citable; control wrapper-arg
  aliases and dead bitwise/ternary constants reject, Go
  func/pointer-slice/chan-chan returns accept; shared
  `symlinkedRoot` in lib.js adopted by scanner-leads,
  coverage and stack-classify. Regression tests:
  `tests/whole-stack-r32a.test.js`.
- Group B: contract inert enum/const/patternProperties/
  prefixItems beside unevaluated* are identity both
  directions, closed applicators canonicalize to closed
  unevaluated*, widened/narrowed direction precise for
  type-pinned schemas; design 5-year backstop needs a
  substantive trigger, exact 5y/2y boundaries pinned,
  CJK triggers not placeholder; sync stub bar is
  principled (stub marker raises the substance bar,
  fenced pipe-to-shell refuses, 2-char CJK syncs), rules
  documented in `docs/sync-adapters.md`. Regression
  tests: `tests/whole-stack-r32b.test.js`.
- Group C: entry 401-send-without-return fallthrough,
  optional-bind/Proxy/Reflect/defineProperty/computed/
  freeze-create/forEach/self-inequality binding
  laundering, Python lambda-factory/partial/pass-assert/
  discarded-bool/rebinding forms are review-required;
  pr-ledger canonical grammar principled both directions
  (worker/sw/404/favicon converge, evil/backdoor and
  src/dist named gaps); cursor pathed-node anchored to
  real layouts, foreign mimics stripped; pr-status
  duplicate cleanup best-effort with `cleanup.failed`
  reporting. Regression tests:
  `tests/whole-stack-r32c.test.js`.

### Whole-stack hardening round 31 (review round 31)

- Group A: placeholder rescue requires an evidence-noun
  clause (stuffed/fake/split deferrals reject, attestation
  family generated); owners reject collective/company/
  title/mailbox/numeric-stem/name-token laundering while
  separated named persons and surname initials pass;
  shutdown/decommission/abstract-disposal revocations
  complete, routine concrete disposal covers; redaction
  covers snake/kebab/prefixed/camel-text names, discussion
  compounds with values, and space/slash/pipe/and lists,
  prose verbatim; bare pin/cvv/psk/session/cookie/key/
  seed/bearer/shadow stems secret on doc/data extensions,
  design-token exception widened, auth-page html citable,
  percent-decoding deepened; control citations reject
  wrapper/member-after-call/split aliases and BigInt/hex/
  arithmetic/void dead constants, Go generic/chan/pointer
  returns accept; scanner-leads refuses symlinked root.
  Regression tests: `tests/whole-stack-r31a.test.js`.
- Group B: contract inert applicators beside
  unevaluated* are identity, typed applicator direction
  reads through unevaluated*; design shared debt backs
  partial audits, ADR Findings spellings accepted, short
  legit debt fields pass, trigger-primary due-date
  horizon, resolved debt not overdue; eval identical
  chatty rows give zero deltas/no flips, safe credit
  requires engagement; sync tiny legit and CJK rulesets
  sync, stub/non-body/fence-stub refuse, substantive
  fenced prose syncs. Regression tests:
  `tests/whole-stack-r31b.test.js`.
- Group C: entry binding analysis covers nullish/comma/
  index/spread/assign/class/next-respelling/factory/
  Python decorator no-ops, import rebinding restores;
  pr-ledger canonical build output converges while
  source/secret/exec/symlink ignored shapes are gaps;
  install masks comments/strings, refuses loader reaches
  and uninspected compound segments, accepts legit
  template shapes; coverage/stack refuse symlinked root
  spellings; cursor own Windows/pathed/single-quoted
  hooks recognized; pr-status bot logins resolve and
  own loaders PATCH/clean up; semgrep YAML duplicate/
  language validation; boundaries fork edges; supply
  escaping file: deps flagged; skill-audit encoded
  instruction payloads lead. Regression tests:
  `tests/whole-stack-r31c.test.js`.

### Whole-stack hardening round 30 (review round 30)

- Group A: hard deferrals cannot be laundered by stuffed
  nouns/verbs (needs proof ownership, awaiting approval
  guard blocks reject; separator-delimited full-clause
  evidence passes); placeholder/team/org/role-title
  owners reject (todo, Payments Team, Acme Corp, CISO
  spelled out; named affiliations and role-word
  surnames stay valid; bare 1-char ASCII rejects);
  scope revocation consults qualifier phrases (shut
  down/rolled back/dead letter revoke); disposal verbs
  benign only for concrete artifacts (revoked approvals
  purged revokes, expired sessions purged covers);
  redaction covers code/link/uri/url/key/auth operator,
  bare, camel, plural and value forms plus list tails,
  prose verbatim; secret names cover authdata/auth.txt/
  auth-dir stores, 2facode, extended bare stems ×
  doc/data/shell extensions, docker/config.yaml,
  gh/hosts.json, percent-encoded spellings judged
  decoded, with a design-token css/scss exception;
  control citations reject .call/.apply aliases and
  empty-string/NaN/for-init dead code, generator and
  plain Go definitions accept; security-model refuses
  symlinked --root; bare-stem and symlinked-root rules
  documented in README/security-model docs. Regression
  tests: `tests/whole-stack-r30a.test.js`.
- Group B: contract-diff vacuous-branch dropping is
  inhibited beside unevaluatedProperties/Items (real
  breaking change no longer clean), empty
  patternProperties/dependentRequired/properties, lone
  if/then/else and false compositions are identity;
  design accepted-tradeoff must link an accepted,
  non-superseded ADR naming the finding, deferred-debt
  requires a live debt-register entry, debt fields are
  substantive/horizon-checked and past-due is overdue;
  design/eval refuse symlinked --root; eval without-
  skill trigger expectation is N/A across all metrics
  (identical findings: all deltas 0, no flips); sync
  counts CJK as words and refuses stub/lorem/fence-only
  rulesets. Regression tests:
  `tests/whole-stack-r30b.test.js`.
- Group C: entry-points binding analysis downgrades
  aliased/factory/wrapper/respelled no-op gates and
  Python pass-through decorators to review-required
  while real factories/predicates stay authenticated;
  pr-ledger artifact exceptions cover only inert files
  (source/secret/executable config inside artifact
  trees are named gaps); install vendor scan covers
  import/template/comment specifier forms and refuses
  compound template commands; pre-check/check-deps/
  pr-ledger/corpus refuse symlinked root/skill-dir;
  semgrep API fully validates tripwire input;
  cursor-hooks ownership requires exact template shape;
  pr-status fails closed on unknown login instead of
  PATCHing a forged marker. Regression tests:
  `tests/whole-stack-r30c.test.js`.

### Whole-stack hardening round 29 (review round 29)

- Group A: secret run-on/code/link siblings
  (`passworddump.txt`, `authenticatorcode.txt`,
  `verificationlink.txt`, `passkey.txt`) and any tail
  after `docker/config.json`/`gh/hosts.yml`
  (`.bak.bak`, `.1`, `.txt`) are secret-named; bare
  secret stems on doc/data extensions (`credentials.md`,
  `token.sh`, `secret.sql`) are secret while suffixed
  source stays citable, and the source-extension set
  gains fish/psm1/htm/markdown/m/mm/v/sv/cr/elm/hx/move/
  prisma/nix/ejs/erb/jsp/pyw/tcl/d/pas; placeholder
  evidence is a claim rule (verb+object; noun-stuffed
  deferrals and sign-off/outstanding/to-be-verified
  families reject, short real evidence accepts);
  revocation claim nouns completed with plurals derived
  programmatically (revoked approvals documented
  revokes), disposal-verb clauses (expired sessions
  purged) stay benign, phrase fragments alone do not
  revoke; redaction covers signing/encryption/master/
  session/database/service/tenant/client/hmac/pass key,
  passkey, authenticator/phone code, verification/login/
  reset/invite/one-time link, connection/database/redis/
  mongodb/mysql/amqp/jdbc/db uri/url, conn str, pass
  phrase, adjacent operators (`~`/`&`/`#`/`@`/`/`/`\`),
  separator forms and comma phrase lists, with prose
  controls verbatim and multi-level encodings closed;
  bare role owners (Infrastructure/Finance/HR/Blue Team
  at Acme/oncall@…) reject, absence offline/changed
  teams reject, named affiliations stay valid;
  invisibles are the whole Unicode Cf category minus
  ZWNJ/ZWJ; control citations reject multiline aliases/
  overloads, no-brace/else-if/break-unreachable dead
  code, constant-false conditions, switch mismatch and
  `.bind` aliases, generator/generic definitions accept;
  unknown flags/fields and duplicate unit ids are
  redacted, JSON parse errors carry position only;
  `not_inspected` secret-prose scopes completed; space
  paths cover in scope/exclusion/suppression and SARIF
  encodes path segments literally without collisions.
  Regression tests: `tests/whole-stack-r29a.test.js`.
- Group B: eval ablation detection is asymmetric
  (with-skill requires triggered+finding; without-skill
  counts the finding alone), so identical findings earn
  no context; contract-diff identity spellings
  (`anyOf:[{}]`, minContains defaults/inert,
  unevaluatedProperties reorder, `not:{not:A}`) are
  clean; sync-adapters accepts small/heading-less/
  hardlinked legit rulesets and placeholder-shaped
  example keys while still refusing empty/stub/secret
  sources. Regression tests:
  `tests/whole-stack-r29b.test.js`.
- Group C: entry-points same-file no-op gates
  (empty/unconditional-`next()`/constant-return
  definitions and reassignments) are review-required,
  never authenticated; semgrep `generateTripwire`
  validates id/severity internally; install
  `ensureVendor` fails closed past its 500-file bound;
  pr-ledger ignored-artifact exceptions cover IDE/
  cache/build trees and `.DS_Store` kin. Symlinked
  `--root` is refused (64) by every checker CLI
  (boundaries/supply-chain/corpus/structural/
  design-notes aligned with entry-points/stack/skill).
  Regression tests: `tests/whole-stack-r29c.test.js`.

### Whole-stack hardening round 28 (review round 28)

- Group A: lowercase run-on and code-stem secret names
  (`passwordtext.txt`, `passcode.txt`, `mfaCode.txt`,
  `magicLink.txt`) and credential-store backup tails
  (`docker/config.json.bak`, `gh/hosts.yml:ads`) are
  secret-named, while the source-extension exemption now
  matches the languages Loupe reviews (mts/cts/rs/cs/kt/
  swift/vue/sh/…), so `src/token.rs` is citable and its
  content changes re-raise; placeholder sibling templates
  (needs/requires/await/waiting + proof/verification/
  signoff/check, fake/mock/stub reason, will/to validate)
  reject, with an evidence-content rule so short
  evidence-bearing reasons stay valid and long pure
  deferrals reject; revocation morphology completed
  (discontinue/dissolve/vacate/abolish/freeze/halt/stop/
  kill/scrap/shelve/archive families, rolling back,
  shutting down, entered by mistake) while benign
  multi-word clauses (deprecated API endpoints removed)
  do not revoke and claim-synonym nouns (revoked
  authorization documented) cannot launder a revocation;
  redaction covers mfa/two-factor/sms/reset/confirmation/
  device/pairing/invite/activation/unlock code and magic
  link names, bare consumer/subscription/storage/account
  key, connection string/dsn/database-url/redis url/
  mongodb uri, backup/secret phrase word lists, code
  lists across `/`/`;`, `~=`/`::=` operators, encoded
  spellings (`&#0061;`, `\x3d`, `&Tab;`, double-encoded
  `%253D`) and more provider prefixes (sq0atp-/tvly-/
  Twilio AC/SK/EAAC/IGQVJ/Discord mfa./ls__/do.o1_),
  with a prose guard (csrf token rotation policy stays
  verbatim); bare role owners (Product/Legal/Blue Team/
  Staff Engineer) and absence forms (Alice PTO/OOO/out
  of office) reject, named on-call affiliations stay
  valid; invisible fillers (U+2800/U+3164/U+FFA0/U+115F/
  U+1160) fold; control citations reject aliases,
  declarations/overloads and dead code (if(!true),
  else-branch, for(;false;), unreachable-after-exit)
  while same-line object/class methods accept;
  `not_inspected` scope prose naming secret files
  (id_rsa handling, docker config) is invalid;
  repo-relative paths may contain space/`#`/`%`;
  duplicate-JSON parsing deduplicated to the iterative
  lib implementation; library modules exit 64 on direct
  invocation; unknown/duplicate field and flag names are
  reported redacted, never echoed. Regression tests:
  `tests/whole-stack-r28a.test.js`.
- Group B: contract-diff MCP annotation defaults are
  per-hint (destructive/openWorld default true), `const`
  beside `enum` is compared, catastrophic
  pattern/patternProperties regexes are invalid instead
  of hanging, identically malformed snapshots (no
  inputSchema, invalid pattern, negative bounds,
  multipleOf 0) exit 64, and provably-identical schemas
  (composition reorder/duplicate branches, `allOf:[{}]`,
  `not:false`, vacuous pattern/zero minimums, full type
  union) are no longer breaking; eval-check rejects
  `case.json` itself (and SPEC/expected files) as a
  fixture, SKILL.md gets regular-file/containment
  checks, unlisted case files are named gaps, detection
  credit requires `triggered`, notes are bounded and
  control/bidi rejected, unknown run fields invalid;
  sync-adapters refuses empty/stub/hardlinked/oversized/
  secret-bearing rulesets before writing and creates
  adapters 0644; supply-chain semver core compares
  string-wise (no 2^53 precision loss). Regression
  tests: `tests/whole-stack-r28b.test.js`.
- Group C: pr-ledger/pre-check neutralize repo-config
  git clean/smudge/process filters on every git call
  (crafted `.gitattributes` + `filter.*.clean` no longer
  executes during scope/diff checks; GIT_CONFIG* env
  scrubbed); pr-review/pr-status anchor the PR URL host,
  verify number/owner/repo, and require a validated
  headRefOid before posting; unknown fields/flags across
  pr-ledger/pr-review/pr-status/pre-check/corpus/design/
  semgrep/system-design CLIs are usage-only/redacted;
  pr-ledger names ignored files and dirty submodules as
  convergence gaps (artifact trees excepted), rejects
  entries born fixed/rejected, and zero-round validate
  exits 10. Regression tests:
  `tests/whole-stack-r28c.test.js`.

### Whole-stack hardening round 27 (review round 27)

- Group A: secret stem + any camel suffix and code-stem
  files are secret-named (trailing-`~` backups, U+180E,
  `docker/config.json`, `gh/hosts.yaml` too; `secretary`/
  `keyboard`/`monkey`/`tokenValue.js` stay citable);
  placeholder sibling templates reject with a length bound
  for long real evidence; revocation morphology (full
  -ing/base/-s/noun/plural families plus
  ceased/defunct/abeyance/dead-letter forms, derived
  REVOKED→QUALIFIER with no duplicate paste) negates in
  predicate position while benign trailing clauses
  (deprecated API removed, stale cache checked, expiry
  handling verified, denial/withdrawal paths tested) do
  not; exclusion revocation in path/category/field-mention
  sentences revokes; redaction covers operators
  (`:=`/`=>`/`==`/`!=`/`->`/`<-`/`is:`/`equals`/`set to`/
  `value is`), `bearer=`/`bearer:`, security/access/login/
  pin/pass/key-code names and bare access/login code,
  signed-URL signature params, bare client id/`clientId`/
  `sid`/`csrf`/`jwt`/`ssh-key`, seed/recovery words,
  backup/security code lists, multi-word password and
  secret-answer values, more provider prefixes
  (`dckr_pat_`/`re_`/`pscale_`/`squ_`/`sqa_`/`hvs.`/
  `dp.st.`/`nfp_`/`bkua_`/`phx_`/`glrt-`/`gldt-`/`secret_`/
  `pul-`/`CCIPAT_`/`EAAA`/`key-`/Airtable `pat`), and
  encoded spellings (`&#61;`, `%3D`, `pass%77ord`, `&quot;`,
  `\u003d`, `[password]=`, `password|`); bare role owners
  reject while named affiliations (`Alice (Engineering)`)
  stay valid; zero-width (incl. U+180E) folds in qualifier/
  confirmation/owner; control citations must name the
  definition (comment/string/property/call/import/register/
  dead-code/substring mentions reject, hash and registry
  check agree on block-comment middles); `not_inspected`
  scopes are placeholder/secret-checked. Regression tests:
  `tests/whole-stack-r27a.test.js`.

- Entry-points: non-literal route paths, `routes.forEach`
  registration and `require('./routes')(app)` registrar
  invocations are named gaps; `Reflect.get(app, 'post')`
  and `(0, app.post)` literal forms inventory; sensitive
  `/terminal`/`/cmd`/`/run`/`/eval`/`/api-docs`/
  `/graphiql`/`/playground`/`/dump`/`/%73hell` reads and
  MCP `curl`/`wget`/`db_query`/`query`/`search`/`command`/
  `terminal`/`fs_read`/`request`/`api_call` tools.
  Boundaries: HTML `img`/`srcset`/`iframe`/`form`/`a`/
  `object`/SVG `use` and Markdown inline-HTML edges, JSON
  `$dynamicRef`/`$recursiveRef` and YAML `$ref` edges,
  `.litcoffee`/`.coffee.md`/`.pyi` gaps, backslash and
  percent-encoded specifier decoding, `exec`/`spawn`
  shell-string node target edges and gaps. Pre-check:
  lowercase `bearer`, `execSync`, CORS `origin: true`/regex
  plus credentials, string `setTimeout`, concat/template/
  `atob`/`Buffer` secret assembly, Azure SAS `sig`, Twilio
  `AC` SID, `data.db3`/`db.bak` secret classification.
  pr-status: `private_key`/`otp_code`/`code_verifier`
  params rejected and redacted. Regression tests:
  `tests/whole-stack-r27b.test.js`.

- Group C: supply deno/importmap scopes, yarn auth,
  catalog, prepack, nested pnpm, resolutions alias, bunfig,
  HTML media CDN. Check-deps root config carriers and loaders.
  Corpus prisma/nix/bzl/star/agekey/asc/gpg gaps. Skill hidden/
  frontmatter/file-link instructions. Design deferral/details.
  Cursor compound ownership. Stack content routing. Semgrep
  category/field validation, library CLI guards. Install
  executed-hook existence. Regression tests:
  `tests/whole-stack-r27c.test.js`.

### Whole-stack hardening round 26 (review round 26)

- Secret paths fold confusables/zero-width, camel-suffix and
  known-store names covered; placeholder trailing forms reject;
  revocation morphology (47 tokens) negates everywhere;
  revocation sentences anywhere in an exclusion revoke;
  confirmation window widened; redaction folds confusable
  keywords and covers code-value names, bare phrases/codes,
  lowercase PEM/PGP message, more provider prefixes, AGE keys;
  foldConfusables extended (IPA/dotless/small-caps/Cherokee);
  role/team owners reject; not_inspected reasons checked;
  controls registry exact definition lines enforced.
- Entry-points sensitive shell/exec/swagger/phpinfo/graphql,
  MCP http/query/search/browse/read, dynamic registration gaps
  and recoverable literal forms inventoried. Boundaries bare
  aliases, CSS/Markdown/HTML/fork/spawn/fs/vm/reference/JSDoc/
  Coffee/Python/JSON-ref edges and gaps; omitted rules
  incomplete. Pre-check Bearer/Basic/redis/Azure/Twilio/npm/
  pypi/docker tokens, assembly, more danger patterns; shared
  secret classification in pre-check and walkers. pr-status
  signed-URL params rejected, autolink/reference injection
  neutralized.
- Corpus/stack secret walkers, more extension/tree gaps.
  Design/design-notes shared placeholder and comment stripping,
  fitness Owner validated. Supply-chain CDN/importmap/yarnrc/
  deno/alias-redirect/peer/nested-installed surfaces. Check-deps
  requirejs/window loaders, manifest/workspace surfaces.
  Stack content signals expanded. Skill-audit nested/reference/
  comment instructions. Semgrep language validation/fixtures.
  Ponytail-config duplicate/non-string/symlink/CLI hardening.
  Install vendored hook symlink refusal. Cursor ownership and
  template shape. Hooks truncation/duplicate keys. Structural
  instability/duplicate gaps. Regression tests:
  `tests/whole-stack-r26a.test.js`, `r26b`, `r26c`.

### Whole-stack hardening round 25 (review round 25)

- Secret definitions unified: baseline hashing/control hashes
  and the security-model corpus use the shared citation
  predicate; more credential stores (.pgpass, .authinfo, ovpn,
  recovery/backup codes, keyring/keystore, password-store, gh
  hosts) are secret, any secret path segment trips, camelCase
  secret file names covered. Placeholder phrases derive from
  qualifier phrases; trace/waiver/condition/CVSS placeholders
  invalid. Revocation synonyms (rescinded/declined/vetoed/
  annulled/terminated/undecided…) negate; Unicode confusable
  folding in confirmation/scope/owner tokenizers; clause and
  next-sentence revocation use the full shared set. Redaction
  adds PGP blocks, mnemonics, recovery/OTP codes, secret-answer,
  provider tokens, cookie/totp/seedPhrase/sshKey names.
  Forward-negations unified; whole-tree exclusions broad;
  unresolved model entries exit 10; redaction regexes hoisted;
  unchecked gate findings incomplete; closure evidence bounded.
- Entry-points: fallthrough sendStatus, destructured/member/
  object assigned-ignored, then/finally/catch mutation,
  Promise combinator swallows, never-invoked gates, reassigned
  and inverted predicate results never authenticate; sensitive
  debug/env/keys/audit/metrics reads, fetch/read MCP tools,
  body-mutation tools, Django views inventoried; mdx/html/coffee
  route files gap. Boundaries alias/dynamic-code/CSS/Markdown
  edges and gaps; empty rules incomplete. Pre-check gitignored
  secrets named, generic names/Basic/URL credentials/assembly
  leads, more danger patterns. pr-status requires --findings,
  credential URLs rejected, message injection neutralized;
  pr-review count/comments cross-checked; pr-ledger slashed
  branch is not a recorded remote.
- Corpus template/text extensions and nested trees gap.
  Supply-chain CDN/CSS/Astro imports, .npmrc registry/token,
  root install scripts, override redirects, extra lockfiles,
  extra installed packages flag/gap. Check-deps System/AMD/
  serviceWorker/internalBinding, executable non-code, manifest
  redirect/workspace shapes. Stack-classify content signals
  (GraphQL/WebSocket/Stripe/JWT/SQL/upload/queue/LLM/Go MCP).
  Skill-audit lowercase skill.md/shebang text/active SKILL.md.
  Cursor hook ownership judged on executed script. Ponytail
  config inconsistent states rejected, relative XDG refused.
  Eval secret echo redacted. Contract title/examples named
  compatible. Structural snapshot date/instability/weakening
  judged. Design ADR TBD/future invalid, mdx/MD inventoried.
  Design-notes FF level/placeholder/unknown/arg shapes.
  Semgrep canaries all languages. Hooks truncation/config
  hardening. Install vendor/template symlink refusal.
  Regression tests: `tests/whole-stack-r25a.test.js`, `r25b`,
  `r25c`.

### Whole-stack hardening round 24 (review round 24)

- Negation/qualifier vocabulary unified into one shared set in
  `scripts/lib.js` consumed by scope, exclusion, confirmation,
  and disposition checks (revoked/lapsed/suspended/denied/
  rejected/formerly/was/sometimes/however and verb forms negate
  everywhere). Placeholder disposition reasons never suppress;
  coverage placeholder evidence/reasons and identity fields are
  invalid; SARIF deep-cleans non-primitive fields and redacts
  secret-path locations; redaction adds dbPass/passcode/sid/otp/
  pin/cvv/clientId/private, bare cookie values, longer AKIA/AIza
  tokens, `shppa_`; refuted-known closure pends on entryPoint/
  invariants/evidenceLevel/specVerdict/variant/trace changes;
  contradictory scanner suppressions are untriaged+incomplete;
  gate/coverage library surfaces refuse malformed documents;
  config-audit disabling/key variants and `apps/**`/`SRC/**`
  broad; secret citation names expanded; scanner `uriBaseId`/
  bogus lines drop incomplete; coverage triple keys are JSON
  tuples and Unicode unit ids hash-suffixed.
- Entry-points: assigned-then-ignored, `||`/ternary/`&&`/while/
  switch/try-catch/optional-chain gate results and gates after
  mutation no longer authenticate; middleware-substring handler
  names are handlers (camelCase tokens, shared middleware set);
  sensitive singular reads, more MCP write verbs, and Remix/
  Lambda/tRPC/WebSocket/queue/Cloudflare/Bun/Deno/Vercel/
  Firebase/TanStack/GraphQL surfaces are inventoried or gapped,
  never silent. Boundaries scan template dynamic imports and
  MDX/HTML module scripts; `#imports` fallback missing target
  gaps. Pre-check names the opposite staged/unstaged half.
  pr-ledger foreign-remote base refs do not match. Contract-diff
  `__proto__`/dotted-key surfaces, output guarantee weakening,
  additionalProperties-governed declarations, and redundant
  integer-beside-number are judged correctly.
- Supply-chain prerelease leading zeros normalize, bare/SFC/MDX
  imports count, symlinked sources gap. Corpus skipped trees/
  extensions are named gaps and derived patterns must be
  stack-shaped. pr-status review URLs reject credentials.
  Stack-classify routes MCP content signals. Check-deps captures
  Worker/importScripts/global-require/import.meta.resolve.
  Ponytail config rejects inconsistent install state. Structural
  snapshots validate generatedAt/fields/ranges. Eval ablation
  earns nothing with missing results. Cursor Loupe-hook
  detection is scoped. Hooks surface stdin truncation.
  Regression tests: `tests/whole-stack-r24a.test.js`, `r24b`,
  `r24c`.

### Whole-stack hardening round 23 (review round 23)

- Suppression: conditional `mitigated` no longer suppresses the
  gate or SARIF (only refuted mitigated does; residual risk needs
  an accepted-risk owner). `scopeCovers` rejects `and excluded`,
  `kind of covered`, expired/disputed coverage, and control/
  zero-width characters. Exclusion scope bare negation after
  dash/semicolon/conjunction is unresolved; long-phrase negation
  windows widened. Confirmation qualifiers add expired/disputed/
  retracted/withdrawn/superseded/invalid/void/cancelled/uncertain
  and phrases (`in error`, `for the moment`, `un-confirmed`);
  placeholder owners add proposed/candidate/nominee/fired/
  deceased/suspended/disabled/unreachable/revoked/locked/banned.
  Redaction covers compound credential names (`dbPassword`,
  `DB_PASS`, bare `client_secret`/`privateKey`/`jwtSecret`),
  session ids, bare `Basic <base64>`, `shpat_`/`xapp-1-`, and
  multi-word passphrases. Coverage placeholder checks/reasons
  are invalid; `finding_raised` needs a non-refuted finding.
  Refuted-known closure pends on confidence downgrade,
  classification change, claim rewrite, or PoC change.
  Broad-pattern judging is bounded (fail-closed); SARIF export
  allowlists every string and refuses malformed documents
  without crashing; invalid scanner suppression status is
  untriaged; config-audit flags rule-disabling entries and
  broad lists under more exclusion keys; bare `keytab` is a
  secret citation path.
- Entry-points: gate after a terminating handler, ignored
  predicate results (log-only branch), and discarded webhook
  signature checks no longer authenticate; MCP execute/run/
  deploy/eval/publish/import/sync/migrate/archive/restore/void/
  mint tools are inventoried; users/customers/orders/employees/
  sessions reads are sensitive; Astro/SvelteKit/Next endpoints
  are inventoried, never silently skipped. Boundaries resolve
  Node `#imports` maps, scan Svelte/Astro script imports, and
  normalize backslash specifiers.
- False-clean closures: supply-chain malformed declarations/
  lock entries are invalid or named gaps, import caps are named
  gaps; corpus-check trivial derived patterns are rejected even
  with an example, skipped trees/extensions are named gaps, and
  corpus/derived reads are bounded and symlink-refusing;
  pre-check diff names untracked files and zero-scanned is
  incomplete; contract-diff ambiguous/unknown top-level surfaces
  are invalid/breaking-until-classified; design-notes empty
  required set is invalid; skip-dir matching is case-insensitive;
  hooks cap stdin; pr-status message/URL are bounded and
  marker-sanitized, `--help` prints once; ADR supersedes refs
  normalize; missing package scripts added. Regression tests:
  `tests/whole-stack-r23a.test.js`, `r23b`, `r23c`.

### Whole-stack hardening round 22 (review round 22)

- Baseline closure: re-filing a known finding as refuted/accepted
  no longer closes it silently — a verified disposition is
  required, else closure stays pending (exit 10; 1 under
  `--fail-on-new`); closure regression tests must exist on disk.
  Scope negation is mention-based (`excluded in docs, src/a.js
  covered` covers a.js); `by no means`/`to-do`/`n/a` negate.
  Redaction covers any-scheme Authorization, bare keyword values,
  and curl/sshpass credentials. Glob `?` broadens like `*`.
  Placeholder owners are rejected; qualified confirmations
  (`partial`/`temp`/`basically`/`until revoked`) do not confirm.
  Coverage: `--root` must exist, `finding_raised` with zero
  findings is invalid, duplicate triples normalize, and a ledger
  mostly decided away (not_applicable/deferred) is partial.
  Security-model non-bullet policy lines are gaps; duplicate
  EXC/AR ids are problems. Known-finding weakening un-knows.
- Entry-points: optional-auth factories (`required:false`,
  `optional:true`) are not gates; gate presence is not execution
  (comments/docstrings, key-only options, uncalled references,
  `||` fallbacks, after-return gates do not authenticate);
  Python routes inventory once; non-JS/Python server files are
  named gaps; Nuxt/Nitro handlers are inventoried. Boundaries:
  `importScripts` arguments are edges (non-literals gap), Vue
  SFC script imports are edges. Corpus-check rejects derived
  patterns that name a newline (single-line scan). Supply-chain
  redacts every URL query/fragment value and examines
  overrides/resolutions, peer, and bundled dependencies.
  Pre-check flags env-fallback secret literals and PGP private
  key blocks; patch sections reconcile `diff --git`/`---`/`+++`
  (mismatch is a problem, destination drives checks); files mode
  refuses symlinked parent directories; `.claude/`/`.cursor/`,
  composer/deno/mise/gitmodules/Taskfile paths are sensitive.
  pr-ledger convergence requires recorded `pr.baseRef` and the
  latest round's `headSha`. pr-review requires `--findings` and
  validates the comments file before any `gh` call.
- Skill-audit: auto-executing configs (workflows, editor tasks,
  devcontainers, composer/deno/mise tasks, yarn plugins,
  envrc/husky/pre-commit, curl-pipe-shell) are tier-3 leads;
  PNG trailing text chunks, entity-encoded SVG hrefs, and
  `.npmrc`/`.env` carriers are inspected. check-deps:
  case-insensitive extensions, unknown-extension relative loads
  are problems, directory `main` resolves, any
  `.constructor(...)` call flags. Contract-diff normalizes
  absent/`true`/`{}` schema forms, aligns deprecation, and diffs
  both alias surfaces. Design-notes strips HTML comments
  fence/inline-code-aware. Regression tests:
  `tests/whole-stack-r22a.test.js`, `r22b`, `r22c`.

### Whole-stack hardening round 21 (review round 21)

- Scope negation survives punctuation/markdown (`excluded!`,
  `**excluded**`, `excluded/omitted`, `covered?` uncertainty) and
  predicate negation binds to the preceding path (`src/a.js is
  excluded, src/b.js covered` excludes a.js; `but` negates).
  SECURITY_MODEL shares the same negation vocabulary, broad
  scopes (`.`/`*`/`**`, `category: *`) resolve nothing, setext
  headings and `+`/numbered bullets are policy, indented code
  blocks are not, duplicate Owner/Status is ambiguous, and
  tentative/future-dated confirmation does not confirm.
- Mitigated-conditional controls are verified and hashed like
  rejected ones; severity/confidence downgrades un-know, closing
  the re-baseline closure bypass. Accepted-risk requires
  `outcomeOwner`; secret/private poc/control citation paths are
  rejected; SARIF text is redacted on export.
- Scanner leads: failed SARIF runs and lead-cap truncation are
  incomplete, quoted/dotted/anchored YAML exclusion keys audit
  broad, redaction covers bare/JSON/Basic/Cookie/AccountKey and
  `aws_secret_access_key`/`pypi-`/`dop_v1_`/`hf_` shapes,
  `**.{js,ts}` and dot-segment trees are broad, sanitize/config
  audit are bounded, malformed controls exit 64.
- Entry-points: any-receiver routes, array paths, Flask
  `route(methods=)`, FastMCP `addTool` objects, chained/mount/
  split-line registrations inventoried; negated auth names,
  dead/conditional gates, wrong-receiver and scoped global gates
  no longer authenticate; save/destroy/withdraw are write verbs;
  symlinked source files are named gaps; Nest array controller
  prefixes resolve.
- Boundaries: asset imports are rule-checked edges, narrowing
  hides no cycles, cycle allowlists except only named edges,
  `obj.require`/`__webpack_require__`/AMD/Worker loaders edge or
  gap. Corpus-check rejects trivial derived patterns and scans
  non-JS defaults. Supply-chain flags declared-but-unlocked
  dependencies and normalizes OSV version spellings.
- Pre-check: broader secret assignments/providers, garbage and
  combined diffs are invalid/incomplete, patch-check scans added
  lines, more auto-executing config paths are sensitive.
  pr-ledger `--base` is cross-checked against the ledger;
  pr-status/pr-review reject `gh` flag injection, paginate
  comments, and require the Loupe signature. Install refuses
  symlinked `.cursor` parents and cmd-unsafe Windows paths.
- check-deps flags string timers, `constructor.constructor`,
  computed global access, `node:vm`, and `require.cache`
  poisoning, and scans hooks/TS trees. Contract-diff treats
  unknown tool fields as breaking and redacts echoed values.
  Skill-audit never tier-0s unknown code/archive/config
  surfaces. Structural-diff identity is truncation-proof.
  Duplicate JSON keys are invalid in every checker loader.
  Regression tests: `tests/whole-stack-r21a.test.js`, `r21b`,
  `r21c`.

### Whole-stack hardening round 20 (review round 20)

- Suppression is scope-gated everywhere: SARIF export and the
  scanner gate honor `outcomeScope` (negated/other-file scope
  suppresses nothing, scope exported in properties); baseline
  disposition change/drop un-knows, rejected-scope negation
  synonyms re-raise, and `control.name` is verified at the cited
  lines. `unclear` is incomplete (10) across validate/SARIF/
  baseline/gate, duplicate JSON keys are invalid (64), and the
  findings validator stops at its cap.
- SECURITY_MODEL parsing is negation-, pending-confirmation-,
  ambiguous-date-, and fence-length-aware; symlinked model files
  are incomplete (10), ownerless accepted risks and suspected
  invariant breaks are problems.
- Scanner leads: multiline YAML broad exclusions and possessive/
  atomic broad spellings trip config-audit; malformed/dropped/
  truncated SARIF evidence is incomplete, multi-location results
  are preserved, rejected suppressions and suppressed canaries
  do not count as suppressed/detected, redaction covers
  `client_secret`/`access_token`/`Cookie:`/`whsec_`/`SG.`/bot
  tokens and lead file paths, empty controls registry is 10,
  and the broad-pattern class check is no longer exponential.
- Entry-points: negated admin/owner/internal signals, write-named
  MCP tools hidden by `readOnlyHint`, sensitive `credentials`
  reads, multiline `router.route()` chains, bare `scheduleJob`,
  Fastify `route({method,url})`, and Nest `@Controller` prefixes
  are inventoried honestly. Boundaries: excluded-target edges are
  named gaps, concatenated specifiers are non-literal gaps,
  non-canonical rule patterns are invalid, `typeof import()` is
  type-only. Corpus-check rejects repeated ambiguous-alternation
  ReDoS patterns.
- Supply-chain: pnpm non-registry resolution sources flag like
  package-lock, malformed OSV `ranges` are undecidable, installed
  metadata must match the lockfile to count as evidence, and
  malformed `package.json` exits 64. Pre-check: guidance symlink
  components refused, placeholder detection is shape-anchored,
  auto-executing config paths are sensitive in patch-check.
- Git invocations in pr-ledger/baseline/pre-check neutralize
  crafted repo config (`core.fsmonitor`, `core.hooksPath`, pager,
  ext protocol) and scrub the environment; pr-ledger match-all
  scope globs never converge, `--root` must be the repo toplevel,
  and skip-worktree files are named gaps.
- check-deps scans recursively (`.mjs`/`.cjs` included), flags
  `eval`/`Function`/`Reflect`/`Module.prototype.require` loader
  routes, validates `node:` builtins, and zero-inspected is 10.
  Contract-diff validates schema/tool shapes (malformed is 64)
  and diffs output-required, boolean `propertyNames`, dual
  input keys, all annotation hints, descriptions, and `$id`.
  Skill-audit catches quoted hooks keys, list-form `Bash(*)`,
  `.mts/.cts/.jsx/.tsx`, settings/mcp JSON hooks, PNG chunk
  forgery, JPEG EXIF text, and extensionless scripts.
- Design notes/records: unknown fitness commands are not-executed
  gaps, duplicate fields/ADR numbers/statuses/sections are
  errors, comment/fence content does not count as policy,
  intermediate `.loupe` symlinks are refused, and zero-inspected
  `--allow-partial` stays 10. Eval-check verdict consistency and
  SPEC gaps gate score/ablation; stack-classify skipped trees are
  named gaps (`complete:false`); structural-diff identity keys
  are collision-proof and `--out` stays inside root; semgrep
  tripwire preflights all targets before writing.
- CLI strictness: stray positionals and command-irrelevant flags
  exit 64 across checker CLIs; `pr-status`/`pr-review` numeric
  flags are validated. Regression tests:
  `tests/whole-stack-r20a.test.js`, `r20b`, `r20c`.

### Whole-stack hardening round 19 (review round 19)

- Entry-points: template-literal routes inventoried (phantom
  templates still blanked), scoped gates respect segment
  boundaries, `requireAuth: false` and false global gates negate,
  optional/computed registrations captured.
- OSV: case/whitespace-variant and malformed/empty advisories are
  matched or undecidable, never clean; versions normalized once.
- Boundaries: assigned `createRequire` aliases and loader-route
  variants produce edges; local `_load` helpers do not.
- Secret names: plural/api-key/password data files secret, while
  source-code files (`auth-token.js`, `token.py`) are inspected.
- Scanner `[!s]` negation, bare Unicode property classes, and
  apparently/seemingly/TBC qualifiers handled.

### Whole-stack hardening round 18 (review round 18)

- Combined default+named/namespace `node:module` imports and
  destructuring from a module alias capture loaders.
- SECRET_NAME: canonical secret names (client_secret,
  service_account, kubeconfig, token, terraform.tfstate, …)
  are secret; `secretary.js`/`credentialStore.js` are not.
- Entry-points masking is whole-text stateful (multi-line
  comments/templates), optional-chain/computed routes are
  inventoried, public-path classification is exact-path only,
  and `requireAuth = false` is not an auth signal.
- Boundaries loader routes (_load, createRequire()(),
  require.apply, Reflect.apply, mainModule?.require,
  module.require.resolve) yield edges.
- Scanner class-tree spellings generalize to any first-segment
  class position; POSIX/Unicode alphabet narrow patterns stay
  narrow. Brace nesting depth is capped (undecidable, no crash)
  and the expansion cap is 4096.
- OSV advisories process fully (no truncation caps); malformed
  identity/structure is undecidable/Invalid, never clean.
- Qualifier trailing/synonym forms (presumably/draft/WIP/
  assumed/sort of/half/AFAIK/must be covered) cover/confirm
  nothing. `--now` date-only semantics unified to start-of-day.

### Whole-stack hardening round 17 (review round 17)

- Secret-name pattern covers `.env.*`, `credentials*`,
  `secrets*`, and key-material suffix variants everywhere.
- Brace expansion over the cap is broad/undecidable, never a
  silent clean (boundaries + scanner).
- Supply-chain OSV caps refuse truncation (Invalid) and semver
  parsing is fully anchored with prerelease/build grammar.
- Entry-points no longer detects routes inside string/template
  literals or block comments.
- Static ESM `node:module` imports, `m.Module._load`,
  Reflect.deleteProperty, constructor prototype/loader-method
  tamper, compound loader-state assignment, and children
  mutators flag. Boundaries aliased/optional/call/mainModule
  require shapes yield edges.
- Qualifier lists: presumably/probably/hopefully/perhaps,
  covered with caveats, coverage under review, draft coverage.
- Scanner POSIX word/print/graph, Unicode property, and
  range/negated class tree spellings are broad.
- Date-only expiry is valid through the named day in
  design/boundaries, matching the other checkers.

### Whole-stack hardening round 16 (review round 16)

- check-deps/boundaries: async function expressions and
  boundaries function/class expressions divide, not regex.
- Constructor tampering (`_extensions`/`registerHooks`/`wrap`),
  computed/aliased/`{Module}`-destructured/`await import`
  node:module loaders, truthy-literal find/filter alias,
  iterator-extraction alias, `concat` storage, Reflect tamper,
  `delete module.exports`, loader-state assignment, and
  `process.binding` flag; local `_load` helpers stay clean.
- Boundaries: computed-member and aliased require yield edges;
  `foo.require()` no longer creates a false edge.
- Baseline/security-model qualifier lists unified for
  someday/sorta/theory/paper/principle/subject/contingent/
  tentatively/allegedly/pipeline/roadmap/by-year/in-Q3 forms;
  completed confirmations (`reviewed and confirmed`,
  `confirmed following review`) confirm again.
- Scanner: digit-free/POSIX/negated alphabet classes broad.
  Published tarball now includes SECURITY_MODEL.md/CHANGELOG.md.

### Whole-stack hardening round 15 (review round 15)

- check-deps/boundaries: division after object/class/function
  expressions, spread-then-regex, private-name keywords, and
  postfix `++` no longer hide following loaders/imports.
- Loader tampering flags: `process.dlopen`, require
  cache/extensions mutation, `module.paths`/`children` mutation,
  `Object.defineProperty(module, …)`, `registerHooks`,
  `_extensions`; paren-wrapped/destructured/aliased
  `node:module` loaders and `module.constructor.register`
  capture. Iteration find/filter results alias-flag; conditional
  element returns and unicode member spellings flag; storage
  `call`/`bind`/`splice`/`fill` flag; comment windows widened.
- Baseline: `not covered src/a.js` and adverb/post-covered
  qualifiers (almost/partially/after release/at some point/TBD/
  in Q3/for now) cover nothing.
- Boundaries: `$`/non-ASCII/string-named/long import lists,
  `require?.()`, `(require)()`, `module.require()`, and
  unicode-escaped `require` yield edges; template escapes decode.
- Scanner: anchored/quantified/lowercase path-alphabet classes
  and extglob alternation are broad. Security model: modal and
  deferred synonyms (maybe/probably/upon/backlog/provisional,
  in due course, at some point, post-release) do not confirm.

### Whole-stack hardening round 14 (review round 14)

- check-deps: keyword-as-property division no longer hides a
  following require; `node:module` `_load`/`Module._load`/
  `register` capture; iteration element escapes via named-property
  wrap, closure assignment, identifier callback, and chained
  iteration flag; storage callees (push/unshift/add/set),
  singular descriptor, bind/call spellings, and unicode-escaped
  callee names flag; long comments no longer defeat keyword/spread
  alias detection. Copy callees now require the known receiver
  (`myLib.assign` is the general call-argument residual), and
  benign reads (`c?.id`, `c === other`, `c['id']`,
  `require.resolve.paths`, `Object.keys(require.cache)`,
  `process.mainModule === module`) stay clean.
- Baseline scope: deferred/postponed/blocked/on-hold/backlog/zero
  and `covered by tomorrow`/`in part`/`except …`/`covered?`
  cover nothing; `covered by tests` still covers, and a later
  explicit inclusion resets earlier negations.
- Boundaries masking: keyword-as-property, control-paren regex,
  throw/do/else/instanceof regex openers, and template
  interpolation code no longer hide import edges; escaped
  specifiers decode (`\x2e/evil.js` is `./evil.js`).
- Scanner patterns: extglob negation, multi-`..`, optional-letter
  spellings, and path-alphabet classes are broad.
- Security model: deferred/postponed/on-hold/upcoming/anticipated
  confirmations no longer suppress.

### Whole-stack hardening round 13 (review round 13)

- Iteration callbacks: element parameter is first (second for
  reduce/reduceRight), wrapped element returns flag, sibling
  methods (findLast/findIndex/findLastIndex/reduceRight) are
  inspected, and extraction after iteration
  (`.at(0)`/`.pop()`/`.values().next().value`) reaching a loader
  flags; benign indexed reads stay clean.
- Copy callees: optional-call, parenthesized, line-comment,
  fragment-computed, and `.call` spellings flag; Promise.reject,
  WeakRef, groupBy, and getOwnPropertyDescriptors added.
- Baseline scope: `covered in full`/`in tests`/`at 100%` cover
  again; fronted/future phrasings (will cover, to be covered,
  scheduled/planned/due, forthcoming/TBD/in progress/WIP,
  covered on Monday/by Friday, audit required) cover nothing.
- Scanner patterns: leading-zero ranges, class quantifiers,
  non-JS named groups, extglob, and `..` segments normalize.

### Whole-stack hardening round 12 (review round 12)

check-deps: iteration callbacks over `children` that reach a
loader or return the element flag (`children.map(c =>
c.require('x'))`, `filter(...)[0].require`), while benign reads
(`children.map(c => c.id)`, `reduce` sums, parenthesized benign
reads) stay clean; copy-callee recognition handles comments and
computed members (`Object['assign']`) and siblings
(`setPrototypeOf`, `preventExtensions`, `Proxy.revocable`,
`Object.entries/values`, `new Set`, `Promise.resolve`).
Baseline: noun-form/fronted pending (`coverage needed`,
`awaiting coverage for ...`), absence phrasings, and
future-date coverage (`covered tomorrow/next week`) cover
nothing. Scanner: `{0,3}`/`{1,9}` ranges, nested groups,
empty/triple alternations, inline-flag/named groups, and group
`?` quantifiers normalize. Regression tests:
`tests/whole-stack-r12.test.js`.

### Whole-stack hardening round 11 (review round 11)

check-deps: iteration over `module.children` (`for-of`/
`for-await`) and known copy callees (`Object.assign/create/
freeze`, `new Proxy`, `Array.from`) flag like spread; benign
children reads (`children.length`, `children.map(...)`,
`children[0].filename`) stay clean. Boundaries: a dotted entry
with real files under it is a directory branch and gaps under
any rule shape (`src/**`, `**`, glob/slash-free spellings);
specific files stay narrow. Baseline: needs/requires/lacks/
awaits/pending/TODO/missing coverage and `covered soon` cover
nothing. Scanner: `{0,1}`/`{1,2}` ranges, nested groups,
triple/empty alternations, case classes (`[sS]rc/**`), and
group quantifiers (`(src)+/**`) normalize. Regression tests:
`tests/whole-stack-r11.test.js`.

### Whole-stack hardening round 10 (review round 10)

check-deps: `??` aliases, `export default (module)`,
parenthesized bases (`(module).parent`, `(globalThis).process`),
children extraction (`module.children.at(0).require`, string
index), spread copies (`{...module}`), and `class A extends
module` flag; fragment factory identity continuations
(`.substring(0)`, `.trim()`, `?? 'x'`, `[['createRequire'][0]]`)
flag. Boundaries: dotted-directory prefix entries
(`src/domain.v2`, `src/domain.js` as a directory) gap like other
prefixes; specific files stay narrow. Baseline: future/uncertain
coverage (`will/should be covered`, `is to be covered`,
`pending coverage`, hedged adverbs) covers nothing, and
window-verb negations (`seems excluded`, `slated for exclusion`)
cover nothing. Scanner: duplicate-member classes (`[ss]rc/**`),
same-char alternation, `{1,1}`/`{01}` quantifiers, and `s+`/`s?`
tree letters normalize. Regression tests:
`tests/whole-stack-r10.test.js`.

### Whole-stack hardening round 9 (review round 9)

check-deps: loader-bearing member aliases flag
(`const p = module.parent`, `const m = require.main`,
`module.constructor`/`children`, `process.mainModule.parent`,
`globalThis.process`/`global.process`), keyword/paren-sequence/
default-param/comment-separated aliases flag (`yield`/`await`/
`throw`/`export default`/`case`, `(0, module)`, `f(m = module)`,
`/*c*/ module`, `((module))`), chains walk unbounded, and
fragment factory destructures accept any split/template/`.slice`
spelling; legit forms stay clean (parenthesized isMain,
multi-argument call args, `module ? 1 : 2`, object keys).
Destructuring `module`/`process` themselves
(`const { exports } = module`) remains flagged conservatively —
write `module.exports` directly. Boundaries: prefix allowlist
entries (`src/domain`, `domain`, `src/dom*`) suppressing a
wildcard branch gap like `src/domain/**`; a specific-file entry
stays narrow even under a brace rule. Baseline scope: modal/
adverb/phrasal negation (`ought to be`, `might possibly be`,
`ruled out`, `set aside`, `off-limits`), uncertain covered scopes
(`might be covered`) cover nothing, attached paths normalize,
and a carve-out (`src/ excluding src/a.js`) keeps the prefix for
other files. Scanner: degenerate ranges (`[s-s]rc/**`), `{1}`
quantifiers, and bare escapes (`\x73rc/**`) normalize.
Regression tests: `tests/whole-stack-r9.test.js`.

### Whole-stack hardening round 8 (review round 8)

check-deps loader chains walk every hop
(`require.main.parent.require`, `require.main.children[0].require`,
`(require.main).require`, deep `module.parent…` chains), alias
positions flag (`return module`, `{m: module}`, `[0, module]`,
`() => module`, `{x = module}`, `const m = (module)`,
`{module}` shorthand) while the canonical
`require.main === module` isMain idiom, comparisons, object keys,
and call arguments stay clean; fragment-spelled computed factory
members/destructures (`m['cre' + 'ateRequire']`,
`{['create' + 'Require']: cr}`, template computed keys) flag.
Boundaries: a specific file under a wildcard rule segment
(`src/domain/a.js` under `src/*/a.js`) stays narrow again — only a
wholesale rest gaps. Baseline scope negation gains the
might/could/would/can/may modal window and attached synonyms
(`other:`/`minus:`/`omitted:`/… — attached prefixes are built from
the same negation set). Scanner single-char classes normalize
braced spellings (`[\u{73}]rc/**`, `[\x{73}]rc/**`).
Regression tests: `tests/whole-stack-r8.test.js`.

### Whole-stack hardening round 7 (review round 7)

Loader-bearing member chains (`require.main.require`,
`module.parent.require`, `module.constructor._load`), aliased
module/process bases, computed-destructure `createRequire`, and
fragment-spelled computed members are captured or flagged in
check-deps (Reflect/eval indirect execution remains a documented
residual); corpus outside-class octal escapes decode and named
backreferences reject; security-model qualifier/owner sets extended
(non-/half-/partly confirmed, caveats/assuming/provided, noone/anon/
unfilled/orphaned owners, honorific abbreviations); scanner
capturing-group tree alternations, nested/flag/named group segments,
octal/unicode single-char classes, and Assigned/ASCII property
universals are broad; boundaries literal entries covering one
alternative of a wildcard rule segment gap; baseline scope modal/
synonym/attached negation covers nothing. Regression tests:
`tests/whole-stack-r7.test.js`.

### Whole-stack hardening round 6 (review round 6)

A sixth fresh-eyes whole-stack review was fixed in full. The
zero-dependency check flags loader uses outside a recognized
direct shape: bare `require` references (`(require)('x')`,
`(0, require)('x')`, `[require][0]('x')`,
`require.call/apply`, `require?.call`), parenthesized
module/process bases (`(module).require`,
`((module))['require']`, `(process).mainModule.require`,
`(module?.require)('x')`; `(module).exports`/`(process).env`
stay ordinary), octal member names (`module['\162equire']`
captures), and any `createRequire` identifier/member use
(bare, `m.createRequire`, `m['createRequire']`, destructured
or renamed `const {createRequire: cr} = …`) that is not an
immediate factory call whose result is immediately called
with a captured specifier; plain `require('node:...')`,
`require.resolve('...')`, and `require.main` stay clean.
Corpus class decoding is complete: in-class `\b` is
backspace and `\cX` a control character (`[\b-\x7f]*a*b`,
`[\b]*\x08*b`, `[\cA]*\x01*b` reject; octal `[\141]` decodes
too), and `\u{...}` no longer decodes — patterns compile
without the `u` flag, so `[\u{61}]` is `{u,{,6,1,}}`
(`[\u{61}]*u*b` rejects, `[\u{61}]*a*b` is legal; the round-5
pin was corrected). Security-model: a semicolon and
abbreviation/initial/date periods no longer reset the
qualifier window ("confirmed; pending review", "confirmed by
Dr. May, pending", "confirmed on 2026.12.24, pending" do not
confirm; plain confirmed still does), qualifiers gain
almost/nearly/barely/mostly/temporarily/except/subject and
the phrases "subject to"/"in principle"/"except for"/"for
now", placeholder owners gain anybody/somebody/everyone/
whoever/undecided/unallocated/anonymous/na/named/appointed/
left/resigned/ex ("to be named", "alice (left)", "ex-alice"),
and `docs/security-model.md` lists the full sets including
be/being/get/gets, the numeric-suffix stems, and the
abbreviation list. Scanner broad allowlists normalize
escaped slash (`src\/.*`, `^src\/.*$`), `./` prefix
(`./src/.*`, `./*`), single-char classes (`[s]rc/**`,
`src[/].*`), and grouped/brace tree segments (`(?:src)/.*`,
`{src,lib}/.*`), and judge octal universal ranges
(`[\0-\177]*`, `[\000-\377]*`) and Unicode property
universals (`\p{Any}*`, `\P{L}*`); `[^\x2f]*` is `[^/]*`
segment-bounded and stays narrow, as do `src/[a-z]*.js` and
`fixtures/.*`. Boundaries: covering any one declared brace
alternative wholesale is a gap (rule `{src/domain,src/app}/**`,
entry `src/domain/**` → `src/infra/db.js`), while a
`*`-segment with a literal part no longer covers a rule `**`
(`**/a.*` → `**/db.js`, `src/domain/a.*` →
`src/infra/db.js`, `a*.js` → `db.js` stay narrow, like
`**/a.js`); one-side subtree gaps on either side re-verified.
Baseline scope negation gains the wider copula window
(`src/a.js has been/got/stays/is currently/is also/— now
excluded`), exception/exemption/waive/drop/remove verbs and
`src/a.js is exempt/waived`, and attached negations now
override a broader prefix (`src/ not:src/a.js`,
`src/ except=src/a.js` cover nothing). Seed variable-name
fixtures exceeding the old `{0,32}` env-suffix bound are
pinned. Regression tests: `tests/whole-stack-r6.test.js`.

- Fitness/MADR confirmation + supply-chain subset + structural diff + ASVS/CVSS (final adoption slice): accepted decisions get executable checks via the committed `.loupe/fitness.md` registry (`FF-n` entries protecting an `ADR-####`, `INV-n`, or free-text invariant, with a `command:`/`script:`/`reference:` check and `Mode: blocking|tracked`), validated by `scripts/design-notes.js validate --require fitness [--run-fitness --i-trust-this-repo]` — validation never executes, `--run-fitness` runs only `command: node <repo-relative .js>` checks with no shell and reports everything else not-executed, never silently passed; drift (missing/failed check, stale ADR/invariant, an accepted ADR no fitness entry protects) is a fingerprinted `kind:"design"` finding for the design baseline (blocking exit 1, tracked 10, malformed 64), and `scripts/design.js decisions validate` stale-checks ADR confirmation references (backticked paths, `scripts/...`, `node <path>`, `npm run <script>` must still exist). Loupe ships its own fitness registry and passes it with checks executed. New zero-dependency offline `scripts/supply-chain.js scan --root . [--lockfile] [--osv <osv.json>] [--boundaries-report]` parses package-lock v1/v2/v3 and a documented pnpm-lock subset itself: install/build scripts, missing integrity, non-registry sources, publisher concentration from offline `node_modules` metadata (absent metadata is `not_inspected`, not zero), duplicate versions, measured counts separated from narrative judgement; advisories arrive only as user-supplied OSV JSON (never a network query by default, absence is a named gap) and are judged by direct-imported / direct-declared / transitive-only reachability (direct flagged for the reachable-path trace, transitive-only guidance, never dismissed); verdicts clean/flagged/unassessable with zero measured refusing clean (exit 0/1/10/64, fixture lockfiles in tests). Structural growth triggers incremental audit via `scripts/structural-diff.js snapshot|diff` (private snapshot composing entry-point inventory + boundary report; new entry points, weakened auth classification, and new boundary crossings gate at exit 1, gaps/zero-inspected incomplete at 10) and Ca/Ce/Instability trend via `boundaries.js --trend <old-report.json>` (evidence, never a gate); bounded context packets for subagents documented. Findings gain optional strict `standards.asvs` chapter tags (`{version: "4.0.3"|"5.0", chapter: "V<n>", requirement: null|<id>}`, no level/conformance fields), evidence-justified `standards.cvss` v4.0 (`{version, vector, baseScore, justification}`; base-vector shape + severity-band consistency validated, score deliberately not recomputed), and `standards.opencre` ids (identifiers only, no crosswalk claim); SARIF exports ASVS tags and the full standards block while `security-severity` stays the fixed Loupe band map, retagging un-knows baselined findings, and severity calibration anchors are documented. Architecture/system-design/supply-config/audit/help skills and the ruleset wired. `docs/fitness-supply-chain-structural.md` cross-references the complete adoption program (S1–S13) for merge review. Ideas in Loupe's own words; see NOTICE for MADR (MIT/CC0), OWASP ASVS CC-BY-SA fencing, and FIRST CVSS attribution.

- Reliability pack + C4/quality scenarios + contract snapshot diff: reliability in scope (deep, critical flow, migration, readiness) now runs a pack recorded in `.loupe/reliability.md` — profile + critical-flow header gate (state owner, invariants, justified N/As; a bare skip is a silent gap), FMEA-lite per critical flow/dependency (failure mode/cause/effect/prevention/detection/recovery/blast radius; dependency down/slow/wrong, quota exhausted, duplicate/replay, partial write, stale cache, bad deploy, restore failure; qualitative only, no RPN multiplication, catastrophic modes non-compensable), capacity/quota/cost-cliff table (hard quotas with time-to-exhaust — platform/cache/database caps, CI minutes, egress, bundle budgets — every estimate ending in a decision/trigger), data-flow and consistency review (authoritative vs derived, transaction boundary, dual writes, ordering, idempotency, reconciliation, deletion propagation, crash-between-steps), migration/rollout gate (expand → dual-write/resumable backfill → verify → switch behind a flag with owner/kill/expiry → contract; rollback vs roll-forward per step), and operability PRR-lite (1–2 SLIs, symptom alerts, runbook, timed restore drill, quota alerts, owner); no saga or pattern prescribed by default. Architecture for the record is C4 L1/L2 notes (`.loupe/c4-context.md`, `.loupe/c4-container.md`, Mermaid) with every element/relationship evidence-cited or marked uncertain under a modelling-uncertainty gate (material uncertainty stops and asks; unsupported architecture is never drawn as fact), an incremental C4 diff treated as a design finding, an optional arc42-heading drawer with omitted sections marked (headings only — no full arc42, no full ATAM, no pillar scoring), and 3–5 measurable quality scenarios (`.loupe/quality-scenarios.md`: source/stimulus/artifact/environment/response/response-measure) that design findings name as threatened. Zero-dependency `scripts/design-notes.js validate --root . [--require ...] [--allow-partial] --self-test` (exit 0/10/64; missing required note or zero inspected is incomplete, numeric RPN/pillar scoring rejected, symlinks refused) shape-checks the notes. Zero-dependency `scripts/contract-diff.js --old <before.json> --new <after.json> [--json] [--report-only] [--allow-empty] --self-test` (exit 0/1/10/64) diffs MCP tool manifests and JSON Schema snapshots, classifying breaking vs compatible from existing clients' perspective (removed/renamed tool/schema/field with identical-schema rename detection, newly required input, narrowed input enum/type/constraints, widened output enum/type, changed default/error contract/auth scope, effect flips, unprovable composition changes); breaking changes are emitted as `kind:"design"` findings (axis `contract-compatibility`) needing a recorded versioning/deprecation/shim decision, and oasdiff is recommended externally for OpenAPI, never vendored. System-design/architecture/design/flow/help skills and the ruleset wired. Ideas in Loupe's own words; see docs/reliability-c4-contracts.md and NOTICE.

- Eval harness + stack routing + dual-OR + property-based testing: Loupe's skill prose is now measured on `evals/` fixture pairs (12 seeded cases: authz IDOR, injection, insecure-default, and design-boundary vulnerable/safe-look-alike pairs sharing a `pairId`, a conditional debug export banded below High, a no-trigger typo case, a planted money-unit known-defect canary, and a clean control), each machine-readable (`case.json`: skill, fixture files that must stay inside the case directory, expected trigger/finding/verdicts/severity band; kind-contradicting cases and unknown fields are invalid; fixtures are review targets, never executed, placeholders only). Zero-dependency `scripts/eval-check.js validate|score|ablation --self-test` (exit 0/1/10/64) fails loudly on zero cases, missing kinds, or incomplete pairs, requires each case's skill to carry a `SPEC.md` contract, and scores recorded runs with **trigger-rate and effectiveness as separate claims** (detection in-band + safe cases clean, never averaged; missing results incomplete, unknown/duplicate results invalid). `ablation` compares with-skill vs without-skill runs over the same cases and reports the delta plus per-case flips; the skill earns its context only when an effectiveness axis (detection, safe) improves and no gating axis (trigger, detection, safe) regresses — passRate delta never gates and a trigger-only improvement earns nothing. Every skill (all 24) gains a `SPEC.md` maintenance contract (intent/scope/evidence model/eval expectations/known limitations; template in `docs/skill-spec-template.md`), with skills lacking a seeded case naming that gap. Deterministic routing via zero-dependency `scripts/stack-classify.js --root <dir> [--json] --self-test` (signals from file/dir names + dependency names, `.env` by presence only and never read, nothing executed, bounded walk, symlinks not followed) prints routed packs with evidence and a covers / doesn't-cover matrix for every pack; unselected packs carry the absence-of-signal caveat, and zero files/no signals/malformed manifest are incomplete (10), not clean. Dual-OR hunter mode documented for high-stakes scopes only (two independent hunters, union into the verifier, ~2x cost, never a verifier substitute). `review-assurance` gains a property-based-testing shape reference (round-trip, ledger invariants, save/load, idempotence, state-machine candidates for target repos — fast-check named for TS, never bundled — with generator/property/oracle/defect/flaky counterexample triage). Audit/review/PR/help skills and the ruleset wired. Ideas in Loupe's own words; see docs/eval-harness.md and NOTICE.

- MCP/agent audit + agentic CI + skill self-audit + lifecycle parity + spec-to-code: `review-integrations` gains three references — MCP/agent audit (per-tool write scope with negative tests, unforgeable confirmation for destructive tools, injection via tool results/repo files/RAG stopped by server-side re-authorization, agent-supplied value injection with the actor derived from the credential, exfil chains, tool-schema sharp edges for scoundrel/lazy/confused adversaries, excessive agency, context-file claims verified at file:line; `LLM01:2025` tags and LLM coverage units only when recon finds the surface, editions pinned and never silently switched), agentic-actions CI (external-attacker model; expression injection into prompts, `pull_request_target` + PR-head checkout, dangerous sandbox configs, wildcard allowlists, token scope, cache/artifact poisoning; safe-patterns table for `${{ }}` in `run:`/prompt vs `if:`/`env:`; pinning flagged only with secrets/OIDC/write/deploy power; HIGH requires entry/payload/mechanism/impact/PoC sketch or it is MEDIUM), and skill self-audit before install. New zero-dependency `scripts/skill-audit.js scan --root <skill-dir> --self-test` (exit 0/1/10/64) emits deterministic structural leads only (frontmatter hooks, load-time shell, install scripts, escaping/internal symlinks never followed, PNG `tEXt`/`zTXt`/`iTXt` metadata with keyword + instruction-shaped flag and payload never printed, hidden characters, bundled scripts/exec/network/env reach, broad allowlists, memory/config targeting; kind/file/line, matched text never echoed; bounded reads, zero skills inspected is incomplete) plus a 0–3 permission tier from structural reach; intent analysis (performing-vs-discussing injection, description/instructions alignment, config/memory poisoning) stays agent prose. `review-audit-process` gains the lifecycle/parity pass (create/read/update/delete + export/bulk/admin/MCP equivalents per resource from the entry-point inventory, guard matrix, asymmetries traced, blanks are partial coverage) and spec-to-code verdicts (`implemented|partial|contradicted|absent|stronger-than-spec|undecidable`, compound-requirement splitting, reverse sweep for undocumented behaviour, two refuters code-side + spec-side). Findings gain optional-but-strict `specVerdict: {verdict, requirement, source}` (validator-enforced; `undecidable` cannot be confirmed; propagates to the private baseline — crafted records re-validated, adding is annotation, changing/dropping un-knows — and to SARIF properties; not part of finding identity). Audit/review/PR skills, checklist, and the ruleset wired. Ideas in Loupe's own words; stale editions, compliance bloat, and numeric maturity scoring deliberately not adopted. See docs/mcp-agent-lifecycle-parity.md and NOTICE.

- Tiered PoC + fix-verification + pre-check/guidance/effort/patch-file mode: CRITICAL/HIGH `confirmed` findings now require a bounded `poc` artifact (private `.loupe/poc/`, synthetic only, `usesLiveCredentials`/`usesRealData` literal false, named marker, `reproducesOnBaseline`) or an explicit `pocWaiver` that demotes confidence below CONFIRMED; MEDIUM/LOW `confirmed` requires an exact `trace {source, sink, precondition}` — all validator-enforced in `scripts/findings.js`, propagated to the private baseline (crafted records re-validated; dropping a PoC for a waiver un-knows) and to SARIF as a proof summary (artifact path and marker never exported; waiver reason and trace are). Closure is evidence: a baselined CRITICAL/HIGH finding absent from a fresh document closes only on a complete `fixVerification` record (top-level `fixVerifications` by fingerprint or embedded; pocBefore reproduced — blocked-after without it is rejected as gaming — pocAfter blocked on the same marker, ≥2 variants, sibling paths checked, regression test with `failsOnPreFix: true`; Loupe proposes the test, never silently commits it outside drive mode), otherwise `closurePending` with the missing pieces and exit 10; absence, diff inspection, and scanner-green never close. New zero-dependency `scripts/pre-check.js diff|files|guidance|patch-check --self-test` (exit 0/1/10/64): added-lines live-key scan (curated provider shapes + generic secret assignments; placeholders/env lookups excluded; file/line/kind only, never the value, never live-verified) and dangerous-pattern leads, with an inclusion taxonomy (secret-named files never sent to a model but key-scanned locally; excluded vendored/generated/binary/lockfile paths named in `skipped`; bounded reads, skips are incomplete, never clean). Per-repo `.loupe/guidance.md` resolves root → component (nearer wins, 16 KB/file + 32 KB total budgets, symlink/bidi/live-key refusal; guidance never lowers the evidence bar; Loupe ships its own). Effort tiers `low|standard|deep` trim context (low skips the architecture map) with pre-check/verifier/tiered proof/variant sweep invariant. Patch-file mode: panel-reviewed `.patch` files validated read-only (`git apply --check`, binary/unsafe-path refusal, sensitive paths named, exit 10), never auto-applied. Audit/review/PR skills and the ruleset wired; no hooks/SDK machinery. Ideas in Loupe's own words; see docs/poc-fix-verification.md and NOTICE.

- Scanner leads + false-positive loop + Semgrep tripwire: user-supplied scanner SARIF (`scanner-evidence/*.sarif` or `--sarif`, produced by the user's own CI) is ingested by zero-dependency `scripts/scanner-leads.js ingest|detect|config-audit|canary|canary-fixture|controls|gate --self-test` (exit 0/1/10/64) as **leads, never findings** — normalized (rule, CWE when present, canonical file:line, sanitized message; snippet text never read, token-shaped values redacted, escaping/scheme locations dropped and counted) and deduplicated by CWE+sink with triage states (`untriaged`/`scanner-suppressed` noted never trusted). Loupe never bundles, installs, or runs a scanner (installed-scanner detection for semgrep/gitleaks/osv-scanner/zizmor is report-only PATH lookup), never live-verifies a flagged secret, and never runs DAST by default; absence of scanner evidence is a coverage `not_inspected` note (exit 10), never a blocker and never clean. A canary fixture (known-bad, only under `.loupe/canary/`) proves a scanner can see before its silence is trusted — silence at the canary is broken, not clean — and a hostile scanner-config audit flags `.gitleaks.toml` allowlists / semgrep exclusions / ignored-vuln lists as attack surface at file:line (broad allowlist trips exit 1; a config change in a PR does not suppress that PR's leads). Five-question triage (reachable → attacker-controlled source → security decision → control on the path → scope/variants) decides each lead; confirmed leads attach as `scannerEvidence` only after a Loupe trace (validator-enforced verdict + same-file), and refuted leads record an outcome — `false-positive` ≠ `accepted-risk` (never refuted) ≠ `mitigated` ≠ `used-in-tests` — with refutation, scope, expiry, and a file:line control citation. Rejected findings persist in the private baseline's `rejected` list with a hash of the cited control lines, suppressed only while that code is unchanged and unexpired (control change, expiry, or a fresh confirmed re-filing re-raises; `falsePositiveShare` per category in `baseline.js check` output; SARIF exports outcome findings with `suppressions[]` justifications). `.loupe/controls.json` registers known sanitizers/guards hunters must consult (`controls validate`: shape 64, stale/missing 10; Loupe ships its own registry). `scanner-leads.js gate findings.json` maps a findings document to a CI exit code. A recurring confirmed class (≥2 in a category, enforced) generates an opt-in Semgrep tripwire rule + positive/negative fixtures via `scripts/semgrep-tripwire.js` (YAML shape-checked by string structure, hostile pattern/message cannot inject structure; Loupe never runs Semgrep). Audit/review/PR/assurance skills and the ruleset wired. Ideas in Loupe's own words; see docs/scanner-leads-fp-loop.md and NOTICE.

- Insecure-defaults corpus + domain checklists: new `review-insecure-defaults` domain skill built as a corpus whose three artifacts must agree category-for-category — workflow rows in `SKILL.md`, candidate patterns in `seed-patterns.json` (11 own-derived TS/Node/Mongo/MCP categories: env-fallback secrets, hardcoded default secrets, CORS wildcard, auth open by default, debug/dev bypass, TLS verification off, cookie/session defaults, registration privilege defaults, network bind exposure, disabled security controls, permissive Mongo/MCP defaults, each with its primary CWE), and `references/<category>.md` with Report-when/Skip-when plus vulnerable/secure example pairs. Zero-dependency `scripts/corpus-check.js validate|scan --self-test` (exit 0/1/10/64) proves the triple agreement (including: vulnerable example matches a seed pattern, secure example matches none) and collects sweep candidates **unclassified**, deduplicated `category:file:line`, pattern ids only — raw matched text is never emitted, since a hit may sit on a secret literal. Derived stack patterns from the target's own config shapes are required (`--derived`); missing/empty is a named `derived-stack-patterns` coverage gap, never clean; an unreadable or drifted corpus aborts the sweep with zero candidates instead of guessing categories; zero inspected files/symlinks/caps are gaps. Candidates are decided by a refuting verifier starting at refuted, killing steps in order (reachable in production → insecure value runs → actually insecure → reaches a security decision, sink cited → deployment supplies the variable, which lowers severity and never refutes); incomplete trace = refuted. Domain references added under the relevant `review-*` skills: dimensional money/time-unit propagation (paise↔rupees, NAV×units, %/bps/fraction, ms/s, with planted-bug fixture + clean control; deliberately not scripted), secret-serialization, bypass patterns (parent-resource IDOR, session revocation, webhook HMAC, Mongoose mass assignment, indirect XSS, ZIP-slip), and server-vs-attacker-controlled + framework-mitigated tables for TS/Node/Mongo/React/Phaser. Audit walk, review routing, help list, and the ruleset wired. Ideas in Loupe's own words (Trail of Bits CC-BY-SA-4.0 corpus architecture; Sentry and VibeSec Apache-2.0 reference shapes; no text or corpora copied). See docs/insecure-defaults-corpus.md and NOTICE.

- Variant sweep + PR-drive hardening: after any confirmed fix (and before finalizing a review/audit finding) Loupe sweeps for variants of the same root cause — match only the known bug first, generalize one axis at a time (identifier/route/method/caller/entry-point/auth-state/tenant/data-shape/sink), triage every hit, loop until nothing new, one sweep narrow (≤40 files, validator-enforced). The sweep is recorded in findings.json as `variant_query` {patterns (git grep, never option-like), axes, filesScanned, outcome} and variants link to the original's fingerprint family via `variantOf`/`family` (family consistency + cycle checks in the validator; links propagate to the private baseline — adding is annotation, changing/dropping un-knows — and to SARIF properties). The PR drive gains a private cross-round ledger `.loupe/pr-ledger.json` checked by zero-dependency `scripts/pr-ledger.js validate|check [--root --base] --self-test` (exit 0/1/10/64): stable ids, `open|fixed|rejected|deferred` with reasons + revisit triggers, append-only history, declared scope globs, per-round blocking counts; rejected entries re-open only with recorded new evidence; fixed entries require a fix pin (regression test failing on pre-fix code) or an explicit waiver reported incomplete; oscillation detectors (blocking non-decreasing 3 rounds, same entry open 3 rounds, fixed twice) escalate; a mechanical scope guard keeps diff + untracked files inside the declared globs (tracked ledger escalates); convergence requires zero blocking + no open entries + clean scope, deferrals/waivers make it partial, and hitting `maxRounds` reports capped, NOT converged, never clean or approved. Finalize strips drive residue and re-runs the scope guard as proof. loupe-pr/loupe-review/loupe-audit skills and the ruleset wired. Ideas in Loupe's own words from Trail of Bits' skills (CC-BY-SA-4.0; no text copied). See docs/variant-sweep-pr-drive.md and NOTICE.

- Boundary/cycle checker: zero-dependency `scripts/boundaries.js` parses import/export-from/require/dynamic-import specifiers (JS/TS/JSX/TSX/MJS/CJS), resolves relative paths plus tsconfig/jsconfig `paths`/`baseUrl`, builds the module graph, detects import cycles (SCC; type-only edges excluded), and enforces declared rules from the committed policy file `.loupe/boundaries.json` (glob-ish from/to patterns, `peer:true` sibling isolation such as `games/* ↛ games/*`, allowlist exceptions requiring reason + expiry — expired exceptions stop suppressing and are reported). Crossings/cycles are confirmed `kind:"design"` findings in a findings.json-compatible report with `--findings-out`/`--sarif-out` through the existing "Loupe Design" SARIF run, so the design baseline gates only new crossings. Ca/Ce/Instability per top-level module ship as trend-ready JSON; zone-of-pain candidates are minor needs-evidence guidance that never blocks, and Abstractness/Distance are deliberately not computed. Exit 0/1/10/64 with `--self-test`; zero inspected files, unresolved or non-literal dynamic specifiers, symlinks, and scan caps are named gaps (incomplete, never clean). Optional `--dependency-cruiser-out` generates a config for the external MIT tool, which is a model, not a dependency. Loupe ships its own `.loupe/boundaries.json` (one of four tracked policy files under `.loupe/` — `boundaries.json`, `controls.json`, `guidance.md`, `fitness.md`; the rest stays gitignored) and passes it clean with no allowlist exceptions. Architecture/system-design/audit skills and the ruleset gained the boundary check. See docs/boundaries.md and NOTICE.

- Design-findings envelope: `findings.json` gains a `kind:"design"` half (axis; `blocker|major|minor|note` severity on its own scale; confidence; evidence kind `proposed|implemented|retired` × `code|document|runtime|deployment` × `unverified|assumed|documented|observed`; flow/component/invariant; consequence; smallest fix; reversibility; blast radius; status `open|accepted-tradeoff|deferred-debt|needs-evidence|resolved|refuted`; `decisionRef`/`revisitWhen`/`expiresAt`; fingerprint = ruleId + component/flow + invariant). Severity is calibrated qualitatively with no numeric scorecard gates; correctness, tenant authorization, sensitive-data/deletion, migration, and recoverability are non-compensable gates (validator-enforced major floor, documented/observed evidence required for confirmed blocker/major). A fresh-eyes design verifier returns confirmed/refuted/needs-evidence/tradeoff-accepted/debt-recorded — only confirmed open blocker/major gates. Separate private design baseline `.loupe/baseline.design.json` via zero-dependency `scripts/design.js baseline create|check [--fail-on-new]` (gate only new/worsened; expired acceptance returns to open, silent renewal un-knows; exit 0/1/10/64, `--self-test`); the security baseline and SARIF security run exclude design findings. ADR-lite + decision-debt register in `.loupe/decisions/` (MADR-minimal with revisit trigger and finding ids, supersession links validated, accepted trade-offs must link an accepted ADR or they are suppression; debt records interest/principal/frequency/trigger/status), validated by `scripts/design.js decisions validate`. SARIF gains a separate "Loupe Design" run (confirmed locatable only, blocker→error/major→warning/minor→note, no security-severity; trade-offs/ADRs/needs-evidence excluded). Architecture/design/system-design skills and the ruleset gained the verifier rubric, invariant-conflict Preserve/Layer/Revise handling, handoff rules, and the anti-vocabulary rule. Ideas implemented in Loupe's own words; MADR template shape is dual MIT/CC0. See docs/design-findings.md and NOTICE.

- Standards tagging + coverage honesty: findings gain an optional-but-strict `standards` block (primary `CWE-<n>` + optional secondaries, edition-pinned OWASP Top 10:2025 `A01:2025`, API Top 10:2023 `API1:2023` on API surfaces, LLM Top 10 2025 `LLM01:2025` only with an LLM/agent surface, explicit `not_applicable` allowed; bare unpinned ids rejected; curated ~45-entry CWE short-name table, full dictionary not vendored). SARIF exports both layers — `run.taxonomies[]` + rule `relationships[]` for CWE and GitHub `properties.tags` (`security`, `external/cwe/cwe-<n>`, OWASP tags) with `security-severity` and confidence-derived `precision`; rules are now per category × severity × confidence × standards signature, so ruleIds gained a confidence suffix (e.g. `loupe/authz-29ba2f/high-confirmed`). Findings documents gain a top-level coverage ledger-lite (`coverage` block) (`not_inspected` list + units of entry surface × trust boundary × attack class with stable ids and planned/in_progress/blocked/covered/candidate/deferred/out_of_scope/not_applicable statuses; `covered` requires non-empty `reviewed_paths` plus a check naming invariant/method/result, validator-enforced) checked by zero-dependency `scripts/coverage.js validate|summary [--gate]` (exit 0/1/10/64; no ledger is incomplete). Deferred/blocked/not-inspected coverage makes reports partial, never "no issues found", and a coverage percentage is only shown next to the deferred/blocked list; audit/review/PR skills and the ruleset gained tagging, ledger, `not_inspected`, and coverage-critic discipline. Baseline interplay: adding tags to a baselined finding keeps it known, changing/dropping its classification un-knows it, coverage changes never un-know, and partial-coverage documents cannot create a baseline without `--allow-incomplete`. Only standard identifiers and short names are used, in Loupe's own words; see docs/standards-coverage.md and NOTICE for OWASP/CWE attribution and license fencing.

- Audit-context dossier + entry-point inventory: audits on unfamiliar code now start with `scripts/entry-points.js` (zero-dependency heuristic inventory of mutating HTTP routes, MCP write tools, jobs/cron, webhooks, and sensitive reads, classified unauthenticated/authenticated/owner-scoped/admin/internal/review-required — ambiguous auth is review-required, never assumed safe; JSON output, `--self-test`, exit codes 0/1/10/64, zero-inspected fails incomplete) and a no-findings context dossier (`.loupe/audit-context.md`) as a hard gate before hunting: assumptions & guarantees scoped to entry points/money/auth, grep-able `UNCHECKED-ASSUMPTION:` lines with file:line, open questions ranked as hunting leads, schema-shaped subagent returns. Findings gain an optional `entryPoint` label (findings.json, SARIF properties, baseline records). Ideas adapted in Loupe's own words from Trail of Bits' skills (CC-BY-SA-4.0; no text copied). See docs/audit-context-entry-points.md and NOTICE.

- SECURITY_MODEL.md support: Loupe resolves root → component policy files (`scripts/security-model.js resolve|check`), findings cite `INV-n` invariants (`invariants` in findings.json, SARIF properties, baseline records), and a zero-dependency stale-reference check flags backticked paths/symbols that no longer exist, hidden/bidi characters, and symlinked/escaping policy files. Only resolved exclusions (confirmed + owner + unexpired review-by + matching scope) suppress a finding; accepted risks carry review-by dates and expiry is surfaced by `baseline.js check`; a suspected invariant break is reported, never recorded as an accepted risk. Design adapted from Sentry's Apache-2.0 security-model skill; see docs/security-model.md and NOTICE. Loupe ships its own SECURITY_MODEL.md.
- Standards bundle: "Rationalizations to Reject" sections and a no-severity-prefilter rule in the audit/review/PR skills and ruleset; findings-vs-gaps separation (`gaps` in findings.json, partial-run reporting) and per-finding evidence level (`source|build|runtime`); shared checker exit-code contract (0 clean / 1 findings / 10 incomplete / 64 invalid) across validate-findings, findings-to-sarif, baseline, and security-model, with `--self-test` on each and zero-inspected-items failing incomplete; verifier Step-0 claim restatement with standard/deep routing; differential-review guidance in loupe-pr (risk not size, blame removed security code). Ideas adapted in Loupe's own words from Trail of Bits' skills (CC-BY-SA-4.0; no text copied). Note the exit-code change: invalid usage/input in these CLIs now exits 64 (was 1/2), and recorded coverage gaps exit 10.

- Baseline + incremental audit: full audits write a private `.loupe/baseline.json` (stable finding fingerprints + per-file content hashes); reviews/PRs count baselined findings as known instead of re-reporting or blocking on them; incremental audit re-reviews only changed/added files. `scripts/baseline.js` create/check with `--fail-on-new` CI gate. Baseline lists unfixed defects — keep it gitignored, never commit it.
- Independent second check: CRITICAL/HIGH/MEDIUM findings are re-traced by a verifier agent that did not find them; verdicts confirmed/unclear/conditional/refuted gate what reaches the report or PR.
- Machine-readable findings: `findings.json` schema, `scripts/validate-findings.js`, and `scripts/findings-to-sarif.js` (SARIF 2.1.0 for GitHub code scanning). Design ideas adapted from Cloudflare's MIT security-audit-skill; no code copied. See docs/findings-baseline-sarif.md.

### Whole-stack hardening round 5 (review round 5)

A fifth fresh-eyes whole-stack review was fixed in full: corpus
groups are no longer opaque — inner unbounded atoms flatten into
the enclosing run per branch (`(?:a*)(?:a*)b`, `a*(?:a*)b`,
`.*(?:x.*)y`, `(?:.*)(?:.*)y` reject; a required separator
inside the group still pins disjoint enclosing atoms, a
skippable group pins nothing) and class escapes decode
(`[\x61]*a*b`, `[\u0061]*a*b` are `[a]*a*b`, range endpoints
included); shipped seed bounds widened to `{0,64}` (scope
whitespace, env-name suffix, `\w{0,64}(secret|…)\w{0,64}`
variable names) and still match their fixtures. The
zero-dependency check scans optional-computed members
(`module?.['require']`, `process?.['mainModule']?.require`,
`require?.['resolve']`), string-escaped member names
(`module['requ\u0069re']`, `module['\x72equire']`), flags
non-literal member names on module/process/require bases
(`module['requ'+'ire']`, `module[foo]`,
`process['main'+'Module'].require`; `process.env[foo]` stays
ordinary code), captures `createRequire` loader-factory calls
(an immediate call's specifier; any other factory use is
non-literal), reads regex literals after `for await (…)`, and
bounds `\u{110000}` instead of throwing. Security-model
confirmation/owner token sets extended (provisionally/
tentatively/conditionally/partially confirmed, confirmed
unverified/incomplete/open/expected/planned/scheduled/in
progress/under review/to follow/forthcoming/draft/placeholder/
outstanding/waiting, confirmed if/unless; placeholder/
unconfirmed/provisional/dummy/example/inactive/departed/
former owners, `t.b.d.`, `tbd123`, "alice — to be confirmed"),
full sets listed in `docs/security-model.md` with the
ordinary-word warning (may/after/next within ten tokens void),
a sentence boundary resets the qualifier window ("confirmed.
Owner: May Chen" confirms; plain confirmed and "confirmed — no
issues found" still confirm), and Unicode-letter owners are
names. Scanner broad allowlists judge optional atoms beside a
broad atom (`\s*.*`, `.*\s*`, `\w*.*`, `x?.*`, `.*x?`,
`[a-z]*.*`, `(?:x)?.*`, `.{0,63}.*`), universal ranges
(`[\x00-\xff]*`, `[\x00-\x7f]*`, `[ -~]*`), Go anchors
(`\A.*`, `.*\z`), and regex whole-trees (`src/.*`, `src/.+`,
`^src/.*$`, `(?:src/.*)`), while `(.)?`, exact `.{64}`,
`[^/]*`, and `src/[a-z]*.js` stay narrow. Boundaries
allowlist coverage models slash-free-anywhere semantics
(`*.js` → `*.js`, `*.{js,ts}`, `domain` → `infra`, `*.js` →
`db.js`, `domain` → `db.js`, `a.js` → `infra` are gaps), a
whole rule side on either side is a gap
(`src/domain/**` → `src/infra/db.js` included), and leading
`**` no longer covers everything regardless of the rest
(`**/a.js` → `**/db.js` stays narrow). Baseline scope negation
covers negation after the path through a copula/dash window
(`src/a.js is excluded`, `src/a.js — excluded`, `src/a.js is
not covered`), a negated specific path overriding a broader
prefix (`covers src/ but not src/a.js`), exclude/omit/skip/
ignore verbs, `out of scope src/a.js`, and curly-apostrophe
`doesn’t cover`. Pre-check patch-check `sensitiveModes` is
deduplicated (gitlink named once), a dead mode branch is
removed, and deleted-symlink sections are documented as named.
Regression tests: `tests/whole-stack-r5.test.js`.

### Whole-stack hardening round 4 (review round 4)

A fourth fresh-eyes whole-stack review was fixed in full, with
structural/whitelist fixes over synonym lists: corpus patterns
with two overlapping unbounded quantifiers in one run (`a*a*b`,
`.*.*x`, separator-overlap `.*x.*`, case-insensitive overlap)
are rejected — shipped seed patterns rewritten to bounded
equivalents (`\s*\[?\s{0,8}`, bounded env-name suffix) and
still match their fixtures; the bound is stated precisely, not
as a no-catastrophic-shape claim. The zero-dependency check
scans regex-after-control-paren (`if(a) /'/.test(b)`),
`\uXXXX`-escaped identifiers, `require?.()`, computed members
(`module['require']`), `process.mainModule.require`, and flags
interpolated/concatenated/non-literal specifiers.
Security-model owners/confirmation are token-structural: any
placeholder token anywhere in the owner, or any
negation/future/modal/qualifier token near "confirmed", fails
("confirmed — no issues found" still confirms). Scanner broad
allowlists judge alternation branches and broad-atom
concatenations, near-universal classes (`\S*`, `[^ ]*`),
bounded-large repetitions (`.{0,9999}`), and whole-tree globs
from the shared `TREE_NAMES` list in `scripts/lib.js` (also used
by boundaries, so `scripts/**`/`web/**`/`api/**` are broad and
`[^/]*`/`src/[a-z]*.js` stay narrow — candidate splitting no
longer fragments character classes). Boundaries broad-allowlist
gaps now include brace/wild whole-tree spellings, one-side
whole-tree entries, and entries covering a whole declared rule.
Pre-check names symlink/gitlink retargets (`index abc..def
120000`) and reads CRLF patches; patch-check sensitive modes
match. Eval ablation `earnsContext` drops passRate (trigger
regression gates, trigger-only improvement earns nothing).
Skill-audit strips only a trailing CR (lone-CR overwrite
leads). Baseline scope negation is token-based
(excluded/uncovered/outside/doesn't-cover/non-covered), and
`hashTree` caps empty-directory breadth and honours
`maxFiles: 0`. Sync-adapters drops a dead constant and states
its partial-write behaviour honestly. Weak pins repaired
(symlink-only hashTree cap, scanner narrow at line/CLI layer,
boundaries `--root=--dashroot` consumed outcome). Regression
tests: `tests/whole-stack-r4.test.js`.

### Whole-stack hardening round 3 (review round 3)

Whole-stack review round 3 hardened the same surfaces again:
security-model placeholder-owner synonyms (`nobody`, `unowned`,
`—`, `(none)`, `to be assigned`, …) and future/question/negated
confirmation (`will be confirmed`, `confirmed later`,
`confirmed? No`) no longer resolve an exclusion; corpus patterns
with sequential overlapping quantifiers (`a*a*a*b`, `.*.*.*x`,
`\w+\w+\w+`) are rejected; scanner-config broad spellings
(`(?:.*)`, `[\s\S]*`, `[^]*`, `.*?`, `(?s:.*)+`, `(.)*`,
`src/**/**`, `.{0,}`) trip `config-audit`; the zero-dependency
check scans through comments (`require /*c*/ ('x')`), template
interpolations, `module.require`, and regex literals;
boundaries whole-tree allowlists on both sides (`src/**` →
`src/**`) are gaps; pre-check names new symlink/gitlink diff
sections as skipped (incomplete); skill-audit no longer leads on
CRLF files; `--flag=--value` is consumed by every checker CLI,
not just four; fitness `script:`/`reference:` entries are
not-executed under `--run-fitness` (exit 10); and the eval
ablation delta rule (improvement on ≥1 axis, regression on none,
ceiling-equal neutral) is stated consistently in the ruleset,
audit skill, and checker headers. Regression tests:
`tests/whole-stack-r3.test.js`.

### Whole-stack hardening round 2 (review round 2)

A second fresh-eyes whole-stack review was fixed in full:
catastrophic-regex shapes hidden at nesting depth or behind
alternation (`((a+))+$`, `(a|aa)+$`, `(a?)+$` — conservative
rejection, documented), single-star glob ReDoS bounds in PR-ledger
and boundaries patterns, security-model negation/placeholder
spellings ("not yet confirmed", "confirmed: no", "none yet"),
entry-point auth signals inside multi-line block comments and
regex literals, pre-check C-quoted binary paths / copy-only
sections / mode-change-with-content, scanner broad-pattern
spellings (`(?s:.*)`, `.+.*`, `./**`, `**/src/**`, `src/*`) and
`config-audit` exiting 10 on its named not-inspected gap, OSV
fixed-only/last-affected-only ranges, prerelease ordering, and
ecosystem trim/unknown handling, baseline scope token boundaries
(negated/suffixed scopes cover nothing) and symlink target-class
markers (same-class retarget is the documented residual),
boundaries broad-allowlist/include gaps, PR-ledger broad-scope
spellings, structural-diff duplicate identities (weakest wins) and
`filesInspected` honesty, redaction breadth (Basic auth,
token@host, `glpat-`, `npm_`), guarded-writer symlinked-root
refusal and guarded sync-adapters writes, eval ceiling-axis
neutrality, check-deps invalid-root exit 64 and template/dynamic
specifier scanning, `--flag=--value` consumption in
baseline/design/scanner-leads/security-model, and fitness FF-4 as
an executable node command with npm checks not-executed (exit 10)
under `--run-fitness`. Regression tests:
`tests/whole-stack-r2.test.js`; round-1 tests that could not fail
were repaired to assert the real guard/verdict.


### Whole-stack hardening round (review round 1)

A fresh-eyes whole-stack review (security/quality/docs) was fixed in
full: expired SARIF suppressions, unknown-field smuggling through
exporters, symlinked `--out` writes, corpus/PR-ledger regex and glob
bounds, silent design renewal, expiry horizon, security-model
placeholder owners / negated confirmations, entry-point auth signals
in comments/strings, OSV range/ecosystem correctness, broad scanner
allowlists + more config files audited, binary/mode/rename diff
skips in pre-check, baseline scope/control-hash escapes, fitness
execution trust gate, backdated clocks, design-baseline gap exit,
supply-chain path escape/credential redaction/pnpm integrity,
scanner secret redaction breadth, structural-diff entry identity,
zero-covered coverage, eval ablation Δ≤0, boundaries broad
allowlist/cycles-off/exclude gaps, PR-ledger scope/blocking/rename
escapes, walk/read caps, contract-diff quadratic canonicalization,
Unicode tag characters, baseline symlink class markers, and git
`--no-textconv --no-ext-diff`. Quality: shared `scripts/lib.js` leaf
(unified secret-name/control-char constants, CLI parser, guarded
writer) migrated across CLIs, coverage-ledger extraction removing
the coverage→findings cycle (boundaries allowlist now empty),
missing-root crashes exit 64, controls registry name-at-line
verification, fitness entries pointing at real repo checks.

### Known limitations (backlog, not release blockers)

- PR #19 round-2 Nice-to-haves beyond the cheap set (bare
  fragment redaction, the fitness-doc backtick/overclaim,
  `publicKey=ssh-ed25519`, `gate --help`) remain backlog:
  the remaining shape-boundary variants from that review
  were not taken in round 2.

- pr-ledger canonical grammar false-positives on some
  legit `dist/`/`out/` build output (`bundle.min.js`,
  digit-free 8-char hashes, `main-es2015.js`,
  `vendors~main.js`, extra `.html` pages): clean the
  build tree before checking. Descriptive named chunks
  are the same gap: a route/feature-named chunk
  (`settings.<hash>.js`, `checkout-<hash>.js`) is not a
  canonical stem, so it is a named gap even
  hash-suffixed; only canonical-stem/numeric chunks
  converge.
- Scanner generic-config discovery can still
  false-positive on unknown non-scanner root/near-root
  YAML/TOML/JSON configs whose entries merely look like
  broad exclusions (known non-scanner basenames such as
  codecov/dependabot/compose/mkdocs are excluded): the
  gate trips (exit 1) with no override. Narrowing the
  exclusion-shaped entry is the only fix until the
  discovery backlog item narrows the sweep further.
- Cursor own-hook recognition misses some node layouts
  (Chocolatey/proto/Nix/snap and non-home installs of
  recognized managers), and a compound own hook
  (`node …/loupe-activate.js; /usr/bin/notify-done`) is
  foreign: reinstall duplicates it, uninstall leaves it
  (CLI says "No recognized Loupe hooks"); bare `node`
  or manual edit works.
- pr-status cleanup failure exits 0 with `ok:true`;
  consumers must inspect `cleanup.failed` (documented in
  `docs/pr-status.md`).
- Design debt horizon is shape-based, not semantic:
  substantive-looking nonsense can unlock 5 years, some
  short legit triggers cap at 2 years.
- `cleanText` helper is duplicated across five scripts
  with divergent bounds/replacement characters
  (consolidation deferred, not behavior-neutral).
- entry-points.js heuristic is 15,628 lines; split/ceiling
  deferred, false positives fail closed to review. It was
  recounted at 15,628 lines after round-44
  code landed; recount again before release rather than
  trusting the figure.
- Install's exact child-process allowlist will refuse a
  legitimate future Ponytail hook shape until a maintainer
  reviews and allowlists it (deliberate fail-closed
  trade-off; no override flag, see
  `docs/vendor-ponytail.md`).
- Scanner custom-config discovery is bounded (depth,
  caps, skipped trees — see
  `docs/scanner-leads-fp-loop.md`); configs outside that
  scope and CI-embedded scanner flags stay uninspected,
  so `config-audit` remains exit 10, never clean.
- Plain `/evil/loupe/hooks/…` (and vendor Ponytail)
  commands are
  indistinguishable from a moved checkout and are
  treated as own; corpus `.txt`/`.md` files gap in scan
  mode until inspected.
- Round-38 Should backlog (shape boundaries, not
  blockers): coverage labelled-prose (`Label: value`)
  placeholder/secret detection can still
  false-positive on prose that merely resembles a
  labelled assignment — reword the label; design
  conditional/example acceptance prose does not name
  a finding, so it cannot support an accepted
  trade-off — state acceptance plainly; eval
  placeholder-model detection treats whole-name
  `auto`/`default`/`test`/`current`/`same` as
  placeholders for `run.model`, so router/deployment
  aliases earn nothing — record the underlying model.
- A bare `**` in `.eslintignore` trips the scanner
  gate with no override — narrow the entry; scanner
  `config-audit` does not sweep generic `.ini`
  configs (scanner-named ones are discovered), so
  broad exclusions there stay uninspected.
- Boundaries: DI mocks in test files can surface as
  a major design finding; work around it with a
  scoped, expiring allowlist entry. Entry-points may
  miss obscure route/handler/`next` alias spellings.
  Cursor own-hook recognition misses hook commands
  with extra suffixes, so reinstall can duplicate
  and uninstall can leave them. Sync download-exec
  checks do not refuse bare install lines
  (`pip install`, `npm install -g`, kin) in the synced
  ruleset; install-time code execution there is a
  documented scope boundary.
- Stack routing has no dedicated routing yet for
  Phoenix, Vapor, chi/gorilla, Quarkus,
  ASP.NET, or frontend-library-only signals; an
  unrouted pack is a blind spot to name, not clean.
  Skill-audit does not yet lead on `acceptEdits`
  permission settings in documented config.
- Security-model policy visible only in a
  blockquote or an `sr-only` element can
  false-positive as non-policy and suppress
  nothing — put policy in plain body text.
  Near-invisible but nonzero opacity/font-size sits
  on a shape boundary and may be judged either way;
  do not rely on faint or tiny text for policy.
- Round-39 Should backlog (shape boundaries, not
  blockers): security-model hiding via unrecognized
  framework utility classes or CSS `var()` values
  (`display`/`opacity`/`visibility`) may not be
  judged hidden, and ambiguous `Closed`/`Gone`
  headings are not reliably dead-policy headings —
  put policy in plain visible body text under a
  plain heading; a mixed category list (valid beside
  negated/unknown categories) can resolve narrower
  than written — one category per exclusion. PoC
  artifacts under suffixed ephemeral dirs
  (`dist-old/`, `build2/`, kin) may escape the
  ephemeral-tree refusal — keep PoCs in a durable
  tree. Scanner `config-audit` does not sweep
  `.prettierignore`, `.coveragerc`, or dependabot
  `ignore:` entries, so broad entries there stay
  uninspected. ASVS requirement ids are shape-checked
  only, so a zero section/requirement (`1.0.0`) can
  pass — verify the exact id or use `null`.
  Cursor own-hook suffixes, bare sync install lines,
  and non-JS stack routing gaps remain as documented
  above.
- Round-40 Should backlog (not blockers): no dedicated
  performance regression suite yet, and stack-routing
  classification caps/budgets are shape-based rather
  than measured — a perf suite and cap tuning pass are
  deferred, so a slow or capped classification is a
  named limitation, not a clean verdict. Owner
  email-only and surname-only shapes need a dedicated
  pass (state a full named person meanwhile; do not
  rely on an email address or a bare surname counting
  as the owner). `entry-points.js` size/split remains
  deferred (recount its line count at release time
  rather than trusting the figure above). Node support
  is CI-tested on Node 22 only — no version matrix —
  and `hooks.json` JSONC (comments/trailing commas)
  stays unsupported strict-JSON-only, now with a named
  error. Cursor own-hook recognition still misses the
  layouts documented above.

- Round-41 Should backlog (shape boundaries, not
  blockers): coverage placeholder-noun prose was
  fixed in round 41 — singular todo/placeholder
  noun phrases (`POST /api/todo-items`, `todo
  deletion requires owner`) are valid in the
  noun-phrase shapes the placeholder check
  recognizes — a shape boundary, not every prose
  field or phrasing; bare `TODO:`/`FIXME:` markers
  and marker-beside-noun forms stay invalid.
  Framework-auth guard spellings beyond the
  explicit 401 return/throw form — Next.js
  `redirect('/login')` after `auth()`, Clerk
  `auth.protect()`, NextAuth `getSession({req})`,
  and else-branch guards — classify
  review-required (fail-closed), not
  authenticated; use the explicit guard form or
  expect a review note. npm workspace links are
  a named gap, not measured contents: the
  in-tree member's own dependencies still need
  their own lockfile scan. Node support remains CI-tested on
  Node 22 only, and the 24-skill uninstall list
  is manual (`npx skills remove`, see INSTALL).

- Round-42 Should backlog (not blockers): pr-status
  paste forms `#12` and `owner/repo#12` are friction
  (paste the full PR URL meanwhile); contract-diff
  OpenAPI handling ignores the whole `info` block
  (title/description/version, even its removal) beside
  `components.schemas`/`definitions`, while `paths`
  and the `openapi`/`swagger` version key stay
  breaking-until-classified surfaces — it is not an
  OpenAPI differ, so use oasdiff for OpenAPI
  documents and review `info` changes by hand if
  they matter.
- Round-43 Should backlog (not blockers): Go
  `http.HandleFunc` handlers are not inventoried as
  entry points — server-language files beside clean JS
  are named gaps (exit 10), never a clean pass, so trace
  those handlers by hand until a dedicated Go inventory
  lands; coverage `partialReasons` are flat
  machine-readable codes with no per-unit detail, so a
  consumer that needs which unit or check made a run
  partial must inspect the ledger itself; contract-diff
  removal/change of existing OpenAPI `tags`/
  `externalDocs` metadata stays breaking-until-classified
  (only additive metadata is compatible), so review such
  edits by hand or with oasdiff. (pr-status paste forms
  remain as documented in the round-42 backlog above.)

- Round-44 Should backlog (not blockers): contract-diff
  `x-tagGroups` and `jsonSchemaDialects` stay
  breaking-until-classified surfaces (only additive
  `tags`/`externalDocs` metadata is compatible), so review
  such edits by hand or with oasdiff; fitness
  `command: node check.ts` is not a validated/executable
  form (only `.js`/`.mjs`/`.cjs` node scripts are), so it
  gaps not-executed (exit 10) until compiled or wrapped in
  a `.js` check; stack-classify manifest shape checks are
  basic shape sanity, not full TOML/go.mod parses, and the
  remaining text manifests (`Gemfile`, `pom.xml`, ...) route
  by presence/dependency tokens only, so a malformed one
  may not gap. (Earlier Should backlogs above remain as
  documented.)
- PR #19 round-1 Should backlog (not blockers):
  scanner-leads SARIF ingest caps each dimension (input
  bytes, runs, results, leads, message length) but has no
  single aggregate amplification budget across
  runs × results × locations × rules, so a hostile SARIF
  at every cap at once can still amplify work and output —
  treat large SARIF as untrusted input and bound it
  upstream until an aggregate cap lands. entry-points
  caps files/file-size/total-bytes but has no aggregate
  cap on inventoried entries or report size, so a tree
  with very many entry points can produce an unbounded
  inventory — page or trim the report downstream. The
  documented skills install (`npx skills add ...`, see
  INSTALL.md) does not pin the Skills CLI version, so
  install behaviour can drift with the upstream CLI —
  pin or vendor it before relying on install in CI.
  There is still no dedicated performance budget or
  regression suite for the checker CLIs (see also the
  round-40 entry): slow paths are bounded by input caps,
  not measured against a budget, so a performance
  regression can ship unnoticed until the perf suite
  lands.

## 1.1.0

- Fix Windows Skills CLI install: spawn npx.cmd with shell so install.js does not fail with EINVAL.
- System Design: loupe-system-design plus slash skills loupe-design, loupe-architecture, loupe-flow.
- /loupe-design existing|proposed|compare, /loupe-architecture, /loupe-flow.
- Generated design notes stay under ignored .loupe/system-design/.
- System Design analysis depth focused|standard|deep (default standard), independent of mode; staged discovery, in-session evidence reuse, and summary/standard/detailed reports.
- Default standard reports list inspection limits and important unknowns so skipped surfaces are not treated as a complete picture.
- Compare reconciliation runs only in compare mode.
- System Design fixture evaluator covers inspection scope, evidence classification, modes, depths, and report levels without an LLM or external service.
- Restore the Ponytail default mode that existed before Loupe installation; preserve later user edits and retain Ponytail mode when using --keep-ponytail.
- Serialize Loupe-managed Cursor hook updates with a local lock and atomic file replacement; preserve foreign hook entries.
- Route Loupe's bundled Ponytail hook install/uninstall through the same safe updater instead of bypassing it with the upstream script.
- Report Skills CLI installation failures as partial installs with a non-zero exit status.
- Add a report evidence-manifest validator and a primary-host System Design integration runbook for focused, proposed and compare scenarios.
- System Design host validation remains an explicit Cursor/release check; fixture CI does not claim to run an LLM.
- Use physical line counts for source citations; validate physical line bounds.
- Preserve installs on configuration failure during reinstall.

## 1.0.0

- Umbrella install: vendors Ponytail; node scripts/install.js installs Ponytail hooks with defaultMode: full + Loupe skills.
- Security skills: loupe, loupe-review, loupe-audit, loupe-help, loupe-pr, review-*, db-a-plus.
- /loupe-review /loupe-audit: Ponytail quality + Loupe security (security-only to skip Ponytail).
- /loupe-pr: PR lifecycle (default review-only; drive to fix/re-review/approve).
- PR status loader: scripts/pr-status.js start → stage → complete/fail (posts immediately at review start).
- Final findings review: scripts/pr-review.js with branded compact chrome (28px mark).
- Brand identity: Figma mark/lockup, docs/brand.md, human-readable PR comments.
- Loupe session hooks demoted (advanced only); Ponytail owns always-on.
