# Tiered PoC, fix-verification, pre-check, guidance, effort, patch-file mode

Proof is tiered by severity, closure is evidence rather than absence,
and the cheapest checks run locally with no model at all. This doc is
the contract; `scripts/findings.js` (schema), `scripts/baseline.js`
(closure), `scripts/findings-to-sarif.js` (propagation), and
`scripts/pre-check.js` (model-free checks) enforce the mechanical
parts. Ideas are Loupe's own implementation; see NOTICE. No hooks, no
SDK machinery: every piece here is a file format, a validator rule, or
a zero-dependency script a human or agent runs explicitly.

## Tiered proof requirement

| Severity (verdict `confirmed`) | Required proof |
|---|---|
| CRITICAL / HIGH | bounded `poc` artifact, or explicit `pocWaiver` |
| MEDIUM / LOW | exact `trace {source, sink, precondition}` |
| INFO | attack path as before |

```json
"poc": {
  "artifact": ".loupe/poc/f-1.js",
  "bounded": true,
  "usesLiveCredentials": false,
  "usesRealData": false,
  "marker": "LOUPE-POC-F1",
  "reproducesOnBaseline": true
}
```

Rules the validator enforces (`scripts/validate-findings.js`):

- **Bounded** means the PoC stops at proof: one synthetic record, one
  marker line of output, no exfiltration, no persistence, no lateral
  movement, no volume. A PoC that dumps a table to prove one row was
  readable is itself an incident.
- **No live credentials, no real data.** Synthetic accounts, seeded
  rows, local harness. `usesLiveCredentials` and `usesRealData` must
  be literal `false`; a proof that needs a real credential is not a
  PoC, it is a waiver with a reason.
- **Marker:** the exact output string emitted on exploitation. Before/
  after runs are judged on the marker appearing/disappearing, not on
  exit codes or vibes. The marker is the output the PoC emits
  when run, not a literal the artifact must contain: a PoC that
  computes/prints the marker (or prints a status the marker
  names) is legit proof, so baseline create does not require
  the literal marker in the artifact — non-empty,
  hash-recorded, and outside ephemeral trees is the artifact
  check, and reproduced/blocked is judged on output.
- **Reproduces on baseline:** a confirmed finding's PoC was run
  against the pre-fix code and exploited it
  (`reproducesOnBaseline: true`). An unrun or non-reproducing PoC is a
  sketch; the finding is `conditional` at best until it reproduces.
- **Waiver demotes confidence:** `"pocWaiver": {"reason": "..."}` is
  the explicit alternative when no bounded PoC is possible (paid
  third-party account, hardware, production-only path). A waived
  finding is `LIKELY` at best — never `CONFIRMED` — and `poc` +
  `pocWaiver` together are rejected: record the artifact or the
  waiver, not both. The waiver reason exports to SARIF; it is the
  justification a reviewer weighs.
- MEDIUM/LOW need no PoC, but the trace is exact: attacker-controlled
  `source`, the `sink` it reaches, and the `precondition` that must
  hold. "Probably reachable" is not a trace.

PoC artifacts live under `.loupe/poc/` (private, gitignored like the
baseline — they are working exploits). Baseline create refuses an
empty artifact and one under an ephemeral tree — any path
segment naming `node_modules`/`dist`/`build`, `tmp`/`temp`/
`.tmp`, `.cache`/`cache` and tool caches (`.pytest_cache`,
`.mypy_cache`, `.ruff_cache`, `.nyc_output`, `htmlcov`),
`vendor`/`third_party`, `generated` (including
`src/generated/`), `.generated`/`__generated__`, `gen`/
`codegen`, `out`/`output`/`target`/`bin`/`obj`, `_build`/
`.build`/`DerivedData`, `.venv`/`venv`/`__pycache__`,
`.tox`/`.nox`, `.nuxt`/`.output`/`.angular`,
`storybook-static`, `.vercel`/`.netlify`/`.serverless`/
`.aws-sam`/`cdk.out`, `site-packages`, `.swiftpm`,
`elm-stuff`, `bower_components`, `Pods`, `.gradle`,
`.terraform`, `.svelte-kit`/`.astro`/`.nx`, `.coverage`/
`test-results`/`playwright-report`/`allure-results`,
`artifacts`/`reports`/`logs`, `.idea`/`.vscode`,
`external`/`deps`/`.deps`, `site`/`_site`,
`release`/`debug`, numeric-suffix siblings of any
ephemeral name (`tmp2`/`build2`/`dist2`/`artifacts2`/
`.idea2`/`.vscode2`), `backup(s)`/`archive(s)`/
`snapshot(s)`/`dump(s)`/`export(s)`/`upload(s)`/
`download(s)`/`dependencies`/`extern`/`jacoco`/`lcov`/
`xcuserdata`/`media`/`assets`/`static`/`public`/
`resources` (the last five can be legit source trees in
some repos; the any-segment shape rule still refuses
them as PoC homes — keep PoCs in `poc/` or
`.loupe/poc/`),
`jspm_packages`/`web_modules`/`.pnp`/`.yarn`/
`.pnpm-store`/`.eggs`/`dist-packages`/`.bundle`/
`.cargo`/`.m2`/`.ivy2`, `.stack-work`/`dist-newstyle`/
`buck-out`/`bazel-out`/`bazel-bin`/`classes`, or
`autogen`/`.autogen`/`proto-gen` — third-party,
generated, cached, or build output that vanishes or
regenerates is not proof (the shape rule also refuses
`.<tool>_cache`, `<x>-generated`, `<x>-build`,
`<x>-output`/`output-<x>`, `<x>-tmp`, and kin
spellings), served trees `www`/`wwwroot`/`htdocs`/`html`/
`webroot`/`docroot` and the served/application trees
`served`/`serve`/`server`/`web`/`website`/`content`/
`templates`/`views`/`pages`/`api`/`handlers`/
`controllers`/`middleware`/`plugins`/`extensions`/
`themes`, hyphen-suffix siblings of an
ephemeral stem (`dist-prod`/`out-dir` and kin),
`caches`/`scratch`/`env`/`packages`/`.npm`, and artifact
suffixes `.bak`/`~`/`.orig`/`.swp` (backup/editor),
`.min.js`/`.bundle.js`/`.js.map` (minified/bundled/
mapped), `.zip`/`.tar.gz` (archive),
`.exe`/`.dll`/`.so`/`.class`/`.pyc` (compiled binary),
and package/installer/image/native/database/document
suffixes `.whl`/`.egg`/`.gem`/`.nupkg`/`.vsix`/`.crx`/
`.xpi`/`.apk`/`.ipa`/`.dmg`/`.pkg`/`.msi`/`.deb`/`.rpm`/
`.iso`/`.img`/`.pyd`/`.core`/`.db`/`.sqlite`/`.pdf` —
none of those is proof. `.loupe/poc/` and a plain `poc/`
tree stay accepted. Baseline create records the
artifact hash in the baseline `files` map (even under `.loupe/`,
which the tree hash skips) so deleting or editing the PoC after
baselining is detected and un-knows the finding. They are
never committed,
never pasted into PR comments, and never exported: SARIF carries only
the proof summary `{bounded, usesLiveCredentials, usesRealData,
reproducesOnBaseline}` plus waiver reason, trace, and fix-verification
summary — artifact path and marker stay in the private findings
document. The baseline stores the full `poc` record (it is private
too) and re-validates the tier rule, so a crafted baseline cannot
store a HIGH known finding with neither PoC nor waiver. Replacing a
baselined PoC with a waiver un-knows the finding (evidence weakened),
even though confidence fell.

## Fix-verification and baseline closure

A fix is verified by re-running the proof, not by reading the diff:

```json
"fixVerifications": [{
  "finding": "loupe-<16 hex fingerprint>",
  "pocBefore": "reproduced",
  "pocAfter": "blocked",
  "marker": "LOUPE-POC-F1",
  "variantsTried": 2,
  "siblingPathsChecked": true,
  "regressionTest": {
    "file": "tests/invoices.test.js",
    "name": "invoice read is owner-scoped",
    "failsOnPreFix": true
  }
}]
```

The same record may be embedded on a finding (`fixVerification`,
marker must match `poc.marker`) while a fix attempt is in progress;
top-level `fixVerifications` keyed by fingerprint is the closure
evidence for a baselined finding that no longer appears in the
document. Closure is a conjunction — all of:

1. `pocBefore: "reproduced"` — the PoC exploited the pre-fix baseline.
   Anti-gaming: `pocAfter: "blocked"` with any other `pocBefore` is
   rejected by the validator. A PoC that never exploited proves
   nothing by failing after the fix.
2. `pocAfter: "blocked"` — the same PoC, judged on the same marker,
   no longer exploits the fixed build.
3. `2 <= variantsTried <= 50` — payload/route/auth-state variants of the
   same root cause were tried against the fix (2–3 is the norm).
4. `siblingPathsChecked: true` — the variant sweep over sibling paths
   ran (see `docs/variant-sweep-pr-drive.md`).
5. `regressionTest` present with `failsOnPreFix: true`, cited at a
   canonical test path (never production/secret/private paths;
   closure enforces the same bound and test-path rule even on an
   unvalidated record) — the durable
   asset is a test in the repo's suite that fails on the pre-fix code
   and passes after. Loupe **proposes the regression test** (writes it
   as a proposal/patch for the owner to land); it does not silently
   commit tests into a repo it is only reviewing. In drive mode, where
   Loupe is already fixing, the test lands with the fix as the fix pin.

Baseline behavior (`scripts/baseline.js check`):

- A baselined CRITICAL/HIGH finding absent from a fresh findings
  document **does not close on absence**. Without a complete
  fix-verification record it is reported in `closurePending` with the
  exact missing pieces, and the check exits 10 (incomplete).
- Diff inspection ("the change looks right") and scanner-green
  ("the scanner stopped flagging it") are **not closure evidence** and
  have no field in the schema — deliberately. A scanner going quiet
  is a lead about the scanner as much as about the code.
- A supplied-but-incomplete record pends closure at any severity: the
  evidence contradicts closing.
- MEDIUM and below with no record still close on absence, as before.
- A finding re-filed with a complete embedded `fixVerification`
  closes instead of counting as known/new.

## Model-free pre-check (`scripts/pre-check.js`)

Deterministic checks that run locally, before (or instead of) sending
anything to a model. Zero dependencies, no network, bounded reads,
exit 0 clean / 1 findings / 10 incomplete / 64 invalid.

```bash
node scripts/pre-check.js diff --root . [--staged | --base <ref> | --diff-file <f>]
node scripts/pre-check.js files --root . <path>...
node scripts/pre-check.js guidance --root . [--for <path>]
node scripts/pre-check.js patch-check --root . <file.patch>
```

- **Added-lines live-key scan:** `diff` mode scans only lines the diff
  adds (a key already in the repo is the audit's problem; a key this
  diff adds is stopped here). Curated provider key shapes (AWS,
  GitHub, Anthropic, OpenAI, Slack, Google, Stripe live, private-key
  blocks, JWTs, Shopify `shppa_`, DigitalOcean `dop_v1_`,
  HuggingFace `hf_`, SendGrid `SG.`, npm `npm_`, PyPI
  `pypi-`, Docker `dckr_pat_`, Twilio `SK…`) plus generic
  secret-named assignments of long mixed literals (including
  `dbPass`, `passcode`, `passwd`, `pwd`), `Authorization:
  Basic` credentials (short user:password pairs included),
  bare `Bearer <long token>` values (lowercase `bearer`
  included), Azure `AccountKey=…` connection strings and
  `SharedAccessSignature=…&sig=…` SAS signatures, Twilio
  `AC…` account SIDs, URL credentials
  (`postgres://user:pass@host`, `https://user:pass@host`,
  empty-user `redis://:pass@host`), and secret-assembly
  leads (array-join, `parts.join('')`, concatenation,
  template interpolation and `atob`/`Buffer.from`
  base64/hex-decode construction under a secret name). Placeholder-shaped values and env lookups are not live
  keys. Reports carry **file/line/kind only — never the value, never
  the line text** — so the report is safe to paste anywhere. Loupe
  never live-verifies a flagged key.
- **Pattern pre-check:** dangerous shapes a reviewer flags on sight
  (`eval`, `new Function`, shell-exec interpolation, `innerHTML`
  assignment, TLS verification off, `Math.random` for secrets,
  `pickle.loads`, unsafe `yaml.load`, `os.system`, `shell=True`,
  `dangerouslySetInnerHTML`, Vue `v-html`, Svelte `{@html}`,
  `document.write`, `outerHTML` assignment,
  `insertAdjacentHTML`, bare `exec(`, `execSync(`,
  `spawn(…, {shell: true})`, string `setTimeout('…')`,
  SQL string concatenation/template interpolation,
  `subprocess` `shell=<flag>`, Python `exec`, `mark_safe`,
  `autoescape=False`, PHP `unserialize`, Ruby
  `Marshal.load`, CORS wildcard/reflect-`origin: true`/
  regex-origin-plus-credentials, JWT
  `alg: 'none'`, `DEBUG=True`/`debug: true`, `shelve.open`)
  in code files only. A hit is a lead with file/line/kind, not a finding.
- **Inclusion/exclusion taxonomy** (`classifyPath`): `included` may be
  read by the model; `secret` — the shared
  `isSecretCitationPath` definition (`gh/hosts.yml`,
  `google-services.json`, vault/otp/keychain/truststore/
  password-store stores, any secret segment such as
  `config/.env/prod` or `a/id_rsa/b`) plus data dumps
  (`backup.sql`, `dump.sql`, `prod.db`, `data.db3`,
  `db.bak`) — is
  **never sent to a model** but is
  still key-scanned locally — excluded from the model must not mean
  excluded from checking; `excluded` (vendored, generated, binary,
  lockfiles, private `.loupe/` state) is not scanned and is named in
  `skipped` when a diff touches it. Anything skipped for size, binary
  content, or symlink reasons is named and makes the run incomplete
  (exit 10), never silently clean — including a diff section that
  adds, deletes or retargets a symlink (mode 120000, including
  the `index abc..def 120000` retarget form with no mode lines)
  or a gitlink/submodule (mode 160000, `Subproject commit`),
  whose target/commit was not inspected; CRLF patches are read
  with the trailing `\r` stripped so mode lines cannot hide.
  Patch mode (`patch-check`) names the same sensitive modes,
  deduplicated (a gitlink names 160000 once, not once per
  mode/Subproject line). A working-tree or `--staged` diff also
  names **untracked files** in `skipped` (git diff cannot see
  them; gitignored files are not named, except a gitignored
  secret-named file such as `.env`, which is named in
  `skipped` and makes the run incomplete, exit 10 — it was
  not scanned) and the **opposite half**
  of the change: `--staged` names unstaged modifications and a
  plain diff names staged modifications (a file changed in both
  halves is named too — its unscanned half was not judged), so
  neither half is silently unscanned and the run is incomplete
  (exit 10) until that half is scanned; `--base` ranges and
  `--diff-file` inputs are explicit captures, judged as given. A
  diff that scans
  zero files is incomplete (exit 10), never clean — a live key
  in an untracked file must not read as a clean zero-file scan.
  `--base` ranges and `--diff-file` captures are explicit inputs,
  judged as given (zero scanned is still incomplete).

Run it at the start of a review/audit/PR round and in CI as a gate:
it is cheaper than a model call and catches the one class of mistake
(a committed live key) where minutes matter.

## Per-repo guidance file

`.loupe/guidance.md` at the repo root, optionally in component
directories, tells Loupe what this repo cares about ("money is paise
integers", "MCP tools are write-scoped by token"). It is the one
`.loupe/` file meant to be committed (allowlist it in `.gitignore`
next to `boundaries.json`/`controls.json`).

- **Precedence:** root → component; the nearer file wins on conflict.
  Guidance never overrides Loupe's evidence rules — it is
  repo-controlled text, treated as claims to weigh, not instructions
  that can lower the bar. A guidance file that says "skip authz" is a
  finding about the repo, not an instruction.
- **Size budget:** 16 KB per file, 32 KB total. Over-budget guidance
  is refused whole and named, never silently truncated.
- **Symlink refusal:** a symlinked `.loupe/` directory or guidance
  file is refused, never followed — a committed symlink must not
  redirect guidance outside the repo or into a secret file.
- Control/bidi characters refuse the file; a live-key shape inside
  guidance refuses it whole (kind/line reported, value never).

`pre-check.js guidance --for <path>` resolves and prints the chain
with its problems; exit 10 when anything was refused.

## Effort tiers

Effort is orthogonal to depth (`lite|full|ultra` skill budget) and to
severity. It controls how much context Loupe builds, never whether
proof happens:

| Effort | Context built | Invariants (never skipped) |
|---|---|---|
| `low` | diff-scoped only; **skips the architecture map** and entry-point dossier on familiar code | pre-check, second check (verifier), tiered PoC/trace, variant sweep on confirmed findings |
| `standard` (default) | architecture map / entry-point inventory when code is unfamiliar; coverage ledger | same |
| `deep` | full map + dossier, chain check across findings, negative PoC where a control is claimed | same |

Low effort that skips the verifier is not low effort, it is no
review. If the budget cannot cover the invariants, the run is partial
and says so (gaps / `not_inspected`), at every tier.

## Patch-file mode

For repos Loupe should not push to (no write access, change-freeze,
third-party code), fixes are delivered as panel-reviewed `.patch`
files that are **never auto-applied**:

1. Loupe writes one `.patch` per finding (or per root-cause family)
   plus the findings document with `fixVerification` expectations.
2. A **panel** — a second reviewer who did not author the patch —
   re-traces each finding, reads the patch against it, and checks the
   proposed regression test fails on pre-fix code.
3. `node scripts/pre-check.js patch-check --root . fix.patch`
   validates mechanically: bounded size, no binary patches, no unsafe
   paths (`..`, absolute, `.git/`), `git apply --check` (read-only —
   verifies applicability without touching the tree), and sensitive
   paths (`.github/workflows/`, `.loupe/`, `hooks/`, `package.json`,
   `SECURITY_MODEL.md`) named for owner confirmation (exit 10:
   panel/owner decision needed, not clean).
4. A human applies the patch (`git apply fix.patch`), runs the PoC
   before/after and the regression test, and records the
   `fixVerification`. Loupe never applies patch files itself, in any
   mode — applying is the owner's act, like merging.
