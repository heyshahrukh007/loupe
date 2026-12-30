# Scanner leads, false-positive loop, Semgrep tripwire

A scanner result is a **lead**, never a finding. Loupe's evidence bar
does not move for tool output: no finding from keywords or scanners
alone, every claim traced source → sink with the controls on the path
named at file:line. What scanners are good at is recall — pointing at
sinks a hunter might not have visited. This page is how that recall
enters a Loupe run without importing the scanner's false positives,
and how refuted leads stop coming back.

**Do-not-adopt lines.** Loupe never bundles or installs a scanner and
never runs one itself; SARIF is produced by the user's own CI/tooling
and supplied to Loupe. Loupe never live-verifies a flagged secret
(no "is this key still valid?" calls against a provider — that is
using the credential). DAST is never a default; a dynamic scan is a
separate, explicitly scoped engagement. Scanner config in the repo is
attack surface (below), not ground truth.

## Ingesting leads

Drop scanner SARIF where CI can leave it, then ingest:

```bash
# your CI runs semgrep/gitleaks/osv-scanner/zizmor/... and writes SARIF
node <loupe>/scripts/scanner-leads.js ingest --root . \
  --out .loupe/scanner-leads.json
# or explicit files:
node <loupe>/scripts/scanner-leads.js ingest --root . \
  --sarif path/to/semgrep.sarif --sarif path/to/gitleaks.sarif
node <loupe>/scripts/scanner-leads.js detect --root .   # report-only
```

Default evidence location is `scanner-evidence/*.sarif` at the repo
root. Ingestion normalizes each result to a lead — tool, rule id, CWE
when the rule carries one (tags, taxonomy relationships, or the rule
id), canonical repo-relative `file:line`, sanitized message — and
deduplicates by **CWE + sink** (`file:line`) — a CWE range tag
(`cwe-79-89`, `CWE-79..CWE-89`) names no single CWE and mints
no id, never the first id of the range, and a negated or
exclusion-prefixed tag/id (`not-cwe-79`, `exclude-cwe-79`)
mints nothing either: two scanners flagging
the same weakness at the same sink are one lead with two sources, not
two hunts. Leads start `untriaged`; a suppression recorded in the
SARIF marks the lead `scanner-suppressed`, which is noted, never
trusted — it still needs triage.

Scanner output is untrusted input. Ingestion strips control/bidi
characters, redacts token-shaped values from messages **and file
paths** (key assignments like `client_secret=`/`access_token=`/`private_key=`/`pwd=`, `Cookie: session=…`, "password is …",
`whsec_…`, SendGrid `SG.…`, Telegram bot tokens), never reads
snippet text (a secret scanner's snippet may be the secret), drops
results whose location escapes the repo or uses a non-file scheme
(counted in `dropped` with reasons, never silently eaten), and caps
runs/results/file size. Every location of a multi-location result
becomes a lead; `ruleIndex` resolves through the driver's rules; a
suppression with `status: "rejected"` suppresses nothing;
only `accepted`/`underReview` mark a lead
`scanner-suppressed`, and a status outside
`accepted|underReview|rejected` (or a missing status) leaves
the lead `untriaged` and ingest incomplete. Contradictory
suppressions (`accepted` + `rejected` in either order, or
`accepted` beside a bogus status) are likewise
`untriaged` + incomplete, never scanner-suppressed. A
location `uriBaseId` that does not resolve through
`run.originalUriBaseIds` to the repo root drops as incomplete
(ignoring it would misattribute the lead), and a bogus
`region.startLine` (string, 0, negative, fractional) drops
instead of coercing to line 1. A `file://host/…`
URI is never silently stripped into a repo lead, and a
query/fragment (`src/a.js?x=1`) is not a canonical file.
Sanitization judges a credential name by one name-shape
rule across assignment, JSON, colon, and XML spellings: a
credential token, a private+value/auth/code pair, a
service+url/string pair (`mongoConnectionString`,
`signedUrl`, `webhookUrl`, `s3Url`, `sentryDsn`), or a
compound auth/code/key/url tail (`privateAuth`,
`basicAuth`, `authorization`) redacts in every shape —
including `code_verifier`/`saml_response`/`user_code`,
`dataSourceName`, `wwwAuthenticate`, `kerberosTicket`,
`ntlmHash`, `cvc`, and the PII names (`card_number`,
`account_number`, `routing_number`, `iban`, `ssn`,
`social_security_number`, `passport_number`,
`license_number`, `tax_id`, `ein`) — while benign
descriptor values stay readable in every shape
(`tokenFormat=jwt`, `passwordStrength=strong`,
`cookieSecure=true`, `cookieHttpOnly=true`,
`tokenAlgorithm=RS256`, `privateKeyFormat=pem`,
`tokenTtl`, `passwordRequired`, `cookieSameSite`,
`cookiePath`, `sessionTimeout`, `authMethod`,
`authProvider`, `keySize`, `keyId`, `authEnabled`,
`mfaEnabled`, `credentialHelper`/`credentialProvider`,
`authScheme`/`authorizationScheme`/`bearerScheme`,
`publicKey` in descriptor shape only (a blob under
`publicKey` redacts — it is indistinguishable from a
credential), `loginUrl=https://…` (query/fragment/
matrix/userinfo secrets in a descriptor URL redact;
the base stays readable) and the
service/api/base/site/home/upload/callback/redirect/
auth/logout/register URL names; a credential-shaped
blob under a descriptor name still redacts, and
`keytool -list -keystore <file>` keeps its filename). CLI
credential flags redact every occurrence in the command
segment, not just the first (`keytool -storepass <v>
-keypass <v>`, `mysql -p<v> -p<v>`, `docker`/`az` login
`-p <v> -p <v>`), including `oc`/`cf`/`ibmcloud`/`crane`
login `-p`, `poetry`/`flit` publish `-p`, `hatch`
publish `-a`, `bw login <user> <password>`, `cqlsh -p`,
and `doctl auth init -t <v>` (the words `auth init` are
the command, not a credential), plus the embedded/
positional kin `flyctl auth login -t <v>`,
`sqlplus user/<v>@db`, `smbclient -U user%<v>`,
`rabbitmqctl set_password user <v>`,
`poetry config pypi-token.pypi <v>`, and
`composer config http-basic.<host> user <v>`;
`mysql -p 3306` stays a readable port.
Dropped, malformed, or truncated evidence (non-SARIF input, empty
`runs`, wrong version, unresolvable rule/location, cap truncation
— including lead-cap truncation past 10,000 deduped leads — and a
run whose `invocations[].executionSuccessful` is `false`, even
with zero results) makes ingest **incomplete (exit 10)**, never a
clean zero. Redaction covers bare/quoted key assignments
(`password …`, `{"password":"…"}`, `AccountKey=`, `key=`/`auth=`/
`credentials=`/`encryption_key=`/`signing_key=`/
`aws_secret_access_key=`), compound names (`dbPassword=`,
`passwordValue=`, `secretAnswer=`, `DB_PASS=`, `MYSQL_PWD=`,
`pass:`, `creds:`, `dbPass=`, `passcode=`, `sid=`, `otp=`,
`pin=`, `cvv=`, `clientId=`/`client_id=`, `private=`), bare
cookie values (`set-cookie: <v>`, `Cookie: <v>`), longer
token shapes (`AKIA…`/`AIza…` past their canonical length,
`shppa_…`), bare credential names (`client_secret <v>`, `privateKey <v>`, `encryption_key <v>`, `masterKey <v>`, `jwtSecret <v>`, `JSESSIONID`/`PHPSESSID`/`connect.sid`
values), `Authorization Basic …` and bare `Basic <base64>`,
bare `Cookie session=…`, a multi-word passphrase value in
full, and `pypi-…`/`dop_v1_…`/`hf_…`/`shpat_…`/`xapp-1-…`
token shapes;
sanitization is length-bounded before any pattern runs, so a
hostile 100k-char message cannot stall ingest. Leads are
written only under `.loupe/` (private, like the baseline).

**No evidence is a note, not a blocker and not clean.** With no SARIF
supplied, `ingest`/`detect` emit a coverage `not_inspected` entry for
`scanner-evidence` and exit 10 (incomplete) — record it in the run's
coverage ledger. It never gates a merge by itself (`--allow-no-evidence`
exits 0 when the run has consciously decided scanner coverage is out
of scope; the note stays in the output either way). `detect` is a
report-only PATH lookup for semgrep/gitleaks/osv-scanner/zizmor: it
tells the hunter what evidence the user *could* produce. Loupe does
not install or execute any of them.

## Canary: a scanner that scans nothing reports "clean"

Before trusting a clean scanner run, prove the scanner can see:

```bash
node <loupe>/scripts/scanner-leads.js canary-fixture --root .
# run YOUR scanner over .loupe/canary/ with your normal config, then:
node <loupe>/scripts/scanner-leads.js canary \
  --sarif <your-output.sarif> --expect-file .loupe/canary/canary.js
```

The fixture is known-bad code (eval on request input, a fake hardcoded
password) written only under `.loupe/canary/` — never into the source
tree, never committed, deleted after the check. Exit 0: the scanner
saw it unsuppressed (a scanner-suppressed canary hit proves the
config silences known-bad code and does **not** count as detected).
Exit 1: it reported nothing usable at the canary — broken
config/scope/exclusions, **not a clean result**; record a coverage gap
and fix the scanner setup before citing its silence. Re-canary after
any scanner config change (see below).

## Hostile scanner-config audit

Scanner configs decide what the scanner is allowed to see, so they are
attack surface: an allowlist added in the same PR that introduces a
secret or vulnerability silences exactly the check that would catch
it.

```bash
node <loupe>/scripts/scanner-leads.js config-audit --root .
```

This reads `.gitleaks.toml`, `.gitleaksignore`, `.semgrep.yml/.yaml`,
`.semgrepignore`, `osv-scanner.toml`, `zizmor.yml`,
`.zizmor.yml`, `zizmor.yaml`, `.github/zizmor.yml`,
`.github/zizmor.yaml`, CodeQL and Checkov configs (and TruffleHog
config names), `sonar-project.properties` / `sonar.properties`
(`sonar.exclusions=…`), `.bandit` / `bandit.yaml` / `bandit.yml` /
`bandit.toml`, `.eslintignore`, flat-config
`eslint.config.js/.mjs/.cjs/.ts/.mts/.cts`
(`ignores: ["**"]`), and
`.trivyignore.yaml/.yml` as text and flags every
allowlist/exclusion/ignored-vuln/stopword/inline-suppression entry
at file:line — including multiline YAML blocks (`paths:` /
`exclude:` / `- "**"`, `paths-ignore:`, `skip-path:` lists) and
rule-disabling entries (`disable: true`, `disabled: "true"`,
`skipped: true`, `enabled: false`, `enabled: 0`,
`active: false`, `severity: off`, `severity: none`,
`mode: off`, `mode: disabled`, `mode: none`, `level: off`,
`status: disabled`, `state: disabled` are broad:
they silence a rule wholesale), including broad lists under
`exclude_paths` / `excludes` / `excluded_paths` /
`ignored_paths` / `ignores` / `whitelist` /
`white_list` / `white-list` / `allow` /
`allow_list` / `skip_paths` / `bypass` / `exceptions` /
`overrides` / `disabled_rules` / `suppress` keys, and the
bare scope/disable keys `off` / `none` / `all` /
`everything` / `any` / `files` / `folders` /
`directories` / `dirs` and the bare scope keys `path` /
`dir` / `directory` / `glob` / `pattern(s)` / `match(es)` /
`filter(s)` / `scope(s)` / `except` / `exception` /
`allow_files` and the verb forms `allows` / `omits` /
`suppresses` (broad only when the value is
broad: `files: ["**"]` flags, a narrow file list does
not). The key
vocabulary is generic: an exclusion stem
(exclude/ignore/skip/suppress/disabled/omit/allowlist and
kin — including `ignored_vulnerabilities`/`ignored_cves`/
`skip_cves`/`allowed_cves`, `blocklist`/`denylist`,
`waivers`, `exemptions`, `exempt_paths`, `muted`,
`silenced_rules`, `not_analyzed`, `no_scan`, `unscanned`,
`filesToIgnore`, `pathsToExclude`, `excludeFromScan`,
`scan_exclusions`/`source_exclusions`/`rule_exclusions`,
excluded/ignored/exclude `sources`/`modules`/`packages`,
and `ignored_advisories`/`allowed_advisories`,
`accepted_cves`/`accepted_vulnerabilities`/
`accepted_risks`, `waived_cves`, `bypassed_rules`,
`not_scanned`, `pathsToSkip`, `excluded_dependencies`,
`allowlisted_cves`, `denied_cves`, `blocked_cves`,
`exceptions_list`, `waiver_list`, `risk_acceptances`,
`false_positives`, `known_issues`, `dirsToExclude`,
`known_vulns`, `baseline_exclusions`, `permitted_cves`,
`tolerated_risks`, `grandfathered`, `mute`, `silence`,
`turned_off`, `opt_out`/`opted_out`) plus an optional
object suffix (patterns/paths/dirs/files/checks/rules/
globs/regex/vulnerabilities/cves/advisories/sources/
modules/packages/dependencies/list/risks/issues), in
snake, kebab, or camel spelling (`exclude_patterns`,
`excludePatterns`, `ignored-globs`, `skip_checks`,
`sonar.exclusions`, and a dotted tail after the stem as in
`sonar.issue.ignore.allfile=**`), and block, inline, indented, and
list-nested forms (`scanner:` then `skip-dirs: ["src/**"]`,
`- exclude: ["**"]`) flag broad exactly like the top-level
block form.
Whole-tree spellings include `apps/**`, `src/{a,b}/**`,
case-insensitive `SRC/**`, and root-escaping `../**`. Quoted and dotted keys (`"exclude":`,
`'exclude':`, `"paths-ignore":`, `paths.exclude:`) are the same
exclusion key as the bare spelling, and simple YAML anchors/
aliases are resolved (`x: &excl ["**"]` + `exclude: *excl` is
broad; an unresolved alias in an exclusion is broad). A
wildcard vulnerability id — osv-scanner `[[IgnoredVulns]]`
with `id = "*"`, `.trivyignore.yaml` `vulnerabilities:`
with `- id: "*"` — ignores every vulnerability and is
broad; a named id (`CVE-…`) is a narrow entry. Narrow
entries stay narrow: `waivers: ["dist"]`,
`exclude_paths: ["src/generated/**"]`, `skips: ["B101"]`
are reported, not broad, and known non-scanner configs
(`codecov.yml` and kin) stay out of the generic sweep. Extension-wide spellings (`**/*.js`,
`src/**/*.js`, `**.{js,ts}`, `src/**.{js,ts}`, `**.{js}`,
`.*\.js`, `^.*\.(js|ts)$`), case-insensitive tree spellings
(`(?i)SRC/.*`, `(?i:SRC)/.*`), and quoted-literal trees
(`\Qsrc\E/.*`) and possessive/atomic
spellings (`.*+`, `src/.++`, `src/[\s\S]*+`, `src/(?>.*)`) are
broad too. A **broad** entry — `.*`, `**`, a whole source
tree — trips the gate (exit 1); a narrow entry is reported for a human
to judge. Rules that follow from this:
  Broad spellings are judged structurally: any broad alternation
  branch (`(?:.*|.*)`, `.*|.*`, `^.*$|^.*$`), a concatenation of
  a broad atom with only trivial/optional atoms beside it
  (`(?:.*)(?:.*)`, `.*\n.*`, `\s*.*`, `.*\s*`, `\w*.*`,
  `x?.*`, `.*x?`, `[a-z]*.*`, `(?:x)?.*`, `.{0,63}.*` — an
  optional atom alone, `(.)?` and `.{0,63}`, and an exact
  repetition, `.{64}`, stay narrow (a pattern past the
  length/nesting bound is judged broad, fail-closed, rather
  than judged slowly), as does a required narrowing atom,
  `.*x`), `(?s:.*)`, `(?:.*)`,
  `(?s:.*)+`, `(.)*`, `.+.*`, lazy `.*?`/`.+?`, `.{0,}` and
  bounded-large `.{0,9999}` (upper bound ≥64, not exact),
  Go anchors `\A.*` / `.*\z`, universal and
  near-universal classes `[\s\S]*`/`[\d\D]*`/`[^]*`/`\S*`/
  `[^ ]*`, Unicode property universals `\p{Any}*`/`\P{L}*`,
  and ranges covering printable ASCII
  (`[\x00-\xff]*`, `[\x00-\x7f]*`, `[ -~]*`, octal
  `[\0-\177]*`/`[\000-\377]*`; a negated class not excluding
  `/`; `[^/]*`, `[^\x2f]*`, and `src/[a-z]*.js` stay narrow),
  `./**`, `**/src/**`, `src/*`, `src/**/**`, a tree name +
  `/` + a broad atom (`src/.*`, `src/.+`, `^src/.*$`,
  `(?:src/.*)`; `fixtures/.*` stays narrow) — spellings
  normalize first: escaped slash `src\/.*` / `^src\/.*$`,
  `./` prefix `./src/.*` / `./*`, single-char classes
  `[s]rc/**` / `src[/].*`, grouped/brace tree segments
  `(?:src)/.*` / `{src,lib}/.*` — and whole-tree globs for
  the shared `TREE_NAMES`
  list in `scripts/lib.js` (src, app, apps, lib, packages, services,
  scripts, tests, hooks, server, backend, source, code,
  internal, pkg, web, api, client, frontend — so `scripts/**`,
  `web/**`, `server/**`, `api/**` are broad), the same list
  boundaries uses for broad allowlist entries. A UNC /
  extended-length tree wholesale (`\\server\share\**`,
  `\\?\C:\**`, and the forward-slash UNC spelling
  `//server/share/**`) and a credential tree wholesale
  (`**/.ssh/**`, `**/.aws/**`, `**/secrets/**`,
  `**/.config/gcloud/**`, `**/.secrets/**`,
  `**/private/**`, `**/keys/**`, `**/vault/**`,
  `**/.env`, `**/*secret*`) and `home/**` are broad
  the same way; a named file under a share stays narrow.
  Escaped braces in a pattern (`\{a,b\}`) are literal,
  not a brace expansion, and a brace group with no
  comma alternative (`{a}`, `{}`, `{{a,b}}`) does not
  expand either. Configs outside the audited file list are a named
  `not_inspected` gap, so `config-audit` exits **10** (incomplete)
  even when nothing broad is found — it never reports clean for
  configs it did not look at. Outcome/control expiries and
  controls-registry `expiresAt` must be **within 2 years**;
  unknown fields in findings, controls, and lead records are
  rejected, not ignored.

Custom configs are discovered too, not just the audited list
above: a broad exclusion in `custom-scanner.yml`,
`config/semgrep.yml`, or `tools/.gitleaks.toml` silences the
scanner exactly like one in `.semgrep.yml`, so `config-audit`
audits them and `ingest` exits 1 when a broad entry is found in
any of them. Discovery is bounded and symlink-safe (symlinked
directories are not followed; a symlinked config itself is a
broad `symlinked-config` finding, and a config over 1 MiB is a
broad `oversized-config` finding to audit by hand). A file is
discovered when, within four directory levels of the root
(`a/b/c/d/config.yml` is the deepest shape), it is any of:

- scanner-named — the filename contains `semgrep`, `gitleaks`,
  `trufflehog`, `trivy`, `snyk`, `codeql`, `checkov`, `zizmor`,
  `osv`, `scanner`, `sonar`, `bandit`, or `eslint` with a
  `.yml`/`.yaml`/`.toml`/`.json`/`.ini`/`.cfg`/`.conf`
  extension (or is a scanner-named `*ignore` file);
- inside a scanner-named directory — any path segment above
  the file contains one of those scanner names (`scanner`
  included, `eslint` excluded), and the file is config-like
  (a config extension, or a `config`/`main`/`rules`/
  `settings`/`policy`/`ignore` basename), whatever it is
  called: `tools/scanner/config.yml`, `tools/scanner/config`,
  `config/semgrep/main.yml`, `config/semgrep/main`;
- an audited-list basename in a subdirectory (e.g.
  `tools/.gitleaks.toml`);
- a root- or one-level-down YAML/TOML config of any name
  (except under `.github/`), or a root-level JSON config other
  than package/composer/jsconfig/tsconfig manifests. Known
  non-scanner basenames leave this generic sweep — a
  `codecov.yml` `ignore: ["**"]` is coverage config, not a
  scanner exclusion, and does not block: `codecov.yml/.yaml`
  (dotted or not), `dependabot.yml/.yaml`,
  `docker-compose.yml/.yaml`, `compose.yml/.yaml`,
  `mkdocs.yml/.yaml`, `_config.yml/.yaml`,
  `.readthedocs.yml/.yaml`, `readthedocs.yml/.yaml`, and
  `netlify.toml`. (The narrowing is only for the generic
  sweep; the same basename inside a scanner-named directory
  or on the audited list is still audited.)

CI workflows and package manifests are not swept in by name
alone. The walk skips `.git`, `node_modules`, `.loupe`, `dist`,
`build`, `coverage`, `vendor`, and `.next`, and stops after 200
discovered configs / 5000 visited entries. **Workaround for a
config outside that scope** (deeper than four levels, inside a
skipped tree, or scanner flags embedded in CI YAML): it is not
inspected — move or rename it into a discovered shape (a
scanner-named file within four levels, or an audited basename),
or audit it by hand and record it in the coverage ledger's
`not_inspected`. Either way `config-audit` keeps its named
not-inspected gap and exits **10**, never clean, because
CI-embedded flags are always outside the audit.

- A scanner-config change inside a PR is a **policy change**: an
  allowlist added in that PR does not suppress that PR's leads without
  owner confirmation outside the PR (same rule as `SECURITY_MODEL.md`
  exclusions and boundary rules).
- Every allowlist entry needs a reason a reviewer can check (fixture
  path, generated file, documented false positive with its control
  citation). "To make CI green" is a finding.
- After a config change, re-canary. A config that excludes the canary
  excludes the bug class.

## Five-question triage

Every lead gets the same five questions, in order. Stop at the first
kill; record which question killed it.

1. **Reachable?** Is the flagged sink on a path an attacker can reach
   (entry point named, variants checked — alternate routes, jobs,
   admin, GraphQL, WebSocket)? Dead/test-only code is an outcome
   (`used-in-tests`), not a shrug.
2. **Attacker-controlled source?** Does untrusted input actually flow
   to the sink, or is the value a constant/server-side enum? Name the
   source at file:line.
3. **Security decision?** Does the sink decide or expose something
   security-relevant (authz, tenant boundary, money, secret, code
   execution)? A flagged pattern with no decision behind it is INFO
   at most.
4. **Control on the path?** Is there a sanitizer/guard/encoder between
   source and sink that kills the claim? Consult the controls
   registry first (below), then cite the control at **file:line on
   this path** — including its escape hatches. "The framework handles
   it" without the citation is a rationalization, and the lead stays
   open.
5. **Scope/variants?** Is this one instance or a family? Sweep
   variants (one axis at a time) before finalizing, and state the
   scope the decision covers — a refutation for one route does not
   refute its sibling.

Outcomes:

- **Confirmed** (all five survive): the lead becomes a Loupe finding
  through the normal second check, and attaches as `scannerEvidence`
  (below). The finding stands on the trace, not the scanner.
- **Refuted** (a question kills it): record the finding as
  `verdict: "refuted"` with an `outcome`, the refutation, and the
  control citation. It enters the baseline's rejected list (below)
  and exports to SARIF as a suppression — visible, justified, and
  expiring, instead of re-filed every run.
- **Unclear**: evidence incomplete. Chat/report only, never baselined,
  never exported, and the coverage ledger says what was not inspected.

## scannerEvidence: leads attach only after a trace

```json
"scannerEvidence": [
  { "tool": "semgrep", "ruleId": "js/code-injection", "cwe": "CWE-94",
    "file": "src/app.js", "lineStart": 42, "leadId": "lead-0123456789abcdef" }
]
```

The validator enforces the discipline: `scannerEvidence` is accepted
only when the finding's verdict is `confirmed`, `conditional`, or
`refuted` — an untriaged lead cannot dress up as a finding — and each
lead's file must match the finding's file. Scanner evidence is
provenance (why the hunter looked here), never proof.

## Outcome vocabulary: four different decisions

| Outcome | Meaning | Verdict |
|---------|---------|---------|
| `false-positive` | The claim was never true; a control on the path kills it (cite `control` file:line) | `refuted` |
| `used-in-tests` | The pattern exists only in test code (cite the test location as `control`) | `refuted` |
| `mitigated` | A compensating control reduces it (cite it); fully kills → `refuted`, partial → `conditional` with the remaining condition. Only the refuted form suppresses gate/SARIF; conditional mitigated gates and exports unsuppressed | `refuted`/`conditional` |
| `accepted-risk` | The claim is **true** and the named `outcomeOwner` (required, placeholder-checked) accepts it until `outcomeExpiresAt` | `confirmed`/`conditional`, never `refuted` |

These are not synonyms, and the validator rejects the mix-ups that
bury real defects (an accepted risk recorded as refuted, a false
positive left confirmed). Every outcome carries `outcomeReason` and
`outcomeExpiresAt`: decisions go stale, so they expire instead of
suppressing forever. `outcomeScope` states what the decision covers
(default: the finding's file) — suppression (baseline, SARIF, gate)
applies only when the scope actually covers the finding's file; a
negated or other-file scope suppresses nothing, and scope never
widens suppression to other findings. A known `mitigated`
(conditional) finding's control is verified and hashed into the
baseline like a rejected finding's: a nonexistent control fails
baseline create, and weakening the cited lines un-knows it.

## The false-positive feedback loop (baseline)

Rejected findings (`refuted` + `false-positive`/`used-in-tests`/
`mitigated`) persist in the private baseline's `rejected` list with
their refutation, scope, expiry, scanner evidence, and a **hash of
the cited control lines**:

```bash
node <loupe>/scripts/baseline.js create --root . --findings .loupe/findings.json
node <loupe>/scripts/baseline.js check  --root . --findings .loupe/findings.json
```

`check` reports `rejectedSuppressed` (still quiet) and
`rejectedReraise` (needs a fresh trace). A rejection re-raises **only**
when:

- the cited control code changed (the hashed lines differ, or the
  control file/line is unreadable or moved),
- its expiry passed, or
- it is re-filed as confirmed/conditional with new evidence.

An unrelated change elsewhere does not re-raise it — that is the point
of hashing the control, not the whole tree. A re-raise exits 10
(incomplete), and gates (exit 1) under `--fail-on-new`. A refuted
finding without an outcome records nothing and suppresses nothing; a
crafted rejected record cannot suppress a real finding (fingerprint
binding, mandatory refutation/scope/expiry/control hash — same
anti-suppression discipline as known findings).

`check` also reports **`falsePositiveShare`** per category (rejected ÷
known+rejected) plus an overall share. A category that is mostly
refutations is a hunting-rules problem: fix the seed patterns, the
controls registry, or the scanner rule — do not just keep refuting.
A category with zero refutations and many findings is the opposite
signal: nobody is checking the controls.

A known finding re-filed as refuted closes only with a
verified disposition (rejecting outcome, control verified and
hashed in the tree at check time, unexpired, covering scope);
a bare refutation or a control citation that does not exist
pends closure (`refutedKnown`, exit 10; exit 1 under
`--fail-on-new`). Library consumers handed an unvalidated
document get the same discipline: SARIF `suppressionOf` and
the scanner `gateFindings` re-check disposition validity
(verdict/outcome compatibility, reason, expiry calendar +
2-year horizon, covering scope, real owner, control shape),
so `false-positive` on a confirmed finding, a missing
control, expiry `9999-99-99`/`2999-01-01`, or `mitigated` +
confirmed suppresses and gates nothing. Scanner-message
redaction covers private-key and PGP MESSAGE blocks (any
case), mnemonic/seed/recovery phrase and seed/recovery-word
values (space, camelCase, hyphen, and underscore spellings,
bare or assigned), every value in a
recovery/backup/auth/verification/security/access/login/
pin/pass/key/otp/totp/2fa code list (space, hyphen,
underscore, and camel spellings: `backup-code …`,
`security codes: …`, `backupCode …`), multi-word password
and secret/security-answer values whole ("password correct
horse battery staple" leaves nothing; "password policy"
prose stays), bare cookie/otp/pin/cvv/wallet, client
id/`clientId`/`sid`/`csrf`/`jwt`/`ssh-key`, and
space-spelled ssh/deploy/license/api key and session id
values (prose like "cookie policy" stays), code/phrase
Value names (`authCodeValue`, `seedPhraseValue`, `otpValue`),
every operator spelling (`:=`, `=>`, `==`, `===`, `!=`,
`->`, `<-`, `is:`, `is =`, `equals`, `set to`, `value is`,
`value:`, pipe, `[password]=`), `bearer=`/`bearer:` values,
signed-URL signature params (`X-Amz-Signature`, `sig`),
encoded spellings (`password&#61;…`, `password%3D…`,
`pass%77ord=…`, `&quot;password&quot;=…`,
`password\u003d…`), confusable/fullwidth/zero-width
(incl. U+180E) keyword spellings, `AGE-SECRET-KEY-…`,
and `GOCSPX-`/`xai-`/`sbp_`/`cfat_`/`ya29.`/`gsk_`/`r8_`/
`lin_api_`/`ntn_`/`rnd_`/`NRAK-`/`glsa_`/`sntrys_`/`pcsk_`/
`lsv2_pt_`/`sk-or-v1-`/`pplx-`/`sb_secret_`/`cfut_`/
`dckr_pat_`/`re_`/`pscale_`/`squ_`/`sqa_`/`hvs.`/`dp.st.`/
`nfp_`/`bkua_`/`phx_`/`glrt-`/`gldt-`/`secret_`/`pul-`/
`CCIPAT_`/`EAAA…`/`key-…`/Airtable `pat<id>.<secret>` tokens,
and `cookie=`/`totp=`/`mnemonic=`/`seedPhrase=`/`sshKey=`/`deployKey=`/`licenseKey=`/`wallet=` names, XML credential elements
(`<Password>`, `<Secret>`, `<Token>`, `<apiKey>`,
`<seedPhrase>`, `<mnemonic>`, `<walletSeed>`,
`<keystore>`, `<magicLink>`, `<hmac>`, `<digest>`,
`<salt>`, `<csrf>`, `<databaseUrl>`,
`<connectionString>`, `<dsn>`, one-time-code names
(`<oneTimeCode>`, `<one-time-code>`, `<onetimecode>`),
service connection names by shape (`<mongoUri>`,
`<postgresUrl>`, `<smtpUrl>`, `<kafkaUrl>`, `<grpcUrl>`,
`<wsUrl>`, `<mongoString>`, `<dbConn>`, `<redisConn>`,
`<databaseConn>` and kin service stems), and
`<privateValue>` / `<privateData>`, namespaced or with
attributes), the same
names assigned (`keystore=<v>`, `hmac=<v>`, `salt=<v>`),
the property pair (`name=password value=<v>`,
`<property name="password" value="<v>"/>`), numeric
counts staying exact (`TokenCount=5`, `KeyCount=5`),
descriptor assignments staying readable by descriptor
stem (`passwordPolicy=strong`, `tokenType=bearer`,
`cookieConsent=yes`, `passwordPolicyLength=12`,
`passwordExpiryDays=90`, `tokenLifetimeHours=24`,
`secretRotationDays=30`, `cookieConsentVersion=2`,
`passwordMinLength=8`, `sessionCookieName=session`,
`cookieDomain=example.com`, `tokenIssuer=auth.example.com`,
`passwordResetUrl=https://example.com/reset`,
`secretName=mysecret`, `tokenName=mytoken`,
`<passwordExpiry>90</passwordExpiry>`, and the phrase
spellings `token count is 5` / `password policy is
strong`; a credential-shaped descriptor value still
redacts),
`signtool /p <v>`, `certutil -p <v> -importpfx`,
`plink -pw <v>` and putty kin (`kitty`/`mputty`/
`superputty -pw <v>`; `-pwfile` names a file and stays),
the CLI credential families by flag shape
(`schtasks /rp <v>`, `net use Z: \\server\share <v>`,
login/upload `-p`/`--password` for `az`/`buildah`/
`oras`/`twine` and kin, `curl --proxy-user user:<v>`,
`openssl enc -k <v>`, `dotnet nuget push -k <v>`,
`lftp -u user,<v>`, `ncftp -p <v>`, `memcached -Y <v>`,
`age`/`rage -p <v>`), positional token logins
(`vault login <v>`, `cargo login <v>`, `mkpasswd <v>`,
flag values like `--registry <name>` skipped), and
`mysql -p 3306` staying readable as a port (attached
`-p<v>` and non-numeric values still redact),
archive/user command credentials
(`zip -P <v>` / `-P<v>` / `-rP <v>`, `7z`/`rar`/`unrar`
`-p<v>` / `-p <v>`, `net user <name> <v> [/add]` — the
prompt forms `net user <name> *` and `rar -p-` stay), and
bare-space npm credential names (`_authToken <v>`, `_auth
<v>`, `_password <v>`), plus any
`Authorization:` scheme (`ApiKey`,
`Custom`, `X-Api-Key`, …), bare keyword values (`secret <v>`,
`token <v>`, `x-api-key <v>`, `session <v>`, `credentials <v>`, `private key <v>`, `aws secret access key <v>`, `key is <v>`), and `curl -u user:pass` / `sshpass -p pass` shapes.
Glob `?` is single-char in broad-allowlist judging: `sr?/**`
and `s?c/**` match the `src` tree and are broad, as are
home/env whole-tree patterns (`~/**`, `$HOME/**`,
`%USERPROFILE%/**`, `$env:USERPROFILE/**`) and absolute
whole-tree patterns (`/home/**`, `/home/alice/**`,
`/Users/alice/**`, `/root/**`, `C:\Users\alice\**`,
`C:\**`, `C:/**`, `file:///home/alice/**` — a named file
under an absolute path, `/home/alice/x.js`, stays
narrow; `white_list: ["/home/**"]` flags broad and
config-audit exits 1). Home paths
redact in text and SARIF alike, including `/root/...`,
`%APPDATA%\...`, `$env:USERPROFILE\...`, and
`${env:HOME}/...`.

SARIF export carries the decision: outcome findings export with
`suppressions: [{ kind: "external", status: "accepted",
justification: "false-positive: …; control src/guard.js:12; expires
2027-01-01" }]` so code scanning shows why the lead is quiet.
Bare refutations (no outcome) and unclear findings still never export.

## Controls registry: known sanitizers and guards

Hunters should not rediscover the same sanitizer every run — or refute
a lead by citing a control that was deleted last month.
`.loupe/controls.json` names the known controls:

```json
{
  "version": 1,
  "controls": [
    {
      "id": "require-owner",
      "name": "requireOwner middleware",
      "kind": "authz-guard",
      "file": "src/guard.js",
      "lineStart": 12,
      "lineEnd": 20,
      "protects": ["CWE-862", "authz"],
      "scope": "record routes under /records",
      "expiresAt": "2027-06-01"
    }
  ]
}
```

```bash
node <loupe>/scripts/scanner-leads.js controls validate --root .
```

`kind` is one of `sanitizer|encoder|validator|authz-guard|authn-guard|
rate-limit|other`. The registry is a committed policy file like
`.loupe/boundaries.json` (add a gitignore exception:
`!.loupe/controls.json`); the rest of `.loupe/` stays private. The
validator checks shape (exit 64) and staleness — control file gone,
line past end of file, expired entry, a citation traversing a
symlinked parent directory outside the repo, or a citation
that does not name the control at its **definition** within
5 lines of `lineStart` (a comment — `//`, `/* */`, Python
`#`, HTML `<!-- -->` — string, property, call, import,
registration, dead-code, or substring-symbol mention is not
the guard; comment/string state is judged from the file
start, so a citation into a block comment's middle is stale
here exactly as in the baseline control hash, while a
definition after a URL string still counts) — as incomplete
(exit 10), because a stale registry is worse than none: hunters
will trust it. A registry that exists but is malformed JSON is
invalid input (exit 64), not a coverage note. No registry at all
is exit 10 with a note; record it as a
coverage note, not a blocker. An **empty** registry
(`{"controls": []}`) is zero-inspected and also exits 10.

Hunters **must consult the registry** before filing or refuting in a
covered area (question 4), and a registry entry never replaces the
citation: the finding still names the control at file:line **on the
traced path**, escape hatches included. Registry changes inside a PR
are policy changes, like scanner config: a control registered in the
same PR does not refute that PR's findings without owner confirmation
outside it.

## Gate: findings.json → exit code

```bash
node <loupe>/scripts/scanner-leads.js gate .loupe/findings.json --root .
node <loupe>/scripts/scanner-leads.js gate .loupe/findings.json \
  --root . --min-severity HIGH --fail-on-unclear
```

Exit 1 when a confirmed/conditional finding at or above the floor
(default MEDIUM) exists **without a covering disposition**: an
unexpired outcome whose `outcomeScope` actually covers the
finding's file suppresses the gate (an accepted risk the owner
signed), while a negated/other-file scope suppresses nothing and
is reported in `scopeMismatch`. Exit 10 when the document is
partial (gaps, `not_inspected`, unfinished ledger, covered
units whose `reviewed_paths` are unverified — pass `--root`
to verify them against the tree; ghost paths with `--root`
are invalid (64), and without `--root` a covered ledger
never gates clean — expired
outcome, a scope mismatch, an unclear finding at/above the
floor, or an unchecked HIGH/MEDIUM finding (explicit or verdict
absent — unfinished second-check verification, never clean even
in an unvalidated document; LOW/INFO may stay unchecked)); exit
64 on invalid input; exit 0
clean. Refuted findings with a covering disposition never gate, and
design findings gate through the design baseline, not this command. This is the
CI-shaped version of the same verdict discipline the baseline gate
applies incrementally.

## Semgrep tripwire: recurring class → cheap catch

When the same confirmed finding class recurs (≥2 confirmed/conditional
findings in a category — enforced from the findings document, not
asserted), generate a tripwire rule so the next instance is caught by
the user's own CI:

```bash
node <loupe>/scripts/semgrep-tripwire.js \
  --findings .loupe/findings.json --category injection \
  --id loupe-no-eval-user-input \
  --pattern 'eval($X)' --message 'eval on traced user input' \
  --languages javascript,typescript --cwe CWE-94 \
  --positive 'eval(req.query.code);' \
  --negative 'eval("1 + 1");' \
  --out-dir .semgrep/loupe
```

This emits `<id>.yml` plus `fixtures/<id>.positive.<ext>` (annotated
`ruleid:`) and `<id>.negative.<ext>` (annotated `ok:`). The target
opts in by choosing `--out-dir`; Loupe never runs Semgrep, never
bundles it, and the rule is a lead generator — a tripwire hit goes
through the same five-question triage, and a clean tripwire run proves
only that this pattern was absent (canary it, and run
`semgrep --validate` / `semgrep --test` in your CI; Loupe shape-checks
the generated YAML structurally, with every free-text value quoted so
a hostile pattern/message cannot inject YAML structure). One instance
is a fix, not a pattern: below the recurrence bar the generator exits
10 and writes nothing. Complex multi-pattern rules are written by
hand, not generated. Multi-language rules generate canary
fixtures for every language in the rule, each with its own
comment syntax and extension. The category must be a known
finding category (review-pack domains plus the
insecure-defaults corpus categories) and unknown input fields
are invalid — an unknown category can never match recurring
findings, so no rule is generated for it. A secret-shaped
value in the message, pattern, or either fixture is likewise
rejected with the value redacted; use a placeholder.

## Exit codes

Shared Loupe checker contract: 0 clean/ok · 1 gate tripped (gate
command, broad scanner-config allowlist, canary not detected,
re-raised rejection under `--fail-on-new`) · 10 incomplete (no scanner
evidence, stale/missing controls registry, partial findings document,
re-raised rejection, tripwire class not recurring yet) · 64 invalid
usage/input. The checker scripts in this loop ship `--self-test`
with known-bad fixtures (hostile SARIF, YAML injection, crafted
rejection) so a silently broken checker is caught before its
clean result is trusted; not every script in `scripts/` has one
(`pr-review.js`, `pr-status.js`, `cursor-hooks.js`, `install.js`,
`uninstall.js`, and `sync-adapters.js` do not).
