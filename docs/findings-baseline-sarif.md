# Findings, baseline, second check, SARIF

Loupe findings are evidence-led prose first; this page is the
machine-readable layer on top of the same format. Design ideas adapted
from Cloudflare's MIT-licensed
[security-audit-skill](https://github.com/cloudflare/security-audit-skill)
(baseline + independent verification + SARIF); no code was copied.
Loupe keeps its own evidence bar, severity scale, and PR lifecycle.

## findings.json

One document per audit/review run:

```json
{
  "version": 1,
  "generatedAt": "2026-12-24T00:00:00.000Z",
  "findings": [
    {
      "id": "F-1",
      "severity": "HIGH",
      "confidence": "CONFIRMED",
      "verdict": "confirmed",
      "category": "authz",
      "title": "Invoice readable by any user id",
      "file": "src/invoices.js",
      "lineStart": 42,
      "lineEnd": 48,
      "sink": "invoice lookup by id",
      "invariants": ["INV-1"],
      "entryPoint": "GET /invoices/:id",
      "standards": { "cwe": "CWE-862", "owaspTop10": "A01:2025", "apiTop10": "API1:2023" },
      "evidenceLevel": "source",
      "attackPath": "GET /invoices/:id without ownership check",
      "impact": "Cross-tenant invoice disclosure",
      "fix": "Check ownership on the server before returning the invoice",
      "poc": {
        "artifact": ".loupe/poc/F-1.js",
        "bounded": true,
        "usesLiveCredentials": false,
        "usesRealData": false,
        "marker": "LOUPE-POC-F1 other-tenant-invoice-read",
        "reproducesOnBaseline": true
      }
    }
  ]
}
```

| Field | Values / rule |
|-------|---------------|
| `severity` | `CRITICAL` `HIGH` `MEDIUM` `LOW` `INFO` (Loupe severity bar) |
| `confidence` | `CONFIRMED` `LIKELY` `POSSIBLE` (evidence strength) |
| `condition` | Required when `verdict` is `conditional`: the external fact it depends on |
| `verdictReason` | Required when `verdict` is `refuted`: why the verifier rejected it |
| `file` | Canonical repository-relative path (no `..`, schemes, spaces, `#`, `%`, `:` — filenames with those characters cannot be represented yet) |
| `lineStart` / `lineEnd` | Physical lines; `lineEnd` optional, must be ≥ `lineStart` |
| `sink` | Optional stable sink name; wins over `title` in the fingerprint |
| `invariants` | Optional array of `INV-n` ids from `SECURITY_MODEL.md` that this finding breaks (see [security-model.md](./security-model.md)) |
| `entryPoint` | Optional label of the surface an attacker reaches the finding through, from the entry-point inventory (e.g. `POST /transfer`, an MCP tool name); label only, not part of fingerprint identity (see [audit-context-entry-points.md](./audit-context-entry-points.md)) |
| `standards` | Optional block (required by skills on new runs): primary `cwe` (`CWE-<n>` or `not_applicable`), optional `cweSecondary`, edition-pinned `owaspTop10` (`A01:2025` style), optional `apiTop10` (`API1:2023`) / `llmTop10` (`LLM01:2025`); bare unpinned ids are rejected. See [standards-coverage.md](./standards-coverage.md) |
| `evidenceLevel` | Optional: how far the evidence went — `source` (code read), `build` (built/harness run locally), `runtime` (observed deployed). A pass claim names its level; source evidence never proves runtime behaviour |
| `id` `category` `title` `attackPath` `impact` `fix` | Required non-empty strings |
| `verdict` | Second-check result `confirmed`/`unclear`/`conditional`/`refuted`; required at MEDIUM+, LOW/INFO may omit (treated as `unchecked`) |
| `poc` | `poc.artifact` and `control.file` must never name secret/private paths (`.loupe/poc/credentials.json`, `src/id_rsa`, `.aws/credentials`, `secrets/poc.js`, `.npmrc`, `.env` are rejected). CRITICAL/HIGH `confirmed` requires a bounded PoC `{artifact, bounded: true, usesLiveCredentials: false, usesRealData: false, marker, reproducesOnBaseline: true}` (private `.loupe/poc/`, synthetic only) — or a `pocWaiver`. At `baseline.js create` the artifact must exist as a regular, non-empty file in the repo, symlink-safely and outside ephemeral trees (`.git`/`node_modules`/`dist`/`build`/`.next`/`coverage`/`.turbo`, `tmp`/`temp`/`.tmp`, `.cache`/`cache` and tool caches, `vendor`/`third_party`, `generated`/`.generated`/`__generated__`/`gen`/`codegen`, `out`/`output`/`target`/`bin`/`obj`/`_build`/`.build`/`DerivedData`, venvs/`__pycache__`/`.tox`/`.nox`, `.nuxt`/`.output`/`.angular`/`storybook-static`, `.vercel`/`.netlify`/`.serverless`/`.aws-sam`/`cdk.out`, `site-packages`/`.swiftpm`/`elm-stuff`, `bower_components`/`Pods`/`.gradle`/`.terraform`,
  `artifacts`/`reports`/`logs`, `.idea`/`.vscode`,
  `external`/`deps`/`.deps`, `site`/`_site`,
  `release`/`debug`, numeric-suffix siblings of any ephemeral name (`tmp2`/`build2`/`dist2`/`artifacts2`/`.idea2`/`.vscode2`), and `backup(s)`/`archive(s)`/`snapshot(s)`/`dump(s)`/`export(s)`/`upload(s)`/`download(s)`/`dependencies`/`extern`/`jacoco`/`lcov`/`xcuserdata`/`media`/`assets`/`static`/`public`/`resources` (the last five can be legit source trees in some repos; the any-segment shape rule still refuses them as PoC homes — keep PoCs in `poc/` or `.loupe/poc/`) — the shared `POC_EPHEMERAL_DIRS`/`isPocEphemeralDir` judgement in `scripts/lib.js`; served trees `www`/`wwwroot`/`htdocs`/`html`/`webroot`/`docroot`, hyphen-suffix siblings (`dist-prod`/`out-dir` and kin), `caches`/`scratch`/`env`/`packages`/`.npm`, and artifact suffixes `.bak`/`~`/`.orig`/`.swp`/`.min.js`/`.bundle.js`/`.js.map`/`.zip`/`.tar.gz`/`.exe`/`.dll`/`.so`/`.class`/`.pyc` (backup/editor, minified/bundled/mapped, archive, and compiled-binary artifacts are not proof); `.loupe/poc/` and plain `poc/` stay accepted): missing, empty/whitespace-only, a symlink, under a symlinked directory, or under an ephemeral tree refuses the baseline (path redacted in the error). Its hash is recorded in the baseline `files` map even under `.loupe/`, so deleting/editing it after baselining un-knows/pends the finding; the artifact need not contain `marker` literally — the marker is the before/after output, however constructed |
| `pocWaiver` | `{reason}`: why no bounded PoC is possible. A waiver demotes confidence below `CONFIRMED` (LIKELY at best); `poc` and `pocWaiver` are alternatives, never both |
| `trace` | MEDIUM/LOW `confirmed` requires `{source, sink, precondition}` naming the exact path |
| `fixVerification` | Closure evidence for a baselined CRITICAL/HIGH finding: `{pocBefore, pocAfter, marker, variantsTried, siblingPathsChecked, regressionTest}`; absence never closes (see [poc-fix-verification.md](./poc-fix-verification.md)) |
| `outcome` / `outcomeReason` / `outcomeScope` / `outcomeExpiresAt` / `outcomeOwner` | Refuted-lead disposition: `false-positive` / `accepted-risk` / `mitigated` / `used-in-tests`, with reason, scope, and expiry (≤2 years out); `accepted-risk` additionally requires `outcomeOwner` naming a real owner (placeholder owners — `tbd`, `nobody`, `alice (tentative)`, `mock`, `demo123`, `foo`/`bar`/`abc`/`xyz`, `first/last/full name`, `firstname lastname`, `John/Jane Doe`, `owner here`, `put name`, `your name`, `name here`, `add name`, `enter name`, `unspecified`/`whatever`/`idk`/`dunno`/`someone`/`anyone`/`team`/`admin`/`root`/`user`/`test user`/`zxcv`/`letmein`/`changeme`/`default`/`temp`/`temporary`/`soon`/`because`/`stuff`/`ok`/`yes`/`approved`/`accepted`/`known`/`legacy`/`business` — are rejected, same structural rule as SECURITY_MODEL.md owners). Expired outcomes stop suppressing — in the baseline and in SARIF export. A negated scope covers nothing: negation before the path (`exclude/omit/skip/ignore/waive/drop/remove src/a.js`, `exception:`/`exemption src/a.js`, `out of scope src/a.js`, `doesn’t cover src/a.js`, attached `not:src/a.js`/`except=src/a.js`, symbol-attached `-src/a.js`/`^src/a.js`/`!=src/a.js`/`<>src/a.js`/`—src/a.js`/`*src/a.js`/`≠src/a.js`, a negated mention overriding a broader prefix `src/ !src/a.js` / `src/ ≠src/a.js`, spaced signs `src/ ! src/a.js` / `src/ -- src/a.js`, the not-a-member/not-identical/no-entry/empty-set/cross/set-minus glyph family, and the cross/ban/circle-slash/dash glyphs (`✖`/`❌`/`⛔`/`⌀`/`⊖`/`⦸`/`‒`/`―`/`⸺`, `src/ ✖ src/a.js`, attached `src/ ✖src/a.js`, and the cross/saltire, circled/squared times/minus, and ban/stop shape family `❎`/`☒`/`☓`/`⊗`/`⊠`/`⊟`/`⦰`/`⍻`/`⌧`/`⧄`/`⧅`/`🛑`/`⛒`/`⨉`/`⨂`) plus combining-overlay math (`∉`/`≠`/`∌`, `x̶`/`x̵` — base + U+0335/U+0336/U+0337/U+0338/U+20D2 stroke overlay preserved through confusable folding); a bold path `**src/a.js**` / `**`src/a.js`**` still covers) or after it through a copula/dash window (`src/a.js is/has been/got/stays/is currently/is also/— now excluded`, `src/a.js is exempt/waived`, `src/a.js is not covered`), and a negated specific path overrides a broader prefix (`covers src/ but not src/a.js`, `src/ not:src/a.js`). Markdown/punctuation does not defeat negation (`**excluded** src/a.js`, `src/a.js excluded!`, `excluded/omitted src/a.js`), a predicate negation binds to the preceding path (`src/a.js is excluded, src/b.js covered` excludes a.js), and `all files but src/a.js`, `src/a.js to be reviewed`, and `untracked: src/a.js` cover nothing. Long negation phrases bind too: `src/a.js is by no means covered`, `src/a.js to-do`, and `src/a.js n/a` cover nothing. Scope, exclusion, confirmation, and disposition suppression share one negation/qualifier token set (`QUALIFIER_NEGATIONS` in `scripts/lib.js`, full list in security-model.md): "src/a.js covered, excluded", "covered then excluded", "however excluded", "covered and revoked/void/withdrawn/contested/uncertain/lapsed/suspended", "coverage lapsed/suspended/paused/denied/rejected/proposed", "is lapsed/suspended/denied/rejected", "was covered", "covered no longer", "kind-of covered", "sometimes covered", bare "tomorrow/proposed/possibly/in a week/by tomorrow", "covered unless disputed", "covered until revoked", and "src/a.js / excluded" all cover nothing. A placeholder `outcomeReason`/`verdictReason` (`TODO`, `tbd`, `tbd123`, `wip - later`, `unknown - check`, `later`, `under review`, `awaiting review`/`awaiting signoff`, trailing and sibling-template forms like `review pending`/`still undecided`/`not verified`/`needs review`/`waiting for review`/`in review`/`being reviewed`/`on hold`/`no evidence`/`example text`/`xxxx`, `approval/decision/review/evidence awaited`, `needs/requires verification/confirmation/approval/decision/evidence/checking`, `waiting for/on approval/decision/review`, `await approval/decision/confirmation`, `being verified/checked/considered`, `under consideration/investigation`, `held for review`, `no verification/confirmation/decision/proof/reason`, `none provided/given`, `example/sample/dummy reason`, `sample text`, `lorem ipsum`, `reason/evidence here`, `insert/add reason`, `fill this in`, bare `demo`/`mock`/`illustrative`/`specimen`/`test`/`fake`/`stub`/`foo`/`bar`/`baz`/`foobar`/`abc`/`abc123`/`xyz`/`12345`/`0000`/`nothing`/`missing`/`omitted`/`withheld`/`confidential`/`ipsum`/`unspecified`/`null`/`undefined`/`whatever`/`idk`/`dunno`/`someone`/`anyone`/`team`/`admin`/`root`/`user`/`test user`/`zxcv`/`letmein`/`changeme`/`default`/`temp`/`temporary`/`soon`/`because`/`stuff`/`ok`/`yes`/`approved`/`accepted`/`known`/`legacy`/`business` (a legit sentence merely containing such a word, e.g. "admin guard rejects cross-tenant requests", stays valid), `to be written/completed/filled/announced`, `verb something`, `test reason`, `dolor sit amet`, `fill this`/`fill me in`/`write here`, `text/content/description/summary/name here`, `your text here`, `enter text`, `provide details`, `add text`, `insert value`, `replace this`, `change/edit/update me`, `none yet`/`n/a yet`, `blah blah`/`asdfasdf`/`qwerty`/`test123`/`sample123`, `evidence/proof needed`, `incomplete/insufficient/missing evidence`, `will/shall review/verify/confirm`, `yet to/to review/verify/confirm/check`, `unresolved`/`still unresolved`/`untested`/`not tested/inspected/examined/audited/assessed/evaluated/proven`/`uninspected`/`unproven`/`open question`/`blank`/`empty`/`awaited` — the pending-decision qualifier phrases, one shared definition, length-bounded so long real evidence that merely opens with such a phrase stays valid) is invalid and suppresses nothing; the same placeholder rule validates trace `source`/`sink`/`precondition`, `pocWaiver.reason`, `condition`, and CVSS `justification`, and an accepted-risk reason of `awaiting review` or `later` never suppresses. Secret citation paths are one shared definition (`isSecretCitationPath`) for citations, baseline hashing (`secret:present`, never content), control hashing, and the security-model corpus: any path segment matching the secret-name pattern trips (`config/.env/prod`, `a/id_rsa/b`, `a/secret/b`), as do `.pgpass`, `.authinfo`, `client.ovpn`, `recovery-codes.txt`/`backup-codes.txt`, `passphrase.txt`, `login.keyring`, `keystore.json`/`keystore`, `logins.json`, `.password-store/`, `.config/gh/hosts.yml`, camelCase `seedPhrase`/`recoveryPhrase`/`passphrase`/`sshKey`/`deployKey`/`keyPair`/`sessionId`/`cookieJar` and camel-suffix `accessKeyId`/`tokenValue`/`passwordHash`/`sessionCookie`/`cookieValue`/`authTokenValue`/`seedPhraseValue`/`recoveryCodeValue`/`apiKeyValue`/`privateKeyData` files and a secret stem plus **any** capitalized suffix on a non-source extension (`tokenText`/`passwordString`/`apiKeyRaw`/`tokenBlob`; `secretary`/`keyboard`/`monkey`/`tokenValue.js` stay citable), code-stem files (`authCodeValue`/`verificationCode`/`securityCode`/`accessCode`/`loginCode`/`oneTimeCode`/`otpCode`/`otpValue`/`pinValue`/`cvvValue`/`jwt`/`pin`/`cvv`/`psk`/`preSharedKey`/`hmacKey`), trailing-`~` backups (`.env~`), U+180E spellings, `docker/config.json`, `gh/hosts.yaml`, credential stores (`prod.tfstate`, `state.tfstate.backup`, bare `pgpass`/`authinfo`, `_netrc`, `.my.cnf`, `.curlrc`/`.wgetrc`/`.s3cfg`/`.terraformrc`, `admin.kubeconfig`, `.auth.json`, `gshadow`, `.pg_service.conf`, `wg0.conf`/`wireguard.conf`), confusable/zero-width/fullwidth spellings of secret names, leading/trailing space, and Windows ADS suffixes (`.env:stream`), truststore, keychain/`login.keychain-db`, `recovery-phrase.txt`, `otp`/`totp`/`2fa`/`vault` files, bare `dockercfg`, and `google-services.json`. Filler vocabulary suppresses nothing by family: a reason made only of nobody-in-particular people (`nobody`/`person`/`human`/`employee`/`staff`/`member`/`owner`/`assignee`), deferral (`someday`/`eventually`/`asap`/`backlog`/`queued`/`planned`/`roadmap`/`next sprint`/`follow-up`/`action item`/`needs work`/`will fix`), dismissal (`wontfix`/`won't fix`/`as is`/`no action`/`not an issue`/`by design`/`false alarm`/`benign`/`low risk`/`risk accepted`/`waived`/`exempt`/`edge case`/`known limitation`/`tradeoff`/`workaround`/`hack`/`quick fix`/`good enough`/`ship it`/`yolo`/`minor`/`trivial`/`cosmetic`), process nouns (`info`/`note`/`comment`/`observation`/`finding`/`issue`/`bug`/`check`/`verify`/`review`/`audit`/`spike`/`poc`/`experiment`/`pilot`/`beta`/`alpha`), environment-only (`internal`/`dev`/`staging`/`test`/`qa`/`sandbox`/`demo only`, `fake`/`test data`, `fixture`/`snapshot`/`baseline`), dead state (`allowlisted`/`suppressed`/`ignored`/`skipped`/`disabled`/`dead code`/`unused`/`legacy code`/`archived`/`obsolete`/`stale`/`expired`/`overdue`), generic descriptors (`generic`/`standard`/`normal`/`typical`/`common`/`various`/`misc`/`other`/`etc`), reference-elsewhere (`as discussed`/`as agreed`/`see ticket`/`see above`/`see doc`), or `filler`/`filler text` — in any all-filler combination — is a placeholder; a legit sentence containing such a word ("admin guard rejects cross-tenant requests in staging", "owner accepted") stays valid. Filler owners are likewise invalid: `person`/`human`/`a person`/`point of contact`/`poc`/`developer`/`superadmin`, keyboard/repeat/alphabet filler (`aaaa`/`abcd`/`qwerty`/`password`), a single placeholder first name (`john`/`jane`/`doe`/`alice`/`bob`), `first last`, field labels (`username`/`login`/`handle`/`email`/`value`/`input`/`text`/`string`/`title`/`label`/`id`/`key`/`token`/`secret`), and deferral/state words (`filler`/`standard`/`misc`/`other`/`etc`/`void`/`visitor`/`public`/`some`/`available`/`waiting`/`eventually`/`someday`/`planned`/`scheduled`/`queued`/`backlog`/`in progress`/`under review`); dismissal reasons (`working as intended`/`as designed`/`false positive`/`fp`/`scanner noise`/`not exploitable`/`no impact`/`negligible`/`theoretical`/`duplicate`/`grandfathered`/`mitigated`/`control exists`/`trust me`/`obviously safe`/`see jira`/`see github`/`tracked elsewhere`/`verbal approval`/`business decision`/`permanent exception`/`out of scope`/`pre-existing`/`third party`/`unlikely`/`unreachable`/`not in production`/`non-sensitive`/`low severity`/`best practice`/`tech debt`/`industry standard`, and the hypothetical/speculative, zero/minimal-impact, guard-exists, auth-required, behind-firewall, vpn-only, owner/security-approved, see-slack/email/thread, informational-severity, hardening/cleanup/refactor/debt, and standard/common-practice families) are likewise placeholder, while a legit sentence (`business owner approved compensating control after review`, `known issue mitigated by gateway rate limiting`, `owner accepted`) stays valid; filler owners (`control owner`/`third party`/`leadership`/`grc`/`fullstack`/`deployment`/`auditor`/`assessor`/`observer`/`watcher`/`monitor`/`guardian`/`custodian`/`steward`/`champion`/`sponsor`/`accountable`/`responsible`/`designated`/`nominated` and kin) are invalid like `product`/`service`/`risk owner`, as is any two-token `<noun> owner`/`officer` role shape and the `ethics`/`integrity officer` and `chief experience`/`digital`/`artificial intelligence officer` titles; dismissal reasons by the not-a-vulnerability/scanner-noise/compensating-control/clearly-safe/tracked-in-jira/preexisting/internal-use-only/approved-by-security-or-board/waiver/exception-granted/as-intended/per-spec/compliant/audit-or-pentest-passed/reviewed/defense-in-depth/waf/firewall/rate-limiting/monitoring/tested/verified/validated/confirmed-safe/no-impact/no-attack-path/requirement/product-decision/feature-flagged/off-by-default/documented-behavior/no-action-needed/invalid-or-bogus-finding families are likewise placeholder, while legit sentences (`waf blocks unauthenticated requests at the edge`, `rate limiting caps login attempts per account`) stay valid; `Alice Chen` stays a valid owner |
| `kind` | Optional finding kind; absent means security, `design` is the system-design envelope (see [design-findings.md](./design-findings.md)) — design findings never enter the security baseline |
| `control` | `{file, lineStart, lineEnd?, name?}` citation of the control that refutes/mitigates; its content hash gates suppression, and `name` (when present) is verified at the cited lines |
| `scannerEvidence` | Array of `{tool, ruleId, cwe?, file, lineStart, leadId?}` leads attached only after a Loupe trace; `leadId` is the `lead-<16 hex>` id from scanner-leads ingest (see [scanner-leads-fp-loop.md](./scanner-leads-fp-loop.md)) |
| `variant_query` | Variant sweep record `{patterns, axes, filesScanned, outcome}`; `filesScanned` is an integer **1–40** for either outcome — 0 is invalid (a sweep that scanned zero files is no sweep, `none_found` included) |
| `variantOf` / `family` | Variant link to the original finding's fingerprint family |
| `specVerdict` | `{verdict, requirement, source}` spec-to-code verdict; `undecidable` cannot be `confirmed` |
| `standards.asvs` / `standards.cvss` / `standards.opencre` | Optional ASVS chapter tag (identifiers only, no conformance claim), evidence-justified CVSS v4.0 vector, OpenCRE ids — see [standards-coverage.md](./standards-coverage.md) and [fitness-supply-chain-structural.md](./fitness-supply-chain-structural.md) |

Unknown extra fields are **rejected** — at document, finding, and
nested-record level. An unrecognized field is either a typo silently
dropping intent or payload an exporter would copy verbatim; exporters
(SARIF, baseline) additionally pick known fields only, so unknown keys
cannot ride into output even if a validator missed them. Every expiry
(`outcomeExpiresAt`, design `expiresAt`, allowlist/control/registry
expiries) is capped at **2 years from validation**: an expiry further
out suppresses without a review date and is invalid. Fingerprint identity is
category + file + sink-or-title: line moves keep identity, but rewording
the title or adding a `sink` later creates a new finding (old one shows
as resolved). Keep sink phrases specific — two findings with the same
category, file, and sink/title are rejected as duplicates.

The document may also carry `gaps`: coverage that did not happen,
kept strictly separate from findings (see "Findings vs gaps" below),
and a `coverage` ledger-lite — units of entry surface × trust
boundary × attack class plus a `not_inspected` list, where `covered`
requires reviewed paths and a named check, and any unfinished unit
makes the run partial. See
[standards-coverage.md](./standards-coverage.md).

```json
"gaps": [{ "scope": "worker/", "reason": "not inspected: generated code, no source map" }]
```

Design findings ride in the same envelope as `kind: "design"`
entries with their own severity scale, fingerprint, baseline
(`.loupe/baseline.design.json`), and SARIF run — the security
baseline and security SARIF run exclude them. See
[design-findings.md](./design-findings.md).

Validate before use:

```bash
node <loupe>/scripts/validate-findings.js .loupe/findings.json --root .
```

`--root` verifies every covered unit's `reviewed_paths` exist
in that tree. Without it, a ledger with covered units is
**unverified**: valid, but incomplete (exit 10) — no surface
claims complete/clean/100% over reviewed paths nobody checked
against a tree. Ghost reviewed paths with `--root` are invalid
(64). The same rule binds the baseline (below), the SARIF
export, and the scanner-leads gate: pass `--root .` to each
for a complete verdict.

## Independent second check

The agent that finds an issue does not grade its own work. Every
CRITICAL/HIGH/MEDIUM finding gets a fresh-eyes verifier (a different agent that
did not produce the finding) who re-traces source → sink and returns:

- **confirmed** — path proven; goes in the main report / PR.
- **unclear** — evidence incomplete; listed in its own report section,
  never posted inline, never baselined, never exported to SARIF.
- **conditional** — real only if an external fact holds; state it in
  `condition` and report with the condition attached.
- **refuted** — not a real issue; listed separately with
  `verdictReason`, never posted as a finding.

LOW/INFO findings may skip the verifier. If the host cannot spawn an
independent verifier, say the check was not independent.

**Step 0 — restate the claim.** Before re-tracing, the verifier writes
the claim in its own words: the defect, its root cause, the trigger
(who sends what), the impact, and the threat model it assumes
(including any `INV-n` invariant it breaks). A claim that cannot be
restated this way is not yet a finding — it goes back as `unclear`
with the missing piece named. Half of false positives collapse here,
before any code is re-read.

**Standard vs deep routing.** Standard verification (Step 0 + one
source → sink re-trace) is enough for a MEDIUM finding on a single
boundary. Route to deep verification — variants across routes/jobs/
admin paths, negative proof that the control fails, and a check for
chains with other findings — when any of these hold: CRITICAL/HIGH
severity, auth/tenant/money/crypto boundaries, a cited invariant
break, a `conditional` verdict, or the finder marked confidence below
CONFIRMED. Deep is about the claim's blast radius, not the diff size.

## Baseline + incremental

A full `/loupe-audit` ends by writing `.loupe/baseline.json`:

```bash
node <loupe>/scripts/baseline.js create --root . --findings .loupe/findings.json
```

The baseline records a content hash per file (streamed; executable bit
included; symlinks are recorded as `link:<hash>` of the target's
**class only** (inside/outside the repo, depth, basename
extension) — never the target path or a hash of it, which would
leak where the link points and let a reader guess targets
offline. A retarget across classes (`src/a.js` → `/etc/passwd`)
changes the marker and is re-reviewed; a retarget within the same
class (`src/a.js` → `src/b.js`) is the documented residual.
Unknown fields in the baseline document (and in findings,
coverage, ledger, snapshot, and report documents generally) are
rejected, not ignored; `.git`, `node_modules`, `.loupe`, `dist`,
`build`, `.next`, `coverage`, `.turbo` are not walked. Secret-named
files such as `.env*`, `*.pem`, `*.key`, `credentials*`, `secrets*`,
`service-account*` are never content-hashed: each records a
content-free `secret:present:<mode>` marker (e.g.
`secret:present:600`), so adding/removing one and a chmod
(`600` → `644` on a `.env`) are detected without any hash of secret
content riding in the baseline. Directories are entries too:
`dir:present:<mode>` per directory, so an added empty directory
and a directory mode flip (`chmod 777 src/`) are detected changes,
exactly like a file mode flip; special files record
`special:present`. Directory/secret/special/link entries count
toward the same file-count cap as hashed files. Validation
enforces the marker invariants on a crafted baseline too: a
secret path carrying a content hash, or a non-secret path
carrying the `secret:present` marker (which would hide its
content changes forever), is invalid, and file-map error
messages redact the path. A finding in a file that is not
content-hashed (skipped tree, secret, symlink, directory,
outside a `--files` subset, or missing) cannot be baselined,
since its changes could never be detected. **Upgrading:**
baselines written before the mode markers record bare
`secret:present` and no directory entries, so the first `check`
after upgrading reports every directory as added and every
secret marker as changed — one-time churn; re-create the
baseline once instead of treating it as new findings. **Residual risk:** name-based exclusion cannot see a secret
inside an innocuously named file (`config.js` with a hardcoded key is
hashed like any source file — only its hash is stored, never its
content, but treat the baseline as sensitive regardless). Plus each finding's stable
fingerprint (category + file + sink/title — line moves do not change
it). **Keep it private: it lists unfixed defects. Gitignore `.loupe/`**
(already the convention for generated Loupe notes) and never commit or
share it.

Later `/loupe-review` and `/loupe-pr` runs read it:

```bash
# files-only: what changed since the baseline (re-review scope)
node <loupe>/scripts/baseline.js check --root .
# full compare against a fresh findings document
node <loupe>/scripts/baseline.js check --root . --findings .loupe/findings.json
```

- Findings already in the baseline are **known** — count them, do not
  re-report them, do not let them block a merge — only while they have
  not escalated **or downgraded** (severity/verdict/confidence/
  condition — a HIGH→MEDIUM downgrade un-knows, so re-baselining
  cannot launder a HIGH finding into MEDIUM absence-closure
  without fix-verification), their file is
  untouched, and no file in the same directory changed. A
  re-found issue in a changed file, or an escalated one, is **new**
  again. Changing or dropping a baselined disposition (outcome,
  reason, scope, expiry, owner, or cited control) also un-knows
  it. A known `mitigated` (conditional) finding's control is
  verified and hashed at baseline create exactly like a rejected
  finding's (`controlHash` in the baseline record): a nonexistent
  control fails create, and weakening the cited lines un-knows
  the finding (or pends its closure) at check — a
  fresh scope that no longer covers the file (`exclude src/a.js`)
  is a new decision, not the baselined one. Only
  confirmed/conditional findings are baselined; unclear findings
  never become known and make the document incomplete (exit 10 in
  validate, SARIF export, baseline create/check, and the gate).
- Incremental audit: run files-only `check` first, re-review only
  `changedFiles` + `addedFiles`; findings in untouched files carry
  over (`carryOver`) — merge carried-over findings into the next
  findings.json before re-baselining, or they drop out of the baseline.
- `resolved` lists baselined findings absent from the findings
  document — meaningful only for a full-scope document, not a
  changed-files-only one. A known finding **re-filed as
  refuted/unchecked** is a closure claim, not presence: it
  resolves only with a verified disposition (a rejecting
  outcome — `false-positive`/`used-in-tests`/`mitigated` —
  whose cited control exists and hashes in this tree at check
  time, unexpired, scope-covering, not severity-downgraded).
  Material changes pend closure the same way: a refuted
  re-filing at lower confidence, with a changed CWE/OWASP
  classification, a rewritten attackPath/impact/fix, or a
  dropped/swapped PoC judges a different claim than the one
  baselined. A bare refutation, or a fresh false-positive
  citing a nonexistent control, lands in `closurePending` +
  `refutedKnown`, exits 10, and gates (exit 1) under
  `--fail-on-new` — it never buries a known HIGH at exit 0.
  Likewise a `fixVerification` regression test must exist in
  the tree (and contain `regressionTest.name` when given);
  citing a nonexistent test file pends closure. Material
  weakening also un-knows a finding: evidence level changed
  (e.g. `runtime` → `source`), entry point moved, attack
  path/impact/fix rewritten (stored in the baseline record),
  PoC marker/artifact swapped, or trace changed/dropped.
- `--files a.js,b.js` baselines a subset (`scope: "subset"`); added-file
  detection is then off. `--out` must stay inside `--root`.
- **Known is not proof:** suppression only means "already reported".
  A change in another directory (auth middleware, config) can make a
  known finding exploitable without un-knowing it — re-review changed
  files on their own merits.
- **Trust:** only use a baseline from your private store. A baseline
  committed in the change under review is attacker-controlled — ignore
  it (check `git ls-files .loupe` is empty) and treat every finding
  as new.
- `--fail-on-new` exits 1 when a finding is not in the baseline (CI gate);
`--fail-on-unclear` also gates on unclear findings. Subset baselines
warn in check output: changes outside the subset are unobservable.
- A findings document recording incomplete coverage (`gaps`,
  `not_inspected`, unfinished ledger units, or an unclear verdict)
  cannot create a
  baseline (exit 10) unless `--allow-incomplete` is passed
  (`--allow-gaps` still works): baselining an incomplete audit would
  mark uninspected surfaces as known. Covered units are verified
  against `--root` on both create and check: a `reviewed_paths`
  entry that does not exist in the tree refuses create (64, no
  baseline written) and makes check incomplete (10, with
  `reviewedPathProblems` in the JSON) — fabricated coverage
  never reads complete 100%.
- Standards tagging does not un-know findings: adding tags to a
  finding baselined before tagging existed stays known, while
  changing or dropping an existing classification (primary CWE /
  OWASP ids) makes it new again, like an invariants-citation change.
  Coverage-ledger changes never un-know a finding. Details:
  [standards-coverage.md](./standards-coverage.md).
- If the repo has a `SECURITY_MODEL.md`, `check` also reports policy
  state in its JSON (`securityModel`): expired accepted risks,
  unresolved exclusions (which suppress nothing), model warnings,
  and model problems such as stale references. Expired risks,
  unresolved exclusions, symlinked-model warnings, or model
  problems exit 10 —
  overdue policy review is incomplete, not clean. See
  [security-model.md](./security-model.md).

## SARIF / GitHub code scanning

```bash
node <loupe>/scripts/findings-to-sarif.js .loupe/findings.json --root . --out .loupe/loupe.sarif
```

Emits SARIF 2.1.0: one rule per category+severity+confidence+
standards signature (GitHub reads `security-severity`, `precision`,
and tags from the rule, so a rule must be homogeneous in all of them),
severity mapped to error/warning/note, stable `partialFingerprints`
so code scanning tracks a finding across runs. Standards tags export
in both layers: spec-correct `run.taxonomies[]` + rule
`relationships[]` for CWE, and GitHub-practical `properties.tags`
(`security`, `external/cwe/cwe-862`, `owasp-top10/a01-2025`, …) since
GitHub ignores taxonomies. Refuted and unclear findings are excluded;
conditional findings carry their verdict and condition in
`properties`, as do cited `invariants`, `evidenceLevel`, and
`standards` when present. Recorded coverage gaps ride along in the
run's `properties.loupeCoverageGaps`, the coverage summary in
`properties.loupeCoverage`, and either makes the export exit 10
(exported, but incomplete). Outcome findings (false-positive /
accepted-risk / mitigated / used-in-tests) export with a SARIF
`suppressions[]` entry only while `outcomeExpiresAt` is in the future
**and** `outcomeScope` (when present) actually covers the finding's
file; an expired outcome, or a negated/other-file scope, exports
**unsuppressed** — the decision is due for review, not silently
renewed or widened; an `accepted-risk` without a valid
`outcomeOwner` also exports unsuppressed. Only a **refuted**
`mitigated` finding suppresses: `mitigated` + `conditional`
is a partial mitigation leaving a live claim, so it gates
and exports **unsuppressed** (no owner needed to keep it
visible) until it is refuted outright or an owner accepts
the residual risk as `accepted-risk`. Scope negation is
judged wide: "src/a.js and excluded", "src/a.js is covered
and excluded", "src/a.js kind of covered", "src/a.js
coverage expired/disputed/retracted/invalid", "src/a.js is
disputed", "src/a.js next sprint", and any scope carrying
zero-width/control characters cover nothing. Nested export
fields are deep-cleaned: only expected primitive types export
(a non-string `scannerEvidence.tool`, `trace.source`,
`specVerdict.verdict`, `cvss.version`, `control.lineStart`/`name`,
`regressionTest.failsOnPreFix`, or `gaps.id` is dropped, never
copied verbatim), coverage `not_inspected` scopes are
secret-redacted, and secret-path or home/env-path
locations (finding file, design location,
`scannerEvidence.file`, control, regression test —
including `~/…`, `~alice/…`, `$HOME/…`, `${HOME}/…`,
`$USER/…`, `${USER}/…`, `%USERPROFILE%/…`, `%HOME%/…`,
fullwidth-tilde user, `%7E/…`) export as
`[redacted-path]`, with home paths redacted in text fields
too. A design region with
`endLine < startLine` drops the `endLine`. `toSarif` on
an unvalidated document refuses malformed shapes (null,
missing `findings`, bogus severity) with a controlled
error, and identifier-shaped fields (invariants, variantOf/
family, evidenceLevel, secondary CWEs, OpenCRE ids, ASVS
version/chapter/requirement, design axis) export only when
they match their grammar/allowlist. Exported finding text
(title, impact, attackPath, fix, outcome/control/trace fields,
suppression justification) is secret-redacted before export, so a
quoted `password …` or Authorization header never rides verbatim
into code scanning. `outcomeScope` rides in result `properties` and
in the suppression justification. Duplicate JSON keys in findings,
baseline, SARIF, or controls documents are invalid (64): parsers
disagree on which value wins, so Loupe refuses to guess. Git checks
run with repo-config execution neutralized (`core.fsmonitor`,
`core.hooksPath`, pager, and `ext::` transport disabled), so a
crafted `.git/config` cannot execute code during a check. See
[standards-coverage.md](./standards-coverage.md). findings.json and the
SARIF file contain attack paths — keep both under `.loupe/` (private)
like the baseline; publish SARIF only to code scanning you control.

CI example. The baseline and findings must come from your private
store / audit step — never from the checkout under review, or the PR
supplies both sides of the gate:

```yaml
- name: Restore private baseline
  run: |
    mkdir -p "$RUNNER_TEMP/loupe"
    # fetch ONLY baseline.json from your private store here;
    # findings.json must be generated fresh against this checkout
    # by your audit step, never restored or committed
- name: Loupe SARIF
  run: |
    # exit 10 = valid/exported but coverage gaps recorded (incomplete);
    # let the baseline gate below decide, do not fail the export step
    node loupe/scripts/validate-findings.js "$RUNNER_TEMP/loupe/findings.json" --root . || [ $? -eq 10 ]
    node loupe/scripts/findings-to-sarif.js "$RUNNER_TEMP/loupe/findings.json" --root . --out "$RUNNER_TEMP/loupe/loupe.sarif" || [ $? -eq 10 ]
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: ${{ runner.temp }}/loupe/loupe.sarif
- name: Loupe baseline gate
  run: |
    node loupe/scripts/baseline.js check --root . \
      --baseline "$RUNNER_TEMP/loupe/baseline.json" \
      --findings "$RUNNER_TEMP/loupe/findings.json" --fail-on-new
```

## Findings vs gaps, evidence levels, exit codes

A **finding** is a defect with evidence. A **gap** is coverage that
did not happen: a surface not inspected, a scanner that failed or was
absent, evidence that could not be obtained. The two are never merged:
a timeout is a gap, not a regression; a missing check is not a clean
result. Reports list gaps in their own section, and a run with gaps
is **partial** — its header says so instead of "no issues found".
findings.json records them in the top-level `gaps` array, and in the
coverage ledger's `not_inspected` list and unfinished units (see
[standards-coverage.md](./standards-coverage.md)): a deferred or
blocked unit, like a gap, makes the header say partial, and a
coverage percentage is only ever shown next to the deferred/blocked
list, never alone.

Every pass/clean claim names its **evidence level**: `source` (code
read), `build` (built or exercised in a local harness), or `runtime`
(observed in the deployed system). "Tests pass" is build evidence;
"the route enforces ownership" from reading code is source evidence;
neither proves the deployed configuration.

Checker CLIs share one exit-code contract:

| Code | Meaning |
|------|---------|
| 0 | Clean / valid / complete |
| 1 | Findings: a gate tripped (`--fail-on-new`), or model problems in `security-model.js check` |
| 10 | Incomplete: coverage gaps recorded, nothing inspected, or policy review overdue |
| 64 | Invalid usage or input (bad flags, malformed document, refused unsafe path) |

A checker that inspected zero items fails incomplete (10), never
passes: `security-model.js check` with no governing model, or a model
with no invariants/exclusions/accepted risks, is not a clean result.
Each checker also ships `--self-test`
(`validate-findings.js`, `findings-to-sarif.js`, `baseline.js`,
`security-model.js`, `coverage.js`, `design.js`), which runs known-bad fixtures through itself so
a silently broken checker is caught before its clean result is
trusted.

Two reporting rules protect recall:

- **No severity pre-filter.** Hunters report everything they find, at
  every severity; filtering happens at presentation (what gets an
  inline PR comment), never by telling a reviewer to only look for
  HIGH and above. Pre-filtering silently collapses recall — the LOW
  finding that completes an attack chain is exactly the one it drops.
- **Rationalizations are not evidence.** "The framework handles it",
  "only admins can reach that", "the client validates it" — each is a
  claim that needs a file:line control on the path, or it stays a
  finding/gap. Skill files carry a "Rationalizations to Reject"
  section with the local versions.
