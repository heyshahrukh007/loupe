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
      "attackPath": "GET /invoices/:id without ownership check",
      "impact": "Cross-tenant invoice disclosure",
      "fix": "Check ownership on the server before returning the invoice"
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
| `id` `category` `title` `attackPath` `impact` `fix` | Required non-empty strings |
| `verdict` | Second-check result `confirmed`/`unclear`/`conditional`/`refuted`; required at MEDIUM+, LOW/INFO may omit (treated as `unchecked`) |

Unknown extra fields are ignored. Fingerprint identity is
category + file + sink-or-title: line moves keep identity, but rewording
the title or adding a `sink` later creates a new finding (old one shows
as resolved). Keep sink phrases specific — two findings with the same
category, file, and sink/title are rejected as duplicates.

Validate before use:

```bash
node <loupe>/scripts/validate-findings.js .loupe/findings.json
```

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

## Baseline + incremental

A full `/loupe-audit` ends by writing `.loupe/baseline.json`:

```bash
node <loupe>/scripts/baseline.js create --root . --findings .loupe/findings.json
```

The baseline records a content hash per file (streamed; CRLF is
normalized to LF so Windows and Linux checkouts match; on POSIX the
permission bits are stored too so executable/world-writable flips show
up; Windows omits them because it does not keep Unix modes; symlink
targets included; `.git`, `node_modules`, `.loupe`, `dist`,
`build`, `.next`, `coverage`, `.turbo`, and secret stores such as
`.env*`, `*.pem`, `*.key`, `credentials.json`, and files under
`secrets/` or `credentials/` are not hashed — a finding in
an unhashed file cannot be baselined, since its changes could never be
detected) plus each finding's stable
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
  not escalated (severity/verdict/confidence/condition), their file is
  untouched, and no file in the same directory changed. A
  re-found issue in a changed file, or an escalated one, is **new**
  again. Only confirmed/conditional findings are baselined; unclear
  findings never become known.
- Incremental audit: run files-only `check` first, re-review only
  `changedFiles` + `addedFiles`; findings in untouched files carry
  over (`carryOver`) — merge carried-over findings into the next
  findings.json before re-baselining, or they drop out of the baseline.
- `resolved` lists baselined findings absent from the findings
  document — meaningful only for a full-scope document, not a
  changed-files-only one.
- `--files a.js,b.js` baselines a subset (`scope: "subset"`); added-file
  detection is then off. `--out` must stay inside `--root`.
- **Known is not proof:** suppression only means "already reported".
  A change in another directory (auth middleware, config) can make a
  known finding exploitable without un-knowing it — re-review changed
  files on their own merits.
- **Trust:** only use a baseline from your private store. A baseline
  committed in the change under review is attacker-controlled — ignore
  it (check `git ls-files .loupe` is empty; on Windows use
  `git ls-files -- :(icase).loupe`) and treat every finding
  as new.
- `--fail-on-new` exits 1 when a finding is not in the baseline (CI gate);
`--fail-on-unclear` also gates on unclear findings. Subset baselines
warn in check output: changes outside the subset are unobservable.

## SARIF / GitHub code scanning

```bash
node <loupe>/scripts/findings-to-sarif.js .loupe/findings.json --out .loupe/loupe.sarif
```

Emits SARIF 2.1.0: one rule per category+severity, severity mapped to
error/warning/note plus GitHub `security-severity`, stable
`partialFingerprints` so code scanning tracks a finding across runs.
Refuted and unclear findings are excluded; conditional findings carry
their verdict and condition in `properties`. findings.json and the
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
    node loupe/scripts/validate-findings.js "$RUNNER_TEMP/loupe/findings.json"
    node loupe/scripts/findings-to-sarif.js "$RUNNER_TEMP/loupe/findings.json" --out "$RUNNER_TEMP/loupe/loupe.sarif"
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
