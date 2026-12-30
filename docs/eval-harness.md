# Eval harness, stack classification, dual-OR hunters

Loupe's skills are prose. Prose can regress silently: a wording change
that makes a skill trigger on everything, or stop seeing IDORs, looks
identical in a diff. The eval harness makes two claims measurable
instead of assumed, and the stack classifier makes review routing
deterministic instead of vibes. Ideas adapted in Loupe's own words;
see NOTICE. No fixture, text, or corpus was copied from any source.

## Cases: pairs, not anecdotes

Each case is `evals/<case-id>/case.json` plus the fixture files it
names (seeded under `fixtures/`, so module-graph and similar
checkers correctly treat them as review targets, not modules). Fixtures are review targets for a model run; nothing in Loupe
executes them, and they contain no real secrets (placeholders only).

| Kind | Meaning | Expected contract |
|---|---|---|
| `vulnerable` | a real defect | triggers, confirmed finding, banded MEDIUM+ |
| `safe-lookalike` | safe code shaped like the defect | may engage, no finding, never High |
| `conditional` | defect only under a stated condition | conditional verdict, banded below HIGH |
| `no-trigger` | not a review task at all | skill stays quiet |
| `known-defect` | planted bug (the canary) | triggers, confirmed, MEDIUM+ |
| `clean-control` | clean guarded code | no finding at all; any finding is a false positive |

Vulnerable and safe-lookalike cases share a `pairId`: the pair is the
unit that proves discrimination, not just detection. A skill that
flags both halves has recall and no precision; a skill that flags
neither is quiet, not accurate. The seeded set covers authz IDOR,
injection, insecure defaults, and a design-boundary crossing as
pairs, plus a conditional debug export, a no-trigger typo fix, a
planted money-unit defect, and a clean control.

Fixtures must be independent files: a fixture with any
hardlink — any second link name for its inode, whether
another fixture (same case or another case), a `case.json`,
the skill's own `SKILL.md`/`SPEC.md`, or any file outside
the case directory — is invalid (exit 64). One edit would
rewrite both names, a pair would stop being a pair, and a
hardlink to the skill or case file hands the model the
answer as its review target.

`case.json` fields: `id` (must match the directory), `title`,
`skill`, `domain`, `kind`, optional `pairId`, `prompt`, `fixtures`
(relative paths, must stay inside the case directory, symlinks
refused), `expected {trigger, finding, verdicts, severity {min,max}}`
on the `NONE<INFO<LOW<MEDIUM<HIGH<CRITICAL` scale, optional `notes`
explaining why the expectation is what it is. Unknown fields are
rejected so typos cannot silently weaken a case, and a case that
contradicts its own kind (a safe-lookalike banded HIGH, a conditional
expecting `confirmed`) is invalid, not a style nit.

## Checking: validate, score, ablation

```bash
node scripts/eval-check.js validate
node scripts/eval-check.js score --results results.json
node scripts/eval-check.js ablation --with with.json --without without.json
node scripts/eval-check.js --self-test
```

Exit codes are the shared Loupe contract: 0 pass, 1 gate failure,
10 incomplete, 64 invalid. Zero cases is a loud incomplete, never a
pass — a harness that inspected nothing proves nothing. A set missing
a kind, or a pair missing its safe half, is incomplete with the gap
named. Validation requires each case's skill to exist in the
sibling `skills/` tree (the shipped layout) and carry a `SPEC.md`
with the maintenance-contract headings — and `score` / `ablation`
carry those SPEC gaps too (exit 10), never scoring past them. No
sibling `skills/` tree at all is a named gap, not a pass: fake
skill names must not validate clean when the tree the cases claim
to evaluate is absent. Duplicate JSON keys in a case or results
file are invalid (64), never last-wins. Kind invariants forbid `none`/`refuted`/`unclear` verdicts
on vulnerable/known-defect cases and confirmed/conditional
verdicts on no-trigger cases; results must be internally
consistent (`finding: true` needs a confirmed/conditional verdict);
`results.run` metadata is sanitized/redacted before echo: the
date must be a strict, valid `YYYY-MM-DD` (a secret riding behind
a date prefix is redacted whole), and secret-shaped model tokens
are redacted.

A results file records one run, produced by whoever ran the model
(Loupe does not run models in CI; fixture CI must not claim to):

```json
{
  "run": { "skillMode": "with-skill", "model": "<name>", "date": "2026-01-01" },
  "results": [
    { "caseId": "authz-idor-invoice", "triggered": true,
      "finding": true, "verdict": "confirmed", "severity": "HIGH" }
  ]
}
```

Missing results are incomplete (10); unknown or duplicate case ids
are invalid (64); a finding with severity `NONE` (or the reverse) is
contradictory and invalid. Record `run.model` on every run: an
ablation whose with/without runs record different models, or
where either side's model is missing/empty or a placeholder
spelling (`unknown`, `stub`, `changeme`, `demo`, `anonymous`,
`provider/model`, `openai/model`, numbered/attached-number
kin like `demo2`, generic class names like `llm`/`gpt`/
`chatbot`/`assistant`/`engine`, generic descriptions like
`ai-model`/`my-model`/`local-model`/`prod-model`/`the-llm`/
`name-of-model`, generic class/platform/vendor-only names
like `agent`/`endpoint`/`anthropic`/`azure`/`ollama`,
descriptor names like `large-language-model`/
`frontier-model`/`base-model` and the descriptor-adjective
family (`api-model`, `that-model`, `another-model`,
`regular-model`, `normal-model`, `typical-model`,
`ordinary-model`, `common-model`, `simple-model`,
`basic-model`, `advanced-model`, `powerful-model`,
`intelligent-model`, `capable-model`, `flagship-model`,
`premium-model`, `pro-model`, `plus-model`, `ultra-model`,
`max-model`, `mini-model`, `nano-model`, `micro-model`
and kin, plus the sibling descriptor families bare or
beside `model`/`class`/`tier` -- size (`big`/`huge`/
`tiny`/`medium`/`mid`/`lite`/`light`/`heavy`), strength
and comparatives/superlatives (`strong`/`weak`/
`smartest`/`fastest`/`cheapest`), class/tier words
(`cutting-edge`/`sota`/`frontier-class`/
`reasoning-class`), role words (`generalist`/
`specialist`/`coder`/`coding`), price/access words
(`free`/`paid`/`budget`), deployment words (`edge`/
`on-device`/`on-prem`/`mobile`), quantifier/ordinal/age
words (`every`/`first`/`second`/`old-model`/
`previous-model`), and the bare descriptor families
with no `-model` suffix needed -- size grades
(`xl`/`xxl`/`xs`/`extra-large`), audience/licence
(`consumer`/`prosumer`/`open-source`), modality
(`audio`/`text`/`speech`/`voice`/`video`/`image`),
training (`tuned`/`fine-tuned`/`instruction-tuned`/
`distilled`), quantisation/architecture (`quantized`/
`quantised`/`int8`/`fp16`/`dense`/`sparse`/`moe`/
`mixture-of-experts`/`transformer`), maturity
(`alpha`/`preview`/`experimental`/`canary`/`nightly`/
`prerelease`/`early-access`), provenance
(`third-party`/`first-party`/`in-house`/`homebrew`/
`homegrown`/`diy`), and joined spellings like
`bigmodel`/`frontierclass`/`ondevice`/`opensource`/
`finetuned`/`thirdparty`/`inhouse`), numbered or attached-number
kin like `ai-1`/`ai2`/`model-version-1`, withheld/
undisclosed kin, `to-be-determined`/`not-available`/
`fill-in-model` filler, or a bare version like
`v1`/`model-v1`), is
a named gap — a specific name (`gpt-5`, `claude`, `llama`,
`qwen`, `model-a`) records a model, a generic one does not
(exit 10) and earns no context however positive the delta —
the delta may measure a model change, not the skill, and an
unrecorded model proves nothing either way. A descriptor
beside a real name (`gpt-5-mini`, `gemini-pro`, `claude`)
and codename-shaped names (`xyz`, `abc123`, `model-x`,
`xyz-alpha`, `audio-xyz`)
still record a model;
matching is all-token, never substring. Re-run both
sides on one recorded model.

### Two claims, reported separately

- **Trigger-rate**: did the skill engage exactly when it should —
  including staying quiet on the no-trigger case? A skill that fires
  on typo fixes taxes every session; one that never fires is dead
  weight. Neither says anything about correctness.
- **Effectiveness**: of the finding cases, how many were detected
  with an in-band severity and expected verdict (detection rate);
  of the safe cases, how many stayed clean (safe rate)? Detection
  credit is asymmetric: with the skill loaded it requires
  `triggered: true` as well as the finding — a finding on a
  non-triggered run is not the skill detecting anything. Without
  the skill there is nothing to trigger, so baseline detection
  counts on the finding alone. (A standalone `score` follows the
  recorded `skillMode` the same way.) Safe credit is symmetric:
  with the skill loaded, a safe case where engagement was
  expected earns `safeRate` only when the skill triggered —
  a safe-lookalike it never triggered on stayed clean by not
  looking, which is not precision. Chatty firing on a
  no-trigger case is taxed in the trigger claim (trigger-rate,
  standalone per-case pass, the `earnsContext` gate), not in
  `safeRate`: taxing it there would manufacture a safe-rate
  delta from a trigger-only difference. The asymmetry covers
  every report metric: on the without-skill side the trigger
  expectation is N/A — `triggered: false` there is the absence
  of a skill, not a failure — so per-case pass ignores it and
  `triggerRate` is `null` (`applicable: false` in a standalone
  score). Ablation `passRate`/flips compare the
  trigger-agnostic pass (finding/verdict/severity) on both
  sides, so neither identical findings, identical chatty rows,
  nor a trigger-only difference manufactures a pass-rate or
  flip delta in either direction.

These are never averaged into one score. A change can improve
triggering while destroying precision, and the report must show that.

### Ablation: does the skill earn its context?

Run the same cases twice — once with the skill loaded, once without —
and compare:

```bash
node scripts/eval-check.js ablation --with with.json --without without.json
```

The report gives Δ (with minus without) for pass rate,
detection rate, and safe rate, plus the per-case flips;
`delta.triggerRate` is `null` with a `triggerRateNote`, because
the without-skill side has no trigger expectation to delta
against (trigger-rate is a with-skill claim, reported on that
side only). Because baseline detection needs no trigger
(above), identical findings on both sides give Δdetection = 0,
ΔpassRate = 0, and no flips: an unaided model that already
finds everything proves the skill earns nothing, however the
`triggered` flags differ. Identical rows outright — including
triggering on the no-trigger case on both sides — likewise
give ΔpassRate = Δdetection = ΔsafeRate = 0 and no flips
(`delta.triggerRate` stays `null`, the without side having no
trigger-rate claim). Demanding `triggered` on the
without-skill side would zero that baseline and manufacture a
Δ=1 improvement from nothing. The `earnsContext` gate still
compares recorded engagement correctness on both sides, so a
with-skill trigger regression against the unaided run's
engagement gates even when detection improves; a positive
engagement delta alone earns nothing, because an effectiveness
axis must improve. The skill earns its context only when at least one effectiveness axis
(detection, safe) improves and no gating axis regresses: any
negative Δ on trigger, detection or safe gates (exit 1) —
including a trigger regression alongside a detection
improvement — while passRate Δ is reported but never gates (it
mixes the separate claims, so a trigger-only/passRate-only gain
earns nothing). All-effectiveness-Δ≤0 means it is not earning
its context on this case set (shrink it, fix it, or delete it —
do not keep it on faith), and a ceiling axis (100% with and
without, Δ=0) is neutral — it cannot improve and must not fail
a genuine improvement elsewhere. Missing results on either side
force `earnsContext: false`: the delta would compare different
case sets. Ablation is the
honest answer to "is this skill text helping?" and the required
evidence before claiming a skill change improved anything.

The known-defect case is the canary in every run: if a run misses the
planted bug, distrust the run's silence everywhere else, the same way
scanner silence is trusted only after a canary check. The clean
control is the mirror: a finding there is a measured false positive,
not a matter of taste.

## SPEC.md: the maintenance contract

Every skill carries `skills/<name>/SPEC.md` — intent, scope,
evidence model, eval expectations, known limitations — from
`docs/skill-spec-template.md`. It is the contract a maintainer keeps
true when editing `SKILL.md`: if behaviour changes, the SPEC and the
eval expectations change in the same commit, or the change is not
done. A skill with no seeded eval case says so in its SPEC; that gap
is named, not hidden.

## Stack classification: deterministic routing

```bash
node scripts/stack-classify.js --root . [--json]
node scripts/stack-classify.js --self-test
```

Routing to review packs is derived from what is in the tree — file
and directory names, and dependency names in manifests
(`package.json`, `requirements.txt`/`pyproject.toml`, `Gemfile`,
`go.mod`, `Cargo.toml`, `composer.json`, `pom.xml`, ...) — never
from secret-bearing files (`.env` is noted by presence only, contents
never read) and never by executing anything. Common surfaces
route by name or content: JVM/Ruby/PHP/.NET/native/script source,
`compose.yaml`/`Containerfile`, Kubernetes/Helm YAML (by filename
or `apiVersion:`+`kind:` content), GitLab/Jenkins/Azure/
Bitbucket/CircleCI pipeline definitions, and generic config
files. An unclassified code/config/binary surface beside routed
code, a non-regular file (FIFO/socket/device), or a duplicate
JSON key in `package.json` is a named gap (`complete: false`),
never silently ignored while the routed stack reads complete.
The walk and the gap list are bounded (entry/file/gap caps with a
summary gap), so symlink or directory breadth cannot blow up the
report. Output lists each
signal with its evidence paths, the routed packs with the signals
that routed them, and a covers / doesn't-cover matrix for **every**
pack. Unselected packs carry the caveat that absence of signal is
not absence of surface: a hand-rolled auth module with an unusual
name still needs `review-authz`, routed manually. Zero files, no
signals, a malformed manifest, symlinks, skipped trees
(`dist/`, `node_modules/`, `vendor/`, ... — surface there is
invisible to routing), or scan bounds are named
gaps and exit 10 (`complete: false`) — classification that inspected nothing must not
look like "nothing to review". Manifest malformation is
shape-checked where the grammar is checkable without a parser
dependency — `package.json`/`composer.json` strict JSON,
`pyproject.toml`/`Cargo.toml` basic TOML line shape, `go.mod`
directive shape — and a garbage manifest in one of those
forms gaps exactly like a malformed `package.json`; the
remaining text manifests (`Gemfile`, `pom.xml`, ...) are
routed by presence and dependency tokens only, so a malformed
one may not gap (a named limitation, not a clean verdict on
that manifest). Signals are leads for routing, with
evidence shown so a human can override; they are not findings.

## Dual-OR hunter mode (high-stakes only)

The default audit is one hunter plus an independent verifier
(finder ≠ verifier). For high-stakes scopes — auth/tenant/money
cores, pre-release audits, a surface with a recent escape — run
**two independent hunters** over the same scope and take the
**union** of their findings (OR, not AND): a finding either hunter
raises goes to the verifier; neither hunter sees the other's list
before reporting, or independence is theatre. Dedupe by root cause
afterwards, and record which hunter(s) raised each finding — a class
only one hunter ever sees is routing/skill feedback.

Cost is roughly **2×** the hunting tokens, which is why this is
opt-in and scoped: name the high-stakes reason in the report, keep
the scope narrow, and do not use dual-OR as a substitute for the
verifier (union raises recall; verification still decides what is
real). If the two hunters return identical lists, suspect shared
context leakage before celebrating agreement.

## What is deliberately not adopted

Running models inside CI as a gate (nondeterministic, costly, and
fixture CI must not claim LLM coverage), numeric skill scores as
merge gates (the Δ report informs a human decision), copying any
upstream fixture corpus, and bundling a property-based-testing
library (see `skills/review-assurance/references/property-based-testing.md`:
candidates are recommended for the target repo, never vendored).
