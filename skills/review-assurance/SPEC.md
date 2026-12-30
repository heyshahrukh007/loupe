# SPEC — review-assurance

Maintenance contract for this skill. `SKILL.md` is the behaviour;
this file is what a maintainer must keep true when editing it.
Template: `docs/skill-spec-template.md`.

## Intent

Security assurance: test/dev env bypasses, regression analysis, security test coverage, SAST/scanner triage, runtime verification, control consistency, false-positive elimination. Use when reviewing tests, CI scans, or audit quality.

## Scope

In scope: Domain checks named in SKILL.md and its checklist/references, traced source to sink on the paths in scope.

Out of scope: Other domains (route via `scripts/stack-classify.js` covers/doesn't-cover matrix), Ponytail quality, and fixing code unless a drive mode asks for it.

## Evidence model

Findings name a traced path (source, sink, auth/authz on the path)
with file:line evidence; severity and confidence stay separate;
coverage that did not happen is a gap, never a clean result.
Checker exit codes are the shared contract: 0 clean/pass,
1 findings/gate, 10 incomplete, 64 invalid. A checker that
inspects zero items fails incomplete, not clean.

## Eval expectations

No seeded case in `evals/` yet — that is a named coverage gap, not evidence the skill works. Add a vulnerable/safe-look-alike pair before claiming effectiveness for a change here (see `docs/eval-harness.md`).
Trigger-rate (engages when it should, quiet when it should not)
and effectiveness (finds the real defect in-band, invents none on
safe code) are separate claims and are reported separately.

## Known limitations

Heuristic prose guidance: it cannot prove absence of a defect, and framework/runtime behaviour outside the read code can change a verdict; that is recorded as a gap or a conditional, never assumed safe.
