# SPEC — loupe-pr

Maintenance contract for this skill. `SKILL.md` is the behaviour;
this file is what a maintainer must keep true when editing it.
Template: `docs/skill-spec-template.md`.

## Intent

PR review lifecycle (default review-only): CI check, Loupe review (Ponytail quality + Loupe security), one GitHub review with human-readable inline comments. Opt into drive to fix/reply/re-review/approve. Use for /loupe-pr. Never start on your own — only when the user calls it.

## Scope

In scope: Orchestrating Ponytail quality plus Loupe security domains over the named scope, with second-check verdicts and coverage honesty.

Out of scope: Merging, and code changes outside an explicit drive/fix request; quality-only work belongs to Ponytail.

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

Recall is bounded by the domains routed and the code read; unrouted or unread surface is a named gap, and eval coverage is a seed set, not proof of detection rate.
