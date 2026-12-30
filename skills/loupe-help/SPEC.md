# SPEC — loupe-help

Maintenance contract for this skill. `SKILL.md` is the behaviour;
this file is what a maintainer must keep true when editing it.
Template: `docs/skill-spec-template.md`.

## Intent

Loupe + Ponytail umbrella reference: install, commands, when to use which review or architecture analysis. Use for /loupe-help, "how does loupe work".

## Scope

In scope: Reference/routing help for the Loupe + Ponytail umbrella.

Out of scope: Performing a review itself; it points at the skill that does.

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

Reference text can drift from behaviour; the eval harness and SPEC contracts are the check, not this page.
