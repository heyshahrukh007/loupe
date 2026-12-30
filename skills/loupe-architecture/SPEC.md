# SPEC — loupe-architecture

Maintenance contract for this skill. `SKILL.md` is the behaviour;
this file is what a maintainer must keep true when editing it.
Template: `docs/skill-spec-template.md`.

## Intent

Reconstruct and document architecture with Loupe. Use for /loupe-architecture.

## Scope

In scope: Evidence-led architecture/design analysis with verified/inferred/assumed/unknown classification and design-severity findings.

Out of scope: Security confirmation (hand exploitable defects to the security pass) and code simplicity (Ponytail).

## Evidence model

Findings name a traced path (source, sink, auth/authz on the path)
with file:line evidence; severity and confidence stay separate;
coverage that did not happen is a gap, never a clean result.
Checker exit codes are the shared contract: 0 clean/pass,
1 findings/gate, 10 incomplete, 64 invalid. A checker that
inspects zero items fails incomplete, not clean.

## Eval expectations

Seeded cases in `evals/`: design-boundary-domain-imports-infra (vulnerable), design-boundary-port-interface (safe-lookalike). A change to this skill should keep `node scripts/eval-check.js validate` green and, when behaviour changes, record a with/without-skill ablation run (see `docs/eval-harness.md`).
Trigger-rate (engages when it should, quiet when it should not)
and effectiveness (finds the real defect in-band, invents none on
safe code) are separate claims and are reported separately.

## Known limitations

Design judgement from documents/code can miss runtime behaviour; needs-evidence is a first-class outcome, not a failure to decide.
