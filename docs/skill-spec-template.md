# SPEC template — per-skill maintenance contract

Copy this shape to `skills/<name>/SPEC.md` for every skill.
`scripts/eval-check.js validate` requires the five headings below
for any skill named by an eval case. Keep it short and true: a SPEC
that overclaims is worse than a named gap.

```markdown
# SPEC — <skill-name>

Maintenance contract for this skill. `SKILL.md` is the behaviour;
this file is what a maintainer must keep true when editing it.
Template: `docs/skill-spec-template.md`.

## Intent

One paragraph: what the skill is for and when it should trigger
(mirror the frontmatter description; if they disagree, fix both).

## Scope

In scope: the surfaces/decisions this skill owns.
Out of scope: what neighbouring skills own instead, named.

## Evidence model

What counts as proof here (traced path, file:line, measured
constraint), how severity/confidence stay separate, and what a
gap looks like. Shared checker exit codes: 0 clean/pass,
1 findings/gate, 10 incomplete, 64 invalid; zero items inspected
is incomplete, never clean.

## Eval expectations

Seeded cases in `evals/` for this skill, by id and kind — or the
explicit statement that none exist yet, which is a named gap.
Trigger-rate and effectiveness are separate claims; a behaviour
change records a with/without-skill ablation Δ
(`docs/eval-harness.md`) before claiming improvement.

## Known limitations

What this skill cannot see or prove, stated plainly enough that a
reader does not mistake its silence for coverage.
```

Rules:

- Behaviour change ⇒ SPEC + eval expectations change in the same
  commit, or the change is not done.
- Adding a skill ⇒ add its SPEC and, before claiming it works, a
  vulnerable/safe-look-alike eval pair.
- Limitations name real blind spots, not boilerplate humility.
