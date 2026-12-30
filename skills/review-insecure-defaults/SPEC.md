# SPEC — review-insecure-defaults

Maintenance contract for this skill. `SKILL.md` is the behaviour;
this file is what a maintainer must keep true when editing it.
Template: `docs/skill-spec-template.md`.

## Intent

Insecure-defaults sweep: env-var secret fallbacks, hardcoded default credentials, CORS wildcard, auth open by default, debug/dev bypasses, TLS verification off, permissive cookie/session defaults, registration privilege defaults, network bind exposure, disabled security controls, permissive Mongo/MCP defaults. Use when config, env handling, auth defaults, or framework options are in scope, or on every full audit.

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

Seeded cases in `evals/`: conditional-debug-export (conditional), insecure-default-fail-fast (safe-lookalike), insecure-default-secret-fallback (vulnerable). A change to this skill should keep `node scripts/eval-check.js validate` green and, when behaviour changes, record a with/without-skill ablation run (see `docs/eval-harness.md`).
Trigger-rate (engages when it should, quiet when it should not)
and effectiveness (finds the real defect in-band, invents none on
safe code) are separate claims and are reported separately.

## Known limitations

Heuristic prose guidance: it cannot prove absence of a defect, and framework/runtime behaviour outside the read code can change a verdict; that is recorded as a gap or a conditional, never assumed safe.
