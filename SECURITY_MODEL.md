# Loupe security model

Loupe is a local review tool: skills and zero-dependency Node scripts
that read a target repository and report findings. It holds no user
data and runs no server. The assets worth protecting are the integrity
of a review (a hostile repository must not steer Loupe into suppressing
real findings or leaking private ones) and the private audit baseline.

Actors: the repository author (trusted for their own code, not for
Loupe's verdicts), a pull-request author (untrusted — their diff,
baseline, and policy files are claims to verify), and the operator
running Loupe (trusted).

## Invariants

- **INV-1** The private baseline is never trusted from the change under review: a tracked or symlinked baseline is refused. Enforced by `scripts/baseline.js`.
- **INV-2** Only second-check survivors become known: unclear, unchecked, and refuted findings are never baselined. Enforced by `scripts/baseline.js` (`createBaseline`).
- **INV-3** Finding identity is stable and unforgeable by editing stored fields: a baseline record whose id does not match its fingerprint is rejected. Enforced by `scripts/findings.js` (`fingerprint`) and `scripts/baseline.js` (`validateBaseline`).
- **INV-4** Secret file contents are never hashed into the baseline; only a presence marker is recorded. Enforced by `scripts/baseline.js` (`isSecretFile`).
- **INV-5** Policy is a regular file in the repo it governs: a symlinked SECURITY_MODEL.md is refused, and hidden or bidi characters in policy are reported, never silently obeyed. Enforced by `scripts/security-model.js` (`checkSecurityModel`).
- **INV-6** An unresolved exclusion suppresses nothing, and an accepted risk without a review-by date is a problem, not permanent permission. Enforced by `scripts/security-model.js` (`exclusionSuppresses`).
- **INV-7** Loupe ships zero runtime dependencies. Enforced by `package.json` and `tests/skills.test.js`.

## Exclusions

- **EXC-1** Scope: `vendor/` category: supply-config — vendored Ponytail is a pinned submodule reviewed upstream; Loupe reviews the pin, not every vendored line. Owner: Loupe maintainers. Review by: 2027-06-30. Status: confirmed

## Accepted risks

- **AR-1** Skill prose is advisory: a host agent can ignore it, so prose rules are backed by deterministic scripts wherever a check is mechanical. Owner: Loupe maintainers. Review by: 2027-06-30.
