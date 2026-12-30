---
name: loupe-help
description: >
  Loupe + Ponytail umbrella reference: install, commands, when to use which
  review or architecture analysis. Use for /loupe-help, "how does loupe work".
license: MIT
---

# Loupe help

## Install

```bash
git submodule update --init --recursive
node <loupe>/scripts/install.js
```

Installs **Ponytail hooks (default full)** + **Loupe skills**. No Loupe session hooks.

## Commands

| Command | Who |
|---------|-----|
| `/ponytail` … | Ponytail — lean session level (prefer **full**) |
| `/ponytail-review` / `/ponytail-audit` | Ponytail — quality only |
| `/loupe-review` / `/loupe-audit` | One-shot full review/audit (Ponytail quality + Loupe security) |
| `/loupe-pr` | PR lifecycle (default **review-only**); add `drive` to fix/re-review/approve |
| `/loupe-design existing\|proposed\|greenfield\|compare` | Analyze current architecture, evaluate a proposal, create a new architecture, or compare both |
| `/loupe-design focused\|standard\|deep` | Analysis depth, independent of mode; default standard |
| `/loupe-architecture` | Generate architecture maps (default depth standard) |
| `/loupe-flow` | Trace a critical system flow (default depth focused) |
| `/loupe-help` | This page |

### `/loupe-pr` quick use

```text
/loupe-pr 123
/loupe-pr https://github.com/owner/repo/pull/123
/loupe-pr 123 drive
```

Default posts a **status loader** comment while reviewing (`<loupe>/scripts/pr-status.js`), then **one GitHub review** (summary + all inline comments). Does not change code unless you pass `drive`.

Brand: [docs/brand.md](../../docs/brand.md) — Trace the path. Post only real issues.

## System Design

Read `skills/loupe-system-design/SKILL.md`. Slash skills `loupe-design`, `loupe-architecture`, and `loupe-flow` load that skill so `/loupe-design`, `/loupe-architecture`, and `/loupe-flow` work after skills install. This capability is read-only by default, supports source repositories and supplied design artifacts, and classifies evidence as verified/inferred/assumed/unknown. Mode, depth, and report level are independent; default depth and report are standard. It reuses `db-a-plus` for detailed database checks.

Examples: `/loupe-design existing focused summary`, `/loupe-design existing standard`, `/loupe-design existing deep detailed`, `/loupe-design proposed standard`, `/loupe-design greenfield standard`, `/loupe-design compare deep detailed`, `/loupe-architecture`, `/loupe-flow orders`. See `docs/system-design/output-examples.md`.

## Domain skills

`review-authz`, `review-injection`, `review-api-surface`, `review-business-logic`, `review-supply-config`, `review-insecure-defaults`, `review-frontend`, `review-transport`, `review-dos`, `review-privacy-ops`, `review-integrations`, `review-advanced`, `review-assurance`, `review-audit-process`, `db-a-plus`

## Eval harness and stack routing

`evals/` holds fixture pairs (real finding vs safe look-alike,
conditional, no-trigger, known-defect canary, clean control) scored
by `node <loupe>/scripts/eval-check.js validate|score|ablation` —
trigger-rate and effectiveness separately, with/without-skill delta
before claiming a skill change helps. `node <loupe>/scripts/stack-classify.js
--root .` routes review packs deterministically with a covers /
doesn't-cover matrix. Every skill carries a `SPEC.md` maintenance
contract. Details: `docs/eval-harness.md`.

## Reliability, C4, contracts

Reliability in scope runs the reliability pack
(`.loupe/reliability.md`: header gate, FMEA-lite, quota/cost
cliffs, consistency, migration gate, PRR-lite; no RPN/pillar
scores). Architecture for the record is C4 L1/L2 notes
(`.loupe/c4-context.md`, `.loupe/c4-container.md`) plus 3–5
measurable quality scenarios, validated by
`node <loupe>/scripts/design-notes.js validate --root .`. Contract
changes diff with `node <loupe>/scripts/contract-diff.js --old <before>
--new <after>`; breaking needs a versioning/deprecation/shim
decision. Details: `docs/reliability-c4-contracts.md`.

## Fitness, supply chain, structural diff, ASVS/CVSS

`.loupe/fitness.md` registers executable/referenced checks protecting ADRs and invariants (`<loupe>/scripts/design-notes.js validate --require fitness [--run-fitness --i-trust-this-repo]`; blocking drift 1, tracked 10). `node <loupe>/scripts/supply-chain.js scan --root . [--osv <osv.json>]` measures the lockfile offline (install scripts, integrity, publisher concentration, OSV reachability; zero measured refuses clean). `node <loupe>/scripts/structural-diff.js snapshot|diff` triggers incremental audit on new entry points, weakened classification, and new boundary crossings. Findings may carry ASVS chapter tags and an evidence-justified CVSS v4.0 vector (classification only, no conformance claim). Details: `docs/fitness-supply-chain-structural.md`.
