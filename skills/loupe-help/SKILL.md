---
name: loupe-help
description: >
  Loupe + Ponytail umbrella reference: install, commands, when to use which
  review. Use for /loupe-help, "how does loupe work".
license: MIT
---

# Loupe help

## Install

```bash
git submodule update --init --recursive
node scripts/install.js
```

Installs **Ponytail hooks (default full)** + **Loupe skills**. No Loupe session hooks.

## Commands

| Command | Who |
|---------|-----|
| `/ponytail` … | Ponytail — lean session level (prefer **full**) |
| `/ponytail-review` / `/ponytail-audit` | Ponytail — quality only |
| `/loupe-review` / `/loupe-audit` | One-shot full review/audit (Ponytail quality + Loupe security) |
| `/loupe-pr` | PR lifecycle (default **review-only**); add `drive` to fix/re-review/approve |
| `/loupe-help` | This page |

### `/loupe-pr` quick use

```text
/loupe-pr 123
/loupe-pr https://github.com/owner/repo/pull/123
/loupe-pr 123 drive
```

Default posts a **status loader** comment while reviewing (`scripts/pr-status.js`), then **one GitHub review** (summary + all inline comments). Does not change code unless you pass `drive`.

Brand: [docs/brand.md](../../docs/brand.md) — Trace the path. Post only real issues.

## Domain skills

`review-authz`, `review-injection`, `review-api-surface`, `review-business-logic`, `review-supply-config`, `review-frontend`, `review-transport`, `review-dos`, `review-privacy-ops`, `review-integrations`, `review-advanced`, `review-assurance`, `review-audit-process`, `db-a-plus`
