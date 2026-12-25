---
name: loupe
description: >
  Loupe umbrella (Ponytail underneath). Use for "/loupe", full review/audit
  (Ponytail quality + Loupe security), choosing review skills, or system design analysis.
  Not a session mode — Ponytail owns /ponytail levels.
argument-hint: "[help]"
license: MIT
---

# Loupe

Loupe installs **Ponytail (full)** for always-on lean coding, then adds **security** and **system design** skills. Loupe review commands run **both**.

- Coding / YAGNI / session level → **Ponytail** (`/ponytail`, prefer **full**)
- Quality only → **`ponytail-review`** / **`ponytail-audit`**
- One-shot full review (quality + security) → **`loupe-review`** / **`loupe-audit`** (+ domain `review-*` / `db-a-plus`)
- System architecture analysis → **`loupe-system-design`** via `/loupe-design`
- PR lifecycle → **`loupe-pr`** (default review-only; **`drive`** to fix until clean)

`loupe-review` / `loupe-audit` / **`loupe-pr`** are read-only by default. **`loupe-pr drive`** may fix, push, reply, and approve; still no merge unless asked. Fixes follow Ponytail.

## System Design modes

- `/loupe-design existing` — reconstruct and evaluate current implementation.
- `/loupe-design proposed` — evaluate a proposed architecture.
- `/loupe-design compare` — compare design intent with implementation.
- `/loupe-design greenfield` — design a new system from a product brief and constraints, without implementation evidence.
- Depth `focused|standard|deep` is independent of mode. Default depth is standard. `/loupe-flow` defaults to focused.

System Design is read-only by default and does not replace security or Ponytail quality reviews.

## Review depth (on Loupe review commands)

| Depth | Behavior |
|-------|----------|
| **lite** | Ponytail quality + ≤2 Loupe domain skills; name the deeper option in one line |
| **full** | Ponytail quality + S/M/L Loupe skill budget; GitHub inline post when a PR exists |
| **ultra** | Ponytail audit + full Loupe domain walk; push back on unjustified scope |

## Evidence bar

Trace source → sink with authz. No keyword-only findings. Load `loupe-review` or `loupe-audit` — never every domain skill on a narrow ask.
