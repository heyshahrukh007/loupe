---
name: loupe
description: >
  Loupe umbrella (Ponytail underneath). Use for "/loupe", full review/audit
  (Ponytail quality + Loupe security), or choosing loupe-review vs ponytail-review.
  Not a session mode — Ponytail owns /ponytail levels.
argument-hint: "[help]"
license: MIT
---

# Loupe

Loupe installs **Ponytail (full)** for always-on lean coding, then adds **security** skills. Loupe review commands run **both**.

- Coding / YAGNI / session level → **Ponytail** (`/ponytail`, prefer **full**)
- Quality only → **`ponytail-review`** / **`ponytail-audit`**
- One-shot full review (quality + security) → **`loupe-review`** / **`loupe-audit`** (+ domain `review-*` / `db-a-plus`)
- PR lifecycle → **`loupe-pr`** (default review-only; **`drive`** to fix until clean)

`loupe-review` / `loupe-audit` / **`loupe-pr`** are read-only by default. **`loupe-pr drive`** may fix, push, reply, and approve; still no merge unless asked. Fixes follow Ponytail.

## Review depth (on Loupe review commands)

| Depth | Behavior |
|-------|----------|
| **lite** | Ponytail quality + ≤2 Loupe domain skills; name the deeper option in one line |
| **full** | Ponytail quality + S/M/L Loupe skill budget; GitHub inline post when a PR exists |
| **ultra** | Ponytail audit + full Loupe domain walk; push back on unjustified scope |

## Evidence bar

Trace source → sink with authz. No keyword-only findings. Load `loupe-review` or `loupe-audit` — never every domain skill on a narrow ask.
