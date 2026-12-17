# Agent portability

| Layer | Location |
|-------|----------|
| Always-on lean coding | Vendored Ponytail (`vendor/ponytail`) via `scripts/install.js` |
| Security and system design skills | `skills/` (Loupe) |
| Compact Loupe text | `content/ruleset.md` → synced `AGENTS.md` / thin rules (`alwaysApply: false` for Cursor) |

| Host | Path |
|------|------|
| Cursor | `node scripts/install.js` (Ponytail hooks + Loupe skills) |
| Skills CLI | `npx skills add heyshahrukh007/loupe` (+ install Ponytail separately or via Loupe install) |
| Claude / Codex | Loupe plugin = skills only; install Ponytail plugin for always-on |
| Instruction copies | synced rule files — not always-on against Ponytail |

Adapter rule: Loupe does not fork Ponytail; it vendors and invokes it.
