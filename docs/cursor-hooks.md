# Cursor hooks

## Default path (recommended)

Use **`node scripts/install.js`**. That installs **Ponytail** hooks (not Loupe’s) with `defaultMode: full`, and strips any Loupe session hooks.

## Advanced — Loupe session hooks (discouraged)

| File | Role |
|------|------|
| `hooks/cursor-hooks.json` | Loupe `sessionStart` + `beforeSubmitPrompt` template |
| `scripts/cursor-hooks.js` | Loupe-only install/uninstall |

Do **not** run Loupe hooks next to Ponytail — two always-on rulesets conflict. Kept for tests and rare Loupe-only experiments.

Uninstall Loupe hooks: `node scripts/cursor-hooks.js uninstall` (also done automatically by `scripts/install.js`).

Hook ownership is scoped: install/uninstall only strip entries
pointing at this checkout's `hooks/loupe-activate.js` /
`loupe-mode-tracker.js`, or the stable
`loupe*/hooks/loupe-<known>.js` suffix a moved checkout keeps.
A foreign `/x/hooks/loupe-activate.js` is left alone. The
hooks file read is bounded (1 MiB). Oversized hook payloads
are truncated at 1 MiB and the truncation is surfaced on
stderr — a buried command is explicitly not processed, never
silently dropped.
