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
