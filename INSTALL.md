# Install

## Primary (Cursor) — Loupe installs Ponytail full

```bash
git clone --recurse-submodules https://github.com/heyshahrukh007/loupe.git
cd loupe
node scripts/install.js
# project-only Ponytail hooks: node scripts/install.js --project
# hooks only, skip skills CLI: node scripts/install.js --skip-skills
```

If you cloned without submodules:

```bash
git submodule update --init --recursive
```

What it does:

1. Strips Loupe session hooks if present
2. Runs `vendor/ponytail/scripts/cursor-hooks.js install`
3. Writes Ponytail `defaultMode: "full"` (`%APPDATA%\ponytail\config.json` or `~/.config/ponytail/config.json`)
4. `npx skills add <local-loupe-path> -a cursor -g -y`

Override default later: `/ponytail default lite` or env `PONYTAIL_DEFAULT_MODE`.

Uninstall:

```bash
node scripts/uninstall.js              # Loupe hooks (if any) + Ponytail hooks
node scripts/uninstall.js --keep-ponytail
```

## Skills CLI only (no hooks)

```bash
npx skills add heyshahrukh007/loupe -g
# still need Ponytail separately for always-on lean mode, or run scripts/install.js
```

## System Design commands

Skills install adds `loupe-system-design` plus slash skills `loupe-design`, `loupe-architecture`, and `loupe-flow`. Those names are what hosts invoke as `/loupe-design existing|proposed|compare`, `/loupe-design focused|standard|deep`, `/loupe-architecture`, and `/loupe-flow`. Default depth is standard; `/loupe-flow` defaults to focused. The capability is read-only by default. See [methodology](./docs/system-design/methodology.md) and [output examples](./docs/system-design/output-examples.md).

## Other hosts

Loupe’s Cursor install path is the supported umbrella. For Claude/Codex/Grok/etc.:

1. Install **Ponytail** via its [INSTALL.md](https://github.com/DietrichGebert/ponytail/blob/main/INSTALL.md) (or use the vendor checkout’s plugin manifests).
2. Install Loupe skills: `npx skills add https://github.com/heyshahrukh007/loupe` for that agent.

Loupe Claude/Codex plugins ship **skills only** (no Loupe lifecycle hooks).

## Advanced — Loupe session hooks (discouraged)

`node scripts/cursor-hooks.js install` adds Loupe `sessionStart` hooks. Do **not** use this when Ponytail is installed — two always-on rulesets fight. Prefer `scripts/install.js`.

## Vendor

See [docs/vendor-ponytail.md](./docs/vendor-ponytail.md).
