# Install

Requires **Node.js 22 or newer** (declared in `package.json` `engines`; CI tests Node 22, older Node is unsupported).

## Primary (Cursor) — Loupe installs Ponytail full

    git clone --recurse-submodules https://github.com/heyshahrukh007/loupe.git
    cd loupe
    node scripts/install.js
    # project-only Ponytail hooks: node scripts/install.js --project
    # hooks only, skip skills CLI: node scripts/install.js --skip-skills

If you cloned without submodules:

    git submodule update --init --recursive

What it does:

1. Removes Loupe session hooks if present so the two rule systems do not compete.
2. Merges the pinned Ponytail hook template into Cursor hooks.json using a local lock and atomic replacement. A malformed foreign entry inside an otherwise valid hooks array (for example `{"command": 123}`, `123`, `"x"`, or `null`) is named in a stderr warning (`hooks.<event>[<index>]`), preserved unchanged, and does not fail the install (exit 0); fix or remove that entry in hooks.json, since Cursor may not run it. A non-numeric top-level `version` (for example `"version": "1"`) is likewise warned about, preserved unchanged, and does not fail the install (exit 0); fix it to a numeric version, since Cursor may not load the file at all. A hooks.json that is not strict JSON, or whose `hooks` value / `hooks.<event>` entries are not an object / arrays, is invalid input and install exits 64 with nothing changed.
3. Sets the shared Ponytail defaultMode to full and records the previous value plus active user/project install scopes for a safe uninstall.
4. Runs npx skills add for the local Loupe checkout.

The `--project` flag scopes Cursor hooks to the current repository; Ponytail's `defaultMode` remains a shared user-level setting. Loupe tracks the global install and each project workspace independently and restores the original mode only after the last managed scope is uninstalled. Use `node scripts/uninstall.js --project` to remove project-scoped hooks.

A failed Skills CLI step is reported as a partial installation and returns a non-zero exit status. The hooks and default mode remain configured so you can fix the CLI issue and rerun the installer. The --skip-skills flag intentionally skips step 4.

Override default later: /ponytail default lite or env PONYTAIL_DEFAULT_MODE.

Uninstall:

    node scripts/uninstall.js              # Loupe hooks + Ponytail hooks + restore previous default
    node scripts/uninstall.js --keep-ponytail

Skills are not auto-removed by uninstall. To drop all 24 Loupe skills (`db-a-plus`, the nine `loupe*` skills, and the fourteen `review-*` domain skills):

    npx skills remove db-a-plus loupe loupe-architecture loupe-audit loupe-design loupe-flow loupe-help loupe-pr loupe-review loupe-system-design review-advanced review-api-surface review-assurance review-audit-process review-authz review-business-logic review-dos review-frontend review-injection review-insecure-defaults review-integrations review-privacy-ops review-supply-config review-transport

With `--keep-ponytail`, Ponytail hooks and its current default mode are retained, and Loupe releases ownership of the shared default-mode setting so a later install starts a fresh baseline. During normal uninstall, Loupe restores the previously recorded mode only after the last managed scope is removed, and only if the current value still matches the value Loupe set; later user edits are preserved.

## Skills CLI only (no hooks)

    npx skills add heyshahrukh007/loupe -g
    # still need Ponytail separately for always-on lean mode, or run scripts/install.js

## System Design commands

Skills install adds loupe-system-design plus slash skills loupe-design, loupe-architecture, and loupe-flow. Those names are what hosts invoke as /loupe-design existing|proposed|greenfield|compare, /loupe-design focused|standard|deep, /loupe-architecture, and /loupe-flow. Default depth is standard; /loupe-flow defaults to focused. The capability is read-only by default. See docs/system-design/methodology.md, docs/system-design/output-examples.md and docs/system-design/host-validation.md.

## Other hosts

Loupe's Cursor install path is the supported umbrella. For Claude/Codex/Grok/etc.:

1. Install Ponytail via its upstream INSTALL.md (or use the vendor checkout's plugin manifests).
2. Install Loupe skills with npx skills add https://github.com/heyshahrukh007/loupe for that agent.

Loupe Claude/Codex plugins ship skills only (no Loupe lifecycle hooks).

## Advanced — Loupe session hooks (discouraged)

node scripts/cursor-hooks.js install adds Loupe sessionStart hooks. Do not use this when Ponytail is installed — two always-on rulesets fight. Prefer scripts/install.js.

## Vendor

See docs/vendor-ponytail.md.
