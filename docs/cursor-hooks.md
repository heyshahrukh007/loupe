# Cursor hooks

## Default path (recommended)

Use **`node scripts/install.js`**. That installs **Ponytail** hooks (not Loupe’s) with `defaultMode: full`, and strips any Loupe session hooks.

## Advanced — Loupe session hooks (discouraged)

| File | Role |
|------|------|
| `hooks/cursor-hooks.json` | Loupe `sessionStart` + `beforeSubmitPrompt` template |
| `scripts/cursor-hooks.js` | Loupe-only install/uninstall |

Do **not** run Loupe hooks next to Ponytail — two always-on rulesets conflict. Kept for tests and rare Loupe-only experiments.

Uninstall Loupe hooks: `node scripts/cursor-hooks.js uninstall` (also done automatically by `scripts/install.js`). The CLI shape is exact — `install|uninstall [--project]`; a duplicate action (`install install`) or duplicate `--project` is invalid usage (exit 64), never a silently deduplicated install. When nothing of Loupe's is stripped, uninstall says `No recognized Loupe hooks in …` (exit 0): foreign or unrecognized entries may still be in the file, and uninstall only removes entries it recognizes as Loupe's, so it does not claim none are present.

Hook ownership is scoped: install/uninstall only strip entries
pointing at this checkout's `hooks/loupe-activate.js` /
`loupe-mode-tracker.js`, or the stable
`loupe[-rNN]/hooks/loupe-<known>.js` suffix a moved checkout
keeps, judged on the script `node` actually executes (a path
passed as a later argument is not ours). A foreign
`/x/hooks/loupe-activate.js`, a `loupe-evil/` tree, and a
foreign `vendor/ponytail/` tree are left alone; only a bare
trailing `;` after our own hook still recognises it, while a
`; <command>` compound (`node /x/loupe/hooks/loupe-activate.js;
 /usr/bin/notify-done` — stripping must not eat the user
segment), relative (`../loupe/...`), case-variant, and
`&&`-chained commands are foreign and survive. The interpreter
must be bare `node`/`node.exe` or a pathed node from a known
install layout anchored where that layout lives (a version
manager under a home directory — nvm, volta, asdf, fnm, mise,
nodenv `~/.nodenv/versions/<v>/bin/node` — a system/Homebrew
prefix such as `/opt/node/bin/node` or
`/opt/homebrew/opt/node@22/bin/node`, the GitHub Actions
hostedtoolcache `/opt/hostedtoolcache/node/<v>/x64/bin/node`,
`Program Files\nodejs`, nvm-windows under
`AppData\Roaming`, or scoop's `apps\nodejs\current` — the
Windows layouts case-insensitively, so `NODE.EXE` there is
ours, while bare `NODE.EXE` survives). Legit spellings of an
anchored layout stay ours: `//usr/local/bin/node` and
`node --no-warnings /x/loupe/hooks/...` (a code-loading flag
such as `--require` is foreign). A known layout's tail
under a foreign root (`/tmp/evil/.volta/bin/node`,
`/tmp/evil/.nvm/.../bin/node`, quoted or not,
`D:/evil/AppData/Roaming/nvm/.../node.exe`), or behind a `.`
or `..` segment that breaks the anchor
(`/home/./.volta/bin/node` — `.` is not a user name —
`/home/../.volta/bin/node`, `C:/Users/../AppData/...`), or
the percent-encoded spelling of one
(`/home/%2e%2e/.volta/bin/node`), is foreign and survives.
The same holds for the script path: a `..` segment
(`node /x/loupe/hooks/../hooks/loupe-activate.js`) or its
`%2e%2e` spelling is traversal, not a moved checkout, and is
foreign however it would normalize, while a `/./` spelling
of our own hook (`/x/loupe/./hooks/loupe-activate.js`) stays
ours. As are a `$(...)`
substitution in or after the script path, an extra argument,
and a newline compound command. Template commands must be
exactly `node "<TOKEN>/hooks/<name>.js"` — compound or
smuggled template commands are refused, never installed.
Symlinked hook templates (or `vendor/ponytail` components)
are refused at install. The
hooks file read is bounded (1 MiB). Oversized hook payloads
are truncated at 1 MiB and the truncation is surfaced on
stderr — a buried command is explicitly not processed, never
silently dropped; truncated, timed-out, and duplicate-key
payloads are not processed at all, matching the warning.
