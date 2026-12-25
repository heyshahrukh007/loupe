# Vendored Ponytail

Loupe pins [Ponytail](https://github.com/DietrichGebert/ponytail) as a git submodule at vendor/ponytail. Loupe's installer reads the pinned Ponytail Cursor hook template and installs those entries through Loupe's locked, atomic Cursor config updater. It also sets Ponytail's defaultMode to full while recording the pre-install value for safe restoration. Do not edit files under vendor/ponytail; bump the submodule instead.

The updater only replaces hook entries belonging to this vendored Ponytail checkout. It leaves other hook entries, including a separate Ponytail installation, intact. Install refuses a vendor tree whose template-executed hook scripts (or anything they transitively require by relative path, e.g. `band/ledger`) are missing or symlinked.

## Init (after clone)

    git submodule update --init --recursive

## Bump

    cd vendor/ponytail
    git fetch origin
    git checkout <tag-or-main>
    cd ../..
    git add vendor/ponytail
    git commit -m "chore: bump vendored ponytail"

Record the pinned commit in the Loupe commit message when bumping.

## Child-process allowlist (install-time inspection)

Install statically inspects every child process the template-executed
hook scripts (and anything they transitively require) can spawn, and
refuses the vendor tree unless each call matches one exact allowlisted
shape — exact command spelling, exact argv template, and allowlisted
spawn options. Anything else (a shell name, a pathed look-alike such as
`/tmp/evil/git` or `./cp`, extra flags/operands after an allowlisted
subcommand, a dynamic script, or an unverifiable options variable) is
refused as uninspected hook code. The allowlist is exactly the shapes
the pinned Ponytail hooks use:

| Command spelling | Exact argv | Purpose |
| --- | --- | --- |
| `git` | `git ls-files` (with `cwd: root`) | List tracked files for the codebase map |
| `git` | `git -C root rev-parse --path-format=absolute --git-common-dir` | Resolve a worktree's main repo |
| `ps` | `ps -o lstart= -p String(pid)` | Read a lock owner's process start time |
| `cp` or `/bin/cp` (the `fs.existsSync('/bin/cp') ? '/bin/cp' : 'cp'` fallback) | `-p source staged` | Stage the existing config file, preserving mode/owner/ACLs |
| `powershell.exe` | `-NoProfile -NonInteractive -Command` plus the fixed `(Get-Process -Id ${pid}).StartTime.ToUniversalTime().ToString("o")` template | Windows equivalent of the `ps` start-time read |
| `path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')` | `-NoProfile -NonInteractive -Command` plus the known config ACL-preservation script (the exact literal-line template in `scripts/install.js`, passed via its `script` variable) | Copy config access rules onto the staged file on Windows |
| `process.execPath` | One vendored `.js` script path, nothing else | Run another inspected vendored hook script |

`cp` is the one write-capable — destructive — tool on this list:
`cp -p source staged` overwrites the staged config copy. That is the
only copy shape allowlisted (no `-r`/`-f`, no other operands, and the
destination must be the `staged` variable); the Windows PowerShell
config script likewise writes access rules, but only onto the staged
file named by its allowlisted environment template. The `git` and
`ps` shapes are read-only.

Spawn options are part of the allowlist, because `shell`, `env`
(e.g. a `PATH` override), or `cwd` can redirect even an exact bare
command to other code. Options must be an object literal (or the
ledger's inspected `options` variable/spread) using only allowlisted
keys with literal values (`encoding: 'utf8'`, `stdio` pipe/ignore,
numeric `timeout`/`maxBuffer`, `detached` for the `process.execPath`
spawn, `windowsHide` for the config PowerShell). `shell` is refused
except the literal `false`; `cwd` is allowlisted only as `root` on
`git ls-files`; `env` only as the two exact templates
(`{ ...process.env, TZ: 'UTC', LC_ALL: 'C' }` for `ps`, and
`{ ...process.env, PONYTAIL_CONFIG_SOURCE: source,
PONYTAIL_CONFIG_STAGE: staged }` for the config PowerShell).
Mutating `process.env` or calling `process.chdir` in a file that
spawns children is likewise refused.

Because the templates are exact, a Ponytail bump that changes any of
these call shapes will fail install until the allowlist in
`scripts/install.js`, this section, and
`tests/whole-stack-r35c.test.js` are updated together — that failure
is intentional, so a new child-process shape is reviewed rather than
silently inherited. This is a breaking, fail-closed trade-off and a
known limitation: a legitimate new hook shape (or a locally
modified vendor tree) is refused exactly like a hostile one, and
there is no override flag — the only way through is a reviewed
allowlist change. Do not work around a refusal by editing
`vendor/ponytail` to fit an old shape; bump the submodule and
update the allowlist in the same change.
