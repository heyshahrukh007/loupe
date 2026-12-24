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
