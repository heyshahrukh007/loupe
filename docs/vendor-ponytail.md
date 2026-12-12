# Vendored Ponytail

Loupe ships [Ponytail](https://github.com/DietrichGebert/ponytail) as a git submodule at `vendor/ponytail`. Loupe’s install script calls Ponytail’s Cursor hooks installer and sets `defaultMode` to `full`. Do not edit files under `vendor/ponytail`; bump the submodule instead.

## Init (after clone)

```bash
git submodule update --init --recursive
```

## Bump

```bash
cd vendor/ponytail
git fetch origin
git checkout <tag-or-main>
cd ../..
git add vendor/ponytail
git commit -m "chore: bump vendored ponytail"
```

Record the pinned commit in the Loupe commit message when bumping.
