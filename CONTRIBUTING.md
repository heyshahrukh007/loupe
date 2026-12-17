# Contributing

## Setup

```bash
git clone --recurse-submodules https://github.com/heyshahrukh007/loupe.git
cd loupe
```

## Checks before a PR

```bash
npm test
npm run sync:check
```

If you change [`content/ruleset.md`](./content/ruleset.md), run `npm run sync` so adapter copies stay aligned.

## Vendor Ponytail

Do **not** edit files under `vendor/ponytail`. Bump the submodule instead — see [docs/vendor-ponytail.md](./docs/vendor-ponytail.md).

## Scope

- Loupe owns security skills (`/loupe-review`, `/loupe-audit`, `review-*`, `db-a-plus`), system design skills (`/loupe-design`, `/loupe-architecture`, `/loupe-flow`), and the umbrella install that vendors Ponytail.
- Ponytail owns always-on lean coding. Upstream changes belong in [DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail).

## License

By contributing, you agree your changes are licensed under the MIT License (see [LICENSE](./LICENSE)).
