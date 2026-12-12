# Loupe

<p align="center">
  <img src="assets/loupe-mark-animated.svg" width="56" height="56" alt="Loupe mark" />
</p>

<p align="center">
  <strong>Trace the path. Post only real issues.</strong><br />
  <em>A closer look, without the noise.</em>
</p>

[![CI](https://github.com/heyshahrukh007/loupe/actions/workflows/ci.yml/badge.svg)](https://github.com/heyshahrukh007/loupe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Evidence-led code review and security audit for AI agents. **Signal over noise** — quality + security.

**Install Loupe → get Ponytail (full) + security review skills.**

Loupe vendors [Ponytail](https://github.com/DietrichGebert/ponytail) for lean always-on coding, then adds evidence-based security review: source→sink, domain packs, severity, short GitHub inline comments.

| | Ponytail | Loupe |
|---|----------|-------|
| Job | Always-on lean coding; quality-only review | Full review/audit = Ponytail quality + Loupe security |
| Commands | `/ponytail`, `/ponytail-review`, `/ponytail-audit` | `/loupe-review`, `/loupe-audit`, `/loupe-pr`, `/loupe-help` |

Primary install is **git clone with submodules** (not npm). The umbrella installer needs `vendor/ponytail`.

## Quick install (Cursor)

```bash
git clone --recurse-submodules https://github.com/heyshahrukh007/loupe.git
cd loupe
node scripts/install.js
```

That installs **Ponytail hooks** with **`defaultMode: full`**, installs **Loupe skills**, and removes any Loupe session hooks so they do not fight Ponytail. Open a **new chat**.

Uninstall: `node scripts/uninstall.js`

### Troubleshooting

If install says Ponytail is missing:

```bash
git submodule update --init --recursive
```

## Commands

| Command | Owner | Purpose |
|---------|--------|---------|
| `/ponytail`, `/ponytail lite\|full\|ultra\|off` | Ponytail | Always-on lean coding level |
| `/ponytail-review`, `/ponytail-audit` | Ponytail | Quality only |
| `/loupe-review`, `/loupe-audit` | Loupe | One-shot full: Ponytail quality + Loupe security |
| `/loupe-pr` | Loupe | PR lifecycle (default review-only; `drive` to fix/re-review/approve) |
| `/loupe-help` | Loupe | Reference |

## Skills

- `loupe`, `loupe-review`, `loupe-audit`, `loupe-help`, `loupe-pr`
- Domain: `review-*`, `db-a-plus`

Skills-only (no hooks): `npx skills add heyshahrukh007/loupe -g`

## Docs

- [INSTALL.md](./INSTALL.md) — hosts and advanced options
- [CHANGELOG.md](./CHANGELOG.md)
- [docs/brand.md](./docs/brand.md) — identity, colors, PR status voice
- PR loader: `node scripts/pr-status.js start|stage|complete|fail <pr>`
- [docs/vendor-ponytail.md](./docs/vendor-ponytail.md) — submodule bump
- [docs/agent-portability.md](./docs/agent-portability.md)
- [SECURITY.md](./SECURITY.md) — vulnerability reports
- [CONTRIBUTING.md](./CONTRIBUTING.md)

## License

MIT. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE) (Ponytail under `vendor/ponytail` remains MIT © Dietrich Gebert).
