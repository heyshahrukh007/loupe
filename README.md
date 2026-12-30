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

Evidence-led engineering review for AI agents: code quality, security and system design. **Signal over noise**.

**Install Loupe → get Ponytail (full) + Loupe review and architecture skills.**

Loupe vendors [Ponytail](https://github.com/DietrichGebert/ponytail) for lean always-on coding, then adds evidence-based security review and system design analysis.

| | Ponytail | Loupe |
|---|----------|-------|
| Job | Always-on lean coding; quality-only review | Full review/audit = Ponytail quality + Loupe security |
| Commands | `/ponytail`, `/ponytail-review`, `/ponytail-audit` | `/loupe-review`, `/loupe-audit`, `/loupe-pr`, `/loupe-design`, `/loupe-help` |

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
| `/loupe-design existing\|proposed\|greenfield\|compare` | Loupe | Analyze implementation, evaluate a proposal, create a new architecture, or compare intent with implementation |
| `/loupe-design focused\|standard\|deep` | Loupe | Analysis depth, independent of mode; default `standard` |
| `/loupe-architecture` | Loupe | Generate evidence-backed architecture maps (default depth standard) |
| `/loupe-flow` | Loupe | Trace a critical request, event or background flow (default depth focused) |
| `/loupe-help` | Loupe | Reference |

## Skills

- `loupe`, `loupe-review`, `loupe-audit`, `loupe-help`, `loupe-pr`, `loupe-system-design`, `loupe-design`, `loupe-architecture`, `loupe-flow`
- Domain: `review-*`, `db-a-plus`

Skills-only (no hooks): `npx skills add heyshahrukh007/loupe -g`

Full audits write a **private baseline** (`.loupe/baseline.json`, gitignored — it lists unfixed defects, never commit it) so later reviews report only new findings; CRITICAL/HIGH/MEDIUM findings get an **independent second check** (finder ≠ verifier); findings export as **findings.json / SARIF** for code scanning. See [docs/findings-baseline-sarif.md](./docs/findings-baseline-sarif.md).

System Design is read-only by default and emits evidence-backed findings or explicitly proposed architecture designs and Mermaid/Markdown documentation. Modes: existing, proposed, greenfield and compare. Default depth and report are standard. Greenfield design creates a new architecture from requirements, compares options, records decisions and assumptions, checks readiness, and provides a validation/implementation plan. It does not run load tests or inspect live cloud environments. Invocation examples live in [output examples](./docs/system-design/output-examples.md).

## Docs

- [INSTALL.md](./INSTALL.md) — hosts and advanced options
- [CHANGELOG.md](./CHANGELOG.md)
- [System Design methodology](./docs/system-design/methodology.md)
- [System Design output examples](./docs/system-design/output-examples.md)
- [docs/brand.md](./docs/brand.md) — identity, colors, PR status voice
- [docs/findings-baseline-sarif.md](./docs/findings-baseline-sarif.md) — findings.json, private audit baseline, independent second check, SARIF export
- PR loader: `node scripts/pr-status.js start|stage|complete|fail <pr>`
- [docs/vendor-ponytail.md](./docs/vendor-ponytail.md) — submodule bump
- [docs/agent-portability.md](./docs/agent-portability.md)
- [SECURITY.md](./SECURITY.md) — vulnerability reports
- [CONTRIBUTING.md](./CONTRIBUTING.md)

## License

MIT. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE) (Ponytail under `vendor/ponytail` remains MIT © Dietrich Gebert).
