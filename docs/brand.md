# Loupe brand

Source: [Loupe — brand direction](https://www.figma.com/design/qJbNR9LwENmNMGPAtv49aB/Untitled?node-id=2-2) (Figma).

## Voice

- **Tagline:** Trace the path. Post only real issues.
- **Secondary:** A closer look, without the noise.
- **Stance:** Signal over noise. Quality + security. Precise / Grounded / Direct.

## Color

| Token | Hex | Role |
|-------|-----|------|
| Field Ink | `#111713` | Foundation, dark surfaces |
| Signal Lime | `#D9FF66` | Highlights, logo mark |
| Paper | `#F6F5EF` | Light background |
| Sage | `#A9B9A4` | Secondary text / chrome |

## Type

| Role | Family |
|------|--------|
| Headlines / wordmark | Space Grotesk |
| Labels, code, evidence | IBM Plex Mono |
| Product / body | Inter |

GitHub markdown and PR comments cannot load these fonts; use them in designed surfaces. In PR copy, mimic mono labels with backticks (`SOURCE` → `EVIDENCE` → `FINDING`).

## Assets

| File | Use |
|------|-----|
| [`assets/loupe-mark.png`](../assets/loupe-mark.png) | Static symbol for GitHub status + **final review** body (reliable render) |
| [`assets/loupe-mark.svg`](../assets/loupe-mark.svg) | Static SVG symbol (docs / local) |
| [`assets/loupe-mark-animated.svg`](../assets/loupe-mark-animated.svg) | 2s loop from Figma motion (magnifier draw + evidence path); PR **reviewing** loader |
| [`assets/loupe-lockup-dark.svg`](../assets/loupe-lockup-dark.svg) | Wordmark lockup on Field Ink |
| [`assets/loupe-lockup-dark.png`](../assets/loupe-lockup-dark.png) | Raster lockup / identity plate |
| [`assets/brand-board.png`](../assets/brand-board.png) | Full brand board reference |

Motion matches Figma timeline on the primary lockup (≈2s, loop): glass path-trim + scale, evidence path scaleX/opacity, endpoint scale pop.

**Note:** GitHub’s image proxy may freeze SVG animation in PR markdown; the file still animates in browsers and local viewers. Status copy still signals “Reviewing…” regardless.

## PR comment UX

Status + final review chrome is **compact** (not a hero banner):

- Mark at **28×28** via `<img width="28" height="28">` — badge next to the title, not a large block
- One headline line: `Loupe · Reviewing… · round N` (or Complete / Failed)
- Stages on the next line; tagline as `<sub>`
- No `###` heading and no full-width markdown image

Animated SVG while reviewing; static SVG when complete/failed. GitHub may still freeze SVG animation — the “Reviewing…” label carries the state.
