# Changelog

## 1.0.0

- Umbrella install: vendors Ponytail; `node scripts/install.js` installs Ponytail hooks with `defaultMode: full` + Loupe skills
- Security skills: `loupe`, `loupe-review`, `loupe-audit`, `loupe-help`, `loupe-pr`, `review-*`, `db-a-plus`
- `/loupe-review` / `/loupe-audit`: Ponytail quality + Loupe security (`security-only` to skip Ponytail)
- `/loupe-pr`: PR lifecycle (default **review-only**; `drive` to fix/re-review/approve)
- PR status loader: `scripts/pr-status.js` start → stage → complete/fail (posts immediately at review start)
- Final findings review: `scripts/pr-review.js` with branded compact chrome (28px mark)
- Brand identity: Figma mark/lockup, `docs/brand.md`, human-readable PR comments
- Loupe session hooks demoted (advanced only); Ponytail owns always-on
