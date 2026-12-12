# Release checklist

1. `npm test` and `npm run sync:check` pass
2. Bump `version` in `package.json`, `plugin.json`, and host manifests
3. Update `CHANGELOG.md`
4. Tag `vX.Y.Z` after push to GitHub
5. Smoke: Cursor hooks install + `/loupe` in a fresh chat; `npx skills add heyshahrukh007/loupe -l`
