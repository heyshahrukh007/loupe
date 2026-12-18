# Release checklist

1. Run npm test and npm run sync:check; confirm both pass.
2. Run the live-host System Design checks in docs/system-design/host-validation.md in Cursor. Save and validate each evidence manifest against its fixture; record host and date. Do not treat fixture CI as a live-agent test.
3. Smoke-test Cursor hooks install and uninstall with a temporary user/project configuration; verify unrelated hooks survive and the prior Ponytail default mode is restored.
4. Bump version in package.json, plugin.json, and host manifests.
5. Update CHANGELOG.md.
6. Tag vX.Y.Z after push to GitHub.
7. Smoke-test Cursor hooks install and /loupe in a fresh chat; test skills installation for other supported hosts separately.
