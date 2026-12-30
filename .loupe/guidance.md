# Loupe guidance for the Loupe repo

- Zero runtime dependencies is a hard rule: scripts use Node builtins
  only, and every checker supports `--self-test` with exit codes
  0 clean / 1 findings / 10 incomplete / 64 invalid.
- Findings schema changes land in `scripts/findings.js` first, then
  baseline and SARIF propagation, with crafted-input regression tests.
- `content/ruleset.md` is the source; run `npm run sync` after editing
  it so AGENTS.md and the IDE rule copies stay identical.
- Test fixtures never contain key-shaped literals; assemble fake keys
  at runtime so secret scanners (including Loupe's own pre-check)
  stay silent.
