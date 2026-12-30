# Fitness functions

Loupe's own registry: the invariants below are checked against this
repo, not just stated. Validate (executes the checks; trusted-repo
mode) with
`node scripts/design-notes.js validate --root . --require fitness --run-fitness --i-trust-this-repo`.

## FF-1 Zero runtime dependencies
- Protects: invariant: scripts use Node builtins only, no new dependencies
- Check: command: node scripts/check-deps.js --root .
- Mode: blocking

## FF-2 Module boundaries hold
- Protects: invariant: scripts never depend on tests, hooks stay self-contained, no import cycles
- Check: command: node scripts/boundaries.js --root .
- Mode: blocking

## FF-3 Fitness registry stays valid
- Protects: invariant: committed fitness registry keeps its evidence shape and every entry names a real check
- Check: command: node scripts/design-notes.js validate --root . --require fitness
- Mode: blocking

## FF-4 Ruleset copies stay in sync
- Protects: invariant: content/ruleset.md is the single source for AGENTS.md and IDE copies
- Check: command: node scripts/sync-adapters.js --check
- Mode: tracked
