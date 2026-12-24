# Fitness functions

Loupe's own registry: the invariants below are checked, not just
stated. Validate with
`node scripts/design-notes.js validate --root . --require fitness --run-fitness`.

## FF-1 Zero runtime dependencies
- Protects: invariant: scripts use Node builtins only, no new dependencies
- Check: command: node scripts/supply-chain.js --self-test
- Mode: blocking

## FF-2 Module boundaries hold
- Protects: invariant: scripts never depend on tests, hooks stay self-contained
- Check: command: node scripts/boundaries.js --self-test
- Mode: blocking

## FF-3 Design notes and fitness registry stay valid
- Protects: invariant: committed design notes keep their evidence shape
- Check: command: node scripts/design-notes.js --self-test
- Mode: blocking

## FF-4 Ruleset copies stay in sync
- Protects: invariant: content/ruleset.md is the single source for AGENTS.md and IDE copies
- Check: command: npm run sync:check
- Mode: tracked
