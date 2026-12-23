# Property-based testing: shape reference

Example-based tests check the cases someone thought of. Property-based
testing (PBT) checks an invariant over generated inputs and shrinks a
failure to a minimal counterexample. Loupe recommends candidates and
judges counterexamples; it never bundles or installs a PBT library —
the target repo opts in with its own dependency (for TypeScript,
fast-check is the usual candidate; name it as a recommendation, not a
requirement). Ideas in Loupe's own words; see NOTICE.

## When a property is worth proposing

Propose PBT only where an invariant is stateable without reimplementing
the code under test. Good shapes, in rough order of payoff:

| Shape | Invariant | Typical Loupe target |
|---|---|---|
| Round-trip | `parse(format(x)) == x`, `decode(encode(x)) == x` | amount parse/format (paise↔rupees display), date/period keys, slug/id codecs, save/load serialization |
| Invariant preservation | totals, balances, counts survive any sequence of operations | ledger: sum of entries = balance; quantity × NAV reconciles; no negative stock |
| Idempotence | applying twice = applying once | import/upsert, webhook replay handling, migration backfill |
| Commutativity / ordering | order of independent ops does not change the result | merging entries, applying filters, sync reconciliation |
| Oracle / differential | new implementation agrees with a simple reference on generated inputs | rewritten parser, optimized aggregation vs naive loop |
| State machine | no generated sequence of transitions reaches a forbidden state | order/payment lifecycle, approval flow, session revocation |
| Boundary totality | every generated input is either accepted-and-valid or rejected, never crashes/half-applies | validators, amount/quantity parsers, file import |

Weak candidates — say so instead of proposing theatre: UI layout,
one-off glue with no invariant, code whose "property" restates the
implementation, and anything needing a live third-party service.

## Writing the candidate down

A PBT recommendation in a review names four things, or it is a
suggestion to "add more tests" and should be dropped:

1. **Property** — the invariant in one sentence, with units
   (paise, not "amounts").
2. **Generator shape** — the input domain that matters, including the
   ugly edges: zero, negative, fractional paise, huge values, empty
   collections, duplicate ids, out-of-order timestamps, unicode.
   A generator that only produces happy inputs proves nothing.
3. **Where it lives** — the target repo's test tree, with the library
   the target chooses. Loupe does not add the dependency.
4. **Seed/replay discipline** — failures record the seed and the
   shrunk counterexample as a committed regression case, so CI
   replays the exact failure deterministically.

## Counterexample triage

A shrunk counterexample is a lead with unusually good evidence, not
automatically a product bug. Triage in order, stopping at the first
match:

1. **Generator bug** — the input is outside the real domain (negative
   quantity where the API rejects it upstream). Fix the generator's
   constraints; record why the domain excludes it. If nothing upstream
   actually rejects it, it is not a generator bug — keep going.
2. **Property bug** — the invariant as stated is wrong (rounding makes
   `parse(format(x))` lossy by design). Restate the property with the
   real tolerance/rounding rule; the restated version is documentation
   of intended behaviour.
3. **Oracle bug** — the reference implementation disagrees because the
   reference is wrong. Fix the oracle; note which side was trusted and
   why.
4. **Real defect** — reachable input, correct property, wrong result.
   This is a finding with a ready-made regression test: report it
   through the normal evidence bar (source → sink, severity,
   confidence), pin the shrunk case as an example test, and sweep for
   variants of the same root cause.
5. **Flaky/environment** — time, ordering, or shared state leaked in.
   Fix isolation before trusting any result from that property; a
   property that flakes teaches the team to ignore it.

Never delete or weaken a property to make CI green without recording
which triage bucket justified it. Weakening the generator to avoid a
real defect is suppressing a finding.

## How this connects to the eval harness

The same discipline applies to Loupe itself: a known-defect fixture
plus a clean control, trigger-rate vs effectiveness as separate
claims, and with/without-skill ablation Δ before claiming a skill
change helped (`docs/eval-harness.md`, `scripts/eval-check.js`).
A checker that inspects zero items fails loudly — in PBT terms, a
property whose generator produces no valid inputs is a failed test,
not a passing one; assert the generator actually reaches the domain
(e.g. count of accepted vs rejected inputs) when that risk is real.
