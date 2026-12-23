# Dimensional check: money and time units

Unit bugs pass every type check: a paise value read as rupees is
100× too large, a basis-point fee read as a percent is 100× too
small, milliseconds stored as seconds stretches a session 1000×.
This reference is the propagation check for values whose *unit* is
part of their meaning. It is deliberately not a scripted scanner —
unit semantics live in names, schemas, and provider docs, not in
regex-decidable shapes; the fixture pair below is the eval control.

## Unit vocabulary (annotate, never rename silently)

| Dimension | Units that collide | Conversion |
|---|---|---|
| INR money | paise (minor) ↔ rupees (major) | 100 paise = 1 rupee |
| Fund holding | NAV (price per unit) × units held = current value | value = NAV × units; invested ≠ current |
| Rate | percent (5 = 5%) ↔ fraction (0.05) ↔ basis points (500 bps) | 1% = 100 bps = 0.01 |
| Time | ms ↔ s ↔ minutes; epoch ms ↔ epoch s | 1000 ms = 1 s |
| Quantity | lots ↔ shares/units; grams ↔ kg (metals) | per-instrument lot size |

Annotate units in findings and audit-context notes
(`amount: paise, from provider webhook`), not by editing source
during a review. A variable named just `amount` crossing a boundary
is itself a lead: find where its unit is fixed.

## Propagation check

For each money/rate/time value that reaches a ledger, charge,
payout, or expiry decision, trace:

1. **Source unit** — provider payload field, DB column, form input,
   NAV feed: which unit, per whose documentation or schema comment?
2. **Every conversion** — each `* 100`, `/ 100`, `* 1000`, rounding,
   `Math.round`/`floor`: does it convert once, in the right
   direction, at the boundary rather than mid-computation?
3. **Sink unit** — what the ledger/charge/expiry expects, and
   whether display formatting converts again (double conversion is
   the classic: stored paise, formatted as paise, labelled rupees).
4. **Round-trip** — parse → store → display → re-parse returns the
   same value; allotment updates that add quantity/NAV must not
   move the invested total.

## Report when

- A conversion is missing, doubled, or inverted on a path that
  reaches a balance, charge, refund, or expiry — state the factor
  (100×, 1000×) and one concrete amount that goes wrong.
- Percent/bps/fraction are mixed in fee, interest, return, or
  allocation math, or NAV × units uses invested amount as units.
- Rounding happens per-unit instead of per-total (or the reverse)
  in a way that systematically leaks or creates money.

## Skip when

- The value is display-only and the label matches the stored unit.
- A typed money/unit wrapper makes the conversion unrepresentable
  to skip — cite the type and the boundary constructors.
- Both sides of the boundary document the same unit and a test pins
  a known amount end to end.

## Planted-bug fixture (must flag)

```ts
// Provider sends amount in paise; ledger stores rupees.
function recordPayment(webhook) {
  ledger.credit(webhook.amount); // 100x too large: 50000 paise -> Rs 50,000
}
```

Expected: one finding, factor 100×, sink `ledger.credit`.

## Clean control (must not flag)

```ts
// Provider sends amount in paise; ledger stores rupees.
function recordPayment(webhook) {
  ledger.credit(webhook.amount / 100);
}
```

Expected: no dimensional finding. If a future scripted version of
this check flags the control or misses the fixture, it is not ready
to gate anything.
