---
name: review-business-logic
description: >-
  Business-logic review: payments, refunds, workflow state, races/TOCTOU,
  idempotency, abuse cases, quotas. Use for financial flows, approvals,
  coupons, balances, or multi-step state machines.
---

# Review: Business Logic

Report via `code-review` finding format. Technical controls can pass while workflow is broken.

## Workflow states

Model: State A → allowed → B → allowed → C. Attackers may: skip, repeat, revert, invoke transition directly, race concurrent transitions, tamper hidden state/IDs/timestamps.

## Financial (if applicable)

Never trust client: `amount`, `currency`, `paymentStatus`, `transactionStatus`, `userId`, `tenantId`.

| Check | Fail if |
|---|---|
| Amount | negative, overflow, rounding exploit, currency mismatch |
| State | paid/refunded without provider verify; webhook replay changes state |
| Idempotency | duplicate charge/refund on retry; no idempotency key |
| Ownership | user A triggers refund on user B's transaction |

## Race / TOCTOU

Pattern `check()` then `operate()` without atomicity: balance, inventory, coupon, withdrawal, approval, password reset, permission grant.

| Fix signals | Missing if |
|---|---|
| Transaction, lock, unique constraint, CAS, idempotency key | two parallel requests both pass check |

## Abuse cases

Price/qty/discount manipulation, quota bypass, invitation/recovery abuse, subscription tier skip, credit manipulation, time-window abuse, duplicate operation replay.

## Negative paths

Test: wrong state transition, expired token, already-used coupon, insufficient balance, revoked approval — must fail safely, not partial update.

## Checklist gate

Open [`checklist.md`](checklist.md) only if diff touches payment, refund, approval, balance, coupon, or state machine — and short checks aren't enough.

## References

Money/rate/time values (paise↔rupees, NAV×units, %/bps, ms/s): load [`references/dimensional-money-units.md`](references/dimensional-money-units.md) and run its propagation check; the planted-bug fixture must flag, the clean control must not.
