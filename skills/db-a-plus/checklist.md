# DB A+ checklist

## Schema & indexes
- [ ] New tables/collections documented
- [ ] Owner/tenant column on user-scoped resources
- [ ] Soft-delete on get/list/count consistently
- [ ] `onDelete` Restrict vs Cascade correct per relationship
- [ ] Composite `unique(owner, naturalKey)` where needed
- [ ] Indexes on filter, sort, join local fields
- [ ] Compound index order matches query filter→sort
- [ ] EXPLAIN: no COLLSCAN/seq scan on hot paths

## Repo query shape
- [ ] Explicit `select`/projection; no full document default
- [ ] No password/hash/token in list/admin projections
- [ ] List uses DB pagination; `SERVER_MAX` limit enforced
- [ ] Count `where` identical to list `where` (incl. soft-delete)
- [ ] No unfiltered `findMany` on large collections
- [ ] `findById` without owner in repo only if service calls `getOwnedRow`
- [ ] Client `userId`/tenantId never sole authority in `where`
- [ ] Large `IN` lists batched or capped
- [ ] Keyset/cursor pagination for deep pages (not huge `skip`)

## Performance & coalescing
- [ ] Cold handler query count graded (see reference A–F)
- [ ] No N+1: batch join / `groupBy` / `IN (:ids)`
- [ ] Multi-agg dashboard coalesced (`$facet`/CTE) not 3+ sequential aggs
- [ ] `$match`/`WHERE` before `$lookup`/JOIN/`$group`
- [ ] Shared pipeline builders; no copy-paste aggregates
- [ ] Repeated `$lookup` on hot path → denorm or coalesce considered
- [ ] Search: no leading-wildcard regex on large collections
- [ ] Case-insensitive search uses index/collation strategy

## Raw / escape hatches
- [ ] `$queryRaw` / raw SQL: parameterized values only
- [ ] Dynamic sort columns from allowlist
- [ ] Dynamic limit bounded integer
- [ ] Raw path includes same ownership filter as ORM path

## Writes & integrity
- [ ] Multi-row/multi-doc updates in transaction
- [ ] Denorm fields synced on write + test
- [ ] Embed vs reference vs denorm decision noted in PR
- [ ] Bulk inserts use batch API where available
- [ ] Query/driver timeouts configured

## Connection & contract
- [ ] Single shared pool/client per process
- [ ] List query schema validates sort/filter/limit
- [ ] PATCH uses field allowlist (`requireAtLeastOneField`)

## Tests
- [ ] Repo test asserts `where`/`orderBy`/`skip`/`take`/`select`
- [ ] Ownership denied for wrong user
- [ ] Soft-delete excluded from list/count
- [ ] Coalesced loader: one aggregate/raw call; branch keys asserted
- [ ] No raw SQL injection path (see `review-injection`)
