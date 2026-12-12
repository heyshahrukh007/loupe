# DB A+ — query review reference (generic)

Load for formal DB/query PR review. Use project golden repos if present.

## Cold-handler query budget

Count DB round trips per **cold** request (no cache hit):

| Grade | Round trips (typical) | Action |
|---|---|---|
| A | 1 | ship |
| B | 2 | acceptable (e.g. count+list) |
| C | 3–4 | consider coalesce |
| D/F | 5+ or scan-heavy | charter optimize; coalesce or denorm |

Document debt if not fixing in PR. Profile before materializing denorm.

## Coalescing patterns

**Mongo — `$facet` (one `$runCommandRaw` / aggregate):**
```
$match { userId, dateRange }   // always first
$facet {
  summary: [ $group ... ],
  byCategory: [ $group ... ],
  byMonth: [ $group ... ]
}
```

**SQL — CTE or JSON aggregation:**
```sql
WITH base AS (SELECT ... WHERE owner_id = $1 AND ...)
SELECT
  (SELECT json_agg(...) FROM base ...) AS summary,
  (SELECT json_agg(...) FROM base GROUP BY category_id) AS by_category;
```

**ORM — batch then assemble only when 1–2 queries:**
```
// OK: transaction([count, findMany]) — 2 trips
// Bad: findMany + loop + findMany per row — N+1
```

## Pipeline order (Mongo / SQL / ORM)

```
FILTER (owner, soft-delete, date)  →  PROJECT slim fields  →  JOIN/LOOKUP  →  GROUP  →  SORT  →  LIMIT
```

Never join/group before owner filter on tenant-scoped data.

## Ownership patterns

```
// Service (required)
row = getOwnedRow(repo, id, session.userId)

// Repo list
where: { userId, isDeleted: false, ...filters }

// Repo findById — only if service wraps:
findFirst({ where: { id } })  // service must call getOwnedRow after
```

## Paginated list (invariants)

- `limit = min(clientLimit, SERVER_MAX)` — default and max enforced server-side
- `count(where)` and `findMany(where, order, skip/take)` — **same** `where`
- Keyset: `where: { id: { gt: cursor }, ...order tie-break }` — prefer over `skip: 100000`

## N+1 fixes

| Pattern | Fix |
|---|---|
| list + per-row lookup | `groupBy` / `join` / `IN (:ids)` batch |
| list + per-row aggregate | subquery join or pre-agg `$lookup` with pipeline |
| nested graph without dataloader | explicit batch loader |

## Embed / denorm decision

| Shape | Choice |
|---|---|
| 1:1, bounded, read together | embed |
| 1:N unbounded | reference by ID |
| hot read, rare write, stable label | denorm + sync on write |
| derived, cheap to compute | compute at read; materialize only if profiled |

Denorm: write source → sync in same transaction → test invariant.

## Index design

Compound index field order = equality filters → sort → range.

```
// Query: where userId, isDeleted, orderBy createdAt desc
// Index: { userId: 1, isDeleted: 1, createdAt: -1 }
```

After index PR on hot path, run `EXPLAIN` / `executionStats`:
- no unexpected `COLLSCAN` / `Seq Scan`
- `totalDocsExamined` / `rows examined` ≈ rows returned (not full table)
- watch `executionTimeMillis`

## Search anti-patterns

| Bad | Why |
|---|---|
| `{ name: /.*keyword.*/ }` Mongo regex | COLLSCAN |
| `LIKE '%keyword%'` no FTS | full scan |
| case-sensitive `=` on user-facing text | missed rows + UX |

Prefer: prefix + index, `ILIKE 'kw%'` with index, dedicated search index (FTS/ES).

## Raw query review checklist

- [ ] user input only as bound parameters
- [ ] dynamic `ORDER BY` column from allowlist
- [ ] dynamic `LIMIT` capped integer
- [ ] no string concat for identifiers from request
- [ ] raw path has same ownership `where` as ORM path

## Caching (optional)

Hot, rarely-changing reads: read-through cache with project key convention. Don't invent ad-hoc cache keys; invalidate on write. Cache is not a substitute for index.

## Security cross-refs

Injection in raw queries → `review-injection`. Missing ownership → `review-authz`. Credentials in connection string → `review-supply-config`.
