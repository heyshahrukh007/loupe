---
name: db-a-plus
description: >-
  Database layer review: schema, indexes, ownership, soft-delete, repo queries,
  pagination, aggregation coalescing, N+1, EXPLAIN. Use for Prisma/SQL/Mongo
  repositories, migrations, list/CRUD queries, or DB security/performance audit.
---

# DB A+

Report DB issues via `code-review` finding format. **Never trust client `userId`/tenantId in queries.**

**Scope:** schema/migrations, repositories, DB services, list-query contracts, raw/ORM queries.

## 8 dimensions

| # | Dim | A+ bar |
|---|---|---|
| 1 | Schema | owner FK; soft-delete if required; `onDelete` Restrict vs Cascade correct; schema docs updated |
| 2 | Indexes | every list/filter/sort/join/`$lookup` local indexed; compound field order = query order |
| 3 | FK | ORM relation or documented logical FK with enforced integrity |
| 4 | Ownership | `getOwnedRow` / equivalent before mutate; repo `where` includes owner/tenant |
| 5 | Secrets | no password/hash/token in list/admin `select`/projection |
| 6 | Embed/denorm | embed 1:1 bounded; reference unbounded; denorm → sync + test; no hot-path `$lookup` if denorm cheaper |
| 7 | Correctness | `isDeleted` on count **and** list; multi-doc/row → transaction |
| 8 | Performance | DB `skip`/`take` or keyset cursor; no N+1; batch `groupBy`/join; `$match`/`WHERE` early; coalesce multi-agg reads |

**Fail:** load-all → enrich → in-memory paginate. **Fail:** COLLSCAN/table scan on hot path — verify `EXPLAIN`/`executionStats` before claiming A+ on dim 2/8.

## When to coalesce reads

One cold handler → **one DB round trip** when several independent aggs feed one response.

| Do | Don't |
|---|---|
| Cold GET dashboard/summary with multiple independent aggs | Coalesce correctness **writes** — use transactions |
| Handler would otherwise issue 3+ read queries for one JSON | 1–2 simple find/count — keep separate |
| Shared query builders; one pipeline (`$facet`, CTE, JSON agg) | Paste duplicate pipelines per endpoint |

`transaction([count, findMany])` = **2** round trips — OK for paginated lists, **not** multi-agg coalesce substitute.

## Rules (dense)

**Repo:** always explicit `select`/projection; paginated = DB limit/offset or keyset cursor (avoid large `skip`); count `where` === list `where`; `findById(id)` without owner in repo OK **only** if service enforces ownership. No unfiltered `findMany` on large collections. Cap `$in`/`IN` size.

**Raw/ORM escape hatches** (`$queryRaw`, `queryRaw`, `execute`, string SQL): parameterized values; allowlist dynamic identifiers (`ORDER BY`, column names). See `review-injection`.

**Aggregation:** `$match`/`WHERE` (+ useful `$project`) **before** `$lookup`/`JOIN`/`$group`/`$facet`. Prefer range/keyset over huge `$skip`. Reuse stage builders.

**Search:** no leading-wildcard regex (`%foo` / `/keyword/`) on large collections; use prefix, trigram, or full-text index.

**Writes:** multi-row → transaction; bulk `createMany`/`bulkWrite`/`COPY`; driver timeouts so slow query can't pin event loop.

**Connection:** one shared pool/client per process; same region as DB.

**Tests:** mock driver; assert `where`/`orderBy`/`skip`/`take`/`select`; ownership + soft-delete; coalesced path → assert **one** raw/agg call + branch keys.

## Block merge

| Bad | Fix |
|---|---|
| N+1 list enrich | `groupBy` / join / `$facet` |
| count ≠ list `where` | align incl. `isDeleted` |
| case-sensitive search | insensitive / indexed collation |
| paginated API + full `findMany` | DB pagination or documented debt |
| hot path repeated `$lookup` | denorm or single coalesced pipeline |
| leading-wildcard search on big table | prefix / FTS |
| ORDER BY/LIMIT from user string | allowlist columns + bound limit |

## Checklist gate

Open [`checklist.md`](checklist.md) for schema/repo/migration PRs. Deep query patterns: [`reference.md`](reference.md).
