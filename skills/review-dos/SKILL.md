---
name: review-dos
description: >-
  Denial of service and resource exhaustion: body/file size limits, regex ReDoS,
  expensive queries, GraphQL depth, batch abuse, concurrency. Use for rate
  limits, pagination, uploads, or CPU/memory-heavy endpoints.
---

# Review: DoS & Abuse

Report via `code-review` finding format. Check unauthenticated expensive ops.

## DoS vectors (§38)

Request/file size, decompression bombs, image/PDF processing, regex (ReDoS), heavy DB queries, recursion, GraphQL depth/complexity, unbounded pagination/batch, concurrency, memory/CPU spikes, expensive external calls.

## Resource exhaustion (§54)

Quota bypass, connection pool drain, queue flooding, storage fill, email/SMS spam via app.

| Check | Fail if |
|---|---|
| Limits | no max body/file; unbounded `limit` param |
| Auth | anonymous can trigger O(n) or O(n²) work |
| Rate limit | auth/reset/search/export unthrottled |
| GraphQL | no depth/cost cap |

## Overlap

Upload bombs → `review-injection`. API rate limits → `review-api-surface`. Business quota → `review-business-logic`.

## Checklist gate

Open [`checklist.md`](checklist.md) if diff adds heavy handlers, regex on user input, or list/batch endpoints.
