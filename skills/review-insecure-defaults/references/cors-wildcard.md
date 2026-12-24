# `cors-wildcard` — wildcard or reflect-any CORS

CWE-942. Cross-origin policy defaults to "any site may read this".
The dangerous forms are reflect-any origin (`origin: true`, echoing
the request's `Origin`) and wildcard-plus-credentials; a plain
wildcard on public data is a judgement call, not an automatic finding.

## Report when

- Origin reflects any caller, or wildcard combines with
  `credentials: true` / cookie or Authorization-bearing requests.
- Responses carry authenticated or tenant-scoped data, or the route
  changes state and relies on CORS as a CSRF-adjacent barrier.
- The wildcard is a library default nobody chose (bare `cors()`)
  on an API that later grew authenticated routes.

## Skip when

- The response is public, read-only, identical for every caller, and
  sent without credentials — a public dataset or asset endpoint.
- An allowlist function checks the origin against exact origins
  (scheme + host + port) and rejects everything else; cite it.
- The wildcard exists only in a dev server config that cannot ship.

## Vulnerable

```ts
app.use(cors({ origin: '*', credentials: true }));
```

## Secure

```ts
app.use(cors({
  origin: (origin, done) =>
    done(null, allowedOrigins.has(origin ?? '')),
  credentials: true,
}));
```

Verifier sink to cite: the credentialed route whose response the
header exposes, and whether cookies/Authorization ride along.
