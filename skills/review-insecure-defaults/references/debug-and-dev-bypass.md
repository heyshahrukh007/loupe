# `debug-and-dev-bypass` — debug flags and development branches

CWE-489. Development conveniences that ship: debug output, mock auth,
seed/admin backdoors, and branches gated on
`NODE_ENV !== 'production'` — which is true in production whenever
`NODE_ENV` is unset, misspelled, or set by a different layer than the
one that reads it.

## Report when

- Debug mode returns stack traces, queries, config, or internal
  errors to callers in a production-reachable build.
- A bypass/mock-auth/test-mode switch defaults on, or is enabled by
  the not-production branch, and reaches an auth decision.
- Dev-only routes (seed, reset, impersonate, fixture login) are
  registered unless an env var says otherwise.

## Skip when

- The flag defaults off, needs an explicit opt-in, and only adds
  local logging with no caller-visible output or auth effect.
- The dev branch is stripped at build time (dead-code elimination
  with a build-time constant) — cite the bundler config, not hope.
- `NODE_ENV` is validated at boot against an allowlist and unknown
  values refuse to start, so the not-production branch is provably
  development-only.

## Vulnerable

```ts
export const debug = true;
if (process.env.NODE_ENV !== 'production') {
  app.use(mockAuth()); // every request becomes the seed admin
}
```

## Secure

```ts
export const debug = process.env.DEBUG_LOG === '1';
if (process.env.NODE_ENV === 'development') {
  app.use(mockAuth());
}
```

Verifier sink to cite: what the branch registers or returns, and the
boot/build evidence for which environments can take it.
