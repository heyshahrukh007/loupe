# `hardcoded-default-secrets` — secret literals in code/config

CWE-798. A credential written directly into source or committed
config. Unlike an env fallback there is no safe branch at all: the
literal is the value, for every install, until someone rotates it —
and rotation does not unpublish it from history.

## Report when

- The literal authenticates anything reachable: admin login, API key,
  database password, signing secret, bearer token in a client bundle.
- It is a default account credential (`admin` / known password) that
  ships enabled, or a seed password nobody is forced to change.
- It was ever committed, even if since removed — rotation is part of
  the fix; report the exposure window, never the value itself.

## Skip when

- The literal is a test fixture credential against a throwaway local
  service, and the test code cannot ship (prove packaging, step 1).
- The value is a public identifier misnamed like a secret (publishable
  key, client id) and grants nothing on its own — say what it grants.
- The string is a label/placeholder the code compares against and
  rejects (a denylist entry, a "change me" boot check that refuses).

## Vulnerable

```ts
export const config = {
  adminPassword: 'change-me-now',
  metricsToken: 'Bearer 9f2ka81mzqx7',
};
```

## Secure

```ts
export const config = {
  adminPassword: requiredEnv('ADMIN_PASSWORD'),
  metricsToken: requiredEnv('METRICS_TOKEN'),
};
```

Verifier sink to cite: the comparison/connection/header that accepts
the literal, plus where the file ships (bundle, image, repo history).
