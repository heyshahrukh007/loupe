# `env-fallback-secrets` — secret env vars with fallbacks

CWE-798. A secret read from the environment with a literal (or weak,
guessable, shared) fallback: when the variable is missing — new
environment, renamed secret, preview deploy, self-hosted install —
the app silently runs on a value printed in the source.

## Report when

- The fallback value reaches a security decision: JWT/session signing,
  webhook HMAC, encryption key, database/API credential, MCP token.
- The fallback is a real-looking secret, a dictionary word, or shared
  across installs (`dev-secret`, the project name, a committed value).
- Missing-variable behaviour is "keep running" rather than fail-fast,
  even if today's deployment sets the variable (severity input only).

## Skip when

- The variable is not a secret (public URL, feature name, log level)
  and the fallback grants nothing.
- An env schema rejects startup when the variable is unset or short,
  so the fallback branch is unreachable — cite the schema.
- The fallback is an obviously inert placeholder that makes the
  security decision fail closed (empty string rejected by the signer,
  a value the verifier explicitly refuses).

## Vulnerable

```ts
const jwtSecret = process.env.JWT_SECRET || 'dev-signing-key';
export const signSession = (claims) => sign(claims, jwtSecret);
```

## Secure

```ts
const jwtSecret = requiredEnv('JWT_SECRET'); // throws at boot when unset
export const signSession = (claims) => sign(claims, jwtSecret);
```

Verifier sink to cite: the signing/verification/connection call that
consumes the value, and the boot path showing nothing rejects the
fallback.
