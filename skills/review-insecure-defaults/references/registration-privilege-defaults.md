# `registration-privilege-defaults` — signup privilege defaults

CWE-269. What a self-registered account is born with: role,
verification state, approval state. Defaults here are privilege
decisions made at the least-scrutinised moment — account creation —
and every later check trusts them.

## Report when

- Registration (or first-login provisioning, invite acceptance,
  OAuth auto-provisioning) writes a privileged role, or copies the
  role from client input — pair with mass assignment in
  `review-api-surface`.
- `emailVerified` (or equivalent) is born true while password reset,
  billing, or account-recovery flows treat it as proof of mailbox.
- Approval-gated signup auto-approves, or the first registered user
  silently becomes admin in a multi-tenant deployment.

## Skip when

- The privileged assignment is a one-time seed/bootstrap guarded by
  an empty-database check and an operator secret, and registration
  afterwards cannot reach it — cite both guards.
- Verification state is born false and only the verification flow
  flips it; approval is a separate, checked transition.
- The deployment is single-operator by design and registration is
  closed (no public signup route in the entry-point inventory).

## Vulnerable

```ts
await users.create({
  email,
  role: 'admin',
  emailVerified: true,
  autoApprove: true,
});
```

## Secure

```ts
await users.create({
  email,
  role: 'member',
  emailVerified: false,
  autoApprove: false,
});
```

Verifier sink to cite: the document/row written at registration and
one later authorization check that trusts the defaulted field.
