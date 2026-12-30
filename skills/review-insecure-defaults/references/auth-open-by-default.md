# `auth-open-by-default` — auth switches and default roles

CWE-1188. Authentication or authorization defaults to open: a switch
that ships off, anonymous access allowed until configured otherwise,
or a fallback role that is privileged. The failure mode is a new
route/tool inheriting the open default nobody remembers setting.

## Report when

- A config default disables auth/verification and production can run
  without explicitly turning it on (no boot-time refusal).
- Unknown/new principals receive a privileged default role, or a
  missing role claim is treated as admin/owner.
- An MCP/API surface defaults to anonymous or to the broadest scope
  when no token/scope is presented.

## Skip when

- The switch defaults on and only a deliberate, audited deployment
  action turns it off; cite the schema/default resolution order.
- The open path serves genuinely public data and the entry-point
  inventory classifies it unauthenticated on purpose.
- The default role is the least-privilege role and elevation needs an
  explicit, checked grant.

## Vulnerable

```ts
export const authConfig = {
  requireAuth: false,
  defaultRole: 'admin',
};
```

## Secure

```ts
export const authConfig = {
  requireAuth: true,
  defaultRole: 'member',
};
```

Verifier sink to cite: the middleware/guard that reads the switch,
and one route or tool that becomes reachable when it is off.
