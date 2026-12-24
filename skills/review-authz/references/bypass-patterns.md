# Authz bypass patterns: parent resources and session revocation

Textbook checks ("does this route check ownership?") pass while the
bypass lives one level up or one moment later. Two patterns account
for most of it.

## Parent-resource IDOR

The child is checked, the parent is not — or the reverse. A request
names both (`/accounts/:accountId/entries/:entryId`,
`{ portfolioId, holdingId }`, an MCP tool taking `recordId` plus a
scope): the handler verifies the caller owns the entry but loads it
by entry id alone, so an entry from another tenant's account is
readable by pairing it with the caller's own account id. Variants:

- Ownership checked on the parent, child fetched by bare id
  (child belongs to a different parent/tenant).
- Tenant taken from a header/body field while the resource's tenant
  is never compared to it.
- List endpoints scoped correctly, detail/update/delete by id not.
- Job/webhook/export paths re-loading by id without the scope the
  HTTP path enforced.

Report when: any load-by-id on a tenant/owner-scoped resource does
not also constrain by the caller's tenant/owner (or verify the
loaded row's owner), on any variant path. Skip when: ids are
unguessable *and* the row's owner is still compared — unguessable
alone is not authorization; or the resource is genuinely public.

Fix shape: scope the query itself (`findOne({ _id, ownerId })`), so
a foreign id is indistinguishable from a missing one.

## Session revocation gaps

Logout, password change, role removal, and account disable must
invalidate what was already issued. Hunt the gap between the event
and the credential's remaining life:

- Stateless JWTs with long expiry and no revocation/version check:
  password change does not kill stolen tokens.
- Refresh tokens not rotated/revoked on logout or password change;
  old refresh token still mints access tokens.
- Session cache (Redis/memory) not evicted on role/tenant change,
  so demoted users keep cached privileges until TTL.
- API keys / MCP tokens surviving password reset or member removal;
  scope reductions not reflected in already-issued tokens.
- "Logout" that only clears the client cookie while the server
  session/token stays valid if replayed.

Report when: a revocation event exists in the product but an issued
credential demonstrably outlives it on a sensitive path — state the
remaining lifetime. Skip when: token lifetime is short *and* refresh
is revoked on the event, or a per-request version/status check
exists — cite it on every variant path (HTTP, MCP, jobs), not one.
