# Lifecycle/parity pass and spec-to-code verdicts

Two passes that catch what per-route review misses: the sibling
operation nobody guarded, and the requirement nobody actually built.
Run them from the entry-point inventory
(`scripts/entry-points.js`), not from memory of the route list.

## Lifecycle/parity pass

For every resource or capability in the inventory, line up its
lifecycle operations and compare the guards:

- create / read / update / delete (and restore, export, bulk,
  admin variants, MCP-tool equivalents of the same operation);
- authn, ownership/tenant check, role/scope check, validation,
  rate limit, audit log — per operation, not per resource.

The classic findings are asymmetries: create checks ownership,
update forgets; delete is admin-only over HTTP but open as an MCP
tool; read filters by tenant, export does not; the new route got
the middleware, the legacy alias did not. Each asymmetry is a
candidate; trace it to a sink before it is a finding — an operation
may legitimately differ (public read, owner write), and the matrix
must record **why** it differs, with the control at file:line.

### Parity matrix format

One row per operation, one column per guard. `—` means the guard
does not apply, with the reason in the notes; blank means not
checked, and a matrix with blanks is partial coverage, stated as
such.

```text
Resource: invoice        Entry points: inventory 2026-12-24
Operation        Entry point          Authn  Owner  Scope  Valid  Audit  Notes
create           POST /invoices       yes    yes    write  yes    yes
update           PATCH /invoices/:id  yes    NO     write  yes    yes    <- candidate
delete           DELETE /invoices/:id yes    yes    admin  —      yes
delete (tool)    mcp:delete_invoice   yes    NO     read   —      NO     <- candidate
export           GET /invoices/export yes    yes    read   —      NO     rate limit absent
```

Rules:

- Build rows from the inventory (routes **and** tools **and** jobs);
  an operation reachable two ways is two rows.
- A guard counts only when traced on that operation's path — shared
  middleware counts when the operation actually passes through it.
- Candidates get the normal evidence bar and second check; parity
  is a hunting lens, not a verdict.
- Re-run the matrix when a diff adds an operation: the new row is
  compared against its siblings before merge, not after incident.

## Spec-to-code verdicts

When a spec, PRD, SECURITY_MODEL, or documented contract states
behaviour, judge each requirement against the code with one verdict:

| Verdict | Meaning |
|---|---|
| `implemented` | Code does what the requirement says, guard included |
| `partial` | Some of it exists; the missing part is usually the guard, the error path, or one lifecycle operation — treat as the most serious class until traced |
| `contradicted` | Code does the opposite of the requirement |
| `absent` | No implementation found after a real search (name the search) |
| `stronger-than-spec` | Code does more than specified — undocumented behaviour; a finding only with a risk trace, otherwise a spec update |
| `undecidable` | Evidence available cannot decide; name what would (runtime access, a missing document, an owner answer) |

Method:

1. **Split compound requirements.** "Only owners can edit or delete
   invoices, and deletions are audited" is three requirements with
   potentially three verdicts. One verdict per atomic claim, or the
   partial hides inside the implemented.
2. **Trace, don't keyword-match.** A function named
   `checkOwnership` that is never called on the update path is
   `partial`, not `implemented`.
3. **Reverse sweep.** After spec → code, sweep code → spec:
   entry points, flags, and behaviours with no requirement behind
   them. Undocumented behaviour is `stronger-than-spec` or a gap in
   the spec; either way it is named, never silently blessed.
4. **Two refuters.** A second checker attacks the verdict from the
   code side (find the path that breaks it) and from the spec side
   (find the sentence that changes its meaning). A verdict that
   survives both is reported; one that falls is revised, not
   defended.
5. **Record it.** Findings carry `specVerdict: {verdict,
   requirement, source}` in findings.json (validator-enforced;
   `undecidable` cannot carry a confirmed verdict). `implemented`
   verdicts normally close the requirement with no finding;
   `partial`/`contradicted`/`absent` are findings with the usual
   severity/evidence bar; the spec is a claim about intent, the
   trace is the evidence about code.

Context-file trust applies here too: README/SECURITY claims are
requirements to verify, not evidence of implementation. A claim
repeated in three documents is still one unverified claim.
