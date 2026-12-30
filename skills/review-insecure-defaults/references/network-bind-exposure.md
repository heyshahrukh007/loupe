# `network-bind-exposure` — listeners on every interface

CWE-1327. Binding `0.0.0.0` / `::` is correct for a public web port
behind a platform router and exposure for anything else: admin
panels, metrics/debug ports, internal APIs, MCP servers, databases.
The default matters because the same binary later runs on a LAN, a
shared VM, or a container network where "internal" stops being true.

## Report when

- The listener serves admin, internal, debug, metrics, or MCP/tool
  traffic and binds every interface without its own authentication.
- Host config defaults to all-interfaces and only a deployment
  variable narrows it (severity input, never a refutation).
- A second listener (health/debug) binds wider than the main app.

## Skip when

- It is the public HTTP port, the platform/container network is the
  boundary, and the app authenticates what it serves — the normal
  container deployment shape.
- A firewall/security-group rule provably restricts reachability and
  is managed with the code; cite it, do not assume it.
- The bind is loopback by default and widening needs explicit config.

## Vulnerable

```ts
adminServer.listen(9090, '0.0.0.0'); // no auth on admin routes
```

## Secure

```ts
adminServer.listen(9090, '127.0.0.1'); // reached via SSH tunnel only
```

Verifier sink to cite: what the listener serves and the auth (or
absence) on its routes/tools, plus the network it plausibly runs on.
