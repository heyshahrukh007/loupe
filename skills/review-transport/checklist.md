# Transport checklist

- [ ] CL.TE / TE.CL smuggling paths assessed for HTTP/1.1 chain
- [ ] HTTP/2 downgrade or H2-specific desync considered
- [ ] Proxy and app disagree on header parsing
- [ ] Duplicate Content-Length or Transfer-Encoding handled
- [ ] Connection reuse safe after ambiguous request
- [ ] Host header not sole source for reset/verify email URLs
- [ ] X-Forwarded-Host validated against trusted proxy list
- [ ] X-Forwarded-Proto trusted only from edge; no HTTPS downgrade
- [ ] X-Forwarded-For not used for authz decisions alone
- [ ] Tenant/subdomain from Host validated against membership
- [ ] Cache-Control on sensitive authenticated responses
- [ ] Vary header correct when content varies by Cookie/Auth
- [ ] Cache poisoning via unkeyed headers checked
- [ ] Cache deception: /path vs /path/ normalization
- [ ] CDN cache rules don't cache Set-Cookie responses
- [ ] Password reset links use configured canonical host
- [ ] Web cache key includes auth state when needed
