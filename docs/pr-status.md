# PR status loader

`scripts/pr-status.js` posts and updates Loupe's status comment
on a pull request through the `gh` CLI:

```bash
node scripts/pr-status.js start <pr> [--round N]
node scripts/pr-status.js stage <pr> source|evidence|finding [--round N]
node scripts/pr-status.js complete <pr> --findings N [--review-url URL] [--round N]
node scripts/pr-status.js fail <pr> [--message "..."] [--round N]
```

`<pr>` is a plain PR number or a canonical
`https://github.com/<owner>/<repo>/pull/<n>` URL. Invalid usage
exits 64 and writes nothing; a `gh` failure exits 1.

## `--message` forms

`fail` accepts both `--message "..."` and the equals form
`--message=...` (the value may contain spaces when quoted by
the shell: `--message="review timed out"`). An empty equals
form (`--message=`) is invalid usage (64), as is a duplicate
`--message`. The message is sanitized before it lands in the
public comment (mentions, links, and marker forgeries are
neutralized).

## Review URLs must not carry credentials

`--review-url` lands verbatim in a public GitHub comment, so a
credential-bearing URL is invalid usage (64): userinfo, or a
credential-named query/fragment parameter. Names match by
component/suffix, not only exactly — `oauth_token`, `x-api-key`,
`secret_key`, `access_key`, `bearer_token`,
`personal_access_token`, `sessionId`, and any
`*_token`/`*_secret`/`*_key`/`session_*` name refuse, including
after a `;` pair separator. Any name with an
`auth`, `session`, or `token` component refuses too
(`auth_code`, `user_auth`, `session_cookie`), as do cookie
names — `cookie`, `cookies`, `set-cookie` — because a cookie
value in a public comment is a session credential whatever it
is called. The same goes for `pin`/`pin_code`,
`pat`/`access_pat` (personal access token), `magic_link` (a
login link; a bare `link` parameter is fine), `ticket`, and
`assertion` (auth ticket / SAML assertion). Bare `code`,
`sid`, and `sig` also refuse — OAuth code, session id, and
signature spellings are too credential-shaped to publish, so
rename a benign parameter rather than argue with the refusal.
Benign parameters such as `?page=2`, `?monkey=see`,
`?keyboard=us`, and `?secretary=notes` are fine: fused words
are not credential components. A credential nested inside
a benign parameter's value refuses and redacts the same
way — `?redirect=https://x.example/?token=…`,
`?next=/token/…`, `?x=token%3D…`, a matrix
`;token%3D…`, and the encoded pair `?token%3D…` — while
benign nested targets (`?next=/page/1`,
`?redirect=https://x.example/page`, `?x=page%3D1`) and
fused look-alikes (`/keyboard/1`, `/tokenizer/1`) stay
valid. Encoding the credential name itself
(`?x=%74oken=…`), wrapping the pair as JSON
(`?data={"token":"…"}`, raw or percent-encoded), or
writing it as an auth scheme (`?x=Bearer%20…`,
`?x=Bearer+…`) refuses and redacts the same way, while
benign JSON (`?data={"page":"1"}`) stays valid. An
auth-scheme value refuses in every whitespace spelling
(`Bearer%09…`, `Bearer%0A…`), a double-encoded name
(`?x=%2574oken=…`) decodes to the credential it hides,
and a bare secret-shaped value (`AKIA…`, `sk-…`)
refuses under any parameter name; benign session
compounds (`?session-notes=1`) stay valid while
`session`/`session_cookie` still refuse. On the
direct-build path the same names are
redacted instead of echoed, including inside the nested
value, so the built comment body never carries it.

## Duplicate cleanup: check `cleanup.failed`

After a successful PATCH of Loupe's own status comment,
duplicate own loaders are deleted best-effort. Cleanup failure
does **not** throw and does not change the exit code: the CLI
still prints `ok: true` and exits 0, because the status comment
itself is current. Callers must therefore check the result —
`cleanup.failed` in the CLI's JSON output (and the
`cleanup failed` line on stderr), or `result.cleanup.failed`
when calling `upsertStatus` directly. A non-empty
`cleanup.failed` means a duplicate own loader may still be on
the PR and needs a later round or manual deletion; it is never
silently clean. The PATCH/POST itself still throws on failure,
and only own-author signature comments are ever deleted.
