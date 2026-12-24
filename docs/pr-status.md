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
after a `;` pair separator (`?a=1;token=...`). Benign parameters
such as `?page=2` are fine. On the direct-build path the same
names are redacted instead of echoed.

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
