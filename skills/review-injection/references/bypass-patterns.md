# Injection bypass patterns: archive extraction (ZIP-slip)

Extracting an uploaded archive trusts entry names the attacker
chose. `path.join(dest, entry.name)` does not contain
`../../etc/cron.d/x`, absolute paths, or drive-letter paths — join
happily walks out of `dest`.

## Hunt

- Entry names joined/concatenated into filesystem paths without a
  containment check after normalization (`path.resolve` the target
  and require it to stay under the resolved destination).
- Tar entries that are **symlinks/hardlinks**: a link entry pointing
  outside, followed by a file entry through the link — checking the
  file path textually passes while the write lands outside. Reject
  link entries or resolve and re-check after extraction of links.
- Backslash separators (`..\..\`) extracted on Windows, or entries
  with absolute paths (`/etc/...`, `C:\...`) treated as relative.
- Case/Unicode-insensitive filesystems colliding with protected
  names; entries overwriting app code, config, or `.env` in place.
- Decompression bombs alongside: entry count, total uncompressed
  size, and compression ratio unbounded (pair with `review-dos`).
- The same shape outside archives: import/restore bundles, plugin
  or theme uploads, backup restore, generated-file downloads with
  caller-chosen names.

## Report when

- A crafted entry can write outside the extraction directory, or
  overwrite an existing file the uploader should not control —
  name the reachable target class (code, config, another tenant's
  files).
- Link entries are extracted and later entries (or later code)
  write through them.

## Skip when

- Every entry's resolved path is containment-checked, link entries
  are rejected or resolved-and-rechecked, size/count caps exist,
  and extraction runs with least privilege in a scratch directory.
  Cite the check; "the library handles it" needs the library's
  documented behaviour for the version in the lockfile.

Fix shape: resolve → containment-check → reject links → cap totals,
in that order, before any bytes are written.
