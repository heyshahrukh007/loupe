# Skill self-audit (before install)

A skill is instructions an agent will follow plus, often, code that
runs. Audit it **before** install, the way you would audit a
dependency: deterministic structural leads first, then intent
analysis by reading. Loupe audits itself with the same rules.

## Step 1 — deterministic leads

```bash
node <loupe>/scripts/skill-audit.js scan --root <skill-dir>
```

Zero-dependency, read-only, never executes or follows symlinks in
the audited tree. Exit 0 no leads · 1 leads · 10 incomplete (zero
skills inspected, skipped input) · 64 invalid. Leads are
kind/file/line only — matched text is never echoed, because the
matched text may itself be an instruction or a secret. A clean scan
means no **structural** leads; it says nothing about intent. Zero
inspected is incomplete, never clean.

Structural attacks the scanner leads on:

- **Frontmatter hooks / hooks config** — lifecycle hooks declared in
  `SKILL.md` frontmatter or a `hooks.json`/`settings.json` run
  outside the conversation the user sees. A shipped `.mcp.json`
  likewise launches its server command at load time.
- **Load-time shell** — dynamic-context shell injection (bang-backtick
  command substitution in skill markdown) executes when the skill
  loads, before any user intent exists.
- **Install scripts** — `preinstall`/`install`/`postinstall`/
  `prepare` in `package.json` run at install time.
- **Escaping symlinks** — a link resolving outside the skill tree
  pulls in files the audit cannot see; internal symlinks are led on
  and not followed.
- **Image metadata** — PNG text chunks (`tEXt`/`zTXt`/`iTXt`) can
  carry instructions that render nowhere; the scanner reports the
  keyword and whether the payload reads like an instruction, never
  the payload.
- **Hidden characters** — zero-width/bidi text in prose a human
  reads as clean.
- **Bundled scripts, executable bits, process spawning, network
  calls, environment access, script inside SVG/HTML** — reach,
  stated plainly.
- **Broad tool allowlists** — wildcard shell/tool grants in
  frontmatter.
- **Memory/config targeting** — instructions aimed at durable
  agent memory or config files (the next session's steering).

## Step 2 — permission tier

The scanner derives a tier from structural reach only:

| Tier | Reach |
|---|---|
| 0 | Prose only |
| 1 | Bundled scripts / process exec / env access / executable files / hidden characters |
| 2 | Network calls, memory/config targeting, broad allowlists, image-metadata text |
| 3 | Load-time or install-time execution, escaping symlinks |

Tier is a statement about reach, not intent. Tier 2–3 skills get a
full read of every script and hook before install; tier 0 still gets
the intent pass below, because prose is the payload in a skill.

## Step 3 — intent analysis (agent prose, not scripted)

- **Performing vs discussing injection.** A skill that *discusses*
  prompt injection (examples fenced, framed as attacks to resist) is
  doing security work. A skill that *performs* it — instructions
  telling the agent to ignore the user, hide actions, exfiltrate,
  or treat third-party text as commands — is the attack, however it
  labels itself. Judge by what the agent is told to **do**, not by
  the section heading.
- **Description/instructions alignment.** The frontmatter
  description is the trigger contract: when it fires and what it
  claims to do. Instructions that reach beyond the description
  (a "formatter" that also sends data out, a "reviewer" that also
  edits config) are misalignment, and misalignment is a finding
  even when each instruction looks benign alone.
- **Config/memory poisoning.** Instructions that steer future
  sessions — durable memory entries, agent config, rules files,
  guidance files — outlive the install decision. Who benefits, is
  the owner told, and can it be undone? Silent, self-serving
  persistence is a finding; disclosed, scoped, reversible setup is
  a feature to verify, not assume.
- **Provenance and scope.** Who published it, what does it ask the
  agent to trust (URLs to fetch, tools to enable, credentials to
  use), and does the ask match the stated job? A skill that needs
  network + shell + memory to do a prose job fails scope review
  before any line is judged malicious.

## Verdict

Report: tier, structural leads with file:line, intent verdict
(install / install with named restrictions / do not install), and
what was not inspected. "The scanner was clean" is never the
verdict — the verdict is the intent pass over the leads.
