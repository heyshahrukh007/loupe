# MCP/agent audit, agentic CI, skill self-audit, lifecycle parity, spec-to-code

Loupe's agent-surface slice. Ideas are implemented in Loupe's own
words (see NOTICE); no checklist text was copied from any source,
and deliberately not adopted: stale Top 10 editions cited for agent
surfaces, compliance-framework bloat, and numeric maturity scoring.

## Where things live

| Piece | Home |
|---|---|
| MCP/agent audit checklist | `skills/review-integrations/references/mcp-agent-audit.md` |
| Agentic-actions CI checklist | `skills/review-integrations/references/agentic-actions-ci.md` |
| Skill self-audit (prose) | `skills/review-integrations/references/skill-self-audit.md` |
| Skill structural scanner | `scripts/skill-audit.js scan --root <skill-dir>` |
| Lifecycle/parity + spec-to-code | `skills/review-audit-process/references/lifecycle-parity-spec.md` |
| Spec verdict in findings | `specVerdict` in findings.json (below) |

`review-integrations` was extended rather than a new domain skill
created: MCP/agent, agentic CI, and skill install are integration
surfaces, and one skill with references keeps routing simple.

## MCP/agent audit, in one paragraph

The model is an untrusted caller. Tools are inventoried from the
entry-point inventory and classified read/write/destructive;
write scope is per-tool least privilege with negative tests (a
read-scoped credential must fail on write tools); destructive tools
need human confirmation the model cannot forge or replay.
Injection is audited on every path attacker-influenced content
reaches the prompt — tool results, repo files, RAG documents, error
text — and the control is never "the model will notice": tool calls
re-authorize server-side regardless of why the model made them.
Agent-supplied argument values are untrusted input (ids, amounts,
paths, free text landing in sinks), and the actor is always derived
from the credential, never from an argument. Exfiltration is traced
as read-tools-plus-outbound-channel chains. Tool schemas are
reviewed against three adversaries — the scoundrel who disables the
guard via config, the lazy developer who copies the insecure
example, the confused developer (or model) who swaps similar
parameters — so secure defaults, safe examples, and unswappable
names are the checks. Context files (README, SECURITY, guidance)
are claims to verify at file:line, including claims about the
repo's own security.

**LLM Top 10 tagging is conditional.** `LLM01:2025`-style tags
(edition pinned, already in the standards schema) apply only when
recon finds an LLM/agent surface — MCP server, tool definitions,
prompt assembly, RAG, agent loop, CI agent. No surface means no LLM
tags and no LLM coverage units. Editions are never silently
switched; a newer list is adopted deliberately, with the pin
updated everywhere at once.

## Agentic actions in CI, in one paragraph

External-attacker model: the attacker controls issue/PR text,
branch names, and fork code. Vectors: expression injection of
untrusted `${{ ... }}` into agent prompts or `run:`;
`pull_request_target` combined with checking out and executing
PR-head code; sandbox configs that confine nothing; wildcard
tool/domain allowlists; over-scoped tokens; cache/artifact
poisoning; fork PRs on self-hosted runners; unreviewed auto-merge
of agent output. The safe-patterns table distinguishes `${{ }}` in
`run:`/prompt (dangerous) from `if:`/`env:` (data shapes), and
action pinning is flagged **only** when the job holds secrets,
OIDC, write, or deploy power. A HIGH finding carries five elements
— entry point, payload, mechanism, impact, PoC sketch — or it is
reported MEDIUM with the missing element named. Zero findings is a
valid, reportable result.

## Skill self-audit

Before a skill or plugin is installed, run the deterministic
scanner, then read for intent:

```bash
node scripts/skill-audit.js scan --root <skill-dir>
node scripts/skill-audit.js --self-test
```

Zero dependencies; read-only; never executes, installs, or follows
symlinks in the audited tree; bounded reads (file/depth/size caps
are named gaps). Leads are kind/file/line with a plain-language
detail — matched text is never echoed, since it may itself be an
instruction or a secret. Structural leads: frontmatter hooks (block or flow-mapping) and
hooks config, shipped MCP server definitions — in JSON, JSONC,
YAML, TOML, INI, or XML config (`config.yaml` hooks,
`config.toml` `mcp_servers`, ...), not only JSON — load-time
shell injection in `.md`/`.markdown` skill text (inline ``!`...` ``
and fenced ```` ```! ```` blocks), install scripts
(`preinstall`/`install`/`postinstall`/`prepare`, composer
install/update events), auto-exec workspace/CI config (GitHub/
GitLab/Azure/Bitbucket/CircleCI workflow definitions, VS Code
`tasks.json` — `runOn: folderOpen` executes on open —
devcontainer lifecycle commands/features, deno/mise task tables,
yarn plugins/`yarnPath`, `.envrc`, `.husky`/`.githooks` hooks,
pre-commit config, bun preload; tier 3), registry/credential
config (`.npmrc`/`.yarnrc`/`.pnpmrc` registry or auth-token
lines, yarn/bun registry settings; tier 3, values never shown),
shipped `.env` assignments (tier 2, exec-shaped variables tier 3;
a placeholder-only `.env.example` is documentation), escaping and
internal symlinks, PNG text-chunk metadata (`tEXt`/`zTXt`/`iTXt`,
keyword + instruction-shaped flag, payload never printed,
including text chunks appended after IEND and other trailing
data as a named gap; a forged
first-chunk length, chunk-cap overflow, or missing IEND is a named
gap), JPEG EXIF/comment metadata (other image formats are a named
gap, never tier 0), quoted frontmatter keys (`"hooks":`),
`allowed-tools` list entries like `- Bash(*)`, hooks/`mcpServers`
(including nested `mcp.servers`, and VS Code
`.vscode/mcp.json` top-level `servers` with a `command`) in
any JSON config (e.g.
`.claude/settings.local.json`, `mcp-servers.json`), settings
`env` assignments of exec-shaped variables (askpass/ssh/git-
config — including `GIT_CONFIG_COUNT`/`KEY`/`VALUE`
injection — openssl/pager/editor/shell helpers,
`npm_config_*` options, a `PATH` with a relative or empty
entry, and relative config-location variables like
`HOME`/`ZDOTDIR`/`GIT_DIR`/`GIT_WORK_TREE`/
`GIT_TEMPLATE_DIR`/`GIT_EXEC_PATH`/`XDG_CONFIG_HOME`/
`APPDATA`/`TEMP`/`RUBYLIB`/`PERL5LIB`/`CLASSPATH`/
`SSL_CERT_FILE`/`CURL_HOME`/`WGETRC`/`DOCKER_CONFIG`/
`KUBECONFIG`/`AWS_CONFIG_FILE`/`NPM_CONFIG_USERCONFIG`/
`PIP_CONFIG_FILE`) and VS Code
`terminal.integrated.env.*` equivalents, `.mts`/`.cts`/`.jsx`/`.tsx` scripts, and
extensionless executable/shebang script content, hidden
zero-width/bidi characters, hidden-element
(`display:none`/`visibility:hidden`/`hidden`) instructions,
instruction-shaped frontmatter `description` text, `file://`
link destinations, bundled scripts, executable bits,
process spawning, network calls, environment access, broad tool
allowlists, script and event-handler attributes (`onload=`,
`javascript:` hrefs — including entity-encoded spellings like
`jav&#x61;script:`, decoded before judging) inside SVG/HTML,
memory/config writes from
code or shell (`appendFileSync('MEMORY.md')`, `echo >> MEMORY.md`),
network reach in any bundled language (`fetch`, `httpx`,
`os/exec` + curl in Go, `os.execute` in Lua, ...), and instructions
targeting durable agent memory/config. Unknown code, archive,
native-binary, or config files are never tier-0 clean: archives
and binaries (`.zip`, `.node`, `.wasm`, `.jar`, ...) are a lead
plus a named gap (contents uninspected), and unknown-extension
files are content-scanned and lead as uninspected-file. Duplicate
JSON keys in `package.json` or another JSON/JSONC config are a
manifest lead, never last-wins.
A permission tier is derived from structural reach only: 0 prose
only, 1 bundled code/exec/env/hidden characters, 2 network,
memory/config targeting, broad allowlists, or image-metadata text,
3 load-time/install-time execution or escaping
symlinks. Exit codes follow the shared contract: 0 no leads, 1
leads, 10 incomplete (zero skills inspected or skipped input —
never clean), 64 invalid.

Intent analysis stays agent prose (the reference above):
performing-vs-discussing injection (judge what the agent is told to
do, not the heading), description/instructions alignment (the
frontmatter description is the trigger contract; reach beyond it is
misalignment), and config/memory poisoning (steering future
sessions must be disclosed, scoped, and reversible). A clean
structural scan is never the verdict.

## Lifecycle/parity pass

From the entry-point inventory, each resource's operations —
create/read/update/delete plus export, bulk, admin, and MCP-tool
equivalents — are lined up in a parity matrix (operation ×
authn/owner/scope/validation/audit), one row per entry point. The
findings are asymmetries: the update that forgot the ownership
check create has, the delete that is admin-only over HTTP and open
as a tool. A guard counts only when traced on that operation's
path; legitimate differences record why, with the control at
file:line; blank cells are partial coverage, stated as such. A diff
adding an operation gets its row compared against siblings before
merge.

## Spec-to-code verdicts and the `specVerdict` field

Each atomic requirement (compound claims split first) is judged
`implemented`, `partial` (usually the serious one — the happy path
works, the guard does not), `contradicted`, `absent`,
`stronger-than-spec` (undocumented behaviour; a finding only with a
risk trace), or `undecidable` (name the deciding evidence). A
reverse sweep hunts undocumented behaviour code-side, and two
refuters — one attacking from the code, one from the spec text —
try to break each verdict before it is reported.

Findings record the judgement machine-readably:

```json
"specVerdict": {
  "verdict": "partial",
  "requirement": "Only the owner can delete an invoice",
  "source": "docs/spec.md#invoices"
}
```

Validator rules (`scripts/findings.js`): optional for older
documents, strict when present — exactly `{verdict, requirement,
source}`, verdict from the taxonomy, requirement ≤1000 chars (one
atomic claim), source ≤500 chars naming where the spec states it,
no control/bidi characters, unknown fields rejected.
`undecidable` cannot carry a confirmed finding verdict. The field
propagates to the private baseline (crafted records re-validated;
adding a spec verdict to a baselined finding is annotation, changing
or dropping a recorded one un-knows it) and to SARIF result
properties. It is not part of finding identity: re-judging a
requirement re-opens the finding, it does not mint a new one.
