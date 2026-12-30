# Agentic actions in CI

Use when CI runs an AI agent, or when any workflow lets untrusted
text reach a job with power. Threat model: an **external attacker**
who controls issue/PR text, branch names, commit messages, and fork
code — nothing more. If the attack needs a maintainer's credentials,
it is not this checklist's finding. Report zero findings when the
workflows are clean; do not invent issues to fill the section.

## Vectors

1. **Expression injection into prompts.** Untrusted `${{ ... }}`
   values (PR title/body, issue text, branch, commit message)
   interpolated into an agent prompt are prompt injection with CI
   credentials behind it. The agent then acts with the job's token,
   secrets, and network. Pass untrusted text as data (file, env var
   the prompt frames as untrusted), never spliced into instructions.
2. **`pull_request_target` + PR-head checkout.** The privileged
   trigger plus checking out (and building/testing/installing) the
   PR's code runs attacker code with secrets and a write token. The
   safe shapes: `pull_request` for untrusted code, or
   `pull_request_target` that never executes PR-head code.
3. **Dangerous sandbox configs.** Agent jobs with
   `--dangerously-skip-permissions`-style flags, sandbox disabled,
   host network, docker socket mounted, or workspace-wide write
   access turn a prompt injection into host compromise. Name what
   the sandbox actually confines.
4. **Wildcard allowlists.** Tool/command allowlists like `Bash(*)`,
   `*`, or a domain allowlist of `*` are no allowlist. Scope to the
   exact commands/domains the job needs; a wildcard that exists
   "temporarily" is permanent until audited.
5. **Token and secret scope.** `permissions: write-all`, a PAT where
   `GITHUB_TOKEN` would do, secrets exposed to jobs that only read
   untrusted text. The agent job gets the smallest token that does
   its task; comment-only jobs do not get contents-write.
6. **Cache/artifact poisoning.** Untrusted jobs writing caches or
   artifacts that privileged jobs later restore and execute.
7. **Self-hosted runner exposure.** Fork PRs reaching self-hosted
   runners with internal network access.
8. **Agent-written code merged unreviewed.** Auto-merge/auto-approve
   on agent output removes the human the threat model relies on.
9. **Log/secret echo.** Agent steps that print env, tokens, or
   untrusted text into logs where masking can be bypassed by
   encoding.

## Safe-patterns table

| Pattern | Verdict |
|---|---|
| `${{ github.event.pull_request.title }}` inside `run:` | Dangerous — shell injection |
| Untrusted `${{ ... }}` spliced into an agent prompt | Dangerous — prompt injection with job power |
| `${{ ... }}` in `if:` condition | Safe shape — evaluated, not executed |
| Untrusted value passed via `env:` and read as a variable | Safe shape — data, not code (still quote it) |
| `pull_request_target` + checkout of PR head + build/test | Dangerous — attacker code, privileged token |
| `pull_request_target`, base checkout only, reads PR metadata | Safe shape if no PR code executes |
| Action pinned to a full commit SHA | Required when the job holds secrets/OIDC/write/deploy power |
| Action pinned to a mutable tag in a read-only, secret-free job | Note, not a finding — pinning is flagged only where power exists |
| `permissions:` declared minimal per job | Safe shape |
| No `permissions:` block (inherits broad defaults) | Finding when the job touches untrusted input or an agent |

Pinning rule, stated once: flag unpinned actions **only** when the
job has secrets, OIDC, write, or deploy power. Flagging every
`@v4` in a lint job is noise that buries the real finding.

## The HIGH bar: five elements or MEDIUM

A HIGH agentic-CI finding names all five, or it is reported MEDIUM:

1. **Entry point** — the workflow, trigger, and file:line an external
   attacker reaches.
2. **Payload** — the concrete untrusted text/code the attacker
   supplies.
3. **Mechanism** — how it crosses into execution or the agent's
   instructions.
4. **Impact** — what the job's token/secrets/network then allow.
5. **PoC sketch** — the smallest reproduction (a fork PR, an issue
   title) that would demonstrate it, bounded and harmless.

Missing an element usually means a control might exist that the
review did not trace. Downgrade and say which element is missing;
do not upgrade on vibes.

## Overlap

General workflow hygiene (mutable refs, secret handling, artifact
trust) stays in `review-supply-config`; this reference is the
agent-specific slice: untrusted text as instructions, and the power
standing behind the agent that reads it.
