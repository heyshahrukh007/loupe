---
name: review-supply-config
description: >-
  Secrets, cryptography, dependencies, CI/CD, Docker/Kubernetes, cloud IAM,
  config exposure. Use when reviewing env files, workflows, Dockerfiles,
  lockfiles, KMS/IAM, or credential handling — not for app authz logic.
---

# Review: Supply & Config

Report via `code-review` finding format. Scanner CVE ≠ confirmed vuln without reachable path.

## Secrets

Search: API keys, passwords, tokens, private keys, JWT secrets, DB/cloud creds, webhook secrets.

| Exposure | Fail if |
|---|---|
| In repo/history, CI logs, Docker layers, frontend bundle, error logs, source maps | secret retrievable by unauthorized party |

Rotate if ever committed. Don't paste secrets in findings.

## Crypto (§31)

Lifecycle: generate → store → access → use → rotate → version → revoke → delete.

| Fail if |
|---|
| hardcoded keys; static IV/nonce reuse; MD5/SHA1 passwords; ECB; TLS verify off |
| encoding/base64 treated as encryption; signing confused with encryption |
| weak randomness; predictable tokens; alg confusion on JWT/signatures |

## Dependencies

Manifest + lockfile. Check: unpinned, install scripts, typosquat, dependency confusion, known CVE with **reachable** path and runtime exposure. Measure first with `node <loupe>/scripts/supply-chain.js scan --root . [--osv <osv.json>]`: it parses package-lock/pnpm-lock itself, offline — install/build scripts, missing integrity, non-registry sources, publisher concentration from offline metadata (absent metadata is `not_inspected`, not zero), duplicate versions. Advisories arrive only as user-supplied OSV JSON (never a network query by default; absence is a named gap, zero measured refuses clean, verdicts clean/flagged/unassessable exit 0/1/10/64). Reachability is direct-imported / direct-declared / transitive-only: an advisory on a direct package is flagged for the reachable-path trace, a transitive-only advisory is guidance to trace the parent chain — never a finding, never dismissed. Counts are measured; acceptable-risk is narrative judgement recorded with evidence. Details: `docs/fitness-supply-chain-structural.md`.

## CI/CD

| Fail if |
|---|
| untrusted PR/fork runs with secrets; `pull_request_target` abuse |
| workflow command injection from PR title/body/branch |
| mutable action refs (`@main`); excessive cloud deploy perms |
| artifacts from untrusted job consumed without verify |

## Cloud / container

IAM least privilege; no public buckets/DB; metadata SSRF chain (see `review-injection`). Docker: non-root, no secrets in image, minimal base. K8s: RBAC, no privileged pods, network policy, secrets not in env plaintext.

## Config

Prod debug on; default creds; overly permissive CORS/headers; `.env` committed; feature flags exposing admin.

## Checklist gate

Open [`checklist.md`](checklist.md) only if diff touches workflows, Dockerfile, k8s manifests, IAM, env templates, or lockfiles — and short checks aren't enough.
