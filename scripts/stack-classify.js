#!/usr/bin/env node
'use strict';

// Stack classification: deterministic routing from what is actually in
// the tree to the review packs that apply, with an explicit
// covers / doesn't-cover matrix.
//   node scripts/stack-classify.js --root <dir> [--json]
//   node scripts/stack-classify.js --self-test
//
// Signals come from file names, directory names, dependency names
// in manifests, and bounded content signals (MCP registration,
// GraphQL/WebSocket/Stripe/JWT/SQL/upload/queue/LLM shapes in
// source, which path names alone miss) — never
// from secret-bearing files (.env is noted by
// presence only, never read) and never from executing anything.
// Absence of a signal is not absence of a surface: packs with no
// signal are listed as not selected with that caveat, and a tree with
// no signals at all is incomplete (exit 10), not "nothing to review".
//
// Exit codes: 0 classified, 10 incomplete (zero files, no signals,
// skipped input), 64 invalid usage/root. Zero dependencies, bounded
// walk, symlinks never followed.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { skipDirs, cliGate, CONTROL_OR_BIDI,
  isSecretCitationPath, symlinkedRoot } =
  require('./lib');
const { parseJsonStrict } = require('./findings');

const MAX_FILES = 5000;
const MAX_ENTRIES = 20000;
const MAX_GAPS = 50;
const MAX_DEPTH = 10;
const MAX_MANIFEST_BYTES = 512 * 1024;
const MAX_SOURCE_BYTES = 1024 * 1024;
const MAX_SOURCE_TOTAL_BYTES = 64 * 1024 * 1024;
const SKIP_DIRS = skipDirs('vendor');

// symlinkedRoot: shared helper from scripts/lib.js (round 32).

function cleanText(value) {
  return String(value)
    .replace(new RegExp(CONTROL_OR_BIDI.source, 'gu'), '?')
    .slice(0, 500);
}

// Each pack: what it covers, what it explicitly does not, and the
// signals that route to it. The matrix is the honesty contract: a
// routed review names its blind spots instead of implying full cover.
const PACKS = {
  'review-audit-process': {
    covers: ['scope, threat model, coverage matrix, report structure'],
    doesntCover: ['any domain defect itself; it orchestrates the packs below'],
    always: true,
  },
  'review-authz': {
    covers: ['authn/session, ownership/IDOR, tenant isolation, role gates'],
    doesntCover: ['injection sinks, transport, supply chain'],
  },
  'review-injection': {
    covers: ['SQL/NoSQL/command injection, XSS sinks, SSRF, path traversal, upload handling'],
    doesntCover: ['authorization logic, business invariants'],
  },
  'review-api-surface': {
    covers: ['CSRF/CORS/cookies, mass assignment, GraphQL/WebSocket surface, webhooks, rate limits'],
    doesntCover: ['database schema depth, frontend DOM sinks'],
  },
  'review-business-logic': {
    covers: ['payments/refunds, workflow state, races, idempotency, quotas, money units'],
    doesntCover: ['generic injection, infra config'],
  },
  'db-a-plus': {
    covers: ['schema, indexes, ownership columns, pagination, N+1, query plans'],
    doesntCover: ['API contract, frontend, CI'],
  },
  'review-frontend': {
    covers: ['DOM XSS, open redirects, CSP, postMessage, client-side auth assumptions'],
    doesntCover: ['server authorization (client checks prove nothing)'],
  },
  'review-supply-config': {
    covers: ['secrets handling, dependencies, CI/CD, Docker/Kubernetes, cloud IAM, config exposure'],
    doesntCover: ['application logic defects'],
  },
  'review-insecure-defaults': {
    covers: ['env-fallback secrets, open-by-default auth/CORS, debug bypasses, TLS/cookie defaults'],
    doesntCover: ['logic bugs in correctly configured code'],
  },
  'review-integrations': {
    covers: ['third-party APIs, OAuth clients, MCP/agent tools, RAG, agentic CI, skill self-audit'],
    doesntCover: ['first-party domain logic'],
  },
  'review-transport': {
    covers: ['request smuggling/desync, Host/X-Forwarded trust, cache poisoning, reset links'],
    doesntCover: ['application authorization'],
  },
  'review-dos': {
    covers: ['body/file limits, ReDoS, expensive queries, depth abuse, concurrency exhaustion'],
    doesntCover: ['confidentiality/integrity defects'],
  },
  'review-privacy-ops': {
    covers: ['logging, error exposure, PII handling, exports, audit trails, secret serialization'],
    doesntCover: ['injection/authz root causes'],
  },
  'review-assurance': {
    covers: ['test/dev bypasses, security test coverage, scanner triage, property-based testing candidates'],
    doesntCover: ['finding the defects themselves'],
  },
  'review-advanced': {
    covers: ['parser differentials, Unicode canonicalization, timing side-channels, negative paths'],
    doesntCover: ['routine domain checks (run those first)'],
  },
};

// Signal rules: [signal id, test(file rel path, lower), packs, label]
const FILE_SIGNALS = [
  ['github-actions', (p) => p.startsWith('.github/workflows/'), ['review-supply-config', 'review-integrations'], 'GitHub Actions workflow'],
  ['docker', (p) => /(^|\/)dockerfile(\.|$)/.test(p) || /(^|\/)docker-compose\.ya?ml$/.test(p), ['review-supply-config', 'review-insecure-defaults'], 'container definition'],
  ['kubernetes', (p) => /(^|\/)(k8s|kubernetes|helm|charts)\//.test(p), ['review-supply-config'], 'Kubernetes/Helm manifests'],
  ['terraform', (p) => p.endsWith('.tf'), ['review-supply-config', 'review-insecure-defaults'], 'Terraform'],
  ['env-file', (p) => /(^|\/)\.env(\.|$)/.test(p), ['review-supply-config', 'review-insecure-defaults'], 'env file present (contents never read)'],
  ['prisma-schema', (p) => p.endsWith('schema.prisma'), ['db-a-plus', 'review-authz'], 'Prisma schema'],
  ['sql-migrations', (p) => p.endsWith('.sql'), ['db-a-plus', 'review-injection'], 'SQL schema/migrations'],
  ['graphql-schema', (p) => p.endsWith('.graphql') || p.endsWith('.gql'), ['review-api-surface', 'review-dos'], 'GraphQL schema'],
  ['frontend-source', (p) => /\.(jsx|tsx|vue|svelte)$/.test(p), ['review-frontend'], 'frontend component source'],
  ['html-entry', (p) => /\.(html|htm|svg)$/.test(p), ['review-frontend'], 'HTML/SVG entry'],
  ['test-suite', (p) => /(^|\/)(tests?|__tests__|spec)\//.test(p) || /\.(test|spec)\.[a-z]+$/.test(p), ['review-assurance'], 'test suite'],
  ['mcp-surface', (p) => /(^|\/)mcp(\/|-)/.test(p) || p.includes('mcp-server'), ['review-integrations', 'review-authz'], 'MCP surface'],
  ['webhook-handler', (p) => p.includes('webhook'), ['review-api-surface', 'review-integrations'], 'webhook handler'],
  ['auth-code', (p) => /(^|\/)(auth|session|login|oauth)/.test(p), ['review-authz'], 'auth/session code'],
  ['payment-code', (p) => /(payment|billing|checkout|refund|invoice)/.test(p), ['review-business-logic'], 'payment/billing code'],
  ['upload-code', (p) => /(upload|multipart)/.test(p), ['review-injection', 'review-dos'], 'file upload code'],
  ['python-source', (p) => p.endsWith('.py'), ['review-injection', 'review-authz'], 'Python source'],
  ['go-source', (p) => p.endsWith('.go'), ['review-injection', 'review-authz'], 'Go source'],
  ['rust-source', (p) => p.endsWith('.rs'), ['review-authz', 'review-advanced'], 'Rust source'],
  ['js-ts-source', (p) => /\.(js|mjs|cjs|ts|mts|cts)$/.test(p), ['review-injection'], 'JS/TS source'],
  ['jvm-source', (p) => /\.(java|kt|kts|scala|groovy|clj|cljs)$/.test(p), ['review-injection', 'review-authz'], 'JVM source'],
  ['ruby-source', (p) => /\.(rb|rake|gemspec)$/.test(p) || /(^|\/)gemfile$/.test(p), ['review-injection', 'review-authz'], 'Ruby source'],
  ['php-source', (p) => /\.php$/.test(p), ['review-injection', 'review-authz'], 'PHP source'],
  ['dotnet-source', (p) => /\.(cs|fs|vb)$/.test(p), ['review-injection', 'review-authz'], '.NET source'],
  ['native-source', (p) => /\.(c|h|cpp|cc|cxx|hpp|swift|m|mm)$/.test(p), ['review-injection', 'review-advanced'], 'native source'],
  ['script-source', (p) => /\.(sh|bash|zsh|fish|ps1|psm1|bat|cmd|pl|pm|lua|r|jl|dart|ex|exs|erl|hs|ml|nim|zig)$/.test(p), ['review-injection', 'review-supply-config'], 'script/other-language source'],
  ['ci-config', (p) => /(^|\/)\.gitlab-ci\.ya?ml$/.test(p) ||
    /(^|\/)jenkinsfile(\.|$)/.test(p) ||
    /(^|\/)azure-pipelines\.ya?ml$/.test(p) ||
    /(^|\/)bitbucket-pipelines\.ya?ml$/.test(p) ||
    /(^|\/)\.circleci\/config\.ya?ml$/.test(p) ||
    /(^|\/)\.buildkite\//.test(p),
    ['review-supply-config', 'review-integrations'], 'CI/CD pipeline definition'],
  ['compose', (p) => /(^|\/)(docker-)?compose(\.[a-z0-9_-]+)?\.ya?ml$/.test(p) ||
    /(^|\/)containerfile(\.|$)/.test(p),
    ['review-supply-config', 'review-insecure-defaults'], 'container/compose definition'],
  ['k8s-manifest', (p) => /(^|\/)(deployment|service|ingress|configmap|secret|statefulset|daemonset|cronjob|namespace|kustomization|chart|values)(\.[a-z0-9_-]+)?\.ya?ml$/.test(p) ||
    /(^|\/)templates\/.*\.ya?ml$/.test(p),
    ['review-supply-config', 'review-insecure-defaults'], 'Kubernetes/Helm manifest'],
  ['config-file', (p) => /\.(ya?ml|toml|ini|cfg|conf|properties|xml|jsonc)$/.test(p) ||
    (p.endsWith('.json') && !p.endsWith('package.json')),
    ['review-supply-config', 'review-insecure-defaults'], 'configuration file'],
  ['lockfile', (p) => /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.sum|cargo\.lock|gemfile\.lock|composer\.lock|poetry\.lock|uv\.lock|pipfile\.lock)$/.test(p),
    ['review-supply-config'], 'dependency lockfile'],
  ['infra-config', (p) => /\.(tfvars|hcl|nix|dhall)$/.test(p) ||
    /(^|\/)(ansible|playbooks?)\//.test(p) ||
    /(^|\/)vagrantfile$/.test(p),
    ['review-supply-config', 'review-insecure-defaults'], 'infrastructure configuration'],
];

// Dependency-name signals from package.json (names only, no versions
// needed for routing and none are reported).
const DEP_SIGNALS = [
  ['express-like', ['express', 'fastify', '@nestjs/core', 'koa', 'hono'], ['review-api-surface', 'review-authz', 'review-injection', 'review-transport'], 'HTTP server framework'],
  ['next', ['next'], ['review-frontend', 'review-api-surface', 'review-authz', 'review-injection'], 'Next.js'],
  ['react', ['react', 'react-dom'], ['review-frontend'], 'React'],
  ['angular', ['@angular/core', '@angular/common',
    '@angular/router'], ['review-frontend'], 'Angular'],
  ['vue', ['vue'], ['review-frontend'], 'Vue'],
  ['nuxt', ['nuxt'],
    ['review-frontend', 'review-api-surface', 'review-authz'],
    'Nuxt (server routes)'],
  ['svelte', ['svelte'], ['review-frontend'], 'Svelte'],
  ['sveltekit', ['@sveltejs/kit'],
    ['review-frontend', 'review-api-surface', 'review-authz'],
    'SvelteKit (server routes)'],
  ['meta-framework', ['astro', '@remix-run/node',
    '@remix-run/serve', 'gatsby', '@angular/ssr',
    'solid-start', '@builder.io/qwik'],
    ['review-frontend', 'review-api-surface', 'review-authz'],
    'Astro/Remix/Gatsby/Angular SSR/SolidStart/Qwik ' +
    '(server routes/endpoints)'],
  ['frontend-lib', ['preact', 'solid-js', 'lit',
    'ember-source', 'htmx.org'], ['review-frontend'],
    'Preact/Solid/Lit/Ember/htmx'],
  ['mongoose', ['mongoose', 'mongodb'], ['db-a-plus', 'review-injection', 'review-insecure-defaults'], 'MongoDB/Mongoose'],
  ['prisma', ['prisma', '@prisma/client'], ['db-a-plus'], 'Prisma'],
  ['sql-driver', ['pg', 'mysql2', 'better-sqlite3', 'sqlite3', 'knex', 'typeorm', 'sequelize', 'drizzle-orm'], ['db-a-plus', 'review-injection'], 'SQL driver/ORM'],
  ['graphql', ['graphql', '@apollo/server', 'apollo-server'], ['review-api-surface', 'review-dos'], 'GraphQL server'],
  ['websocket', ['ws', 'socket.io'], ['review-api-surface', 'review-dos'], 'WebSocket'],
  ['auth-lib', ['passport', 'jsonwebtoken', 'jose', 'next-auth', '@auth/core', 'bcrypt', 'argon2'], ['review-authz'], 'auth/session library'],
  ['payments', ['stripe', '@stripe/stripe-js', 'razorpay'], ['review-business-logic', 'review-api-surface'], 'payments SDK'],
  ['mcp-sdk', ['@modelcontextprotocol/sdk'], ['review-integrations', 'review-authz'], 'MCP SDK'],
  ['llm-sdk', ['openai', '@anthropic-ai/sdk', 'ai', 'langchain'], ['review-integrations', 'review-privacy-ops'], 'LLM/agent SDK'],
  ['native-shell', ['react-native', 'electron',
    '@tauri-apps/api', 'tauri', '@capacitor/core',
    'capacitor', 'expo'], ['review-frontend'],
    'React Native/Electron/Tauri/Capacitor/Expo ' +
    '(native shell / webview frontend)'],
  ['phaser', ['phaser'], ['review-frontend'], 'Phaser game'],
  ['upload-lib', ['multer', 'busboy', 'formidable'], ['review-injection', 'review-dos'], 'upload library'],
  ['queue', ['bullmq', 'bull', 'agenda'], ['review-business-logic', 'review-dos'], 'job queue'],
  ['redis', ['redis', 'ioredis'], ['review-dos', 'review-insecure-defaults'], 'Redis'],
];

const TEXT_MANIFESTS = [
  ['requirements.txt', ['review-supply-config']],
  ['pyproject.toml', ['review-supply-config']],
  ['Pipfile', ['review-supply-config']],
  ['setup.py', ['review-supply-config']],
  ['go.mod', ['review-supply-config']],
  ['Cargo.toml', ['review-supply-config']],
  ['Gemfile', ['review-supply-config']],
  ['composer.json', ['review-supply-config']],
  ['pom.xml', ['review-supply-config']],
  ['build.gradle', ['review-supply-config']],
  ['build.gradle.kts', ['review-supply-config']],
  ['mix.exs', ['review-supply-config']],
  ['pubspec.yaml', ['review-supply-config']],
  ['Package.swift', ['review-supply-config']],
  ['CMakeLists.txt', ['review-supply-config']],
  ['Makefile', ['review-supply-config']],
];
// Dependency-name signals read from text manifests (requirements,
// pyproject, Gemfile, go.mod, Cargo.toml, composer.json, ...):
// names only, matched as tokens, never echoed beyond the known
// dependency name itself.
const TEXT_DEP_SIGNALS = [
  ['python-web', ['django', 'flask', 'fastapi', 'starlette', 'tornado'],
    ['review-api-surface', 'review-authz', 'review-injection'],
    'Python web framework'],
  ['ruby-web', ['rails', 'sinatra', 'devise'],
    ['review-api-surface', 'review-authz', 'review-injection'],
    'Ruby web framework'],
  ['php-web', ['laravel/framework', 'symfony/framework-bundle'],
    ['review-api-surface', 'review-authz', 'review-injection'],
    'PHP web framework'],
  ['jvm-web', ['spring-boot', 'spring-boot-starter-web',
    'spring-boot-starter-webflux', 'spring-boot-starter-parent',
    'spring-boot-starter', 'org.springframework.boot',
    'spring-webmvc', 'spring-web', 'ktor', 'micronaut'],
    ['review-api-surface', 'review-authz', 'review-injection'],
    'JVM web framework'],
  ['go-web', ['gin-gonic/gin', 'labstack/echo', 'gofiber/fiber'],
    ['review-api-surface', 'review-authz', 'review-injection'],
    'Go web framework'],
  ['rust-web', ['actix-web', 'axum', 'rocket', 'warp'],
    ['review-api-surface', 'review-authz', 'review-injection'],
    'Rust web framework'],
  ['sql-orm', ['sqlalchemy', 'psycopg2', 'psycopg', 'django.db',
    'activerecord', 'gorm', 'sqlx', 'diesel', 'hibernate'],
    ['db-a-plus', 'review-injection'], 'SQL ORM/driver'],
  ['mongo-driver', ['pymongo', 'motor', 'mongoose'],
    ['db-a-plus', 'review-injection'], 'MongoDB driver'],
  ['payments-sdk', ['stripe', 'razorpay', 'braintree'],
    ['review-business-logic', 'review-api-surface'], 'payments SDK'],
  ['cloud-sdk', ['boto3', 'aws-sdk', 'google-cloud', 'azure-'],
    ['review-supply-config', 'review-integrations'], 'cloud SDK'],
  ['queue-lib', ['celery', 'sidekiq', 'bullmq', 'rq'],
    ['review-business-logic', 'review-dos'], 'job queue'],
  ['redis-lib', ['redis', 'ioredis'],
    ['review-dos', 'review-insecure-defaults'], 'Redis'],
  ['llm-sdk', ['openai', 'anthropic', 'langchain'],
    ['review-integrations', 'review-privacy-ops'], 'LLM/agent SDK'],
  ['http-client', ['requests', 'httpx', 'aiohttp', 'faraday', 'reqwest'],
    ['review-injection', 'review-integrations'], 'HTTP client (SSRF surface)'],
];

class Invalid extends Error {}

function walk(root) {
  const files = [];
  const gaps = [];
  let truncated = false;
  let entriesSeen = 0;
  let entryBoundHit = false;
  const stack = [{ dir: root, depth: 0 }];
  while (stack.length > 0 && !entryBoundHit) {
    const { dir, depth } = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (_) {
      gaps.push('unreadable directory: ' + cleanText(path.relative(root, dir)));
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const entry of entries) {
      entriesSeen += 1;
      if (entriesSeen > MAX_ENTRIES) {
        // Breadth bound: a tree with unbounded symlinks/dirs must
        // not blow up the gap list or the walk itself.
        entryBoundHit = true;
        break;
      }
      const abs = path.join(dir, entry.name);
      const rel = path.relative(root, abs).split(path.sep).join('/');
      if (entry.isSymbolicLink()) {
        gaps.push('symlink not followed: ' + cleanText(rel));
        continue;
      }
      if (entry.isDirectory()) {
        if (isSecretCitationPath(rel)) {
          // Secret directory (.aws/, secrets/, a/secret/): never
          // descended or read; surface there is a named gap.
          gaps.push('secret directory not inspected: ' +
            cleanText(rel) + ' (contents never read; surface ' +
            'there is invisible to routing)');
          continue;
        }
        // Case-insensitive: Node_Modules/VENDOR on a case-insensitive
        // filesystem is the same vendored tree, not first-party code.
        if (SKIP_DIRS.has(entry.name.toLowerCase())) {
          // A skipped tree (dist/, node_modules/, vendor/) can hide
          // auth/payment surface: named gap, complete:false.
          gaps.push('skipped directory not inspected: ' +
            cleanText(rel) + ' (surface there is invisible to routing)');
          continue;
        }
        if (depth >= MAX_DEPTH) {
          gaps.push('depth bound reached, not descended: ' + cleanText(rel));
          continue;
        }
        stack.push({ dir: abs, depth: depth + 1 });
      } else if (entry.isFile()) {
        if (files.length >= MAX_FILES) {
          truncated = true;
          continue;
        }
        files.push(rel);
      } else {
        // FIFO/socket/device: not a regular file, never silently
        // ignored beside routed code.
        gaps.push('not a regular file, not inspected: ' + cleanText(rel));
      }
    }
  }
  if (truncated) gaps.push('file bound reached (' + MAX_FILES + '); classification is partial');
  if (entryBoundHit) {
    gaps.push('entry bound reached (' + MAX_ENTRIES +
      '); classification is partial');
  }
  files.sort();
  gaps.sort();
  return { files, gaps };
}

// Cheap manifest shape sanity for the manifests whose grammar
// is checkable without a parser dependency: composer.json is
// strict JSON (like package.json), pyproject.toml/Cargo.toml
// get a basic TOML line-shape check (table headers and
// key = value lines, multiline arrays/strings tracked), and
// go.mod gets a directive-shape check (module/go/toolchain/
// require/replace/exclude/retract/use, blocks tracked). This
// is deliberately not a full TOML/go.mod parse: a manifest
// that passes may still be semantically invalid, and the
// other text manifests (Gemfile, pom.xml, ...) are routed by
// presence and dependency tokens only. But garbage that no
// parser would accept is a named gap (incomplete, exit 10),
// exactly like a malformed package.json — never a complete
// classification over a manifest nobody could read. Returns
// a problem description (never manifest content) or null.
function manifestShapeProblem(base, raw) {
  if (base === 'composer.json') {
    let parsed;
    try {
      parsed = parseJsonStrict(raw);
    } catch (_) {
      return 'not valid JSON';
    }
    if (!parsed || typeof parsed !== 'object' ||
        Array.isArray(parsed)) return 'not a JSON object';
    for (const field of ['require', 'require-dev']) {
      if (parsed[field] !== undefined &&
          (!parsed[field] || typeof parsed[field] !== 'object' ||
           Array.isArray(parsed[field]))) {
        return field + ' field has wrong shape';
      }
    }
    return null;
  }
  if (base === 'pyproject.toml' || base === 'cargo.toml') {
    const stripStrings = (line) => line
      .replace(/"(?:\\.|[^"\\])*"/g, '""')
      .replace(/'[^']*'/g, "''");
    let depth = 0;
    let triple = null;
    let sawCargoRoot = false;
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (triple) {
        if (trimmed.includes(triple)) triple = null;
        continue;
      }
      if (depth > 0) {
        for (const ch of stripStrings(trimmed)) {
          if (ch === '[' || ch === '{') depth += 1;
          if (ch === ']' || ch === '}') depth -= 1;
        }
        continue;
      }
      if (!trimmed || trimmed.startsWith('#')) continue;
      const bare = stripStrings(trimmed).replace(/#.*$/, '').trim();
      if (/^\[\[?[^\]]+\]\]?$/.test(bare)) {
        if (/^\[(package|workspace)\]$/.test(bare)) {
          sawCargoRoot = true;
        }
        continue;
      }
      const key = /^("[^"]+"|'[^']+'|[A-Za-z0-9_-]+)/.source;
      const assign = new RegExp('^' + key +
        '(\\s*\\.\\s*' + key + ')*\\s*=\\s*(\\S.*)$').exec(trimmed);
      if (!assign) return 'line is not a table header or key = value';
      const value = assign[assign.length - 1];
      const tripleMatch = /^("""|''')/.exec(value);
      if (tripleMatch &&
          value.indexOf(tripleMatch[1], 3) === -1) {
        triple = tripleMatch[1];
        continue;
      }
      for (const ch of stripStrings(value)) {
        if (ch === '[' || ch === '{') depth += 1;
        if (ch === ']' || ch === '}') depth -= 1;
      }
      if (depth < 0) return 'unbalanced brackets';
    }
    if (triple || depth > 0) return 'unbalanced brackets or string';
    if (base === 'cargo.toml' && !sawCargoRoot) {
      return 'no [package] or [workspace] table';
    }
    return null;
  }
  if (base === 'go.mod') {
    let inBlock = false;
    let sawModule = false;
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.replace(/\/\/.*$/, '').trim();
      if (!trimmed) continue;
      if (inBlock) {
        if (trimmed === ')') { inBlock = false; continue; }
        if (!/^\S+(\s+\S+)*$/.test(trimmed) ||
            /[!{}[\];]/.test(trimmed)) {
          return 'malformed block entry';
        }
        continue;
      }
      const directive = /^(module|go|toolchain|require|replace|exclude|retract|use)\s+(.+)$/
        .exec(trimmed);
      if (!directive) return 'line is not a go.mod directive';
      const [, verb, rest] = directive;
      if (verb === 'module') {
        if (!/^\S+$/.test(rest)) return 'malformed module directive';
        sawModule = true;
      } else if (verb === 'go') {
        if (!/^\d+\.\d+(\.\d+)?$/.test(rest)) {
          return 'malformed go directive';
        }
      } else if (verb === 'toolchain') {
        if (!/^go\d+\.\d+(\.\d+)?$/.test(rest)) {
          return 'malformed toolchain directive';
        }
      } else if (rest === '(') {
        inBlock = true;
      } else if (verb === 'replace') {
        if (!rest.includes('=>')) return 'replace without =>';
      } else if (!/^\S+(\s+\S+)*$/.test(rest) ||
          /[!{}[\];]/.test(rest)) {
        return 'malformed ' + verb + ' directive';
      }
    }
    if (inBlock) return 'unclosed directive block';
    if (!sawModule) return 'no module directive';
    return null;
  }
  return null;
}

function classify(root) {
  if (symlinkedRoot(root)) {
    throw new Invalid('root is a symlink (or traverses one ' +
      'through ..): ' + root + '; refusing to classify ' +
      'through a link. Pass the real directory as --root ' +
      'and re-run.');
  }
  let stat;
  try {
    stat = fs.lstatSync(root);
  } catch (_) {
    throw new Invalid('root not found: ' + root);
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Invalid('root must be a directory: ' + root);
  }
  const { files, gaps } = walk(root);
  const signals = new Map(); // id -> {label, evidence:Set, packs:Set}
  const addSignal = (id, label, packs, evidence) => {
    if (!signals.has(id)) signals.set(id, { label, packs: new Set(), evidence: new Set() });
    const signal = signals.get(id);
    for (const pack of packs) signal.packs.add(pack);
    if (signal.evidence.size < 5) signal.evidence.add(cleanText(evidence));
  };

  for (const file of files) {
    const lower = file.toLowerCase();
    for (const [id, test, packs, label] of FILE_SIGNALS) {
      if (test(lower)) addSignal(id, label, packs, file);
    }
    const base = path.posix.basename(lower);
    for (const [manifest, packs] of TEXT_MANIFESTS) {
      if (base === manifest.toLowerCase()) {
        addSignal('manifest-' + manifest, manifest + ' manifest', packs, file);
      }
    }
  }

  // Text-manifest contents + YAML shape: requirements/pyproject/
  // Gemfile/go.mod/Cargo.toml dependency names route like
  // package.json deps, and a YAML file that is a Kubernetes or
  // compose manifest routes by content, not only by filename.
  // Bounded reads; secret-named files are never read.
  const manifestBases = new Set(TEXT_MANIFESTS.map(([name]) =>
    name.toLowerCase()));
  for (const file of files) {
    const lower = file.toLowerCase();
    const base = path.posix.basename(lower);
    const isManifest = manifestBases.has(base) ||
      /^requirements[-_a-z0-9]*\.txt$/.test(base) ||
      /\.(csproj|fsproj|sln)$/.test(base);
    const isYaml = /\.ya?ml$/.test(base);
    if (!isManifest && !isYaml) continue;
    if (isSecretCitationPath(file)) continue;
    let text;
    let raw;
    try {
      const abs = path.join(root, file);
      if (fs.statSync(abs).size > MAX_MANIFEST_BYTES) {
        gaps.push('manifest exceeds size bound, contents not ' +
          'routed: ' + cleanText(file));
        continue;
      }
      raw = fs.readFileSync(abs, 'utf8');
      text = raw.toLowerCase();
    } catch (_) {
      gaps.push('manifest unreadable, contents not routed: ' +
        cleanText(file));
      continue;
    }
    if (isManifest) {
      const shapeProblem = manifestShapeProblem(base, raw);
      if (shapeProblem) {
        gaps.push('manifest is malformed (' + shapeProblem +
          '), dependencies unknown: ' + cleanText(file));
      }
      if (/^requirements/.test(base)) {
        addSignal('manifest-requirements.txt',
          'requirements.txt manifest', ['review-supply-config'], file);
      }
      for (const [id, names, packs, label] of TEXT_DEP_SIGNALS) {
        // Token boundaries allow / and . around the name:
        // Go module paths (github.com/gin-gonic/gin,
        // github.com/labstack/echo/v4) and dotted group ids
        // carry the dependency name after a slash/dot, and a
        // /vN major suffix follows it. A hyphen still joins
        // a different package name (django-rest is not
        // django), so it stays a joining character.
        const hit = names.find((name) => new RegExp(
          '(^|[^a-z0-9_-])' + name.replace(/[.*+?^${}()|[\]\\]/g,
            '\\$&') + '([^a-z0-9_-]|$)').test(text));
        if (hit) addSignal(id, label, packs, file + ' (dep: ' + hit + ')');
      }
    }
    if (isYaml) {
      if (/^apiversion\s*:/m.test(text) && /^kind\s*:/m.test(text)) {
        addSignal('kubernetes', 'Kubernetes/Helm manifests',
          ['review-supply-config', 'review-insecure-defaults'], file);
      }
      if (/^services\s*:/m.test(text) &&
          /^\s+(image|build)\s*:/m.test(text)) {
        addSignal('compose', 'container/compose definition',
          ['review-supply-config', 'review-insecure-defaults'], file);
      }
    }
  }

  // MCP content signal: an MCP server in src/index.ts (no mcp in
  // the path, SDK vendored or hand-rolled so no dependency
  // signal) used to route nowhere. Bounded source reads,
  // secret-named files never read, evidence is the file only —
  // matched content is never echoed.
  const MCP_CONTENT =
    /\bMcpServer\b|\bFastMCP\b|\bserver\s*\.\s*(?:tool|registerTool)\s*\(|\bregisterTool\s*\(/;
  const SOURCE_EXT =
    /\.(js|mjs|cjs|jsx|ts|tsx|mts|cts|py|go|rs|java|kt|rb|php|cs)$/;
  let sourceBytes = 0;
  let sourceBoundHit = false;
  for (const file of files) {
    const lower = file.toLowerCase();
    if (!SOURCE_EXT.test(lower)) continue;
    if (isSecretCitationPath(file)) continue;
    if (sourceBoundHit) break;
    let text;
    try {
      const abs = path.join(root, file);
      const size = fs.statSync(abs).size;
      if (size > MAX_SOURCE_BYTES) {
        gaps.push('source exceeds content-scan bound, MCP ' +
          'content signal not routed: ' + cleanText(file));
        continue;
      }
      sourceBytes += size;
      if (sourceBytes > MAX_SOURCE_TOTAL_BYTES) {
        sourceBoundHit = true;
        gaps.push('source content-scan total bound reached; ' +
          'MCP content routing is partial');
        break;
      }
      text = fs.readFileSync(abs, 'utf8');
    } catch (_) {
      gaps.push('source unreadable, MCP content signal not ' +
        'routed: ' + cleanText(file));
      continue;
    }
    if (MCP_CONTENT.test(text) ||
        (lower.endsWith('.go') &&
         /(?:mark3labs\/mcp-go|modelcontextprotocol|mcp-go\/|go-sdk\/mcp)/.test(text))) {
      addSignal('mcp-content', 'MCP server/tool registration ' +
        'in source', ['review-integrations', 'review-authz'], file);
    }
    // Content signals: surfaces named only in code (no dep, no
    // telling filename) route to their packs, never nowhere.
    const CONTENT_SIGNALS = [
      ['graphql-content',
        /\bresolvers\s*[:=]|\btype\s+(Query|Mutation)\b|\bgql\s*`|ApolloServer|makeExecutableSchema|GraphQLSchema/,
        ['review-api-surface', 'review-dos', 'review-authz'],
        'GraphQL resolvers/schema in source'],
      ['websocket-content',
        /new\s+WebSocket\b|WebSocketServer|socket\.io|\bio\.on\s*\(\s*['"]connection['"]|ws\.Server/,
        ['review-api-surface', 'review-dos'],
        'WebSocket surface in source'],
      ['stripe-content',
        /\bStripe\s*\(|stripe\.(charges|paymentIntents|checkout|customers|subscriptions)\b|checkout\.sessions\.create|(?:require\s*\(|from\s+|import\s+)['"]stripe['"]/,
        ['review-business-logic', 'review-api-surface'],
        'Stripe/payment calls in source'],
      ['paypal-content',
        /\bpaypal\s*\.\s*orders\b|@paypal\/checkout-server-sdk|paypal\.checkout\b/,
        ['review-business-logic', 'review-api-surface'],
        'PayPal payment calls in source'],
      ['jwt-content',
        /\bjwt\.(verify|decode)\s*\(|jsonwebtoken|jwtVerify\s*\(|verifyToken\s*\(/,
        ['review-authz'], 'JWT verification/decoding in source'],
      ['passport-content',
        /\bpassport\.authenticate\s*\(|passport-local|passport-jwt/,
        ['review-authz'], 'Passport authentication in source'],
      ['oauth-client-content',
        /\bOAuth2Client\b|google-auth-library|oauth2client/i,
        ['review-authz', 'review-integrations'],
        'OAuth2 client in source'],
      ['prisma-content',
        /\bPrismaClient\b|\bprisma\.[A-Za-z_$][\w$]*\.(findMany|findUnique|findFirst|create|update|delete|upsert)\b|@prisma\/client/,
        ['db-a-plus', 'review-authz'],
        'Prisma data access in source'],
      ['mongoose-content',
        /\bmongoose\.(connect|model|Schema)\b|(?:require\s*\(|from\s+|import\s+)['"]mongoose['"]/,
        ['db-a-plus', 'review-injection',
          'review-insecure-defaults'],
        'Mongoose data access in source'],
      ['sqs-content',
        /\bsqs\s*\.\s*sendMessage\b|\bSendMessageCommand\b|new\s+SQS(?:Client)?\b|@aws-sdk\/client-sqs/,
        ['review-business-logic', 'review-dos'],
        'SQS queue messaging in source'],
      ['gemini-content',
        /GoogleGenerativeAI|@google\/generative-ai|generativelanguage|\bgemini-[\w.-]+|ai\.models\.generateContent/,
        ['review-integrations', 'review-privacy-ops'],
        'Gemini/LLM calls in source'],
      ['sql-content',
        /\b(SELECT\s+[\s\S]{0,200}?\sFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b|\b(pool|db|client|connection)\.query\s*\(/,
        ['db-a-plus', 'review-injection'], 'SQL queries in source'],
      ['upload-content',
        /\bmulter\s*\(|upload\.(single|array|fields)\s*\(|busboy\s*\(|formidable\s*\(/,
        ['review-injection', 'review-dos'],
        'file-upload handling in source'],
      ['queue-content',
        /\.consume\s*\(|queue\.process\s*\(|new\s+Worker\s*\(|channel\.consume|consumer\.subscribe|createQueue\s*\(/,
        ['review-business-logic', 'review-dos'],
        'queue consumption in source'],
      ['llm-content',
        /chat\.completions\.create|anthropic\.messages|openai\.(chat|responses)|generateText\s*\(|llm\.invoke\s*\(|messages\.create\s*\(/,
        ['review-integrations', 'review-privacy-ops'],
        'LLM calls in source'],
      // SDK surfaces named only in code (no manifest dep, no
      // telling filename): password hashing, browser payments,
      // LLM/BaaS clients, queues/cache, GraphQL execution and
      // messaging providers route to their packs.
      ['bcrypt-content',
        /\bbcrypt\s*\.\s*(hash|compare|genSalt)\s*\(|(?:require\s*\(|from\s+|import\s+)['"]bcrypt(?:js)?['"]/,
        ['review-authz'], 'bcrypt password hashing in source'],
      ['stripe-js-content',
        /@stripe\/stripe-js|\bloadStripe\s*\(/,
        ['review-business-logic', 'review-frontend'],
        'Stripe.js browser payments in source'],
      ['openai-content',
        /\bnew\s+OpenAI\s*\(|(?:require\s*\(|from\s+|import\s+)['"]openai['"]/,
        ['review-integrations', 'review-privacy-ops'],
        'OpenAI client in source'],
      ['anthropic-content',
        /\bnew\s+Anthropic\s*\(|@anthropic-ai\/sdk|(?:require\s*\(|from\s+|import\s+)['"]anthropic['"]/,
        ['review-integrations', 'review-privacy-ops'],
        'Anthropic client in source'],
      ['supabase-content',
        /@supabase\/supabase-js|\bsupabase\s*\.\s*(from|auth|storage|rpc)\b/,
        ['db-a-plus', 'review-authz'],
        'Supabase data/auth access in source'],
      ['firebase-content',
        /(?:require\s*\(|from\s+|import\s+)['"]firebase(?:\/[a-z-]+)?['"]|\binitializeApp\s*\(\s*firebase|\bfirebase\s*\.\s*(auth|firestore|database)\b/,
        ['review-integrations', 'db-a-plus', 'review-authz'],
        'Firebase client in source'],
      ['kafkajs-content',
        /\bnew\s+Kafka\s*\(|(?:require\s*\(|from\s+|import\s+)['"]kafkajs['"]/,
        ['review-business-logic', 'review-dos'],
        'Kafka messaging in source'],
      ['redis-content',
        /(?:require\s*\(|from\s+|import\s+)['"](?:redis|ioredis)['"]|\bnew\s+Redis\s*\(|\bcreateClient\s*\(\s*\{[^}]*\bredis/i,
        ['review-dos', 'review-insecure-defaults'],
        'Redis client in source'],
      ['graphql-exec-content',
        /(?:require\s*\(|from\s+|import\s+)['"]graphql['"]|\bgraphql\s*\(\s*\{/,
        ['review-api-surface', 'review-dos', 'review-authz'],
        'GraphQL execution in source'],
      ['twilio-content',
        /(?:require\s*\(|from\s+|import\s+)['"]twilio['"]|\btwilio\s*\.\s*(messages|calls)\b/,
        ['review-integrations', 'review-privacy-ops'],
        'Twilio messaging in source'],
      ['sendgrid-content',
        /@sendgrid\/mail|\bsgMail\s*\.\s*(send|setApiKey)\b/,
        ['review-integrations', 'review-privacy-ops'],
        'SendGrid mail in source'],
    ];
    for (const [id, pattern, packs, label] of CONTENT_SIGNALS) {
      if (pattern.test(text)) addSignal(id, label, packs, file);
    }
  }

  // Unclassified surfaces: unknown code/config/binary files beside
  // routed code are named gaps, complete:false — never silently
  // ignored while the routed stack reads complete.
  const INERT_EXT = new Set(['.md', '.markdown', '.txt', '.rst',
    '.adoc', '.csv', '.tsv', '.lock', '.png', '.jpg', '.jpeg',
    '.gif', '.webp', '.ico', '.bmp', '.tif', '.tiff', '.avif',
    '.heic', '.heif', '.woff', '.woff2', '.ttf', '.otf', '.eot',
    '.mp3', '.wav', '.ogg', '.gitignore', '.gitattributes',
    '.editorconfig', '.npmignore', '.dockerignore']);
  const INERT_NAMES = new Set(['license', 'licence', 'notice',
    'readme', 'changelog', 'authors', 'contributors', 'codeowners',
    '.gitignore', '.gitattributes', '.editorconfig', '.npmignore',
    '.dockerignore', 'gemfile', 'rakefile', 'procfile', 'vagrantfile',
    'justfile', 'makefile', 'dockerfile', 'containerfile',
    'jenkinsfile', 'pipfile']);
  for (const file of files) {
    const lower = file.toLowerCase();
    const base = path.posix.basename(lower);
    const ext = path.posix.extname(base);
    if (INERT_EXT.has(ext) || INERT_NAMES.has(base) ||
        base.startsWith('readme') || base.startsWith('license')) {
      continue;
    }
    const routed = FILE_SIGNALS.some(([, test]) => test(lower)) ||
      manifestBases.has(base) || base === 'package.json' ||
      /^requirements[-_a-z0-9]*\.txt$/.test(base) ||
      /\.(csproj|fsproj|sln|gradle)$/.test(base) ||
      /(^|\/)\.env(\.|$)/.test(lower);
    if (!routed) {
      gaps.push('unclassified surface not routed: ' + cleanText(file) +
        ' (unknown code/config/binary type; route manually)');
    }
  }

  // package.json: dependency names only. A malformed manifest is a
  // named gap, never silently treated as "no dependencies".
  for (const file of files.filter((f) => path.posix.basename(f) === 'package.json')) {
    if (isSecretCitationPath(file)) continue;
    const abs = path.join(root, file);
    let parsed;
    try {
      if (fs.statSync(abs).size > MAX_MANIFEST_BYTES) {
        gaps.push('manifest exceeds size bound, not parsed: ' + cleanText(file));
        continue;
      }
      parsed = parseJsonStrict(fs.readFileSync(abs, 'utf8'));
    } catch (_) {
      gaps.push('manifest is not valid JSON, dependencies unknown: ' + cleanText(file));
      continue;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      gaps.push('manifest is not a JSON object, dependencies unknown: ' +
        cleanText(file));
      continue;
    }
    const depNames = [];
    let malformedField = false;
    for (const field of ['dependencies', 'devDependencies',
        'peerDependencies', 'optionalDependencies']) {
      if (parsed[field] === undefined) continue;
      if (!parsed[field] || typeof parsed[field] !== 'object' ||
          Array.isArray(parsed[field])) {
        malformedField = true;
        continue;
      }
      depNames.push(...Object.keys(parsed[field]));
    }
    for (const field of ['bundledDependencies', 'bundleDependencies']) {
      if (Array.isArray(parsed[field])) {
        depNames.push(...parsed[field].filter(
          (name) => typeof name === 'string'));
      } else if (parsed[field] !== undefined) malformedField = true;
    }
    if (malformedField) {
      gaps.push('manifest dependency field has wrong shape, ' +
        'dependencies partly unknown: ' + cleanText(file));
    }
    const deps = new Set(depNames);
    if (deps.size > 0) {
      addSignal('node-manifest', 'Node manifest with dependencies',
        ['review-supply-config'], file);
    }
    for (const [id, names, packs, label] of DEP_SIGNALS) {
      const hit = names.find((name) => deps.has(name));
      if (hit) addSignal(id, label, packs, file + ' (dep: ' + hit + ')');
    }
  }

  const routed = new Map(); // pack -> reasons[]
  for (const [pack, def] of Object.entries(PACKS)) {
    if (def.always) routed.set(pack, ['always: orchestration and coverage honesty']);
  }
  for (const [id, signal] of [...signals.entries()].sort()) {
    for (const pack of [...signal.packs].sort()) {
      if (!routed.has(pack)) routed.set(pack, []);
      routed.get(pack).push(id + ' (' + signal.label + ')');
    }
  }

  const matrix = Object.keys(PACKS).sort().map((pack) => ({
    pack,
    selected: routed.has(pack),
    reasons: routed.get(pack) || [],
    covers: PACKS[pack].covers,
    doesntCover: PACKS[pack].doesntCover,
    ...(routed.has(pack) ? {} : {
      note: 'no signal in this tree; absence of signal is not absence of surface — route manually if the surface exists',
    }),
  }));

  const signalList = [...signals.entries()].sort().map(([id, signal]) => ({
    id,
    label: signal.label,
    evidence: [...signal.evidence].sort(),
    packs: [...signal.packs].sort(),
  }));

  // Gap list is bounded: breadth blowups (thousands of symlinks
  // or unclassified files) summarize instead of flooding.
  const capGaps = (list) => list.length <= MAX_GAPS ? list
    : [...list.slice(0, MAX_GAPS - 1),
      '... and ' + (list.length - (MAX_GAPS - 1)) +
      ' more gap(s) suppressed (gap bound ' + MAX_GAPS +
      '); classification is partial'];
  if (files.length === 0) gaps.push('zero files inspected');
  if (signalList.length === 0 && files.length > 0) {
    gaps.push('no stack signals detected; routing would be a guess');
  }

  return {
    root: cleanText(path.basename(path.resolve(root))),
    filesInspected: files.length,
    signals: signalList,
    packs: matrix.filter((m) => m.selected).map((m) => m.pack),
    matrix,
    gaps: capGaps([...new Set(gaps)].sort()),
    complete: gaps.length === 0,
  };
}

function renderText(report) {
  const lines = [
    'stack-classify: ' + report.filesInspected + ' files, ' +
      report.signals.length + ' signals, packs: ' + report.packs.join(', '),
  ];
  for (const signal of report.signals) {
    lines.push('  signal ' + signal.id + ' — ' + signal.label +
      ' [' + signal.evidence.join(', ') + ']');
  }
  lines.push('covers / doesn\'t-cover matrix:');
  for (const row of report.matrix) {
    lines.push('  ' + (row.selected ? '[x] ' : '[ ] ') + row.pack);
    lines.push('      covers: ' + row.covers.join('; '));
    lines.push('      doesn\'t cover: ' + row.doesntCover.join('; '));
    if (row.reasons.length > 0) lines.push('      routed by: ' + row.reasons.join(', '));
    if (row.note) lines.push('      note: ' + row.note);
  }
  for (const gap of report.gaps) lines.push('  gap: ' + gap);
  if (!report.complete) lines.push('INCOMPLETE: classification has gaps; do not treat unselected packs as covered.');
  return lines.join('\n');
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-stack-'));
  const checks = [];
  const check = (name, condition) => checks.push({ name, ok: Boolean(condition) });
  const write = (rel, body) => {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, body);
  };

  write('package.json', JSON.stringify({
    dependencies: { express: '1', mongoose: '1', react: '1', stripe: '1' },
  }));
  write('src/app.ts', 'export {};\n');
  write('src/components/Card.tsx', 'export {};\n');
  write('src/auth/session.ts', 'export {};\n');
  write('.github/workflows/ci.yml', 'name: ci\n');
  write('Dockerfile', 'FROM node\n');
  write('.env', 'EXAMPLE=not-a-real-value\n');
  write('tests/app.test.ts', '// test\n');
  const report = classify(root);
  check('node stack classified complete', report.complete);
  for (const pack of ['review-audit-process', 'review-authz', 'review-injection',
    'review-api-surface', 'db-a-plus', 'review-frontend', 'review-supply-config',
    'review-insecure-defaults', 'review-business-logic', 'review-assurance']) {
    check('routes to ' + pack, report.packs.includes(pack));
  }
  check('matrix names blind spots',
    report.matrix.every((row) => row.covers.length > 0 && row.doesntCover.length > 0));
  check('unselected pack carries caveat',
    report.matrix.filter((row) => !row.selected)
      .every((row) => typeof row.note === 'string'));
  check('env contents never in evidence',
    !JSON.stringify(report).includes('not-a-real-value'));
  check('deterministic', JSON.stringify(classify(root)) === JSON.stringify(report));

  const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-stack-empty-'));
  const emptyReport = classify(empty);
  check('empty tree is incomplete', !emptyReport.complete &&
    emptyReport.gaps.some((g) => g.includes('zero files')));

  const unknown = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-stack-unknown-'));
  fs.writeFileSync(path.join(unknown, 'notes.txt'), 'hello\n');
  const unknownReport = classify(unknown);
  check('no-signal tree is incomplete, not clean', !unknownReport.complete &&
    unknownReport.gaps.some((g) => g.includes('no stack signals')));

  const broken = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-stack-broken-'));
  fs.writeFileSync(path.join(broken, 'package.json'), '{not json');
  fs.writeFileSync(path.join(broken, 'index.js'), '// x\n');
  const brokenReport = classify(broken);
  check('malformed manifest is a named gap', !brokenReport.complete &&
    brokenReport.gaps.some((g) => g.includes('not valid JSON')));

  let invalidThrew = false;
  try { classify(path.join(root, 'does-not-exist')); } catch (e) { invalidThrew = e instanceof Invalid; }
  check('missing root is invalid', invalidThrew);

  fs.rmSync(root, { recursive: true, force: true });
  fs.rmSync(empty, { recursive: true, force: true });
  fs.rmSync(unknown, { recursive: true, force: true });
  fs.rmSync(broken, { recursive: true, force: true });
  const failed = checks.filter((c) => !c.ok);
  return { ok: failed.length === 0, checks };
}

const USAGE = 'usage: stack-classify.js --root <dir> [--json] | --self-test';

function main(argv) {
  const gated = cliGate(argv, {
    valueFlags: ['--root'], boolFlags: ['--json'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  argv = gated.args;
  let root = null;
  let json = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--self-test' && argv.length === 1) {
      const result = selfTest();
      console.log(JSON.stringify(result, null, 2));
      return result.ok ? 0 : 1;
    }
    if (arg === '--json') json = true;
    else if (arg === '--root') {
      root = argv[i + 1];
      i += 1;
    } else {
      console.error(USAGE);
      return 64;
    }
  }
  if (!root) {
    console.error(USAGE);
    return 64;
  }
  try {
    const report = classify(root);
    console.log(json ? JSON.stringify(report, null, 2) : renderText(report));
    return report.complete ? 0 : 10;
  } catch (error) {
    if (error instanceof Invalid) {
      console.error('stack-classify: invalid: ' + error.message);
      return 64;
    }
    throw error;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { classify, renderText, selfTest, PACKS, Invalid, main, symlinkedRoot };
