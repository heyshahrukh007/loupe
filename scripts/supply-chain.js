#!/usr/bin/env node
'use strict';

// Supply-chain subset check: what the lockfile actually measured,
// separated from narrative risk judgement.
//
//   node scripts/supply-chain.js scan --root <repo>
//        [--lockfile <path>] [--osv <osv.json>]
//        [--boundaries-report <report.json>] [--json]
//   node scripts/supply-chain.js --self-test
//
// Parses package-lock.json (v1/v2/v3) and a documented subset of
// pnpm-lock.yaml itself, zero-dependency, offline. Loupe never
// queries a registry or advisory service: advisories arrive as a
// user-supplied OSV JSON file (produced by the user's own tooling),
// and their absence is a not_inspected gap, never a clean result.
// Install-script signals come from lockfile metadata
// (hasInstallScript / requiresBuild) and, where node_modules is
// present offline, from installed package.json scripts + publisher
// fields (bounded reads, symlinks refused). Publisher concentration
// is measured only from that metadata; without it, it is
// not_inspected, not zero.
//
// Reachability: a package is direct-imported (named by a source
// import/require or a boundaries report's externalDependencies),
// direct-declared (in package.json, not imported), or
// transitive-only. An advisory on a transitive-only package is
// guidance to trace the parent chain, not a finding; an advisory
// on a direct package is flagged for the reachable-path trace.
// "Unused" is never proven by this subset — dynamic loading and
// framework wiring are invisible to it — so nothing is dismissed.
//
// Verdicts: clean | flagged | unassessable. Clean requires measured
// packages > 0, an OSV file supplied, and no flags; zero measured
// refuses clean. Exit codes: 0 clean, 1 flagged, 10 unassessable /
// incomplete (no lockfile, zero measured, advisories not inspected),
// 64 invalid usage/input.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  CONTROL_OR_BIDI, skipDirs, isPlainObject, cliGate, parseJsonStrict,
  CREDENTIAL_URL_SEGMENT, isSecretShapedUrlSegment,
} = require('./lib');

const MAX_LOCK_BYTES = 32 * 1024 * 1024;
const MAX_OSV_BYTES = 16 * 1024 * 1024;
const MAX_PACKAGES = 50000;
const MAX_META = 5000;
const MAX_SOURCE_FILES = 20000;
const SKIP_DIRS = skipDirs('vendor', 'fixtures', '__mocks__');
const SOURCE_EXT = /\.(js|mjs|cjs|jsx|ts|tsx|mts|cts|svelte|vue|mdx|astro)$/i;
const WEB_EXT = /\.(html?|css|scss|sass|less)$/i;
const INSTALL_SCRIPTS = ['preinstall', 'install', 'postinstall',
  'prepare'];

class Invalid extends Error {}

const CREDENTIAL_PAIR_RE = new RegExp(
  '\\b(' + CREDENTIAL_URL_SEGMENT + ')=[^\\s/?#&;]+', 'gi');
const CREDENTIAL_SEGMENT_RE = new RegExp(
  '\\/(' + CREDENTIAL_URL_SEGMENT + ')\\/[^\\s/?#]{8,}', 'gi');

function redactUrl(value) {
  return cleanText(String(value)
    // Userinfo is everything before the LAST @ in the
    // authority: a password containing an unencoded @
    // (https://user:p@ss@host) must not leave its tail
    // readable, and token-only userinfo
    // (https://token@host) is a credential too.
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^\s/?#]*)/gi,
      (whole, scheme, authority) => {
        const at = authority.lastIndexOf('@');
        return at === -1 ? whole
          : scheme + '[redacted]@' + authority.slice(at + 1);
      })
    // Protocol-relative userinfo (//user:pass@host) is the
    // same credential with no scheme to anchor on.
    .replace(/(^|[\s"'=(])(\/\/)([^\s/?#]*)/g,
      (whole, before, slashes, authority) => {
        const at = authority.lastIndexOf('@');
        return at === -1 ? whole
          : before + slashes + '[redacted]@' +
            authority.slice(at + 1);
      })
    // Matrix params (;token=<v>, ;jsessionid=<v>) carry
    // credentials in the path itself: keep the key name,
    // redact every value, like query values below. A bare
    // matrix segment (;secretvalue123) is a value with no
    // name and redacts when secret-shaped.
    .replace(/;([A-Za-z][A-Za-z0-9_-]*)=[^\s;/?#&]*/g,
      ';$1=[redacted]')
    .replace(/;([^\s;/?#&]+)/g, (whole, segment) =>
      segment.length >= 8 && /[A-Za-z]/.test(segment) &&
        /\d/.test(segment) ? ';[redacted]' : whole)
    // Credential pair / keyword segment in the path
    // (/token=<v>, /token/<v>, /auth/<v>, /code/<v>,
    // /state/<v>, ;x-amz-signature=<v>): the value after a
    // credential name is a credential. The name set is the
    // shared CREDENTIAL_URL_SEGMENT (lib.js), aligned with
    // scanner-leads descriptor redaction.
    .replace(CREDENTIAL_PAIR_RE, '$1=[redacted]')
    .replace(CREDENTIAL_SEGMENT_RE, '/$1/[redacted]')
    // Bare token-shaped path segment (/secretvalue123/,
    // /secretvalue123.tgz, a JWT-shaped dotted segment):
    // a token until proven otherwise; dotted file/version
    // segments (express-4.18.2.tgz) stay readable.
    .replace(/\/([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)(?=\/|\?|#|\s|$)/g,
      (whole, segment) =>
        isSecretShapedUrlSegment(segment)
          ? '/[redacted]' : whole)
    // Query/fragment values are credentials too (?token=,
    // ?_authToken=, ?api_key=, #access_token=): keep the key
    // names for diagnosis, redact every value. A bare query
    // segment with no '=' is redacted whole (it may be a token).
    .replace(/([?#])([^\s#]*)/g, (whole, mark, rest) => mark +
      rest.split('&').map((pair) => {
        const eq = pair.indexOf('=');
        if (eq !== -1) return pair.slice(0, eq + 1) + '[redacted]';
        // Bare fragment (git committish #semver:^1, #branch) is
        // not a credential; a secret-shaped bare fragment
        // (#secretvalue123) or a bare query segment may be a
        // token and redacts.
        return mark === '#' &&
          !/^[A-Za-z0-9_-]{20,}$/.test(pair) &&
          !isSecretShapedUrlSegment(pair)
          ? pair : '[redacted]';
      }).join('&'))
    .replace(/\b(Authorization\s*:\s*(?:Basic|Bearer|Digest|Token)\s+)\S+/gi,
      '$1[redacted]')
    .replace(/\bglpat-[A-Za-z0-9_-]{15,}\b/g, '[redacted-token]')
    .replace(/\bnpm_[A-Za-z0-9]{30,}\b/g, '[redacted-token]'));
}

function cleanText(value) {
  return String(value).replace(new RegExp(CONTROL_OR_BIDI.source, 'gu'), '?')
    .slice(0, 300);
}

// A file:/link:/portal: dependency whose path escapes the
// repository root (file:../evil, file:/abs/path) installs
// code from outside the measured tree with no registry
// integrity — a flag, not merely an unmeasured gap, and
// flagged even when the lockfile entry carries no resolved
// URL for the non-registry check to see. A local path inside
// the root (file:./packages/local) stays a gap: unmeasured,
// but inside the tree under review.
function escapingLocalRange(range) {
  const match = /^(?:file|link|portal):(.+)$/i
    .exec(String(range).trim());
  if (!match) return false;
  const target = match[1].trim().replace(/\\/g, '/');
  if (/^(?:\/|~\/?|[A-Za-z]:\/)/.test(target)) return true;
  let depth = 0;
  for (const segment of target.split('/')) {
    if (!segment || segment === '.') continue;
    if (segment === '..') {
      depth -= 1;
      if (depth < 0) return true;
    } else depth += 1;
  }
  return false;
}

// An npm workspace member is locked as a link:true entry
// whose resolved is the in-tree member path
// (node_modules/foo -> packages/foo), beside the member
// entry itself. That is the pnpm workspace/link shape:
// contents inside the tree under review, unmeasured by the
// lockfile (a gap), never a non-registry flag. A link
// resolved outside the tree (../outside, an absolute path,
// a URL) installs unmeasured outside code and still flags.
// A scheme-prefixed spelling of the same in-tree path
// (file:packages/foo, link:packages/foo,
// workspace:packages/foo, portal:packages/foo) is the
// same workspace link, canonicalised to the bare path for
// dedupe and gap wording -- never a non-registry flag or
// a duplicate beside the member entry. A scheme prefix
// over a non-member in-tree path keeps the non-member gap
// wording, and over a traversal/absolute/URL/version-
// range target (file:../outside, file:/abs/path,
// workspace:*) still flags like any outside-tree link.
// A query/fragment/version suffix on the path
// (file:packages/foo?x=1, file:packages/foo#frag,
// workspace:packages/foo@1.0.0 or @^1.0.0) is the same
// link spelled with a suffix, canonicalised to the bare
// path the same way -- a proven member keeps the member
// gap, never a flag or duplicate, and a non-member
// suffix target keeps the non-member gap. The suffix
// never launders the path itself: a traversal/absolute/
// URL target still flags, suffix or not, and a
// non-version @ suffix (packages/foo@bar) is part of
// the path it spells.
function stripLinkSuffix(target) {
  const path = target.split(/[?#]/)[0];
  const slash = path.lastIndexOf('/');
  const segment = path.slice(slash + 1);
  const at = segment.lastIndexOf('@');
  if (at > 0) {
    const suffix = segment.slice(at + 1);
    if (/^(?:\*|latest|v?\d[\w.+-]*|[\^~><=|].*)$/
        .test(suffix)) {
      return path.slice(0, slash + 1 + at);
    }
  }
  return path;
}
function linkTargetPath(resolved) {
  if (!resolved || typeof resolved !== 'string') return null;
  const target = resolved.trim();
  const scheme = /^(?:file|link|portal|workspace):/i
    .exec(target);
  if (scheme) {
    return stripLinkSuffix(
      target.slice(scheme[0].length).trim());
  }
  if (/^[a-z][a-z0-9+.-]*:/i.test(target)) return null;
  return stripLinkSuffix(target);
}
function inTreeLinkTarget(resolved) {
  const target = linkTargetPath(resolved);
  if (!target) return false;
  // A second scheme inside the prefix (file:https://...)
  // is a URL, not an in-tree path.
  if (/^[a-z][a-z0-9+.-]*:/i.test(target)) return false;
  // A version range or glob (workspace:*, workspace:^1)
  // names no path at all; it flags, never a workspace gap.
  if (/[*^~<>=|]/.test(target)) return false;
  // A percent-encoded separator/dot ("%2e%2e/outside",
  // "packages%2f..%2foutside") is not the in-tree path it
  // spells once a downstream decoder runs; it flags like
  // any other outside-tree link, never a workspace gap.
  if (/%(?:2e|2f|5c|00)/i.test(target)) return false;
  return !escapingLocalRange('file:' + target);
}
// Canonical spelling of an in-tree link target, so the
// member dedupe sees one package however the link is
// written: "packages/foo/", "packages//foo",
// "packages/./foo", "packages\\foo", "./packages/foo",
// the scheme-prefixed "file:packages/foo" /
// "link:./packages/foo" / "workspace:packages/foo", and
// the suffixed "file:packages/foo?x=1" /
// "packages/foo#frag" / "workspace:packages/foo@1.0.0"
// are the member at "packages/foo", not a second
// version of it. Returns null when the target escapes
// the tree.
function canonicalLinkTarget(resolved) {
  const target = linkTargetPath(resolved);
  if (target === null) return null;
  const parts = [];
  for (const segment of target
      .replace(/\\/g, '/').split('/')) {
    if (!segment || segment === '.') continue;
    if (segment === '..') {
      if (!parts.length) return null;
      parts.pop();
    } else parts.push(segment);
  }
  return parts.join('/');
}

function readBounded(file, maxBytes, label) {
  let stat;
  try {
    stat = fs.lstatSync(file);
  } catch (_) {
    throw new Invalid(label + ' does not exist: ' + file);
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Invalid(label + ' must be a regular file, not a symlink');
  }
  if (stat.size > maxBytes) {
    throw new Invalid(label + ' exceeds ' + maxBytes + ' bytes');
  }
  const text = fs.readFileSync(file, 'utf8');
  if (CONTROL_OR_BIDI.test(text.replace(/[\n\r\t]/g, ''))) {
    throw new Invalid(label + ' contains control or bidi characters');
  }
  return text;
}

// --- package-lock.json ---
// v2/v3: "packages" map keyed by node_modules path ("" is the root).
// v1: nested "dependencies" tree. Both normalize to
// {name, version, resolved, integrity, dev, hasInstallScript}.
function parsePackageLock(text) {
  let doc;
  try { doc = parseJsonStrict(text); } catch (error) {
    throw new Invalid('package-lock.json is not valid JSON: ' +
      error.message);
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new Invalid('package-lock.json must be a JSON object');
  }
  const packages = [];
  const push = (name, entry, key) => {
    // A malformed entry is invalid input, never silently dropped:
    // dropping node_modules/evil: "x" measured the rest clean.
    if (!name || !isPlainObject(entry)) {
      throw new Invalid('package-lock.json entry for ' +
        (name || '(unnamed)') + ' must be an object; a malformed ' +
        'entry is not measured and must not read clean');
    }
    packages.push({
      name: cleanText(name),
      version: typeof entry.version === 'string'
        ? cleanText(entry.version) : null,
      resolved: typeof entry.resolved === 'string'
        ? cleanText(entry.resolved) : null,
      integrity: typeof entry.integrity === 'string'
        ? entry.integrity : null,
      dev: Boolean(entry.dev),
      hasInstallScript: Boolean(entry.hasInstallScript),
      link: Boolean(entry.link),
      lockPath: typeof key === 'string' ? key : null,
      source: 'package-lock',
    });
  };
  if ('packages' in doc && !isPlainObject(doc.packages)) {
    throw new Invalid('package-lock.json "packages" must be an object');
  }
  if ('dependencies' in doc && !isPlainObject(doc.dependencies)) {
    throw new Invalid(
      'package-lock.json "dependencies" must be an object');
  }
  // Shape-check a v1-style dependencies tree (also the mirrored
  // tree in v2 lockfiles, where "packages" is the measured
  // surface): a malformed entry anywhere is invalid, not dropped.
  const checkDeps = (deps, depth, collect) => {
    if (depth > 50) throw new Invalid('package-lock nesting too deep');
    for (const [name, entry] of Object.entries(deps)) {
      if (collect) push(name, entry, null);
      else if (!isPlainObject(entry)) {
        throw new Invalid('package-lock.json entry for ' + name +
          ' must be an object; a malformed entry is not measured ' +
          'and must not read clean');
      }
      if (entry.dependencies !== undefined) {
        if (!isPlainObject(entry.dependencies)) {
          throw new Invalid('package-lock.json nested ' +
            '"dependencies" for ' + name + ' must be an object');
        }
        checkDeps(entry.dependencies, depth + 1, collect);
      }
    }
  };
  if (isPlainObject(doc.packages)) {
    for (const [key, entry] of Object.entries(doc.packages)) {
      if (!key) {
        if (!isPlainObject(entry)) {
          throw new Invalid(
            'package-lock.json root entry must be an object');
        }
        continue; // root project
      }
      const marker = 'node_modules/';
      const idx = key.lastIndexOf(marker);
      const name = entry && typeof entry.name === 'string'
        ? entry.name
        : idx === -1 ? key : key.slice(idx + marker.length);
      push(name, entry, key);
    }
    if (isPlainObject(doc.dependencies)) {
      checkDeps(doc.dependencies, 0, false);
    }
  } else if (isPlainObject(doc.dependencies)) {
    checkDeps(doc.dependencies, 0, true);
  } else {
    throw new Invalid('package-lock.json has neither "packages" nor ' +
      '"dependencies"; nothing measured');
  }
  // Dedupe an in-tree workspace link against its member
  // entry: node_modules/foo {resolved: packages/foo,
  // link: true} beside packages/foo {name: foo, version}
  // is one workspace package, not two versions of foo.
  // The member carries the link marker so the scan names
  // the unmeasured-contents gap. Only a canonical target
  // that is exactly a same-named member entry dedupes:
  // packages/foo/../../outside, packages/../outside,
  // packages\..\outside (canonical: outside),
  // outside/foo, packages/foo2 and PACKAGES/foo are not
  // the packages/foo member, however in-tree they read,
  // so their link stays and is judged (and worded) as a
  // non-member in-tree link, never an in-tree member.
  const byLockPath = new Map(packages
    .filter((pkg) => pkg.lockPath)
    .map((pkg) => [pkg.lockPath, pkg]));
  return packages.filter((pkg) => {
    if (!pkg.link || !inTreeLinkTarget(pkg.resolved)) return true;
    const canonical = canonicalLinkTarget(pkg.resolved);
    const member = canonical ? byLockPath.get(canonical) : null;
    if (!member || member === pkg || member.name !== pkg.name) {
      return true;
    }
    member.workspaceLink = canonical;
    return false;
  });
}

// --- pnpm-lock.yaml (subset) ---
// Line-based subset: top-level `packages:` / `snapshots:` sections
// whose two-space keys are `name@version:` or `/name@version:`
// (scoped: `@scope/name@version:`), with indented `resolution:
// {integrity: ...}`, `dev: true|false`, and `requiresBuild: true`
// fields, plus importer dependency names under `importers:`.
// Anything outside that shape is ignored and named in limits; this
// is not a YAML parser and does not pretend to be one. Entries the
// subset cannot measure (an unparseable packages/snapshots key, a
// snapshots entry with no packages-section counterpart) are named
// problems the caller turns into gaps — never silently dropped.
function parsePnpmLock(text) {
  const packages = [];
  const problems = [];
  const direct = new Set();
  let section = null;
  let current = null;
  let inDeps = false;
  for (const rawLine of text.split(/\r?\n/)) {
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    const line = rawLine.trim();
    if (indent === 0) {
      section = /^(packages|snapshots|importers):$/.test(line)
        ? line.slice(0, -1) : null;
      current = null;
      inDeps = false;
      continue;
    }
    if (section === 'importers') {
      if (/^(dependencies|devDependencies|optionalDependencies):$/
        .test(line)) { inDeps = true; continue; }
      if (inDeps && indent === 6) {
        const name = line.replace(/:$/, '').replace(/^['"]|['"]$/g, '');
        if (/^(@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i.test(name)) direct.add(name);
      } else if (indent <= 4 && !/^(specifier|version):/.test(line)) {
        inDeps = /^(dependencies|devDependencies|optionalDependencies):$/
          .test(line);
      }
      continue;
    }
    if (section !== 'packages' && section !== 'snapshots') continue;
    if (indent === 2) {
      const key = line.replace(/:$/, '').replace(/^['"]|['"]$/g, '');
      const match = /^\/?((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)@([^(@\s]+)(?:\(.*\))?$/i
        .exec(key);
      current = match ? {
        name: cleanText(match[1]),
        version: cleanText(match[2]),
        resolved: null,
        integrity: null,
        dev: false,
        hasInstallScript: false,
        source: 'pnpm-lock',
      } : null;
      if (!current) {
        problems.push('pnpm-lock ' + section + ' entry "' +
          cleanText(key) + '" is outside the measured subset ' +
          'shape; it was not measured');
      } else if (section === 'packages') packages.push(current);
      else if (section === 'snapshots') {
        // snapshots duplicate packages in newer lockfiles; only use
        // them when no packages section was measured.
        current.snapshotOnly = true;
        packages.push(current);
      }
      continue;
    }
    if (!current) continue;
    const integrity = /integrity:\s*['"]?([^'"},\s]+)/.exec(line);
    if (integrity) current.integrity = integrity[1];
    // Non-registry resolution sources: resolution: {tarball: <url>},
    // {type: git, repo: <url>, commit: ...}, {directory: <path>},
    // or the same keys on following indented lines. Recorded as
    // `resolved` so the non-registry flag below sees them exactly
    // like a package-lock resolved URL (a registry tarball URL
    // stays clean; anything else flags).
    const resolution = /(?:tarball|repo|directory)\s*:\s*['"]?([^'"},\s]+)/
      .exec(line);
    if (resolution && /resolution\s*:|tarball\s*:|repo\s*:|directory\s*:/.test(line)) {
      current.resolved = cleanText(resolution[1]);
    } else if (/\btype\s*:\s*['"]?(git|directory)\b/.test(line) &&
        /resolution\s*:/.test(line) && !current.resolved) {
      current.resolved = /git/.test(line) ? 'git:' : 'directory:';
    }
    if (/^dev:\s*true$/.test(line)) current.dev = true;
    if (/^requiresBuild:\s*true$/.test(line)) {
      current.hasInstallScript = true;
    }
  }
  // Merge snapshot facts (requiresBuild/integrity/dev) into the
  // packages-section entries instead of dropping them: in newer
  // lockfiles requiresBuild lives only under snapshots.
  const byKey = new Map();
  for (const pkg of packages) {
    if (!pkg.snapshotOnly) byKey.set(pkg.name + '@' + pkg.version, pkg);
  }
  for (const pkg of packages) {
    if (!pkg.snapshotOnly) continue;
    const target = byKey.get(pkg.name + '@' + pkg.version);
    if (target) {
      target.hasInstallScript = target.hasInstallScript ||
        pkg.hasInstallScript;
      target.integrity = target.integrity || pkg.integrity;
      target.resolved = target.resolved || pkg.resolved;
      target.dev = target.dev || pkg.dev;
    } else if (byKey.size > 0) {
      // A snapshots-only entry beside a measured packages section
      // (workspace/link package, stale lockfile, or a package the
      // subset misread) used to be filtered out and the rest read
      // clean. Name it as a gap instead.
      problems.push('pnpm-lock snapshots entry ' + pkg.name + '@' +
        pkg.version + ' has no packages-section counterpart; it ' +
        'is not measured');
    }
  }
  const measured = packages.some((pkg) => !pkg.snapshotOnly)
    ? packages.filter((pkg) => !pkg.snapshotOnly)
    : packages;
  for (const pkg of measured) delete pkg.snapshotOnly;
  // Dedupe identical name@version (packages + snapshots overlap).
  const seen = new Set();
  const deduped = measured.filter((pkg) => {
    const key = pkg.name + '@' + pkg.version;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return { packages: deduped, direct: [...direct], problems };
}

// --- OSV advisory ingestion (user-supplied JSON, never network) ---
// Accepts {vulns: [...]}, a bare array, or querybatch
// {results: [{vulns: [...]}]}. A vuln matches a package by affected
// package name, narrowed by an explicit versions list or by simple
// introduced/fixed semver events when present.
function parseOsv(text) {
  let doc;
  try { doc = parseJsonStrict(text); } catch (error) {
    throw new Invalid('OSV file is not valid JSON: ' + error.message);
  }
  let vulns = [];
  if (Array.isArray(doc)) vulns = doc;
  else if (doc && Array.isArray(doc.vulns)) vulns = doc.vulns;
  else if (doc && Array.isArray(doc.results)) {
    for (const result of doc.results) {
      if (!result || !Array.isArray(result.vulns)) {
        throw new Invalid('OSV results entry has no vulns array');
      }
      vulns.push(...result.vulns);
    }
  } else {
    throw new Invalid('OSV file must be {vulns: [...]}, an array, or ' +
      '{results: [{vulns: [...]}]}');
  }
  if (vulns.length > 20000) throw new Invalid('OSV file has too many vulns');
  if (vulns.some((vuln) => !vuln || typeof vuln !== 'object')) {
    throw new Invalid('OSV vuln entry is not an object');
  }
  return vulns
    .map((vuln) => ({
      id: cleanText(vuln.id || 'unknown'),
      aliases: Array.isArray(vuln.aliases)
        ? vuln.aliases.map(cleanText) : [],
      affected: (Array.isArray(vuln.affected) &&
          vuln.affected.length ? vuln.affected : [null])
        .map((entry) => ({
          name: entry && entry.package && typeof entry.package.name ===
            'string' ? entry.package.name.trim().toLowerCase() : null,
          ecosystem: entry && entry.package &&
            typeof entry.package.ecosystem === 'string'
            ? entry.package.ecosystem : null,
          versions: entry && Array.isArray(entry.versions)
            ? [...new Set(entry.versions.map((version) =>
                normalizeVersion(version) ||
                String(version).trim()))]
            : entry && entry.versions !== undefined ? 'malformed'
            : null,
          // Non-array ranges (an object, a string) are malformed,
          // not absent: undecidable, never clean — same rule as
          // malformed versions above.
          ranges: entry && Array.isArray(entry.ranges)
            ? entry.ranges.map((range) => ({
              type: range && typeof range.type === 'string'
                ? range.type : null,
              events: range && Array.isArray(range.events)
                ? range.events : 'malformed',
            }))
            : entry && entry.ranges !== undefined ? 'malformed'
            : [],
        })),
    }));
}

// Version spellings normalize symmetrically on both sides of
// every comparison: v1.0.0, 1.0, and 1 are the same version as
// 1.0.0 (an OSV versions list ['1.0.0'] must match a lockfile
// 1.0, and a range bound v2.0 must bound 2.0.0). Anything that
// is not semver-shaped after normalization stays undecidable,
// never provably safe.
function normalizeVersion(version) {
  const match = /^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/
    .exec(String(version || '').trim());
  if (!match) return null;
  // Numeric prerelease identifiers normalize too: alpha.01 is
  // alpha.1 on both sides (OSV list and lockfile alike), or the
  // same version spelled two ways reads as two versions.
  const prerelease = match[4] ? match[4].split('.').map((part) =>
    /^\d+$/.test(part) ? part.replace(/^0+(?=\d)/, '') : part)
    .join('.') : null;
  return [match[1], match[2] || '0', match[3] || '0']
    .map((part) => part.replace(/^0+(?=\d)/, '')).join('.') +
    (prerelease ? '-' + prerelease : '');
}

function semverParts(version) {
  const normalized = normalizeVersion(version);
  if (!normalized) return null;
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-(.+))?$/.exec(normalized);
  return {
    // Core components stay strings (normalized: no leading zeros):
    // Number() collapses distinct huge components
    // (10000000000000000001 vs ...02 both round to 1e19), so a
    // fixed-in version could compare equal to a vulnerable one.
    core: match.slice(1, 4),
    prerelease: match[4] ? match[4].split('.') : null,
  };
}
function semverCompare(a, b) {
  const pa = semverParts(a);
  const pb = semverParts(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i += 1) {
    if (pa.core[i] !== pb.core[i]) {
      // String-wise numeric compare, like prerelease identifiers:
      // longer (no leading zeros) is larger, then lexicographic.
      if (pa.core[i].length !== pb.core[i].length) {
        return pa.core[i].length < pb.core[i].length ? -1 : 1;
      }
      return pa.core[i] < pb.core[i] ? -1 : 1;
    }
  }
  // Prerelease ordering: 2.0.0-beta.1 < 2.0.0; numeric identifiers
  // compare numerically and rank below alphanumeric ones; a shorter
  // identifier list ranks below a longer one it prefixes.
  if (!pa.prerelease && !pb.prerelease) return 0;
  if (!pa.prerelease) return 1;
  if (!pb.prerelease) return -1;
  const length = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < length; i += 1) {
    if (i >= pa.prerelease.length) return -1;
    if (i >= pb.prerelease.length) return 1;
    const xa = pa.prerelease[i];
    const xb = pb.prerelease[i];
    if (xa === xb) continue;
    const na = /^\d+$/.test(xa);
    const nb = /^\d+$/.test(xb);
    if (na && nb) {
      // Equal numeric value spelled differently (01 vs 1) is
      // equal, not greater in both directions (antisymmetry).
      const va = xa.replace(/^0+(?=\d)/, '');
      const vb = xb.replace(/^0+(?=\d)/, '');
      if (va.length !== vb.length) return va.length < vb.length ? -1 : 1;
      if (va !== vb) return va < vb ? -1 : 1;
      continue;
    }
    if (na !== nb) return na ? -1 : 1;
    return xa < xb ? -1 : 1;
  }
  return 0;
}

// true = version is affected, false = provably not, null = the
// subset cannot decide (non-semver, exotic range) — undecidable is
// reported, never treated as safe.
function rangeMatches(range, version) {
  if (!range || range.events === 'malformed' ||
      !Array.isArray(range.events)) return null;
  if (range.type && range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') {
    return null; // GIT and friends: undecidable in this subset
  }
  if (!version || !semverParts(version)) return null;
  // Evaluate events in order: introduced/fixed can repeat (a vuln
  // fixed in 1.0.0 and reintroduced in 2.0.0 affects 2.5.0).
  // Unknown until an event decides: a range naming only
  // {fixed: 2.0.0} or only {last_affected: 2.0.0} affects versions
  // before that bound (introduced defaults to the beginning), so
  // initialising to false would call 1.0.0 provably safe.
  let affected = null;
  let sawEvent = false;
  for (const event of range.events) {
    if (!isPlainObject(event)) return null;
    if (typeof event.introduced === 'string') {
      sawEvent = true;
      if (event.introduced === '0') affected = true;
      else {
        const cmp = semverCompare(version, event.introduced);
        if (cmp === null) return null;
        if (cmp >= 0) affected = true;
        else if (affected === null) affected = false;
      }
    } else if (typeof event.fixed === 'string') {
      sawEvent = true;
      const cmp = semverCompare(version, event.fixed);
      if (cmp === null) return null;
      if (cmp >= 0) affected = false;
      else if (affected === null) affected = true;
    } else if (typeof event.last_affected === 'string') {
      sawEvent = true;
      const cmp = semverCompare(version, event.last_affected);
      if (cmp === null) return null;
      if (cmp > 0) affected = false;
      else if (affected === null) affected = true;
    } else if (typeof event.limit === 'string') {
      sawEvent = true;
      const cmp = semverCompare(version, event.limit);
      if (cmp === null) return null;
      if (cmp >= 0) affected = false;
      else if (affected === null) affected = true;
    }
  }
  return sawEvent ? affected : null;
}

const KNOWN_ECOSYSTEMS = new Set([
  'pypi', 'go', 'maven', 'nuget', 'rubygems', 'crates.io',
  'packagist', 'pub', 'hex', 'hackage', 'cran', 'bitnami', 'linux',
  'debian', 'alpine', 'ubuntu', 'red hat', 'opensuse', 'oss-fuzz',
  'ghc', 'swifturl', 'conan center', 'julia', 'android', 'gitlab',
  'github actions', 'homebrew', 'opam', 'r', 'rocky linux',
  'suse', 'wolfi', 'chainguard', 'mageia', 'photon os', 'alma linux',
]);

function osvMatches(vuln, pkg) {
  let undecidable = false;
  for (const affected of vuln.affected) {
    if (!affected.name) { undecidable = true; continue; }
    if (affected.name !== pkg.name.trim().toLowerCase()) continue;
    // Ecosystem is identity: a PyPI "requests" advisory says nothing
    // about npm "requests". Trim/case-normalize first ("npm " is
    // npm, not a foreign ecosystem to skip clean); a missing or
    // unrecognised ecosystem is undecidable, never a clean skip.
    const ecosystem = typeof affected.ecosystem === 'string'
      ? affected.ecosystem.trim().toLowerCase() : '';
    if (!ecosystem) { undecidable = true; continue; }
    if (ecosystem !== 'npm') {
      if (KNOWN_ECOSYSTEMS.has(ecosystem)) continue;
      undecidable = true;
      continue;
    }
    if (affected.versions === 'malformed' ||
        (affected.versions && !pkg.version)) {
      undecidable = true;
    } else if (affected.versions && pkg.version) {
      if (affected.versions.includes(
          normalizeVersion(pkg.version) || pkg.version)) return true;
      if (!normalizeVersion(pkg.version)) undecidable = true;
      if (affected.versions.some((version) =>
          !semverParts(version))) {
        undecidable = true;
      }
    }
    if (affected.ranges === 'malformed') {
      undecidable = true;
      continue;
    }
    if (!affected.ranges.length) {
      if (!affected.versions || affected.versions === 'malformed' ||
          !affected.versions.length || !pkg.version) {
        undecidable = true;
      }
      continue;
    }
    for (const range of affected.ranges) {
      const result = rangeMatches(range, pkg.version);
      if (result === true) return true;
      if (result === null) undecidable = true;
    }
  }
  return undecidable ? null : false;
}

// --- Offline installed metadata (node_modules package.json) ---
function installedMetadata(root, packages) {
  const meta = new Map();
  const base = path.join(root, 'node_modules');
  try {
    if (fs.lstatSync(base).isSymbolicLink()) return meta;
  } catch (_) {
    return meta;
  }
  const versionsByName = new Map();
  for (const pkg of packages) {
    if (!versionsByName.has(pkg.name)) versionsByName.set(pkg.name, new Set());
    if (pkg.version) versionsByName.get(pkg.name).add(pkg.version);
  }
  const names = [...versionsByName.keys()].slice(0, MAX_META);
  for (const name of names) {
    if (!/^(@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i.test(name)) continue;
    // No dot segments: ../@../.. must not escape node_modules.
    if (name.split('/').some((part) =>
      part === '.' || part === '..' || part.startsWith('.'))) continue;
    const file = path.join(base, ...name.split('/'), 'package.json');
    try {
      // Scoped-dir symlinks are not followed either.
      let current = base;
      let symlinked = false;
      for (const part of name.split('/')) {
        current = path.join(current, part);
        if (fs.lstatSync(current).isSymbolicLink()) symlinked = true;
      }
      if (symlinked) continue;
      const stat = fs.lstatSync(file);
      if (stat.isSymbolicLink() || !stat.isFile() ||
          stat.size > 1024 * 1024) continue;
      const doc = parseJsonStrict(fs.readFileSync(file, 'utf8'));
      // Metadata for a different name/version than the lockfile
      // measured is not evidence about the measured package: a
      // stale node_modules tree must not satisfy publisher or
      // install-script measurement. Ignored here, so the
      // publisher gap names it not_inspected instead.
      if (!doc || typeof doc !== 'object' ||
          (typeof doc.name === 'string' && doc.name !== name) ||
          typeof doc.version !== 'string' ||
          !versionsByName.get(name).has(doc.version)) continue;
      const scripts = doc && doc.scripts && typeof doc.scripts === 'object'
        ? INSTALL_SCRIPTS.filter((key) => typeof doc.scripts[key] ===
          'string') : [];
      let publisher = null;
      const person = (value) => {
        if (typeof value === 'string') return value.split('<')[0].trim();
        if (value && typeof value.name === 'string') return value.name;
        return null;
      };
      if (Array.isArray(doc.maintainers) && doc.maintainers.length) {
        publisher = person(doc.maintainers[0]);
      }
      if (!publisher) publisher = person(doc.author);
      meta.set(name, {
        installScripts: scripts,
        publisher: publisher ? cleanText(publisher) : null,
        version: typeof doc.version === 'string' ? doc.version : null,
      });
    } catch (_) { /* unreadable metadata is absent, not zero */ }
  }
  return meta;
}

// --- Import reachability (source specifiers + boundaries report) ---
// Every bound here is a named gap when hit: a capped walk that
// silently stops reads as "nothing imports the flagged package".
function importedPackages(root, maxFiles = MAX_SOURCE_FILES) {
  const imported = new Set();
  const gaps = [];
  let files = 0;
  let capHit = false;
  let depthHit = 0;
  let oversized = 0;
  let unreadable = 0;
  const examples = { oversized: [], unreadable: [], depth: [],
    symlinked: [], external: [] };
  let external = 0;
  let symlinked = 0;
  const note = (kind, absolute) => {
    if (examples[kind].length < 3) {
      examples[kind].push(cleanText(path.relative(root, absolute)));
    }
  };
  const walk = (dir, depth = 0) => {
    if (depth > 100) {
      depthHit += 1;
      note('depth', dir);
      return;
    }
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
    catch (_) {
      unreadable += 1;
      note('unreadable', dir);
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        // A symlinked source file/dir is not followed (it can
        // point outside the tree), but silently skipping it
        // reads as "nothing imports the flagged package" when
        // the only import lives behind the link: named gap.
        // Links into skipped trees (node_modules & friends) and
        // to non-source files carry no import surface here.
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) {
          let targetIsDir = false;
          try {
            targetIsDir = fs.statSync(path.join(dir, entry.name))
              .isDirectory();
          } catch (_) { /* dangling: still a named gap below */ }
          if (targetIsDir || SOURCE_EXT.test(entry.name)) {
            symlinked += 1;
            note('symlinked', path.join(dir, entry.name));
          }
        }
        continue;
      }
      const absolute = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) {
          walk(absolute, depth + 1);
        }
      } else if (entry.isFile() &&
          (SOURCE_EXT.test(entry.name) || WEB_EXT.test(entry.name)) &&
          !/\.(test|spec)\.[^.]+$/i.test(entry.name)) {
        if (files >= maxFiles) { capHit = true; continue; }
        files += 1;
        let text;
        try {
          if (fs.statSync(absolute).size > 1024 * 1024) {
            oversized += 1;
            note('oversized', absolute);
            continue;
          }
          text = fs.readFileSync(absolute, 'utf8');
        } catch (_) {
          unreadable += 1;
          note('unreadable', absolute);
          continue;
        }
        // CDN script tags and CSS @imports load code/packages
        // the lockfile never measured: an https script src or
        // @import is a named gap, a bare @import package counts
        // as imported (undeclared => gap in the caller), and
        // Astro frontmatter imports ride SOURCE_EXT above.
        const noteExternal = (spec) => {
          external += 1;
          if (examples.external.length < 3) {
            examples.external.push(cleanText(
              path.relative(root, absolute)) + ' -> ' +
              redactUrl(spec.slice(0, 120)));
          }
        };
        const noteBare = (spec) => {
          const bare = spec.replace(/^~/, '');
          if (!bare || bare.startsWith('.') ||
              bare.startsWith('/') || bare.startsWith('#') ||
              bare.startsWith('sass:')) return;
          const parts = bare.split('/');
          imported.add(bare.startsWith('@')
            ? parts.slice(0, 2).join('/') : parts[0]);
        };
        const isExternalSpec = (spec) =>
          /^(?:https?:)?\/\//i.test(spec) ||
          /^data\s*:/i.test(spec);
        if (/\.html?$/i.test(entry.name)) {
          // script/link/img/iframe/video/source/audio/embed
          // CDN loads, object data, form actions, base href
          // redirects and data: scripts are code/assets (or
          // data destinations) the lockfile never measured.
          for (const match of text.matchAll(
              /<(?:script|link|img|iframe|video|source|audio|embed|track|input)\b[^>]*\b(?:src|href)\s*=\s*["']([^"']+)["']/gi)) {
            const spec = match[1].trim();
            if (isExternalSpec(spec)) noteExternal(spec);
          }
          for (const match of text.matchAll(
              /<object\b[^>]*\bdata\s*=\s*["']([^"']+)["']/gi)) {
            const spec = match[1].trim();
            if (isExternalSpec(spec)) noteExternal(spec);
          }
          for (const match of text.matchAll(
              /<(?:form|base)\b[^>]*\b(?:action|href)\s*=\s*["']([^"']+)["']/gi)) {
            const spec = match[1].trim();
            if (isExternalSpec(spec)) noteExternal(spec);
          }
          // Meta refresh redirects the page off-tree.
          for (const match of text.matchAll(/<meta\b[^>]*>/gi)) {
            if (!/http-equiv\s*=\s*["']?refresh/i.test(match[0])) {
              continue;
            }
            const content = /\bcontent\s*=\s*["']([^"']*)["']/i
              .exec(match[0]);
            const url = content &&
              /url\s*=\s*([^;\s"']+)/i.exec(content[1]);
            if (url && isExternalSpec(url[1].trim())) {
              noteExternal(url[1].trim());
            }
          }
          // Inline <style> @import loads a stylesheet outside
          // the lockfile exactly like a CSS file @import.
          for (const style of text.matchAll(
              /<style\b[^>]*>([\s\S]*?)<\/style>/gi)) {
            for (const match of style[1].matchAll(
                /@import\s+(?:url\(\s*)?["']?([^"')\s]+)["']?\s*\)?/gi)) {
              const spec = match[1].trim();
              if (isExternalSpec(spec)) noteExternal(spec);
              else noteBare(spec);
            }
          }
          // HTML import maps redirect bare specifiers outside
          // the lockfile (https:/data: targets), in scopes as
          // well as top-level imports.
          for (const match of text.matchAll(
              /<script\b[^>]*type\s*=\s*["']importmap["'][^>]*>([\s\S]*?)<\/script>/gi)) {
            let map = null;
            try { map = JSON.parse(match[1]); } catch (_) {
              noteExternal('importmap (unparseable)');
              continue;
            }
            const maps = [];
            if (map && typeof map === 'object') {
              if (map.imports && typeof map.imports === 'object') {
                maps.push(map.imports);
              }
              if (map.scopes && typeof map.scopes === 'object') {
                for (const scoped of Object.values(map.scopes)) {
                  if (scoped && typeof scoped === 'object') {
                    maps.push(scoped);
                  }
                }
              }
            }
            for (const imports of maps) {
              for (const target of Object.values(imports)) {
                if (typeof target === 'string' &&
                    isExternalSpec(target.trim())) {
                  noteExternal(target.trim());
                }
              }
            }
          }
        }
        if (/\.(css|scss|sass|less)$/i.test(entry.name)) {
          for (const match of text.matchAll(
              /@(?:import|use|forward)\s+(?:url\(\s*)?["']([^"']+)["']/gi)) {
            const spec = match[1].trim();
            if (isExternalSpec(spec)) noteExternal(spec);
            else noteBare(spec);
          }
          for (const match of text.matchAll(
              /@import\s+url\(\s*([^\s)'"]+)\s*\)/gi)) {
            const spec = match[1].trim();
            if (isExternalSpec(spec)) noteExternal(spec);
            else noteBare(spec);
          }
        }
        // Bare side-effect imports (import 'evil-pkg';) count
        // like from/require/dynamic imports: they load the
        // package exactly as surely.
        const specifiers = text.matchAll(
          /(?:from\s+|import\s*\(|import\s+|require\s*\()\s*['"]([^'"]+)['"]/g);
        for (const match of specifiers) {
          const spec = match[1];
          if (spec.startsWith('.') || spec.startsWith('/') ||
              spec.startsWith('node:') || spec.startsWith('@/') ||
              spec.startsWith('~/') || spec.startsWith('#')) continue;
          const parts = spec.split('/');
          imported.add(spec.startsWith('@')
            ? parts.slice(0, 2).join('/') : parts[0]);
        }
      }
    }
  };
  walk(root);
  if (capHit) {
    gaps.push({ scope: 'import-reachability', reason:
      'source-file cap reached (' + maxFiles + ' files); imports ' +
      'in the remaining source were not inspected, so reachability ' +
      'is partial' });
  }
  if (depthHit) {
    gaps.push({ scope: 'import-reachability', reason:
      depthHit + ' director' + (depthHit === 1 ? 'y' : 'ies') +
      ' deeper than 100 levels not traversed (e.g. ' +
      examples.depth.join(', ') + '); imports there were not ' +
      'inspected' });
  }
  if (oversized) {
    gaps.push({ scope: 'import-reachability', reason:
      oversized + ' source file(s) over 1048576 bytes not read ' +
      'for imports (e.g. ' + examples.oversized.join(', ') + ')' });
  }
  if (symlinked) {
    gaps.push({ scope: 'import-reachability', reason:
      symlinked + ' symlinked source file(s)/director' +
      (symlinked === 1 ? 'y' : 'ies') +
      ' not followed and not inspected for imports (e.g. ' +
      examples.symlinked.join(', ') + '); reachability is partial' });
  }
  if (external) {
    gaps.push({ scope: 'external-surface', reason:
      external + ' external script/@import load(s) outside the ' +
      'lockfile (e.g. ' + examples.external.join(', ') +
      '); CDN code is not measured by the lockfile' });
  }
  if (unreadable) {
    gaps.push({ scope: 'import-reachability', reason:
      unreadable + ' source file(s)/director' +
      (unreadable === 1 ? 'y' : 'ies') + ' unreadable and not ' +
      'inspected for imports (e.g. ' +
      examples.unreadable.join(', ') + ')' });
  }
  return { imported, filesInspected: files, gaps };
}

// Dependency declarations outside dependencies/dev/optional:
// overrides (npm, nested; pnpm.overrides; yarn resolutions),
// peerDependencies, and bundledDependencies/bundleDependencies.
// A git override, a git peer, or a bundled name absent from the
// lockfile used to read clean because only the three main fields
// were examined. These are examined like declared dependencies
// below (peer registry ranges are the one exception: a root
// package's peers are not installed for the root, so absence
// from the lockfile is expected there — a non-registry peer
// source is still flagged).
function overrideName(key) {
  const last = String(key).split('>').pop().trim()
    .replace(/^\*\*\//, '');
  const scoped = /^(@[^/]+\/[^@]+)(?:@.*)?$/.exec(last);
  if (scoped) return scoped[1];
  const plain = /^([^@]+)(?:@.*)?$/.exec(last);
  return plain ? plain[1] : last;
}
function collectExtraDeclared(pkg) {
  const entries = [];
  const problems = [];
  const seen = new Set();
  const push = (field, name, range) => {
    if (!name) return;
    if (entries.length >= 10000) {
      if (!problems.some((problem) => problem.includes('10000'))) {
        problems.push('more than 10000 override/peer/bundled ' +
          'entries; the excess was not examined');
      }
      return;
    }
    const key = field + '\n' + name + '\n' + String(range);
    if (seen.has(key)) return;
    seen.add(key);
    entries.push({ field, name, range });
  };
  const flattenOverrides = (field, value, parent, depth) => {
    if (depth > 10) {
      problems.push(field + ' nested deeper than 10 levels; ' +
        'the deepest overrides were not examined');
      return;
    }
    if (!isPlainObject(value)) {
      problems.push(field + ' must be an object; its entries ' +
        'were not examined');
      return;
    }
    for (const [key, range] of Object.entries(value)) {
      const name = key === '.' && parent ? parent : overrideName(key);
      if (typeof range === 'string') push(field, name, range);
      else if (isPlainObject(range)) {
        flattenOverrides(field, range, name, depth + 1);
      } else {
        problems.push(field + ' entry for ' + name + ' is not a ' +
          'string or nested object; it was not examined');
      }
    }
  };
  if (pkg.overrides !== undefined) {
    flattenOverrides('overrides', pkg.overrides, null, 0);
  }
  if (pkg.resolutions !== undefined) {
    flattenOverrides('resolutions', pkg.resolutions, null, 0);
  }
  if (isPlainObject(pkg.pnpm) && pkg.pnpm.overrides !== undefined) {
    flattenOverrides('pnpm.overrides', pkg.pnpm.overrides, null, 0);
  }
  if (pkg.peerDependencies !== undefined) {
    if (!isPlainObject(pkg.peerDependencies)) {
      problems.push('peerDependencies must be an object; its ' +
        'entries were not examined');
    } else {
      for (const [name, range] of
          Object.entries(pkg.peerDependencies)) {
        if (typeof range === 'string') {
          push('peerDependencies', name, range);
        } else {
          problems.push('peerDependencies entry for ' + name +
            ' is not a string; it was not examined');
        }
      }
    }
  }
  for (const field of ['bundledDependencies', 'bundleDependencies']) {
    const value = pkg[field];
    if (value === undefined || value === false) continue;
    if (value === true) {
      // true bundles every declared dependency.
      for (const name of Object.keys(
          isPlainObject(pkg.dependencies) ? pkg.dependencies : {})) {
        push(field, name, null);
      }
    } else if (Array.isArray(value)) {
      for (const name of value) {
        if (typeof name === 'string') push(field, name, null);
        else {
          problems.push(field + ' entries must be package names; ' +
            'a non-string entry was not examined');
        }
      }
    } else if (isPlainObject(value)) {
      for (const [name, range] of Object.entries(value)) {
        push(field, name, typeof range === 'string' ? range : null);
      }
    } else {
      problems.push(field + ' must be an array of package names; ' +
        'its entries were not examined');
    }
  }
  return { entries, problems };
}

// Declared-range check: only provable mismatches flag.
// Comparators (>=, <=, >, <, =, ^, ~, exact and x-ranges,
// including partial spellings ^2, ~1.2, 2, 1.2.x), space-
// separated AND sets, || alternatives, and hyphen ranges
// (1.2.3 - 2.3.4, partial ends fill/widen like npm) are
// decided against every locked version. Anything else
// (tags, URLs, exotic spellings) is undecidable here,
// never provably mismatched: an alternative with an
// undecidable comparator cannot prove a mismatch.
function parsePartialVersion(text) {
  const match = /^[vV]?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/
    .exec(String(text).trim());
  if (!match) return null;
  const numeric = (part) => part !== undefined && /^\d+$/.test(part);
  const minor = numeric(match[2]) ? match[2] : null;
  const patch = numeric(match[3]) ? match[3] : null;
  if (patch !== null && minor === null) return null;
  return { major: match[1], minor, patch,
    prerelease: match[4] || null };
}
function partialBase(partial) {
  return [partial.major, partial.minor || '0',
    partial.patch || '0'].join('.') +
    (partial.prerelease ? '-' + partial.prerelease : '');
}
function bumped(partial, component) {
  const parts = [partial.major, partial.minor || '0',
    partial.patch || '0'];
  parts[component] =
    (BigInt(parts[component]) + 1n).toString();
  for (let i = component + 1; i < 3; i += 1) parts[i] = '0';
  return parts.join('.');
}
// true = comparator satisfied, false = provably not,
// null = undecidable spelling.
function comparatorSatisfied(token, version) {
  if (token === '*' || token === 'x' || token === 'X') return true;
  const match = /^(>=|<=|>|<|=|~|\^)?(.+)$/.exec(token);
  if (!match) return null;
  const op = match[1] || '';
  const partial = parsePartialVersion(match[2]);
  if (!partial) return null;
  if (!semverParts(version)) return null;
  const cmp = (bound) => semverCompare(version, bound);
  const base = partialBase(partial);
  const strip = (part) => part.replace(/^0+(?=\d)/, '');
  const core = semverParts(version).core;
  if (op === '>' || op === '<=' || op === '>=' || op === '<') {
    // Partial bounds widen like npm: >1.2 is >=1.3.0,
    // <=1.2 is <1.3.0, <1.2 is <1.2.0, >=1.2 is >=1.2.0.
    if (partial.patch !== null) {
      const c = cmp(base);
      return op === '>' ? c > 0 : op === '<=' ? c <= 0
        : op === '>=' ? c >= 0 : c < 0;
    }
    const widen = partial.minor !== null ? 1 : 0;
    if (op === '>') return cmp(bumped(partial, widen)) >= 0;
    if (op === '<=') return cmp(bumped(partial, widen)) < 0;
    if (op === '>=') return cmp(base) >= 0;
    return cmp(base) < 0;
  }
  if (cmp(base) < 0) return false;
  if (!op || op === '=') {
    if (partial.patch !== null) {
      return normalizeVersion(version) ===
        normalizeVersion(base);
    }
    if (partial.minor !== null) {
      return core[0] === strip(partial.major) &&
        core[1] === strip(partial.minor);
    }
    return core[0] === strip(partial.major);
  }
  if (op === '~') {
    // ~2 is <3.0.0; ~1.2 and ~1.2.3 are <1.3.0.
    return cmp(bumped(partial,
      partial.minor === null ? 0 : 1)) < 0;
  }
  // ^2 and ^2.0.0 are <3.0.0; ^0.2(.3) is <0.3.0;
  // ^0.0.3 is <0.0.4; ^0 is <1.0.0; ^0.0 is <0.1.0.
  if (strip(partial.major) !== '0' || partial.minor === null) {
    return cmp(bumped(partial, 0)) < 0;
  }
  if (strip(partial.minor) !== '0' || partial.patch === null) {
    return cmp(bumped(partial, 1)) < 0;
  }
  return cmp(bumped(partial, 2)) < 0;
}
// npm prerelease rule: a prerelease version satisfies a
// comparator set only when some comparator in the set
// names the same [major, minor, patch] tuple with a
// prerelease of its own. ^1.0.0 does not cover
// 1.2.0-beta, * does not cover 1.0.0-alpha, and
// ^1.2.3-beta.1 covers 1.2.3-beta.2 and 1.2.4 but not
// 1.2.4-beta.1.
function prereleaseCovered(partials, version) {
  const parts = semverParts(version);
  if (!parts || !parts.prerelease) return true;
  const strip = (part) => String(part).replace(/^0+(?=\d)/, '');
  return partials.some((partial) => partial.prerelease &&
    strip(partial.major) === parts.core[0] &&
    strip(partial.minor || '0') === parts.core[1] &&
    strip(partial.patch || '0') === parts.core[2]);
}
function alternativeSatisfied(alternative, version) {
  const text = alternative.trim();
  if (!text) {
    // A bare empty range is * in npm, and * still excludes
    // prereleases. An empty alternative beside || is
    // invalid, judged in overrideRangeMismatch.
    const parts = semverParts(version);
    return parts ? !parts.prerelease : null;
  }
  const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(text);
  if (hyphen) {
    const low = parsePartialVersion(hyphen[1]);
    const high = parsePartialVersion(hyphen[2]);
    if (!low || !high || !semverParts(version)) return null;
    if (!prereleaseCovered([low, high], version)) return false;
    if (semverCompare(version, partialBase(low)) < 0) {
      return false;
    }
    // Full upper end is inclusive; a partial upper end
    // widens (1.2.3 - 2.3 is <2.4.0, - 2 is <3.0.0).
    if (high.patch !== null) {
      return semverCompare(version, partialBase(high)) <= 0;
    }
    return semverCompare(version,
      bumped(high, high.minor !== null ? 1 : 0)) < 0;
  }
  const tokens = text.replace(/(>=|<=|>|<|=|~|\^)\s+/g, '$1')
    .split(/\s+/).filter(Boolean);
  let undecidable = false;
  const partials = [];
  for (const token of tokens) {
    const result = comparatorSatisfied(token, version);
    if (result === false) return false;
    if (result === null) undecidable = true;
    const partial = parsePartialVersion(
      token.replace(/^(>=|<=|>|<|=|~|\^)/, ''));
    if (partial) partials.push(partial);
  }
  if (undecidable) return null;
  return prereleaseCovered(partials, version);
}
// A declared range that is not a valid range at all
// (empty, a bare operator, ^x, a single |, a dangling
// prerelease dash, leading-zero core components, an empty
// prerelease identifier) installs nothing the lockfile can
// measure: invalid, never undecidable-clean. A bare tag
// word (latest, beta) stays undecidable only as the whole
// declared spec: beside a range ("^1.0.0 || garbage",
// "^1.0.0 garbage") it is not a valid comparator set in
// npm, so the range is invalid however well the other
// alternative matches. URL/colon spellings stay
// undecidable here, as before.
function invalidDeclaredRange(rangeText) {
  const text = String(rangeText).trim();
  if (!text) return true;
  const strictPartial = (partial) => {
    const core = [partial.major, partial.minor, partial.patch];
    if (core.some((part) => part !== null &&
        /^0\d/.test(part))) return false;
    return !(partial.prerelease &&
      partial.prerelease.split('.').some((part) =>
        /^0\d+$/.test(part)));
  };
  const alternatives = text.split('||');
  for (const alternative of alternatives) {
    const alt = alternative.trim();
    if (!alt || alt.includes('|')) return true;
    const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(alt);
    const tokens = hyphen ? [hyphen[1], hyphen[2]]
      : alt.replace(/(>=|<=|>|<|=|~|\^)\s+/g, '$1')
        .split(/\s+/).filter(Boolean);
    for (const token of tokens) {
      if (['*', 'x', 'X'].includes(token)) continue;
      if (token.includes(':') || token.includes('/')) continue;
      const match = /^(>=|<=|>|<|=|~|\^)?(.+)$/.exec(token);
      const op = match[1] || '';
      const rest = match[2];
      if (/^[xX*]$/.test(rest)) return true;
      const partial = parsePartialVersion(rest);
      if (!partial) {
        if (!op && /^[A-Za-z][A-Za-z0-9._-]*$/.test(token) &&
            alternatives.length === 1 && tokens.length === 1 &&
            !hyphen) {
          continue;
        }
        return true;
      }
      if (!strictPartial(partial)) return true;
    }
  }
  return false;
}
// A locked version must be exact strict semver: 01.2.0,
// v1.2.0, and 1.2 are not versions a lockfile measures,
// however lenient OSV spelling normalization is elsewhere.
function strictLockedVersion(version) {
  return /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/
    .test(String(version).trim());
}
function overrideRangeMismatch(rangeText, locked) {
  if (!locked || !locked.length) return false;
  if (invalidDeclaredRange(rangeText)) {
    return locked.some((pkg) => pkg.version);
  }
  if (locked.some((pkg) => pkg.version &&
      !strictLockedVersion(pkg.version))) return true;
  const alternatives = String(rangeText).split('||');
  // A trailing/leading/doubled || leaves an empty
  // alternative: the range is invalid in npm, so no
  // locked version satisfies what was declared, however
  // well another alternative matches.
  if (alternatives.length > 1 &&
      alternatives.some((alternative) => !alternative.trim())) {
    return locked.some((pkg) =>
      pkg.version && semverParts(pkg.version));
  }
  return locked.every((pkg) => {
    if (!pkg.version || !semverParts(pkg.version)) return false;
    // Mismatch only when every alternative is provably
    // unsatisfied by this locked version.
    return alternatives.every((alternative) =>
      alternativeSatisfied(alternative, pkg.version) === false);
  });
}

// Resolved tarball identity: a registry URL must name the
// package and version the lockfile entry claims
// (/<name>/-/<unscoped-name>-<version>.tgz). A tarball for a
// different name or version installs different code than the
// measured entry, however trustworthy the registry host is.
function resolvedIdentityMismatch(pkg) {
  if (!pkg.resolved ||
      !/^https:\/\/(registry\.npmjs\.org|registry\.yarnpkg\.com)\//
        .test(pkg.resolved)) return false;
  let pathname;
  try {
    pathname = decodeURIComponent(new URL(pkg.resolved).pathname);
  } catch (_) {
    return true;
  }
  const match = /^\/(.+?)\/-\/([^/]+)\.tgz$/.exec(pathname);
  if (!match || !pkg.name || !pkg.version) return true;
  const urlName = match[1].toLowerCase();
  const fileBase = match[2];
  if (urlName !== String(pkg.name).toLowerCase()) return true;
  const unscoped = urlName.split('/').pop();
  if (!fileBase.toLowerCase().startsWith(unscoped + '-')) {
    return true;
  }
  const urlVersion = fileBase.slice(unscoped.length + 1);
  const normalizedUrl = normalizeVersion(urlVersion);
  const normalizedLocked = normalizeVersion(pkg.version);
  return normalizedUrl && normalizedLocked
    ? normalizedUrl !== normalizedLocked
    : urlVersion !== pkg.version;
}

// Integrity format sanity: an SRI hash list
// (sha1/sha256/sha384/sha512-<base64>) whose decoded
// digest is exactly the algorithm's length (20/32/48/64
// bytes). A sha512 token carrying a 32-byte (or 3-byte)
// digest records no usable integrity for the tarball,
// however hash-shaped it looks; canonical base64 padding
// is part of the shape.
function malformedIntegrity(integrity) {
  if (!integrity) return false;
  const lengths = { 1: 20, 256: 32, 384: 48, 512: 64 };
  return String(integrity).trim().split(/\s+/).some((token) => {
    const match = /^sha(1|256|384|512)-([A-Za-z0-9+/]+={0,2})(\?[^\s]*)?$/
      .exec(token);
    if (!match) return true;
    const digest = match[2];
    if (digest.length % 4 !== 0) return true;
    let decoded;
    try {
      decoded = Buffer.from(digest, 'base64');
    } catch (_) {
      return true;
    }
    return decoded.length !== lengths[match[1]] ||
      decoded.toString('base64') !== digest;
  });
}

function scanSupplyChain(root, options = {}) {
  const gaps = [];
  const flags = [];
  const guidance = [];
  let lockfile = options.lockfile || null;
  if (!lockfile) {
    for (const candidate of ['package-lock.json', 'pnpm-lock.yaml']) {
      if (fs.existsSync(path.join(root, candidate))) {
        lockfile = candidate;
        break;
      }
    }
  }
  let packages = [];
  let pnpmDirect = [];
  if (!lockfile) {
    gaps.push({ scope: 'lockfile', reason: 'no package-lock.json or ' +
      'pnpm-lock.yaml found; dependencies not measured ' +
      '(not_inspected, never clean)' });
  } else {
    const lockPath = path.isAbsolute(lockfile)
      ? lockfile : path.join(root, lockfile);
    const text = readBounded(lockPath, MAX_LOCK_BYTES, 'lockfile');
    if (/pnpm-lock\.ya?ml$/.test(lockfile)) {
      const parsed = parsePnpmLock(text);
      packages = parsed.packages;
      pnpmDirect = parsed.direct;
      for (const problem of parsed.problems || []) {
        gaps.push({ scope: 'pnpm-lock', reason: problem });
      }
    } else {
      packages = parsePackageLock(text);
    }
    if (packages.length > MAX_PACKAGES) {
      throw new Invalid('lockfile measures more than ' + MAX_PACKAGES +
        ' packages; refusing unbounded scan');
    }
  }

  // Declared direct dependencies + pinning, from package.json.
  const declared = new Map();
  let extraDeclared = [];
  let pkgDoc = null;
  try {
    let pkg;
    try {
      pkg = parseJsonStrict(readBounded(
        path.join(root, 'package.json'), 1024 * 1024, 'package.json'));
    } catch (error) {
      if (error instanceof Invalid) throw error;
      throw new Invalid('package.json is not valid JSON: ' + error.message);
    }
    if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) {
      throw new Invalid('package.json must be a JSON object');
    }
    pkgDoc = pkg;
    for (const field of ['dependencies', 'devDependencies',
      'optionalDependencies']) {
      const deps = pkg && pkg[field];
      if (deps === undefined) continue;
      // A non-object dependencies field ("evil", [...]) or a
      // non-string range ({evil: 123}) used to be dropped/coerced
      // and the lockfile read clean. Name it as a gap (10).
      if (!isPlainObject(deps)) {
        gaps.push({ scope: 'package.json', reason: field +
          ' must be an object mapping names to version ranges; ' +
          'its entries were not examined' });
        continue;
      }
      for (const [name, range] of Object.entries(deps)) {
        if (typeof range !== 'string') {
          gaps.push({ scope: 'package.json', reason: field +
            ' entry for ' + cleanText(name) + ' is not a string ' +
            'version range; it was not examined' });
          continue;
        }
        declared.set(name, range);
      }
    }
    const extra = collectExtraDeclared(pkg);
    extraDeclared = extra.entries;
    for (const problem of extra.problems) {
      gaps.push({ scope: 'package.json', reason: problem });
    }
  } catch (error) {
    if (!(error instanceof Invalid) ||
        !/does not exist/.test(error.message)) throw error;
    gaps.push({ scope: 'package.json', reason: 'no package.json; ' +
      'declared direct dependencies not inspected' });
  }
  for (const name of pnpmDirect) {
    if (!declared.has(name)) declared.set(name, '(pnpm importer)');
  }

  const { imported, filesInspected, gaps: importGaps } =
    importedPackages(root);
  gaps.push(...importGaps);

  // pnpm catalog definitions (pnpm-workspace.yaml catalog: /
  // catalogs:), resolved against catalog: dependency ranges
  // in the declared-dependency check below.
  const catalogDefs = new Map(); // catalog name -> Map(pkg -> range)
  // Root install scripts run on every install of this package:
  // preinstall/postinstall/prepare at the root are install-time
  // code execution the lockfile does not measure.
  if (pkgDoc && isPlainObject(pkgDoc.scripts)) {
    for (const name of [...INSTALL_SCRIPTS, 'prepublish',
        'prepublishOnly', 'prepack', 'postpack']) {
      if (typeof pkgDoc.scripts[name] === 'string') {
        flags.push({ kind: 'root-install-script', package: null,
          version: null, reachability: 'direct-declared',
          detail: 'root package.json declares a "' + name +
            '" script; it runs at install/publish time',
          action: 'confirm the root install script is intended ' +
            'and reviewed; it executes on every install' });
      }
    }
  } else if (pkgDoc && pkgDoc.scripts !== undefined) {
    gaps.push({ scope: 'package.json', reason: 'scripts must be ' +
      'an object; install scripts were not examined' });
  }

  // pnpm patchedDependencies / onlyBuiltDependencies and bun
  // trustedDependencies: patches rewrite measured code, and
  // build-trust lists let install scripts run that the lockfile
  // subset does not measure.
  if (pkgDoc) {
    const pnpmField = isPlainObject(pkgDoc.pnpm) ? pkgDoc.pnpm : {};
    const patched = pnpmField.patchedDependencies;
    if (patched !== undefined &&
        (!isPlainObject(patched) || Object.keys(patched).length)) {
      gaps.push({ scope: 'pnpm', reason:
        'pnpm.patchedDependencies rewrites installed packages ' +
        'outside the lockfile measurement; patched code is ' +
        'not_inspected' });
    }
    const onlyBuilt = pnpmField.onlyBuiltDependencies;
    if (onlyBuilt !== undefined &&
        (!Array.isArray(onlyBuilt) || onlyBuilt.length)) {
      flags.push({ kind: 'build-trust', package: null,
        version: null, reachability: 'direct-declared',
        detail: 'pnpm.onlyBuiltDependencies allows install/build ' +
          'scripts for listed packages; that execution is not ' +
          'measured by the lockfile',
        action: 'confirm every build-trusted package and its ' +
          'install script, or remove the trust list' });
    }
    const trusted = pkgDoc.trustedDependencies;
    if (trusted !== undefined &&
        (!Array.isArray(trusted) || trusted.length)) {
      flags.push({ kind: 'build-trust', package: null,
        version: null, reachability: 'direct-declared',
        detail: 'trustedDependencies allows install scripts for ' +
          'listed packages; that execution is not measured by ' +
          'the lockfile',
        action: 'confirm every trusted package and its install ' +
          'script, or remove the trust list' });
    }
    // pnpm-workspace.yaml carries the same fields in pnpm v10+.
    try {
      const wsFile = path.join(root, 'pnpm-workspace.yaml');
      const wsStat = fs.lstatSync(wsFile);
      if (!wsStat.isSymbolicLink() && wsStat.isFile() &&
          wsStat.size <= 1024 * 1024) {
        const wsText = fs.readFileSync(wsFile, 'utf8');
        // Catalog subset: catalog: entries at one indent,
        // catalogs: <name>: entries at two. Names/ranges may
        // be quoted; anything else stays unresolved (gap).
        {
          let section = null;
          let named = null;
          for (const rawLine of wsText.split(/\r?\n/)) {
            const line = rawLine.replace(/\s+#.*$/, '');
            if (!line.trim()) continue;
            const indent = line.length - line.trimStart().length;
            const entry = /^\s*['"]?([^'":\s]+)['"]?\s*:\s*(.*)$/
              .exec(line);
            if (!entry) continue;
            const key = entry[1];
            const value = entry[2].trim()
              .replace(/^['"]|['"]$/g, '');
            if (indent === 0) {
              section = key === 'catalog' ? 'catalog'
                : key === 'catalogs' ? 'catalogs' : null;
              named = null;
              if (section === 'catalog' &&
                  !catalogDefs.has('default')) {
                catalogDefs.set('default', new Map());
              }
              continue;
            }
            if (section === 'catalog' && value) {
              catalogDefs.get('default').set(key, value);
            } else if (section === 'catalogs') {
              if (!value) {
                named = key;
                if (!catalogDefs.has(named)) {
                  catalogDefs.set(named, new Map());
                }
              } else if (named) {
                catalogDefs.get(named).set(key, value);
              }
            }
          }
        }
        for (const field of ['patchedDependencies',
            'onlyBuiltDependencies']) {
          const block = new RegExp('^' + field +
            '\\s*:\\s*(.*)$', 'm').exec(wsText);
          if (block && !/^\[\s*\]\s*$/.test(block[1].trim()) &&
              !/^\{\s*\}\s*$/.test(block[1].trim())) {
            gaps.push({ scope: 'pnpm', reason:
              'pnpm-workspace.yaml declares ' + field +
              '; patched/build-trusted code is not measured ' +
              'by the lockfile' });
          }
        }
      }
    } catch (_) { /* absent workspace file is ordinary */ }
  }

  // .npmrc registry/auth: a foreign registry decides what code
  // installs, an auth token in the tree is a shipped credential.
  // Values are never echoed.
  try {
    const npmrcPath = path.join(root, '.npmrc');
    const npmrcStat = fs.lstatSync(npmrcPath);
    if (npmrcStat.isSymbolicLink() || !npmrcStat.isFile()) {
      gaps.push({ scope: '.npmrc', reason: '.npmrc is not a ' +
        'regular file; registry/auth config was not inspected' });
    } else if (npmrcStat.size > 1024 * 1024) {
      gaps.push({ scope: '.npmrc', reason: '.npmrc exceeds ' +
        '1048576 bytes; registry/auth config was not inspected' });
    } else {
      const npmrc = fs.readFileSync(npmrcPath, 'utf8');
      for (const rawLine of npmrc.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#') || line.startsWith(';')) {
          continue;
        }
        const registry = /^(?:@[^/=\s]+:)?registry\s*=\s*(\S+)/i
          .exec(line);
        if (registry &&
            !/^https:\/\/(registry\.npmjs\.org|registry\.yarnpkg\.com)\/?$/i
              .test(registry[1])) {
          flags.push({ kind: 'foreign-registry', package: null,
            version: null, reachability: 'direct-declared',
            detail: '.npmrc redirects the registry to ' +
              redactUrl(registry[1]) +
              '; what installs is decided outside the lockfile',
            action: 'confirm the foreign registry is intended ' +
              'or remove the redirect' });
        }
        if (/(?:_authToken|_auth|password)\s*=/i.test(line) ||
            /^\/\/[^=]*:_authToken\s*=/i.test(line)) {
          flags.push({ kind: 'registry-auth-token', package: null,
            version: null, reachability: 'direct-declared',
            detail: '.npmrc carries an auth credential ' +
              '(value redacted); a shipped token is a credential ' +
              'in the tree',
            action: 'remove the token from .npmrc and rotate it; ' +
              'inject registry auth from the environment' });
        }
        if (/^(script-shell|node-options)\s*=/i.test(line)) {
          gaps.push({ scope: '.npmrc', reason: '.npmrc sets ' +
            'script-shell/node-options, changing how install ' +
            'scripts run; that execution surface is not measured' });
        }
      }
    }
  } catch (error) {
    if (error.code !== 'ENOENT') {
      gaps.push({ scope: '.npmrc', reason: '.npmrc unreadable; ' +
        'registry/auth config was not inspected' });
    }
  }

  // .yarnrc.yml registry/scopes/auth: yarn's registry redirect
  // decides what installs exactly like .npmrc. Values redacted.
  try {
    const yarnrcPath = path.join(root, '.yarnrc.yml');
    const yarnrcStat = fs.lstatSync(yarnrcPath);
    if (yarnrcStat.isSymbolicLink() || !yarnrcStat.isFile() ||
        yarnrcStat.size > 1024 * 1024) {
      gaps.push({ scope: '.yarnrc.yml', reason:
        '.yarnrc.yml is not a bounded regular file; registry ' +
        'config was not inspected' });
    } else {
      const yarnrc = fs.readFileSync(yarnrcPath, 'utf8');
      for (const match of yarnrc.matchAll(
          /npmRegistryServer\s*:\s*["']?([^"'\s]+)["']?/gi)) {
        if (!/^https:\/\/(registry\.npmjs\.org|registry\.yarnpkg\.com)\/?$/i
            .test(match[1])) {
          flags.push({ kind: 'foreign-registry', package: null,
            version: null, reachability: 'direct-declared',
            detail: '.yarnrc.yml redirects the registry to ' +
              redactUrl(match[1]) +
              '; what installs is decided outside the lockfile',
            action: 'confirm the foreign registry is intended ' +
              'or remove the redirect' });
        }
      }
      if (/npmAuth(?:Token|Ident)\s*:/i.test(yarnrc)) {
        flags.push({ kind: 'registry-auth-token', package: null,
          version: null, reachability: 'direct-declared',
          detail: '.yarnrc.yml carries an auth credential ' +
            '(value redacted); a shipped token is a credential ' +
            'in the tree',
          action: 'remove the token from .yarnrc.yml and rotate ' +
            'it; inject registry auth from the environment' });
      }
    }
  } catch (error) {
    if (error.code !== 'ENOENT') {
      gaps.push({ scope: '.yarnrc.yml', reason:
        '.yarnrc.yml unreadable; registry config was not ' +
        'inspected' });
    }
  }

  // bunfig.toml registry (install.registry and per-scope
  // registries): bun's registry redirect decides what installs
  // exactly like .npmrc/.yarnrc.yml. Values redacted.
  try {
    const bunfigPath = path.join(root, 'bunfig.toml');
    const bunfigStat = fs.lstatSync(bunfigPath);
    if (bunfigStat.isSymbolicLink() || !bunfigStat.isFile() ||
        bunfigStat.size > 1024 * 1024) {
      gaps.push({ scope: 'bunfig.toml', reason:
        'bunfig.toml is not a bounded regular file; registry ' +
        'config was not inspected' });
    } else {
      const bunfig = fs.readFileSync(bunfigPath, 'utf8');
      for (const match of bunfig.matchAll(
          /\bregistry\s*=\s*["']([^"']+)["']/gi)) {
        if (!/^https:\/\/(registry\.npmjs\.org|registry\.yarnpkg\.com)\/?$/i
            .test(match[1].trim())) {
          flags.push({ kind: 'foreign-registry', package: null,
            version: null, reachability: 'direct-declared',
            detail: 'bunfig.toml redirects the registry to ' +
              redactUrl(match[1].trim()) +
              '; what installs is decided outside the lockfile',
            action: 'confirm the foreign registry is intended ' +
              'or remove the redirect' });
        }
      }
    }
  } catch (error) {
    if (error.code !== 'ENOENT') {
      gaps.push({ scope: 'bunfig.toml', reason:
        'bunfig.toml unreadable; registry config was not ' +
        'inspected' });
    }
  }

  // Deno import maps (deno.json/deno.jsonc imports, or an
  // importMap file) redirect specifiers to https:/npm:/jsr:
  // targets the npm lockfile never measured.
  {
    const readImportMap = (file, label) => {
      let doc;
      try {
        const stat = fs.lstatSync(file);
        if (stat.isSymbolicLink() || !stat.isFile() ||
            stat.size > 1024 * 1024) {
          gaps.push({ scope: 'deno', reason: label +
            ' is not a bounded regular file; its import map ' +
            'was not inspected' });
          return null;
        }
        const raw = fs.readFileSync(file, 'utf8')
          .replace(/\/\*[\s\S]*?\*\//g, ' ')
          .replace(/^\s*\/\/.*$/gm, ' ')
          .replace(/,(\s*[}\]])/g, '$1');
        doc = JSON.parse(raw);
      } catch (error) {
        if (error.code !== 'ENOENT') {
          gaps.push({ scope: 'deno', reason: label +
            ' does not parse; its import map was not inspected' });
        }
        return null;
      }
      if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
        gaps.push({ scope: 'deno', reason: label +
          ' is not a JSON object; its import map was not ' +
          'inspected' });
        return null;
      }
      // imports and scopes alike: a scoped redirect to npm:/
      // https:/jsr: loads unmeasured code under that scope.
      const maps = [];
      if (isPlainObject(doc.imports)) maps.push(doc.imports);
      if (isPlainObject(doc.scopes)) {
        for (const scoped of Object.values(doc.scopes)) {
          if (isPlainObject(scoped)) maps.push(scoped);
        }
      }
      for (const imports of maps) {
        for (const [spec, target] of Object.entries(imports)) {
          if (typeof target === 'string' &&
              /^(?:https?:|npm:|jsr:|data:)/i.test(target.trim())) {
            gaps.push({ scope: 'deno', reason:
              'deno import map redirects "' + cleanText(spec) +
              '" to ' + redactUrl(target.trim().slice(0, 120)) +
              '; that code is not measured by the lockfile' });
          }
        }
      }
      return doc;
    };
    let denoDoc = readImportMap(path.join(root, 'deno.json'),
      'deno.json');
    if (!denoDoc) {
      denoDoc = readImportMap(path.join(root, 'deno.jsonc'),
        'deno.jsonc');
    }
    if (denoDoc && typeof denoDoc.importMap === 'string' &&
        denoDoc.importMap.trim() &&
        !/^(?:https?:|data:)/i.test(denoDoc.importMap.trim())) {
      const mapPath = path.resolve(root, denoDoc.importMap.trim());
      if (mapPath.startsWith(path.resolve(root) + path.sep)) {
        readImportMap(mapPath, cleanText(denoDoc.importMap.trim()));
      } else {
        gaps.push({ scope: 'deno', reason:
          'deno importMap points outside the repository; it ' +
          'was not inspected' });
      }
    } else if (denoDoc && denoDoc.importMap !== undefined &&
        typeof denoDoc.importMap !== 'string') {
      gaps.push({ scope: 'deno', reason:
        'deno importMap is not a path string; it was not ' +
        'inspected' });
    }
    // Deno workspace members carry their own import maps: a
    // member redirecting to npm: loads unmeasured code even
    // when the root deno.json is clean.
    const members = denoDoc && isPlainObject(denoDoc.workspace) &&
      Array.isArray(denoDoc.workspace.members)
      ? denoDoc.workspace.members : [];
    for (const member of members.slice(0, 100)) {
      if (typeof member !== 'string' || !member.trim() ||
          member.includes('*')) {
        gaps.push({ scope: 'deno', reason:
          'deno workspace member is not a plain path; its ' +
          'import map was not inspected' });
        continue;
      }
      const memberDir = path.resolve(root, member.trim());
      if (!memberDir.startsWith(path.resolve(root) + path.sep)) {
        gaps.push({ scope: 'deno', reason:
          'deno workspace member points outside the ' +
          'repository; its import map was not inspected' });
        continue;
      }
      const label = cleanText(member.trim());
      if (!readImportMap(path.join(memberDir, 'deno.json'),
          label + '/deno.json')) {
        readImportMap(path.join(memberDir, 'deno.jsonc'),
          label + '/deno.jsonc');
      }
    }
  }

  // Extra lockfiles: a nested sub lockfile or a second
  // yarn/pnpm/bun lock beside the measured one installs a tree
  // this scan never measured.
  {
    const LOCK_NAMES = new Set(['package-lock.json',
      'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb',
      'npm-shrinkwrap.json', 'deno.lock']);
    const chosen = lockfile
      ? path.resolve(path.isAbsolute(lockfile)
        ? lockfile : path.join(root, lockfile)) : null;
    const stack = [{ dir: root, depth: 0 }];
    let seen = 0;
    while (stack.length && seen < 20000) {
      const { dir, depth } = stack.pop();
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch (_) { continue; }
      for (const entry of entries) {
        seen += 1;
        const absolute = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (!SKIP_DIRS.has(entry.name.toLowerCase()) &&
              depth < 12) {
            stack.push({ dir: absolute, depth: depth + 1 });
          }
        } else if (LOCK_NAMES.has(entry.name.toLowerCase()) &&
            path.resolve(absolute) !== chosen) {
          gaps.push({ scope: 'lockfile', reason: 'extra ' +
            'lockfile not measured: ' +
            cleanText(path.relative(root, absolute)
              .split(path.sep).join('/')) +
            '; only the root measured lockfile was scanned, ' +
            'the tree this lockfile installs is unmeasured' });
        }
      }
    }
  }
  if (options.boundariesReport) {
    let report;
    try {
      report = parseJsonStrict(readBounded(
        path.isAbsolute(options.boundariesReport)
          ? options.boundariesReport
          : path.join(root, options.boundariesReport),
        MAX_OSV_BYTES, 'boundaries report'));
    } catch (error) {
      if (error instanceof Invalid) throw error;
      throw new Invalid(
        'boundaries report is not valid JSON: ' + error.message);
    }
    if (!report || typeof report !== 'object' || Array.isArray(report) ||
        (report.externalDependencies !== undefined &&
         !Array.isArray(report.externalDependencies))) {
      throw new Invalid('boundaries report must be a JSON object ' +
        'with an externalDependencies array');
    }
    if (Array.isArray(report.externalDependencies)) {
      for (const name of report.externalDependencies) {
        if (typeof name === 'string') imported.add(name);
      }
    }
  }
  const extraNames = new Set(extraDeclared.map((entry) => entry.name));
  const reachabilityOf = (name) => imported.has(name)
    ? 'direct-imported'
    : declared.has(name) || extraNames.has(name)
      ? 'direct-declared' : 'transitive-only';

  const meta = installedMetadata(root, packages);
  const byName = new Map();
  for (const pkg of packages) {
    if (!byName.has(pkg.name)) byName.set(pkg.name, []);
    byName.get(pkg.name).push(pkg);
  }

  // Declared or imported but absent from the lockfile: the
  // lockfile does not measure what package.json declares
  // (evil:*, a git+https source) or what source imports, so a
  // clean lockfile must not read as a clean tree.
  if (lockfile) {
    const NON_REGISTRY_RANGE =
      /^(?:git\+|git:|github:|gitlab:|bitbucket:|https?:|file:|link:|portal:|workspace:)/i;
    for (const [name, range] of declared) {
      const rangeText = String(range);
      const catalog = /^catalog:(.*)$/i.exec(rangeText.trim());
      if (catalog) {
        // catalog: resolves through pnpm-workspace.yaml, not
        // the lockfile: clean only when the catalog range is
        // defined there and the locked version satisfies it.
        const catalogName = catalog[1].trim() || 'default';
        const defined = catalogDefs.get(catalogName) &&
          catalogDefs.get(catalogName).get(name);
        const lockedCatalog = byName.get(name);
        if (!defined || !lockedCatalog ||
            overrideRangeMismatch(defined, lockedCatalog)) {
          gaps.push({ scope: 'declared-dependency',
            reason: name + ' is declared as ' +
              redactUrl(rangeText) + ' but ' +
              (!defined
                ? 'no catalog definition for it was found in ' +
                  'pnpm-workspace.yaml'
                : 'the catalog range (' + redactUrl(defined) +
                  ') is not what the lockfile measures') +
              '; what installs is not measured by the lockfile' });
        }
        continue;
      }
      if (/^(?:workspace:|file:|link:|portal:)/i.test(rangeText)) {
        if (escapingLocalRange(rangeText)) {
          flags.push({ kind: 'non-registry-source', package: name,
            version: byName.get(name) && byName.get(name)[0]
              ? byName.get(name)[0].version : null,
            reachability: reachabilityOf(name),
            detail: 'declared as ' + redactUrl(rangeText) +
              ', a local path escaping the repository root' +
              (byName.get(name) &&
               byName.get(name).every((pkg) => !pkg.resolved)
                ? ' with no resolved URL in the lockfile' : '') +
              '; it installs code from outside the measured tree',
            action: 'confirm this outside-root source is ' +
              'intended, or vendor it inside the repository ' +
              'and depend on the in-tree path' });
        } else {
          gaps.push({ scope: 'declared-dependency',
            reason: name + ' is declared as a local/workspace ' +
              'dependency (' + redactUrl(rangeText) + '); its ' +
              'contents are not measured by the lockfile' });
        }
        continue;
      }
      const alias = /^npm:((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)(?:@(.+))?$/i
        .exec(rangeText.trim());
      const lockedName = alias ? alias[1] : name;
      const locked = alias ? byName.get(lockedName)
        : byName.get(name);
      if (alias && lockedName !== name) {
        // npm: alias redirect: imports of `name` execute a
        // different package; its identity/reachability is not
        // what the declared name measures.
        flags.push({ kind: 'alias-redirect', package: name,
          version: locked && locked[0] ? locked[0].version : null,
          reachability: reachabilityOf(name),
          detail: 'declared as an npm: alias redirect to ' +
            lockedName + '; code imported as ' + name +
            ' is a different package than the name declares',
          action: 'confirm the alias target is intended and ' +
            'review it under its real name, or depend on it ' +
            'directly' });
        if (alias[2] && locked &&
            overrideRangeMismatch(alias[2], locked)) {
          flags.push({ kind: 'declared-not-locked',
            package: name, version: locked[0].version,
            reachability: reachabilityOf(name),
            detail: 'declared as npm:' + lockedName + '@' +
              redactUrl(alias[2]) + ' but the lockfile measures ' +
              lockedName + '@' + locked[0].version,
            action: 'regenerate the lockfile from package.json ' +
              'and re-scan' });
        }
        continue;
      }
      if (alias && alias[2] && locked &&
          overrideRangeMismatch(alias[2], locked)) {
        flags.push({ kind: 'declared-not-locked', package: name,
          version: locked[0].version,
          reachability: reachabilityOf(name),
          detail: 'declared as npm:' + lockedName + '@' +
            redactUrl(alias[2]) + ' but the lockfile measures ' +
            lockedName + '@' + locked[0].version,
          action: 'regenerate the lockfile from package.json ' +
            'and re-scan' });
        continue;
      }
      if (!locked && rangeText === '(pnpm importer)') {
        gaps.push({ scope: 'declared-dependency',
          reason: name + ' is a pnpm importer dependency absent ' +
            'from the packages section (workspace/link dependency ' +
            'or stale lockfile); it is not measured' });
      } else if (!locked) {
        flags.push({ kind: 'declared-not-locked', package: name,
          version: null, reachability: reachabilityOf(name),
          detail: 'declared in package.json (' +
            redactUrl(rangeText) + ') but absent from the ' +
            'lockfile; the installed tree is not what was measured',
          action: 'regenerate the lockfile from package.json ' +
            'and re-scan; do not trust a lockfile that does not ' +
            'cover the declared dependencies' });
      } else if (!NON_REGISTRY_RANGE.test(rangeText) &&
          overrideRangeMismatch(rangeText, locked)) {
        // Declared ^2 with 1.0.0 locked (or any provable
        // range mismatch): the lockfile does not measure
        // what package.json declares, however clean the
        // locked entry itself looks.
        flags.push({ kind: 'declared-not-locked', package: name,
          version: locked[0].version,
          reachability: reachabilityOf(name),
          detail: 'declared in package.json (' +
            redactUrl(rangeText) + ') but the lockfile measures ' +
            name + '@' + locked[0].version +
            '; the declared range is not what is locked',
          action: 'regenerate the lockfile from package.json ' +
            'and re-scan' });
      } else if (NON_REGISTRY_RANGE.test(rangeText) &&
          locked.every((pkg) => !pkg.resolved ||
            /^https:\/\/(registry\.npmjs\.org|registry\.yarnpkg\.com)\//
              .test(pkg.resolved))) {
        flags.push({ kind: 'declared-source-not-locked',
          package: name, version: locked[0].version,
          reachability: reachabilityOf(name),
          detail: 'declared from a non-registry source (' +
            redactUrl(rangeText) + ') but the lockfile resolves ' +
            'it from the registry; package.json and lockfile ' +
            'disagree about what installs',
          action: 'regenerate the lockfile and confirm the ' +
            'non-registry source is intended' });
      }
    }
    // Overrides / peer / bundled declarations, examined like
    // declared dependencies (see collectExtraDeclared).
    for (const entry of extraDeclared) {
      const { field, name } = entry;
      const rangeText = entry.range === null
        ? '(bundled dependency)' : String(entry.range);
      // Already examined as a declared dependency with the same
      // range (or a bundled name that is declared): no double flag.
      if (declared.get(name) === rangeText ||
          (entry.range === null && declared.has(name))) continue;
      if (rangeText.startsWith('$')) {
        // npm override reference ($foo): the referenced declared
        // dependency is examined above; a dangling reference is not.
        if (!declared.has(rangeText.slice(1))) {
          gaps.push({ scope: field,
            reason: name + ' in ' + field + ' references ' +
              rangeText + ', which is not a declared dependency; ' +
              'what it resolves to is not measured' });
        }
        continue;
      }
      if (/^(?:workspace:|file:|link:|portal:)/i.test(rangeText)) {
        if (escapingLocalRange(rangeText)) {
          flags.push({ kind: 'non-registry-source', package: name,
            version: byName.get(name) && byName.get(name)[0]
              ? byName.get(name)[0].version : null,
            reachability: reachabilityOf(name),
            detail: 'declared in package.json ' + field + ' as ' +
              redactUrl(rangeText) + ', a local path escaping ' +
              'the repository root; it installs code from ' +
              'outside the measured tree',
            action: 'confirm this outside-root source is ' +
              'intended, or vendor it inside the repository' });
        } else {
          gaps.push({ scope: field,
            reason: name + ' is declared in ' + field + ' as a ' +
              'local/workspace dependency (' + redactUrl(rangeText) +
              '); its contents are not measured by the lockfile' });
        }
        continue;
      }
      const alias = /^npm:((?:@[a-z0-9._-]+\/)?[a-z0-9._-]+)(?:@(.+))?$/i
        .exec(rangeText.trim());
      const lockedName = alias ? alias[1] : name;
      // An alias redirect is measured against its target, not
      // the overridden name: overrides {legit: npm:evil@1} with
      // legit locked and evil absent used to read clean, and
      // resolutions {express: npm:evil-pkg} (no version) or
      // npm:evil-pkg@<locked version> redirects the identity
      // itself, which no locked version of the named package
      // measures.
      const locked = alias ? byName.get(lockedName)
        : byName.get(name);
      const nonRegistry = NON_REGISTRY_RANGE.test(rangeText);
      if (alias && lockedName !== name) {
        flags.push({ kind: 'alias-redirect', package: name,
          version: locked && locked[0] ? locked[0].version : null,
          reachability: reachabilityOf(name),
          detail: 'declared in package.json ' + field +
            ' as an npm: alias redirect to ' + lockedName +
            '; code installed as ' + name +
            ' is a different package than the name declares',
          action: 'confirm the alias target is intended and ' +
            'review it under its real name, or depend on it ' +
            'directly' });
        if (alias[2] && locked &&
            overrideRangeMismatch(alias[2], locked)) {
          flags.push({ kind: 'declared-not-locked',
            package: name, version: locked[0].version,
            reachability: reachabilityOf(name),
            detail: 'declared in package.json ' + field +
              ' as an alias redirect to ' + lockedName + '@' +
              redactUrl(alias[2]) + ' but the lockfile measures ' +
              lockedName + '@' + locked[0].version +
              '; the redirect target version is not in the lockfile',
            action: 'regenerate the lockfile from package.json ' +
              'and re-scan' });
        }
        continue;
      }
      if (alias && alias[2] && locked &&
          overrideRangeMismatch(alias[2], locked)) {
        flags.push({ kind: 'declared-not-locked', package: name,
          version: locked[0].version,
          reachability: reachabilityOf(name),
          detail: 'declared in package.json ' + field + ' as an ' +
            'alias redirect to ' + lockedName + '@' +
            redactUrl(alias[2]) + ' but the lockfile measures ' +
            lockedName + '@' + locked[0].version +
            '; the redirect target version is not in the lockfile',
          action: 'regenerate the lockfile from package.json ' +
            'and re-scan' });
        continue;
      }
      if (!alias && locked && field !== 'peerDependencies' &&
          !nonRegistry &&
          overrideRangeMismatch(rangeText, locked)) {
        flags.push({ kind: 'declared-not-locked', package: name,
          version: locked[0].version,
          reachability: reachabilityOf(name),
          detail: 'declared in package.json ' + field + ' (' +
            redactUrl(rangeText) + ') but the lockfile measures ' +
            name + '@' + locked[0].version +
            '; the redirected version is not in the lockfile',
          action: 'regenerate the lockfile from package.json ' +
            'and re-scan' });
        continue;
      }
      if (!locked) {
        // A root package's registry-range peers are not installed
        // for the root; absence is expected, not a flag. Every
        // other absent override/peer/bundled declaration means
        // the lockfile does not measure what package.json says.
        if (field === 'peerDependencies' && !nonRegistry && !alias) {
          gaps.push({ scope: field,
            reason: name + ' is a peerDependency (' +
              redactUrl(rangeText) + ') absent from the ' +
              'lockfile; peers are not installed for the root, ' +
              'so this surface is unmeasured, not clean' });
          continue;
        }
        flags.push({ kind: 'declared-not-locked', package: name,
          version: null, reachability: reachabilityOf(name),
          detail: 'declared in package.json ' + field + ' (' +
            redactUrl(rangeText) + ') but absent from the ' +
            'lockfile; the installed tree is not what was measured',
          action: 'regenerate the lockfile from package.json ' +
            'and re-scan; do not trust a lockfile that does not ' +
            'cover the declared dependencies' });
      } else if (nonRegistry &&
          locked.every((pkg) => !pkg.resolved ||
            /^https:\/\/(registry\.npmjs\.org|registry\.yarnpkg\.com)\//
              .test(pkg.resolved))) {
        flags.push({ kind: 'declared-source-not-locked',
          package: name, version: locked[0].version,
          reachability: reachabilityOf(name),
          detail: 'declared in package.json ' + field + ' from a ' +
            'non-registry source (' + redactUrl(rangeText) +
            ') but the lockfile resolves it from the registry; ' +
            'package.json and lockfile disagree about what installs',
          action: 'regenerate the lockfile and confirm the ' +
            'non-registry source is intended' });
      }
    }
    const builtins = new Set(require('node:module').builtinModules
      .map((name) => name.replace(/^node:/, '')));
    for (const name of imported) {
      if (byName.has(name) || declared.has(name) ||
          builtins.has(name)) continue;
      gaps.push({ scope: 'imported-dependency',
        reason: name + ' is imported in source but absent from ' +
          'the lockfile and package.json (workspace package, ' +
          'path alias, or undeclared dependency); it is not ' +
          'measured' });
    }
  }

  // Extra installed packages: a real directory in node_modules
  // whose name/version the lockfile never measured (especially
  // with an install script) is installed code outside the
  // measured tree. Nested node_modules copies are walked too:
  // a nested postinstall runs exactly like a top-level one.
  // A package directory with no readable package.json is
  // unmeasured installed code, never silently clean.
  // Symlinked entries are the pnpm layout and are skipped, as
  // in installedMetadata.
  {
    const base = path.join(root, 'node_modules');
    let baseStat = null;
    try { baseStat = fs.lstatSync(base); } catch (_) { /* absent */ }
    if (baseStat && !baseStat.isSymbolicLink() &&
        baseStat.isDirectory()) {
      const installedDirs = []; // {name, dir, nested}
      const collect = (modulesDir, depth) => {
        if (depth > 10 || installedDirs.length > MAX_META) return;
        let entries = [];
        try {
          entries = fs.readdirSync(modulesDir,
            { withFileTypes: true });
        } catch (_) { return; }
        for (const entry of entries) {
          // The pnpm store layout (.pnpm/<pkg>@<version>/
          // node_modules/<pkg>) is where pnpm actually
          // installs code: a postinstall there runs exactly
          // like a nested copy, dot-directory or not.
          if (entry.name === '.pnpm' && depth === 0 &&
              !entry.isSymbolicLink() && entry.isDirectory()) {
            let storeEntries = [];
            try {
              storeEntries = fs.readdirSync(
                path.join(modulesDir, entry.name),
                { withFileTypes: true });
            } catch (_) { continue; }
            for (const storeEntry of storeEntries) {
              if (storeEntry.isSymbolicLink() ||
                  !storeEntry.isDirectory()) continue;
              collect(path.join(modulesDir, entry.name,
                storeEntry.name, 'node_modules'), depth + 1);
            }
            continue;
          }
          if (entry.name.startsWith('.')) continue;
          if (entry.isSymbolicLink() || !entry.isDirectory()) {
            continue;
          }
          const dirs = [];
          if (entry.name.startsWith('@')) {
            let scoped = [];
            try {
              scoped = fs.readdirSync(
                path.join(modulesDir, entry.name),
                { withFileTypes: true });
            } catch (_) { continue; }
            for (const sub of scoped) {
              if (!sub.isSymbolicLink() && sub.isDirectory()) {
                dirs.push({ name: entry.name + '/' + sub.name,
                  dir: path.join(modulesDir, entry.name, sub.name) });
              }
            }
          } else {
            dirs.push({ name: entry.name,
              dir: path.join(modulesDir, entry.name) });
          }
          for (const item of dirs) {
            installedDirs.push({ ...item, nested: depth > 0 });
            collect(path.join(item.dir, 'node_modules'),
              depth + 1);
          }
        }
      };
      collect(base, 0);
      if (installedDirs.length > MAX_META) {
        gaps.push({ scope: 'node_modules', reason:
          'installed package bound reached (' + MAX_META +
          '); remaining installed packages were not inspected' });
      }
      for (const { name, dir, nested } of
          installedDirs.slice(0, MAX_META)) {
        const file = path.join(dir, 'package.json');
        let doc = null;
        try {
          const stat = fs.lstatSync(file);
          if (stat.isSymbolicLink() || !stat.isFile() ||
              stat.size > 1024 * 1024) {
            gaps.push({ scope: 'node_modules', reason:
              'installed package ' + cleanText(name) +
              (nested ? ' (nested)' : '') +
              ' has no readable regular package.json; its ' +
              'identity and install scripts are unmeasured' });
            continue;
          }
          doc = parseJsonStrict(fs.readFileSync(file, 'utf8'));
        } catch (_) {
          gaps.push({ scope: 'node_modules', reason:
            'installed package ' + cleanText(name) +
            (nested ? ' (nested)' : '') +
            ' has no readable package.json; its identity and ' +
            'install scripts are unmeasured' });
          continue;
        }
        if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
          gaps.push({ scope: 'node_modules', reason:
            'installed package ' + cleanText(name) +
            ' package.json is not an object; unmeasured' });
          continue;
        }
        const docName = typeof doc.name === 'string'
          ? doc.name : name;
        const lockedVersions = (byName.get(docName) || [])
          .map((pkg) => pkg.version);
        const scripts = isPlainObject(doc.scripts)
          ? INSTALL_SCRIPTS.filter((key) =>
            typeof doc.scripts[key] === 'string') : [];
        const versionMismatch = typeof doc.version === 'string' &&
          lockedVersions.length &&
          !lockedVersions.includes(doc.version);
        if (!byName.has(docName) || versionMismatch ||
            (nested && scripts.length)) {
          flags.push({ kind: 'installed-not-locked',
            package: cleanText(docName),
            version: typeof doc.version === 'string'
              ? cleanText(doc.version) : null,
            reachability: reachabilityOf(docName),
            detail: 'installed in ' +
              (nested ? 'nested ' : '') +
              'node_modules but ' +
              (!byName.has(docName) || versionMismatch
                ? 'absent from the lockfile'
                : 'declaring install script(s) the top-level ' +
                  'metadata never measured') +
              (scripts.length
                ? ', declaring install script(s) ' +
                  scripts.join('/') : '') +
              '; installed code the lockfile never measured',
            action: 'remove the extra installed package or ' +
              'regenerate the lockfile so it is measured' });
        }
      }
    }
  }

  // Measured flags.
  for (const pkg of packages) {
    const installed = meta.get(pkg.name);
    const installScripts = installed ? installed.installScripts : [];
    if (pkg.hasInstallScript || installScripts.length) {
      flags.push({ kind: 'install-script', package: pkg.name,
        version: pkg.version, reachability: reachabilityOf(pkg.name),
        detail: installScripts.length
          ? 'installed metadata declares ' + installScripts.join('/')
          : 'lockfile marks an install/build script',
        action: 'install scripts run arbitrary code at install ' +
          'time; confirm the publisher and pin, or replace' });
    }
    if (!pkg.integrity &&
        ((pkg.source === 'package-lock' && pkg.resolved &&
          /^https?:/.test(pkg.resolved)) ||
         pkg.source === 'pnpm-lock')) {
      flags.push({ kind: 'missing-integrity', package: pkg.name,
        version: pkg.version, reachability: reachabilityOf(pkg.name),
        detail: 'package without an integrity hash in the lockfile',
        action: 'regenerate the lockfile so integrity is recorded' });
    }
    if (malformedIntegrity(pkg.integrity)) {
      flags.push({ kind: 'malformed-integrity', package: pkg.name,
        version: pkg.version, reachability: reachabilityOf(pkg.name),
        detail: 'integrity value is not a well-formed SRI hash ' +
          '(sha1/sha256/sha384/sha512-<base64>); it records no ' +
          'usable integrity for the tarball',
        action: 'regenerate the lockfile so a real integrity ' +
          'hash is recorded' });
    }
    if (resolvedIdentityMismatch(pkg)) {
      flags.push({ kind: 'resolved-identity-mismatch',
        package: pkg.name, version: pkg.version,
        reachability: reachabilityOf(pkg.name),
        detail: 'resolved tarball identity does not match the ' +
          'locked package: ' + redactUrl(pkg.resolved) +
          ' is not the ' + pkg.name + '@' + pkg.version +
          ' tarball',
        action: 'regenerate the lockfile; a resolved URL ' +
          'naming a different package or version installs ' +
          'code the lockfile entry does not measure' });
    }
    if (!pkg.resolved && escapingLocalRange(pkg.version || '')) {
      flags.push({ kind: 'non-registry-source', package: pkg.name,
        version: pkg.version, reachability: reachabilityOf(pkg.name),
        detail: 'lockfile version is ' + redactUrl(pkg.version) +
          ', a local path escaping the repository root with no ' +
          'resolved URL; it installs code from outside the ' +
          'measured tree',
        action: 'confirm this outside-root source is intended, ' +
          'or vendor it inside the repository' });
    }
    if (pkg.link && !pkg.resolved) {
      // A link entry naming no target at all is unmeasured
      // installed code with an unknown destination: a gap,
      // never silently clean beside the advisories gap.
      gaps.push({ scope: 'declared-dependency',
        reason: pkg.name + ' is a link entry with no ' +
          'resolved target; where it points and what it ' +
          'contains are not measured by the lockfile' });
    } else if (pkg.workspaceLink) {
      // Proven member: the canonical target is exactly a
      // same-named member entry (dedupe above).
      gaps.push({ scope: 'declared-dependency',
        reason: pkg.name + ' is an npm workspace link to the ' +
          'in-tree member (' +
          redactUrl(pkg.workspaceLink) +
          '); its contents are not measured by the lockfile' });
    } else if (pkg.link && inTreeLinkTarget(pkg.resolved)) {
      // In-tree but not a workspace member entry: still a
      // gap (never clean), worded by its canonical target
      // without claiming membership it does not have.
      gaps.push({ scope: 'declared-dependency',
        reason: pkg.name + ' is a link entry to an in-tree ' +
          'path (' +
          redactUrl(canonicalLinkTarget(pkg.resolved) || '.') +
          ') that is not a workspace member entry in the ' +
          'lockfile; its contents are not measured by the ' +
          'lockfile' });
    } else if (pkg.resolved && !/^https:\/\/(registry\.npmjs\.org|registry\.yarnpkg\.com)\//
      .test(pkg.resolved)) {
      flags.push({ kind: 'non-registry-source', package: pkg.name,
        version: pkg.version, reachability: reachabilityOf(pkg.name),
        detail: 'resolved outside the public registry: ' +
          redactUrl(pkg.resolved),
        action: 'confirm this source is intended (git/file/alt ' +
          'registry bypasses registry integrity and provenance)' });
    }
  }
  const duplicates = [...byName.entries()]
    .filter(([, list]) => new Set(list.map((p) => p.version)).size > 1)
    .map(([name, list]) => ({ name,
      versions: [...new Set(list.map((p) => p.version))].sort() }));

  // Publisher concentration from offline metadata only.
  const publishers = new Map();
  for (const entry of meta.values()) {
    if (entry.publisher) {
      publishers.set(entry.publisher,
        (publishers.get(entry.publisher) || 0) + 1);
    }
  }
  const publisherMeasured = [...publishers.values()]
    .reduce((sum, n) => sum + n, 0);
  let concentration = null;
  if (publisherMeasured > 0) {
    const [top, count] = [...publishers.entries()]
      .sort((a, b) => b[1] - a[1])[0];
    concentration = { topPublisher: top, packages: count,
      measured: publisherMeasured,
      share: Math.round((count / publisherMeasured) * 10000) / 10000 };
    if (publisherMeasured >= 10 && concentration.share >= 0.5) {
      flags.push({ kind: 'publisher-concentration', package: null,
        version: null, reachability: null,
        detail: top + ' publishes ' + count + ' of ' +
          publisherMeasured + ' measured packages',
        action: 'one compromised publisher account reaches half ' +
          'the tree; confirm that concentration is intended' });
    }
  } else if (packages.length) {
    gaps.push({ scope: 'publisher', reason: 'no installed ' +
      'node_modules metadata offline; publisher concentration ' +
      'not_inspected' });
  }
  if (publisherMeasured > 0 && publisherMeasured < byName.size) {
    gaps.push({ scope: 'publisher', reason: 'publisher metadata ' +
      'measured for only ' + publisherMeasured + ' of ' + byName.size +
      ' unique packages; concentration over the subset is partial, ' +
      'not a clean bill for the rest' });
  }

  // Advisories: user-supplied OSV only.
  let advisories = null;
  if (options.osv) {
    const vulns = parseOsv(readBounded(
      path.isAbsolute(options.osv) ? options.osv
        : path.join(root, options.osv), MAX_OSV_BYTES, 'OSV file'));
    advisories = { supplied: vulns.length, matched: 0, undecidable: 0 };
    for (const vuln of vulns) {
      const candidateNames = new Set(
        vuln.affected.map((a) => a.name).filter(Boolean));
      const byLowerName = new Map();
      for (const [name, pkgs] of byName) {
        byLowerName.set(name.trim().toLowerCase(), pkgs);
      }
      const candidates = [...candidateNames]
        .flatMap((name) => byLowerName.get(name) || []);
      if (!candidates.length &&
          vuln.affected.some((a) => !a.name)) {
        advisories.undecidable += 1;
        guidance.push({ kind: 'advisory-undecidable', id: vuln.id,
          package: null, version: null, reachability: 'unknown',
          detail: 'advisory affected identity is malformed; ' +
            'check with a full SCA tool, do not assume safe' });
      }
      for (const pkg of candidates) {
        const match = osvMatches(vuln, pkg);
        if (match === null &&
            vuln.affected.some((a) => !a.name ||
              a.name === pkg.name.trim().toLowerCase())) {
          advisories.undecidable += 1;
          guidance.push({ kind: 'advisory-undecidable', id: vuln.id,
            package: pkg.name, version: pkg.version,
            reachability: reachabilityOf(pkg.name),
            detail: 'version/range shape the subset cannot decide; ' +
              'check with a full SCA tool, do not assume safe' });
        } else if (match === true) {
          advisories.matched += 1;
          const reachability = reachabilityOf(pkg.name);
          if (reachability === 'transitive-only') {
            guidance.push({ kind: 'advisory-transitive-only',
              id: vuln.id, aliases: vuln.aliases, package: pkg.name,
              version: pkg.version, reachability,
              detail: 'advisory in a transitive-only package is not ' +
                'a finding until the parent chain and runtime path ' +
                'are traced; it is also not dismissed' });
          } else {
            flags.push({ kind: 'advisory-reachable', id: vuln.id,
              aliases: vuln.aliases, package: pkg.name,
              version: pkg.version, reachability,
              detail: 'advisory matches a ' + reachability +
                ' package; trace the reachable path before calling ' +
                'it a confirmed vulnerability',
              action: 'upgrade, replace, or record a traced ' +
                'not-reachable outcome with evidence' });
          }
        }
      }
    }
  } else {
    gaps.push({ scope: 'advisories', reason: 'no user-supplied OSV ' +
      'JSON (--osv); advisory status not_inspected — Loupe never ' +
      'queries a network advisory service by default' });
  }

  const measured = {
    lockfile: lockfile || null,
    packages: packages.length,
    uniqueNames: byName.size,
    directDeclared: declared.size,
    directImported: [...imported]
      .filter((name) => byName.has(name)).length,
    sourceFilesInspected: filesInspected,
    installedMetadata: meta.size,
    duplicateVersionNames: duplicates.length,
    installScriptPackages: new Set(flags
      .filter((f) => f.kind === 'install-script')
      .map((f) => f.package)).size,
  };
  let verdict;
  if (packages.length === 0) verdict = 'unassessable';
  else if (flags.length) verdict = 'flagged';
  // Guidance (transitive-only / undecidable advisory) still needs a
  // human trace, so it is not clean either.
  else if (gaps.length || guidance.length) verdict = 'unassessable';
  else verdict = 'clean';
  const exitCode = verdict === 'clean' ? 0
    : verdict === 'flagged' ? 1 : 10;
  return {
    version: 1,
    kind: 'supply-chain-report',
    verdict,
    exitCode,
    measured,
    duplicates: duplicates.slice(0, 100),
    publisherConcentration: concentration,
    advisories,
    flags,
    guidance,
    gaps,
    limits: [
      'Subset parsers: package-lock v1/v2/v3 and the documented ' +
        'pnpm-lock packages/snapshots/importers shape; other ' +
        'lockfiles (yarn, bun) are not measured.',
      'Reachability is import-specifier evidence, not proof of ' +
        'runtime use or disuse; transitive-only advisories are ' +
        'guidance, never dismissed and never auto-confirmed.',
      'Counts above are measured; whether a flag is acceptable ' +
        'risk is narrative judgement for the reviewer, recorded ' +
        'with evidence, not derived from the counts.',
      'No network access: registry, provenance, and advisory ' +
        'freshness are only as current as the supplied files.',
    ],
  };
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-supply-'));
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-supply-empty-'));
  try {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({
      name: 'fixture', version: '1.0.0',
      dependencies: { express: '^4.18.0', leftpad: '1.0.0' },
    }));
    fs.writeFileSync(path.join(root, 'src', 'app.js'),
      "const express = require('express');\n");
    fs.writeFileSync(path.join(root, 'package-lock.json'), JSON.stringify({
      name: 'fixture', lockfileVersion: 3,
      packages: {
        '': { name: 'fixture', version: '1.0.0' },
        'node_modules/express': { version: '4.18.2',
          resolved: 'https://registry.npmjs.org/express/-/express-4.18.2.tgz',
          integrity: 'sha512-BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==' },
        'node_modules/leftpad': { version: '1.0.0',
          resolved: 'https://registry.npmjs.org/leftpad/-/leftpad-1.0.0.tgz',
          integrity: 'sha512-BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==', hasInstallScript: true },
        'node_modules/transitive-dep': { version: '2.0.0',
          resolved: 'https://registry.npmjs.org/transitive-dep/-/transitive-dep-2.0.0.tgz',
          integrity: 'sha512-BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==' },
      },
    }));
    fs.writeFileSync(path.join(root, 'osv.json'), JSON.stringify({
      vulns: [
        { id: 'GHSA-fixture-1', aliases: ['CVE-0000-0001'],
          affected: [{ package: { name: 'express', ecosystem: 'npm' },
            ranges: [{ type: 'SEMVER', events: [
              { introduced: '0' }, { fixed: '4.19.0' }] }] }] },
        { id: 'GHSA-fixture-2',
          affected: [{ package: { name: 'transitive-dep', ecosystem: 'npm' },
            versions: ['2.0.0'] }] },
      ],
    }));
    const report = scanSupplyChain(root, { osv: 'osv.json' });
    const noOsv = scanSupplyChain(root, {});
    const emptyReport = scanSupplyChain(empty, {});
    const pnpm = parsePnpmLock([
      'lockfileVersion: \'9.0\'', '',
      'importers:', '  .:', '    dependencies:', '      express:',
      '        specifier: ^4.18.0', '        version: 4.18.2', '',
      'packages:', '',
      '  express@4.18.2:',
      '    resolution: {integrity: sha512-BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==}',
      '    dev: false', '',
      '  native-thing@1.0.0:',
      '    resolution: {integrity: sha512-BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==}',
      '    requiresBuild: true', '',
    ].join('\n'));
    const checks = [
      ['lockfile packages measured', report.measured.packages === 3],
      ['install script flagged',
        report.flags.some((f) => f.kind === 'install-script' &&
          f.package === 'leftpad')],
      ['reachable advisory flagged',
        report.flags.some((f) => f.kind === 'advisory-reachable' &&
          f.package === 'express' &&
          f.reachability === 'direct-imported')],
      ['transitive advisory is guidance, not a flag',
        report.guidance.some((g) =>
          g.kind === 'advisory-transitive-only') &&
        !report.flags.some((f) => f.package === 'transitive-dep')],
      ['flagged verdict exits 1',
        report.verdict === 'flagged' && report.exitCode === 1],
      ['missing OSV is not_inspected, never clean',
        noOsv.gaps.some((g) => g.scope === 'advisories')],
      ['zero measured refuses clean',
        emptyReport.verdict === 'unassessable' &&
        emptyReport.exitCode === 10],
      ['pnpm subset parses packages + requiresBuild + direct',
        pnpm.packages.length === 2 &&
        pnpm.packages.some((p) => p.hasInstallScript) &&
        pnpm.direct.includes('express')],
    ];
    const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
    if (failed.length) {
      console.error('supply-chain self-test FAILED: ' + failed.join('; '));
      return 1;
    }
    console.log('supply-chain self-test: ok (' + checks.length + ' checks)');
    return 0;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(empty, { recursive: true, force: true });
  }
}

const USAGE = 'usage: supply-chain.js scan --root <repo> ' +
  '[--lockfile <path>] [--osv <osv.json>] ' +
  '[--boundaries-report <report.json>] [--json] | --self-test';

function main(argv) {
  // Unknown flags are usage-only: never echo flag text (it may
  // be secret-shaped; cliGate's duplicate error names the flag).
  const knownFlags = new Set(['--root', '--lockfile', '--osv',
    '--boundaries-report', '--json', '--self-test', '--help']);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const name = arg.split('=')[0];
    if (!knownFlags.has(name)) {
      console.error(USAGE);
      return 64;
    }
    if (!arg.includes('=') &&
        ['--root', '--lockfile', '--osv', '--boundaries-report']
          .includes(name)) {
      if (argv[i + 1] !== undefined && argv[i + 1].startsWith('--')) {
        console.error(USAGE);
        return 64;
      }
      i += 1;
    }
  }
  const gated = cliGate(argv, {
    valueFlags: ['--root', '--lockfile', '--osv', '--boundaries-report'],
    boolFlags: ['--json'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  const args = [...gated.args];
  if (args[0] === 'scan') args.shift();
  const options = { root: '.' };
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--json') { options.json = true; continue; }
    const key = { '--root': 'root', '--lockfile': 'lockfile',
      '--osv': 'osv', '--boundaries-report': 'boundariesReport' }[arg];
    if (!key) {
      console.error(USAGE);
      return 64;
    }
    options[key] = args[i + 1];
    i += 1;
  }
  const root = path.resolve(options.root);
  try {
    let rootStat;
    try {
      rootStat = fs.lstatSync(root);
    } catch (_) {
      throw new Invalid('--root does not exist: ' + root);
    }
    if (rootStat.isSymbolicLink()) {
      throw new Invalid('--root is a symlink; refusing to ' +
        'follow it (pass the real directory): ' + root);
    }
    if (!rootStat.isDirectory()) {
      throw new Invalid('--root is not a directory: ' + root);
    }
    const report = scanSupplyChain(root, options);
    if (options.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log('supply-chain: ' + report.verdict + ' — ' +
        report.measured.packages + ' package(s) measured from ' +
        (report.measured.lockfile || 'no lockfile') + ', ' +
        report.flags.length + ' flag(s), ' + report.guidance.length +
        ' guidance, ' + report.gaps.length + ' gap(s)');
      for (const flag of report.flags) {
        console.log('flag [' + flag.kind + '] ' +
          (flag.package || '-') + (flag.version ? '@' + flag.version : '') +
          ': ' + flag.detail);
      }
      for (const item of report.guidance) {
        console.log('guidance [' + item.kind + '] ' + item.package +
          ': ' + item.detail);
      }
      for (const gap of report.gaps) {
        console.log('gap [' + gap.scope + ']: ' + gap.reason);
      }
    }
    return report.exitCode;
  } catch (error) {
    if (error instanceof Invalid || error instanceof SyntaxError) {
      console.error('supply-chain: invalid: ' + error.message);
      return 64;
    }
    throw error;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = {
  scanSupplyChain, parsePackageLock, parsePnpmLock, parseOsv,
  importedPackages,
  osvMatches, normalizeVersion, semverCompare, redactUrl,
  selfTest, Invalid, main,
};
