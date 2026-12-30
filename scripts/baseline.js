#!/usr/bin/env node
'use strict';

// Audit baseline: remember what a full audit already found, so later
// reviews report only what is new and re-review only what changed.
//
//   node scripts/baseline.js create --root <repo> --findings <findings.json>
//        [--out .loupe/baseline.json] [--files a.js,b.js]
//   node scripts/baseline.js check  --root <repo> [--findings <findings.json>]
//        [--baseline .loupe/baseline.json] [--fail-on-new]
//
// Rejected findings (verdict refuted with outcome false-positive /
// used-in-tests / mitigated) persist in the baseline's `rejected` list
// with their refutation, scope, expiry, and a hash of the cited control
// lines (docs/scanner-leads-fp-loop.md): they stay suppressed only
// while the control code is unchanged and the expiry has not passed —
// either event re-raises them for a fresh trace. check reports the
// false-positive share per category so a category that is mostly
// refutations gets its hunting rules fixed, not just its findings.
//
// Closure is evidence, not absence: a baselined CRITICAL/HIGH finding
// missing from a fresh document closes only when a fixVerification
// record (top-level in the document, or embedded on a re-filed finding)
// shows the PoC reproduced on the baseline, is blocked after the fix,
// variants/siblings were swept, and a regression test fails on pre-fix
// code (docs/poc-fix-verification.md). Absence alone, a diff that
// "looks right", or a scanner going green leaves it in closurePending
// (incomplete, exit 10). MEDIUM and below still close on absence.
//
// check without --findings is files-only mode (what to re-review).
// The baseline lists unfixed defects: keep it private (gitignore .loupe/),
// and only trust a baseline from a private store — never one supplied by
// the change under review.
//
// Exit codes (shared Loupe checker contract): 0 clean, 1 gate tripped
// (--fail-on-new/--fail-on-unclear with findings), 10 incomplete
// (coverage gaps / not_inspected / unfinished ledger units in the
// findings document, or an accepted risk in SECURITY_MODEL.md past its
// review-by date), 64 invalid usage/input.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const {
  loadFindings, fingerprint, verdictOf, gapsOf, isIncomplete, SEVERITIES,
  INVARIANT_ID, EVIDENCE_LEVELS, FINGERPRINT_ID,
  validatePocFields, fixVerificationGaps, validateSpecVerdict,
  validateOutcomeFields, parseJsonStrict, gitInvocation,
  SCOPE_NEGATIONS, validOwner, PLACEHOLDER_FIRST_NAMES,
  isSecretCitationPath,
} = require('./findings');
const { validateStandards, standardsSignature } = require('./standards');
const { summarizeCoverage, coverageOf, reviewedPathProblems } =
  require('./coverage-ledger');
const { checkSecurityModel } = require('./security-model');
const {
  CONTROL_OR_BIDI, isRepoRelativePath, validCalendarDate,
  SEVERITY_RANK, skipDirs, isPlainObject, inside,
  expiryWithinHorizon, unknownKeyErrors, pickFields, writeGuarded,
  QUALIFIER_NEGATIONS, QUALIFIER_PHRASES, FORWARD_NEGATIONS,
  foldConfusables, hasNegationGlyph,
  isPlaceholderText, isPocEphemeralDir,
  isPocEphemeralArtifact, controlNameAt,
  stripBenignClauses,
  benignClauseLength,
  cliGate, symlinkedRoot,
  assertNoSymlinkDirs: assertNoSymlinkDirsBelow,
} = require('./lib');

const SKIP_DIRS = skipDirs();
const MAX_BASELINE_BYTES = 10 * 1024 * 1024;
const CONFIDENCE_RANK = { POSSIBLE: 0, LIKELY: 1, CONFIRMED: 2 };
const VERDICT_RANK = { conditional: 1, confirmed: 2 };
const VALUE_FLAGS = new Set(['root', 'findings', 'out', 'files', 'baseline']);
const BOOL_FLAGS = new Set(['fail-on-new', 'fail-on-unclear', 'force', 'allow-unignored', 'allow-tracked-baseline', 'allow-gaps', 'allow-incomplete']);
// Hoisted: scopeCovers runs per finding/scope token; compiling
// the attached-negation RegExp (or rebuilding the forward set)
// per token is quadratic bait on hostile scopes.
const ATTACHED_NEGATION_RE = new RegExp(
  '^(?:' + [...SCOPE_NEGATIONS]
    .sort((a, b) => b.length - a.length).join('|') +
  ')[:=](.+)$', 'i');
// FORWARD_NEGATIONS is the shared lib.js set (but + outside
// included), the same one security-model exclusionScope uses.
const COMMAND_FLAGS = {
  create: new Set(['root', 'findings', 'out', 'files', 'force', 'allow-unignored', 'allow-gaps', 'allow-incomplete']),
  check: new Set(['root', 'findings', 'baseline', 'fail-on-new', 'fail-on-unclear', 'allow-tracked-baseline']),
};

function hashFile(absolute) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(absolute, 'r');
  try {
    const buffer = Buffer.alloc(1024 * 1024);
    let read;
    while ((read = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
      hash.update(buffer.subarray(0, read));
    }
  } finally {
    fs.closeSync(fd);
  }
  // Full permission mode rides along: setuid/world-writable flips are
  // security-relevant changes incremental audit must see.
  return hash.digest('hex') + ':' + (fs.statSync(absolute).mode & 0o7777).toString(8);
}

// ONE secret definition: the shared isSecretCitationPath
// (lib.js) that findings/coverage/SARIF citations use. A file
// too secret to cite is too secret to content-hash here or to
// hash as a cited control — citation-secret implies the
// secret:present marker in hashTree, with no drift between
// the definitions (round 25: .pgpass / client.ovpn /
// logins.json were citation-secret but content-hashed).
function isSecretFile(relative) {
  return isSecretCitationPath(relative);
}

function skipFile(relative, name) {
  // Loupe's own root-level outputs are not audited source.
  return !relative.includes('/') && (name === 'findings.json' || name.endsWith('.sarif'));
}

// Map of repo-relative path -> content hash. Symlinks are skipped so a
// baseline never follows a link outside the audited tree.
const MAX_HASH_FILES = 200000;
const MAX_HASH_BYTES = 2 * 1024 * 1024 * 1024;
const MAX_HASH_DEPTH = 100;

// Symlink marker: hash of the target's class only — inside/outside
// the repo, depth, and basename extension — never the target path
// itself, so a baseline reader cannot guess where a link points
// (SS14), while a retarget across classes (src/a.js -> /etc/passwd,
// .js -> .pem, shallow -> deep) still changes the marker and is
// re-reviewed. Residual: a retarget within the same class
// (src/a.js -> src/b.js) is not detected; that is the documented
// price of not storing a guessable target hash.
function linkClassHash(root, linkDir, target) {
  const resolved = path.resolve(linkDir, target);
  const relative = path.relative(path.resolve(root), resolved);
  const inside = relative === '' ||
    (!relative.startsWith('..' + path.sep) && relative !== '..' &&
     !path.isAbsolute(relative));
  const segments = target.split(/[\\/]/).filter((part) =>
    part && part !== '.');
  const depth = Math.min(segments.length, 8);
  const base = segments[segments.length - 1] || '';
  const dot = base.lastIndexOf('.');
  const ext = dot > 0 ? base.slice(dot + 1).toLowerCase()
    .replace(/[^a-z0-9]/g, '').slice(0, 12) : '';
  const klass = [inside ? 'inside' : 'outside',
    path.isAbsolute(target) ? 'absolute' : 'relative',
    'depth' + depth, 'ext:' + ext].join('|');
  return 'link:' + crypto.createHash('sha256').update(klass)
    .digest('hex');
}

function hashTree(root, only, exclude, limits = {}) {
  const maxFiles = limits.maxFiles ?? MAX_HASH_FILES;
  if (!Number.isInteger(maxFiles) || maxFiles < 0) {
    throw new Error('hashTree maxFiles must be a non-negative integer');
  }
  // Breadth cap: a tree of empty directories hashes no files but
  // still costs a walk; bound directories visited too.
  const maxDirs = limits.maxDirs ?? Math.max(maxFiles, 1);
  let dirCount = 0;
  const files = Object.create(null);
  const wanted = only ? new Set(only) : null;
  let hashedBytes = 0;
  let fileCount = 0; // counter, not Object.keys(files).length per file
  const walk = (dir, depth = 0) => {
    dirCount += 1;
    if (dirCount > maxDirs) {
      throw new Error('tree exceeds ' + maxDirs +
        ' directories; use --files to scope the baseline');
    }
    if (depth > MAX_HASH_DEPTH) {
      throw new Error('directory tree deeper than ' + MAX_HASH_DEPTH +
        ' levels at ' + dir + '; refusing to hash unbounded depth');
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      throw new Error('cannot read directory ' + dir + ': ' + error.message);
    }
    for (const entry of entries) {
      const absolute = path.join(dir, entry.name);
      const relative = path.relative(root, absolute).split(path.sep).join('/');
      if (entry.isSymbolicLink()) {
        // Record the link itself (never follow it): adding a symlink,
        // or retargeting it across target classes, is a change
        // incremental audit must re-review (see linkClassHash).
        if (!wanted || wanted.has(relative)) {
          if (fileCount >= maxFiles) {
            throw new Error('tree exceeds ' + maxFiles +
              ' files; use --files to scope the baseline');
          }
          let target = '';
          try { target = fs.readlinkSync(absolute); } catch (_) {
            target = '';
          }
          files[relative] = target
            ? linkClassHash(root, dir, target) : 'link:present';
          fileCount += 1;
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) {
          // Directories are entries too: an added empty
          // directory and a directory mode flip (chmod 777
          // src/) are changes incremental audit must see,
          // exactly like a file mode flip. Marker carries
          // mode only, never contents.
          if ((!wanted || wanted.has(relative)) &&
              relative !== exclude) {
            if (fileCount >= maxFiles) {
              throw new Error('tree exceeds ' + maxFiles +
                ' files; use --files to scope the baseline');
            }
            files[relative] = 'dir:present:' +
              (fs.lstatSync(absolute).mode & 0o7777).toString(8);
            fileCount += 1;
          }
          walk(absolute, depth + 1);
        }
      } else if (relative !== exclude && (!wanted || wanted.has(relative))) {
        if (fileCount >= maxFiles) {
          throw new Error('tree exceeds ' + maxFiles +
            ' files; use --files to scope the baseline');
        }
        if (entry.isFile() && !skipFile(relative, entry.name)) {
          if (!isSecretFile(relative)) {
            hashedBytes += fs.lstatSync(absolute).size;
            if (hashedBytes > MAX_HASH_BYTES) {
              throw new Error('tree exceeds ' + MAX_HASH_BYTES +
                ' hashed bytes; use --files to scope the baseline');
            }
          }
          // Secret files get a content-free presence marker
          // with mode: add/remove and a chmod (600 -> 644 on
          // a .env) are detected, but no hash of secret
          // content rides in the baseline.
          files[relative] = isSecretFile(relative)
            ? 'secret:present:' +
              (fs.lstatSync(absolute).mode & 0o7777).toString(8)
            : hashFile(absolute);
          fileCount += 1;
        } else if (!entry.isFile() && !entry.isDirectory()) {
          files[relative] = 'special:present';
          fileCount += 1;
        }
      }
    }
  };
  walk(root);
  return files;
}

const REJECTED_OUTCOMES = new Set(['false-positive', 'used-in-tests', 'mitigated']);

// Hash exactly the cited control lines. A rejected finding is only as
// good as the control that refutes it: if those lines change (or the
// file moves/vanishes), the refutation must be re-traced, so check
// re-raises it. Line moves elsewhere in the file do not re-raise —
// the hunter updates the citation on the next baseline.
// Cache control-file lines per (path, size, mtime, ctime, inode):
// many rejected records citing one control file must not re-read it
// per record (amplification), but a changed file re-reads.
const controlLineCache = new Map();
function controlLines(absolute, stat) {
  const key = [absolute, stat.size, stat.mtimeMs, stat.ctimeMs,
    stat.ino].join('|');
  let lines = controlLineCache.get(key);
  if (!lines) {
    if (controlLineCache.size >= 64) controlLineCache.clear();
    lines = fs.readFileSync(absolute, 'utf8').split(/\r?\n/);
    controlLineCache.set(key, lines);
  }
  return lines;
}

function controlHash(root, control) {
  if (isSecretFile(control.file)) {
    throw new Error('control citation points at a secret file: ' +
      control.file + ' (its hash must not ride in the baseline)');
  }
  const absolute = path.join(root, control.file);
  // Component-wise: a symlinked parent directory must not redirect
  // the hash outside the repo.
  let current = path.resolve(root);
  for (const part of control.file.split('/').slice(0, -1)) {
    current = path.join(current, part);
    if (fs.lstatSync(current).isSymbolicLink()) {
      throw new Error('control citation traverses a symlinked ' +
        'directory: ' + control.file);
    }
  }
  const stat = fs.lstatSync(absolute);
  if (!stat.isFile()) throw new Error('control file is not a regular file: ' + control.file);
  if (stat.size > MAX_BASELINE_BYTES) {
    throw new Error('control file too large to hash: ' + control.file);
  }
  const lines = controlLines(absolute, stat);
  const end = control.lineEnd || control.lineStart;
  if (end > lines.length) {
    throw new Error('control citation ' + control.file + ':' + end +
      ' is past end of file (' + lines.length + ' lines)');
  }
  const cited = lines.slice(control.lineStart - 1, end);
  // A named control must actually be DEFINED at the cited
  // lines (docs: name is verified at the citation — a
  // comment/string/property/call/import/register/dead-code/
  // substring mention is not the guard, and a citation into
  // a block comment's middle is stale here exactly as in
  // the registry check, which scans from the file start the
  // same way); a hash of unrelated lines proves nothing
  // about the named guard.
  if (typeof control.name === 'string' && control.name.trim() &&
      !controlNameAt(lines, control.lineStart, end, control.name)) {
    throw new Error('control citation ' + control.file + ':' +
      control.lineStart + ' does not name "' + control.name +
      '" at the cited lines; the citation is stale or fabricated');
  }
  return crypto.createHash('sha256')
    .update(cited.join('\n'))
    .digest('hex');
}

function falsePositiveShare(baseline) {
  const byCategory = Object.create(null);
  const bump = (category, field) => {
    byCategory[category] = byCategory[category] ||
      { known: 0, rejected: 0, share: 0 };
    byCategory[category][field] += 1;
  };
  for (const finding of baseline.findings || []) bump(finding.category, 'known');
  for (const finding of baseline.rejected || []) bump(finding.category, 'rejected');
  let known = 0;
  let rejected = 0;
  for (const entry of Object.values(byCategory)) {
    known += entry.known;
    rejected += entry.rejected;
    const total = entry.known + entry.rejected;
    entry.share = total ? Math.round((entry.rejected / total) * 1000) / 1000 : 0;
  }
  const total = known + rejected;
  return {
    byCategory,
    overall: {
      known, rejected,
      share: total ? Math.round((rejected / total) * 1000) / 1000 : 0,
    },
  };
}

function pickStandards(standards) {
  return {
    ...pickFields(standards, ['cwe', 'cweSecondary', 'owaspTop10',
      'apiTop10', 'llmTop10', 'opencre']),
    ...(Array.isArray(standards.asvs) ? { asvs: standards.asvs.map(
      (tag) => pickFields(tag, ['version', 'chapter', 'requirement'])) } : {}),
    ...(standards.cvss ? { cvss: pickFields(standards.cvss,
      ['version', 'vector', 'baseScore', 'justification']) } : {}),
  };
}

function pickFixVerification(fv) {
  return {
    ...pickFields(fv, ['pocBefore', 'pocAfter', 'marker',
      'variantsTried', 'siblingPathsChecked']),
    ...(fv.regressionTest ? { regressionTest: pickFields(
      fv.regressionTest, ['file', 'failsOnPreFix', 'name']) } : {}),
  };
}

// A baselined PoC artifact must be real proof in this tree:
// a regular, non-empty file, outside
// ephemeral/skipped trees (node_modules/dist/build/... —
// third-party or build output that vanishes on reinstall and
// is never hashed). .loupe/poc/ is the private home; create
// records the artifact hash in baseline files explicitly
// (hashTree skips .loupe/), so deleting or editing the PoC
// after baselining is a detected change, not a silent loss
// of the closure evidence.
// POC_EPHEMERAL_DIRS is the shared lib.js set (round 38:
// tmp/vendor/generated/venv/build-output trees included).
function pocArtifactProblem(root, poc) {
  const artifact = poc && poc.artifact;
  if (typeof artifact !== 'string' ||
      !isRepoRelativePath(artifact) ||
      isSecretCitationPath(artifact)) {
    return 'poc artifact is not a canonical repository-relative ' +
      'path (path redacted)';
  }
  if (artifact.split('/').some(isPocEphemeralDir) ||
      isPocEphemeralArtifact(artifact)) {
    return 'poc artifact is under an ephemeral tree ' +
      '(node_modules/dist/build; path redacted) — third-party ' +
      'or build output is not proof and is never hashed';
  }
  if (typeof poc.marker !== 'string' || !poc.marker.trim()) {
    return 'poc marker is missing; an artifact with no marker ' +
      'cannot be judged reproduced/blocked';
  }
  let stat;
  try {
    let current = path.resolve(root);
    for (const part of artifact.split('/')) {
      current = path.join(current, part);
      if (fs.lstatSync(current).isSymbolicLink()) {
        return 'poc artifact does not exist as a regular file ' +
          'in the repository (missing, symlinked, or under a ' +
          'symlinked directory; path redacted)';
      }
    }
    stat = fs.lstatSync(path.join(root, artifact));
  } catch (_) {
    return 'poc artifact does not exist as a regular file in ' +
      'the repository (missing, symlinked, or under a ' +
      'symlinked directory; path redacted)';
  }
  if (!stat.isFile()) {
    return 'poc artifact does not exist as a regular file in ' +
      'the repository (missing, symlinked, or under a ' +
      'symlinked directory; path redacted)';
  }
  if (stat.size === 0 || stat.size > MAX_BASELINE_BYTES) {
    return 'poc artifact is empty or oversized; an empty PoC ' +
      'reproduces nothing (path redacted)';
  }
  const content = fs.readFileSync(path.join(root, artifact));
  if (!content.toString('utf8').trim()) {
    return 'poc artifact is empty; an empty PoC reproduces ' +
      'nothing (path redacted)';
  }
  // Round 37 (Ponytail): the marker is the OUTPUT the PoC
  // emits when run, not a literal the artifact must contain
  // -- a PoC that computes/prints the marker (or prints a
  // status the marker names) is legit proof. Non-empty,
  // hash-recorded, and outside ephemeral trees is the
  // artifact check; reproduced/blocked is judged on output.
  return null;
}
function currentPocHash(root, artifact) {
  try {
    let current = path.resolve(root);
    for (const part of artifact.split('/')) {
      current = path.join(current, part);
      if (fs.lstatSync(current).isSymbolicLink()) return null;
    }
    const absolute = path.join(root, artifact);
    if (!fs.lstatSync(absolute).isFile()) return null;
    return hashFile(absolute);
  } catch (_) {
    return null;
  }
}

function createBaseline(root, doc, options = {}) {
  const files = hashTree(root, options.files, options.excludeFile);
  if (options.files) {
    const missing = options.files.filter((file) => !(file in files));
    if (missing.length) {
      throw new Error('--files entries matched no file: ' + missing.join(', '));
    }
  }
  // Design findings baseline separately (.loupe/baseline.design.json
  // via scripts/design.js); they never enter the security baseline.
  const baselined = doc.findings
    .filter((finding) => finding.kind !== 'design' &&
      Object.hasOwn(VERDICT_RANK, verdictOf(finding)));
  for (const finding of baselined) {
    if (!Object.hasOwn(files, finding.file) ||
        /^(link|secret|special|dir):/.test(files[finding.file])) {
      throw new Error('finding file is not content-hashed (skipped, secret, symlink, ' +
        'outside --files subset, or missing): ' + finding.file +
        ' — it could never be detected as changed');
    }
    // A baselined PoC must exist at create time as real proof:
    // non-empty, outside ephemeral
    // trees (pocArtifactProblem). Its hash is recorded in
    // files even under .loupe/ (which hashTree skips), so a
    // later deletion/edit is detected by compare.
    if (finding.poc !== undefined) {
      const problem = pocArtifactProblem(root, finding.poc) ||
        (options.excludeFile &&
          finding.poc.artifact === options.excludeFile
          ? 'poc artifact is the baseline output file; writing ' +
            'the baseline would destroy the proof'
          : null);
      if (problem) throw new Error(problem);
      files[finding.poc.artifact] =
        hashFile(path.join(root, finding.poc.artifact));
    }
  }
  return {
    version: 1,
    scope: options.files ? 'subset' : 'all',
    generatedAt: options.generatedAt || new Date().toISOString(),
    files,
    // Only second-check survivors are baselined. Unclear/unchecked
    // findings must not become "known" before they are proven.
    findings: baselined
      .map((finding) => ({
        id: fingerprint(finding),
        severity: finding.severity,
        confidence: finding.confidence,
        verdict: verdictOf(finding),
        title: finding.title,
        file: finding.file,
        category: finding.category,
        // Material claim fields ride in the baseline so a later
        // document that quietly rewrites the attack path, impact,
        // or fix un-knows the finding instead of inheriting the
        // baselined verdict for a different claim (S6).
        ...(finding.attackPath ? { attackPath: finding.attackPath } : {}),
        ...(finding.impact ? { impact: finding.impact } : {}),
        ...(finding.fix ? { fix: finding.fix } : {}),
        ...(finding.sink ? { sink: finding.sink } : {}),
        ...(finding.condition ? { condition: finding.condition } : {}),
        ...(finding.invariants ? { invariants: finding.invariants } : {}),
        ...(finding.evidenceLevel ? { evidenceLevel: finding.evidenceLevel } : {}),
        ...(finding.entryPoint ? { entryPoint: finding.entryPoint } : {}),
        ...(finding.variantOf ? { variantOf: finding.variantOf } : {}),
        ...(finding.family ? { family: finding.family } : {}),
        ...(finding.standards ? { standards: pickStandards(finding.standards) } : {}),
        ...(finding.specVerdict ? { specVerdict: pickFields(
          finding.specVerdict, ['verdict', 'requirement', 'source']) } : {}),
        ...(finding.scannerEvidence ? { scannerEvidence:
          finding.scannerEvidence.map((lead) => pickFields(lead,
            ['tool', 'ruleId', 'cwe', 'file', 'lineStart', 'leadId'])) } : {}),
        ...(finding.poc ? { poc: pickFields(finding.poc, [
          'artifact', 'bounded', 'usesLiveCredentials', 'usesRealData',
          'marker', 'reproducesOnBaseline']) } : {}),
        ...(finding.pocWaiver ? { pocWaiver: pickFields(
          finding.pocWaiver, ['reason']) } : {}),
        ...(finding.trace ? { trace: pickFields(finding.trace,
          ['source', 'sink', 'precondition']) } : {}),
        ...(finding.fixVerification
          ? { fixVerification: pickFixVerification(finding.fixVerification) } : {}),
        ...(finding.outcome ? {
          outcome: finding.outcome,
          outcomeReason: finding.outcomeReason,
          outcomeExpiresAt: finding.outcomeExpiresAt,
          ...(finding.outcomeScope ? { outcomeScope: finding.outcomeScope } : {}),
          ...(finding.outcomeOwner ? { outcomeOwner: finding.outcomeOwner } : {}),
          ...(finding.control ? { control: pickFields(finding.control,
            ['file', 'lineStart', 'lineEnd', 'name']) } : {}),
          // A known mitigated finding is only as good as its
          // compensating control, exactly like a rejected one:
          // verify + hash the cited lines at create time (a
          // nonexistent control fails here, never baselines),
          // and weakening those lines un-knows it at check time.
          ...(finding.outcome === 'mitigated'
            ? { controlHash: controlHash(root, finding.control) } : {}),
        } : {}),
        status: 'known',
      })),
    // Rejected findings persist so the same lead is not re-filed every
    // run — but only with a refutation, a scope, an expiry, and the
    // hashed control lines that justify the rejection. A refuted
    // finding without an outcome is not recorded: an unexplained
    // rejection suppresses nothing.
    rejected: doc.findings
      .filter((finding) => finding.kind !== 'design' &&
        verdictOf(finding) === 'refuted' &&
        REJECTED_OUTCOMES.has(finding.outcome))
      .map((finding) => ({
        id: fingerprint(finding),
        severity: finding.severity,
        confidence: finding.confidence,
        verdict: 'refuted',
        title: finding.title,
        file: finding.file,
        category: finding.category,
        ...(finding.sink ? { sink: finding.sink } : {}),
        ...(finding.standards ? { standards: pickStandards(finding.standards) } : {}),
        ...(finding.scannerEvidence ? { scannerEvidence:
          finding.scannerEvidence.map((lead) => pickFields(lead,
            ['tool', 'ruleId', 'cwe', 'file', 'lineStart', 'leadId'])) } : {}),
        outcome: finding.outcome,
        refutation: finding.verdictReason,
        outcomeReason: finding.outcomeReason,
        scope: finding.outcomeScope || finding.file,
        expiresAt: finding.outcomeExpiresAt,
        control: {
          file: finding.control.file,
          lineStart: finding.control.lineStart,
          ...(finding.control.lineEnd
            ? { lineEnd: finding.control.lineEnd } : {}),
          ...(finding.control.name ? { name: finding.control.name } : {}),
          hash: controlHash(root, finding.control),
        },
        status: 'rejected',
      })),
  };
}

function validateBaseline(baseline, options = {}) {
  if (!isPlainObject(baseline)) {
    return ['baseline must be a JSON object'];
  }
  const errors = unknownKeyErrors(baseline, new Set([
    'version', 'scope', 'generatedAt', 'files', 'findings', 'rejected',
  ]), 'baseline');
  if (baseline.version !== 1) errors.push('baseline version must be 1');
  if (typeof baseline.generatedAt !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(baseline.generatedAt) ||
      Number.isNaN(Date.parse(baseline.generatedAt)) ||
      !validCalendarDate(baseline.generatedAt.slice(0, 10))) {
    errors.push('baseline generatedAt must be an ISO 8601 date-time string');
  }
  if (!['all', 'subset'].includes(baseline.scope)) {
    errors.push('baseline scope must be "all" or "subset"');
  }
  if (!baseline.files || typeof baseline.files !== 'object' || Array.isArray(baseline.files)) {
    errors.push('baseline files must be an object map of path to hash');
  } else if (Object.keys(baseline.files).length > 200000) {
    // Early exit at the cap: iterating 200k+ entries to build
    // millions of error strings is a DoS, not validation.
    errors.push('baseline files exceeds 200000 entries');
    return errors;
  } else {
    Object.entries(baseline.files).forEach(([file, hash], at) => {
      // File-map keys are real filenames: spaces/%/# are legitimate here
      // (unlike finding paths); traversal/control/bidi are not.
      // Error messages never echo the raw key: it may itself
      // be secret-shaped (a token pasted as a path). Report
      // position only, like unknownKeyErrors.
      const where = 'baseline files entry ' + (at + 1) +
        ' (path redacted)';
      const badPath = !file || file.startsWith('/') ||
        file.includes('\\') ||
        /[\0-\x1f\x7f-\u009f\u202a-\u202e\u2066-\u2069]/.test(file) ||
        file.split('/').some((part) =>
          !part || part === '.' || part === '..');
      if (badPath) {
        errors.push(where + ': file path escapes repository');
      }
      if (typeof hash !== 'string' ||
          !/^([0-9a-f]{64}(:[0-7]{3,4})?|link:([0-9a-f]{64}|present)|secret:present(:[0-7]{3,4})?|special:present|dir:present:[0-7]{3,4})$/.test(hash)) {
        errors.push(where + ': hash is malformed');
      } else if (!badPath && isSecretFile(file) &&
          /^[0-9a-f]{64}/.test(hash)) {
        // Secret path => marker, never a content hash: a
        // crafted baseline must not smuggle a hash of secret
        // content past validation.
        errors.push(where + ': secret file must carry the ' +
          'secret:present marker, never a content hash');
      } else if (!badPath && !isSecretFile(file) &&
          /^secret:present/.test(hash)) {
        // Non-secret path => hash/marker of its real kind:
        // the secret marker on a source file would hide its
        // content changes from incremental audit forever.
        errors.push(where + ': non-secret file must not carry ' +
          'the secret:present marker');
      }
    });
  }
  if (!Array.isArray(baseline.findings)) {
    errors.push('baseline findings must be an array');
  } else {
    if (baseline.findings.length > 10000) {
      errors.push('baseline findings exceeds 10000 entries');
      return errors; // cap is fatal; do not iterate the rest
    }
    const seen = new Set();
    baseline.findings.forEach((finding, index) => {
      const label = 'baseline findings[' + index + ']';
      if (!isPlainObject(finding)) {
        errors.push(label + ' must be an object');
        return;
      }
      errors.push(...unknownKeyErrors(finding, new Set([
        'id', 'severity', 'confidence', 'verdict', 'title', 'file',
        'category', 'attackPath', 'impact', 'fix',
        'sink', 'condition', 'invariants', 'evidenceLevel',
        'entryPoint', 'variantOf', 'family', 'standards', 'specVerdict',
        'scannerEvidence', 'poc', 'pocWaiver', 'trace',
        'fixVerification', 'outcome', 'outcomeReason',
        'outcomeExpiresAt', 'outcomeScope', 'outcomeOwner', 'control',
        'controlHash', 'status',
      ]), label));
      if (!SEVERITIES.has(finding.severity)) errors.push(label + ': bad severity');
      if (!Object.hasOwn(CONFIDENCE_RANK, finding.confidence)) {
        errors.push(label + ': bad confidence');
      }
      if (!Object.hasOwn(VERDICT_RANK, finding.verdict)) errors.push(label + ': bad verdict');
      for (const field of ['id', 'title', 'category']) {
        if (typeof finding[field] !== 'string' || !finding[field].trim() ||
            finding[field].length > 10000) {
          errors.push(label + ': ' + field + ' must be a non-empty string');
        }
      }
      if (finding.sink !== undefined &&
          (typeof finding.sink !== 'string' || finding.sink.length > 1000)) {
        errors.push(label + ': sink must be a string <=1000 chars');
      }
      if (finding.invariants !== undefined &&
          (!Array.isArray(finding.invariants) || finding.invariants.length > 20 ||
           finding.invariants.some((id) => typeof id !== 'string' || !INVARIANT_ID.test(id)) ||
           new Set(finding.invariants).size !== finding.invariants.length)) {
        errors.push(label + ': invariants must be unique INV-n ids');
      }
      if (finding.evidenceLevel !== undefined &&
          !EVIDENCE_LEVELS.has(finding.evidenceLevel)) {
        errors.push(label + ': bad evidenceLevel');
      }
      if (finding.entryPoint !== undefined &&
          (typeof finding.entryPoint !== 'string' || !finding.entryPoint.trim() ||
           finding.entryPoint.length > 500 || CONTROL_OR_BIDI.test(finding.entryPoint))) {
        errors.push(label + ': entryPoint must be a non-empty string <=500 chars');
      }
      for (const field of ['variantOf', 'family']) {
        if (finding[field] !== undefined &&
            (typeof finding[field] !== 'string' ||
             !FINGERPRINT_ID.test(finding[field]))) {
          errors.push(label + ': ' + field + ' must be a loupe-<16 hex> fingerprint');
        }
      }
      if (finding.variantOf !== undefined && finding.family === undefined) {
        errors.push(label + ': family is required with variantOf');
      }
      if (finding.variantOf !== undefined &&
          (finding.variantOf === finding.id || finding.family === finding.id)) {
        errors.push(label + ': variantOf/family must name the original, ' +
          'not the finding itself');
      }
      errors.push(...validateStandards(finding.standards, label,
        finding.severity));
      errors.push(...validateSpecVerdict(finding.specVerdict, label,
        finding.verdict));
      // Tiered proof rides in the baseline too: a crafted record must
      // not store a CRITICAL/HIGH known finding with neither PoC nor
      // waiver, nor a waiver at CONFIRMED confidence.
      errors.push(...validatePocFields(finding, label, finding.verdict));
      if (finding.poc !== undefined && isPlainObject(finding.poc) &&
          typeof finding.poc.artifact === 'string') {
        // The artifact hash rides in files (create records it
        // even under .loupe/): a crafted baseline without it
        // could delete the PoC undetected after baselining.
        const recorded = baseline.files &&
          baseline.files[finding.poc.artifact];
        if (typeof recorded !== 'string' ||
            !/^[0-9a-f]{64}(:[0-7]{3,4})?$/.test(recorded)) {
          errors.push(label + ': poc artifact is not recorded ' +
            'with a content hash in baseline files; its ' +
            'deletion would go undetected');
        }
      }
      if (finding.outcome !== undefined &&
          (!['false-positive', 'accepted-risk', 'mitigated', 'used-in-tests']
            .includes(finding.outcome) ||
           typeof finding.outcomeExpiresAt !== 'string' ||
           !/^\d{4}-\d{2}-\d{2}$/.test(finding.outcomeExpiresAt) ||
           !validCalendarDate(finding.outcomeExpiresAt))) {
        errors.push(label + ': outcome must be a known outcome with a ' +
          'YYYY-MM-DD outcomeExpiresAt');
      } else if (finding.outcome !== undefined &&
          !expiryWithinHorizon(finding.outcomeExpiresAt,
            options.now || new Date())) {
        errors.push(label + ': outcomeExpiresAt is more than 2 years out');
      }
      if (finding.outcomeScope !== undefined &&
          (typeof finding.outcomeScope !== 'string' ||
           !finding.outcomeScope.trim() ||
           finding.outcomeScope.length > 500 ||
           CONTROL_OR_BIDI.test(finding.outcomeScope))) {
        errors.push(label + ': outcomeScope must be a non-empty string <=500 chars');
      }
      // Full disposition validation, same as findings.json: a known
      // record cannot carry a rejecting outcome (false-positive /
      // used-in-tests belong in rejected with a refuted verdict),
      // an outcome without reason/control, garbage scannerEvidence
      // or control types, or a control in .loupe/.
      errors.push(...validateOutcomeFields(finding, label,
        finding.verdict, options));
      if (finding.outcome === 'mitigated' &&
          (typeof finding.controlHash !== 'string' ||
           !/^[0-9a-f]{64}$/.test(finding.controlHash))) {
        errors.push(label + ': mitigated known finding must carry ' +
          'controlHash (sha256 of the cited control lines); an ' +
          'unhashed mitigation cannot be checked for weakening');
      } else if (finding.outcome !== 'mitigated' &&
          finding.controlHash !== undefined) {
        errors.push(label + ': controlHash is only for outcome "mitigated"');
      }
      if (finding.outcome === undefined &&
          (finding.outcomeReason !== undefined ||
           finding.outcomeExpiresAt !== undefined ||
           finding.outcomeScope !== undefined ||
           finding.outcomeOwner !== undefined ||
           finding.control !== undefined ||
           finding.controlHash !== undefined)) {
        errors.push(label + ': outcomeReason/outcomeExpiresAt/' +
          'outcomeScope/outcomeOwner/control without an outcome is a disposition ' +
          'with no decision; record the outcome or drop the fields');
      }
      if (finding.status !== 'known') errors.push(label + ': status must be "known"');
      if (typeof finding.file !== 'string' || !finding.file ||
          finding.file.split('/').some((part) => !part || part === '.' || part === '..')) {
        errors.push(label + ': bad file path');
      } else if (baseline.files && !Object.hasOwn(baseline.files, finding.file)) {
        errors.push(label + ': file is not in baseline files map');
      } else if (baseline.files && /^(link|secret|special|dir):/.test(baseline.files[finding.file])) {
        errors.push(label + ': file is not content-hashed in baseline');
      }
      for (const field of ['attackPath', 'impact', 'fix']) {
        if (finding[field] !== undefined &&
            (typeof finding[field] !== 'string' ||
             !finding[field].trim() || finding[field].length > 10000 ||
             CONTROL_OR_BIDI.test(finding[field]))) {
          errors.push(label + ': ' + field +
            ' must be a non-empty bounded string when present');
        }
      }
      for (const field of ['title', 'category', 'sink', 'condition']) {
        if (finding[field] !== undefined &&
            (typeof finding[field] !== 'string' || finding[field].length > 10000 ||
             CONTROL_OR_BIDI.test(finding[field]))) {
          errors.push(label + ': ' + field + ' must be a bounded string without control/bidi characters');
        }
      }
      // The stored id must be the fingerprint of the stored fields, so a
      // hand-crafted record cannot suppress an unrelated finding.
      if (finding.id !== fingerprint(finding)) {
        errors.push(label + ': id does not match its fingerprint');
      }
      if (seen.has(finding.id)) errors.push(label + ': duplicate id');
      seen.add(finding.id);
    });
    // Rejected list (optional for baselines written before the FP loop).
    // A crafted rejected record must not suppress a real finding: same
    // fingerprint binding as known findings, plus refutation, scope,
    // expiry, and a hashed control citation are all mandatory.
    if (baseline.rejected !== undefined) {
      if (!Array.isArray(baseline.rejected) ||
          baseline.rejected.length > 10000) {
        errors.push('baseline rejected must be an array of at most 10000 entries');
      } else {
        baseline.rejected.forEach((finding, index) => {
          const label = 'baseline rejected[' + index + ']';
          if (!isPlainObject(finding)) {
            errors.push(label + ' must be an object');
            return;
          }
          errors.push(...unknownKeyErrors(finding, new Set([
            'id', 'severity', 'confidence', 'verdict', 'title', 'file',
            'category', 'sink', 'standards', 'scannerEvidence',
            'outcome', 'refutation', 'outcomeReason', 'scope',
            'expiresAt', 'control', 'status',
          ]), label));
          errors.push(...unknownKeyErrors(finding.control, new Set(
            ['file', 'lineStart', 'lineEnd', 'name', 'hash']),
            label + '.control'));
          // Same disposition validation as findings.json, mapped
          // onto the rejected record shape: garbage scannerEvidence
          // / control types, a control.name object, or a control
          // cited in .loupe/ (e.g. .loupe/controls.json) is invalid.
          errors.push(...validateOutcomeFields({
            outcome: finding.outcome,
            outcomeReason: finding.outcomeReason,
            outcomeExpiresAt: finding.expiresAt,
            outcomeScope: finding.scope,
            control: isPlainObject(finding.control) ? {
              file: finding.control.file,
              lineStart: finding.control.lineStart,
              ...(finding.control.lineEnd !== undefined
                ? { lineEnd: finding.control.lineEnd } : {}),
              ...(finding.control.name !== undefined
                ? { name: finding.control.name } : {}),
            } : finding.control,
            scannerEvidence: finding.scannerEvidence,
            file: finding.file,
          }, label, 'refuted', options));
          if (!SEVERITIES.has(finding.severity)) errors.push(label + ': bad severity');
          if (!Object.hasOwn(CONFIDENCE_RANK, finding.confidence)) {
            errors.push(label + ': bad confidence');
          }
          if (finding.verdict !== 'refuted' || finding.status !== 'rejected') {
            errors.push(label + ': verdict must be "refuted" and status "rejected"');
          }
          if (!REJECTED_OUTCOMES.has(finding.outcome)) {
            errors.push(label + ': outcome must be one of ' +
              [...REJECTED_OUTCOMES].join(', ') +
              ' (accepted-risk is a known finding, never a rejection)');
          }
          for (const field of ['title', 'category', 'refutation',
            'outcomeReason', 'scope']) {
            if (typeof finding[field] !== 'string' || !finding[field].trim() ||
                finding[field].length > 10000 ||
                CONTROL_OR_BIDI.test(finding[field]) ||
                (['refutation', 'outcomeReason'].includes(field) &&
                 isPlaceholderText(finding[field]))) {
              errors.push(label + ': ' + field +
                ' must be a non-empty bounded string' +
                (['refutation', 'outcomeReason'].includes(field)
                  ? ' (a placeholder reason suppresses nothing)'
                  : ''));
            }
          }
          if (typeof finding.expiresAt !== 'string' ||
              !/^\d{4}-\d{2}-\d{2}$/.test(finding.expiresAt) ||
              !validCalendarDate(finding.expiresAt)) {
            errors.push(label + ': expiresAt must be a YYYY-MM-DD date ' +
              '(rejections expire; they never suppress forever)');
          } else if (!expiryWithinHorizon(finding.expiresAt,
              options.now || new Date())) {
            errors.push(label + ': expiresAt is more than 2 years out');
          }
          if (!isRepoRelativePath(finding.file)) {
            errors.push(label + ': bad file path');
          }
          const control = finding.control;
          if (!control || typeof control !== 'object' ||
              !isRepoRelativePath(control.file) ||
              !Number.isInteger(control.lineStart) || control.lineStart < 1 ||
              (control.lineEnd !== undefined &&
                (!Number.isInteger(control.lineEnd) ||
                 control.lineEnd < control.lineStart ||
                 control.lineEnd - control.lineStart > 200)) ||
              typeof control.hash !== 'string' ||
              !/^[0-9a-f]{64}$/.test(control.hash)) {
            errors.push(label + ': control must cite file:line with a ' +
              'sha256 hash of those lines');
          }
          errors.push(...validateStandards(finding.standards, label,
        finding.severity));
          if (finding.id !== fingerprint(finding)) {
            errors.push(label + ': id does not match its fingerprint');
          }
          if (seen.has(finding.id)) errors.push(label + ': duplicate id');
          seen.add(finding.id);
        });
      }
    }
  }
  return errors;
}

const SUPPRESSING_OUTCOMES = new Set([
  'false-positive', 'used-in-tests', 'mitigated', 'accepted-risk',
]);
const TEST_CONTROL_PATH =
  /(?:^|\/)(?:tests?|__tests__|spec|fixtures?|e2e)(?:\/|$)|\.(?:test|spec)\./;

// Defensive disposition check for library consumers handed an
// unvalidated document (SARIF suppression, scanner gate,
// refuted re-filing): a disposition suppresses only when it is
// internally valid — verdict compatible with the outcome
// (false-positive + confirmed suppresses nothing, mitigated +
// confirmed neither, and mitigated + conditional neither: a
// partial mitigation leaves a live conditional claim, so it
// gates and exports unsuppressed until it is refuted outright
// or an owner accepts the residual risk as accepted-risk), a
// reason, an unexpired in-horizon expiry
// (9999-99-99 and 2999-01-01 suppress nothing), a scope that
// covers the file, a real owner for accepted-risk, and a
// well-formed control citation where the outcome requires one.
// Schema validation remains the first line; this is the second,
// so skipping the validator cannot mint a suppression.
function dispositionSuppresses(finding, now = new Date()) {
  if (!isPlainObject(finding) ||
      !SUPPRESSING_OUTCOMES.has(finding.outcome)) return false;
  const verdict = verdictOf(finding);
  const compatible = {
    'false-positive': ['refuted'],
    'used-in-tests': ['refuted'],
    mitigated: ['refuted'],
    'accepted-risk': ['confirmed', 'conditional'],
  }[finding.outcome];
  if (!compatible.includes(verdict)) return false;
  if (typeof finding.outcomeReason !== 'string' ||
      !finding.outcomeReason.trim() ||
      finding.outcomeReason.length > 10000 ||
      CONTROL_OR_BIDI.test(finding.outcomeReason) ||
      // A placeholder reason (TODO/tbd) suppresses nothing,
      // however valid the rest of the disposition looks.
      isPlaceholderText(finding.outcomeReason) ||
      // A bare role word is no disposition reason either
      // ("owner"), though "owner accepted" and a coverage
      // invariant named "owner" stay readable elsewhere.
      /^(?:owner|owners)$/i.test(
        foldConfusables(finding.outcomeReason).trim())) {
    return false;
  }
  if (finding.verdictReason !== undefined &&
      (typeof finding.verdictReason !== 'string' ||
       isPlaceholderText(finding.verdictReason))) return false;
  const today = now.toISOString().slice(0, 10);
  if (typeof finding.outcomeExpiresAt !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}$/.test(finding.outcomeExpiresAt) ||
      !validCalendarDate(finding.outcomeExpiresAt) ||
      finding.outcomeExpiresAt < today ||
      !expiryWithinHorizon(finding.outcomeExpiresAt, now)) return false;
  if (finding.outcomeScope !== undefined &&
      !scopeCovers(finding.outcomeScope, finding.file)) return false;
  if (finding.outcome === 'accepted-risk') {
    if (!validOwner(finding.outcomeOwner)) return false;
    // Round 42: a single placeholder first name (john/
    // jane/doe/alice/bob) is no accepted-risk owner,
    // however resolvable a bare first name is as a
    // security-model owner; Alice Chen stays valid.
    const ownerTokens = foldConfusables(
      String(finding.outcomeOwner)).toLowerCase()
      .split(/[^a-z0-9]+/).filter(Boolean);
    if (ownerTokens.length === 1 &&
        PLACEHOLDER_FIRST_NAMES.has(ownerTokens[0])) {
      return false;
    }
  } else if (finding.outcomeOwner !== undefined) return false;
  const controlRequired = ['false-positive', 'mitigated', 'used-in-tests']
    .includes(finding.outcome);
  if (controlRequired || finding.control !== undefined) {
    const control = finding.control;
    if (!isPlainObject(control) ||
        !isRepoRelativePath(control.file) ||
        /^(?:\.loupe|\.git)\//.test(control.file) ||
        isSecretCitationPath(control.file) ||
        !Number.isInteger(control.lineStart) ||
        control.lineStart < 1 || control.lineStart > 10000000 ||
        (control.lineEnd !== undefined &&
          (!Number.isInteger(control.lineEnd) ||
           control.lineEnd < control.lineStart ||
           control.lineEnd - control.lineStart > 200)) ||
        (control.name !== undefined &&
          (typeof control.name !== 'string' ||
           !control.name.trim() || control.name.length > 200 ||
           CONTROL_OR_BIDI.test(control.name)))) return false;
    if (finding.outcome === 'used-in-tests' &&
        !TEST_CONTROL_PATH.test(control.file)) return false;
  }
  return true;
}

// Compare a fresh findings document + working tree against the baseline.
// known: baselined, not escalated, file untouched (do not re-report, do
// not block merge). new: confirmed/conditional and not known. resolved:
// baselined but absent from a full findings document.
function compareBaseline(root, baseline, doc, options = {}) {
  const currentFiles = hashTree(root, undefined, options.excludeFile);
  // Recorded PoC artifacts (often under .loupe/, which
  // hashTree skips) are re-hashed explicitly: a deleted or
  // edited PoC then surfaces in removedFiles/changedFiles
  // instead of silently losing the closure evidence. Only
  // artifacts the baseline recorded are injected, so an
  // unrecorded private PoC never appears as an added file.
  for (const prior of baseline.findings || []) {
    const artifact = prior.poc && prior.poc.artifact;
    if (typeof artifact === 'string' && baseline.files &&
        Object.hasOwn(baseline.files, artifact) &&
        !Object.hasOwn(currentFiles, artifact)) {
      const hash = currentPocHash(root, artifact);
      if (hash) currentFiles[artifact] = hash;
    }
  }
  const addedFiles = baseline.scope === 'subset' ? []
    : Object.keys(currentFiles)
      .filter((file) => !Object.hasOwn(baseline.files, file)).sort();
  const changedFiles = [];
  const removedFiles = [];
  for (const [file, hash] of Object.entries(baseline.files)) {
    if (!Object.hasOwn(currentFiles, file)) removedFiles.push(file);
    else if (currentFiles[file] !== hash) changedFiles.push(file);
  }
  const touched = new Set([...addedFiles, ...changedFiles, ...removedFiles]);
  const result = {
    addedFiles,
    changedFiles: changedFiles.sort(),
    removedFiles: removedFiles.sort(),
    known: [],
    new: [],
    resolved: [],
    unclear: [],
    refuted: [],
    rejectedSuppressed: [],
    rejectedReraise: [],
    expiredOutcomes: [],
    closurePending: [],
    refutedKnown: [],
    unknownFixVerifications: [],
    falsePositiveShare: falsePositiveShare(baseline),
  };
  // FP loop: a rejected finding stays suppressed only while its cited
  // control lines are byte-identical and its expiry has not passed.
  // Either event (or a fresh confirmed re-filing) re-raises it for a
  // new trace — the old refutation no longer describes the code.
  const today = (options.now || new Date()).toISOString().slice(0, 10);
  const refiled = new Set(doc ? doc.findings
    .filter((finding) => finding.kind !== 'design' &&
      Object.hasOwn(VERDICT_RANK, verdictOf(finding)))
    .map((finding) => fingerprint(finding)) : []);
  for (const rejected of baseline.rejected || []) {
    const reasons = [];
    if (rejected.expiresAt < today) {
      reasons.push('rejection expired ' + rejected.expiresAt);
    }
    let currentHash = null;
    try {
      currentHash = controlHash(root, rejected.control);
    } catch (_) {
      reasons.push('cited control ' + rejected.control.file + ':' +
        rejected.control.lineStart + ' is unreadable or moved');
    }
    if (currentHash && currentHash !== rejected.control.hash) {
      reasons.push('cited control code changed at ' +
        rejected.control.file + ':' + rejected.control.lineStart);
    }
    if (refiled.has(rejected.id)) {
      reasons.push('re-filed as confirmed/conditional with new evidence');
    }
    if (!scopeCovers(rejected.scope, rejected.file)) {
      reasons.push('rejection scope "' + rejected.scope +
        '" does not cover ' + rejected.file +
        '; a rejection scoped elsewhere suppresses nothing here');
    }
    if (reasons.length) {
      result.rejectedReraise.push({
        id: rejected.id, category: rejected.category,
        outcome: rejected.outcome, reasons,
      });
    } else {
      result.rejectedSuppressed.push(rejected.id);
    }
  }
  // A known finding whose outcome (accepted risk / mitigation) expired
  // is overdue for re-decision even in files-only mode.
  result.expiredOutcomes = (baseline.findings || [])
    .filter((finding) => finding.outcomeExpiresAt &&
      finding.outcomeExpiresAt < today)
    .map((finding) => finding.id);
  if (!doc) {
    result.carryOver = baseline.findings.map((finding) => finding.id);
    return result;
  }
  const baselined = new Map(baseline.findings.map((finding) => [finding.id, finding]));
  const securityFindings = doc.findings.filter(
    (finding) => finding.kind !== 'design');
  const current = securityFindings.filter(
    (finding) => Object.hasOwn(VERDICT_RANK, verdictOf(finding)));
  result.unclear = securityFindings
    .filter((finding) => verdictOf(finding) === 'unclear')
    .map((finding) => fingerprint(finding));
  result.refuted = securityFindings
    .filter((finding) => ['refuted', 'unchecked'].includes(verdictOf(finding)) &&
      baselined.has(fingerprint(finding)))
    .map((finding) => fingerprint(finding));
  const presentIds = new Set(
    securityFindings.map((finding) => fingerprint(finding)));
  // Closure evidence by fingerprint: top-level fixVerifications, plus
  // an embedded fixVerification on a re-filed finding (the fixer kept
  // the finding in the document to show the before/after). Either way
  // the record, not the absence, is what closes.
  const closureEvidence = new Map();
  for (const fv of (doc.fixVerifications || [])) {
    closureEvidence.set(fv.finding, fv);
  }
  for (const finding of securityFindings) {
    if (finding.fixVerification &&
        !closureEvidence.has(fingerprint(finding))) {
      closureEvidence.set(fingerprint(finding), finding.fixVerification);
    }
  }
  // Closure evidence naming no baselined finding is a typo or a stale
  // record: surface it, never silently drop it (the intended finding
  // would otherwise pend with a misleading absence reason).
  const baselinedIds = new Set(baseline.findings.map((f) => f.id));
  result.unknownFixVerifications = (doc.fixVerifications || [])
    .map((fv) => fv.finding)
    .filter((id) => !baselinedIds.has(id));
  // Marker continuity: closure evidence must judge the same PoC the
  // baseline recorded, on the same marker — a different marker is a
  // different (possibly gaming) proof.
  // The regression test must exist in this tree (and contain
  // the named test when a name is given): a fixVerification
  // citing a nonexistent test file is fabricated closure
  // evidence, however complete the rest of the record looks.
  const regressionFileCache = new Map();
  const regressionTestGaps = (fv) => {
    if (!isPlainObject(fv) || !isPlainObject(fv.regressionTest) ||
        typeof fv.regressionTest.file !== 'string') return [];
    const test = fv.regressionTest;
    if (!isRepoRelativePath(test.file) ||
        /^(?:\.loupe|\.git)\//.test(test.file) ||
        isSecretCitationPath(test.file)) {
      return ['regressionTest.file ' + test.file +
        ' is not a canonical repository test path'];
    }
    let content = regressionFileCache.get(test.file);
    if (content === undefined) {
      try {
        let current = path.resolve(root);
        for (const part of test.file.split('/').slice(0, -1)) {
          current = path.join(current, part);
          if (fs.lstatSync(current).isSymbolicLink()) {
            throw new Error('symlinked directory');
          }
        }
        const stat = fs.lstatSync(path.join(root, test.file));
        if (!stat.isFile()) throw new Error('not a regular file');
        content = stat.size > MAX_BASELINE_BYTES ? null
          : fs.readFileSync(path.join(root, test.file), 'utf8');
      } catch (_) {
        content = false;
      }
      regressionFileCache.set(test.file, content);
    }
    if (content === false) {
      return ['regressionTest.file ' + test.file +
        ' does not exist as a regular file in this tree; ' +
        'closure evidence must cite a real regression test'];
    }
    if (typeof test.name === 'string' && test.name.trim() &&
        (content === null || !content.includes(test.name))) {
      return ['regressionTest.name "' + test.name +
        '" does not appear in ' + test.file +
        '; the cited test is stale or fabricated'];
    }
    return [];
  };
  const closureGaps = (prior, fv) => {
    const gaps = fixVerificationGaps(fv);
    if (prior.poc && fv && fv.marker !== prior.poc.marker) {
      gaps.push('marker does not match the baselined poc.marker');
    }
    gaps.push(...regressionTestGaps(fv));
    return gaps;
  };
  const closedIds = new Set();
  for (const prior of baseline.findings) {
    const fv = closureEvidence.get(prior.id);
    if (fv && closureGaps(prior, fv).length === 0) closedIds.add(prior.id);
  }
  // Known mitigated findings whose cited control lines weakened
  // (or vanished, or were never hashed) since baselining: the
  // mitigation no longer describes the code, so they un-know /
  // pend closure instead of staying known/resolving silently.
  const weakenedMitigations = new Set();
  for (const prior of baseline.findings) {
    if (prior.outcome !== 'mitigated') continue;
    let currentHash = null;
    try {
      currentHash = prior.control ? controlHash(root, prior.control) : null;
    } catch (_) { currentHash = null; }
    if (!prior.controlHash || currentHash !== prior.controlHash) {
      weakenedMitigations.add(prior.id);
    }
  }
  // A known finding re-filed as refuted/unchecked is a closure
  // claim, not presence: bare refuted (no outcome/control) used
  // to count as "present" and bury a known HIGH at exit 0. It
  // closes only with a verified disposition — a rejecting
  // outcome whose cited control exists and hashes in THIS tree
  // right now (a fresh false-positive citing a nonexistent
  // control verifies nothing), unexpired, scope-covering, and
  // not severity-downgraded. Anything else pends closure and
  // gates in main (refutedKnown), like incomplete evidence.
  const currentIds = new Set(current.map((finding) =>
    fingerprint(finding)));
  const verifiedRefutedIds = new Set();
  const refutedKnownById = new Map();
  for (const finding of securityFindings) {
    const id = fingerprint(finding);
    const prior = baselined.get(id);
    if (!prior || closedIds.has(id) || currentIds.has(id) ||
        !['refuted', 'unchecked'].includes(verdictOf(finding))) continue;
    const reasons = [];
    if (verdictOf(finding) === 'unchecked') {
      reasons.push('re-filed as unchecked; an unchecked claim ' +
        'cannot close a known finding');
    } else if (!REJECTED_OUTCOMES.has(finding.outcome)) {
      reasons.push('re-filed as refuted without a rejecting ' +
        'outcome (false-positive/used-in-tests/mitigated) and ' +
        'cited control; a bare refutation buries nothing');
    } else if (!dispositionSuppresses(finding,
        options.now || new Date())) {
      reasons.push('refuted disposition is not internally valid ' +
        '(reason, unexpired in-horizon expiry, covering scope, ' +
        'and a well-formed control citation are required)');
    } else {
      try {
        controlHash(root, finding.control);
      } catch (error) {
        reasons.push('cited control does not verify in this ' +
          'tree: ' + error.message);
      }
    }
    if (SEVERITY_RANK[finding.severity] <
        SEVERITY_RANK[prior.severity]) {
      reasons.push('re-filed at lower severity (' +
        finding.severity + ' < baselined ' + prior.severity +
        '); a downgrade cannot launder closure');
    }
    // Material-change checks, same discipline as a confirmed
    // re-filing un-knowing: the baselined verdict judged the old
    // claim, so a refutation of a materially different claim
    // (confidence downgraded, CWE/OWASP classification changed,
    // attackPath/impact/fix rewritten, PoC dropped or swapped)
    // pends closure instead of resolving the known finding.
    if (CONFIDENCE_RANK[finding.confidence] <
        CONFIDENCE_RANK[prior.confidence]) {
      reasons.push('re-filed at lower confidence (' +
        finding.confidence + ' < baselined ' + prior.confidence +
        '); a confidence downgrade cannot launder closure');
    }
    if (prior.standards &&
        standardsSignature(finding.standards) !==
          standardsSignature(prior.standards)) {
      reasons.push('classification (CWE/OWASP signature) changed ' +
        'since baselining; the refutation judges a differently ' +
        'classified defect');
    }
    for (const field of ['attackPath', 'impact', 'fix']) {
      if (prior[field] !== undefined &&
          finding[field] !== prior[field]) {
        reasons.push(field + ' rewritten since baselining; the ' +
          'refutation judges a different claim than the one ' +
          'baselined');
      }
    }
    if (prior.poc !== undefined && finding.poc === undefined) {
      reasons.push('baselined PoC dropped in the refuted ' +
        're-filing; closure evidence weakened');
    } else if (prior.poc !== undefined && finding.poc !== undefined &&
        (finding.poc.marker !== prior.poc.marker ||
         finding.poc.artifact !== prior.poc.artifact ||
         finding.poc.reproducesOnBaseline !==
           prior.poc.reproducesOnBaseline)) {
      reasons.push('PoC marker/artifact changed since ' +
        'baselining; the refutation judges different proof');
    }
    // Same material-change discipline for the remaining claim
    // fields a confirmed re-filing un-knows on: entry point,
    // invariants, evidence level, spec verdict, variant family,
    // or trace changed-or-dropped since baselining pends closure
    // (the refutation judges a different claim). Fields absent
    // from an old baseline are annotation when first added.
    if (prior.entryPoint !== undefined &&
        finding.entryPoint !== prior.entryPoint) {
      reasons.push('entryPoint changed or dropped since ' +
        'baselining; the refutation judges a different surface');
    }
    if (prior.invariants !== undefined &&
        JSON.stringify([...(finding.invariants || [])].sort()) !==
          JSON.stringify([...prior.invariants].sort())) {
      reasons.push('invariants citation changed or dropped since ' +
        'baselining; the refutation judges a different claim');
    }
    if (prior.evidenceLevel !== undefined &&
        finding.evidenceLevel !== prior.evidenceLevel) {
      reasons.push('evidenceLevel changed or dropped since ' +
        'baselining; the refutation rests on different evidence');
    }
    if (prior.specVerdict !== undefined &&
        (!finding.specVerdict ||
         finding.specVerdict.verdict !== prior.specVerdict.verdict ||
         finding.specVerdict.requirement !==
           prior.specVerdict.requirement ||
         finding.specVerdict.source !== prior.specVerdict.source)) {
      reasons.push('specVerdict changed or dropped since ' +
        'baselining; the refutation re-judges the requirement');
    }
    if (prior.family !== undefined &&
        (finding.family !== prior.family ||
         finding.variantOf !== prior.variantOf)) {
      reasons.push('variantOf/family changed or dropped since ' +
        'baselining; the refutation judges a different variant');
    }
    if (prior.trace !== undefined &&
        JSON.stringify(finding.trace || null) !==
          JSON.stringify(prior.trace)) {
      reasons.push('trace changed or dropped since baselining; ' +
        'the refutation judges a different source->sink path');
    }
    if (reasons.length) {
      const entry = { id, severity: prior.severity, reasons };
      result.refutedKnown.push(entry);
      refutedKnownById.set(id, entry);
    } else {
      verifiedRefutedIds.add(id);
    }
  }
  const touchedDirs = new Set([...touched].map((file) => path.posix.dirname(file)));
  for (const finding of current) {
    const id = fingerprint(finding);
    const prior = baselined.get(id);
    // Standards tagging interplay: adding tags to a finding baselined
    // before tagging existed is annotation, not escalation — it must
    // not un-know every baselined finding on rollout. But changing the
    // classification signature of a tagged finding (primary CWE / OWASP
    // ids added, changed, or dropped) reclassifies what the defect is,
    // so it un-knows, like an
    // invariants-citation change. Secondary CWEs are annotation.
    const reclassified = prior && prior.standards &&
      standardsSignature(finding.standards) !== standardsSignature(prior.standards);
    const escalated = prior && (
      // The baselined PoC artifact itself was deleted or
      // edited since baselining: the recorded proof no longer
      // exists as baselined, so the finding un-knows.
      (prior.poc && touched.has(prior.poc.artifact)) ||
      weakenedMitigations.has(id) ||
      SEVERITY_RANK[finding.severity] > SEVERITY_RANK[prior.severity] ||
      // Downgrade un-knows too: HIGH->MEDIUM (or confidence down)
      // staying known let a re-baseline launder a HIGH finding
      // into MEDIUM absence-closure with no fixVerification.
      SEVERITY_RANK[finding.severity] < SEVERITY_RANK[prior.severity] ||
      CONFIDENCE_RANK[finding.confidence] < CONFIDENCE_RANK[prior.confidence] ||
      VERDICT_RANK[verdictOf(finding)] > VERDICT_RANK[prior.verdict] ||
      CONFIDENCE_RANK[finding.confidence] > CONFIDENCE_RANK[prior.confidence] ||
      (finding.condition || '') !== (prior.condition || '') ||
      reclassified ||
      JSON.stringify([...(finding.invariants || [])].sort()) !==
        JSON.stringify([...(prior.invariants || [])].sort()) ||
      // Adding a variant link to a pre-variant baseline is annotation;
      // changing or dropping a recorded family reclassifies the defect.
      (prior.family !== undefined &&
        (finding.family !== prior.family ||
         finding.variantOf !== prior.variantOf)) ||
      // Evidence weakened: a baselined PoC replaced by a waiver (or
      // dropped) un-knows the finding even though confidence fell.
      (prior.poc !== undefined && finding.poc === undefined) ||
      // Adding a spec verdict is annotation; changing or dropping a
      // recorded one re-judges the requirement, so it un-knows.
      (prior.outcomeScope !== undefined &&
        !scopeCovers(prior.outcomeScope, prior.file)) ||
      // Disposition change/drop un-knows: the outcome, its reason,
      // scope, expiry, or cited control changing (or vanishing) in
      // the fresh document is a new decision, not the baselined
      // one — including a fresh scope that no longer covers the
      // file ("exclude src/a.js").
      (prior.outcome || null) !== (finding.outcome || null) ||
      (prior.outcome !== undefined &&
        ((prior.outcomeReason || '') !== (finding.outcomeReason || '') ||
         (prior.outcomeScope || '') !== (finding.outcomeScope || '') ||
         (prior.outcomeOwner || '') !== (finding.outcomeOwner || '') ||
         (prior.outcomeExpiresAt || '') !==
           (finding.outcomeExpiresAt || '') ||
         JSON.stringify(prior.control || null) !==
           JSON.stringify(finding.control || null))) ||
      (finding.outcomeScope !== undefined &&
        !scopeCovers(finding.outcomeScope, finding.file)) ||
      (prior.specVerdict !== undefined &&
        (!finding.specVerdict ||
         finding.specVerdict.verdict !== prior.specVerdict.verdict ||
         finding.specVerdict.requirement !==
           prior.specVerdict.requirement ||
         finding.specVerdict.source !== prior.specVerdict.source)) ||
      // Material weakening/change un-knows: evidence level
      // downgraded (runtime -> source) or changed at all, entry
      // point moved, attack path / impact / fix rewritten, PoC
      // marker or artifact swapped, trace changed/dropped, or
      // waiver reason changed. The baselined verdict judged the
      // old claim; the new claim is new. (Fields absent from an
      // old baseline are annotation when first added.)
      (prior.evidenceLevel !== undefined &&
        finding.evidenceLevel !== prior.evidenceLevel) ||
      (prior.entryPoint !== undefined &&
        finding.entryPoint !== prior.entryPoint) ||
      (prior.attackPath !== undefined &&
        finding.attackPath !== prior.attackPath) ||
      (prior.impact !== undefined &&
        finding.impact !== prior.impact) ||
      (prior.fix !== undefined && finding.fix !== prior.fix) ||
      (prior.poc !== undefined && finding.poc !== undefined &&
        (finding.poc.marker !== prior.poc.marker ||
         finding.poc.artifact !== prior.poc.artifact ||
         finding.poc.reproducesOnBaseline !==
           prior.poc.reproducesOnBaseline)) ||
      (prior.trace !== undefined &&
        JSON.stringify(finding.trace || null) !==
          JSON.stringify(prior.trace)) ||
      (prior.pocWaiver !== undefined &&
        (!finding.pocWaiver ||
         finding.pocWaiver.reason !== prior.pocWaiver.reason)));
    const unhashed = !Object.hasOwn(baseline.files, finding.file);
    const nearbyChange = touchedDirs.has(path.posix.dirname(finding.file));
    if (prior && closedIds.has(id)) {
      // Re-filed with complete fix-verification: closed, not known/new.
    } else if (prior && !escalated && !unhashed && !nearbyChange) result.known.push(id);
    else result.new.push(finding);
  }
  for (const prior of baseline.findings) {
    if (closedIds.has(prior.id) || verifiedRefutedIds.has(prior.id)) {
      result.resolved.push(prior.id);
      continue;
    }
    if (refutedKnownById.has(prior.id)) {
      result.closurePending.push({
        id: prior.id, severity: prior.severity,
        reasons: refutedKnownById.get(prior.id).reasons,
      });
      continue;
    }
    if (presentIds.has(prior.id)) continue;
    // Absent from the fresh document. CRITICAL/HIGH absence is a claim,
    // not proof: without complete fix-verification it stays open as
    // closurePending. A supplied-but-incomplete record pends at any
    // severity (the evidence contradicts closure). MEDIUM and below
    // with no record close on absence, as before.
    const fv = closureEvidence.get(prior.id);
    if (weakenedMitigations.has(prior.id) && !fv) {
      result.closurePending.push({
        id: prior.id, severity: prior.severity,
        reasons: ['mitigating control weakened, moved, or was ' +
          'never hashed since baselining; absence does not close ' +
          'a finding whose mitigation no longer holds'],
      });
    } else if (fv) {
      result.closurePending.push({
        id: prior.id, severity: prior.severity,
        reasons: closureGaps(prior, fv),
      });
    } else if (prior.poc && touched.has(prior.poc.artifact)) {
      result.closurePending.push({
        id: prior.id, severity: prior.severity,
        reasons: ['poc artifact was deleted or changed since ' +
          'baselining; absence does not close a finding whose ' +
          'recorded proof is gone'],
      });
    } else if (['CRITICAL', 'HIGH'].includes(prior.severity)) {
      result.closurePending.push({
        id: prior.id, severity: prior.severity,
        reasons: ['absent from findings with no fixVerification ' +
          '(pocBefore reproduced, pocAfter blocked, variants, sibling ' +
          'paths, regression test) — absence, diff inspection, and ' +
          'scanner-green are not closure evidence'],
      });
    } else {
      result.resolved.push(prior.id);
    }
  }
  return result;
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      args._.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    const key = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
    if (Object.hasOwn(args, key)) {
      // Name only known flags; an unknown name may itself
      // be secret-shaped.
      throw new Error(BOOL_FLAGS.has(key) || VALUE_FLAGS.has(key)
        ? 'duplicate flag --' + key
        : 'duplicate unknown flag (name redacted)');
    }
    if (BOOL_FLAGS.has(key)) {
      if (eq !== -1) throw new Error('--' + key + ' takes no value');
      args[key] = true;
    } else if (VALUE_FLAGS.has(key)) {
      // argv is cliGate-normalized: a --value here came
      // from --flag=--value and is consumed as the value.
      const value = eq === -1 ? argv[++i] : arg.slice(eq + 1);
      if (!value) throw new Error('--' + key + ' needs a value');
      args[key] = value;
    } else {
      throw new Error('unknown flag (name redacted)');
    }
  }
  return args;
}

// Refuse to write/read the private baseline through a symlinked
// directory inside the repo (a committed symlink could redirect it).
function assertNoSymlinkDirs(root, target) {
  assertNoSymlinkDirsBelow(target, root);
}

// Does an outcome scope cover this finding file? A scope token must
// equal the file or be a directory prefix at a path boundary —
// substring naming is not coverage ("src/a.js.bak" does not cover
// src/a.js), and a negated scope covers nothing: a negation token
// before the path token (excluded/uncovered/outside/doesn't-cover/
// isn't-covered/non-covered/except/not/no/never/without, the verbs
// exclude/omit/skip/ignore/waive/drop/remove, exception/exemption,
// "out of scope src/a.js", attached "not:src/a.js" /
// "except=src/a.js") or after it through a copula/dash window
// ("src/a.js excluded", "src/a.js is/has been/got/stays/is
// currently/is also/— now excluded", "src/a.js — excluded",
// "src/a.js is exempt/waived", "src/a.js is not covered")
// negates that path. Curly apostrophes normalize (doesn’t cover).
// A negated specific path overrides a broader positive prefix
// ("covers src/ but not src/a.js" does not cover src/a.js). Path
// segments are not negation words (src/no/a.js is a path).
// Anything else suppresses nothing here.
// SCOPE_NEGATIONS lives in findings.js so security-model.js
// shares the exact negation vocabulary (no require cycle).

function scopeCovers(scope, file) {
  if (typeof scope !== 'string' || !scope.trim()) return false;
  // Bounded, fail-closed: a huge scope (outcomeScope validates
  // at <=500 chars; this is the library backstop) and any
  // control/bidi/zero-width character cover nothing — a
  // zero-width joiner inside "ex\u200bcluded" must not defeat
  // the negation, and invisible text is never a scope.
  if (scope.length > 5000 || CONTROL_OR_BIDI.test(scope)) {
    return false;
  }
  // "src/a.js covered?" is a question, not coverage: the attached
  // question mark makes the scope uncertain, and uncertain scopes
  // cover nothing (token punctuation stripping must not erase it).
  if (/\b(?:covered|included|coverage)\?/i.test(scope)) return false;
  const stripToken = (token) => {
    // Braces are not wrappers (round 44): a brace
    // group with no comma alternative ({src/a.js})
    // is a literal brace-spelled path and covers
    // nothing, so { and } survive stripping and the
    // mention never equals the file.
    let out = token
      .replace(/^[`'"\u201c\u201d\u2018\u2019([<*_~#>|\u2014\u2013+!~^\u00ac\u2717\u00d7\u2212\u2260\u2209\u220c\u2262\u21ae\u2298\u2205\u2718\u2715\u2573\u2a2f\u2010\u2216\u2249\u2204\u2284\u2285\u226d\u2224\u2226\u2288\u2289\u2716\u274c\u26d4\u2300\u2296\u229d\u233d\u2349\u235c\u2572\u29b8\u29bb\u29bc\u29f5\u29f6\u29f7\u2a38\u2012\u2015\u2e3a\u2e3b\ufe58\ufe63\u2208\u220b\u2261\u2282\u2283\u2248\u2223\u2225\u2194\u2203\u224d\u2286\u2287\u0334-\u0338\u20d2\u20d3\u20e0\u20e5\u20e6\u20eb=\u{1f5d9}\u{1f6ab}-]+/u, '');
    // Round 43: a leading negation glyph by shape family
    // (cross/ban/stop/circled-times and kin, lib.js
    // hasNegationGlyph) strips like the listed glyphs,
    // so the negated mention is judged, not dropped.
    const glyphCluster = /^[^\w\s]+/u.exec(out);
    if (glyphCluster && hasNegationGlyph(glyphCluster[0])) {
      out = out.slice(glyphCluster[0].length);
    }
    return out
      .replace(/[`'"\u201c\u201d\u2018\u2019)\]>*_~!?\u2026.:;]+$/, '');
  };
  // Space paths ("src/my file.js covered") tokenize into
  // fragments that never equal the file, so an accepted-risk
  // suppression for a space-named file was unrecordable.
  // Exact-path match before tokenizing: occurrences of the
  // file (and its space-bearing ancestor prefixes) are
  // encoded as one token (space -> U+E000, decoded back in
  // `clean` below), so negation windows judge the mention
  // exactly like a space-free path.
  // Preserve \u2260/\u2209 through folding (foldConfusables
  // maps them to "="/"in-sign"): "src/ \u2260src/a.js" is a
  // negated mention overriding the broader prefix, not an
  // assignment. An attached em/en dash ("\u2014src/a.js")
  // encodes as the U+E001 negation marker before the dash
  // becomes a token separator below. Round 41: the
  // overlay-negated glyphs (\u220c \u2262 \u21ae and kin)
  // preserve the same way (the fold strips their
  // combining slash, leaving the positive base), and a
  // spaced em/en dash ("src/ \u2013 src/a.js") encodes as
  // the marker too, like the spaced "--" below.
  const NEGATED_GLYPHS = ['\u220c', '\u2262', '\u21ae',
    '\u2249', '\u2204', '\u2284', '\u2285', '\u226d',
    '\u2224', '\u2226', '\u2288', '\u2289'];
  let rawScope = scope
    .replace(/\u2260/g, '\uE002').replace(/\u2209/g, '\uE003');
  NEGATED_GLYPHS.forEach((glyph, at) => {
    rawScope = rawScope.split(glyph)
      .join(String.fromCharCode(0xE006 + at));
  });
  let foldedScope = foldConfusables(rawScope)
    .replace(/\uE002/g, '\u2260').replace(/\uE003/g, '\u2209');
  NEGATED_GLYPHS.forEach((glyph, at) => {
    foldedScope = foldedScope
      .split(String.fromCharCode(0xE006 + at)).join(glyph);
  });
  foldedScope = foldedScope
    .replace(/(^|[\s,;])[\u2014\u2013](?=\S)/g, '$1\uE001')
    .replace(/(^|[\s,;])[\u2014\u2013](?=\s+\S)/g, '$1\uE001');
  if (typeof file === 'string' && file.includes(' ')) {
    const candidates = [file];
    let prefix = file;
    while (prefix.includes('/')) {
      prefix = prefix.slice(0, prefix.lastIndexOf('/'));
      if (prefix.includes(' ')) candidates.push(prefix);
    }
    for (const candidate of candidates) {
      foldedScope = foldedScope.split(candidate)
        .join(candidate.replace(/ /g, '\uE000'));
    }
  }
  const tokens = foldedScope.replace(/[‘’]/g, "'")
    .replace(/[\u2014\u2013]/g, ' ')
    .split(/[\s,;]+/)
    .map((token) => {
      // Attached symbol negation (-src/a.js, ^src/a.js,
      // !=src/a.js, <>src/a.js, and round 40's full
      // \u2260\u2209\u2212\u2014+*\u2717\u00d7 family, round
      // 41's \u220c\u2262\u21ae\u2298\u2205\u2718\u2715
      // \u2573\u2a2f\u2013\u2010\u2216 kin) is a
      // negated mention, not punctuation to strip into
      // coverage: encode it as a U+E001 prefix the mention
      // judge below reads. Bold (**src/a.js**,
      // **`src/a.js`**) is a benign wrapper, not a symbol
      // cluster: unwrap it before judging the cluster.
      if (token.startsWith('\uE001')) return token;
      // Round 43: a bare negation glyph token, or a
      // letter/digit base carrying a combining stroke/
      // solidus overlay (src/ \u274e src/a.js, src/
      // x\u0336 src/a.js), is the spaced sign alone; the
      // same cluster attached to a path (\u274esrc/a.js,
      // x\u0336src/a.js) negates that mention.
      if (!token.includes('/') && hasNegationGlyph(token) &&
          (/^[^A-Za-z0-9]+$/.test(token) ||
           /^[A-Za-z0-9][\u0334-\u0338\u20d2\u20d3\u20e0\u20e5\u20e6\u20eb]+$/
             .test(token))) {
        return '\uE001';
      }
      const overlayAt = token.search(
        /[\u0334-\u0338\u20d2\u20d3\u20e0\u20e5\u20e6\u20eb]/);
      if (overlayAt !== -1 && overlayAt <= 2 &&
          token.includes('/')) {
        const rest = stripToken(token.slice(overlayAt + 1));
        if (rest) return '\uE001' + rest;
      }
      const unwrapped = token
        .replace(/^(?:\*\*|__)+/, '')
        .replace(/^[`'"([{<>#]+/, '');
      const cluster = /^[^\w\s]+/.exec(unwrapped);
      const symbolNegated = Boolean(cluster) &&
        !/^(\*\*|__)$/.test(cluster[0]) &&
        (hasNegationGlyph(cluster[0]) ||
         /[!~^\u2260\u00ac\u2209\u2212\u2014+*\u2717\u00d7\-\u220c\u2262\u21ae\u2298\u2205\u2718\u2715\u2573\u2a2f\u2013\u2010\u2216\u2249\u2204\u2284\u2285\u226d\u2224\u2226\u2288\u2289]/
          .test(cluster[0]) ||
         (cluster[0].includes('<') &&
          cluster[0].includes('>')));
      const stripped = stripToken(token);
      // A pure spaced negation sign ("src/ ! src/a.js",
      // "src/ -- src/a.js", round 41) is the marker alone;
      // stripping it to "" erased the negation and the
      // broader prefix covered. The reduce below merges
      // the marker into the next mention.
      if (symbolNegated && cluster &&
          cluster[0] === unwrapped) return '\uE001';
      return symbolNegated && stripped
        ? '\uE001' + stripped : stripped;
    })
    .filter(Boolean)
    // A spaced unambiguous negation sign ("src/ \u2260
    // src/a.js", "! src/a.js", "src/ -- src/a.js")
    // negates the next mention exactly like the attached
    // spelling; the pure-sign tokens arrive here as the
    // U+E001 marker alone.
    .reduce((merged, token) => {
      if (token === '\uE001') {
        if (merged[merged.length - 1] !== '\uE001') {
          merged.push('\uE001');
        }
      } else if (merged[merged.length - 1] === '\uE001') {
        // A spaced dash before a copula/adverb/negation
        // word is a separator, not a sign governing that
        // word ("src/a.js \u2014 now excluded" negates via
        // the copula window): drop the marker and keep
        // the word for the window judge. Before a path
        // mention the marker merges and negates it.
        const lower = token.toLowerCase();
        if (SCOPE_NEGATIONS.has(lower) ||
            ['is', 'are', 'was', 'were', 'be', 'been',
              'being', 'now', 'currently', 'also', 'still',
              'already', 'covered', 'included', 'coverage']
              .includes(lower) || /ly$/.test(lower)) {
          merged[merged.length - 1] = token;
        } else {
          merged[merged.length - 1] = '\uE001' + token;
        }
      } else {
        merged.push(token);
      }
      return merged;
    }, [])
    .filter((token) => token !== '\uE001')
    // Slash-joined negation words ("excluded/omitted src/a.js")
    // are prose, not a path: split them so each word can negate.
    .flatMap((token) => {
      if (!/^[a-z'-]+(\/[a-z'-]+)+$/i.test(token)) return [token];
      const parts = token.split('/');
      const isNegPart = (part) => part.toLowerCase()
        .replace(/'/g, '').split('-')
        .some((piece) => SCOPE_NEGATIONS.has(piece));
      return parts.some(isNegPart) ? parts : [token];
    });
  const isNegation = (rawToken) => {
    // A symbol-wrapped negation word (~excluded~) is still
    // the negation word; the U+E001 marker only negates a
    // path mention, it does not hide the word.
    const token = rawToken && rawToken.startsWith('\uE001')
      ? rawToken.slice(1) : rawToken;
    if (!token) return false;
    // "src/a.js n/a" and "src/a.js to-do" cover nothing: these
    // spellings carry a slash/hyphen the generic check misses.
    if (['n/a', 'to-do', 'to-be-done', 'na'].includes(
      token.toLowerCase())) return true;
    if (token.includes('/')) return false;
    // Hyphenated prose negates (does-not-cover, non-covered);
    // a hyphenated path segment does not (no slash check above).
    return token.toLowerCase().replace(/'/g, '').split('-')
      .some((part) => SCOPE_NEGATIONS.has(part));
  };
  const covering = [];
  tokens.forEach((token, index) => {
    // Attached prefix negation: not:src/a.js, except=src/a.js.
    // The path after the prefix is the negated mention, so it
    // can override a broader positive prefix ("src/ not:src/a.js").
    // Built from the same negation set so the attached and
    // spaced spellings cannot drift apart.
    const symbolNegated = token.startsWith('\uE001');
    const bareToken = symbolNegated ? token.slice(1) : token;
    const attachedMatch = ATTACHED_NEGATION_RE.exec(bareToken);
    const attached = Boolean(attachedMatch) || symbolNegated;
    const clean = stripToken(attachedMatch ? attachedMatch[1] : bareToken)
      .replace(/^\.\//, '').replace(/^\/+/, '')
      .replace(/\/{2,}/g, '/').replace(/\/+$/, '')
      .replace(/\uE000/g, ' ');
    if (!(clean === file || file.startsWith(clean + '/'))) return;
    // Negation after the path, through a copula/dash window:
    // "src/a.js is excluded", "src/a.js — not covered",
    // "src/a.js is out of scope".
    let after = index + 1;
    const windowTokens = [];
    while (after < tokens.length &&
        (/^(is|are|was|were|be|been|being|remains|remain|remained|has|have|had|got|gets|get|stays|stay|stayed|currently|also|now|still|presently|already|just|will|shall|must|should|might|could|would|can|may|ought|needs|need|about|expected|supposed|maybe|perhaps|well|soon|hereby|set|seems|appears|slated|scheduled|intended|meant|marked|considered|deemed|regarded|classified|designated|planned|yet|pending|awaiting|likely|presumably|for|as|earmarked|queued|targeted|up|due|missing|needs|requires|lacks|awaits|coverage|inclusion|covering|needing|in|of|review|a|an|the|audit|on|with|under|by|means|way|form|shape|entirely|never|been|being|no|not|needed|required|wanted|awaited|lacking|absent|outstanding|overdue|waiting|gap|none|to|going|became|become|becomes|—|–|-|:|=)$/i
          .test(tokens[after]) ||
         /^[a-z]+ly$/i.test(tokens[after]))) {
      windowTokens.push(tokens[after].toLowerCase());
      after += 1;
    }
    // An uncertain scope covers nothing: "might be covered",
    // "possibly covered" suppress nothing, symmetric with
    // modal + excluded.
    const assertiveAdverbs = ['fully', 'explicitly',
      'effectively', 'basically', 'technically', 'currently',
      'already', 'recently', 'presently'];
    const uncertain = windowTokens.some((token) =>
      ['might', 'could', 'would', 'may', 'maybe', 'perhaps',
        'should', 'ought', 'will', 'shall', 'going', 'slated',
        'scheduled', 'intended', 'meant', 'planned', 'yet',
        'pending', 'awaiting', 'seems', 'appears', 'likely', 'to',
        'needs', 'need', 'needing', 'requires', 'lacks',
        'awaits', 'due',
        'earmarked', 'queued', 'targeted', 'up', 'marked', 'set',
        'considered', 'deemed', 'classified', 'regarded',
        'presumably'].includes(token) ||
      (/^[a-z]+ly$/.test(token) &&
       !assertiveAdverbs.includes(token))) &&
      (/^(covered|included|coverage)$/i
          .test(tokens[after] || '') ||
       (/^(covered|included)$/i.test(tokens[after] || '') &&
        /^(soon|eventually|later|shortly|tomorrow|next|future)$/i
          .test(tokens[after + 1] || '')));
    // "src/ excluding src/a.js": the negation binds to the
    // following path, not to this broader prefix (unless it is
    // "excluded from ...", which negates this path).
    const coveredLater = /^(covered|included)$/i
        .test(tokens[after] || '') &&
      (/^(soon|eventually|later|shortly|tomorrow|next|future)$/i
          .test(tokens[after + 1] || '') ||
       (/^in$/i.test(tokens[after + 1] || '') &&
        /^(the|a)$/i.test(tokens[after + 2] || '') &&
        /^future$/i.test(tokens[after + 3] || '')) ||
       (/^at$/i.test(tokens[after + 1] || '') &&
        /^(a|the)$/i.test(tokens[after + 2] || '') &&
        /^later$/i.test(tokens[after + 3] || '')) ||
       (/^(on|by|before|within)$/i.test(tokens[after + 1] || '') &&
        /^(monday|tuesday|wednesday|thursday|friday|saturday|sunday|tomorrow|next|eod|\d{4}-\d{2}-\d{2})$/i
          .test(tokens[after + 2] || '')) ||
       (/^in$/i.test(tokens[after + 1] || '') &&
        /^(future|part|due)$/i.test(tokens[after + 2] || '')) ||
       (/^(in|within)$/i.test(tokens[after + 1] || '') &&
        /^a$/i.test(tokens[after + 2] || '') &&
        /^(week|month|day)$/i.test(tokens[after + 3] || '')) ||
       /^except$/i.test(tokens[after + 1] || '') ||
       /^(?:partially|mostly|largely|pending|tbd|tbc|planned|todo|after|upon|when|once|eventually|someday|theory|paper|principle|subject|contingent|depending|assuming|provided|barring|tentatively|provisionally|theoretically|hypothetically|nominally|allegedly|apparently|seemingly|ostensibly|purportedly|reputedly|supposedly|reportedly|pipeline|roadmap|following|not|if|with|presumably|draft|wip|temporarily|unverified|assumed|believed|half|afaik)(?![a-z])|^post-/i
         .test(tokens[after + 1] || '') ||
       (/^by$/i.test(tokens[after + 1] || '') &&
        /^\d{4}$/.test(tokens[after + 2] || '')) ||
       (/^(in|on)$/i.test(tokens[after + 1] || '') &&
        /^(theory|paper|principle|pipeline|roadmap|name)$/i
          .test(tokens[after + 2] || '')) ||
       (/^(in|on)$/i.test(tokens[after + 1] || '') &&
        /^the$/i.test(tokens[after + 2] || '') &&
        /^(pipeline|roadmap)$/i.test(tokens[after + 3] || '')) ||
       (/^one$/i.test(tokens[after + 1] || '') &&
        /^day$/i.test(tokens[after + 2] || '')) ||
       (/^down$/i.test(tokens[after + 1] || '') &&
        /^the$/i.test(tokens[after + 2] || '')) ||
       /-ish$/i.test(tokens[after] || '') ||
       (/^in$/i.test(tokens[after + 1] || '') &&
        /^q\d$/i.test(tokens[after + 2] || '')) ||
       (/^at$/i.test(tokens[after + 1] || '') &&
        /^some$/i.test(tokens[after + 2] || '')) ||
       (/^for$/i.test(tokens[after + 1] || '') &&
        /^now$/i.test(tokens[after + 2] || ''))) ||
      /^covered\?$/i.test(tokens[after] || '');
    // A predicate negation binds to the preceding path ("src/a.js
    // is excluded, src/b.js covered" excludes a.js; the later
    // path is a new subject, not the negation's object). Only a
    // forward-binding form (except/excluding/not/without/...)
    // immediately governing a following path, with no copula
    // window before it ("src/ excluding src/a.js"), binds forward.
    // The forward form may sit after scope adverbs ("src/b.js
    // only, explicitly not src/a.js", "src/b.js only, outside
    // src/a.js"): only/explicitly/also/just/-ly adverbs before
    // it do not make it a predicate negation of this path.
    const forwardWindow = windowTokens.every((token) =>
      ['only', 'explicitly', 'also', 'just', 'currently']
        .includes(token) || /^[a-z]+ly$/.test(token));
    const windowForward = windowTokens.length > 0 &&
      FORWARD_NEGATIONS.has(windowTokens[windowTokens.length - 1]) &&
      (tokens[after] || '').includes('/') &&
      windowTokens.slice(0, -1).every((token) =>
        ['only', 'explicitly', 'also', 'just', 'currently']
          .includes(token) || /^[a-z]+ly$/.test(token));
    const bindsForward = windowForward ||
      (isNegation(tokens[after]) && forwardWindow &&
      FORWARD_NEGATIONS.has((tokens[after] || '').toLowerCase()) &&
      !/^from$/i.test(tokens[after + 1] || '') &&
      ((tokens[after + 1] || '').includes('/') ||
       (/^(than|from)$/i.test(tokens[after + 1] || '') &&
        (tokens[after + 2] || '').includes('/'))));
    const windowJudged = windowForward
      ? windowTokens.slice(0, -1) : windowTokens;
    const windowNegated = windowJudged.some((token) =>
      isNegation(token)) ||
      (windowTokens.some((token) =>
        ['needs', 'need', 'needing', 'requires', 'lacks',
        'awaits', 'due',
          'earmarked', 'queued', 'targeted', 'up', 'marked',
          'set', 'missing', 'pending', 'awaiting', 'will',
          'should', 'ought', 'shall', 'going', 'slated',
          'scheduled', 'intended', 'meant', 'planned', 'yet',
          'might', 'could', 'would', 'may'].includes(token)) &&
       windowTokens.some((token) =>
         ['coverage', 'inclusion', 'covering', 'review',
           'audit'].includes(token)));
    const afterPhrase = tokens.slice(index + 1, index + 9).join(' ')
      .toLowerCase();
    const phraseNegated =
      /\b(unreviewed|unexamined|unchecked|uninspected|unaudited|yet to be (reviewed|checked|inspected|audited|covered)|to be (reviewed|checked|inspected|audited|covered|confirmed)|hasn'?t been|haven'?t been|hadn'?t been|falls? outside|outside (the )?scope|outside coverage|entirely outside|by no means|in no way|never been (covered|reviewed|checked|inspected|audited)|to-do|to do|n\/a|not (yet )?(reviewed|checked|inspected|audited)|in a (week|month|day)|by tomorrow|no longer)\b/
        .test(afterPhrase);
    const afterClause = tokens.slice(index + 1, index + 10)
      .join(' ').toLowerCase();
    const conjunctionNegated =
      /\b(?:and|but)\s+(?:also\s+|now\s+|currently\s+)?(?:excluded|uncovered|omitted|waived|exempt(?:ed)?|disputed|expired|retracted|invalid|not\s+(?:covered|included))\b/
        .test(afterClause) ||
      /\bkind\s+of\b/.test(afterClause) ||
      /\bnext\s+(?:sprint|week|release|month|quarter)\b/
        .test(afterClause);
    // Clause revocation: "covered, excluded", "covered then
    // excluded", "covered and revoked/void/withdrawn/contested/
    // uncertain/lapsed/suspended", "covered unless disputed",
    // "covered until revoked", "covered no longer", and a bare
    // revocation after a separator/conjunction ("src/a.js /
    // excluded", "however excluded") all revoke the mention.
    // The scan stops at another path mention, so "src/a.js
    // covered, src/b.js excluded" still covers a.js (the
    // revocation binds to b.js), and a forward-binding negation
    // governing the next path ("src/ excluding src/a.js") is
    // not a revocation of this prefix.
    const rawClauseParts = [];
    for (const token of tokens.slice(index + 1, index + 13)) {
      if (token.includes('/') && token !== '/' &&
          token.toLowerCase() !== 'n/a') break;
      rawClauseParts.push(...token.toLowerCase().replace(/'/g, '')
        .split('-').filter(Boolean));
    }
    // Predicate-position binding: a benign trailing clause
    // ("covered, deprecated API removed", "stale cache
    // checked", "expiry handling verified", "denial paths
    // tested") is a fact about the API/cache/handling/paths,
    // not a revocation of this coverage; strip it before
    // judging. "covered, deprecated" still revokes.
    const clauseParts = stripBenignClauses(rawClauseParts);
    const coveredAt = clauseParts.findIndex((part) =>
      ['covered', 'included', 'coverage'].includes(part));
    // Clause revocation uses the FULL shared qualifier set,
    // not the REVOKED subset: "covered, invalidated/forbidden/
    // removed/deferred/barred/disallowed/deleted/dropped/
    // ignored/bypassed/blocked/postponed/incomplete" revokes
    // exactly like "covered, excluded" (round 25). The
    // forward-binding guard above preserves "src/ excluding
    // src/a.js" (the negation governs the next path).
    // Conjunctions and prose determiners in the full set do
    // not revoke by themselves ("covered and other paths",
    // "covered but reviewed"); a predicate qualifier after
    // them still does ("covered but invalidated").
    const clauseQualifier = (part) =>
      QUALIFIER_NEGATIONS.has(part) &&
      !['but', 'however', 'other', 'next', 'following']
        .includes(part);
    // Qualifier PHRASES revoke in the scope clause exactly
    // as in isConfirmedText (round 30): "src/a.js covered,
    // shut down / rolled back / dead letter / wind down /
    // winding down / roll back" covers nothing, although
    // no single token of the phrase is a qualifier. The
    // shared QUALIFIER_PHRASES list is consulted over the
    // benign-stripped clause parts, so a benign trailing
    // clause ("deprecated API removed", "stale cache
    // checked", "denial paths tested", "expired sessions
    // purged", "revoked tokens purged") still covers.
    const phraseIn = (parts) => QUALIFIER_PHRASES.some(
      (phrase) => parts.some((part, at) =>
        phrase.every((word, offset) =>
          parts[at + offset] === word)));
    const clausePhraseNegated = phraseIn(clauseParts);
    const clauseNegated = !bindsForward && (
      clausePhraseNegated ||
      (coveredAt !== -1 && clauseParts.slice(coveredAt + 1)
        .some(clauseQualifier)) ||
      (() => {
        const meaningful = clauseParts.filter((part) =>
          !['/', '-', '—', '–', 'then', 'and', 'but', 'also', 'now',
            'currently'].includes(part));
        return meaningful.length > 0 &&
          clauseQualifier(meaningful[0]) &&
          clauseParts.some((part) =>
            ['/', 'then', 'and', 'but'].includes(part));
      })());
    const afterParts = tokens.slice(after, after + 5)
      .flatMap((token) => token.toLowerCase().replace(/'/g, '')
        .split('-').filter(Boolean));
    const benignAfter = benignClauseLength(afterParts, 0) > 0;
    const negatedAfter = uncertain || coveredLater || phraseNegated ||
      conjunctionNegated || clauseNegated ||
      (/^(is|are|does|do)$/i.test(tokens[0] || '') && index > 0 &&
       tokens.slice(index + 1).some((token) =>
         /^covered\??$/i.test(token))) ||
      /\b(sort of|as far as|to be confirmed)\b/i
        .test(tokens.slice(index + 1, index + 8).join(' ')) ||
      /\b(sort of|as far as)\b/i
        .test(tokens.slice(0, index).join(' ')) ||
      /-ish$/i.test(tokens[after] || '') ||
      windowNegated ||
      (isNegation(tokens[after]) && !bindsForward && !benignAfter);
    // A later explicit inclusion resets earlier negations:
    // "excluded lib/b.js, included src/a.js" covers src/a.js.
    const beforeTokens = tokens.slice(0, index);
    let lastInclusion = -1;
    beforeTokens.forEach((token, at) => {
      if (/^(included|covered|covering|inclusion)$/i.test(token) &&
          !isNegation(beforeTokens[at - 1]) &&
          !(isNegation(beforeTokens[at - 2]) &&
            /^yet$/i.test(beforeTokens[at - 1] || ''))) {
        lastInclusion = at;
      }
    });
    const beforeParts = stripBenignClauses(beforeTokens
      .slice(lastInclusion + 1)
      .flatMap((rawToken) => {
        const token = rawToken.startsWith('\uE001')
          ? rawToken.slice(1) : rawToken;
        return token.includes('/')
          ? [token.toLowerCase()]
          : token.toLowerCase().replace(/'/g, '')
            .split('-').filter(Boolean);
      }));
    const negatedBefore = beforeParts
        .some((part) => SCOPE_NEGATIONS.has(part) ||
          part === 'n/a') ||
      phraseIn(beforeParts) ||
      /\b(to be (covered|reviewed|checked|inspected|audited|confirmed)|will cover|intend to cover)\b/i
        .test(beforeTokens.join(' ')) ||
      /\b(by|before)\s+(monday|tuesday|wednesday|thursday|friday|saturday|sunday|tomorrow|next)\b/i
        .test(beforeTokens.join(' ')) ||
      /\bnext\s+(sprint|week|release)\b/i
        .test(beforeTokens.join(' ')) ||
      /\bkind of\b/i.test(beforeTokens.join(' '));
    covering.push({ clean,
      negated: attached || negatedBefore || negatedAfter });
  });
  const positives = covering.filter((entry) => !entry.negated);
  if (!positives.length) return false;
  // A negated mention at least as specific as the best positive
  // mention wins ("covers src/ but not src/a.js").
  const bestPositive = Math.max(
    ...positives.map((entry) => entry.clean.length));
  return !covering.some((entry) => entry.negated &&
    entry.clean.length >= bestPositive);
}

function isTracked(root, file) {
  // Fail closed: if this is a git worktree but git cannot answer
  // (missing binary, dubious ownership), refuse rather than trust.
  let dir = path.dirname(path.resolve(file));
  let inRepo = false;
  for (;;) {
    if (fs.existsSync(path.join(dir, '.git'))) { inRepo = true; break; }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  if (!inRepo) return false;
  try {
    const invocation = gitInvocation(root,
      ['ls-files', '--error-unmatch', '--', file]);
    execFileSync(invocation.command, invocation.args,
      { stdio: 'ignore', env: invocation.env });
    return true;
  } catch (error) {
    if (error.status === 1) return false; // not tracked
    throw new Error('cannot verify baseline is untracked (git failed); refusing to trust it');
  }
}

function isIgnored(root, out) {
  try {
    const invocation = gitInvocation(root,
      ['check-ignore', '-q', '--', out]);
    execFileSync(invocation.command, invocation.args,
      { stdio: 'ignore', env: invocation.env });
    return true;
  } catch (_) {
    return false;
  }
}

function selfTest() {
  const os = require('node:os');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-baseline-selftest-'));
  try {
    fs.mkdirSync(path.join(root, 'src'));
    fs.writeFileSync(path.join(root, 'src', 'a.js'), 'export const a = 1;\n');
    const doc = { version: 1, findings: [{
      id: 'F-1', severity: 'HIGH', confidence: 'CONFIRMED', verdict: 'confirmed',
      category: 'authz', title: 'Record readable by any user id',
      file: 'src/a.js', lineStart: 1, invariants: ['INV-1'],
      attackPath: 'GET /records/:id', impact: 'disclosure', fix: 'check owner',
      poc: { artifact: '.loupe/poc/f-1.js', bounded: true,
        usesLiveCredentials: false, usesRealData: false,
        marker: 'LOUPE-POC-F1', reproducesOnBaseline: true },
    }] };
    fs.mkdirSync(path.join(root, '.loupe', 'poc'),
      { recursive: true });
    fs.writeFileSync(path.join(root, '.loupe', 'poc', 'f-1.js'),
      'console.log("LOUPE-POC-F1");\n');
    fs.writeFileSync(path.join(root, 'src', 'guard.js'),
      'export function requireOwner() { return true; }\n');
    fs.mkdirSync(path.join(root, 'tests'));
    fs.writeFileSync(path.join(root, 'tests', 'records.test.js'),
      '// regression pin\n');
    const fpDoc = { version: 1, findings: [...doc.findings, {
      id: 'F-2', severity: 'HIGH', confidence: 'LIKELY', verdict: 'refuted',
      verdictReason: 'owner guard on the path',
      category: 'authz', title: 'Record readable without owner check',
      file: 'src/a.js', lineStart: 1,
      attackPath: 'GET /records/:id', impact: 'disclosure', fix: 'none',
      outcome: 'false-positive', outcomeReason: 'guard kills the claim',
      outcomeExpiresAt: new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10),
      control: { file: 'src/guard.js', lineStart: 1 },
    }] };
    const baseline = createBaseline(root, fpDoc);
    const result = compareBaseline(root, baseline, doc);
    fs.writeFileSync(path.join(root, 'src', 'guard.js'),
      'export function requireOwner() { return false; }\n');
    const reraise = compareBaseline(root, baseline, doc);
    const checks = [
      ['baselined finding is known on re-check', result.known.length === 1],
      ['crafted baseline is rejected',
        validateBaseline({ ...baseline, findings: [{ ...baseline.findings[0], title: 'other' }] }).length > 0],
      ['rejected finding persists and stays suppressed while control holds',
        baseline.rejected.length === 1 &&
        result.rejectedSuppressed.length === 1 &&
        result.rejectedReraise.length === 0],
      ['control change re-raises the rejection',
        reraise.rejectedReraise.length === 1],
      ['false-positive share is reported per category',
        result.falsePositiveShare.byCategory.authz.share === 0.5],
      ['HIGH absence without fix-verification pends, never resolves',
        compareBaseline(root, baseline, { version: 1, findings: [] })
          .closurePending.length === 1],
      ['complete fix-verification closes the HIGH finding',
        compareBaseline(root, baseline, { version: 1, findings: [],
          fixVerifications: [{ finding: baseline.findings[0].id,
            pocBefore: 'reproduced', pocAfter: 'blocked',
            marker: 'LOUPE-POC-F1', variantsTried: 2,
            siblingPathsChecked: true,
            regressionTest: { file: 'tests/records.test.js',
              failsOnPreFix: true } }] }).resolved.length === 1],
    ];
    const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
    if (failed.length) {
      console.error('baseline self-test FAILED: ' + failed.join('; '));
      return 1;
    }
    console.log('baseline self-test: ok (' + checks.length + ' checks)');
    return 0;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const USAGE = 'usage: node scripts/baseline.js create|check --root <repo> ' +
  '[--findings <findings.json>] [--out <file>] [--baseline <file>] ' +
  '[--files a.js,b.js] [--force] [--fail-on-new] [--fail-on-unclear] ' +
  '[--allow-unignored] [--allow-tracked-baseline] [--allow-gaps] ' +
  '[--allow-incomplete] | --self-test';

function main(argv) {
  const gated = cliGate(argv.slice(2), {
    valueFlags: [...VALUE_FLAGS].map((f) => '--' + f),
    boolFlags: [...BOOL_FLAGS].map((f) => '--' + f),
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  let args;
  try {
    args = parseArgs([argv[0], argv[1], ...gated.args]);
  } catch (error) {
    console.error(error.message);
    return 64;
  }
  const command = args._[0];
  const root = path.resolve(args.root || '.');
  const wrongFlags = Object.keys(args).filter(
    (key) => key !== '_' && Object.hasOwn(COMMAND_FLAGS, command) &&
      !COMMAND_FLAGS[command].has(key));
  if (!Object.hasOwn(COMMAND_FLAGS, command) || args._.length > 1 ||
      (command === 'create' && !args.findings) || wrongFlags.length ||
      (args['fail-on-new'] && !args.findings) ||
      (args['fail-on-unclear'] && !args.findings)) {
    if (wrongFlags.length) console.error('flags not valid for ' + command + ': ' + wrongFlags.join(', '));
    if ((args['fail-on-new'] || args['fail-on-unclear']) && !args.findings) {
      console.error('--fail-on-new/--fail-on-unclear need --findings (files-only check gates nothing)');
    }
    console.error(USAGE);
    return 64;
  }
  // Symlinked --root refused (64) however spelled, like
  // every checker (PR #19 r3): baseline create must not
  // write through an intermediate link (link/sub) into a
  // tree the caller did not name. Judge the raw spelling
  // before path.resolve collapses '..' away.
  if (symlinkedRoot(args.root || '.')) {
    console.error('--root is a symlink (or traverses one): ' +
      (args.root || '.') + '; refusing to follow it ' +
      '(pass the real directory)');
    return 64;
  }
  try {
    if (!fs.statSync(root).isDirectory()) throw new Error('--root is not a directory: ' + root);
    let doc = null;
    if (args.findings) {
      const loaded = loadFindings(args.findings);
      if (loaded.errors.length) {
        for (const error of loaded.errors.slice(0, 50)) console.error(args.findings + ': ' + error);
        return 64;
      }
      doc = loaded.doc;
    }
    // Covered units are verified against --root here (PR #19
    // r2): baseline has the tree, so a ghost reviewed_path is
    // fabricated coverage, never complete 100%. Create
    // refuses it (64, nothing written); check reports it as
    // a named gap (exit 10, partial summary, no percentage).
    const pathProblems = doc ? reviewedPathProblems(doc, root) : [];
    const pathsVerified = pathProblems.length === 0;
    if (command === 'create') {
      if (pathProblems.length) {
        for (const problem of pathProblems.slice(0, 50)) {
          console.error(args.findings + ': ' + problem);
        }
        return 64;
      }
      if (isIncomplete(doc, undefined, { pathsVerified }) &&
          !args['allow-gaps'] && !args['allow-incomplete']) {
        console.error('findings document is incomplete (' +
          summarizeCoverage(doc, { requireLedger: false, pathsVerified })
            .reasons.join(', ') +
          '); a baseline from an incomplete audit would mark uninspected ' +
          'surfaces as known. Finish the audit, or pass --allow-incomplete ' +
          'to baseline anyway (the partial state stays visible in the report).');
        return 10;
      }
      const out = path.resolve(root, args.out || path.join('.loupe', 'baseline.json'));
      if (!inside(root, out)) throw new Error('--out must stay inside --root: ' + out);
      if (path.relative(root, out).split(path.sep)[0] === '.git') {
        throw new Error('--out must not be inside .git/');
      }
      assertNoSymlinkDirs(root, out);
      if (args.files !== undefined &&
          !args.files.split(',').some((file) => file.trim())) {
        throw new Error('--files needs at least one file');
      }
      const baseline = createBaseline(root, doc, {
        excludeFile: path.relative(root, out).split(path.sep).join('/'),
        files: args.files !== undefined
          ? args.files.split(',').map((file) => file.trim().replace(/^\.\//, '')).filter(Boolean)
          : undefined,
      });
      if (!args['allow-unignored'] && !isIgnored(root, out)) {
        throw new Error(out + ' is not gitignored. It lists unfixed defects — ' +
          'add .loupe/ to .gitignore first, or pass --allow-unignored if you accept the risk.');
      }
      const serialized = JSON.stringify(baseline, null, 2) + '\n';
      const selfErrors = validateBaseline(baseline);
      if (selfErrors.length) {
        throw new Error('refusing to write a baseline check would reject: ' +
          selfErrors.slice(0, 5).join('; '));
      }
      if (Object.keys(baseline.files).length > 200000 ||
          Buffer.byteLength(serialized) > MAX_BASELINE_BYTES) {
        throw new Error('baseline exceeds size caps; use --files to scope it');
      }
      writeGuarded(out, serialized,
        { force: Boolean(args.force), root, dirMode: 0o700 });
      fs.chmodSync(out, 0o600);
      console.log('baseline written: ' + out + ' (' + baseline.findings.length +
        ' findings, ' + baseline.rejected.length + ' rejected, ' +
        Object.keys(baseline.files).length + ' files)');
      console.log('Keep it private: it lists unfixed defects. Gitignore .loupe/.');
      const excluded = doc.findings.length - baseline.findings.length -
        baseline.rejected.length;
      if (excluded) {
        console.log(excluded + ' finding(s) not baselined here ' +
          '(unclear/unchecked, refuted without an outcome, or design ' +
          'findings — those use scripts/design.js baseline).');
      }
      // Baselined despite recorded incompleteness: still incomplete.
      return isIncomplete(doc, undefined, { pathsVerified }) ? 10 : 0;
    }
    const baselineFile = path.resolve(root, args.baseline || path.join('.loupe', 'baseline.json'));
    let baseline;
    try {
      // Never read a baseline through a symlink: a committed .loupe
      // symlink could point at attacker-supplied content.
      if (inside(root, baselineFile)) assertNoSymlinkDirs(root, baselineFile);
      if (!args['allow-tracked-baseline'] && isTracked(root, baselineFile)) {
        throw new Error('baseline is tracked in git — a committed baseline is ' +
          'attacker-controlled; restore it from a private store or pass ' +
          '--allow-tracked-baseline if you authored it');
      }
      const stat = fs.lstatSync(baselineFile);
      if (!stat.isFile()) throw new Error('not a regular file');
      if (stat.size > MAX_BASELINE_BYTES) throw new Error('baseline exceeds size cap');
      baseline = parseJsonStrict(fs.readFileSync(baselineFile, 'utf8'));
    } catch (error) {
      console.error(baselineFile + ': ' + error.message);
      return 64;
    }
    const baselineErrors = validateBaseline(baseline);
    if (baselineErrors.length) {
      for (const error of baselineErrors.slice(0, 50)) console.error(baselineFile + ': ' + error);
      return 64;
    }
    const result = compareBaseline(root, baseline, doc, {
      excludeFile: inside(root, baselineFile)
        ? path.relative(root, baselineFile).split(path.sep).join('/') : undefined,
    });
    // Surface policy expiry on every incremental run: an accepted risk
    // past its review-by date is overdue for a fresh decision, and an
    // unresolved exclusion suppresses nothing. No model = no policy
    // layer to report (absence is the audit's gap to record, not a
    // baseline failure).
    const modelReport = checkSecurityModel(root);
    // A cited INV-n that no model defines is a fabricated citation.
    const knownInvariants = new Set(
      modelReport.invariants.map((invariant) => invariant.id));
    const unknownInvariantCitations = doc && modelReport.models.length
      ? [...new Set(doc.findings.filter((finding) => finding.kind !== 'design').flatMap((finding) => finding.invariants || []))]
        .filter((id) => !knownInvariants.has(id)).sort()
      : [];
    const securityModel = (modelReport.models.length ||
        modelReport.warnings.length || modelReport.problems.length) ? {
      models: modelReport.models,
      expiredAcceptedRisks: modelReport.expiredAcceptedRisks,
      unresolvedExclusions: modelReport.unresolvedExclusions,
      problems: modelReport.problems,
      warnings: modelReport.warnings,
      ...(unknownInvariantCitations.length ? { unknownInvariantCitations } : {}),
    } : undefined;
    console.log(JSON.stringify({
      addedFiles: result.addedFiles,
      changedFiles: result.changedFiles,
      removedFiles: result.removedFiles,
      known: result.known,
      new: result.new.map((finding) => ({
        id: fingerprint(finding), severity: finding.severity,
        title: finding.title, file: finding.file, verdict: verdictOf(finding),
        ...(finding.invariants ? { invariants: finding.invariants } : {}),
        ...(finding.evidenceLevel ? { evidenceLevel: finding.evidenceLevel } : {}),
        ...(finding.entryPoint ? { entryPoint: finding.entryPoint } : {}),
        ...(finding.variantOf ? { variantOf: finding.variantOf } : {}),
        ...(finding.family ? { family: finding.family } : {}),
        ...(finding.standards ? { standards: pickStandards(finding.standards) } : {}),
        ...(finding.specVerdict ? { specVerdict: pickFields(
          finding.specVerdict, ['verdict', 'requirement', 'source']) } : {}),
      })),
      ...(doc && gapsOf(doc).length ? { gaps: gapsOf(doc).map((gap) =>
        pickFields(gap, ['scope', 'reason', 'id'])) } : {}),
      ...(doc && coverageOf(doc) ? { coverage: summarizeCoverage(doc,
        { pathsVerified }) } : {}),
      ...(pathProblems.length
        ? { reviewedPathProblems: pathProblems } : {}),
      ...(securityModel ? { securityModel } : {}),
      resolved: result.resolved,
      closurePending: result.closurePending,
      refutedKnown: result.refutedKnown,
      unknownFixVerifications: result.unknownFixVerifications,
      unclear: result.unclear,
      refuted: result.refuted,
      expiredOutcomes: result.expiredOutcomes,
      rejectedSuppressed: result.rejectedSuppressed,
      rejectedReraise: result.rejectedReraise,
      falsePositiveShare: result.falsePositiveShare,
      ...(baseline.scope === 'subset'
        ? { warnings: ['subset baseline: changes outside the subset are unobservable'] } : {}),
      ...(result.carryOver ? { carryOver: result.carryOver } : {}),
    }, null, 2));
    if (args['fail-on-new'] && result.new.length) return 1;
    if (args['fail-on-unclear'] && result.unclear.length) return 1;
    // A re-raised rejection needs a fresh trace: incomplete, and under
    // --fail-on-new it gates like a new finding (the suppression that
    // kept it quiet no longer holds).
    if (args['fail-on-new'] && result.rejectedReraise.length) return 1;
    // An unverified refuted re-filing of a known finding gates
    // like a new finding under --fail-on-new, and is incomplete
    // (10) otherwise — never a clean burial.
    if (args['fail-on-new'] && result.refutedKnown.length) return 1;
    if (result.closurePending.length ||
        result.refutedKnown.length ||
        result.unknownFixVerifications.length ||
        result.rejectedReraise.length || result.expiredOutcomes.length ||
        pathProblems.length ||
        (doc && isIncomplete(doc, undefined, { pathsVerified })) ||
        (securityModel && (securityModel.expiredAcceptedRisks.length ||
          securityModel.problems.length ||
          securityModel.unresolvedExclusions.length ||
          securityModel.warnings.some((warning) =>
            /symlinked-model|escaping-symlink-model|unresolved-exclusion|broad-exclusion|invariant-without|unparsed-model-entry|duplicate-/.test(warning.kind)) ||
          (securityModel.unknownInvariantCitations || []).length))) return 10;
    return 0;
  } catch (error) {
    console.error(error.message);
    return 64;
  }
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = {
  createBaseline, compareBaseline, validateBaseline, hashTree, main,
  controlHash, falsePositiveShare, REJECTED_OUTCOMES, scopeCovers,
  dispositionSuppresses,
  pickStandards, pickFixVerification,
  // Shared private-baseline file protections for scripts/design.js.
  inside, assertNoSymlinkDirs, isTracked, isIgnored,
};
