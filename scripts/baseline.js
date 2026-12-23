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
  CONTROL_OR_BIDI, INVARIANT_ID, EVIDENCE_LEVELS, FINGERPRINT_ID,
} = require('./findings');
const { validateStandards, standardsSignature } = require('./standards');
const { summarizeCoverage, coverageOf } = require('./coverage');
const { checkSecurityModel } = require('./security-model');
const { writeFileAtomic } = require('./atomic-file');

const SKIP_DIRS = new Set([
  '.git', 'node_modules', '.loupe', 'dist', 'build', '.next', 'coverage', '.turbo',
]);
const MAX_BASELINE_BYTES = 10 * 1024 * 1024;
const CONFIDENCE_RANK = { POSSIBLE: 0, LIKELY: 1, CONFIRMED: 2 };
const SEVERITY_RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const VERDICT_RANK = { conditional: 1, confirmed: 2 };
const VALUE_FLAGS = new Set(['root', 'findings', 'out', 'files', 'baseline']);
const BOOL_FLAGS = new Set(['fail-on-new', 'fail-on-unclear', 'force', 'allow-unignored', 'allow-tracked-baseline', 'allow-gaps', 'allow-incomplete']);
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

function isSecretFile(relative, name) {
  const lowerName = name.toLowerCase();
  const lowerRel = relative.toLowerCase();
  return /^\.env($|\.)/.test(lowerName) || lowerName.endsWith('.env') ||
    ['.envrc', '.npmrc', '.netrc', '.git-credentials', '.pypirc', 'auth.json']
      .includes(lowerName) ||
    /^(id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials|secrets?\.|service-account)/.test(lowerName) ||
    lowerName.includes('credentials') ||
    /\.(pem|key|p12|pfx|keystore|jks|kdbx|ppk|tfvars)$/.test(lowerName) ||
    lowerName.startsWith('terraform.tfstate') ||
    /(^|\/)(\.aws|\.ssh|\.kube|\.gnupg|\.docker|secrets|credentials)\//.test(lowerRel);
}

function skipFile(relative, name) {
  // Loupe's own root-level outputs are not audited source.
  return !relative.includes('/') && (name === 'findings.json' || name.endsWith('.sarif'));
}

// Map of repo-relative path -> content hash. Symlinks are skipped so a
// baseline never follows a link outside the audited tree.
function hashTree(root, only, exclude) {
  const files = Object.create(null);
  const wanted = only ? new Set(only) : null;
  const walk = (dir) => {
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
        // Record the link itself (never follow it): adding or retargeting
        // a symlink is a change incremental audit must re-review.
        if (!wanted || wanted.has(relative)) {
          files[relative] = 'link:' + crypto.createHash('sha256')
            .update(fs.readlinkSync(absolute)).digest('hex');
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) walk(absolute);
      } else if (relative !== exclude && (!wanted || wanted.has(relative))) {
        if (entry.isFile() && !skipFile(relative, entry.name)) {
          // Secret files get a content-free presence marker: add/remove is
          // detected, but no hash of secret content rides in the baseline.
          files[relative] = isSecretFile(relative, entry.name)
            ? 'secret:present' : hashFile(absolute);
        } else if (!entry.isFile() && !entry.isDirectory()) {
          files[relative] = 'special:present';
        }
      }
    }
  };
  walk(root);
  return files;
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
        /^(link|secret|special):/.test(files[finding.file])) {
      throw new Error('finding file is not content-hashed (skipped, secret, symlink, ' +
        'outside --files subset, or missing): ' + finding.file +
        ' — it could never be detected as changed');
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
        ...(finding.sink ? { sink: finding.sink } : {}),
        ...(finding.condition ? { condition: finding.condition } : {}),
        ...(finding.invariants ? { invariants: finding.invariants } : {}),
        ...(finding.evidenceLevel ? { evidenceLevel: finding.evidenceLevel } : {}),
        ...(finding.entryPoint ? { entryPoint: finding.entryPoint } : {}),
        ...(finding.variantOf ? { variantOf: finding.variantOf } : {}),
        ...(finding.family ? { family: finding.family } : {}),
        ...(finding.standards ? { standards: finding.standards } : {}),
        status: 'known',
      })),
  };
}

function validateBaseline(baseline) {
  const errors = [];
  if (!baseline || typeof baseline !== 'object' || Array.isArray(baseline)) {
    return ['baseline must be a JSON object'];
  }
  if (baseline.version !== 1) errors.push('baseline version must be 1');
  if (typeof baseline.generatedAt !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(baseline.generatedAt) ||
      Number.isNaN(Date.parse(baseline.generatedAt))) {
    errors.push('baseline generatedAt must be an ISO 8601 date-time string');
  }
  if (!['all', 'subset'].includes(baseline.scope)) {
    errors.push('baseline scope must be "all" or "subset"');
  }
  if (!baseline.files || typeof baseline.files !== 'object' || Array.isArray(baseline.files)) {
    errors.push('baseline files must be an object map of path to hash');
  } else {
    for (const [file, hash] of Object.entries(baseline.files)) {
      // File-map keys are real filenames: spaces/%/# are legitimate here
      // (unlike finding paths); traversal/control/bidi are not.
      if (!file || file.startsWith('/') || file.includes('\\') ||
          /[\0-\x1f\x7f-\u009f\u202a-\u202e\u2066-\u2069]/.test(file) ||
          file.split('/').some((part) => !part || part === '.' || part === '..')) {
        errors.push('baseline file path escapes repository: ' + file);
      }
      if (typeof hash !== 'string' ||
          !/^([0-9a-f]{64}(:[0-7]{3,4})?|link:[0-9a-f]{64}|secret:present|special:present)$/.test(hash)) {
        errors.push('baseline hash for ' + file + ' is malformed');
      }
    }
  }
  if (baseline.files && Object.keys(baseline.files).length > 200000) {
    errors.push('baseline files exceeds 200000 entries');
  }
  if (!Array.isArray(baseline.findings)) {
    errors.push('baseline findings must be an array');
  } else {
    if (baseline.findings.length > 10000) errors.push('baseline findings exceeds 10000 entries');
    const seen = new Set();
    baseline.findings.forEach((finding, index) => {
      const label = 'baseline findings[' + index + ']';
      if (!finding || typeof finding !== 'object') {
        errors.push(label + ' must be an object');
        return;
      }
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
      errors.push(...validateStandards(finding.standards, label));
      if (finding.status !== 'known') errors.push(label + ': status must be "known"');
      if (typeof finding.file !== 'string' || !finding.file ||
          finding.file.split('/').some((part) => !part || part === '.' || part === '..')) {
        errors.push(label + ': bad file path');
      } else if (baseline.files && !Object.hasOwn(baseline.files, finding.file)) {
        errors.push(label + ': file is not in baseline files map');
      } else if (baseline.files && /^(link|secret|special):/.test(baseline.files[finding.file])) {
        errors.push(label + ': file is not content-hashed in baseline');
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
  }
  return errors;
}

// Compare a fresh findings document + working tree against the baseline.
// known: baselined, not escalated, file untouched (do not re-report, do
// not block merge). new: confirmed/conditional and not known. resolved:
// baselined but absent from a full findings document.
function compareBaseline(root, baseline, doc, options = {}) {
  const currentFiles = hashTree(root, undefined, options.excludeFile);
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
  };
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
      SEVERITY_RANK[finding.severity] > SEVERITY_RANK[prior.severity] ||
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
         finding.variantOf !== prior.variantOf)));
    const unhashed = !Object.hasOwn(baseline.files, finding.file);
    const nearbyChange = touchedDirs.has(path.posix.dirname(finding.file));
    if (prior && !escalated && !unhashed && !nearbyChange) result.known.push(id);
    else result.new.push(finding);
  }
  result.resolved = baseline.findings
    .filter((finding) => !presentIds.has(finding.id))
    .map((finding) => finding.id);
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
    if (Object.hasOwn(args, key)) throw new Error('duplicate flag --' + key);
    if (BOOL_FLAGS.has(key)) {
      if (eq !== -1) throw new Error('--' + key + ' takes no value');
      args[key] = true;
    } else if (VALUE_FLAGS.has(key)) {
      const value = eq === -1 ? argv[++i] : arg.slice(eq + 1);
      if (!value || value.startsWith('--')) throw new Error('--' + key + ' needs a value');
      args[key] = value;
    } else {
      throw new Error('unknown flag --' + key);
    }
  }
  return args;
}

function inside(parent, child) {
  const relative = path.relative(parent, child);
  return relative === '' || (!relative.startsWith('..' + path.sep) &&
    relative !== '..' && !path.isAbsolute(relative));
}

// Refuse to write the private baseline through a symlinked directory
// inside the repo (a committed symlink could redirect it into tracked files).
function assertNoSymlinkDirs(root, target) {
  let current = root;
  for (const part of path.relative(root, path.dirname(target)).split(path.sep)) {
    if (!part || part === '.') continue;
    current = path.join(current, part);
    try {
      if (fs.lstatSync(current).isSymbolicLink()) {
        throw new Error('refusing to write through symlinked directory: ' + current);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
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
    execFileSync('git', ['-C', root, 'ls-files', '--error-unmatch', file],
      { stdio: 'ignore' });
    return true;
  } catch (error) {
    if (error.status === 1) return false; // not tracked
    throw new Error('cannot verify baseline is untracked (git failed); refusing to trust it');
  }
}

function isIgnored(root, out) {
  try {
    execFileSync('git', ['-C', root, 'check-ignore', '-q', out], { stdio: 'ignore' });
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
    }] };
    const baseline = createBaseline(root, doc);
    const result = compareBaseline(root, baseline, doc);
    const checks = [
      ['baselined finding is known on re-check', result.known.length === 1],
      ['crafted baseline is rejected',
        validateBaseline({ ...baseline, findings: [{ ...baseline.findings[0], title: 'other' }] }).length > 0],
      ['empty tree still hashes files', Object.keys(baseline.files).length === 1],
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

function main(argv) {
  if (argv.length === 3 && argv[2] === '--self-test') return selfTest();
  let args;
  try {
    args = parseArgs(argv);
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
    console.error('usage: node scripts/baseline.js create|check --root <repo> [--findings <findings.json>]');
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
    if (command === 'create') {
      if (isIncomplete(doc) && !args['allow-gaps'] && !args['allow-incomplete']) {
        console.error('findings document is incomplete (' +
          summarizeCoverage(doc, { requireLedger: false }).reasons.join(', ') +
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
      if (fs.existsSync(out) && !args.force) {
        throw new Error('baseline already exists at ' + out + ' (pass --force to overwrite)');
      }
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
      fs.mkdirSync(path.dirname(out), { recursive: true, mode: 0o700 });
      writeFileAtomic(out, serialized);
      fs.chmodSync(out, 0o600);
      console.log('baseline written: ' + out + ' (' + baseline.findings.length +
        ' findings, ' + Object.keys(baseline.files).length + ' files)');
      console.log('Keep it private: it lists unfixed defects. Gitignore .loupe/.');
      const excluded = doc.findings.length - baseline.findings.length;
      if (excluded) {
        console.log(excluded + ' finding(s) not baselined here ' +
          '(unclear/unchecked/refuted, or design findings — those use ' +
          'scripts/design.js baseline).');
      }
      // Baselined despite recorded incompleteness: still incomplete.
      return isIncomplete(doc) ? 10 : 0;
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
      baseline = JSON.parse(fs.readFileSync(baselineFile, 'utf8'));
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
    const securityModel = modelReport.models.length ? {
      models: modelReport.models,
      expiredAcceptedRisks: modelReport.expiredAcceptedRisks,
      unresolvedExclusions: modelReport.unresolvedExclusions,
      problems: modelReport.problems,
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
        ...(finding.standards ? { standards: finding.standards } : {}),
      })),
      ...(doc && gapsOf(doc).length ? { gaps: gapsOf(doc) } : {}),
      ...(doc && coverageOf(doc) ? { coverage: summarizeCoverage(doc) } : {}),
      ...(securityModel ? { securityModel } : {}),
      resolved: result.resolved,
      unclear: result.unclear,
      refuted: result.refuted,
      ...(baseline.scope === 'subset'
        ? { warnings: ['subset baseline: changes outside the subset are unobservable'] } : {}),
      ...(result.carryOver ? { carryOver: result.carryOver } : {}),
    }, null, 2));
    if (args['fail-on-new'] && result.new.length) return 1;
    if (args['fail-on-unclear'] && result.unclear.length) return 1;
    if ((doc && isIncomplete(doc)) ||
        (securityModel && (securityModel.expiredAcceptedRisks.length ||
          securityModel.problems.length ||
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
  // Shared private-baseline file protections for scripts/design.js.
  inside, assertNoSymlinkDirs, isTracked, isIgnored,
};
