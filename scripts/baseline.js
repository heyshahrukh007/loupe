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

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const {
  loadFindings, fingerprint, verdictOf, SEVERITIES, CONTROL_OR_BIDI,
} = require('./findings');
const { writeFileAtomic } = require('./atomic-file');

const SKIP_DIRS = new Set([
  '.git', 'node_modules', '.loupe', 'dist', 'build', '.next', 'coverage', '.turbo',
]);
const MAX_BASELINE_BYTES = 10 * 1024 * 1024;
const CONFIDENCE_RANK = { POSSIBLE: 0, LIKELY: 1, CONFIRMED: 2 };
const SEVERITY_RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const VERDICT_RANK = { conditional: 1, confirmed: 2 };
const VALUE_FLAGS = new Set(['root', 'findings', 'out', 'files', 'baseline']);
const BOOL_FLAGS = new Set(['fail-on-new', 'fail-on-unclear', 'force', 'allow-unignored', 'allow-tracked-baseline']);
const COMMAND_FLAGS = {
  create: new Set(['root', 'findings', 'out', 'files', 'force', 'allow-unignored']),
  check: new Set(['root', 'findings', 'baseline', 'fail-on-new', 'fail-on-unclear', 'allow-tracked-baseline']),
};

function hashFile(absolute) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(absolute, 'r');
  try {
    const buffer = Buffer.alloc(1024 * 1024);
    let read;
    // Normalize CRLF to LF so a Windows checkout matches the same file
    // on Linux. shortcut: a lone CR is kept; upgrade if mixed endings matter.
    let pendingCr = false;
    while ((read = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
      let start = 0;
      if (pendingCr) {
        if (buffer[0] === 0x0a) {
          hash.update(buffer.subarray(0, 1));
          start = 1;
        } else {
          hash.update(Buffer.from([0x0d]));
        }
        pendingCr = false;
      }
      let i = start;
      while (i < read) {
        const cr = buffer.indexOf(0x0d, i);
        if (cr === -1 || cr >= read) {
          hash.update(buffer.subarray(i, read));
          break;
        }
        if (cr > i) hash.update(buffer.subarray(i, cr));
        if (cr + 1 === read) {
          pendingCr = true;
          break;
        }
        if (buffer[cr + 1] === 0x0a) {
          hash.update(buffer.subarray(cr + 1, cr + 2));
          i = cr + 2;
        } else {
          hash.update(buffer.subarray(cr, cr + 1));
          i = cr + 1;
        }
      }
    }
    if (pendingCr) hash.update(Buffer.from([0x0d]));
  } finally {
    fs.closeSync(fd);
  }
  const digest = hash.digest('hex');
  // Windows does not keep Unix permission bits (Node reports 666), so
  // they must not be part of file identity. POSIX records them so
  // setuid/world-writable flips still show up as changed files.
  if (process.platform === 'win32') return digest;
  // padStart: toString(8) drops leading zeros (0o070 -> "70"), and
  // validateBaseline only accepts 3-4 octal digits.
  return digest + ':' + (fs.statSync(absolute).mode & 0o7777).toString(8).padStart(3, '0');
}

function contentRecord(value) {
  const match = /^([0-9a-f]{64})(?::([0-7]{3,4}))?$/.exec(value);
  return match ? { hash: match[1], mode: match[2] || '' } : null;
}

function fileRecordChanged(current, baseline) {
  if (current === baseline) return false;
  const left = contentRecord(current);
  const right = contentRecord(baseline);
  if (!left || !right) return true;
  if (left.hash !== right.hash) return true;
  // Compare permission bits only when both records have them.
  return Boolean(left.mode && right.mode && left.mode !== right.mode);
}

function isSecretFile(relative, name) {
  const lowerName = name.toLowerCase();
  const lowerRel = relative.toLowerCase();
  // Directories that hold secret stores stay unhashed even if a file
  // inside looks like source (`secrets/token.ts`).
  if (/(^|\/)(\.aws|\.ssh|\.kube|\.gnupg|\.docker|secrets|credentials)\//.test(lowerRel)) {
    return true;
  }
  // Ordinary source is hashed: `src/secrets.ts` and `credentials.js`
  // are code, not secret stores.
  if (/\.(cjs|mjs|js|jsx|ts|tsx|py|go|rs|java|kt|rb|php|cs|swift)$/.test(lowerName)) {
    return false;
  }
  return /^\.env($|\.)/.test(lowerName) || lowerName.endsWith('.env') ||
    ['.envrc', '.npmrc', '.netrc', '.git-credentials', '.pypirc', 'auth.json']
      .includes(lowerName) ||
    /^(id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials|secrets?\.|service-account)/.test(lowerName) ||
    lowerName.includes('credentials') ||
    /\.(pem|key|p12|pfx|keystore|jks|kdbx|ppk|tfvars)$/.test(lowerName) ||
    lowerName.startsWith('terraform.tfstate');
}

function skipFile(relative, name) {
  // Loupe's own root-level outputs are not audited source.
  return !relative.includes('/') && (name === 'findings.json' || name.endsWith('.sarif'));
}

function canonicalRel(file) {
  return String(file || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

// Walk keys are the on-disk POSIX path. Windows treats path case as
// insignificant, so a finding spelled src/Invoices.js still maps to
// src/invoices.js when that is the only match.
function hashedKey(files, file) {
  const canonical = canonicalRel(file);
  if (Object.hasOwn(files, canonical)) return canonical;
  if (process.platform !== 'win32') return canonical;
  const lower = canonical.toLowerCase();
  const hits = Object.keys(files).filter((key) => key.toLowerCase() === lower);
  return hits.length === 1 ? hits[0] : canonical;
}

// --files must select the walked path even when Windows casing differs.
function wantedPath(wanted, relative) {
  if (!wanted) return true;
  if (wanted.has(relative)) return true;
  if (process.platform !== 'win32') return false;
  const lower = relative.toLowerCase();
  for (const file of wanted) {
    if (canonicalRel(file).toLowerCase() === lower) return true;
  }
  return false;
}

function sameRel(left, right) {
  if (!right || !left) return false;
  if (left === right) return true;
  return process.platform === 'win32' && left.toLowerCase() === String(right).toLowerCase();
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
        if (wantedPath(wanted, relative)) {
          files[relative] = 'link:' + crypto.createHash('sha256')
            .update(fs.readlinkSync(absolute)).digest('hex');
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) walk(absolute);
      } else if (!sameRel(relative, exclude) && wantedPath(wanted, relative)) {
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
  const files = hashTree(root, options.files && options.files.map(canonicalRel), options.excludeFile);
  if (options.files) {
    const missing = options.files.filter((file) => !Object.hasOwn(files, hashedKey(files, file)));
    if (missing.length) {
      throw new Error('--files entries matched no file: ' + missing.join(', '));
    }
  }
  const baselined = doc.findings
    .filter((finding) => Object.hasOwn(VERDICT_RANK, verdictOf(finding)));
  for (const finding of baselined) {
    const key = hashedKey(files, finding.file);
    if (!Object.hasOwn(files, key) ||
        /^(link|secret|special):/.test(files[key])) {
      throw new Error('finding file is not content-hashed (skipped, secret, symlink, ' +
        'outside --files subset, or missing): ' + finding.file +
        ' — it could never be detected as changed');
    }
  }
  // Only second-check survivors are baselined. Unclear/unchecked
  // findings must not become "known" before they are proven.
  const storedFindings = baselined.map((finding) => {
    const stored = { ...finding, file: hashedKey(files, finding.file) };
    return {
      id: fingerprint(stored),
      severity: stored.severity,
      confidence: stored.confidence,
      verdict: verdictOf(stored),
      title: stored.title,
      file: stored.file,
      category: stored.category,
      ...(stored.sink ? { sink: stored.sink } : {}),
      ...(stored.condition ? { condition: stored.condition } : {}),
      status: 'known',
    };
  });
  const seenIds = new Set();
  for (const finding of storedFindings) {
    if (seenIds.has(finding.id)) {
      throw new Error('duplicate fingerprint after path match: ' + finding.file);
    }
    seenIds.add(finding.id);
  }
  return {
    version: 1,
    scope: options.files ? 'subset' : 'all',
    generatedAt: options.generatedAt || new Date().toISOString(),
    files,
    findings: storedFindings,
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
    else if (fileRecordChanged(currentFiles[file], hash)) changedFiles.push(file);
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
  const current = doc.findings.filter((finding) => {
    const verdict = verdictOf(finding);
    // LOW/INFO may omit a verdict. Keep re-finds known; new unchecked
    // findings still have to show up as new.
    return Object.hasOwn(VERDICT_RANK, verdict) || verdict === 'unchecked';
  });
  result.unclear = doc.findings
    .filter((finding) => verdictOf(finding) === 'unclear')
    .map((finding) => fingerprint({ ...finding, file: hashedKey(baseline.files, finding.file) }));
  result.refuted = doc.findings
    .filter((finding) => verdictOf(finding) === 'refuted' &&
      baselined.has(fingerprint({ ...finding, file: hashedKey(baseline.files, finding.file) })))
    .map((finding) => fingerprint({ ...finding, file: hashedKey(baseline.files, finding.file) }));
  const presentIds = new Set(doc.findings.map((finding) =>
    fingerprint({ ...finding, file: hashedKey(baseline.files, finding.file) })));
  const touchedDirs = new Set([...touched].map((file) => path.posix.dirname(file)));
  for (const finding of current) {
    const id = fingerprint({ ...finding, file: hashedKey(baseline.files, finding.file) });
    const prior = baselined.get(id);
    const escalated = prior && (
      SEVERITY_RANK[finding.severity] > SEVERITY_RANK[prior.severity] ||
      VERDICT_RANK[verdictOf(finding)] > VERDICT_RANK[prior.verdict] ||
      CONFIDENCE_RANK[finding.confidence] > CONFIDENCE_RANK[prior.confidence] ||
      (finding.condition || '') !== (prior.condition || ''));
    const key = hashedKey(baseline.files, finding.file);
    const unhashed = !Object.hasOwn(baseline.files, key);
    const nearbyChange = touchedDirs.has(path.posix.dirname(key));
    if (prior && !escalated && !unhashed && !nearbyChange) result.known.push(id);
    else result.new.push({ ...finding, file: hashedKey(currentFiles, finding.file) });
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
  const rel = path.relative(root, path.resolve(file)).split(path.sep).join('/');
  const specs = [file];
  // git ls-files is case-sensitive even when Windows paths are not, so a
  // committed `.Loupe/baseline.json` must still count as tracked.
  if (process.platform === 'win32' && rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    specs.push(':(icase)' + rel);
  }
  for (const spec of specs) {
    try {
      execFileSync('git', ['-C', root, 'ls-files', '--error-unmatch', '--', spec],
        { stdio: 'ignore' });
      return true;
    } catch (error) {
      if (error.status !== 1) {
        throw new Error('cannot verify baseline is untracked (git failed); refusing to trust it');
      }
    }
  }
  return false;
}

function isIgnored(root, out) {
  try {
    execFileSync('git', ['-C', root, 'check-ignore', '-q', out], { stdio: 'ignore' });
    return true;
  } catch (_) {
    return false;
  }
}

function main(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (error) {
    console.error(error.message);
    return 2;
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
    return 2;
  }
  try {
    if (!fs.statSync(root).isDirectory()) throw new Error('--root is not a directory: ' + root);
    let doc = null;
    if (args.findings) {
      const loaded = loadFindings(args.findings);
      if (loaded.errors.length) {
        for (const error of loaded.errors.slice(0, 50)) console.error(args.findings + ': ' + error);
        return 1;
      }
      doc = loaded.doc;
    }
    if (command === 'create') {
      const out = path.resolve(root, args.out || path.join('.loupe', 'baseline.json'));
      if (!inside(root, out)) throw new Error('--out must stay inside --root: ' + out);
      const outTop = path.relative(root, out).split(path.sep)[0];
      if ((process.platform === 'win32' ? outTop.toLowerCase() : outTop) === '.git') {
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
          ? args.files.split(',').map((file) => canonicalRel(file.trim())).filter(Boolean)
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
        console.log(excluded + ' finding(s) not baselined (unclear/unchecked/refuted).');
      }
      return 0;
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
      return 1;
    }
    const baselineErrors = validateBaseline(baseline);
    if (baselineErrors.length) {
      for (const error of baselineErrors.slice(0, 50)) console.error(baselineFile + ': ' + error);
      return 1;
    }
    const result = compareBaseline(root, baseline, doc, {
      excludeFile: inside(root, baselineFile)
        ? path.relative(root, baselineFile).split(path.sep).join('/') : undefined,
    });
    console.log(JSON.stringify({
      addedFiles: result.addedFiles,
      changedFiles: result.changedFiles,
      removedFiles: result.removedFiles,
      known: result.known,
      new: result.new.map((finding) => ({
        id: fingerprint(finding), severity: finding.severity,
        title: finding.title, file: finding.file, verdict: verdictOf(finding),
      })),
      resolved: result.resolved,
      unclear: result.unclear,
      refuted: result.refuted,
      ...(baseline.scope === 'subset'
        ? { warnings: ['subset baseline: changes outside the subset are unobservable'] } : {}),
      ...(result.carryOver ? { carryOver: result.carryOver } : {}),
    }, null, 2));
    if (args['fail-on-new'] && result.new.length) return 1;
    if (args['fail-on-unclear'] && result.unclear.length) return 1;
    return 0;
  } catch (error) {
    console.error(error.message);
    return 1;
  }
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = { createBaseline, compareBaseline, validateBaseline, hashTree, main };
