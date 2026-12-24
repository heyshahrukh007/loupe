#!/usr/bin/env node
// Sync AGENTS.md and thin IDE rule copies from content/ruleset.md

const fs = require('fs');
const path = require('path');
const { cliGate, writeGuarded, assertNoSymlinkDirs } =
  require('./lib');
const { scanLines } = require('./pre-check');

// A ruleset needs meaningful body content, not a particular
// size or shape: a tiny '# Rules\nBe careful.' and a substantive
// heading-less document are both legitimate. But an
// empty/whitespace/heading-only/stub source must never wipe
// every adapter and then pass --check: refuse before any
// write, in check mode too (never clean).
const MAX_RULESET_BYTES = 1024 * 1024;
// Body bar: at least two words and six alphanumeric characters
// outside headings/comments/code fences, and at least two
// substantive words (six alphanumeric) once stub, deferral,
// filler and lorem-ipsum vocabulary is removed — stub words
// beside filler ("TODO fix later please", "Coming soon
// folks", "Lorem ipsum dolor", "TODO placeholder xxxxxx")
// record no rules and must not launder a stub source into
// every adapter. A substantive ruleset that merely mentions
// a TODO ("Never leave TODO comments; report evidence")
// keeps enough substantive remainder and syncs.
const MIN_BODY_WORDS = 2;
const MIN_BODY_ALNUM = 6;
const STUB_WORDS = new Set(['todo', 'tbd', 'tba', 'placeholder',
  'lorem', 'ipsum', 'dolor', 'sit', 'amet', 'consectetur',
  'adipiscing', 'elit', 'coming', 'soon', 'stub', 'stubs',
  'draft', 'wip', 'under', 'construction', 'fix', 'later',
  'please', 'folks', 'everyone', 'everybody', 'eventually',
  'someday', 'pending', 'awaiting', 'write', 'writing',
  'content', 'text', 'here', 'now', 'goes', 'add', 'adding',
  'fill', 'insert', 'example', 'sample', 'dummy', 'fake',
  'mock', 'progress', 'work']);
// CJK scripts do not delimit words with spaces: each Han /
// Hiragana / Katakana / Hangul character counts as a word,
// so a substantive CJK ruleset is not refused for having
// one whitespace-delimited token.
const CJK_CHAR =
  /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/gu;
function bodyWordTokens(text) {
  return text.replace(CJK_CHAR, ' $& ')
    .match(/[\p{L}\p{N}]+/gu) || [];
}

// Documented placeholder examples are not live keys: a token
// whose every segment is placeholder/prefix vocabulary, digits
// or an x-run, with an explicit marker (XXXX run, EXAMPLE,
// redacted, ...), plus the AWS-shaped spellings whose marker
// is fused to the prefix (AKIA + 16 X's, AKIA...EXAMPLE).
// Masking only such tokens and rescanning means a real-shaped
// key beside the word "example" still refuses: its own token
// is not placeholder-shaped and survives the mask.
const PLACEHOLDER_SEGMENTS = new Set([
  'example', 'redacted', 'placeholder', 'fake', 'dummy',
  'sample', 'changeme', 'your', 'yours', 'here', 'token',
  'secret', 'password', 'passwd', 'key', 'api', 'access',
  'private', 'public', 'demo', 'mock', 'stub', 'todo',
  'insert', 'replace', 'enter', 'value', 'values',
  'credential', 'credentials', 'auth', 'bearer', 'session',
  'cookie', 'user', 'username', 'none', 'null', 'undefined',
  'testkey', 'examplekey', 'live', 'test',
  // Known key prefixes, so sk-/ghp_/rk_live_ + XXXX masks.
  'akia', 'asia', 'sk', 'rk', 'ant', 'proj', 'ghp', 'gho',
  'ghu', 'ghs', 'ghr', 'github', 'pat', 'glpat', 'npm',
  'pypi', 'hf', 'sg', 'aiza', 'xoxb', 'xoxp', 'xoxa', 'xoxr',
  'xoxs',
]);
const PLACEHOLDER_MARKERS = new Set(['example', 'redacted',
  'placeholder', 'fake', 'dummy', 'sample', 'changeme']);
function isPlaceholderToken(token) {
  if (/^(?:AKIA|ASIA)(?:X{16}|0{16})$/.test(token)) return true;
  if (/^(?:AKIA|ASIA)(?:[0-9A-Z]{9}EXAMPLE|EXAMPLE[0-9A-Z]{9})$/
    .test(token)) return true;
  const segments = token.toLowerCase().split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (!segments.length) return false;
  const hasMarker = segments.some((segment) =>
    PLACEHOLDER_MARKERS.has(segment) || /^x{4,}$/.test(segment));
  if (!hasMarker) return false;
  return segments.every((segment) =>
    PLACEHOLDER_SEGMENTS.has(segment) ||
    /^\d+$/.test(segment) || /^x+$/.test(segment));
}
function maskPlaceholderTokens(line) {
  return line.replace(/[A-Za-z0-9][A-Za-z0-9_-]{7,}/g,
    (token) => (isPlaceholderToken(token) ? 'placeholder' : token));
}

const ROOT = path.join(__dirname, '..');
const TARGETS = [
  { file: 'AGENTS.md', wrap: (body) => body.trimEnd() + '\n' },
  {
    file: path.join('.cursor', 'rules', 'loupe.mdc'),
    wrap: (body) =>
      '---\ndescription: Loupe engineering review companion (Ponytail owns always-on; use /loupe-review or /loupe-design)\nalwaysApply: false\n---\n\n' +
      body.trimEnd() + '\n',
  },
  {
    file: path.join('.windsurf', 'rules', 'loupe.md'),
    wrap: (body) => body.trimEnd() + '\n',
  },
  {
    file: path.join('.clinerules', 'loupe.md'),
    wrap: (body) => body.trimEnd() + '\n',
  },
  {
    file: path.join('.kiro', 'steering', 'loupe.md'),
    wrap: (body) => body.trimEnd() + '\n',
  },
  {
    file: path.join('.qoder', 'rules', 'loupe.md'),
    wrap: (body) => body.trimEnd() + '\n',
  },
  {
    file: path.join('.github', 'copilot-instructions.md'),
    wrap: (body) => body.trimEnd() + '\n',
  },
];

function sync(checkOnly, root = ROOT) {
  // Refuse a symlinked source (content/ -> outside, or
  // content/ruleset.md -> outside): outside content must not be
  // synced into the adapters as if it were the repo ruleset.
  let current = root;
  for (const part of ['content', 'ruleset.md']) {
    current = path.join(current, part);
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch (error) {
      throw new Error('cannot read content/ruleset.md: ' + error.message);
    }
    if (stat.isSymbolicLink()) {
      throw new Error('refusing to sync from symlinked source: ' +
        path.relative(root, current));
    }
    if (part === 'ruleset.md' && !stat.isFile()) {
      throw new Error('content/ruleset.md is not a regular file');
    }
    if (part === 'ruleset.md') {
      // A hardlinked source is allowed: sync never writes the
      // source, and its content passes the same size,
      // substantive-body and secret checks below on every run,
      // so a legit hardlink is not refused for its link count.
      // A symlink is still refused above: it can retarget
      // between the check and the read in a way a hardlink's
      // inode cannot.
      if (stat.size > MAX_RULESET_BYTES) {
        throw new Error('content/ruleset.md exceeds ' +
          MAX_RULESET_BYTES + ' bytes; refusing to sync');
      }
    }
  }
  const body = fs.readFileSync(
    path.join(root, 'content', 'ruleset.md'), 'utf8');
  // Meaningful body: words outside headings and HTML comments.
  // No heading is required and no size beyond the body bar, so
  // tiny and heading-less rulesets sync; empty, whitespace,
  // heading-only and stub-vocabulary sources still refuse.
  const bodyText = body.replace(/<!--[\s\S]*?-->/g, '')
    // A bare code fence (or fenced block alone) is not a
    // ruleset body: fenced content does not count toward
    // the substantive bar; prose around a fence still does.
    .replace(/^\s*(?:```|~~~)[^\n]*\n[\s\S]*?(?:^\s*(?:```|~~~)\s*$|$)/gm,
      '')
    .split('\n')
    .filter((line) => line.trim().length > 0 &&
      !/^\s{0,3}#{1,6}\s/.test(line) &&
      !/^\s*(?:=+|-+)\s*$/.test(line))
    .join('\n');
  const bodyWords = bodyWordTokens(bodyText);
  const bodyAlnum = bodyText.replace(/[^\p{L}\p{N}]/gu, '').length;
  const substantiveWords = bodyWords.filter((word) =>
    !STUB_WORDS.has(word.toLowerCase()) &&
    !/^x+$/i.test(word) && !/^\d+$/.test(word));
  const substantiveAlnum = substantiveWords
    .reduce((sum, word) => sum + word.length, 0);
  if (bodyWords.length < MIN_BODY_WORDS ||
      bodyAlnum < MIN_BODY_ALNUM ||
      substantiveWords.length < MIN_BODY_WORDS ||
      substantiveAlnum < MIN_BODY_ALNUM) {
    throw new Error('content/ruleset.md is empty or not a ' +
      'substantive ruleset (needs meaningful body text beyond ' +
      'any heading); refusing to sync or report clean');
  }
  // A live-key-shaped line in the source would be propagated
  // verbatim into all seven adapters. Refuse, naming only the
  // count/kinds — never the value. Placeholder-shaped example
  // tokens (AKIA + X's, EXAMPLE/redacted spellings) are masked
  // before the scan, so documented examples sync while a
  // real-shaped key on the same line still refuses.
  const secretHits = scanLines('content/ruleset.md',
    body.split('\n').map((text, index) =>
      ({ line: index + 1, text: maskPlaceholderTokens(text) })))
    .filter((finding) => finding.check === 'live-key');
  if (secretHits.length > 0) {
    throw new Error('content/ruleset.md contains ' +
      secretHits.length + ' live-key-shaped value(s) (' +
      [...new Set(secretHits.map((hit) => hit.kind))].join(', ') +
      '); refusing to propagate them into the adapters');
  }
  const plans = TARGETS.map((target) => ({
    file: target.file,
    abs: path.join(root, target.file),
    next: target.wrap(body),
  }));
  if (checkOnly) {
    let drifted = false;
    for (const plan of plans) {
      let current = null;
      try {
        // A symlinked parent (.cursor -> elsewhere) must not let
        // check mode read the outside copy and call it in sync.
        assertNoSymlinkDirs(plan.abs, root);
        current = fs.lstatSync(plan.abs).isSymbolicLink()
          ? null : fs.readFileSync(plan.abs, 'utf8');
      } catch (_) { current = null; }
      if (current !== plan.next) {
        console.error('drift: ' + plan.file);
        drifted = true;
      }
    }
    return drifted;
  }
  // Pre-check every target before writing any: a symlinked target
  // or parent directory late in the list is refused before any
  // write. This is not atomicity: a write-time failure partway
  // through the loop can still leave earlier targets written —
  // re-running sync converges them. Guarded writes re-check at
  // write time.
  for (const plan of plans) {
    assertNoSymlinkDirs(plan.abs, root);
    let existing = null;
    try {
      existing = fs.lstatSync(plan.abs);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    if (existing && existing.isSymbolicLink()) {
      throw new Error('refusing to replace a symbolic-link file: ' +
        plan.abs);
    }
    if (existing && !existing.isFile()) {
      throw new Error('output destination is not a regular file: ' +
        plan.abs);
    }
    plan.existed = Boolean(existing);
  }
  for (const plan of plans) {
    // Guarded: a committed symlink (AGENTS.md -> /elsewhere, or a
    // symlinked rules directory) must not redirect the sync write
    // outside the repo.
    // Adapters are public repo docs: newly created ones get
    // 0644, not the guarded writer's 0600 secret-file default
    // (existing files keep their mode).
    writeGuarded(plan.abs, plan.next,
      { force: true, root, mode: 0o644 });
    if (!plan.existed) {
      // Creation mode is masked by umask; set 0644 explicitly
      // on the file just written (re-checked, never a symlink).
      const written = fs.lstatSync(plan.abs);
      if (!written.isSymbolicLink() && written.isFile()) {
        fs.chmodSync(plan.abs, 0o644);
      }
    }
    console.log('wrote ' + plan.file);
  }
  return false;
}

function main(argv, root = ROOT) {
  // Unknown flags are usage-only: never echo flag text (it may
  // be secret-shaped; cliGate's duplicate error names the flag).
  if (argv.some((arg) => arg.startsWith('--') &&
      !['--check', '--help'].includes(arg.split('=')[0]))) {
    console.error('usage: sync-adapters.js [--check]');
    return 64;
  }
  const gated = cliGate(argv, {
    boolFlags: ['--check'],
  }, 'usage: sync-adapters.js [--check]');
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.some((arg) => arg !== '--check')) {
    console.error('usage: sync-adapters.js [--check]');
    return 64;
  }
  const checkOnly = gated.args.includes('--check');
  try {
    const drifted = sync(checkOnly, root);
    if (checkOnly && drifted) return 1;
    if (checkOnly) console.log('sync-adapters: ok');
    return 0;
  } catch (error) {
    // Clean one-line error, never an uncaught stack: a refused
    // sync is invalid input/state (64). A pre-check refusal
    // wrote nothing; a write-time failure may have written
    // earlier targets (re-run sync to converge).
    console.error('sync-adapters: ' + error.message);
    return 64;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { sync, main, TARGETS };
