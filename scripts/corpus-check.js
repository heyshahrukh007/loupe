#!/usr/bin/env node
'use strict';

// Insecure-defaults corpus checker. The corpus is three artifacts that
// must agree, category for category, so prompts, seed patterns, and
// references cannot drift apart:
//   skills/review-insecure-defaults/SKILL.md        (workflow rows)
//   skills/review-insecure-defaults/seed-patterns.json
//   skills/review-insecure-defaults/references/<category>.md
// Each reference carries Report-when / Skip-when plus a vulnerable and a
// secure example; validation proves the vulnerable example matches at
// least one of the category's seed patterns and the secure example
// matches none of them.
//
//   node scripts/corpus-check.js validate [--skill-dir <dir>]
//   node scripts/corpus-check.js scan --root <repo> [--skill-dir <dir>]
//        [--derived <derived-patterns.json>] [--out <file.json>]
//   node scripts/corpus-check.js --self-test
//
// `scan` collects candidates WITHOUT classifying them: a candidate is a
// seed/derived pattern hit at category:file:line, never a finding. The
// refuting-verifier protocol in the skill decides what survives. Raw
// matched text is never emitted (a hit may sit on a secret literal);
// candidates carry pattern ids and locations only.
//
// Derived stack patterns are required: the auditor derives patterns for
// the target's actual stack (framework config objects, env schema, MCP
// tool registration, ORM schema defaults) and passes them with
// --derived as {"patterns":[{"category","regex","flags"?,"note"}]}.
// Missing or empty derived patterns are a named coverage gap, never a
// clean result. An unreadable or invalid corpus aborts the scan —
// categories are never guessed from memory. Skipped trees that can
// carry first-party defaults (vendor/, dist/, build/), secret-named
// files, declaration files, and code-like files outside the scan
// extension set (.html/.jsonc/.mdx and friends) are named gaps, not
// silently unscanned; shipped-code and cache trees that can carry
// first-party defaults (out/, .next/, coverage/, .turbo/, .cache/)
// are named gaps too — only root .git/node_modules/.loupe (VCS,
// dependencies, Loupe's own state) are excluded by design;
// nested copies, template/config/text extensions (.ejs/.hbs/
// .pug/.jinja/.erb/.jsp/.asp/.coffee/.inc/.php5/.pyi/.rbw/
// .psm1/.psd1/.txt/.md, extensionless config, app.config,
// schema.prisma/.nix/.bzl/.star and key material
// (.agekey/.asc/.gpg)) are
// named gaps beside a clean file, never silently skipped. Corpus
// and --derived reads are bounded and
// refuse symlinks, like the other checkers' loaders.
//
// Exit codes (shared Loupe checker contract):
//   0 validate: corpus agrees · scan: complete, no candidates
//   1 validate: drift between the three artifacts
//     scan: complete, unclassified candidates collected
//   10 incomplete (corpus unreadable/aborted, derived patterns missing
//      or empty, zero files inspected, scan gaps)
//   64 invalid usage/input
//
// Corpus architecture and refuting-verifier ideas adapted in Loupe's
// own words from Trail of Bits' skills (CC-BY-SA-4.0; ideas only, no
// text or corpus copied). See docs/insecure-defaults-corpus.md, NOTICE.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  skipDirs, relPosix, isPlainObject,
  unknownKeyErrors: unknownKeyErrorsRaw,
  writeGuarded, cliGate, parseJsonStrict, isSecretCitationPath,
  DECL_FILE,
} = require('./lib');

// Unknown field names are attacker-controlled text and may be
// secret-shaped; report them by count, never echoed (the lib
// helper names each key, so wrap it here until lib redacts).
function unknownKeyErrors(record, allowedInput, label) {
  const raw = unknownKeyErrorsRaw(record, allowedInput, label);
  if (!raw.length) return raw;
  const allowed = allowedInput instanceof Set
    ? allowedInput : new Set(allowedInput);
  return [label + ': ' + raw.length + ' unknown field(s) ' +
    '(names redacted; allowed: ' + [...allowed].join(', ') + ')'];
}

// Pre-screen argv before cliGate: an unknown flag (or a value
// flag followed by another flag) is usage-only, so a
// secret-shaped flag name is never echoed by any parser layer.
function hasUnknownFlag(args, valueFlags, boolFlags = []) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    const name = eq === -1 ? arg : arg.slice(0, eq);
    if (name === '--help' || name === '--self-test') continue;
    if (valueFlags.includes(name)) {
      if (eq === -1) {
        const next = args[i + 1];
        if (next === undefined || next.startsWith('--')) return true;
        i += 1;
      }
    } else if (!boolFlags.includes(name)) return true;
  }
  return false;
}

const DEFAULT_SKILL_DIR = path.join(
  __dirname, '..', 'skills', 'review-insecure-defaults');

const SKIP_DIRS = skipDirs('vendor', 'out', '.cache',
  'third_party', 'tmp');
const SOURCE_EXT = /\.(js|mjs|cjs|jsx|ts|tsx|mts|cts|json|ya?ml|toml|py|rb|go|java|php|sh|bash|zsh|ini|cfg|conf|xml|tf|sql|properties|env|cs|rs|kt|kts|scala|pl|pm|lua|hs|ml|clj|ex|exs|erl|groovy|ps1|bat|cmd|vb|fs|dart|r|jl|nim|zig|proto|graphql|gradle|swift|c|h|cpp|cc|hpp)$/i;
const SCAN_NAMED_FILES = /^(Dockerfile(\..+)?|Makefile|Jenkinsfile|Gemfile|Rakefile|Procfile|Vagrantfile|Brewfile|\.gitlab-ci\.ya?ml|docker-compose\.ya?ml)$/i;
// Code-like files outside the scan set are a named gap, never
// silently unscanned (a secret default in config.py or a
// Dockerfile must not read clean because of its extension).
const CODE_LIKE_EXT = /\.(vue|svelte|astro|html?|jsonc|mdx|css|scss|sass|less|m|mm|pas|d|f90|for|asm|s|sol|move|cairo|v|sv|svh|vhdl|tcl|awk|sed|fish|nu|elv|hx|elm|purs|idr|agda|lean|vhd|hcl|json5|plist|bak|map|ejs|hbs|handlebars|pug|jinja|jinja2|twig|erb|jsp|asp|aspx|coffee|litcoffee|inc|php5|pyi|rbw|psm1|psd1|txt|md|markdown|config|dockerfile|mk|cmake|sbt|cr|wat|pyw|ipynb|lock|sum|mod|orig|prisma|nix|bzl|star|agekey|asc|gpg)$/i;
// Editor backup of a source file (app.js~) is code outside the
// scan set, exactly like app.js.orig.
const BACKUP_EXT = /\.[A-Za-z0-9]+~$/;
// Config files whose name, not extension, marks them: web.config
// carries ASP.NET defaults and has no scan-set extension.
// Extensionless config and *.config (app.config/web.config) carry
// defaults with no scan-set extension; a.sh.txt is caught by .txt.
const CODE_LIKE_NAME = /^(web\.config|app\.config|config|settings|configuration)$/i;
// Skipped trees named as gaps (see header): vendor/dist/build
// and the shipped-code/cache trees out/.next/coverage/.turbo/
// .cache can all carry first-party defaults baked into what
// ships (a Next.js export in out/, server config under .next/),
// so skipping them silently read clean. Only .git,
// node_modules, and .loupe are excluded by design.
const NAMED_SKIP_DIRS = new Set(['vendor', 'dist', 'build', 'out',
  '.next', 'coverage', '.turbo', '.cache', 'third_party', 'tmp']);
const TEST_OR_EXAMPLE = /(^|\/)(__tests__|__mocks__|tests?|spec|fixtures?|examples?|samples?|docs?)(\/|$)|\.(test|spec)\.[^.]+$/i;
const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const MAX_FILES = 20000;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_LINE_CHARS = 20000;

class InvalidInput extends Error {}

const MAX_CORPUS_BYTES = 1024 * 1024;

// Bounded, symlink-refusing read for corpus files, the --derived
// file, and scanned sources: an unbounded symlink-following read
// lets a planted link pull an arbitrary huge file (or a secret
// outside the tree) into the sweep.
function readText(file, maxBytes = MAX_CORPUS_BYTES) {
  const stat = fs.lstatSync(file);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(file + ' must be a regular file, not a symlink');
  }
  if (stat.size > maxBytes) {
    throw new Error(file + ' exceeds ' + maxBytes + ' bytes');
  }
  return fs.readFileSync(file, 'utf8');
}

function assertRealDir(dir, label) {
  const stat = fs.lstatSync(dir);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(label + ' must be a directory, not a symlink: ' +
      dir);
  }
}

// First fenced code block after a `## <heading>` line, or null.
function fencedBlockAfter(markdown, heading) {
  const lines = markdown.split(/\r?\n/);
  let inSection = false;
  let inFence = false;
  const block = [];
  for (const line of lines) {
    if (!inSection) {
      if (line.trim() === '## ' + heading) inSection = true;
      continue;
    }
    if (!inFence && /^##\s/.test(line)) return null;
    if (/^```/.test(line)) {
      if (inFence) return block.join('\n');
      inFence = true;
      continue;
    }
    if (inFence) block.push(line);
  }
  return null;
}

const MAX_PATTERN_CHARS = 500;
const MAX_DERIVED_PATTERNS = 100;

// Sequential overlapping quantifiers are the other catastrophic
// shape: a*a*b, .*.*x, \w*\w*x partition one run of characters
// many ways even with no group at all (two overlapping unbounded
// quantifiers already hang on a few thousand characters), and a
// separator that overlaps the run does not pin it (.*x.*x.*xy,
// a*aa*ab). Bound them conservatively: NO two unbounded
// quantifiers (*, +, {n,}, wide {n,m}) may overlap in a run. A
// required atom (min >= 1: a literal, an exact {n}, a +) pins the
// run only for atoms disjoint from it (\w+\s+\w+ and a+b+a+ stay
// legal; .*x.*, a*b*a* and a*aa* do not); an optional atom (? or narrow
// {n,m}, min 0) pins nothing, so \s*\[?\s* is rejected and the
// bounded spelling \s*\[?\s{0,3} is the legal idiom. An optional
// atom may overlap at most one unbounded atom and at most three
// optionals may overlap each other; a pattern may carry at most
// MAX_UNBOUNDED_QUANTIFIERS unbounded quantifiers in total.
// Overlap is judged conservatively and case-insensitively when
// the pattern carries the i flag (a*[A]* with i overlaps): '.'
// overlaps everything, negated classes overlap everything, \w
// overlaps \d and word literals, and so on. Groups are not opaque:
// inner unbounded atoms flatten into the enclosing run per branch
// ((?:a*)(?:a*)b, .*(?:x.*)y reject like a*a*b, .*x.*y; a required
// separator inside the group pins enclosing atoms disjoint from it,
// and a skippable group pins nothing), and class escapes decode
// ([\x61]* is [a]*, in-class \b is backspace, \cA is \x01, octal
// [\141] is [a]; \u{...} does NOT decode — patterns compile
// without the u flag, so [\u{61}] is the class {u,{,6,1,}}).
// This is a bound, not
// a proof of safety: a pattern inside it can still be slow on
// adversarial input, just not by these shapes.
const MAX_UNBOUNDED_QUANTIFIERS = 12;
const ESCAPE_CATS = { d: 'd', w: 'w', s: 's', D: 'D', W: 'W', S: 'S' };
function catMatches(cat, char) {
  if (cat === 'd') return /[0-9]/.test(char);
  if (cat === 'w') return /[A-Za-z0-9_]/.test(char);
  if (cat === 's') return /\s/.test(char);
  if (cat === 'D') return !/[0-9]/.test(char);
  if (cat === 'W') return !/[A-Za-z0-9_]/.test(char);
  return !/\s/.test(char); // S
}
function catsOverlap(a, b) {
  if (a === b) return true;
  const pair = [a, b].sort().join('');
  // Disjoint pairs only: \d/\s, \w/\s, \d/\W, \w/\W, \s/\S,
  // \d/\D, \w/\w handled above. Everything else shares a char.
  return !['ds', 'sw', 'Wd', 'Ww', 'Ss', 'Dd'].includes(pair);
}
function atomOverlap(a, b, ci = false) {
  if (a.kind === 'dot' || b.kind === 'dot') return true;
  if (a.kind === 'group' || b.kind === 'group') {
    const group = a.kind === 'group' ? a : b;
    const other = a.kind === 'group' ? b : a;
    const body = ci ? group.body.toLowerCase() : group.body;
    const otherBody = other.kind === 'group'
      ? (ci ? other.body.toLowerCase() : other.body) : '';
    if (other.kind === 'group') return body === otherBody ||
      body.includes(otherBody) || otherBody.includes(body);
    if (other.kind === 'lit') {
      return body.includes(ci ? other.value.toLowerCase() : other.value);
    }
    if (other.kind === 'escape') {
      return [...group.body.matchAll(/\\([dwsDWS])/g)]
        .some((m) => catsOverlap(m[1], other.value));
    }
    if (other.kind === 'class') {
      if (other.negated) return true;
      return [...other.chars].some((char) =>
          body.includes(ci ? char.toLowerCase() : char)) ||
        [...other.cats].some((cat) =>
          [...group.body.matchAll(/\\([dwsDWS])/g)]
            .some((m) => catsOverlap(m[1], cat)));
    }
    return true;
  }
  if (a.kind === 'lit' && b.kind === 'lit') {
    return ci ? a.value.toLowerCase() === b.value.toLowerCase()
      : a.value === b.value;
  }
  if (a.kind === 'lit' && b.kind === 'escape') {
    return catMatches(b.value, a.value);
  }
  if (a.kind === 'escape' && b.kind === 'lit') {
    return catMatches(a.value, b.value);
  }
  if (a.kind === 'escape' && b.kind === 'escape') {
    return catsOverlap(a.value, b.value);
  }
  const cls = a.kind === 'class' ? a : b;
  const other = a.kind === 'class' ? b : a;
  if (cls.negated || cls.wildcard) return true;
  if (other.kind === 'class') {
    if (other.negated || other.wildcard) return true;
    const clsChars = ci ? new Set([...cls.chars]
      .map((char) => char.toLowerCase())) : cls.chars;
    const otherChars = ci ? new Set([...other.chars]
      .map((char) => char.toLowerCase())) : other.chars;
    if ([...clsChars].some((char) => otherChars.has(char))) return true;
    if ([...cls.chars].some((char) =>
      [...other.cats].some((cat) => catMatches(cat, char)))) return true;
    if ([...other.chars].some((char) =>
      [...cls.cats].some((cat) => catMatches(cat, char)))) return true;
    return [...cls.cats].some((cat) =>
      [...other.cats].some((otherCat) => catsOverlap(cat, otherCat)));
  }
  if (other.kind === 'lit') {
    const chars = ci ? new Set([...cls.chars]
      .map((char) => char.toLowerCase())) : cls.chars;
    return chars.has(ci ? other.value.toLowerCase() : other.value) ||
      [...cls.cats].some((cat) => catMatches(cat, other.value));
  }
  if (other.kind === 'escape') {
    return [...cls.chars].some((char) => catMatches(other.value, char)) ||
      [...cls.cats].some((cat) => catsOverlap(cat, other.value));
  }
  return true;
}
function parseClassAtom(regex, start) {
  // regex[start] === '['; returns { atom, end } past the closing ].
  let i = start + 1;
  const negated = regex[i] === '^';
  if (negated) i += 1;
  let content = '';
  if (regex[i] === ']' && !negated) { content = ']'; i += 1; }
  while (i < regex.length && regex[i] !== ']') {
    if (regex[i] === '\\') { content += regex.slice(i, i + 2); i += 2; }
    else { content += regex[i]; i += 1; }
  }
  const chars = new Set();
  const cats = new Set();
  let wildcard = false;
  // One class character at j, decoding \xHH / \uHHHH, in-class
  // \b (backspace), \cX control characters and octal escapes
  // ([\x61], [\141] are [a], not [x61]) in atoms and range
  // endpoints alike. \u{...} does not decode: patterns compile
  // without the u flag, so [\u{61}] is {u,{,6,1,}}, not [a].
  // Returns { char, end } or { cat, end } for \d-style escapes.
  const readClassChar = (j) => {
    if (content[j] !== '\\') return { char: content[j], end: j + 1 };
    const esc = content[j + 1] || '';
    if (ESCAPE_CATS[esc]) return { cat: esc, end: j + 2 };
    if (esc === 'c' && /[A-Za-z]/.test(content[j + 2] || '')) {
      return { char: String.fromCharCode(
        content[j + 2].toUpperCase().charCodeAt(0) ^ 64),
        end: j + 3 };
    }
    const hex = esc === 'x'
      ? /^\\x([0-9a-fA-F]{2})/.exec(content.slice(j))
      : esc === 'u'
        ? /^\\u([0-9a-fA-F]{4})/.exec(content.slice(j))
        : null;
    if (hex) {
      const code = parseInt(hex[1], 16);
      return { char: code <= 0x10ffff
        ? String.fromCodePoint(code) : '\uFFFD', end: j + hex[0].length };
    }
    const octal = /^[0-7]{1,3}/.exec(content.slice(j + 1));
    if (octal && esc >= '0' && esc <= '7') {
      const digits = esc <= '3' ? octal[0] : octal[0].slice(0, 2);
      return { char: String.fromCharCode(parseInt(digits, 8)),
        end: j + 1 + digits.length };
    }
    return { char: { n: '\n', r: '\r', t: '\t', f: '\f', v: '\v',
      b: '\b', 0: '\0' }[esc] || esc, end: j + 2 };
  };
  for (let j = 0; j < content.length;) {
    const lo = readClassChar(j);
    if (lo.cat) { cats.add(lo.cat); j = lo.end; continue; }
    const char = lo.char;
    j = lo.end;
    if (content[j] === '-' && j + 1 < content.length &&
        content[j + 1] !== ']') {
      const hi = readClassChar(j + 1);
      if (hi.cat) { chars.add(char); chars.add('-'); j += 1; continue; }
      const loCode = char.codePointAt(0);
      const hiCode = hi.char.codePointAt(0);
      if (hiCode - loCode > 512 || hiCode < loCode) wildcard = true;
      else {
        for (let code = loCode; code <= hiCode; code += 1) {
          chars.add(String.fromCodePoint(code));
        }
      }
      j = hi.end;
    } else chars.add(char);
  }
  return { atom: { kind: 'class', negated, chars, cats, wildcard },
    end: Math.min(i + 1, regex.length) };
}
function hasSequentialQuantifiers(regex, ci = false) {
  // An inline (?i) makes overlap case-insensitive too.
  if (/\(\?[a-z]*i/.test(regex)) ci = true;
  let unboundedTotal = 0;
  // Simulation budget for flattening group branches into the
  // enclosing run (below): a pattern needing more is rejected
  // conservatively rather than letting the checker itself hang.
  let simSteps = 0;
  const newFrame = (bodyStart) => ({
    run: [], branches: [[]], events: [[]], bodyStart,
    lookahead: false,
  });
  const stack = [newFrame(0)];
  const frame = () => stack[stack.length - 1];
  // Apply one atom to a run (the quantified atoms not yet pinned
  // by a required separator disjoint from them). Returns
  // { reject, run }; never mutates the input run.
  const applyAtom = (run, atom, quantifier) => {
    const min = quantifier ? quantifier.min : (atom.min ?? 1);
    const overlaps = (prev) => atomOverlap(prev.atom, atom, ci);
    if (!quantifier) {
      if (min === 0) {
        // Maybe-empty: optional, pins nothing.
        if (run.filter((prev) => prev.unbounded &&
            overlaps(prev)).length >= 2) return { reject: true, run };
        return { reject: false,
          run: [...run, { atom, unbounded: false }] };
      }
      // Required separator: pins only the atoms disjoint from it.
      return { reject: false, run: run.filter(overlaps) };
    }
    if (quantifier.cls === 'exact') {
      return { reject: false, run: run.filter(overlaps) };
    }
    if (quantifier.cls === 'unbounded') {
      // Two overlapping unbounded quantifiers in one run hang.
      if (run.some((prev) => prev.unbounded && overlaps(prev))) {
        return { reject: true, run };
      }
      // A required unbounded atom pins disjoint predecessors
      // (\w+\s+\w+); a min-0 one pins nothing (\w*\s*\w*).
      const kept = min >= 1 ? run.filter(overlaps) : run;
      return { reject: false,
        run: [...kept, { atom, unbounded: true }] };
    }
    // optional / narrow bounded: pins nothing.
    if (run.filter((prev) => prev.unbounded &&
        overlaps(prev)).length >= 2) return { reject: true, run };
    if (run.filter((prev) => !prev.unbounded &&
        overlaps(prev)).length >= 3) return { reject: true, run };
    return { reject: false,
      run: [...run, { atom, unbounded: false }] };
  };
  // A group is not an opaque atom: its inner unbounded atoms sit
  // in the enclosing sequence ((?:a*)(?:a*)b and .*(?:x.*)y hang
  // exactly like a*a*b and .*x.*y). Flatten each branch's events
  // into the enclosing run — required separators inside the group
  // pin enclosing atoms they are disjoint from (\s*(?:x.*) stays
  // legal) — and merge the branch end-runs. An optional/unbounded
  // group quantifier adds the skip alternative, so a separator
  // inside a skippable group pins nothing (a*(?:b)?a* rejects).
  const applyEvent = (run, event) => {
    simSteps += 1;
    if (simSteps > 50000) return { reject: true, run };
    if (!event.branches) {
      return applyAtom(run, event.atom, event.quantifier);
    }
    const repeats = event.quantifier &&
        event.quantifier.cls === 'exact'
      ? Math.min(Math.max(event.quantifier.min, 1), 2) : 1;
    const endRuns = [];
    if (event.quantifier && event.quantifier.min === 0) {
      endRuns.push(run); // group may be skipped entirely
    }
    for (const branch of event.branches) {
      let current = run;
      for (let repeat = 0; repeat < repeats; repeat += 1) {
        for (const inner of branch) {
          const applied = applyEvent(current, inner);
          if (applied.reject) return applied;
          current = applied.run;
        }
      }
      endRuns.push(current);
    }
    const merged = [];
    for (const endRun of endRuns) {
      for (const entry of endRun) {
        if (!merged.some((kept) => kept.atom === entry.atom &&
            kept.unbounded === entry.unbounded)) merged.push(entry);
      }
    }
    if (event.quantifier && event.quantifier.cls === 'unbounded') {
      // The quantified group itself is also an unbounded atom
      // ((?:ab)* beside an overlapping unbounded rejects, as
      // before flattening).
      return applyAtom(merged, event.atom, event.quantifier);
    }
    return { reject: false, run: merged };
  };
  // Record an atom/event in the current frame and apply it to the
  // frame run. Returns true when catastrophic.
  const addEvent = (event) => {
    const current = frame();
    const min = event.quantifier ? event.quantifier.min
      : (event.atom.min ?? 1);
    current.branches[current.branches.length - 1].push(min);
    current.events[current.events.length - 1].push(event);
    if (event.quantifier && event.quantifier.cls === 'unbounded') {
      unboundedTotal += 1;
      if (unboundedTotal > MAX_UNBOUNDED_QUANTIFIERS) return true;
    }
    const applied = applyEvent(current.run, event);
    current.run = applied.run;
    return applied.reject;
  };
  const addAtom = (atom, quantifier) =>
    addEvent({ atom, quantifier });
  const readQuantifier = (i) => {
    const char = regex[i];
    let quantifier = null;
    let end = i;
    if (char === '*') { quantifier = { cls: 'unbounded', min: 0 }; end = i + 1; }
    else if (char === '+') { quantifier = { cls: 'unbounded', min: 1 }; end = i + 1; }
    else if (char === '?') { quantifier = { cls: 'optional', min: 0 }; end = i + 1; }
    else if (char === '{') {
      const match = /^\{(\d+)(,(\d*))?\}/.exec(regex.slice(i));
      if (match) {
        const lo = Number(match[1]);
        const hi = match[2] === undefined ? lo
          : (match[3] === '' ? Infinity : Number(match[3]));
        quantifier = {
          min: lo,
          // A finite bound is a constant partition count, not a
          // hang: {0,64} and below is narrow/optional however wide
          // the range; only unbounded or very wide finite bounds
          // partition with input length.
          cls: hi === lo ? 'exact'
            : (hi === Infinity || hi > 64)
              ? 'unbounded' : 'optional',
        };
        end = i + match[0].length;
      }
    }
    if (quantifier && regex[end] === '?') end += 1; // lazy marker
    return { quantifier, end };
  };
  let i = 0;
  while (i < regex.length) {
    const char = regex[i];
    if (char === '(') {
      const prefix = /^\((?:\?<[A-Za-z_$][\w$]*>|\?<[=!]|\?[:=!]|\?[a-z]+[:)])/
        .exec(regex.slice(i));
      if (prefix && prefix[0].endsWith(')')) {
        i += prefix[0].length; // standalone (?flags): zero-width
        continue;
      }
      const child = newFrame(i + (prefix ? prefix[0].length : 1));
      child.lookahead = Boolean(prefix) &&
        /^\(\?[=!<]/.test(prefix[0]);
      stack.push(child);
      i = child.bodyStart;
      continue;
    }
    if (char === ')') {
      const done = stack.length > 1 ? stack.pop() : frame();
      const body = regex.slice(done.bodyStart, i);
      i += 1;
      if (done.lookahead) continue; // zero-width: no atom
      const maybeEmpty = done.branches.some((branch) =>
        branch.every((min) => min === 0));
      const { quantifier, end } = readQuantifier(i);
      i = end;
      if (addEvent({ atom: { kind: 'group', body,
          min: maybeEmpty ? 0 : 1 },
        quantifier, branches: done.events })) return true;
      continue;
    }
    if (char === '|') {
      frame().run = [];
      frame().branches.push([]);
      frame().events.push([]);
      i += 1;
      continue;
    }
    if (char === '^' || char === '$') { i += 1; continue; }
    let atom;
    if (char === '\\') {
      const esc = regex[i + 1] || '';
      if (esc === 'b' || esc === 'B') { i += 2; continue; }
      if (ESCAPE_CATS[esc]) atom = { kind: 'escape', value: esc };
      else if (esc === 'x' && /^[0-9a-fA-F]{2}/.test(regex.slice(i + 2))) {
        atom = { kind: 'lit',
          value: String.fromCharCode(parseInt(regex.slice(i + 2, i + 4), 16)) };
        i += 2;
      } else if (esc === 'c' && /[A-Za-z]/.test(regex[i + 2] || '')) {
        // \cX is a control character (\cA is \x01) outside a
        // class too; \u{...} is not decoded (no u flag: \u is
        // a literal u and {61} its quantifier).
        atom = { kind: 'lit', value: String.fromCharCode(
          regex[i + 2].toUpperCase().charCodeAt(0) ^ 64) };
        i += 1;
      } else if (esc === 'u' && /^[0-9a-fA-F]{4}/.test(regex.slice(i + 2))) {
        atom = { kind: 'lit',
          value: String.fromCharCode(parseInt(regex.slice(i + 2, i + 6), 16)) };
        i += 4;
      } else if (esc >= '0' && esc <= '7' &&
          /[0-7]/.test(regex[i + 2] || '')) {
        // Outside-class octal escape: \01 is U+0001, \077 is
        // '?' — the same character its hex spelling names, so
        // \01*\x01*b is the a*a*b shape.
        const octal = /^[0-7]{1,3}/.exec(regex.slice(i + 1))[0];
        const digits = esc <= '3' ? octal : octal.slice(0, 2);
        atom = { kind: 'lit',
          value: String.fromCharCode(parseInt(digits, 8)) };
        i += digits.length - 1;
      } else {
        atom = { kind: 'lit',
          value: { n: '\n', r: '\r', t: '\t', f: '\f', v: '\v', 0: '\0' }[esc] || esc };
      }
      i += 2;
    } else if (char === '[') {
      const parsed = parseClassAtom(regex, i);
      atom = parsed.atom;
      i = parsed.end;
    } else if (char === '.') {
      atom = { kind: 'dot' };
      i += 1;
    } else if (char === '*' || char === '+' || char === '?') {
      i += 1; // quantifier with no atom: invalid regex, judged elsewhere
      continue;
    } else {
      atom = { kind: 'lit', value: char };
      i += 1;
    }
    const { quantifier, end } = readQuantifier(i);
    i = end;
    if (addAtom(atom, quantifier)) return true;
  }
  return false;
}


// Unquantified repetition of an ambiguous alternation is the same
// exponential shape with the quantifier spelled out:
// (?:a|aa)(?:a|aa)...(28 times)b partitions a run of a's 2^28 ways
// on failure, yet no group is quantified and no two unbounded
// quantifiers overlap. Bound it conservatively: more than four
// ambiguous-alternation groups in one run (separated only by
// optional atoms or by required atoms that overlap the branches,
// which pin nothing) reject. A required separator disjoint from
// the branches (?:a|aa)x(?:a|aa)x... pins each group and resets
// the run. Ambiguous = two branches can start on the same
// character (a|aa, a|a, \w|\d, [a-z]|a, an empty branch) —
// disjoint branches like (admin|owner) never count.
const MAX_AMBIGUOUS_ALTERNATION_RUN = 4;
function branchFirstAtom(branch) {
  const text = branch.replace(/^\^/, '');
  if (!text) return { kind: 'empty' };
  if (text[0] === '\\') {
    const esc = text[1] || '';
    if (ESCAPE_CATS[esc]) return { kind: 'escape', value: esc };
    if (esc === 'b' || esc === 'B') return branchFirstAtom(text.slice(2));
    return { kind: 'lit', value: { n: '\n', r: '\r', t: '\t',
      f: '\f', v: '\v', 0: '\0' }[esc] || esc };
  }
  if (text[0] === '[') return parseClassAtom(text, 0).atom;
  if (text[0] === '.') return { kind: 'dot' };
  if (text[0] === '(') return { kind: 'group', body: text };
  return { kind: 'lit', value: text[0] };
}
function hasRepeatedAmbiguousAlternation(regex, ci = false) {
  if (/\(\?[a-z]*i/.test(regex)) ci = true;
  const norm = (char) => ci ? char.toLowerCase() : char;
  const newFrame = () => ({ branches: [''], run: 0, maxRun: 0,
    runChars: new Set(), lookahead: false });
  const stack = [newFrame()];
  const frame = () => stack[stack.length - 1];
  const append = (text) => {
    const f = frame();
    f.branches[f.branches.length - 1] += text;
  };
  const atomDisjointFromRun = (atom, runChars) => {
    if (!runChars.size) return true;
    if (atom.kind === 'dot' || atom.kind === 'group') return false;
    if (atom.kind === 'lit') return !runChars.has(norm(atom.value));
    if (atom.kind === 'escape') {
      return ![...runChars].some((char) => catMatches(atom.value, char));
    }
    if (atom.kind === 'class') {
      if (atom.negated || atom.wildcard) return false;
      return ![...runChars].some((char) =>
        [...atom.chars].some((c) => norm(c) === char) ||
        [...atom.cats].some((cat) => catMatches(cat, char)));
    }
    return false;
  };
  const readQuantifierAt = (i) => {
    const char = regex[i];
    let quantifier = null;
    let end = i;
    if (char === '*') { quantifier = { min: 0 }; end = i + 1; }
    else if (char === '+') { quantifier = { min: 1 }; end = i + 1; }
    else if (char === '?') { quantifier = { min: 0 }; end = i + 1; }
    else if (char === '{') {
      const match = /^\{(\d+)(?:,(\d*))?\}/.exec(regex.slice(i));
      if (match) {
        quantifier = { min: Number(match[1]) };
        end = i + match[0].length;
      }
    }
    if (quantifier && regex[end] === '?') end += 1;
    return { quantifier, end };
  };
  // A required atom/group disjoint from the run pins it; an
  // optional one pins nothing.
  const noteSeparator = (atom, quantifier) => {
    const f = frame();
    if (quantifier && quantifier.min === 0) return;
    if (atomDisjointFromRun(atom, f.runChars)) {
      f.run = 0;
      f.runChars = new Set();
    }
  };
  let i = 0;
  while (i < regex.length) {
    const char = regex[i];
    if (char === '(') {
      const prefix = /^\((?:\?<[A-Za-z_$][\w$]*>|\?<[=!]|\?[:=!]|\?[a-z]+[:)])/
        .exec(regex.slice(i));
      if (prefix && prefix[0].endsWith(')')) {
        append(prefix[0]);
        i += prefix[0].length;
        continue;
      }
      append('(');
      const child = newFrame();
      child.lookahead = Boolean(prefix) && /^\(\?[=!<]/.test(prefix[0]);
      stack.push(child);
      i += prefix ? prefix[0].length : 1;
      continue;
    }
    if (char === ')') {
      const done = stack.length > 1 ? stack.pop() : frame();
      i += 1;
      const { quantifier, end } = readQuantifierAt(i);
      i = end;
      append(')');
      if (done.lookahead) continue;
      let ambiguous = false;
      const branchChars = new Set();
      if (done.branches.length > 1) {
        const firsts = done.branches.map(branchFirstAtom);
        for (const branch of done.branches) {
          for (const c of branch.replace(/\\(.)/g, '$1')) {
            if (/[A-Za-z0-9]/.test(c)) branchChars.add(norm(c));
          }
        }
        for (let a = 0; a < firsts.length && !ambiguous; a += 1) {
          for (let b = a + 1; b < firsts.length; b += 1) {
            if (firsts[a].kind === 'empty' ||
                firsts[b].kind === 'empty' ||
                atomOverlap(firsts[a], firsts[b], ci)) {
              ambiguous = true;
              break;
            }
          }
        }
      }
      // A group wrapping an ambiguous alternation ((a|aa))
      // repeated is the same shape one level down.
      if (!ambiguous && (done.run > 0 || done.maxRun > 0)) {
        ambiguous = true;
        for (const c of done.runChars) branchChars.add(c);
      }
      if (ambiguous && !(quantifier && quantifier.min === 0 &&
          done.branches.some((branch) => branch === ''))) {
        const f = frame();
        f.run += 1;
        f.maxRun = Math.max(f.maxRun, f.run);
        for (const c of branchChars) f.runChars.add(c);
        if (f.run > MAX_AMBIGUOUS_ALTERNATION_RUN) return true;
      } else if (!ambiguous) {
        // A plain group is a required separator when its literal
        // body is disjoint from the run; approximate with its
        // first branch atom.
        noteSeparator(branchFirstAtom(done.branches[0] || ''),
          quantifier);
      }
      continue;
    }
    if (char === '|') {
      frame().branches.push('');
      frame().run = 0;
      frame().runChars = new Set();
      i += 1;
      continue;
    }
    if (char === '^' || char === '$') { append(char); i += 1; continue; }
    let atom;
    let raw;
    if (char === '\\') {
      const esc = regex[i + 1] || '';
      raw = regex.slice(i, i + 2);
      if (esc === 'b' || esc === 'B') { append(raw); i += 2; continue; }
      atom = ESCAPE_CATS[esc]
        ? { kind: 'escape', value: esc }
        : { kind: 'lit', value: { n: '\n', r: '\r', t: '\t',
            f: '\f', v: '\v', 0: '\0' }[esc] || esc };
      i += 2;
    } else if (char === '[') {
      const parsed = parseClassAtom(regex, i);
      atom = parsed.atom;
      raw = regex.slice(i, parsed.end);
      i = parsed.end;
    } else if (char === '.') {
      atom = { kind: 'dot' };
      raw = char;
      i += 1;
    } else if (char === '*' || char === '+' || char === '?') {
      append(char);
      i += 1;
      continue;
    } else {
      atom = { kind: 'lit', value: char };
      raw = char;
      i += 1;
    }
    const { quantifier, end } = readQuantifierAt(i);
    append(raw + regex.slice(i, end));
    i = end;
    noteSeparator(atom, quantifier);
  }
  return false;
}

// Reject the classic catastrophic shapes: a quantified group whose
// body contains, at any nesting depth, a quantifier ((a+)+,
// ((a+))+, (a?)+, (\w+\s?)*) or an alternation ((a|aa)+, (a|a)+ —
// overlapping branches backtrack exponentially, and disjointness
// cannot be proven cheaply, so alternation inside a quantified
// group is rejected conservatively even when branches look disjoint
// like (a|b)*), plus backreferences and sequential overlapping
// quantifiers (hasSequentialQuantifiers above). Seed/derived
// patterns are auditor-authored candidate probes, not a regex
// programming
// language; a pattern needing these is rewritten (hoist the
// alternation out of the repetition, or bound the repetition).
function hasNestedQuantifier(regex, ci = false) {
  if (hasSequentialQuantifiers(regex, ci)) return true;
  if (hasRepeatedAmbiguousAlternation(regex, ci)) return true;
  const stack = [];
  let inClass = false;
  // A ? is a quantifier only when it does not open a group prefix
  // (?: (?= (?<name> (?flags: and is not the lazy marker after a
  // quantifier (a+? is one quantifier, not two).
  let prevQuantifier = false;
  let prevOpenParen = false;
  const markQuantifier = () => {
    if (stack.length) stack[stack.length - 1].quantified = true;
    prevQuantifier = true;
    prevOpenParen = false;
  };
  for (let i = 0; i < regex.length; i++) {
    const char = regex[i];
    if (char === '\\') {
      if (/[1-9]/.test(regex[i + 1] || '') ||
          (regex[i + 1] === 'k' && regex[i + 2] === '<')) {
        return true; // backreference, numeric or named \k<name>
      }
      i++;
      prevQuantifier = false;
      prevOpenParen = false;
      continue;
    }
    if (inClass) {
      if (char === ']') { inClass = false; prevQuantifier = false; }
      continue;
    }
    if (char === '[') { inClass = true; prevOpenParen = false; continue; }
    if (char === '(') {
      stack.push({ quantified: false, alternation: false });
      prevQuantifier = false;
      prevOpenParen = true;
      continue;
    }
    if (char === ')') {
      const group = stack.pop();
      const next = regex[i + 1] || '';
      const quantified = next === '*' || next === '+' || next === '?' ||
        (next === '{' && /^\{\d+(,\d*)?\}/.test(regex.slice(i + 1)));
      if (quantified && group &&
          (group.quantified || group.alternation)) return true;
      if (stack.length && group) {
        // Propagate inner shape upward at any depth: ((a+))+$ and
        // ((a|aa))+$ hide the dangerous body one level down.
        const parent = stack[stack.length - 1];
        parent.quantified = parent.quantified || group.quantified ||
          quantified;
        parent.alternation = parent.alternation || group.alternation;
      }
      prevQuantifier = false;
      prevOpenParen = false;
      continue;
    }
    if (char === '|') {
      if (stack.length) stack[stack.length - 1].alternation = true;
      prevQuantifier = false;
      prevOpenParen = false;
      continue;
    }
    if (char === '*' || char === '+' ||
        (char === '{' && /^\{\d+(,\d*)?\}/.test(regex.slice(i)))) {
      markQuantifier();
      continue;
    }
    if (char === '?' && !prevOpenParen && !prevQuantifier) {
      markQuantifier();
      continue;
    }
    prevQuantifier = false;
    prevOpenParen = false;
  }
  return false;
}

function compilePattern(entry, errors, where) {
  if (!isPlainObject(entry)) {
    errors.push(where + ': pattern must be an object');
    return null;
  }
  errors.push(...unknownKeyErrors(entry, new Set(
    ['id', 'category', 'regex', 'flags', 'note', 'example']), where));
  if (typeof entry.id !== 'string' || !SLUG.test(entry.id)) {
    errors.push(where + ': pattern id must be a slug');
  }
  if (typeof entry.regex !== 'string' || entry.regex.length === 0 ||
      entry.regex.length > MAX_PATTERN_CHARS) {
    errors.push(where + ': pattern regex must be a non-empty string <=' +
      MAX_PATTERN_CHARS + ' chars');
    return null;
  }
  const flags = entry.flags === undefined ? '' : entry.flags;
  if (typeof flags !== 'string' || !/^[ims]*$/.test(flags) ||
      new Set(flags).size !== flags.length) {
    errors.push(where + ': flags must be a subset of "ims" without repeats ' +
      '(stateful g/y flags are not allowed)');
    return null;
  }
  if (hasNestedQuantifier(entry.regex, flags.includes('i'))) {
    errors.push(where + ': pattern regex has a nested quantifier or ' +
      'backreference, or sequential overlapping quantifiers ' +
      '(catastrophic-backtracking shape); rewrite it without ' +
      'quantifying a group that contains a quantifier or an ' +
      'alternation at any nesting depth, merge overlapping ' +
      'unbounded quantifiers into one, and bound the second ' +
      'quantifier of an idiom like \\s*\\[?\\s{0,64}');
    return null;
  }
  if (typeof entry.note !== 'string' || entry.note.trim().length === 0 ||
      entry.note.length > 1000) {
    errors.push(where + ': pattern note is required (why this is a candidate)');
  }
  try {
    return new RegExp(entry.regex, flags);
  } catch (error) {
    errors.push(where + ': regex does not compile: ' + error.message);
    return null;
  }
}

// Load and triple-check the corpus. Returns
// { ok, unreadable, errors, categories, exitCode } where categories is
// [{ id, cwe, patterns: [{ id, regex, flags, note, compiled }] }].
function validateCorpus(skillDir) {
  const errors = [];
  const result = (unreadable, categories) => ({
    ok: errors.length === 0 && !unreadable,
    unreadable,
    errors,
    categories,
    exitCode: unreadable ? 10 : (errors.length > 0 ? 1 : 0),
  });

  let skillMd;
  let seedRaw;
  let referenceFiles;
  try {
    assertRealDir(skillDir, 'skill-dir');
    assertRealDir(path.join(skillDir, 'references'),
      'skill-dir references');
    skillMd = readText(path.join(skillDir, 'SKILL.md'));
    seedRaw = readText(path.join(skillDir, 'seed-patterns.json'));
    referenceFiles = fs.readdirSync(path.join(skillDir, 'references'))
      .filter((name) => name.endsWith('.md')).sort();
  } catch (error) {
    errors.push('corpus unreadable: ' + error.message);
    return result(true, []);
  }

  // Workflow rows: | `category-id` | ... | references/category-id.md |
  const workflowIds = [];
  for (const line of skillMd.split(/\r?\n/)) {
    const match = line.match(
      /^\|\s*`([a-z0-9-]+)`\s*\|.*\|\s*references\/([a-z0-9-]+)\.md\s*\|\s*$/);
    if (!match) continue;
    if (match[1] !== match[2]) {
      errors.push('workflow row `' + match[1] + '` points at references/' +
        match[2] + '.md; row id and reference must be the same category');
    }
    if (workflowIds.includes(match[1])) {
      errors.push('workflow row `' + match[1] + '` is duplicated');
    }
    workflowIds.push(match[1]);
  }
  if (workflowIds.length === 0) {
    errors.push('SKILL.md has no workflow category rows; zero categories ' +
      'inspected is incomplete, not clean');
    return result(true, []);
  }

  let seed;
  try {
    seed = parseJsonStrict(seedRaw);
  } catch (error) {
    errors.push('seed-patterns.json is not valid JSON: ' + error.message);
    return result(true, []);
  }
  if (!isPlainObject(seed) || !Array.isArray(seed.categories) ||
      seed.categories.length > 100) {
    errors.push('seed-patterns.json must be an object with a categories array');
    return result(true, []);
  }

  const categories = [];
  const seedIds = [];
  const patternIds = new Set();
  for (const entry of seed.categories) {
    const where = 'seed category ' + JSON.stringify(entry && entry.id);
    if (!entry || typeof entry !== 'object' ||
        typeof entry.id !== 'string' || !SLUG.test(entry.id)) {
      errors.push(where + ': id must be a slug');
      continue;
    }
    if (seedIds.includes(entry.id)) {
      errors.push(where + ': duplicated category id');
    }
    seedIds.push(entry.id);
    if (typeof entry.cwe !== 'string' || !/^CWE-\d+$/.test(entry.cwe)) {
      errors.push(where + ': cwe must look like CWE-<n>');
    }
    if (!Array.isArray(entry.patterns) || entry.patterns.length === 0 ||
        entry.patterns.length > 100) {
      errors.push(where + ': patterns must be a non-empty array');
      categories.push({ id: entry.id, cwe: entry.cwe, patterns: [] });
      continue;
    }
    const patterns = [];
    for (const pattern of entry.patterns) {
      const compiled = compilePattern(
        pattern, errors, where + ' pattern ' + JSON.stringify(pattern && pattern.id));
      if (pattern && typeof pattern.id === 'string') {
        if (patternIds.has(pattern.id)) {
          errors.push(where + ': pattern id `' + pattern.id + '` is duplicated');
        }
        patternIds.add(pattern.id);
      }
      if (compiled) {
        patterns.push({
          id: pattern.id, regex: pattern.regex,
          flags: pattern.flags || '', note: pattern.note, compiled,
        });
      }
    }
    categories.push({ id: entry.id, cwe: entry.cwe, patterns });
  }

  const referenceIds = referenceFiles.map((name) => name.slice(0, -3));
  const sets = [
    ['workflow rows', workflowIds],
    ['seed categories', seedIds],
    ['reference files', referenceIds],
  ];
  for (const [nameA, idsA] of sets) {
    for (const [nameB, idsB] of sets) {
      if (nameA === nameB) continue;
      for (const id of idsA) {
        if (!idsB.includes(id)) {
          errors.push('category `' + id + '` is in ' + nameA +
            ' but missing from ' + nameB);
        }
      }
    }
  }

  for (const category of categories) {
    if (!referenceIds.includes(category.id)) continue;
    let reference;
    try {
      reference = readText(
        path.join(skillDir, 'references', category.id + '.md'));
    } catch (error) {
      errors.push('reference ' + category.id + '.md unreadable: ' + error.message);
      continue;
    }
    if (!reference.includes('`' + category.id + '`')) {
      errors.push('reference ' + category.id + '.md never names its category id');
    }
    for (const heading of ['Report when', 'Skip when', 'Vulnerable', 'Secure']) {
      if (!new RegExp('^## ' + heading + '\\s*$', 'm').test(reference)) {
        errors.push('reference ' + category.id + '.md is missing "## ' +
          heading + '"');
      }
    }
    const vulnerable = fencedBlockAfter(reference, 'Vulnerable');
    const secure = fencedBlockAfter(reference, 'Secure');
    if (vulnerable === null || vulnerable.trim().length === 0) {
      errors.push('reference ' + category.id +
        '.md has no vulnerable example code block');
    } else if (category.patterns.length > 0 &&
        !category.patterns.some((p) => p.compiled.test(vulnerable))) {
      errors.push('reference ' + category.id +
        '.md vulnerable example matches none of its seed patterns; ' +
        'seeds and reference have drifted');
    }
    if (secure === null || secure.trim().length === 0) {
      errors.push('reference ' + category.id +
        '.md has no secure example code block');
    } else {
      for (const pattern of category.patterns) {
        if (pattern.compiled.test(secure)) {
          errors.push('reference ' + category.id +
            '.md secure example matches seed pattern `' + pattern.id +
            '`; the seed is too broad or the example is not secure');
        }
      }
    }
  }

  return result(false, categories);
}

// Derived stack patterns supplied by the auditor for one target.
// Accepts {"patterns":[...]} or a bare array. Throws InvalidInput on a
// malformed file; an empty list is the caller's named coverage gap.
// A derived pattern must be evidence, not a token gesture: one
// trivial pattern in any category (regex '(?!)', '.*', 'x')
// used to satisfy the derived-stack requirement while matching
// nothing (or everything). A derived pattern is rejected when
// it matches the empty string, carries fewer than four literal
// alphanumeric characters, contains an empty-language
// construct ((?!), [^\s\S]), or cannot match a witness string
// synthesized from the pattern itself. An `example` is checked
// too (it must match), but it never waives the trivial/literal/
// witness checks: regex "a" with example "aaaa" is still trivial
// and cannot satisfy derived-stack coverage. Four-plus generic
// literals are not stack evidence either ("abcd", "test",
// "password", "a+b+c+d+", "[a][b][c][d]" all passed the old
// literal-count bar): a derived pattern must be stack-shaped —
// a config-key/env/assignment/call/dotted-path shape, or a
// longer specific literal (see derivedStackShaped).
function derivedLiteralCount(regex) {
  let count = 0;
  for (let i = 0; i < regex.length; i += 1) {
    const char = regex[i];
    if (char === '\\') { i += 1; continue; }
    if (char === '[') {
      const close = regex.indexOf(']', i + 1);
      count += 1;
      i = close === -1 ? regex.length : close;
      continue;
    }
    if (/[A-Za-z0-9]/.test(char)) count += 1;
  }
  return count;
}

function synthesizeWitness(regex) {
  let i = 0;
  const parseAlternation = (inGroup) => {
    let witness = '';
    let branch = '';
    let first = true;
    const flushBranch = () => {
      if (first) witness = branch;
      first = false;
      branch = '';
    };
    while (i < regex.length) {
      const char = regex[i];
      if (char === '|' ) { flushBranch(); i += 1; continue; }
      if (char === ')' && inGroup) break;
      const atom = parseAtom();
      if (atom === null) return null;
      let repeat = 1;
      const quantifier = /^(\*|\+|\?|\{(\d+)(?:,(\d*))?\})\??/
        .exec(regex.slice(i));
      if (quantifier) {
        i += quantifier[0].length;
        repeat = quantifier[1] === '+' ? 1
          : quantifier[2] !== undefined
            ? Math.max(1, Math.min(Number(quantifier[2]), 8))
            : 1;
      }
      branch += atom.repeat(repeat);
    }
    flushBranch();
    return witness;
  };
  const parseAtom = () => {
    const char = regex[i];
    if (char === '(') {
      if (regex.startsWith('(?!', i)) {
        // Negative lookahead: empty inner is empty language.
        let depth = 1;
        let j = i + 3;
        while (j < regex.length && depth > 0) {
          if (regex[j] === '(') depth += 1;
          else if (regex[j] === ')') depth -= 1;
          j += 1;
        }
        const inner = regex.slice(i + 3, j - 1);
        i = j;
        return inner === '' ? null : '';
      }
      const prefix = /^\(\?(?::|=|<[A-Za-z_$][\w$]*>)/.exec(
        regex.slice(i));
      i += prefix ? prefix[0].length : 1;
      const inner = parseAlternation(true);
      if (inner === null) return null;
      if (regex[i] === ')') i += 1;
      return inner;
    }
    if (char === '[') {
      let j = i + 1;
      const negated = regex[j] === '^';
      if (negated) j += 1;
      if (regex[j] === ']') j += 1;
      while (j < regex.length && regex[j] !== ']') {
        if (regex[j] === '\\') j += 1;
        j += 1;
      }
      const body = regex.slice(i + 1, j);
      i = j + 1;
      if (/^\\s\\S$|^\\S\\s$/.test(body.replace(/^\^/, '')) && negated) {
        return null; // [^\s\S] matches nothing
      }
      if (negated) {
        for (const candidate of ['a', 'x', '0', ' ', '_', '-']) {
          try {
            if (new RegExp('^[' + body + ']$').test(candidate)) {
              return candidate;
            }
          } catch (_) { return 'a'; }
        }
        return null;
      }
      const escape = /^\\(.)/.exec(body);
      if (escape) {
        return { d: '0', w: 'a', s: ' ', D: 'a', W: ' ', S: 'a' }
          [escape[1]] || escape[1];
      }
      return body[0] || 'a';
    }
    if (char === '\\') {
      const next = regex[i + 1] || '';
      i += 2;
      if (next === 'b' || next === 'B') return '';
      return { d: '0', w: 'a', s: ' ', D: 'a', W: '-', S: 'a',
        n: ' ', t: '\t', r: ' ' }[next] || next;
    }
    if (char === '.') { i += 1; return 'a'; }
    if (char === '^' || char === '$') { i += 1; return ''; }
    i += 1;
    return char;
  };
  return parseAlternation(false);
}

// The scan probes one line at a time, so a derived pattern that
// names a newline can never fire: a pattern joining two lines
// with a newline escape, plus a multiline example, used to
// satisfy derived-stack coverage while matching nothing in the
// sweep. Reject explicit newline matchers (literal newline/CR
// in the regex source, backslash-n / backslash-r escapes, hex /
// unicode code points for LF/CR, control escapes, inside or
// outside a character class) and multiline examples. Rewrite as
// a single-line pattern with a single-line example.
function regexNamesNewline(regex) {
  for (let i = 0; i < regex.length; i += 1) {
    const char = regex[i];
    if (char === '\n' || char === '\r') return true;
    if (char !== '\\') continue;
    const next = regex[i + 1] || '';
    if (next === 'n' || next === 'r') return true;
    if (next === 'x' && /^x0[ad]$/i.test(regex.slice(i + 1, i + 4))) {
      return true;
    }
    if (next === 'u') {
      const braced = /^u\{([0-9a-f]+)\}/i.exec(regex.slice(i + 1));
      if (braced && [10, 13].includes(parseInt(braced[1], 16))) {
        return true;
      }
      if (/^u000[ad]$/i.test(regex.slice(i + 1, i + 6))) return true;
    }
    if (next === 'c' && /^[jm]$/i.test(regex[i + 2] || '')) return true;
    i += 1;
  }
  return false;
}

// The stack-shape bar for derived patterns. Passes when the
// regex carries any of:
//   - assignment/config shape: a literal key then : or =
//     (allowAnyOrigin\\s*:\\s*true, PASSWORD\\s*=\\s*"?hunter2,
//     also [:=] spelled as a class);
//   - call shape: a literal callee then ( (requiredEnv\\s*\\();
//   - env-key shape: SCREAMING_SNAKE with an underscore segment
//     (JWT_SECRET, DATABASE_URL) — a lone generic word in caps
//     (PASSWORD) is not an env key shape;
//   - dotted config path (process.env.X, config.auth.enabled);
//   - a longer specific literal: a contiguous literal run of
//     12+ characters, or an 8+ identifier with internal
//     structure (camel hump, underscore, or digit: jwtSecret,
//     api_key_v2) that is not a generic word.
// Bare generic literals ("abcd", "test", "password",
// "a+b+c+d+", "[a][b][c][d]") carry none of these and are
// rejected: they match everywhere and prove nothing about the
// target stack's own config shapes.
const GENERIC_DERIVED_WORDS = new Set([
  'abcd', 'test', 'tests', 'password', 'passwd', 'secret',
  'token', 'admin', 'default', 'example', 'changeme', 'letmein',
  'username', 'login', 'auth', 'config', 'value', 'true',
  'false', 'null', 'undefined', 'string', 'number',
]);
function derivedStackShaped(regex) {
  const source = String(regex);
  // Literal skeleton: drop escapes and character classes so
  // shape checks see only literal text ([a][b] leaves nothing).
  const literal = source
    .replace(/\[(?:\\.|[^\]\\])*\]/g, ' ')
    .replace(/\\./g, ' ');
  if (/[A-Za-z0-9_$"']\s*(?:\\s[*+])?\s*[:=]/.test(source) ||
      /[A-Za-z0-9_$]\s*(?:\\s[*+])?\s*\[:=\]/.test(source)) {
    return true; // assignment / config-key shape
  }
  if (/[A-Za-z_$][\w$]{2,}\s*(?:\\s[*+])?\s*\\?\(/.test(source) &&
      !/^\(\?/.test(source.trim())) {
    return true; // call shape with a literal callee
  }
  if (/[A-Z][A-Z0-9]+(?:_[A-Z0-9]+)+/.test(literal)) return true;
  if (/[A-Za-z_$][\w$]*(?:\\?\.[A-Za-z_$][\w$]*)+/.test(source)) {
    return true; // dotted config path
  }
  for (const run of literal.match(/[A-Za-z0-9_-]+/g) || []) {
    if (GENERIC_DERIVED_WORDS.has(run.toLowerCase())) continue;
    if (run.length >= 12) return true;
    if (run.length >= 8 &&
        (/[a-z][A-Z]/.test(run) || run.includes('_') ||
         /[A-Za-z]\d|\d[A-Za-z]/.test(run))) return true;
  }
  return false;
}

function derivedPatternProblem(entry, compiled) {
  if (regexNamesNewline(entry.regex) ||
      (typeof entry.example === 'string' &&
       /[\n\r]/.test(entry.example))) {
    return 'derived pattern matches across lines (newline in the ' +
      'regex or a multiline example); the scan probes line by ' +
      'line, so it can never fire and cannot satisfy derived-stack ' +
      'coverage - rewrite it as a single-line pattern and supply ' +
      'a single-line example line it matches';
  }
  if (compiled.test('')) {
    return 'derived pattern matches the empty string (it hits ' +
      'every line); it is not stack evidence';
  }
  if (/\(\?!\)/.test(entry.regex) ||
      /\[\\^\\s\\S\]|\[\^\\s\\S\]|\[\^\\S\\s\]/.test(entry.regex)) {
    return 'derived pattern has an empty-language construct ' +
      '((?!) or [^\\s\\S]); it matches nothing and cannot ' +
      'satisfy derived-stack coverage';
  }
  if (entry.example !== undefined &&
      (typeof entry.example !== 'string' || !entry.example.length)) {
    return 'derived pattern example must be a non-empty string';
  }
  if (typeof entry.example === 'string') {
    if (entry.example.length > 500 || entry.example.length < 4) {
      return 'derived pattern example must be 4-500 characters';
    }
    if (!compiled.test(entry.example)) {
      return 'derived pattern does not match its own example; ' +
        'it cannot satisfy derived-stack coverage';
    }
  }
  // Trivial/literal/witness checks apply with or without an
  // example: an example proves the pattern can match that line,
  // not that it is stack evidence.
  if (derivedLiteralCount(entry.regex) < 4) {
    return 'derived pattern is trivial (fewer than four literal ' +
      'characters); derive a pattern from the target stack shape';
  }
  if (!derivedStackShaped(entry.regex)) {
    return 'derived pattern is not stack-shaped (a generic ' +
      'literal like "abcd"/"test"/"password" proves nothing ' +
      'about this stack); derive a config-key/env/assignment/' +
      'call shape or a longer specific literal from the target ' +
      'stack (e.g. allowAnyOrigin\\s*:\\s*true, JWT_SECRET\\s*=)';
  }
  const witness = synthesizeWitness(entry.regex);
  if (witness === null || !compiled.test(witness)) {
    return 'derived pattern matches no synthesized witness ' +
      '(empty language or unprovable); rewrite it as a ' +
      'single-line pattern over literal stack shape';
  }
  return null;
}

function parseDerived(raw, knownCategoryIds) {
  let parsed;
  try {
    parsed = parseJsonStrict(raw);
  } catch (error) {
    throw new InvalidInput('derived patterns file is not valid JSON: ' + error.message);
  }
  const list = Array.isArray(parsed) ? parsed : parsed && parsed.patterns;
  if (!Array.isArray(list) || list.length > MAX_DERIVED_PATTERNS) {
    throw new InvalidInput(
      'derived patterns must be {"patterns":[...]} or an array of at ' +
      'most ' + MAX_DERIVED_PATTERNS + ' patterns');
  }
  const errors = [];
  const patterns = [];
  const seenIds = new Set();
  list.forEach((entry, index) => {
    const where = 'derived pattern #' + (index + 1);
    if (!entry || typeof entry !== 'object') {
      errors.push(where + ': must be an object');
      return;
    }
    if (typeof entry.category !== 'string' ||
        !knownCategoryIds.includes(entry.category)) {
      errors.push(where + ': category must be one of the corpus categories (' +
        knownCategoryIds.join(', ') + ')');
      return;
    }
    const withId = Object.assign({ id: 'derived-' + (index + 1) }, entry);
    if (seenIds.has(withId.id)) {
      errors.push(where + ': pattern id `' + withId.id + '` is duplicated');
      return;
    }
    seenIds.add(withId.id);
    const compiled = compilePattern(withId, errors, where);
    if (compiled) {
      const problem = derivedPatternProblem(entry, compiled);
      if (problem) {
        errors.push(where + ': ' + problem);
        return;
      }
      patterns.push({
        id: withId.id, category: entry.category, regex: entry.regex,
        flags: entry.flags || '', note: entry.note, compiled,
      });
    }
  });
  if (errors.length > 0) throw new InvalidInput(errors.join('; '));
  return patterns;
}

function collectFiles(root, excludeAbsolute) {
  const files = [];
  const gaps = [];
  const walk = (dir, depth = 0) => {
    if (depth > 100) {
      gaps.push({ scope: relPosix(root, dir) || '.',
        reason: 'directory tree deeper than 100 levels; not traversed' });
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      gaps.push({
        scope: relPosix(root, dir) || '.',
        reason: 'unreadable directory: ' + error.message,
      });
      return;
    }
    for (const entry of entries) {
      const absolute = path.join(dir, entry.name);
      const relative = relPosix(root, absolute);
      const lowerName = entry.name.toLowerCase();
      if (entry.isSymbolicLink()) {
        if (!SKIP_DIRS.has(lowerName) || NAMED_SKIP_DIRS.has(lowerName)) {
          gaps.push({
            scope: relative,
            reason: 'symlink not followed; defaults under it were not inspected',
          });
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (isSecretCitationPath(relative)) {
          // Secret directory (.aws/, .ssh/, secrets/, a/secret/):
          // never descended, never read; the skip is a named gap.
          gaps.push({
            scope: relative,
            reason: 'secret directory not inspected (contents ' +
              'never read); insecure defaults there were not ' +
              'inspected',
          });
        } else if (SKIP_DIRS.has(lowerName) &&
            !NAMED_SKIP_DIRS.has(lowerName) &&
            depth > 0) {
          // Nested node_modules/.git/.loupe: only the root copies
          // are excluded by design. A nested one is a vendored or
          // submodule tree whose defaults were not inspected.
          gaps.push({
            scope: relative,
            reason: 'nested skipped directory not inspected (' +
              lowerName + '/ tree below the root); insecure ' +
              'defaults there were not inspected',
          });
        } else if (NAMED_SKIP_DIRS.has(lowerName)) {
          // vendor/dist/build can carry shipped first-party
          // defaults: a named gap, like stack-classify, never a
          // silently unscanned tree beside a clean sweep.
          gaps.push({
            scope: relative,
            reason: 'skipped directory not inspected (' +
              lowerName + '/ tree); insecure defaults there were ' +
              'not inspected',
          });
        } else if (!SKIP_DIRS.has(lowerName)) {
          walk(absolute, depth + 1);
        }
        continue;
      }
      if (!entry.isFile()) continue;
      if (entry.name === 'seed-patterns.json' ||
          excludeAbsolute.has(path.resolve(absolute))) continue;
      if (isSecretCitationPath(relative)) {
        // Named, never read: a secret-named file is exactly where
        // an insecure default lives, and its contents stay out of
        // the sweep — but the skip is a gap, not a clean result.
        gaps.push({
          scope: relative,
          reason: 'secret-named file not inspected (contents never ' +
            'read); insecure defaults in it were not inspected',
        });
      } else if (DECL_FILE.test(entry.name)) {
        gaps.push({
          scope: relative,
          reason: 'declaration file (.d.ts) outside the scan set; ' +
            'insecure defaults in it were not inspected',
        });
      } else if (SOURCE_EXT.test(entry.name) ||
          SCAN_NAMED_FILES.test(entry.name)) {
        files.push(relative);
      } else if (CODE_LIKE_EXT.test(entry.name) ||
          CODE_LIKE_NAME.test(entry.name) ||
          BACKUP_EXT.test(entry.name)) {
        gaps.push({
          scope: relative,
          reason: 'code-like file outside the scan extension set; ' +
            'insecure defaults in it were not inspected',
        });
      }
    }
  };
  walk(root);
  files.sort();
  return { files, gaps };
}

// Collect unclassified candidates. options: { skillDir, derivedPath,
// outPath }. Throws InvalidInput for a malformed derived file.
function scanDefaults(root, options) {
  const opts = options || {};
  const skillDir = opts.skillDir || DEFAULT_SKILL_DIR;
  const corpus = validateCorpus(skillDir);
  const report = {
    tool: 'loupe-corpus-check',
    mode: 'scan',
    rootName: path.basename(root) || root,
    classification: 'unclassified-candidates',
    note: 'Candidates are pattern hits, not findings. Each one starts ' +
      'refuted and survives only through the refuting-verifier protocol ' +
      'in skills/review-insecure-defaults/SKILL.md.',
    corpus: {
      categories: corpus.categories.length,
      patterns: corpus.categories.reduce((n, c) => n + c.patterns.length, 0),
    },
    derived: { supplied: Boolean(opts.derivedPath), patterns: 0 },
    inspectedFiles: 0,
    candidates: [],
    gaps: [],
    summary: { candidates: 0, byCategory: {} },
    exitCode: 0,
  };

  if (!corpus.ok) {
    report.aborted = true;
    report.gaps.push({
      scope: 'corpus',
      reason: 'insecure-defaults corpus is ' +
        (corpus.unreadable ? 'unreadable' : 'invalid') +
        '; sweep aborted, categories not guessed: ' + corpus.errors.join('; '),
    });
    report.exitCode = 10;
    return report;
  }

  const knownIds = corpus.categories.map((c) => c.id);
  let derivedPatterns = [];
  if (opts.derivedPath) {
    let raw;
    try {
      raw = readText(opts.derivedPath);
    } catch (error) {
      throw new InvalidInput('cannot read --derived file: ' + error.message);
    }
    derivedPatterns = parseDerived(raw, knownIds);
    report.derived.patterns = derivedPatterns.length;
  }
  if (derivedPatterns.length === 0) {
    report.gaps.push({
      scope: 'derived-stack-patterns',
      reason: 'no derived stack patterns supplied; seed patterns alone ' +
        'do not cover this stack\'s own config shapes. Derive patterns ' +
        'from the target (framework config, env schema, MCP tool ' +
        'registration, ORM defaults) and pass --derived; until then ' +
        'this sweep is a named coverage gap, not a clean result',
    });
  }

  const excludeAbsolute = new Set();
  for (const file of [opts.derivedPath, opts.outPath]) {
    if (!file) continue;
    excludeAbsolute.add(path.resolve(file));
    try { excludeAbsolute.add(fs.realpathSync(file)); } catch (_) { /* new file */ }
  }
  const { files, gaps } = collectFiles(root, excludeAbsolute);
  report.gaps.push(...gaps);

  const matchers = [];
  for (const category of corpus.categories) {
    for (const pattern of category.patterns) {
      matchers.push({
        category: category.id, patternId: pattern.id,
        compiled: pattern.compiled, source: 'seed',
      });
    }
  }
  for (const pattern of derivedPatterns) {
    matchers.push({
      category: pattern.category, patternId: pattern.id,
      compiled: pattern.compiled, source: 'derived',
    });
  }

  const byKey = new Map();
  let matchBudget = 50000000;
  let truncatedLines = 0;
  let totalBytes = 0;
  let capped = false;
  for (const relative of files) {
    if (report.inspectedFiles >= MAX_FILES || totalBytes >= MAX_TOTAL_BYTES) {
      capped = true;
      break;
    }
    const absolute = path.join(root, relative);
    if (excludeAbsolute.size > 0) {
      try {
        if (excludeAbsolute.has(fs.realpathSync(absolute))) continue;
      } catch (_) { /* unreadable: handled below */ }
    }
    let stat;
    try {
      stat = fs.statSync(absolute);
    } catch (error) {
      report.gaps.push({ scope: relative, reason: 'unreadable: ' + error.message });
      continue;
    }
    if (stat.size > MAX_FILE_BYTES) {
      report.gaps.push({
        scope: relative,
        reason: 'file exceeds ' + MAX_FILE_BYTES + ' bytes; not inspected',
      });
      continue;
    }
    let text;
    try {
      text = readText(absolute);
    } catch (error) {
      report.gaps.push({ scope: relative, reason: 'unreadable: ' + error.message });
      continue;
    }
    if (text.includes('\0')) {
      report.gaps.push({
        scope: relative,
        reason: 'binary content; not inspected as text',
      });
      continue;
    }
    totalBytes += stat.size;
    report.inspectedFiles += 1;
    const scope = TEST_OR_EXAMPLE.test(relative)
      ? 'test-or-example' : 'production';
    const lines = text.split(/\r?\n/);
    lines.forEach((line, index) => {
      if (line.length > MAX_LINE_CHARS) truncatedLines += 1;
      const probe = line.length > MAX_LINE_CHARS
        ? line.slice(0, MAX_LINE_CHARS) : line;
      for (const matcher of matchers) {
        if (matchBudget-- <= 0) break;
        if (!matcher.compiled.test(probe)) continue;
        const key = matcher.category + ':' + relative + ':' + (index + 1);
        let candidate = byKey.get(key);
        if (!candidate) {
          candidate = {
            key, category: matcher.category, file: relative,
            line: index + 1, scope, patternIds: [], sources: [],
          };
          byKey.set(key, candidate);
        }
        if (!candidate.patternIds.includes(matcher.patternId)) {
          candidate.patternIds.push(matcher.patternId);
        }
        if (!candidate.sources.includes(matcher.source)) {
          candidate.sources.push(matcher.source);
        }
      }
    });
  }
  if (matchBudget <= 0) {
    report.gaps.push({
      scope: '.',
      reason: 'pattern-match budget reached; remaining lines not probed',
    });
  }
  if (truncatedLines > 0) {
    report.gaps.push({
      scope: '.',
      reason: truncatedLines + ' line(s) exceeded ' + MAX_LINE_CHARS +
        ' characters and were only probed up to that point; a default ' +
        'past the cut was not inspected',
    });
  }
  if (capped) {
    report.gaps.push({
      scope: '.',
      reason: 'scan cap reached (' + MAX_FILES + ' files / ' +
        MAX_TOTAL_BYTES + ' bytes); remaining files not inspected',
    });
  }
  if (report.inspectedFiles === 0) {
    report.gaps.push({
      scope: '.',
      reason: 'zero files inspected; an empty sweep is incomplete, not clean',
    });
  }

  report.candidates = [...byKey.values()].sort((a, b) =>
    a.file < b.file ? -1 : a.file > b.file ? 1
      : (a.line - b.line) ||
        (a.category < b.category ? -1 : a.category > b.category ? 1 : 0));
  report.summary.candidates = report.candidates.length;
  for (const candidate of report.candidates) {
    report.summary.byCategory[candidate.category] =
      (report.summary.byCategory[candidate.category] || 0) + 1;
  }
  report.exitCode = report.gaps.length > 0
    ? 10
    : (report.candidates.length > 0 ? 1 : 0);
  return report;
}

function writeReport(report, outPath, summaryLine) {
  const json = JSON.stringify(report, null, 2) + '\n';
  if (outPath) {
    try {
      writeGuarded(outPath, json, { force: true });
    } catch (error) {
      console.error('cannot write --out: ' + error.message);
      return 64;
    }
    console.error(summaryLine + ' -> ' + outPath);
  } else {
    process.stdout.write(json);
  }
  return report.exitCode;
}

function selfTest() {
  const failures = [];
  const check = (name, condition) => {
    if (!condition) failures.push(name);
  };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-corpus-'));
  try {
    // Shipped corpus must triple-agree.
    const shipped = validateCorpus(DEFAULT_SKILL_DIR);
    check('shipped corpus validates: ' + shipped.errors.join('; '), shipped.ok);
    check('shipped corpus has categories', shipped.categories.length >= 8);

    // Planted target: one env-secret fallback, one clean control file.
    const target = path.join(tmp, 'target');
    fs.mkdirSync(target, { recursive: true });
    fs.writeFileSync(path.join(target, 'config.js'),
      "const jwtSecret = process.env.JWT_SECRET || 'planted-dev-key';\n" +
      'module.exports = { jwtSecret };\n');
    fs.writeFileSync(path.join(target, 'clean.js'),
      "const jwtSecret = requiredEnv('JWT_SECRET');\n" +
      'module.exports = { jwtSecret };\n');
    const derivedPath = path.join(tmp, 'derived.json');
    fs.writeFileSync(derivedPath, JSON.stringify({
      patterns: [{
        category: 'env-fallback-secrets',
        regex: 'requiredEnv\\s*\\(\\s*[\'"]UNUSED[\'"]',
        note: 'stack-specific probe that should not hit the clean control',
      }],
    }));

    const planted = scanDefaults(target, { derivedPath });
    check('planted candidate collected', planted.candidates.length === 1);
    check('planted candidate key is category:file:line',
      planted.candidates.length === 1 &&
      planted.candidates[0].key === 'env-fallback-secrets:config.js:1');
    check('planted scan exits 1', planted.exitCode === 1);
    check('raw secret literal never emitted',
      !JSON.stringify(planted).includes('planted-dev-key'));

    const noDerived = scanDefaults(target, {});
    check('missing derived patterns is a named gap exiting 10',
      noDerived.exitCode === 10 &&
      noDerived.gaps.some((g) => g.scope === 'derived-stack-patterns'));

    const emptyDir = path.join(tmp, 'empty');
    fs.mkdirSync(emptyDir);
    const empty = scanDefaults(emptyDir, { derivedPath });
    check('zero inspected files exits 10', empty.exitCode === 10 &&
      empty.inspectedFiles === 0);

    const aborted = scanDefaults(target, {
      skillDir: path.join(tmp, 'no-such-corpus'), derivedPath,
    });
    check('unreadable corpus aborts with no candidates',
      aborted.exitCode === 10 && aborted.aborted === true &&
      aborted.candidates.length === 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  if (failures.length > 0) {
    console.error('corpus-check self-test FAILED:\n- ' + failures.join('\n- '));
    return 1;
  }
  console.log('corpus-check self-test: ok');
  return 0;
}

const USAGE = [
  'usage:',
  '  node scripts/corpus-check.js validate [--skill-dir <dir>] [--out <file.json>]',
  '  node scripts/corpus-check.js scan --root <repo> [--skill-dir <dir>]',
  '       [--derived <derived-patterns.json>] [--out <file.json>]',
  '  node scripts/corpus-check.js --self-test',
  'exit: 0 clean/agrees · 1 drift or candidates · 10 incomplete · 64 invalid',
].join('\n');

function parseArgs(argv) {
  const args = { command: null };
  const valueFlags = {
    '--root': 'root', '--skill-dir': 'skillDir',
    '--derived': 'derivedPath', '--out': 'outPath',
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (valueFlags[arg]) {
      args[valueFlags[arg]] = argv[i + 1];
      i += 1;
    } else if (!arg.startsWith('-') && args.command === null) {
      args.command = arg;
    } else {
      throw new InvalidInput('unknown argument (redacted)');
    }
  }
  return args;
}

function main(argv) {
  if (hasUnknownFlag(argv.slice(2),
      ['--root', '--skill-dir', '--derived', '--out'])) {
    console.error(USAGE);
    return 64;
  }
  const gated = cliGate(argv.slice(2), {
    valueFlags: ['--root', '--skill-dir', '--derived', '--out'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  let args;
  try {
    args = parseArgs(gated.args);
  } catch (error) {
    console.error(error.message + '\n' + USAGE);
    return 64;
  }
  const skillDir = args.skillDir
    ? path.resolve(args.skillDir) : DEFAULT_SKILL_DIR;
  // A final-component symlinked --skill-dir is invalid input
  // (64), not an unreadable corpus (10): following it would
  // validate/scan with a corpus the caller did not name.
  // Intermediate components stay allowed.
  if (args.skillDir) {
    let skillStat = null;
    try { skillStat = fs.lstatSync(skillDir); } catch (_) { /* below */ }
    if (skillStat && skillStat.isSymbolicLink()) {
      console.error('--skill-dir is a symlink; refusing to ' +
        'follow it (pass the real directory): ' + skillDir);
      return 64;
    }
  }

  if (args.command === 'validate' && (args.root || args.derivedPath)) {
    console.error('validate takes no --root/--derived\n' + USAGE);
    return 64;
  }
  if (args.command === 'validate') {
    const corpus = validateCorpus(skillDir);
    const report = {
      tool: 'loupe-corpus-check',
      mode: 'validate',
      ok: corpus.ok,
      unreadable: corpus.unreadable,
      categories: corpus.categories.map((c) => ({
        id: c.id, cwe: c.cwe, patterns: c.patterns.map((p) => p.id),
      })),
      errors: corpus.errors,
      exitCode: corpus.exitCode,
    };
    return writeReport(report, args.outPath,
      'corpus-check validate: ' + report.categories.length +
      ' categories, ' + report.errors.length + ' errors');
  }

  if (args.command === 'scan') {
    const root = path.resolve(args.root || '.');
    try {
      if (fs.lstatSync(root).isSymbolicLink()) {
        throw new Error('--root is a symlink; refusing to ' +
          'follow it (pass the real directory): ' + root);
      }
      if (!fs.statSync(root).isDirectory()) {
        throw new Error('--root is not a directory: ' + root);
      }
    } catch (error) {
      console.error(error.message);
      return 64;
    }
    let report;
    try {
      report = scanDefaults(root, {
        skillDir,
        derivedPath: args.derivedPath
          ? path.resolve(args.derivedPath) : undefined,
        outPath: args.outPath ? path.resolve(args.outPath) : undefined,
      });
    } catch (error) {
      if (error instanceof InvalidInput) {
        console.error(error.message);
        return 64;
      }
      throw error;
    }
    return writeReport(report, args.outPath,
      'corpus-check scan: ' + report.summary.candidates +
      ' unclassified candidates, ' + report.gaps.length + ' gaps, ' +
      report.inspectedFiles + ' files inspected');
  }

  console.error('unknown command (redacted)\n' + USAGE);
  return 64;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = {
  validateCorpus, scanDefaults, parseDerived, derivedStackShaped,
  fencedBlockAfter,
  hasNestedQuantifier, collectFiles, readText, DEFAULT_SKILL_DIR,
  main,
};
