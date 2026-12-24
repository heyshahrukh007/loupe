#!/usr/bin/env node
'use strict';

// Fitness check (FF-1): Loupe has zero runtime dependencies and its
// scripts require Node builtins or relative modules only. This is a
// real repo check, not a self-test: it inspects package.json and
// every scripts/*.js require() specifier.
//
//   node scripts/check-deps.js [--root <dir>] | --self-test
// Exit: 0 holds, 1 violated, 64 invalid usage/input.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { builtinModules } = require('node:module');
const { cliGate } = require('./lib');

const BUILTINS = new Set(builtinModules.flatMap((name) =>
  [name, name.replace(/^node:/, '')]));

// Comment/string/regex/template-aware specifier scan, so scanning
// sees code only: an apostrophe in a comment ("don't") or a quote
// inside a regex literal (/'/) must not flip quote parity and hide
// a later require, and a require spelled inside a string fixture
// is not a dependency. Comments are whitespace everywhere a
// specifier can hide behind one (require /*c*/ ('x'),
// require//c\n('x'), import x from/*c*/'x'), template
// interpolations are code (`${require('x')}`), and
// module.require('x') is a require. Control-flow parentheses
// (if/while/for/with/switch/catch) end in operator context, so a
// regex literal after them is not read as division. Identifiers
// may be \uXXXX-escaped (requ\u0069re), member access may be
// computed or optional (module['require'], require?.('x'),
// process.mainModule.require), and an interpolated, concatenated
// or otherwise non-literal specifier is captured as the
// NON_LITERAL marker, which checkDeps flags: a specifier this
// scan cannot read literally is not proven builtin/relative.
// Specifiers are captured from the same scan.
const REGEX_ALLOWED_AFTER = new Set([
  'return', 'typeof', 'case', 'in', 'of', 'new', 'delete', 'void',
  'instanceof', 'yield', 'await', 'do', 'else', 'throw',
]);
const NON_LITERAL_SPECIFIER = '<non-literal specifier>';
const CONTROL_PAREN_KEYWORDS = new Set([
  'if', 'while', 'for', 'with', 'switch', 'catch',
]);
function scanSpecifiers(text) {
  const specs = [];
  const skipWsComments = (start) => {
    let i = start;
    for (;;) {
      while (i < text.length && /\s/.test(text[i])) i += 1;
      if (text.startsWith('//', i)) {
        const end = text.indexOf('\n', i);
        i = end === -1 ? text.length : end;
        continue;
      }
      if (text.startsWith('/*', i)) {
        const end = text.indexOf('*/', i + 2);
        i = end === -1 ? text.length : end + 2;
        continue;
      }
      return i;
    }
  };
  // Read an identifier at start, decoding \uXXXX / \u{...}
  // escapes (requ\u0069re is require). Returns { name, end }.
  const readWord = (start) => {
    let name = '';
    let j = start;
    while (j < text.length) {
      const char = text[j];
      if (/[A-Za-z_$]/.test(char) || (name && /[0-9]/.test(char))) {
        name += char;
        j += 1;
        continue;
      }
      if (char === '\\' && text[j + 1] === 'u') {
        const braced = /^\\u\{([0-9a-fA-F]+)\}/.exec(text.slice(j));
        const plain = /^\\u([0-9a-fA-F]{4})/.exec(text.slice(j));
        const match = braced || plain;
        if (match) {
          const decoded = String.fromCodePoint(
            parseInt(match[1], 16));
          if (!/[A-Za-z_$]/.test(decoded) &&
              !(name && /[0-9]/.test(decoded))) break;
          name += decoded;
          j += match[0].length;
          continue;
        }
      }
      break;
    }
    return name ? { name, end: j } : null;
  };
  // text[start] is the opening quote. Returns { value, end } for a
  // literal string/template, or { interpolated: true, end } where
  // end is just past the first ${ of a template.
  const readString = (start) => {
    const quote = text[start];
    let value = '';
    let j = start + 1;
    while (j < text.length) {
      const char = text[j];
      if (char === '\\') { value += text[j + 1] || ''; j += 2; continue; }
      if (char === quote) return { value, end: j + 1 };
      if (quote === '`' && char === '$' && text[j + 1] === '{') {
        return { interpolated: true, end: j + 2 };
      }
      if (char === '\n' && quote !== '`') return { end: j };
      value += char;
      j += 1;
    }
    return { end: j };
  };
  // Scan code from start; with stopAtBrace, stop after the matching
  // } of a template interpolation. Returns the index past the
  // scanned code. prev tracks whether a '/' opens a regex literal
  // ('operator') or divides ('value').
  const scanCode = (start, stopAtBrace) => {
    let i = start;
    let prev = 'operator';
    let braceDepth = 0;
    const parenStack = [];
    let pendingControlParen = false;
    const captureAt = (quoteAt) => {
      // Capture a literal specifier at quoteAt; returns the index
      // to continue from, scanning interpolations as code. An
      // interpolated template or a concatenated literal
      // ('ev' + 'il') is not a literal specifier: flag it.
      const read = readString(quoteAt);
      if (read.value !== undefined) {
        if (text[skipWsComments(read.end)] === '+') {
          specs.push(NON_LITERAL_SPECIFIER);
          return read.end; // keep scanning the concatenation
        }
        specs.push(read.value);
        return read.end;
      }
      if (read.interpolated) {
        specs.push(NON_LITERAL_SPECIFIER);
        return scanTemplate(quoteAt);
      }
      return read.end;
    };
    const scanTemplate = (quoteAt) => {
      let j = quoteAt + 1;
      while (j < text.length) {
        if (text[j] === '\\') { j += 2; continue; }
        if (text[j] === '`') return j + 1;
        if (text[j] === '$' && text[j + 1] === '{') {
          j = scanCode(j + 2, true);
          continue;
        }
        j += 1;
      }
      return j;
    };
    // One member access at j: .name, ?.name, ['name'], ["name"]
    // or [`name`]. Returns { name, end } or null.
    const readMember = (start) => {
      let j = skipWsComments(start);
      if (text[j] === '?' && text[j + 1] === '.') j += 2;
      else if (text[j] === '.') j += 1;
      else if (text[j] === '[') {
        const quoteAt = skipWsComments(j + 1);
        if (text[quoteAt] === "'" || text[quoteAt] === '"' ||
            text[quoteAt] === '`') {
          const read = readString(quoteAt);
          if (read.value !== undefined) {
            const close = skipWsComments(read.end);
            if (text[close] === ']') {
              return { name: read.value, end: close + 1 };
            }
          }
        }
        return null;
      } else return null;
      const member = readWord(skipWsComments(j));
      return member ? { name: member.name, end: member.end } : null;
    };
    // After require/import/module.require: optional .resolve
    // (any member spelling), optional ?. , then a parenthesised
    // literal specifier. Returns continue index or null when the
    // shape is not a specifier call. A non-literal argument is
    // flagged, not skipped.
    const scanCall = (afterWord, allowResolve) => {
      let j = skipWsComments(afterWord);
      if (allowResolve) {
        const member = readMember(j);
        if (member && member.name === 'resolve') {
          j = skipWsComments(member.end);
        }
      }
      if (text[j] === '?' && text[j + 1] === '.') {
        j = skipWsComments(j + 2);
      }
      if (text[j] !== '(') return null;
      j = skipWsComments(j + 1);
      if (text[j] === "'" || text[j] === '"' || text[j] === '`') {
        return captureAt(j);
      }
      if (text[j] !== ')') specs.push(NON_LITERAL_SPECIFIER);
      return j; // keep scanning the argument code
    };
    while (i < text.length) {
      const char = text[i];
      if (/\s/.test(char)) { i += 1; continue; }
      if (text.startsWith('//', i) || text.startsWith('/*', i)) {
        i = skipWsComments(i);
        continue;
      }
      if (char !== '(' && !/[A-Za-z_$\\]/.test(char)) {
        pendingControlParen = false;
      }
      if (char === '{') { braceDepth += 1; prev = 'operator'; i += 1; continue; }
      if (char === '}') {
        if (stopAtBrace && braceDepth === 0) return i + 1;
        braceDepth = Math.max(0, braceDepth - 1);
        prev = 'operator';
        i += 1;
        continue;
      }
      if (char === '(') {
        parenStack.push(pendingControlParen);
        pendingControlParen = false;
        prev = 'operator';
        i += 1;
        continue;
      }
      if (char === ')') {
        // A control-flow paren (if (a) /'/...) ends in operator
        // context: a following / opens a regex, not division.
        prev = parenStack.pop() ? 'operator' : 'value';
        i += 1;
        continue;
      }
      if (char === "'" || char === '"') {
        i = readString(i).end;
        prev = 'value';
        continue;
      }
      if (char === '`') {
        i = scanTemplate(i);
        prev = 'value';
        continue;
      }
      if (char === '/') {
        if (prev === 'operator') {
          // Regex literal: consume to the closing /, honouring
          // escapes and character classes, then flags.
          let j = i + 1;
          let inClass = false;
          while (j < text.length && text[j] !== '\n') {
            if (text[j] === '\\') { j += 2; continue; }
            if (text[j] === '[') inClass = true;
            else if (text[j] === ']') inClass = false;
            else if (text[j] === '/' && !inClass) { j += 1; break; }
            j += 1;
          }
          while (j < text.length && /[a-z]/i.test(text[j])) j += 1;
          i = j;
          prev = 'value';
        } else {
          i += text[i + 1] === '=' ? 2 : 1; // division
          prev = 'operator';
        }
        continue;
      }
      const word = readWord(i);
      if (word) {
        const name = word.name;
        const after = word.end;
        const memberAccess = prev === 'dot';
        pendingControlParen = !memberAccess &&
          CONTROL_PAREN_KEYWORDS.has(name);
        if (!memberAccess &&
            (name === 'module' || name === 'process')) {
          // module.require, module['require'],
          // process.mainModule.require (any member spelling).
          const chain = [];
          let cursor = after;
          for (;;) {
            const member = readMember(cursor);
            if (!member) break;
            chain.push(member.name);
            cursor = member.end;
            if (chain.length > 4) break;
          }
          const isRequireChain =
            (name === 'module' && chain[0] === 'require') ||
            (name === 'process' && chain[0] === 'mainModule' &&
              chain[1] === 'require');
          if (isRequireChain) {
            const end = scanCall(cursor, true);
            if (end !== null) { i = end; prev = 'value'; continue; }
          }
        }
        if (!memberAccess && (name === 'require' || name === 'import')) {
          const end = scanCall(after, name === 'require');
          if (end !== null) { i = end; prev = 'value'; continue; }
          if (name === 'import') {
            // Side-effect import: import /*c*/ 'spec'
            const quoteAt = skipWsComments(after);
            if (text[quoteAt] === "'" || text[quoteAt] === '"' ||
                text[quoteAt] === '`') {
              i = captureAt(quoteAt);
              prev = 'value';
              continue;
            }
          }
        }
        if (!memberAccess && name === 'from') {
          // Static import/export-from: from /*c*/ 'spec'. A bare
          // identifier named from followed by a string is the
          // import shape; anything else falls through as a value.
          const quoteAt = skipWsComments(after);
          if (text[quoteAt] === "'" || text[quoteAt] === '"' ||
              text[quoteAt] === '`') {
            i = captureAt(quoteAt);
            prev = 'value';
            continue;
          }
        }
        prev = REGEX_ALLOWED_AFTER.has(name) ? 'operator' : 'value';
        i = after;
        continue;
      }
      if (/[0-9]/.test(char)) {
        const number = /^[\w.]+/.exec(text.slice(i));
        i += number ? number[0].length : 1;
        prev = 'value';
        continue;
      }
      if ((char === '+' && text[i + 1] === '+') ||
          (char === '-' && text[i + 1] === '-')) {
        // Postfix ++/-- keeps value-ness; prefix is an operator.
        if (prev !== 'value') prev = 'operator';
        i += 2;
        continue;
      }
      prev = char === ']' ? 'value'
        : char === '.' ? 'dot' : 'operator';
      i += 1;
    }
    return i;
  };
  scanCode(0, false);
  return specs;
}

function checkDeps(root) {
  const problems = [];
  const pkgFile = path.join(root, 'package.json');
  let pkg;
  try {
    pkg = JSON.parse(fs.readFileSync(pkgFile, 'utf8'));
  } catch (_) {
    return { ok: false, problems: ['package.json missing or invalid'] };
  }
  for (const field of ['dependencies', 'devDependencies',
    'peerDependencies', 'optionalDependencies']) {
    if (pkg[field] && Object.keys(pkg[field]).length) {
      problems.push('package.json declares ' + field + ': ' +
        Object.keys(pkg[field]).join(', '));
    }
  }
  const scriptsDir = path.join(root, 'scripts');
  let names = [];
  try {
    names = fs.readdirSync(scriptsDir).filter((n) => n.endsWith('.js'));
  } catch (_) {
    problems.push('scripts/ directory missing');
  }
  for (const name of names.sort()) {
    const text = fs.readFileSync(path.join(scriptsDir, name), 'utf8');
    for (const spec of scanSpecifiers(text)) {
      if (spec.startsWith('.') || spec.startsWith('node:') ||
          BUILTINS.has(spec)) continue;
      problems.push(spec === NON_LITERAL_SPECIFIER
        ? 'scripts/' + name + ' has a non-literal require/import ' +
          'specifier (interpolated, concatenated or computed); ' +
          'only literal builtin/relative specifiers are allowed'
        : 'scripts/' + name + ' requires non-builtin "' + spec + '"');
    }
  }
  return { ok: problems.length === 0, problems };
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-deps-'));
  try {
    fs.mkdirSync(path.join(root, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(root, 'package.json'),
      JSON.stringify({ name: 'fixture' }));
    fs.writeFileSync(path.join(root, 'scripts', 'ok.js'),
      "const fs = require('node:fs');\n");
    const clean = checkDeps(root).ok;
    fs.writeFileSync(path.join(root, 'scripts', 'bad.js'),
      "const x = require('left-pad');\n");
    const flagged = !checkDeps(root).ok;
    const ok = clean && flagged;
    console.log('check-deps self-test: ' + (ok ? 'ok (2 checks)' :
      'FAILED'));
    return ok ? 0 : 1;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const USAGE = 'usage: check-deps.js [--root <dir>] | --self-test';

function main(argv) {
  const gated = cliGate(argv, { valueFlags: ['--root'] }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  let root = '.';
  for (let i = 0; i < gated.args.length; i += 1) {
    if (gated.args[i] === '--root') { root = gated.args[i + 1]; i += 1; }
    else { console.error(USAGE); return 64; }
  }
  const resolvedRoot = path.resolve(root);
  let rootStat = null;
  try { rootStat = fs.statSync(resolvedRoot); } catch (_) { /* below */ }
  if (!rootStat || !rootStat.isDirectory() ||
      !fs.existsSync(path.join(resolvedRoot, 'package.json'))) {
    console.error('check-deps: --root is not a package directory: ' +
      resolvedRoot);
    return 64;
  }
  const result = checkDeps(resolvedRoot);
  if (!result.ok) {
    for (const problem of result.problems) {
      console.error('check-deps: ' + problem);
    }
    return 1;
  }
  console.log('check-deps: zero dependencies; scripts require ' +
    'builtins/relative only');
  return 0;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { checkDeps, scanSpecifiers, selfTest, main,
  NON_LITERAL_SPECIFIER };
