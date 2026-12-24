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

// Comment/string-aware specifier scan, so scanning sees code only: an apostrophe in a comment ("don't") must not flip
// quote parity and hide a later require, and a require spelled
// inside a string fixture is not a dependency. Specifiers are
// captured before masking from the same scan.
function scanSpecifiers(text) {
  const specs = [];
  let i = 0;
  const readString = (quote) => {
    // text[i] is the opening quote; returns {value, end} or null
    // for a template with interpolation (not a literal specifier).
    let value = '';
    let j = i + 1;
    while (j < text.length) {
      const char = text[j];
      if (char === '\\') { value += text[j + 1] || ''; j += 2; continue; }
      if (char === quote) return { value, end: j + 1 };
      if (quote === '`' && char === '$' && text[j + 1] === '{') {
        return null;
      }
      if (char === '\n' && quote !== '`') return null;
      value += char;
      j += 1;
    }
    return null;
  };
  while (i < text.length) {
    const two = text.slice(i, i + 2);
    if (two === '//') {
      const end = text.indexOf('\n', i);
      i = end === -1 ? text.length : end;
      continue;
    }
    if (two === '/*') {
      const end = text.indexOf('*/', i + 2);
      i = end === -1 ? text.length : end + 2;
      continue;
    }
    const char = text[i];
    if (char === "'" || char === '"' || char === '`') {
      const read = readString(char);
      i = read ? read.end : i + 1;
      if (!read && char === '`') {
        // Interpolated template: skip to its close, expressions
        // inside are not specifier positions we judge here.
        let depth = 0;
        while (i < text.length) {
          if (text[i] === '\\') { i += 2; continue; }
          if (text[i] === '$' && text[i + 1] === '{') { depth += 1; i += 2; continue; }
          if (text[i] === '}' && depth > 0) { depth -= 1; i += 1; continue; }
          if (text[i] === '`' && depth === 0) { i += 1; break; }
          i += 1;
        }
      }
      continue;
    }
    const call = /^(?:require(?:\.resolve)?|import)\s*\(\s*/.exec(text.slice(i));
    if (call && !/[\w$.]/.test(text[i - 1] || '')) {
      const quoteAt = i + call[0].length;
      const quote = text[quoteAt];
      if (quote === "'" || quote === '"' || quote === '`') {
        const saved = i;
        i = quoteAt;
        const read = readString(quote);
        if (read) specs.push(read.value);
        i = read ? read.end : saved + call[0].length;
        continue;
      }
      // Non-literal specifier: not judgeable here, never counted
      // as a clean literal.
      i += call[0].length;
      continue;
    }
    // Side-effect import: import 'spec'
    const sideEffect = /^import\s+/.exec(text.slice(i));
    if (sideEffect && !/[\w$.]/.test(text[i - 1] || '')) {
      const quoteAt = i + sideEffect[0].length;
      const quote = text[quoteAt];
      if (quote === "'" || quote === '"' || quote === '`') {
        i = quoteAt;
        const read = readString(quote);
        if (read) specs.push(read.value);
        i = read ? read.end : quoteAt + 1;
        continue;
      }
    }
    // Static import/export-from: import x from 'spec'
    const from = /^from\s+/.exec(text.slice(i));
    if (from && !/[\w$]/.test(text[i - 1] || '')) {
      const quoteAt = i + from[0].length;
      const quote = text[quoteAt];
      if (quote === "'" || quote === '"' || quote === '`') {
        i = quoteAt;
        const read = readString(quote);
        if (read) specs.push(read.value);
        i = read ? read.end : quoteAt + 1;
        continue;
      }
    }
    i += 1;
  }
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
      problems.push('scripts/' + name + ' requires non-builtin "' +
        spec + '"');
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

module.exports = { checkDeps, scanSpecifiers, selfTest, main };
