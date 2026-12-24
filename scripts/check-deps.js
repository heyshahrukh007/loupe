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
    for (const match of text.matchAll(
      /require\(\s*['"]([^'"]+)['"]\s*\)/g)) {
      // Skip matches inside string literals (self-test fixtures
      // embed sample code as strings): odd quote count before the
      // match on its line means we are inside a string.
      const lineStart = text.lastIndexOf('\n', match.index) + 1;
      const before = text.slice(lineStart, match.index);
      const quotes = (before.match(/['"`]/g) || []).length;
      if (quotes % 2 === 1) continue;
      const spec = match[1];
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
  const result = checkDeps(path.resolve(root));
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

module.exports = { checkDeps, selfTest, main };
