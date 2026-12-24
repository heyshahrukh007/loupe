#!/usr/bin/env node
// Sync AGENTS.md and thin IDE rule copies from content/ruleset.md

const fs = require('fs');
const path = require('path');
const { cliGate, writeGuarded, assertNoSymlinkDirs } =
  require('./lib');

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
  }
  const body = fs.readFileSync(
    path.join(root, 'content', 'ruleset.md'), 'utf8');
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
  }
  for (const plan of plans) {
    // Guarded: a committed symlink (AGENTS.md -> /elsewhere, or a
    // symlinked rules directory) must not redirect the sync write
    // outside the repo.
    writeGuarded(plan.abs, plan.next, { force: true, root });
    console.log('wrote ' + plan.file);
  }
  return false;
}

function main(argv, root = ROOT) {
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
