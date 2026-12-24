#!/usr/bin/env node
// Sync AGENTS.md and thin IDE rule copies from content/ruleset.md

const fs = require('fs');
const path = require('path');
const { cliGate, writeGuarded } = require('./lib');

const ROOT = path.join(__dirname, '..');
const SOURCE = path.join(ROOT, 'content', 'ruleset.md');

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

function sync(checkOnly) {
  const body = fs.readFileSync(SOURCE, 'utf8');
  let drifted = false;
  for (const target of TARGETS) {
    const abs = path.join(ROOT, target.file);
    const next = target.wrap(body);
    if (checkOnly) {
      let current = null;
      try {
        current = fs.lstatSync(abs).isSymbolicLink()
          ? null : fs.readFileSync(abs, 'utf8');
      } catch (_) { current = null; }
      if (current !== next) {
        console.error('drift: ' + target.file);
        drifted = true;
      }
    } else {
      // Guarded: a committed symlink (AGENTS.md -> /elsewhere, or a
      // symlinked rules directory) must not redirect the sync write
      // outside the repo.
      writeGuarded(abs, next, { force: true, root: ROOT });
      console.log('wrote ' + target.file);
    }
  }
  if (checkOnly && drifted) process.exit(1);
}

const gated = cliGate(process.argv.slice(2), {
  boolFlags: ['--check'],
}, 'usage: sync-adapters.js [--check]');
if (gated.exitCode !== undefined) process.exit(gated.exitCode);
if (gated.args.some((arg) => arg !== '--check')) {
  console.error('usage: sync-adapters.js [--check]');
  process.exit(64);
}
const checkOnly = gated.args.includes('--check');
sync(checkOnly);
if (checkOnly) console.log('sync-adapters: ok');
