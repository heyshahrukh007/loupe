#!/usr/bin/env node
// Loupe umbrella install: Ponytail hooks (defaultMode full) + Loupe skills.
// Does not install Loupe session hooks (strips them if present).
//
//   node scripts/install.js [--project] [--skip-skills]

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { setPonytailDefaultMode } = require('./ponytail-config');
const loupeHooks = require('./cursor-hooks');

const ROOT = path.join(__dirname, '..');
const PONYTAIL_HOOKS = path.join(ROOT, 'vendor', 'ponytail', 'scripts', 'cursor-hooks.js');

function fail(msg) {
  console.error(msg);
  process.exit(1);
}

function ensureVendor() {
  if (!fs.existsSync(PONYTAIL_HOOKS)) {
    fail(
      'vendor/ponytail is missing. From the Loupe repo root run:\n' +
        '  git submodule update --init --recursive\n' +
        'then re-run: node scripts/install.js',
    );
  }
}

function runNode(script, args) {
  const result = spawnSync(process.execPath, [script, ...args], {
    stdio: 'inherit',
    cwd: path.dirname(script) === path.join(ROOT, 'vendor', 'ponytail', 'scripts')
      ? path.join(ROOT, 'vendor', 'ponytail')
      : ROOT,
  });
  if (result.status !== 0) {
    fail('Command failed: node ' + script + ' ' + args.join(' '));
  }
}

function installSkills() {
  const abs = ROOT.replace(/\\/g, '/');
  console.log('Installing Loupe skills (Cursor, global)…');
  const npx = process.platform === 'win32' ? 'npx.cmd' : 'npx';
  const result = spawnSync(
    npx,
    ['--yes', 'skills', 'add', abs, '-a', 'cursor', '-g', '-y'],
    { stdio: 'inherit', cwd: ROOT, env: process.env },
  );
  if (result.status !== 0) {
    console.warn(
      'skills CLI failed. Install manually:\n' +
        '  npx skills add "' + abs + '" -a cursor -g -y',
    );
  }
}

function main() {
  const args = process.argv.slice(2);
  const project = args.includes('--project');
  const skipSkills = args.includes('--skip-skills');
  const scopeArgs = project ? ['--project'] : [];

  ensureVendor();

  console.log('Removing Loupe session hooks (if any) so Ponytail owns always-on…');
  try {
    const file = loupeHooks.uninstall(project ? 'project' : 'user');
    console.log(file ? 'Removed Loupe hooks from ' + file : 'No Loupe hooks to remove.');
  } catch (e) {
    console.warn('Loupe hook uninstall skipped: ' + e.message);
  }

  console.log('Installing Ponytail Cursor hooks…');
  runNode(PONYTAIL_HOOKS, ['install', ...scopeArgs]);

  console.log('Setting Ponytail defaultMode=full…');
  const cfg = setPonytailDefaultMode('full');
  console.log('Wrote ' + cfg);

  if (!skipSkills) installSkills();

  console.log('\nLoupe install complete.');
  console.log('- Ponytail always-on at default level full (/ponytail lite|full|ultra)');
  console.log('- Loupe review skills: /loupe-review /loupe-audit');
  console.log('- Loupe System Design: /loupe-design /loupe-architecture /loupe-flow');
  console.log('Open a new chat to activate Ponytail hooks.');
}

if (require.main === module) main();

module.exports = { ensureVendor, PONYTAIL_HOOKS };
