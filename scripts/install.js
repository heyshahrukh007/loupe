#!/usr/bin/env node
// Loupe umbrella install: Ponytail hooks (defaultMode full) + Loupe skills.
// Hook configuration is updated atomically under a local lock.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  setLoupeManagedDefaultMode,
} = require('./ponytail-config');
const { uninstall: uninstallLoupeHooks, installPonytail, uninstallPonytail } = require('./cursor-hooks');
const { cliGate } = require('./lib');

const ROOT = path.join(__dirname, '..');
const PONYTAIL_HOOKS = path.join(ROOT, 'vendor', 'ponytail', 'scripts', 'cursor-hooks.js');
const PONYTAIL_TEMPLATE = path.join(ROOT, 'vendor', 'ponytail', 'hooks', 'cursor-hooks.json');

function fail(message) {
  console.error(message);
  process.exit(1);
}

function ensureVendor() {
  if (!fs.existsSync(PONYTAIL_HOOKS) || !fs.existsSync(PONYTAIL_TEMPLATE)) {
    fail(
      'vendor/ponytail is missing. From the Loupe repo root run:\n' +
        '  git submodule update --init --recursive\n' +
        'then re-run: node scripts/install.js',
    );
  }
}

function installSkills(spawn = spawnSync) {
  const absoluteRoot = ROOT.replace(/\\/g, '/');
  console.log('Installing Loupe skills (Cursor, global)…');
  const npx = process.platform === 'win32' ? 'npx.cmd' : 'npx';
  // On Windows, .cmd must go through cmd.exe; spawn without shell returns EINVAL.
  const result = spawn(
    npx,
    ['--yes', 'skills', 'add', absoluteRoot, '-a', 'cursor', '-g', '-y'],
    { stdio: 'inherit', cwd: ROOT, env: process.env, shell: process.platform === 'win32' },
  );

  if (result && result.status === 0 && !result.error) return true;

  const reason = result && result.error
    ? result.error.message
    : 'skills CLI exited with status ' + (result ? result.status : 'unknown');
  console.warn(
    'Loupe skills were not installed (' + reason + '). Install manually:\n' +
      '  npx skills add "' + absoluteRoot + '" -a cursor -g -y',
  );
  return false;
}

function installPonytailAndConfigure(scope, dependencies = {}) {
  const addHooks = dependencies.installPonytail || installPonytail;
  const configureMode = dependencies.setLoupeManagedDefaultMode || setLoupeManagedDefaultMode;

  // Do not roll back an existing scope if configuration fails during a reinstall.
  // Leaving the hooks in place is non-destructive and a subsequent install is idempotent.
  addHooks(scope);
  try {
    return configureMode('full', scope);
  } catch (error) {
    error.message += '\nPonytail hooks were left in place to avoid removing a previously working installation. ' +
      'Correct the configuration issue and rerun node scripts/install.js.';
    throw error;
  }
}

const USAGE = 'usage: install.js [--project] [--skip-skills]';

function main() {
  const gated = cliGate(process.argv.slice(2), {
    boolFlags: ['--project', '--skip-skills'],
  }, USAGE);
  if (gated.exitCode !== undefined) {
    process.exitCode = gated.exitCode;
    return;
  }
  const args = gated.args;
  if (args.some((arg) =>
    !['--project', '--skip-skills'].includes(arg))) {
    console.error(USAGE);
    process.exitCode = 64;
    return;
  }
  const project = args.includes('--project');
  const skipSkills = args.includes('--skip-skills');
  const scope = project ? 'project:' + process.cwd() : 'user';

  ensureVendor();

  console.log('Removing Loupe session hooks (if any) so Ponytail owns always-on…');
  uninstallLoupeHooks(scope);

  console.log('Installing Ponytail Cursor hooks…');
  installPonytail(scope);

  console.log('Setting Loupe-managed Ponytail defaultMode=full…');
  try {
    const configPath = setLoupeManagedDefaultMode('full', scope);
    console.log('Wrote ' + configPath);
  } catch (error) {
    try { uninstallPonytail(scope); } catch (rollbackError) {
      error.message += '\nPonytail hook rollback also failed: ' + rollbackError.message;
    }
    try { restoreLoupeManagedDefaultMode(scope); } catch (restoreError) {
      error.message += '\nLoupe config-state cleanup also failed: ' + restoreError.message;
    }
    throw error;
  }

  if (skipSkills) {
    console.log('\nPonytail hooks and default mode configured. Loupe Skills CLI was intentionally skipped (--skip-skills).');
  } else if (!installSkills()) {
    console.error('\nLoupe partially installed: Ponytail hooks and default mode are configured, but Loupe skills are missing.');
    console.error('Fix the Skills CLI issue, then rerun node scripts/install.js. Do not treat this as a complete install.');
    process.exitCode = 1;
  } else {
    console.log('\nLoupe installation complete.');
    console.log('- Ponytail always-on at default level full (/ponytail lite|full|ultra)');
    console.log('- Loupe review skills: /loupe-review /loupe-audit');
    console.log('- Loupe System Design: /loupe-design /loupe-architecture /loupe-flow');
    console.log('Open a new chat to activate Ponytail hooks.');
  }
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    fail(error.message || String(error));
  }
}

module.exports = { ensureVendor, installSkills, installPonytailAndConfigure, PONYTAIL_HOOKS, PONYTAIL_TEMPLATE };
