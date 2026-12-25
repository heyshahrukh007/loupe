#!/usr/bin/env node
// Loupe uninstall: remove Loupe and (unless retained) Ponytail Cursor hooks.
// Restore the pre-Loupe Ponytail default only if the user has not changed it.

const { uninstall: uninstallLoupeHooks, uninstallPonytail } = require('./cursor-hooks');
const { restoreLoupeManagedDefaultMode } = require('./ponytail-config');
const { cliGate } = require('./lib');

function completePonytailUninstall(scope, keepPonytail, dependencies = {}) {
  const removeHooks = dependencies.uninstallPonytail || uninstallPonytail;
  const restoreMode = dependencies.restoreLoupeManagedDefaultMode || restoreLoupeManagedDefaultMode;
  if (!keepPonytail) removeHooks(scope);
  return restoreMode(scope, keepPonytail ? { keepPonytail: true } : {});
}

const USAGE = 'usage: uninstall.js [--project] [--keep-ponytail]';

function main() {
  const gated = cliGate(process.argv.slice(2), {
    boolFlags: ['--project', '--keep-ponytail'],
  }, USAGE);
  if (gated.exitCode !== undefined) {
    process.exitCode = gated.exitCode;
    return;
  }
  const args = gated.args;
  if (args.some((arg) =>
    !['--project', '--keep-ponytail'].includes(arg))) {
    console.error(USAGE);
    process.exitCode = 64;
    return;
  }
  const project = args.includes('--project');
  const keepPonytail = args.includes('--keep-ponytail');
  const scope = project ? 'project:' + process.cwd() : 'user';
  const errors = [];
  const errorCodes = [];

  try {
    const file = uninstallLoupeHooks(scope);
    console.log(file ? 'Removed Loupe hooks from ' + file : 'No Loupe hooks to remove.');
  } catch (error) {
    errors.push('Loupe hooks: ' + error.message);
    errorCodes.push(error.exitCode);
  }

  if (keepPonytail) {
    try {
      if (errors.length) throw new Error('Skipping Ponytail ownership changes because Loupe hook removal failed.');
      const result = completePonytailUninstall(scope, true);
      if (result.reason === 'ownership-released') {
        console.log('Kept Ponytail hooks and current default mode; Loupe released configuration ownership.');
      } else if (result.reason === 'other-installation-scopes-remain') {
        console.log('Kept Ponytail hooks and current default mode for this scope; other Loupe installation scopes remain managed.');
      } else {
        console.log('Kept Ponytail hooks and current default mode (--keep-ponytail).');
      }
    } catch (error) {
      errors.push('Ponytail configuration: ' + error.message);
      errorCodes.push(error.exitCode);
    }
  } else {
    try {
      if (errors.length) throw new Error('Skipping Ponytail hook removal because Loupe hook removal failed.');
      const result = completePonytailUninstall(scope, false);
      if (result.restored) {
        console.log('Restored the Ponytail default mode that was active before Loupe installation.');
      } else if (result.reason === 'user-value-preserved') {
        console.log('Kept the current Ponytail default mode because it was changed after Loupe installation.');
      } else if (result.reason === 'other-installation-scopes-remain') {
        console.log('Kept the managed Ponytail default because another Loupe installation scope remains.');
      } else if (result.reason === 'kept-by-user-request') {
        console.log('Kept the Ponytail default mode because a previous scope explicitly chose --keep-ponytail.');
      } else {
        console.log('No Loupe-managed Ponytail default mode to restore for this scope.');
      }
    } catch (error) {
      errors.push('Ponytail configuration: ' + error.message);
      errorCodes.push(error.exitCode);
    }
  }

  console.log('Skills are not auto-removed. To drop all 24 Loupe skills: npx skills remove db-a-plus loupe loupe-architecture loupe-audit loupe-design loupe-flow loupe-help loupe-pr loupe-review loupe-system-design review-advanced review-api-surface review-assurance review-audit-process review-authz review-business-logic review-dos review-frontend review-injection review-insecure-defaults review-integrations review-privacy-ops review-supply-config review-transport');

  if (errors.length) {
    for (const error of errors) console.error(error);
    process.exitCode = errorCodes.includes(64) ? 64 : 1;
  }
}

if (require.main === module) main();

module.exports = { main, completePonytailUninstall };
