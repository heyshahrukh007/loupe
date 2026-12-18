#!/usr/bin/env node
// Loupe uninstall: remove Loupe and (unless retained) Ponytail Cursor hooks.
// Restore the pre-Loupe Ponytail default only if the user has not changed it.

const { uninstall: uninstallLoupeHooks, uninstallPonytail } = require('./cursor-hooks');
const { restoreLoupeManagedDefaultMode } = require('./ponytail-config');

function completePonytailUninstall(scope, keepPonytail, dependencies = {}) {
  const removeHooks = dependencies.uninstallPonytail || uninstallPonytail;
  const restoreMode = dependencies.restoreLoupeManagedDefaultMode || restoreLoupeManagedDefaultMode;
  if (!keepPonytail) removeHooks(scope);
  return restoreMode(scope, keepPonytail ? { keepPonytail: true } : {});
}

function main() {
  const args = process.argv.slice(2);
  const project = args.includes('--project');
  const keepPonytail = args.includes('--keep-ponytail');
  const scope = project ? 'project:' + process.cwd() : 'user';
  const errors = [];

  try {
    const file = uninstallLoupeHooks(scope);
    console.log(file ? 'Removed Loupe hooks from ' + file : 'No Loupe hooks to remove.');
  } catch (error) {
    errors.push('Loupe hooks: ' + error.message);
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
    }
  }

  console.log('Skills are not auto-removed. To drop Loupe skills: npx skills remove loupe loupe-review loupe-audit loupe-help loupe-pr loupe-system-design loupe-design loupe-architecture loupe-flow');

  if (errors.length) {
    for (const error of errors) console.error(error);
    process.exitCode = 1;
  }
}

if (require.main === module) main();

module.exports = { main, completePonytailUninstall };
