#!/usr/bin/env node
// Loupe uninstall: strip Loupe session hooks; uninstall vendored Ponytail Cursor hooks.
//
//   node scripts/uninstall.js [--project] [--keep-ponytail]

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const loupeHooks = require('./cursor-hooks');

const ROOT = path.join(__dirname, '..');
const PONYTAIL_HOOKS = path.join(ROOT, 'vendor', 'ponytail', 'scripts', 'cursor-hooks.js');

function main() {
  const args = process.argv.slice(2);
  const project = args.includes('--project');
  const keepPonytail = args.includes('--keep-ponytail');
  const scope = project ? 'project' : 'user';
  const scopeArgs = project ? ['--project'] : [];

  try {
    const file = loupeHooks.uninstall(scope);
    console.log(file ? 'Removed Loupe hooks from ' + file : 'No Loupe hooks in ' + loupeHooks.hooksPath(scope));
  } catch (e) {
    console.error('Loupe hooks: ' + e.message);
  }

  if (!keepPonytail) {
    if (!fs.existsSync(PONYTAIL_HOOKS)) {
      console.warn('vendor/ponytail missing; skip Ponytail hook uninstall. Init submodule or uninstall Ponytail manually.');
    } else {
      console.log('Uninstalling Ponytail Cursor hooks…');
      const result = spawnSync(process.execPath, [PONYTAIL_HOOKS, 'uninstall', ...scopeArgs], {
        stdio: 'inherit',
        cwd: path.join(ROOT, 'vendor', 'ponytail'),
      });
      if (result.status !== 0) process.exit(result.status || 1);
    }
  } else {
    console.log('Kept Ponytail hooks (--keep-ponytail).');
  }

  console.log('Skills are not auto-removed. To drop Loupe skills: npx skills remove loupe loupe-review loupe-audit loupe-help loupe-pr loupe-system-design loupe-design loupe-architecture loupe-flow');
}

if (require.main === module) main();
