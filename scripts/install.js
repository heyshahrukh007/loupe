#!/usr/bin/env node
// Loupe umbrella install: Ponytail hooks (defaultMode full) + Loupe skills.
// Hook configuration is updated atomically under a local lock.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  setLoupeManagedDefaultMode,
} = require('./ponytail-config');
const { uninstall: uninstallLoupeHooks, installPonytail } = require('./cursor-hooks');
const { cliGate } = require('./lib');

const ROOT = path.join(__dirname, '..');
const PONYTAIL_HOOKS = path.join(ROOT, 'vendor', 'ponytail', 'scripts', 'cursor-hooks.js');
const PONYTAIL_TEMPLATE = path.join(ROOT, 'vendor', 'ponytail', 'hooks', 'cursor-hooks.json');

function fail(message, exitCode = 1) {
  console.error(message);
  process.exit(exitCode);
}

function ensureVendor(root = ROOT) {
  // A symlinked install root is refused like a symlinked
  // vendor component: every component check below would
  // otherwise resolve through a tree outside the checkout
  // the caller named. (The CLI root is this checkout, whose
  // real path Node already resolves; this guards API callers
  // and a checkout reached through a link.)
  try {
    if (fs.lstatSync(root).isSymbolicLink()) {
      const error = new Error(
        'install root is a symlink; refusing to install hook ' +
        'code or templates through it. Run install from the ' +
        'real Loupe checkout and re-run.');
      error.exitCode = 1;
      throw error;
    }
  } catch (error) {
    if (error.exitCode) throw error;
    // Missing root: the component check below reports it.
  }
  // A symlinked vendor/ponytail (or hooks/scripts component)
  // must not supply install code/templates from outside the
  // checkout.
  const components = [
    ['vendor'], ['vendor', 'ponytail'],
    ['vendor', 'ponytail', 'scripts'],
    ['vendor', 'ponytail', 'scripts', 'cursor-hooks.js'],
    ['vendor', 'ponytail', 'hooks'],
    ['vendor', 'ponytail', 'hooks', 'cursor-hooks.json'],
  ];
  for (const parts of components) {
    const absolute = path.join(root, ...parts);
    let stat;
    try {
      stat = fs.lstatSync(absolute);
    } catch (_) {
      const error = new Error(
        'vendor/ponytail is missing. From the Loupe repo root run:\n' +
          '  git submodule update --init --recursive\n' +
          'then re-run: node scripts/install.js');
      error.exitCode = 1;
      throw error;
    }
    if (stat.isSymbolicLink()) {
      const error = new Error(
        'vendor/ponytail path contains a symlink (' +
          parts.join('/') + '); refusing to install hook code ' +
          'or templates through it. Replace the symlink with ' +
          'the real submodule checkout and re-run.');
      error.exitCode = 1;
      throw error;
    }
    const isFile = parts[parts.length - 1].includes('.');
    if (isFile ? !stat.isFile() : !stat.isDirectory()) {
      const error = new Error(
        'vendor/ponytail component is not a ' +
          (isFile ? 'regular file' : 'directory') + ': ' +
          parts.join('/'));
      error.exitCode = 1;
      throw error;
    }
  }
  // Vendored hook scripts the template executes
  // (hooks/ponytail-*.js): a symlinked one supplies code from
  // outside the checkout and is refused like the template.
  const hooksDir = path.join(root, 'vendor', 'ponytail', 'hooks');
  for (const entry of fs.readdirSync(hooksDir,
      { withFileTypes: true })) {
    if (!/^ponytail-.*\.js$/.test(entry.name)) continue;
    if (entry.isSymbolicLink() || !entry.isFile()) {
      const error = new Error(
        'vendor/ponytail/hooks/' + entry.name +
        ' is a symlink or not a regular file; refusing to ' +
        'install hook code through it. Replace it with the ' +
        'real submodule checkout and re-run.');
      error.exitCode = 1;
      throw error;
    }
  }
  // The hook scripts the template actually executes must
  // exist, and so must everything they transitively require
  // by relative path (ponytail-config, band/ledger, ...): a
  // missing executed script installs a hook that cannot run,
  // and a symlinked transitive component (band/ itself or
  // band/ledger.js) supplies code from outside the checkout
  // exactly like a symlinked entry point.
  const vendorRoot = path.join(root, 'vendor', 'ponytail');
  const refuse = (message) => {
    const error = new Error(message);
    error.exitCode = 1;
    throw error;
  };
  let template;
  try {
    template = JSON.parse(fs.readFileSync(
      path.join(hooksDir, 'cursor-hooks.json'), 'utf8')
      .replace(/^\uFEFF/, ''));
  } catch (_) {
    refuse('vendor/ponytail/hooks/cursor-hooks.json does not ' +
      'parse; refusing to install hooks from it');
  }
  const executed = [];
  const hooks = template && template.hooks &&
    typeof template.hooks === 'object' ? template.hooks : {};
  for (const entries of Object.values(hooks)) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      const match = entry && typeof entry.command === 'string' &&
        /PONYTAIL_DIR\/(hooks\/[A-Za-z0-9][A-Za-z0-9._/-]*\.js)/
          .exec(entry.command);
      if (match) executed.push(match[1]);
    }
  }
  if (!executed.length) {
    refuse('vendor/ponytail/hooks/cursor-hooks.json executes ' +
      'no hook script; refusing to install an empty template');
  }
  const checkComponent = (absolute, label) => {
    // Every component below vendor/ponytail must be real: a
    // symlinked band/ directory redirects band/ledger.js
    // outside the checkout even when the file looks regular.
    const rel = path.relative(vendorRoot, absolute);
    let current = vendorRoot;
    for (const part of rel.split(path.sep).filter(Boolean)) {
      current = path.join(current, part);
      let stat;
      try {
        stat = fs.lstatSync(current);
      } catch (_) {
        refuse('vendor/ponytail/' +
          rel.split(path.sep).join('/') + ' is missing (' +
          label + '); the executed hook cannot run. Restore ' +
          'the real submodule checkout and re-run.');
      }
      if (stat.isSymbolicLink()) {
        refuse('vendor/ponytail/' +
          path.relative(vendorRoot, current)
            .split(path.sep).join('/') +
          ' is a symlink; refusing to install hook code ' +
          'through it. Replace it with the real submodule ' +
          'checkout and re-run.');
      }
    }
    const stat = fs.lstatSync(absolute);
    if (!stat.isFile()) {
      refuse('vendor/ponytail/' + rel.split(path.sep).join('/') +
        ' is not a regular file (' + label + '); refusing to ' +
        'install hook code through it.');
    }
  };
  const seen = new Set();
  const queue = executed.map((rel) => ({
    absolute: path.join(vendorRoot, ...rel.split('/')),
    label: 'executed hook script',
  }));
  while (queue.length && seen.size < 500) {
    const { absolute, label } = queue.shift();
    const resolved = path.resolve(absolute);
    if (seen.has(resolved)) continue;
    seen.add(resolved);
    if (resolved !== vendorRoot &&
        !resolved.startsWith(vendorRoot + path.sep)) {
      refuse('vendored hook requires a path outside ' +
        'vendor/ponytail (' + label + '); refusing to ' +
        'install hook code from outside the checkout.');
    }
    checkComponent(resolved, label);
    const text = fs.readFileSync(resolved, 'utf8');
    for (const match of text.matchAll(
        /require\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g)) {
      const spec = match[1];
      const base = path.resolve(path.dirname(resolved), spec);
      const candidates = /\.(js|mjs|cjs|json)$/.test(spec)
        ? [base]
        : [base + '.js', base + '.json',
          path.join(base, 'index.js')];
      const found = candidates.find((candidate) => {
        try {
          return fs.lstatSync(candidate).isFile() ||
            fs.lstatSync(candidate).isSymbolicLink();
        } catch (_) { return false; }
      });
      queue.push({
        absolute: found || candidates[0],
        label: 'required by ' +
          path.relative(vendorRoot, resolved)
            .split(path.sep).join('/'),
      });
    }
  }
  // Fail closed on truncation: stopping at the 500-file bound
  // with transitive requires still queued would install hook
  // code whose remaining files were never checked for
  // symlinks/existence — silently, in exactly the oversized
  // tree where a planted link hides. Name the truncation.
  const unchecked = [...new Set(queue
    .map((entry) => path.resolve(entry.absolute))
    .filter((absolute) => !seen.has(absolute)))];
  if (unchecked.length) {
    refuse('vendor/ponytail transitive require graph exceeds ' +
      'the 500-file check bound; ' + unchecked.length +
      ' required file(s) were not checked for symlinks or ' +
      'existence, so install would proceed over uninspected ' +
      'hook code. Restore the real submodule checkout (or ' +
      'shrink its require graph) and re-run.');
  }
  return true;
}

// The Skills CLI is fetched by npx at install time. No pinned
// version is recorded anywhere in this repo, so the fetch stays
// unpinned (documented residual: npx resolves the latest
// `skills` package); what install controls is the blast radius —
// a scrubbed environment (no tokens/secrets ride into the fetched
// code) and, on Windows where npx.cmd needs a shell, a validated
// + quoted root path so a checkout path cannot inject cmd syntax.
const SKILLS_ENV_ALLOWLIST = [
  'PATH', 'Path', 'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA',
  'SystemRoot', 'windir', 'TEMP', 'TMP', 'LANG', 'LC_ALL', 'TERM',
  'ComSpec', 'PATHEXT',
];
function scrubbedSkillsEnv(env = process.env) {
  const out = {};
  for (const key of SKILLS_ENV_ALLOWLIST) {
    if (typeof env[key] === 'string') out[key] = env[key];
  }
  return out;
}

// cmd.exe metacharacters that quoting cannot neutralize inside a
// double-quoted argument (%VAR% expansion, embedded quote, !
// delayed expansion, line breaks). A root containing one is
// refused for the shell route; manual install is printed instead.
function isCmdSafePath(value) {
  return typeof value === 'string' && value.length > 0 &&
    !/["%!^&|<>\r\n]/.test(value);
}

function installSkills(spawn = spawnSync, options = {}) {
  const root = options.root || ROOT;
  const platform = options.platform || process.platform;
  const absoluteRoot = root.replace(/\\/g, '/');
  console.log('Installing Loupe skills (Cursor, global)…');
  const windows = platform === 'win32';
  if (windows && !isCmdSafePath(absoluteRoot)) {
    console.warn(
      'Loupe skills were not installed (checkout path contains ' +
      'cmd.exe metacharacters and cannot be passed safely through ' +
      'the Windows shell). Install manually from a plain path:\n' +
      '  npx skills add "<loupe-checkout>" -a cursor -g -y');
    return false;
  }
  const npx = windows ? 'npx.cmd' : 'npx';
  // On Windows, .cmd must go through cmd.exe; spawn without shell
  // returns EINVAL. With shell:true Node concatenates args
  // unquoted, so the root is double-quoted here (validated above
  // to contain no quote/%/! that could break out of it).
  const rootArg = windows ? '"' + absoluteRoot + '"' : absoluteRoot;
  const result = spawn(
    npx,
    ['--yes', 'skills', 'add', rootArg, '-a', 'cursor', '-g', '-y'],
    { stdio: 'inherit', cwd: root,
      env: scrubbedSkillsEnv(options.env || process.env),
      shell: windows },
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
  console.log('Setting Loupe-managed Ponytail defaultMode=full…');
  // One policy, wired through installPonytailAndConfigure: on a
  // configuration failure the hooks are left in place (removing
  // them would destroy a previously working installation on
  // reinstall) and the error says so. The former inline rollback
  // diverged from that policy and called an unimported restore
  // helper, so the restore never ran.
  const configPath = installPonytailAndConfigure(scope);
  console.log('Wrote ' + configPath);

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
    fail(error.message || String(error), error.exitCode || 1);
  }
}

module.exports = { ensureVendor, installSkills, installPonytailAndConfigure, scrubbedSkillsEnv, isCmdSafePath, PONYTAIL_HOOKS, PONYTAIL_TEMPLATE };
