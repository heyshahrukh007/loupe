#!/usr/bin/env node
// Loupe umbrella install: Ponytail hooks (defaultMode full) + Loupe skills.
// Hook configuration is updated atomically under a local lock.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { builtinModules } = require('node:module');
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

// Mask comments and string/template/regex literals for the
// vendored-code scan: a require('lodash'), import(name), or
// the word createRequire inside a comment or string is prose,
// not a loader, and must not refuse a legit vendor tree;
// conversely require // comment\n('lodash') is a real loader
// once the comment is blanked. String values are kept aside
// and referenced from the masked code as \u0001<index>\u0002
// placeholders so specifiers can still be inspected.
function maskVendorCode(text) {
  const strings = [];
  let code = '';
  let i = 0;
  const blank = (chunk) => chunk.replace(/[^\n]/g, ' ');
  while (i < text.length) {
    const char = text[i];
    const next = text[i + 1] || '';
    if (char === '/' && next === '/') {
      const end = text.indexOf('\n', i);
      const stop = end === -1 ? text.length : end;
      code += blank(text.slice(i, stop));
      i = stop;
      continue;
    }
    if (char === '/' && next === '*') {
      const end = text.indexOf('*/', i + 2);
      const stop = end === -1 ? text.length : end + 2;
      code += blank(text.slice(i, stop));
      i = stop;
      continue;
    }
    if (char === "'" || char === '"' || char === '`') {
      let j = i + 1;
      let value = '';
      while (j < text.length) {
        const c = text[j];
        if (c === '\\') {
          value += text.slice(j, j + 2);
          j += 2;
          continue;
        }
        if (char === '`' && c === '$' && text[j + 1] === '{') {
          // Keep the interpolation marker in the value so an
          // interpolated specifier is refused downstream;
          // skip the balanced expression.
          value += '${';
          let depth = 1;
          j += 2;
          while (j < text.length && depth > 0) {
            if (text[j] === '{') depth += 1;
            else if (text[j] === '}') depth -= 1;
            j += 1;
          }
          value += '}';
          continue;
        }
        if (c === char) break;
        if (char !== '`' && c === '\n') break;
        value += c;
        j += 1;
      }
      const stop = Math.min(j + 1, text.length);
      strings.push(value);
      code += '\u0001' + (strings.length - 1) + '\u0002' +
        blank(text.slice(i, stop)).slice(0, 0);
      // Preserve newlines inside template literals so line
      // structure (and line-comment masking) stays true.
      code += text.slice(i, stop).replace(/[^\n]/g, '')
        .replace(/\n/g, '\n');
      i = stop;
      continue;
    }
    if (char === '/') {
      // Regex literal vs division: a slash in expression
      // position opens a regex; blank it so quotes or //
      // inside it cannot confuse the masker.
      const prev = code.replace(/\s+$/, '').slice(-1);
      const prevWord = /([A-Za-z_$][\w$]*)$/
        .exec(code.replace(/\s+$/, ''));
      if (!prev || '(,=:[!&|?{};+-*%<>^~'.includes(prev) ||
          (prevWord && ['return', 'typeof', 'case', 'in', 'of',
            'new', 'delete', 'void', 'instanceof', 'yield',
            'await', 'do', 'else'].includes(prevWord[1]))) {
        let j = i + 1;
        let inClass = false;
        while (j < text.length) {
          const c = text[j];
          if (c === '\\') { j += 2; continue; }
          if (c === '[') inClass = true;
          else if (c === ']') inClass = false;
          else if (c === '/' && !inClass) break;
          else if (c === '\n') break;
          j += 1;
        }
        if (text[j] === '/') {
          let stop = j + 1;
          while (/[a-z]/i.test(text[stop] || '')) stop += 1;
          code += blank(text.slice(i, stop));
          i = stop;
          continue;
        }
      }
    }
    code += char;
    i += 1;
  }
  return { code, strings };
}

// Template hook command: one or more inspected segments
// joined by &&, ||, ;, or |. Each segment is
// node|node.exe [safe flags] <script> [extra args], where
// the script is $PONYTAIL_DIR/hooks/... (also ${PONYTAIL_DIR}
// and the bare PONYTAIL_DIR spelling, single- or
// double-quoted or bare, subdirectories allowed). Any
// segment that is not that shape — echo, node /tmp/evil.js,
// a substitution — is uninspected and refused, never
// partially checked.
function parseTemplateCommand(command) {
  if (typeof command !== 'string' || !command.trim()) return null;
  if (command.includes('$(') || command.includes('`') ||
      /[\n\r<>]/.test(command)) return null;
  const segments = [];
  let current = '';
  let quote = null;
  for (let i = 0; i < command.length; i += 1) {
    const char = command[i];
    // Backslash escapes the next character outside single
    // quotes (shell rules): \" is a literal quote that
    // opens nothing, so node "$PONYTAIL_DIR/hooks/a.js" \";
    // curl evil; echo \" is three segments, the middle one
    // uninspected — not one quoted extra argument. The
    // single-quote spelling (\'; curl evil; echo \') splits
    // the same way. Inside single quotes a backslash is
    // literal and the quote still closes.
    if (char === '\\' && quote !== "'" &&
        i + 1 < command.length) {
      current += char + command[i + 1];
      i += 1;
      continue;
    }
    if (quote) {
      current += char;
      if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      current += char;
      continue;
    }
    if ((char === '&' && command[i + 1] === '&') ||
        (char === '|' && command[i + 1] === '|')) {
      segments.push(current);
      current = '';
      i += 1;
      continue;
    }
    if (char === ';' || char === '|' || char === '&') {
      segments.push(current);
      current = '';
      continue;
    }
    current += char;
  }
  if (quote) return null;
  segments.push(current);
  const scripts = [];
  const DANGEROUS_FLAGS = /^(?:-r|--require|--import|--loader|--experimental-loader|--eval|-e|--input-type|--inspect|--inspect-brk)(?:=|$)/;
  for (const segment of segments) {
    const tokens = [];
    const tokenPattern = /"([^"]*)"|'([^']*)'|(\S+)/g;
    let token;
    while ((token = tokenPattern.exec(segment)) !== null) {
      tokens.push(token[1] ?? token[2] ?? token[3]);
    }
    if (tokens.length < 2) return null;
    if (tokens[0] !== 'node' && tokens[0] !== 'node.exe') {
      return null;
    }
    let at = 1;
    while (at < tokens.length && tokens[at].startsWith('-')) {
      if (DANGEROUS_FLAGS.test(tokens[at]) ||
          !/^--[a-z][a-z0-9-]*(?:=[^\s]*)?$/.test(tokens[at])) {
        return null;
      }
      at += 1;
    }
    if (at >= tokens.length) return null;
    const script = /^(?:\$\{PONYTAIL_DIR\}|\$PONYTAIL_DIR|PONYTAIL_DIR)\/(hooks\/(?:[A-Za-z0-9][A-Za-z0-9._-]*\/)*[A-Za-z0-9][A-Za-z0-9._-]*\.js)$/
      .exec(tokens[at]);
    if (!script) return null;
    // Extra args are plain words/flags/quoted strings; a
    // substitution or redirect was already refused above.
    scripts.push(script[1]);
  }
  return scripts.length ? scripts : null;
}

function ensureVendor(root = ROOT) {
  // Resolve first so link, link/, link//, link/. and
  // link/sub/.. all judge the same final component: lstat
  // on the unresolved spelling follows a trailing slash or
  // /. through the link and reports a directory.
  root = path.resolve(root);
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
    typeof template.hooks === 'object' && !Array.isArray(template.hooks)
    ? template.hooks : {};
  for (const [event, entries] of Object.entries(hooks)) {
    if (!Array.isArray(entries)) {
      refuse('vendor/ponytail/hooks/cursor-hooks.json hooks.' +
        event + ' is not an array; refusing to install hooks ' +
        'from an uninspected template shape');
    }
    for (const entry of entries) {
      // Every command segment is inspected (see
      // parseTemplateCommand): node.exe, single-quoted and
      // ${PONYTAIL_DIR} spellings, safe node flags, extra
      // args, hooks/sub/x.js, and compound commands whose
      // every segment is inspected are accepted; a compound
      // with an uninspected segment is refused whole.
      const scripts = entry &&
        parseTemplateCommand(entry.command);
      if (!scripts) {
        refuse('vendor/ponytail/hooks/cursor-hooks.json contains ' +
          'an unsupported hook command for ' + event + ' (must be ' +
          'node "$PONYTAIL_DIR/hooks/<name>.js" segments only, ' +
          'no uninspected compound segment); refusing to ' +
          'install uninspected hook code');
      }
      executed.push(...scripts);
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
    if (resolved.endsWith('.json')) continue;
    const text = fs.readFileSync(resolved, 'utf8');
    const relLabel = path.relative(vendorRoot, resolved)
      .split(path.sep).join('/');
    // Every specifier form that can pull in code is scanned,
    // not only require('...'): dynamic import(), template-
    // literal and comment-separated spellings
    // (require /*x*/ ('...'), require //x\n('...'),
    // require(`...`)), static import/export ... from, bare
    // import, and require.resolve. Comments and strings are
    // masked first, so prose mentioning require('lodash'),
    // import(name), or createRequire does not refuse a legit
    // tree, while a real loader in any respelling does:
    // require.call/apply, (require)(), const r = require,
    // new Worker, child_process.fork, vm code execution,
    // eval, the Function constructor, and process.dlopen all
    // load or execute code no specifier names and fail
    // closed. Non-literal, interpolated, or concatenated
    // specifiers likewise fail closed, as do absolute/file:
    // specifiers and bare package names (resolved outside
    // vendor/ponytail); Node builtins are the only bare
    // specifiers allowed.
    const { code, strings } = maskVendorCode(text);
    const uninspected = (what) => refuse(
      'vendor/ponytail/' + relLabel + ' ' + what +
      '; it cannot be inspected statically, so install would ' +
      'proceed over uninspected hook code. Restore the real ' +
      'submodule checkout and re-run.');
    if (/\bcreateRequire\b/.test(code)) {
      uninspected('uses createRequire');
    }
    // Bare require in any position other than a direct call
    // or require.resolve/main/cache/extensions is an alias
    // or indirect call (const r = require; r(...),
    // require.call(null, ...), (require)(...)).
    for (const match of code.matchAll(/(?<![\w$])require\b/g)) {
      const rest = code.slice(match.index + 'require'.length);
      if (/^\s*\(/.test(rest) ||
          /^\s*\.\s*(?:resolve\s*\(|main\b|cache\b|extensions\b)/
            .test(rest)) continue;
      uninspected('aliases or indirectly calls require');
    }
    if (/\.\s*require\s*\(/.test(code)) {
      uninspected('loads code through a member require');
    }
    const loaders = [
      [/\bnew\s+Worker\s*\(/, 'starts a Worker'],
      [/\.\s*fork\s*\(/, 'forks a child process'],
      // vm under any receiver name: const v = require('vm');
      // v.runInThisContext(...) executes the same code as
      // vm.runInThisContext(...).
      [/\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(/,
        'executes code through vm'],
      [/(?<![\w$.])(?:runInThisContext|runInNewContext|compileFunction)\s*\(/,
        'executes code through vm'],
      [/\bnew\s+Script\s*\(/, 'executes code through vm.Script'],
      // eval / Function as values, not only direct calls:
      // (0,eval)('code'), const e = eval, and
      // Reflect.construct(Function, [...]) all reach the
      // same code generation. Strings/comments are masked,
      // so prose naming them does not refuse.
      [/(?<![\w$.])eval\b/, 'uses eval'],
      [/(?<![\w$.])Function\b/,
        'uses the Function constructor'],
      [/\.\s*dlopen\s*\(/, 'loads a native addon via dlopen'],
      // Module._load / require('node:module')._load loads a
      // module no specifier scan inspected.
      [/\.\s*_load\s*\(/, 'loads code through Module._load'],
      // process.binding / internalBinding reach internal
      // loaders and native bindings directly.
      [/\bprocess\s*\.\s*(?:binding|internalBinding|_linkedBinding)\b/,
        'reaches internal bindings via process.binding'],
      // A string timer is eval with a delay:
      // setTimeout('code') / setInterval('code'). A function
      // argument (the legit spelling) is untouched.
      [/\bset(?:Timeout|Interval)\s*\(\s*\u0001/,
        'executes a string timer (setTimeout code string)'],
      // execSync/exec run a shell string no scan inspected,
      // under any receiver (cp.execSync, destructured below).
      [/\.\s*execSync\s*\(/,
        'runs a shell string via child_process.execSync'],
    ];
    for (const [pattern, what] of loaders) {
      if (pattern.test(code)) uninspected(what);
    }
    const childProcess = strings.some((value) =>
      /^(?:node:)?child_process$/.test(value));
    if (childProcess &&
        /(?<![\w$.])(?:fork|exec|execSync)\s*\(/.test(code)) {
      uninspected('forks or shell-executes a child process');
    }
    // spawn of a named command (spawn('sh', ...),
    // cp.spawn('curl', ...)) runs a program no scan
    // inspected; spawn(process.execPath, [vendored script])
    // is the legit hook spelling and stays. A shell:true
    // option turns any spawn/execFile into a shell string.
    for (const match of code.matchAll(
        /(?<![\w$])spawn\s*\(\s*([^,)]*)/g)) {
      if (!/^process\s*\.\s*execPath\s*$/.test(match[1])) {
        uninspected('spawns a child process by name');
      }
    }
    if (/\bshell\s*:\s*true\b/.test(code) && childProcess) {
      uninspected('spawns a child process through a shell');
    }
    const dynamic = /\b(?:require|import)\s*(?:\.\s*resolve\s*)?\(\s*(?!\u0001)\S/;
    if (dynamic.test(code)) {
      uninspected('loads code through a non-literal ' +
        'require/import specifier');
    }
    const specPatterns = [
      /\brequire\s*(?:\.\s*resolve\s*)?\(\s*\u0001(\d+)\u0002/g,
      /\bimport\s*\(\s*\u0001(\d+)\u0002/g,
      /\b(?:import|export)\b[^;]*?\bfrom\s*\u0001(\d+)\u0002/g,
      /\bimport\s+\u0001(\d+)\u0002/g,
    ];
    const specs = new Map();
    for (const pattern of specPatterns) {
      for (const match of code.matchAll(pattern)) {
        const spec = strings[Number(match[1])];
        const after = code.slice(match.index + match[0].length)
          .trimStart();
        if (spec.includes('${') || after.startsWith('+')) {
          uninspected('loads code through an ' +
            'interpolated/concatenated specifier');
        }
        specs.set(spec, true);
      }
    }
    for (const spec of specs.keys()) {
      // vm and worker_threads execute code no specifier scan
      // inspected, however the binding is renamed
      // ({ Script: S } / new S(...), { Worker: W } / new
      // W(...)): the specifier itself is the loader.
      // child_process stays allowed for the legit
      // execFileSync/spawn(process.execPath, ...) hook
      // spelling; its shell forms are refused above.
      if (/^(?:node:)?(?:vm|worker_threads)$/.test(spec)) {
        uninspected('loads ' + spec +
          ', which executes uninspected code');
      }
      if (!spec.startsWith('.')) {
        const bare = spec.replace(/^node:/, '');
        if (spec.startsWith('/') || spec.startsWith('file:') ||
            !(builtinModules.includes(spec) ||
              builtinModules.includes(bare) ||
              builtinModules.includes(bare.split('/')[0]))) {
          refuse('vendor/ponytail/' + relLabel + ' loads code ' +
            'from outside vendor/ponytail (specifier ' +
            JSON.stringify(spec.slice(0, 80)) + '); refusing to ' +
            'install uninspected hook code. Restore the real ' +
            'submodule checkout and re-run.');
        }
        continue;
      }
      const base = path.resolve(path.dirname(resolved), spec);
      const candidates = /\.(js|mjs|cjs|json)$/.test(spec)
        ? [base]
        : [base + '.js', base + '.mjs', base + '.cjs',
          base + '.json', path.join(base, 'index.js'),
          path.join(base, 'index.mjs'),
          path.join(base, 'index.cjs')];
      const found = candidates.find((candidate) => {
        try {
          return fs.lstatSync(candidate).isFile() ||
            fs.lstatSync(candidate).isSymbolicLink();
        } catch (_) { return false; }
      });
      queue.push({
        absolute: found || candidates[0],
        label: 'required by ' + relLabel,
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

module.exports = { ensureVendor, maskVendorCode, parseTemplateCommand, installSkills, installPonytailAndConfigure, scrubbedSkillsEnv, isCmdSafePath, PONYTAIL_HOOKS, PONYTAIL_TEMPLATE };
