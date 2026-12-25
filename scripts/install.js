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

// Exit-code convention: 64 is invalid usage/input, 1 is an
// install refusal/failure. A malformed hooks.json (JSONC
// comments/trailing commas, non-object config, hooks not an
// object, a hooks.<event> that is not an array) is invalid
// input the user must fix, so install exits 64 for it —
// cursor-hooks.js already does this for duplicate keys; the
// other malformed shapes arrive here without an exitCode.
// The match is anchored to those hooks.json shapes (with
// their "nothing was changed" tail); symlinked/oversized
// hooks files, template refusals, and every other failure
// keep exit 1.
function installErrorExitCode(error) {
  if (error && error.exitCode) return error.exitCode;
  const message = error && error.message ? String(error.message) : '';
  if (/hooks\.json is not valid strict JSON \(/.test(message) ||
      /hooks\.json must contain a JSON object; nothing was changed/
        .test(message) ||
      /hooks\.json: hooks must be an object; nothing was changed/
        .test(message) ||
      /hooks\.json: hooks\..+ must be an array; nothing was changed/
        .test(message)) {
    return 64;
  }
  return 1;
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
          const innerStart = j + 2;
          let depth = 1;
          j += 2;
          while (j < text.length && depth > 0) {
            if (text[j] === '{') depth += 1;
            else if (text[j] === '}') depth -= 1;
            j += 1;
          }
          // Preserve a sole-identifier interpolation
          // (${pid}) so an exact template can be pinned;
          // any other expression stays an opaque ${}.
          const inner = text.slice(innerStart, j - 1);
          value += '${' +
            (/^[A-Za-z_$][\w$]*$/.test(inner) ? inner : '') +
            '}';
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
  // Refused flag families: code loaders/eval/inspect above,
  // plus flags that change what the hook process loads or
  // may touch without naming it in the script path —
  // --env-file[-if-exists] (loads an env file),
  // --experimental-policy (policy manifest can grant
  // loaders/permissions), --conditions (changes package
  // export resolution), and the permission model
  // (--permission / --experimental-permission and its
  // --allow-fs-* grants). A template needing any of these
  // is uninspected and refused whole.
  const DANGEROUS_FLAGS = /^(?:-r|--require|--import|--loader|--experimental-loader|--eval|-e|--input-type|--inspect|--inspect-brk|--env-file(?:-if-exists)?|--experimental-policy|--conditions|--permission|--experimental-permission|--allow-fs(?:-[a-z]+)*)(?:=|$)/;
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
      // Member spellings reach the same globals:
      // globalThis.eval / globalThis.Function.
      [/\.\s*(?:eval|Function)\b/,
        'uses eval/Function through member access'],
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
    // Bracket / Reflect / constructor spellings of the same
    // loaders refused above in dot form:
    // require('node:module')['_load'](...),
    // globalThis['eval'] / globalThis['Function'],
    // cp['execSync'](...), Reflect.get(globalThis, 'eval'),
    // ({}).constructor.constructor(...), and the async /
    // generator function constructor
    // ((async function(){}).constructor,
    // (function*(){}).constructor) all reach code
    // generation or a loader no specifier scan inspected.
    // A bracket string in an array/object literal is data,
    // not member access, and stays.
    const placeholderValue = (text) => {
      const found = /^\u0001(\d+)\u0002$/.exec(String(text).trim());
      return found ? strings[Number(found[1])] : null;
    };
    const splitTop = (text) => {
      const parts = [];
      let depth = 0;
      let start = 0;
      for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) depth -= 1;
        else if (char === ',' && depth === 0) {
          parts.push(text.slice(start, i));
          start = i + 1;
        }
      }
      parts.push(text.slice(start));
      return parts;
    };
    const callArgs = (openIndex) => {
      let depth = 0;
      for (let i = openIndex; i < code.length; i += 1) {
        const char = code[i];
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) {
          depth -= 1;
          if (depth === 0) {
            return { text: code.slice(openIndex + 1, i), end: i };
          }
        }
      }
      return { text: code.slice(openIndex + 1), end: code.length };
    };
    const isMemberBracket = (index) => {
      const before = code.slice(0, index).replace(/\s+$/, '');
      return /[\w$)\]}]$/.test(before) || before.endsWith('\u0002');
    };
    const bracketLoaders = new Set([
      '_load', 'eval', 'Function', 'exec', 'execSync', 'fork',
      'dlopen', 'runInThisContext', 'runInNewContext',
      'runInContext', 'compileFunction', 'createRequire',
      'require', 'binding', 'internalBinding',
      '_linkedBinding', 'Worker', 'Script',
    ]);
    for (const match of code.matchAll(
        /\[\s*\u0001(\d+)\u0002\s*\]/g)) {
      if (!isMemberBracket(match.index)) continue;
      const value = strings[Number(match[1])];
      if (bracketLoaders.has(value)) {
        uninspected('reaches ' + value +
          ' through bracket member access');
      }
      if ((value === 'setTimeout' || value === 'setInterval') &&
          /^\s*(?:\?\.)?\s*\(\s*\u0001/.test(
            code.slice(match.index + match[0].length))) {
        uninspected('executes a string timer through bracket ' +
          'member access');
      }
    }
    for (const match of code.matchAll(
        /\[\s*(\u0001\d+\u0002(?:\s*\+\s*\u0001\d+\u0002)+)\s*\]/g)) {
      if (!isMemberBracket(match.index)) continue;
      const value = [...match[1].matchAll(/\u0001(\d+)\u0002/g)]
        .map((part) => strings[Number(part[1])]).join('');
      if (bracketLoaders.has(value) || value === 'constructor' ||
          ['spawn', 'spawnSync', 'execFile', 'execFileSync']
            .includes(value)) {
        uninspected('reaches ' + value +
          ' through concatenated bracket member access');
      }
    }
    for (const match of code.matchAll(
        /\bReflect\s*\.\s*get\s*\(|\bObject\s*\.\s*getOwnPropertyDescriptor\s*\(/g)) {
      const args = splitTop(callArgs(
        match.index + match[0].length - 1).text);
      const value = args.length > 1
        ? placeholderValue(args[1]) : null;
      if (value && (bracketLoaders.has(value) ||
          value === 'constructor')) {
        uninspected('reaches ' + value + ' through Reflect.get');
      }
    }
    {
      const accesses = [];
      for (const match of code.matchAll(
          /(?:\?\.)?\s*\.\s*constructor\b/g)) {
        accesses.push({ start: match.index,
          end: match.index + match[0].length });
      }
      for (const match of code.matchAll(
          /\[\s*\u0001(\d+)\u0002\s*\]/g)) {
        if (strings[Number(match[1])] === 'constructor' &&
            isMemberBracket(match.index)) {
          accesses.push({ start: match.index,
            end: match.index + match[0].length });
        }
      }
      accesses.sort((a, b) => a.start - b.start);
      for (let i = 1; i < accesses.length; i += 1) {
        const between = code.slice(accesses[i - 1].end,
          accesses[i].start);
        if (/^\s*(?:\?\.)?\s*$/.test(between)) {
          uninspected('reaches the Function constructor ' +
            'through constructor.constructor');
        }
      }
      const functionConstructor =
        /\b(?:async\s+)?function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\([^)]*\)\s*\{[^{}]*\}\s*\)?\s*(?:\.\s*constructor\b|\[\s*\u0001\d+\u0002\s*\])|=>\s*(?:\{[^{}]*\}|[^\s,;)]+)\s*\)\s*(?:\.\s*constructor\b|\[\s*\u0001\d+\u0002\s*\])|\bgetPrototypeOf\s*\([^;]{0,240}?(?:\bfunction\b|=>)[^;]{0,240}?\)\s*(?:\.\s*constructor\b|\[\s*\u0001\d+\u0002\s*\])/;
      if (functionConstructor.test(code)) {
        uninspected('reaches the Function constructor ' +
          'through a function constructor');
      }
      const functionIds = new Set();
      for (const match of code.matchAll(
          /(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|class\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/g)) {
        functionIds.add(match[1]);
      }
      for (const id of functionIds) {
        const use = new RegExp('(?<![\\w$.])' + id +
          '\\s*(?:\\?\\.)?\\s*(?:\\.\\s*constructor\\b|' +
          '\\[\\s*\\u0001\\d+\\u0002\\s*\\])');
        if (use.test(code)) {
          uninspected('reaches the Function constructor ' +
            'through a function constructor');
        }
      }
    }
    // Child-process calls: spawn / spawnSync / execFile /
    // execFileSync, bare, member (cp.execFile), bracket
    // (cp['spawn']), or renamed by destructuring/assignment,
    // are inspected the same way. The legit hook spellings
    // stay: node itself (process.execPath) running a
    // vendored script, which is then queued for the same
    // inspection as a require, and the named tools the real
    // vendored hooks run, each in its one exact shape
    // (see validateNamedCommand and docs/vendor-ponytail
    // .md): git ls-files, git -C root rev-parse
    // --path-format=absolute --git-common-dir, ps -o
    // lstart= -p String(pid), cp -p source staged (the
    // write-capable one), the ledger powershell.exe
    // Get-Process template, and the config SystemRoot
    // powershell.exe ACL script. Exact command spellings
    // and argv, and allowlisted spawn options only. A
    // shell name (sh/bash/cmd/curl/...),
    // node -e, an absolute or escaping script path, and any
    // unconstrained command/argv are refused: they run a
    // program or code no scan inspected.
    const spawnFamily = ['spawn', 'spawnSync', 'execFile',
      'execFileSync'];
    const childNames = [...spawnFamily, 'exec', 'execSync',
      'fork'];
    const cpIds = new Set();
    const moduleIds = new Set();
    for (const match of code.matchAll(
        /(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*\u0001(\d+)\u0002\s*\)|\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s*\u0001(\d+)\u0002/g)) {
      const id = match[1] || match[3];
      const spec = strings[Number(match[2] || match[4])];
      if (/^(?:node:)?child_process$/.test(spec)) cpIds.add(id);
      if (/^(?:node:)?module$/.test(spec)) moduleIds.add(id);
    }
    for (const match of code.matchAll(
        /require\s*\(\s*\u0001(\d+)\u0002\s*\)\s*(?:\?\.)?\s*(?:\.\s*register\b|\[\s*\u0001(\d+)\u0002\s*\])/g)) {
      if (/^(?:node:)?module$/.test(strings[Number(match[1])]) &&
          (!match[2] ||
            strings[Number(match[2])] === 'register')) {
        uninspected('registers a module loader through ' +
          'node:module.register');
      }
    }
    for (const id of moduleIds) {
      if (new RegExp('(?<![\\w$.])' + id +
          '\\s*(?:\\?\\.)?\\s*(?:\\.\\s*register\\b|' +
          '\\[\\s*\\u0001\\d+\\u0002\\s*\\])').test(code)) {
        uninspected('registers a module loader through ' +
          'node:module.register');
      }
    }
    for (const id of cpIds) {
      if (new RegExp('(?<![\\w$.])' + id +
          '\\s*(?:\\?\\.)?\\s*\\.\\s*exec\\s*\\(').test(code)) {
        uninspected('runs a shell string via ' +
          'child_process.exec');
      }
    }
    const childAliases = new Map();
    for (let pass = 0; pass < 3; pass += 1) {
      for (const match of code.matchAll(
          /\{\s*([^{}]*)\}\s*=\s*(?:require\s*\(\s*\u0001(\d+)\u0002\s*\)|(?:await\s+)?import\s*\(\s*\u0001(\d+)\u0002\s*\)|([A-Za-z_$][\w$]*))/g)) {
        const spec = match[2] || match[3]
          ? strings[Number(match[2] || match[3])] : null;
        if (spec && !/^(?:node:)?child_process$/.test(spec)) {
          continue;
        }
        if (!spec && !cpIds.has(match[4])) continue;
        for (const entry of match[1].split(',')) {
          const part = /^\s*(spawn|spawnSync|execFile|execFileSync|exec|execSync|fork)\s*(?::\s*([A-Za-z_$][\w$]*))?\s*$/
            .exec(entry);
          if (part) childAliases.set(part[2] || part[1], part[1]);
        }
      }
      for (const match of code.matchAll(
          /\bimport\s*\{\s*([^{}]*)\}\s*from\s*\u0001(\d+)\u0002/g)) {
        if (!/^(?:node:)?child_process$/
            .test(strings[Number(match[2])])) continue;
        for (const entry of match[1].split(',')) {
          const part = /^\s*(spawn|spawnSync|execFile|execFileSync|exec|execSync|fork)\s*(?:as\s+([A-Za-z_$][\w$]*))?\s*$/
            .exec(entry);
          if (part) childAliases.set(part[2] || part[1], part[1]);
        }
      }
      for (const match of code.matchAll(
          /(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:[A-Za-z_$][\w$]*|require\s*\([^)]*\)|import\s*\([^)]*\))\s*(?:\?\.)?\s*(?:\.\s*(spawn|spawnSync|execFile|execFileSync|exec|execSync|fork)\b|\[\s*\u0001(\d+)\u0002\s*\])/g)) {
        const fn = match[2] ||
          (match[3] ? strings[Number(match[3])] : null);
        if (childNames.includes(fn)) {
          childAliases.set(match[1], fn);
        }
      }
      for (const match of code.matchAll(
          /(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*(?=[;,)\n])/g)) {
        const fn = childAliases.get(match[2]) ||
          (childNames.includes(match[2]) ? match[2] : null);
        if (fn && match[1] !== match[2]) {
          childAliases.set(match[1], fn);
        }
      }
    }
    for (const [alias, fn] of childAliases) {
      if (spawnFamily.includes(fn)) continue;
      if (new RegExp('(?<![\\w$])' + alias +
          '\\s*(?:\\?\\.)?\\s*\\(').test(code)) {
        uninspected('forks or shell-executes a child process ' +
          'through a renamed ' + fn);
      }
    }
    const argvElements = (args) => {
      if (args.length < 2) return null;
      const text = args[1].trim();
      if (!text.startsWith('[') || !text.endsWith(']')) {
        return null;
      }
      const inner = text.slice(1, -1).trim();
      return inner ? splitTop(inner).map((part) => part.trim())
        : [];
    };
    // Provenance for the few variables the real vendored
    // shapes use (the cp/powershell command, the config
    // powershell script, the ledger options object): the
    // name must have exactly one binding in the file — a
    // const declaration before the call, with no parameter,
    // destructuring, reassignment, mutation, or alias of
    // the same name anywhere, so the inspected RHS is the
    // value the call receives, not a shadowed look-alike.
    const provenanceRhs = (name, callIndex) => {
      const decl = new RegExp(
        '(?<![\\w$.])const\\s+' + name + '\\s*=\\s*', 'g');
      const found = [...code.matchAll(decl)];
      const bindings = [...code.matchAll(new RegExp(
        '(?<![\\w$.])(?:const|let|var)\\s+' + name + '\\b' +
        '|\\bfunction\\s*\\*?\\s*(?:[A-Za-z_$][\\w$]*)?\\s*' +
        '\\([^)]*\\b' + name + '\\b[^)]*\\)' +
        '|\\([^)]*\\b' + name + '\\b[^)]*\\)\\s*=>' +
        '|(?<![\\w$.])' + name + '\\s*=>' +
        '|\\bcatch\\s*\\(\\s*' + name + '\\b' +
        '|\\{[^}]*\\b' + name + '\\b[^}]*\\}\\s*=', 'g'))];
      if (found.length !== 1 || bindings.length !== 1 ||
          found[0].index > callIndex) return null;
      const mutated = new RegExp(
        '(?<![\\w$.])' + name + '\\s*(?:\\+\\+|--|' +
        '\\+=|-=|\\*=|/=|%=|\\*\\*=|&&=|\\|\\|=|\\?\\?=|' +
        '=(?![=>])|\\.\\s*[A-Za-z_$][\\w$]*\\s*=(?![=>])|' +
        '\\[[^\\]]*\\]\\s*=(?![=>]))' +
        '|\\bObject\\s*\\.\\s*assign\\s*\\(\\s*' + name + '\\b' +
        '|\\bdelete\\s+' + name + '\\b' +
        '|(?<![\\w$.])[A-Za-z_$][\\w$]*\\s*=\\s*' + name +
        '\\s*(?=[;,)\\n])');
      const rest = code.slice(0, found[0].index) +
        ' '.repeat(found[0][0].length) +
        code.slice(found[0].index + found[0][0].length);
      if (mutated.test(rest)) return null;
      const start = found[0].index + found[0][0].length;
      let depth = 0;
      for (let i = start; i < code.length; i += 1) {
        const char = code[i];
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) {
          if (depth === 0) return code.slice(start, i).trim();
          depth -= 1;
        } else if (depth === 0 && (char === ';' || char === ',')) {
          return code.slice(start, i).trim();
        } else if (depth === 0 && char === '\n') {
          const soFar = code.slice(start, i).trimEnd();
          const next = code.slice(i + 1).trimStart();
          if (!/[?:,+.\-=(&|]$/.test(soFar) &&
              !/^[.?:]/.test(next)) return soFar.trim();
        }
      }
      return code.slice(start).trim();
    };
    const isIdent = (text, name) =>
      new RegExp('^' + name + '$').test(text.trim());
    // Spawn options are part of the allowlist, not a free
    // variable: shell/env/cwd (and argv0, uid/gid, stdio
    // descriptors, ...) can redirect an allowlisted bare
    // command to attacker code (env PATH, cwd, a shell
    // string) even when command and argv match exactly.
    // Options must be an object literal — or, for the
    // ledger shape, a variable/spread with the exact
    // inspected provenance — whose every key/value is
    // allowlisted for that shape. shell is refused except
    // the literal false; env only as the exact
    // process.env-plus-named-overrides templates; cwd
    // only as `root` on git ls-files.
    const optionEntries = (expr, callIndex, depth = 0) => {
      const text = expr.trim();
      if (depth > 2) return null;
      if (/^[A-Za-z_$][\w$]*$/.test(text)) {
        const rhs = provenanceRhs(text, callIndex);
        return rhs === null ? null
          : optionEntries(rhs, callIndex, depth + 1);
      }
      if (!text.startsWith('{') || !text.endsWith('}')) {
        return null;
      }
      const inner = text.slice(1, -1).trim();
      if (!inner) return [];
      const entries = [];
      for (const part of splitTop(inner)) {
        const entry = part.trim();
        if (!entry) continue;
        const spread = /^\.\.\.\s*([A-Za-z_$][\w$]*)$/
          .exec(entry);
        if (spread) {
          const rhs = provenanceRhs(spread[1], callIndex);
          const spreadEntries = rhs === null ? null
            : optionEntries(rhs, callIndex, depth + 1);
          if (!spreadEntries) return null;
          entries.push(...spreadEntries);
          continue;
        }
        const pair = /^(?:([A-Za-z_$][\w$]*)|(\u0001\d+\u0002))\s*:\s*([\s\S]+)$/
          .exec(entry);
        if (!pair) return null;
        const key = pair[1] || placeholderValue(pair[2]);
        if (!key) return null;
        entries.push([key, pair[3].trim()]);
      }
      return entries;
    };
    const validateEnv = (shape, value) => {
      // env replaces the child's whole environment, so a
      // PATH/SystemRoot override redirects even an exact
      // bare command. Only the two real templates stay:
      // process.env plus fixed TZ/LC_ALL (ps), or plus the
      // two named config paths (powershell config).
      const text = value.trim();
      if (!text.startsWith('{') || !text.endsWith('}')) {
        return false;
      }
      const parts = splitTop(text.slice(1, -1))
        .map((part) => part.trim()).filter(Boolean);
      if (!/^\.\.\.\s*process\s*\.\s*env$/.test(parts[0] || '')) {
        return false;
      }
      const overrides = parts.slice(1).map((part) => {
        const pair = /^([A-Za-z_$][\w$]*)\s*:\s*([\s\S]+)$/
          .exec(part);
        return pair ? [pair[1], pair[2].trim()] : null;
      });
      if (overrides.some((pair) => !pair)) return false;
      const byKey = new Map(overrides);
      if (byKey.size !== overrides.length) return false;
      if (shape === 'ps') {
        return overrides.length === 2 &&
          placeholderValue(byKey.get('TZ') || '') === 'UTC' &&
          placeholderValue(byKey.get('LC_ALL') || '') === 'C';
      }
      if (shape === 'powershell-config') {
        return overrides.length === 2 &&
          isIdent(byKey.get('PONYTAIL_CONFIG_SOURCE') || '',
            'source') &&
          isIdent(byKey.get('PONYTAIL_CONFIG_STAGE') || '',
            'staged');
      }
      return false;
    };
    const validateOptions = (fn, shape, args, callIndex) => {
      if (args.length > 3) {
        uninspected('spawns a child process via ' + fn +
          ' with uninspected extra arguments');
      }
      if (args.length < 3) return;
      const entries = optionEntries(args[2], callIndex);
      if (!entries) {
        uninspected('spawns a child process via ' + fn +
          ' with uninspected spawn options (shell/env/cwd ' +
          'cannot be verified)');
      }
      const seenKeys = new Set();
      for (const [key, value] of entries) {
        if (seenKeys.has(key)) {
          uninspected('spawns a child process via ' + fn +
            ' with a duplicate spawn option (' + key + ')');
        }
        seenKeys.add(key);
        const literal = placeholderValue(value);
        const ok =
          (key === 'shell' && value === 'false') ||
          (key === 'encoding' && literal === 'utf8') ||
          (key === 'stdio' &&
            (literal === 'pipe' || literal === 'ignore' ||
              (/^\[[\s\S]*\]$/.test(value) &&
                splitTop(value.slice(1, -1))
                  .map((part) => part.trim()).filter(Boolean)
                  .map((part) => placeholderValue(part))
                  .every((part) =>
                    part === 'pipe' || part === 'ignore')))) ||
          (key === 'timeout' && /^\d+$/.test(value)) ||
          (key === 'maxBuffer' &&
            /^\d+(?:\s*\*\s*\d+){0,2}$/.test(value)) ||
          (key === 'detached' && shape === 'execPath' &&
            (value === 'true' || value === 'false')) ||
          (key === 'windowsHide' &&
            shape === 'powershell-config' &&
            (value === 'true' || value === 'false')) ||
          (key === 'cwd' && shape === 'git-ls-files' &&
            isIdent(value, 'root')) ||
          (key === 'env' && validateEnv(shape, value));
        if (!ok) {
          uninspected('spawns a child process via ' + fn +
            ' with an uninspected spawn option (' + key +
            '); shell/env/cwd and other options are refused ' +
            'outside the allowlisted templates');
        }
      }
    };
    // Exact argv templates for the real vendored shapes.
    // Anything else — extra operands/flags after an
    // allowlisted subcommand, a variable script, cp with
    // -r/-f or other operands — is uninspected.
    const LEDGER_PS_SCRIPT =
      '(Get-Process -Id ${pid}).StartTime' +
      '.ToUniversalTime().ToString("o")';
    const CONFIG_PS_LINES = [
      "$ErrorActionPreference = 'Stop'",
      '$sections = [Security.AccessControl' +
        ".AccessControlSections]'Owner,Group,Access'",
      '$stage = $env:PONYTAIL_CONFIG_STAGE',
      '$expected = [IO.File]::GetAccessControl' +
        '($env:PONYTAIL_CONFIG_SOURCE, $sections)' +
        '.GetSecurityDescriptorSddlForm($sections)',
      '$copy = [IO.File]::GetAccessControl($stage, $sections)',
      'if ($copy.GetSecurityDescriptorSddlForm($sections)' +
        ' -cne $expected) {',
      '  $copy.SetSecurityDescriptorSddlForm($expected, $sections)',
      '  [IO.File]::SetAccessControl($stage, $copy)',
      '  if ([IO.File]::GetAccessControl($stage, $sections)' +
        '.GetSecurityDescriptorSddlForm($sections)' +
        " -cne $expected) { throw 'Config access rules " +
        "could not be preserved' }",
      '}',
    ];
    const isConfigScript = (name, callIndex) => {
      const rhs = provenanceRhs(name, callIndex);
      if (rhs === null) return false;
      const joined = /^\[([\s\S]*)\]\s*\.\s*join\s*\(\s*(\u0001\d+\u0002)\s*\)$/
        .exec(rhs);
      if (!joined ||
          placeholderValue(joined[2]) !== '\\n') return false;
      const lines = splitTop(joined[1])
        .map((part) => part.trim()).filter(Boolean)
        .map((part) => placeholderValue(part));
      return lines.length === CONFIG_PS_LINES.length &&
        lines.every((line, at) => line === CONFIG_PS_LINES[at]);
    };
    const literalAt = (elements, at, value) =>
      elements && placeholderValue(elements[at] || '') === value;
    const validateNamedCommand = (fn, command, args,
        callIndex) => {
      // Exact command spellings only: a bare name or the
      // one specific system path (/bin/cp). Basename-only
      // identity (/tmp/evil/git, ./cp, C:\\evil\\powershell
      // .exe, GIT, powershell without .exe) is refused —
      // it runs a different binary than the allowlist
      // names. Variable commands are resolved by their
      // provenance templates in validateChildCall and
      // arrive here as 'cp' / 'powershell-config'.
      const elements = argvElements(args);
      const refuseArgv = (what) => uninspected(
        'runs ' + what + ' with uninspected argv via ' + fn);
      if (command === 'git') {
        if (elements && elements.length === 1 &&
            literalAt(elements, 0, 'ls-files')) {
          validateOptions(fn, 'git-ls-files', args, callIndex);
          return;
        }
        if (elements && elements.length === 5 &&
            literalAt(elements, 0, '-C') &&
            isIdent(elements[1], 'root') &&
            literalAt(elements, 2, 'rev-parse') &&
            literalAt(elements, 3, '--path-format=absolute') &&
            literalAt(elements, 4, '--git-common-dir')) {
          validateOptions(fn, 'git-rev-parse', args, callIndex);
          return;
        }
        refuseArgv('git (only git ls-files and git -C root ' +
          'rev-parse --path-format=absolute --git-common-dir ' +
          'are allowlisted)');
      }
      if (command === 'ps') {
        if (elements && elements.length === 4 &&
            literalAt(elements, 0, '-o') &&
            literalAt(elements, 1, 'lstart=') &&
            literalAt(elements, 2, '-p') &&
            /^String\s*\(\s*pid\s*\)$/.test(elements[3])) {
          validateOptions(fn, 'ps', args, callIndex);
          return;
        }
        refuseArgv('ps (only ps -o lstart= -p String(pid) ' +
          'is allowlisted)');
      }
      if (command === 'cp' || command === '/bin/cp') {
        // cp is the one write-capable (destructive)
        // allowlisted tool: cp -p source staged overwrites
        // the staged config copy, preserving mode/owner/
        // ACLs. Disclosed in docs/vendor-ponytail.md; no
        // other flags or operands are allowlisted.
        if (elements && elements.length === 3 &&
            literalAt(elements, 0, '-p') &&
            isIdent(elements[1], 'source') &&
            isIdent(elements[2], 'staged')) {
          validateOptions(fn, 'cp', args, callIndex);
          return;
        }
        refuseArgv('cp (only cp -p source staged is ' +
          'allowlisted)');
      }
      if (command === 'powershell.exe') {
        // Ledger shape only: the fixed Get-Process start
        // -time template with ${pid} as its sole
        // interpolation. A dynamic/arbitrary script (a
        // variable, another template, a fixed literal
        // command) is refused.
        if (elements && elements.length === 4 &&
            literalAt(elements, 0, '-NoProfile') &&
            literalAt(elements, 1, '-NonInteractive') &&
            literalAt(elements, 2, '-Command') &&
            placeholderValue(elements[3]) === LEDGER_PS_SCRIPT) {
          validateOptions(fn, 'powershell-ledger', args,
            callIndex);
          return;
        }
        refuseArgv('powershell.exe (only the fixed ledger ' +
          'Get-Process template is allowlisted)');
      }
      if (command === 'powershell-config') {
        // Config shape only: SystemRoot powershell.exe
        // running the known ACL-preservation script whose
        // variable provenance is the exact literal-line
        // template above.
        if (elements && elements.length === 4 &&
            literalAt(elements, 0, '-NoProfile') &&
            literalAt(elements, 1, '-NonInteractive') &&
            literalAt(elements, 2, '-Command') &&
            /^[A-Za-z_$][\w$]*$/.test(elements[3]) &&
            isConfigScript(elements[3], callIndex)) {
          validateOptions(fn, 'powershell-config', args,
            callIndex);
          return;
        }
        refuseArgv('powershell (only the known config ACL ' +
          'script template is allowlisted)');
      }
      uninspected('spawns a child process by name via ' + fn +
        ' (' + command + ')');
    };
    const validateExecPathArgv = (fn, args, callIndex) => {
      const elements = argvElements(args);
      if (!elements || elements.length !== 1) {
        uninspected('spawns node via ' + fn +
          ' with unconstrained argv');
      }
      const first = elements[0];
      let script = null;
      const literal = placeholderValue(first);
      if (literal !== null) {
        if (/^(?:\.\/|\.\.\/)/.test(literal)) {
          script = path.resolve(path.dirname(resolved), literal);
        }
      } else {
        const joined = /^path\s*\.\s*(?:join|resolve)\s*\(([\s\S]*)\)$/
          .exec(first);
        if (joined) {
          const parts = splitTop(joined[1])
            .map((part) => part.trim());
          const values = parts.slice(1)
            .map((part) => placeholderValue(part));
          if (parts[0] === '__dirname' &&
              values.every((value) => value !== null)) {
            script = path.join(path.dirname(resolved), ...values);
          }
        } else {
          const concat = /^__dirname\s*\+\s*(\u0001\d+\u0002)$/
            .exec(first);
          const value = concat
            ? placeholderValue(concat[1]) : null;
          if (value && /^[\\/]/.test(value)) {
            script = path.join(path.dirname(resolved),
              '.' + value.replace(/\\/g, '/'));
          }
        }
      }
      if (!script || !/\.(?:js|mjs|cjs)$/.test(script) ||
          !script.startsWith(vendorRoot + path.sep)) {
        uninspected('spawns node via ' + fn +
          ' with an unconstrained script argument');
      }
      validateOptions(fn, 'execPath', args, callIndex);
      queue.push({ absolute: script,
        label: 'spawned by ' + relLabel });
    };
    const validateChildCall = (fn, argsText, callIndex) => {
      const args = splitTop(argsText).map((part) => part.trim());
      if (!args.length || !args[0]) {
        uninspected('spawns a child process via ' + fn +
          ' with no inspected command');
      }
      const first = args[0];
      if (/^process\s*\.\s*execPath$/.test(first)) {
        validateExecPathArgv(fn, args, callIndex);
        return;
      }
      const literal = placeholderValue(first);
      if (literal !== null) {
        if (['git', 'ps', 'cp', '/bin/cp', 'powershell.exe']
            .includes(literal)) {
          validateNamedCommand(fn, literal, args, callIndex);
          return;
        }
        uninspected('spawns a child process via ' + fn +
          ' with an unallowlisted command spelling (' +
          JSON.stringify(literal.slice(0, 80)) + ')');
      }
      if (/^[A-Za-z_$][\w$]*$/.test(first)) {
        const rhs = provenanceRhs(first, callIndex);
        // cp fallback: /bin/cp when present, else bare cp.
        // Both branches are exact spellings; any other
        // ternary/path.join/variable identity is refused.
        if (rhs !== null &&
            /^fs\s*\.\s*existsSync\s*\(\s*(\u0001\d+\u0002)\s*\)\s*\?\s*(\u0001\d+\u0002)\s*:\s*(\u0001\d+\u0002)$/
              .test(rhs)) {
          const parts = [...rhs.matchAll(/\u0001(\d+)\u0002/g)]
            .map((part) => strings[Number(part[1])]);
          if (parts[0] === '/bin/cp' && parts[1] === '/bin/cp' &&
              parts[2] === 'cp') {
            validateNamedCommand(fn, 'cp', args, callIndex);
            return;
          }
        }
        // Config powershell: the specific SystemRoot path.
        if (rhs !== null &&
            /^path\s*\.\s*join\s*\(\s*process\s*\.\s*env\s*\.\s*SystemRoot\s*,\s*(\u0001\d+\u0002)\s*,\s*(\u0001\d+\u0002)\s*,\s*(\u0001\d+\u0002)\s*,\s*(\u0001\d+\u0002)\s*\)$/
              .test(rhs)) {
          const parts = [...rhs.matchAll(/\u0001(\d+)\u0002/g)]
            .map((part) => strings[Number(part[1])]);
          if (parts.join('/') ===
              'System32/WindowsPowerShell/v1.0/powershell.exe') {
            validateNamedCommand(fn, 'powershell-config',
              args, callIndex);
            return;
          }
        }
      }
      uninspected('spawns a child process via ' + fn +
        ' with an unconstrained command');
    };
    const callNames = new Map(spawnFamily.map((fn) => [fn, fn]));
    for (const [alias, fn] of childAliases) {
      if (spawnFamily.includes(fn)) callNames.set(alias, fn);
    }
    const namePattern = [...callNames.keys()]
      .sort((a, b) => b.length - a.length).join('|');
    for (const match of code.matchAll(new RegExp(
        '(?<![\\w$])(' + namePattern +
        ')\\s*(?:\\?\\.)?\\s*\\(', 'g'))) {
      const before = code.slice(0, match.index)
        .replace(/\s+$/, '');
      const openIndex = match.index + match[0].length - 1;
      const { text, end } = callArgs(openIndex);
      const after = code.slice(end + 1).replace(/^\s+/, '');
      // A method/function definition named spawn/execFile is
      // not a child-process call.
      if (after.startsWith('{') &&
          (/(?:^|[{};,])$/.test(before) ||
            /\b(?:function|static|async|get|set)$/.test(before))) {
        continue;
      }
      validateChildCall(callNames.get(match[1]), text,
        match.index);
    }
    for (const match of code.matchAll(
        /\[\s*\u0001(\d+)\u0002\s*\]\s*(?:\?\.)?\s*\(/g)) {
      const fn = strings[Number(match[1])];
      if (!spawnFamily.includes(fn) ||
          !isMemberBracket(match.index)) continue;
      validateChildCall(fn, callArgs(
        match.index + match[0].length - 1).text, match.index);
    }
    // Mutating process.env (PATH/SystemRoot) or chdir
    // redirects an allowlisted bare command / its cwd
    // just as surely as a spawn env/cwd option.
    if (childProcess &&
        (/\bprocess\s*\.\s*env\s*(?:\.\s*[A-Za-z_$][\w$]*|\[[^\]]*\])\s*=(?![=>])/
          .test(code) ||
         /\bdelete\s+process\s*\.\s*env\b/.test(code) ||
         /\bprocess\s*\.\s*chdir\s*\(/.test(code))) {
      uninspected('mutates process.env or the working ' +
        'directory around a child process');
    }
    if (/\bshell\s*:\s*(?:true\b|\u0001)/.test(code) &&
        (childProcess || callNames.size > spawnFamily.length ||
          /\b(?:spawn|spawnSync|execFile|execFileSync)\b/
            .test(code))) {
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
      // execFileSync/spawn(process.execPath, [vendored
      // script]) hook spelling and the allowlisted named
      // tools; shell names and unconstrained argv are
      // refused above.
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
  // Malformed foreign entries warn once, from the Ponytail
  // install step below, not again from this pre-step.
  uninstallLoupeHooks(scope, { warnMalformedForeign: false });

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
    fail(error.message || String(error), installErrorExitCode(error));
  }
}

module.exports = { ensureVendor, maskVendorCode, parseTemplateCommand, installSkills, installPonytailAndConfigure, scrubbedSkillsEnv, isCmdSafePath, installErrorExitCode, PONYTAIL_HOOKS, PONYTAIL_TEMPLATE };
