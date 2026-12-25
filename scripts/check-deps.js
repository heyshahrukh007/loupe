#!/usr/bin/env node
'use strict';

// Fitness check (FF-1): Loupe has zero runtime dependencies and its
// scripts require Node builtins or relative modules only. This is a
// real repo check, not a self-test: it inspects package.json and
// every scripts/** and hooks/** code file (js/mjs/cjs/ts/mts/cts/
// jsx/tsx) require() specifier. Code-compiling reaches that would
// hide a load from this scan (eval/Function, string timers,
// constructor chains/calls, computed global access, node:vm,
// require.cache poisoning) are violations, and a relative load
// into node_modules or another unscanned code tree is not proven
// zero-dependency either.
//
//   node scripts/check-deps.js [--root <dir>] | --self-test
// Exit: 0 holds, 1 violated, 10 incomplete (zero/gap), 64 invalid.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { builtinModules } = require('node:module');
const { cliGate } = require('./lib');
const { parseJsonStrict } = require('./findings');

const BUILTINS = new Set(builtinModules.flatMap((name) =>
  [name, name.replace(/^node:/, ''),
    'node:' + name.replace(/^node:/, '')]));

// Comment/string/regex/template-aware specifier scan, so scanning
// sees code only: an apostrophe in a comment ("don't") or a quote
// inside a regex literal (/'/) must not flip quote parity and hide
// a later require, and a require spelled inside a string fixture
// is not a dependency. Comments are whitespace everywhere a
// specifier can hide behind one (require /*c*/ ('x'),
// require//c\n('x'), import x from/*c*/'x'), template
// interpolations are code (`${require('x')}`), and
// module.require('x') is a require. Control-flow parentheses
// (if/while/for/with/switch/catch) end in operator context, so a
// regex literal after them is not read as division. Identifiers
// may be \uXXXX-escaped (requ\u0069re), member access may be
// computed or optional (module['require'], module?.['require'],
// require?.('x'), require?.['resolve']('x'),
// process.mainModule.require) with string escapes decoded in
// member names (module['requ\u0069re'], module['\x72equire']),
// and an interpolated, concatenated or otherwise non-literal
// specifier — or a non-literal member name on a module/process/
// require base (module['requ'+'ire'], module[foo],
// process['main'+'Module'].require) — is captured as the
// NON_LITERAL marker, which checkDeps flags: a specifier this
// scan cannot read literally is not proven builtin/relative
// (member names also decode octal escapes: module['\162equire']
// is module.require). A loader used outside a recognized direct
// shape is NON_LITERAL too: a bare require reference ((require),
// (0, require), [require][0], require.call/apply, const r =
// require; only require('...'), require.resolve('...') and
// require.main are recognized), a parenthesized module/process
// base reaching a non-benign member ((module).require,
// ((module))['require'], (process).mainModule.require,
// (module?.require)('x')), and any createRequire identifier or
// member use (bare, m.createRequire, m['createRequire'],
// destructured or renamed) that is not an immediate factory
// call whose result is immediately called with a captured
// specifier — the variable a loader lands in is never tracked,
// so write plain require('node:...') instead. Loader reaches
// beyond require/import are captured the same way: new
// Worker('...')/SharedWorker, importScripts(...), global/
// globalThis.require (and .Worker/.importScripts), and
// import.meta.resolve('...') — a package specifier there is a
// dependency, a non-literal one is NON_LITERAL. Write a literal
// relative worker path instead of new Worker(new URL(...)).
// Specifiers are captured from the same scan.
const REGEX_ALLOWED_AFTER = new Set([
  'return', 'typeof', 'case', 'in', 'of', 'new', 'delete', 'void',
  'instanceof', 'yield', 'await', 'do', 'else', 'throw',
  'default', 'extends',
]);
const NON_LITERAL_SPECIFIER = '<non-literal specifier>';
const CONTROL_PAREN_KEYWORDS = new Set([
  'if', 'while', 'for', 'with', 'switch', 'catch',
]);
function scanSpecifiers(text) {
  const specs = [];
  // Member positions (word or '[' index) of a createRequire
  // member already captured by scanLoaderChain lookahead, so
  // the main scan walking past it does not capture twice.
  const handledFactoryAt = new Set();
  // Members a parenthesized module/process base may reach
  // without reaching a loader: (module).exports, (process).env.
  const BENIGN_PAREN_MEMBERS = {
    module: new Set(['exports', 'filename', 'id', 'path', 'paths',
      'loaded']),
    process: new Set(['env', 'argv', 'cwd', 'exit', 'exitCode',
      'platform', 'arch', 'version', 'versions', 'pid', 'ppid',
      'stdout', 'stderr', 'stdin', 'nextTick', 'hrtime',
      'memoryUsage', 'uptime', 'title', 'execPath', 'on', 'once',
      'off', 'emit', 'kill', 'umask', 'features', 'config',
      'release', 'allowedNodeEnvironmentFlags']),
  };
  const skipWsComments = (start) => {
    let i = start;
    for (;;) {
      while (i < text.length && /\s/.test(text[i])) i += 1;
      if (text.startsWith('//', i)) {
        const end = text.indexOf('\n', i);
        i = end === -1 ? text.length : end;
        continue;
      }
      if (text.startsWith('/*', i)) {
        const end = text.indexOf('*/', i + 2);
        i = end === -1 ? text.length : end + 2;
        continue;
      }
      return i;
    }
  };
  // Read an identifier at start, decoding \uXXXX / \u{...}
  // escapes (requ\u0069re is require). Returns { name, end }.
  const readWord = (start) => {
    let name = '';
    let j = start;
    while (j < text.length) {
      const char = text[j];
      if (/[A-Za-z_$]/.test(char) || (name && /[0-9]/.test(char))) {
        name += char;
        j += 1;
        continue;
      }
      if (char === '\\' && text[j + 1] === 'u') {
        const braced = /^\\u\{([0-9a-fA-F]+)\}/.exec(text.slice(j));
        const plain = /^\\u([0-9a-fA-F]{4})/.exec(text.slice(j));
        const match = braced || plain;
        if (match) {
          const code = parseInt(match[1], 16);
          // \u{110000} is not a code point: not an identifier
          // character, and never an uncaught RangeError.
          if (code > 0x10ffff) break;
          const decoded = String.fromCodePoint(code);
          if (!/[A-Za-z_$]/.test(decoded) &&
              !(name && /[0-9]/.test(decoded))) break;
          name += decoded;
          j += match[0].length;
          continue;
        }
      }
      break;
    }
    return name ? { name, end: j } : null;
  };
  // text[start] is the opening quote. Returns { value, end } for a
  // literal string/template, or { interpolated: true, end } where
  // end is just past the first ${ of a template.
  const readString = (start) => {
    const quote = text[start];
    let value = '';
    let j = start + 1;
    while (j < text.length) {
      const char = text[j];
      if (char === '\\') {
        // Decode string escapes so a member name spelled
        // 'requ\u0069re' / '\x72equire' reads as require.
        const esc = text[j + 1] || '';
        const hex = esc === 'x'
          ? /^\\x([0-9a-fA-F]{2})/.exec(text.slice(j))
          : esc === 'u'
            ? (/^\\u\{([0-9a-fA-F]+)\}/.exec(text.slice(j)) ||
               /^\\u([0-9a-fA-F]{4})/.exec(text.slice(j)))
            : null;
        if (hex) {
          const code = parseInt(hex[1], 16);
          value += code <= 0x10ffff
            ? String.fromCodePoint(code) : '\uFFFD';
          j += hex[0].length;
          continue;
        }
        // Legacy octal escapes decode too ('\162equire').
        const octal = /^[0-7]{1,3}/.exec(text.slice(j + 1));
        if (octal && esc >= '0' && esc <= '7') {
          const digits = esc <= '3' ? octal[0] : octal[0].slice(0, 2);
          value += String.fromCharCode(parseInt(digits, 8));
          j += 1 + digits.length;
          continue;
        }
        if (esc === '\n') { j += 2; continue; } // line continuation
        value += { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f',
          v: '\v', 0: '\0' }[esc] ?? esc;
        j += 2;
        continue;
      }
      if (char === quote) return { value, end: j + 1 };
      if (quote === '`' && char === '$' && text[j + 1] === '{') {
        return { interpolated: true, end: j + 2 };
      }
      if (char === '\n' && quote !== '`') return { end: j };
      value += char;
      j += 1;
    }
    return { end: j };
  };
  // Scan code from start; with stopAtBrace, stop after the matching
  // } of a template interpolation. Returns the index past the
  // scanned code. prev tracks whether a '/' opens a regex literal
  // ('operator') or divides ('value').
  const scanCode = (start, stopAtBrace) => {
    let i = start;
    let prev = 'operator';
    let braceDepth = 0;
    const parenStack = [];
    const contextStack = [];
    const braceStack = [];
    let pendingExprBody = false;
    const moduleAliases = new Set();
    let pendingControlParen = false;
    const skipBack = (pos) => {
      let j = pos;
      for (;;) {
        while (j >= 0 && /\s/.test(text[j])) j -= 1;
        if (j >= 1 && text[j] === '/' && text[j - 1] === '*') {
          const open = text.lastIndexOf('/*', j - 1);
          if (open === -1) break;
          j = open - 1;
          continue;
        }
        break;
      }
      return j;
    };
    // Is the value spanning start..end in an alias position
    // (assigned, returned, yielded, thrown, stored) rather than
    // compared, used as an object key, or passed as a call
    // argument? The loader variable is never tracked, so an
    // aliased loader-bearing value is flagged.
    // Known copy/storage callees alias like spread. Receiver
    // must be the known global (myLib.assign is the general
    // call-argument residual); storage methods (push/add/set)
    // store on any receiver.
    const knownCallee = (rawText) => {
      let calleeText = rawText
        .replace(/\\u\{([0-9a-fA-F]+)\}/g,
          (m, hex) => String.fromCodePoint(parseInt(hex, 16)))
        .replace(/\\u([0-9a-fA-F]{4})/g,
          (m, hex) => String.fromCharCode(parseInt(hex, 16)))
        .replace(/\[\s*['"`]([A-Za-z]+)['"`]\s*\+\s*['"`]([A-Za-z]+)['"`]\s*\]/g,
          '.$1$2')
        .replace(/\[\s*['"`]([A-Za-z]+)['"`]\s*\]/g, '.$1');
      if (/(?:^|[^\w$.]|globalThis\.|global\.)Object\s*\.\s*(assign|create|freeze|seal|setPrototypeOf|preventExtensions)\s*\)?\s*\.\s*(call|apply|bind)(\(|$)/
          .test(calleeText)) return true;
      if (/\.\s*(push|unshift|add|set|splice|fill|concat)\s*(?:\?\.)?\s*\)?$/
          .test(calleeText)) return true;
      if (/\.\s*(push|unshift|add|set|splice|fill)\s*\)?\s*\.\s*(call|apply|bind)(\(|$)/
          .test(calleeText)) return true;
      const receiver = /(?:^|[^\w$.]|globalThis\.|global\.)(Object|Promise|Array|Map|Proxy|Reflect)\s*(?:\?\.)?\s*\.\s*([A-Za-z_$][\w$]*)\s*(?:\?\.)?\s*\)?$/
        .exec(calleeText);
      if (receiver) {
        const byReceiver = {
          Object: ['assign', 'create', 'freeze', 'seal',
            'setPrototypeOf', 'preventExtensions', 'entries',
            'values', 'fromEntries', 'groupBy',
            'getOwnPropertyDescriptor', 'defineProperty',
            'defineProperties',
            'getOwnPropertyDescriptors'],
          Promise: ['resolve', 'reject'],
          Array: ['from', 'of', 'fromAsync'],
          Map: ['groupBy'],
          Proxy: ['revocable'],
          Reflect: ['defineProperty', 'setPrototypeOf', 'set',
            'deleteProperty'],
        };
        return byReceiver[receiver[1]].includes(receiver[2]);
      }
      return /(?:^|[\s(=,:[!&|?])(Proxy|Set|WeakRef|Array)\s*\)?$/
        .test(calleeText);
    };
    const aliasPosition = (start, end) => {
      const before = skipBack(start - 1);
      const prevChar = before >= 0 ? text[before] : '';
      const nextAt = skipWsComments(end);
      // ?? is an aliasing operator like ||; a lone ? is ternary.
      const nextChar = text[nextAt] === '?' &&
          text[nextAt + 1] === '?' ? '|' : (text[nextAt] || '');
      if (prevChar === '=' && before > 0 &&
          '=!<>'.includes(text[before - 1])) return false;
      if (prevChar === '(') {
        const bb = skipBack(before - 1);
        if (bb > 0 && text[bb] === '=' &&
            '=!<>'.includes(text[bb - 1])) return false;
      }
      const innermost = contextStack[contextStack.length - 1];
      if ((prevChar === '(' || prevChar === ',') && innermost &&
          innermost.kind === '(' && innermost.call) {
        // Known copy/passthrough callees alias like spread:
        // Object.assign({}, module), Object.create(module),
        // new Proxy(module, {}), Array.from(module.children).
        if (prevChar === '(') {
          return knownCallee(text
            .slice(Math.max(0, before - 4096), before)
            .replace(/\/\*[\s\S]*?\*\//g, ' ')
            .replace(/\/\/[^\n]*/g, ' ')
            .replace(/\s+$/, ''));
        }
        let depth = 0;
        for (let j = before - 1; j >= 0 && before - j < 8192;
            j -= 1) {
          const ch = text[j];
          if (ch === ')' || ch === ']' || ch === '}') depth += 1;
          else if (ch === '(' || ch === '[' || ch === '{') {
            if (depth === 0) {
              if (ch === '(') {
                if (knownCallee(text
                    .slice(Math.max(0, j - 4096), j)
                    .replace(/\/\*[\s\S]*?\*\//g, ' ')
                    .replace(/\/\/[^\n]*/g, ' ')
                    .replace(/\s+$/, ''))) return true;
              }
              break;
            }
            depth -= 1;
          }
        }
        return false;
      }
      if (prevChar === ',') {
        // Call argument after a jumped-over call scan
        // (module.constructor._load('x', module)): scan back
        // for the unmatched '(' and check it is a call.
        let depth = 0;
        for (let j = before - 1; j >= 0 && before - j < 8192;
            j -= 1) {
          const ch = text[j];
          if (ch === ')' || ch === ']' || ch === '}') depth += 1;
          else if (ch === '(' || ch === '[' || ch === '{') {
            if (depth === 0) {
              if (ch === '(') {
                const bb = skipBack(j - 1);
                if (bb >= 0 && /[A-Za-z0-9_$.)\]]/.test(text[bb])) {
                  return false;
                }
              }
              break;
            }
            depth -= 1;
          }
        }
      }
      const beforeText = text
        .slice(Math.max(0, start - 4096), start)
        .replace(/\/\*[\s\S]*?\*\//g, ' ')
        .replace(/\/\/[^\n]*/g, ' ')
        .slice(-80);
      if (/(?:^|[^A-Za-z0-9_$])(typeof|void|delete)\s*\(?\s*$/
          .test(beforeText)) return false;
      if (/\.\.\.\s*$/.test(beforeText) &&
          ';,)]}|&:'.includes(nextChar)) return true;
      const keyword =
        /(?:^|[^A-Za-z0-9_$])(return|yield\*?|await|throw|default|case|extends|of)\s*$/
          .test(beforeText) || /=>\s*$/.test(beforeText);
      if (keyword && ';,)]}|&:'.includes(nextChar)) return true;
      if (nextChar === '{' &&
          /(?:^|[^A-Za-z0-9_$])extends\s*$/.test(beforeText)) {
        return true;
      }
      if (prevChar === '?' && nextChar === ':') return true;
      if (prevChar === '{' &&
          (nextChar === '}' || nextChar === ',')) return true;
      if (nextChar === ':' &&
          (prevChar === '{' || prevChar === ',')) return false;
      return Boolean(prevChar) &&
        '=[(?:,|&!'.includes(prevChar) &&
        ';,)]}|&:'.includes(nextChar);
    };
    // Capture a literal specifier at quoteAt; returns
    // { end, value } (value undefined when non-literal), scanning
    // interpolations as code. An interpolated template or a
    // concatenated literal ('ev' + 'il') is not a literal
    // specifier: flag it.
    const captureValueAt = (quoteAt) => {
      const read = readString(quoteAt);
      if (read.value !== undefined) {
        if (text[skipWsComments(read.end)] === '+') {
          specs.push(NON_LITERAL_SPECIFIER);
          return { end: read.end }; // keep scanning the concatenation
        }
        specs.push(read.value);
        return { end: read.end, value: read.value };
      }
      if (read.interpolated) {
        specs.push(NON_LITERAL_SPECIFIER);
        return { end: scanTemplate(quoteAt) };
      }
      return { end: read.end };
    };
    const captureAt = (quoteAt) => captureValueAt(quoteAt).end;
    const scanTemplate = (quoteAt) => {
      let j = quoteAt + 1;
      while (j < text.length) {
        if (text[j] === '\\') { j += 2; continue; }
        if (text[j] === '`') return j + 1;
        if (text[j] === '$' && text[j + 1] === '{') {
          j = scanCode(j + 2, true);
          continue;
        }
        j += 1;
      }
      return j;
    };
    // Index of the ')' matching the '(' the scan is inside
    // (start is just past that '('), or of the ')' at start's
    // own level; -1 when unbalanced. Strings, templates and
    // comments are skipped whole.
    const findCloseParen = (start) => {
      let depth = 0;
      let j = start;
      while (j < text.length) {
        const char = text[j];
        if (text.startsWith('//', j) || text.startsWith('/*', j)) {
          j = skipWsComments(j);
          continue;
        }
        if (char === "'" || char === '"') {
          j = readString(j).end;
          continue;
        }
        if (char === '`') { j = scanTemplate(j); continue; }
        if (char === '(' || char === '[' || char === '{') depth += 1;
        else if (char === ')' || char === ']' || char === '}') {
          if (depth === 0) return char === ')' ? j : -1;
          depth -= 1;
        }
        j += 1;
      }
      return -1;
    };
    // One member access at start: .name, ?.name, ['name'],
    // ?.['name'], ["name"] or [`name`] (string escapes decoded).
    // Returns { name, end }, { nonLiteral: true, end } where end
    // is the computed expression start (the caller flags it when
    // the base is sensitive and keeps scanning the expression as
    // code), or null when there is no member access.
    const readMember = (start) => {
      let j = skipWsComments(start);
      let computed = false;
      if (text[j] === '?' && text[j + 1] === '.') {
        if (text[j + 2] === '[') { computed = true; j += 2; }
        else j += 2;
      } else if (text[j] === '.') j += 1;
      else if (text[j] === '[') computed = true;
      else return null;
      if (computed) {
        const quoteAt = skipWsComments(j + 1);
        if (text[quoteAt] === "'" || text[quoteAt] === '"' ||
            text[quoteAt] === '`') {
          const read = readString(quoteAt);
          if (read.value !== undefined) {
            const close = skipWsComments(read.end);
            if (text[close] === ']') {
              return { name: read.value, end: close + 1, start: j };
            }
          }
        }
        return { nonLiteral: true, end: j + 1, start: j };
      }
      const wordAt = skipWsComments(j);
      const member = readWord(wordAt);
      return member
        ? { name: member.name, end: member.end, start: wordAt }
        : null;
    };
    // A createRequire factory call whose '(' is at/after
    // afterWord (optional ?. first): createRequire(__filename)
    // returns a loader, so an immediate call's specifier is
    // captured and any other use of the factory result is
    // NON_LITERAL. Lookahead only — the main scan still walks
    // the argument code. Returns true when the shape matched.
    const scanFactoryCall = (afterWord) => {
      let j = skipWsComments(afterWord);
      if (text[j] === '?' && text[j + 1] === '.') {
        j = skipWsComments(j + 2);
      }
      if (text[j] !== '(') return false;
      const close = findCloseParen(j + 1);
      if (close === -1) return false;
      let k = skipWsComments(close + 1);
      if (text[k] === '?' && text[k + 1] === '.') {
        k = skipWsComments(k + 2);
      }
      if (text[k] !== '(') {
        specs.push(NON_LITERAL_SPECIFIER);
        return true;
      }
      const argAt = skipWsComments(k + 1);
      if (text[argAt] === "'" || text[argAt] === '"' ||
          text[argAt] === '`') captureAt(argAt);
      else if (text[argAt] !== ')') specs.push(NON_LITERAL_SPECIFIER);
      return true;
    };
    // After a captured require/import specifier (captureEnd is
    // just past the specifier string, inside the call): a
    // .createRequire member on the result is a loader factory —
    // require('node:module').createRequire(__filename)('evil')
    // captures 'evil'. A non-literal member on a node:module /
    // module result could spell createRequire: flag it.
    const scanLoaderChain = (captureEnd, specValue) => {
      const close = findCloseParen(captureEnd);
      if (close === -1) return;
      if (specValue === 'node:module' || specValue === 'module') {
        // const m = require('node:module') / const {_load} = ...
        const beforeText = text.slice(Math.max(0, captureEnd - 8192), captureEnd);
        const alias = /(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*\(?\s*(?:await\s+)?\(?\s*(?:require|import)\s*\(\s*$/
          .exec(beforeText.slice(0, beforeText.lastIndexOf(
            specValue) - 1)) ||
          /\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s*$/
            .exec(beforeText.slice(0,
              beforeText.lastIndexOf(specValue) - 1));
        if (alias) moduleAliases.add(alias[1]);
        const destructure = /\{([^}]*)\}\s*(?:=\s*\(?\s*(?:await\s+)?\(?\s*(?:require|import)\s*\(|from)\s*['"`]$/
          .exec(beforeText.slice(0,
            beforeText.lastIndexOf(specValue)));
        if (destructure) {
          if (/\b(_load|register|registerHooks)\b/
              .test(destructure[1])) {
            specs.push(NON_LITERAL_SPECIFIER);
          }
          const moduleClass = /\bModule\s*(?::\s*([A-Za-z_$][\w$]*))?/
            .exec(destructure[1]);
          if (moduleClass) {
            moduleAliases.add(moduleClass[1] || 'Module');
          }
        }
      }
      let memberAt = close + 1;
      let parenAt = skipWsComments(memberAt);
      while (text[parenAt] === ')') {
        parenAt = skipWsComments(parenAt + 1);
      }
      const member = readMember(parenAt);
      if (!member) return;
      if (member.nonLiteral) {
        if (specValue === 'node:module' || specValue === 'module') {
          specs.push(NON_LITERAL_SPECIFIER);
        }
        return;
      }
      if (member.name === 'createRequire') {
        handledFactoryAt.add(member.start);
        if (!scanFactoryCall(member.end)) {
          specs.push(NON_LITERAL_SPECIFIER);
        }
        return;
      }
      if (specValue === 'node:module' || specValue === 'module') {
        // require('node:module')._load('evil', ...) /
        // .Module._load(...) / .register('evil') load too.
        let target = member;
        // Walk Module/default/prototype hops:
        // require('node:module').Module.prototype.require.call(...)
        for (let hops = 0; ['Module', 'default', 'prototype']
            .includes(target.name) && hops < 8; hops += 1) {
          const follow = readMember(target.end);
          if (!follow) break;
          if (follow.nonLiteral) {
            specs.push(NON_LITERAL_SPECIFIER);
            return;
          }
          target = follow;
        }
        if (['require', '_load', 'register', 'registerHooks']
            .includes(target.name)) {
          const end = scanCall(target.end, false);
          if (end === null) specs.push(NON_LITERAL_SPECIFIER);
        } else if (['_extensions', '_cache', '_pathCache',
            'globalPaths'].includes(target.name)) {
          specs.push(NON_LITERAL_SPECIFIER);
        }
      }
    };
    // After require/import/module.require: optional .resolve
    // (any member spelling; a non-literal member name on the
    // require base is flagged), optional ?. , then a
    // parenthesised literal specifier. Returns continue index
    // or null when the shape is not a specifier call. A
    // non-literal argument is flagged, not skipped.
    const scanCall = (afterWord, allowResolve) => {
      let j = skipWsComments(afterWord);
      if (allowResolve) {
        const member = readMember(j);
        if (member && member.nonLiteral) {
          specs.push(NON_LITERAL_SPECIFIER);
          return member.end; // keep scanning the expression
        }
        if (member && member.name === 'resolve') {
          const paths = readMember(member.end);
          if (paths && paths.name === 'paths') {
            return paths.end; // resolve.paths is a read
          }
          j = skipWsComments(member.end);
        }
      }
      if (text[j] === '?' && text[j + 1] === '.') {
        j = skipWsComments(j + 2);
      }
      if (text[j] !== '(') return null;
      j = skipWsComments(j + 1);
      if (text[j] === "'" || text[j] === '"' || text[j] === '`') {
        const captured = captureValueAt(j);
        scanLoaderChain(captured.end, captured.value);
        return captured.end;
      }
      if (text[j] === '[') {
        // AMD dependency array: require(['evil'], cb) loads
        // every literal in the array; a non-literal element is
        // a specifier this scan cannot read.
        let argAt = skipWsComments(j + 1);
        while (argAt < text.length && text[argAt] !== ']') {
          if (text[argAt] === "'" || text[argAt] === '"' ||
              text[argAt] === '`') {
            argAt = captureAt(argAt);
          } else {
            specs.push(NON_LITERAL_SPECIFIER);
            break;
          }
          argAt = skipWsComments(argAt);
          if (text[argAt] === ',') {
            argAt = skipWsComments(argAt + 1);
          } else break;
        }
        return argAt;
      }
      if (text[j] !== ')') specs.push(NON_LITERAL_SPECIFIER);
      return j; // keep scanning the argument code
    };
    // A computed createRequire member on any base
    // (m['createRequire'](__filename)('x')): capture an
    // immediate factory+loader call, flag any other use.
    // Returns continue index or null when not that member.
    const scanComputedFactory = (at) => {
      const member = readMember(at);
      if (member && member.nonLiteral) {
        // m['create' + 'Require'](...): a computed member whose
        // expression spells loader fragments is flagged.
        const expr = text.slice(member.end, member.end + 2000);
        const close = expr.indexOf(']');
        const inside = (close === -1 ? expr : expr.slice(0, close))
          .replace(/\/\*[\s\S]*?\*\//g, ' ');
        const decode = (raw) => raw
          .replace(/\\u\{([0-9a-fA-F]+)\}/g,
            (m, hex) => String.fromCodePoint(parseInt(hex, 16)))
          .replace(/\\u([0-9a-fA-F]{4})/g,
            (m, hex) => String.fromCharCode(parseInt(hex, 16)))
          .replace(/\\x([0-9a-fA-F]{2})/g,
            (m, hex) => String.fromCharCode(parseInt(hex, 16)))
          .replace(/\\([0-7]{1,3})/g,
            (m, oct) => String.fromCharCode(parseInt(oct, 8)));
        const fragments = [...inside.matchAll(
          /['"`]([A-Za-z0-9\\{} ]*)['"`]/g)]
          .map((m) => decode(m[1]));
        if (/['"`](?:create|Require|require)['"`]/.test(inside) ||
            fragments.join('').includes('createRequire') ||
            fragments.join('').trim() === 'createRequire' ||
            fragments.join('') === 'require') {
          specs.push(NON_LITERAL_SPECIFIER);
          return member.end;
        }
        return null;
      }
      if (!member || member.name !== 'createRequire' ||
          handledFactoryAt.has(member.start)) return null;
      if (!scanFactoryCall(member.end)) {
        specs.push(NON_LITERAL_SPECIFIER);
      }
      return member.end;
    };
    // Exec siblings of eval/Function: a string timer compiles its
    // argument (setTimeout('evil()', 0), also member/computed and
    // parenthesized-string forms), x.constructor.constructor is
    // the Function constructor reached without naming it, a plain
    // x.constructor(...) call is the same reach one hop earlier
    // ((() => {}).constructor('...')() and f.constructor('...')
    // for a declared f were clean), and the node:vm entry points
    // compile code this scan cannot see. A .constructor call is
    // flagged whatever the base: on a function it compiles code,
    // on a class it throws without new, and the benign reads
    // (obj.constructor.name, ===, .prototype) stay clean. Write
    // the class name directly instead of new x.constructor().
    const stringTimerCall = (afterName) => {
      let j = skipWsComments(afterName);
      if (text[j] === '?' && text[j + 1] === '.') {
        j = skipWsComments(j + 2);
      }
      if (text[j] !== '(') return false;
      j = skipWsComments(j + 1);
      while (text[j] === '(') j = skipWsComments(j + 1);
      return text[j] === "'" || text[j] === '"' || text[j] === '`';
    };
    const constructorReach = (afterName) => {
      const follow = readMember(afterName);
      if (follow) {
        // .constructor.constructor / .constructor[computed] is
        // the chain; .constructor.call/apply/bind extracts the
        // callable itself. Other members (.name, .prototype)
        // are reads.
        return follow.nonLiteral ||
          ['constructor', 'call', 'apply', 'bind']
            .includes(follow.name);
      }
      // Immediate call shape: .constructor(...), ?.(), or a
      // tagged template .constructor`...`.
      let j = skipWsComments(afterName);
      if (text[j] === '?' && text[j + 1] === '.') {
        j = skipWsComments(j + 2);
      }
      return text[j] === '(' || text[j] === '`';
    };
    while (i < text.length) {
      const char = text[i];
      if (/\s/.test(char)) { i += 1; continue; }
      if (text.startsWith('//', i) || text.startsWith('/*', i)) {
        i = skipWsComments(i);
        continue;
      }
      if (char !== '(' && !/[A-Za-z_$\\]/.test(char)) {
        pendingControlParen = false;
      }
      if (char === '{') {
        braceDepth += 1;
        contextStack.push({ kind: '{' });
        // Object literal / class-or-function expression body:
        // the closing } is a value, so a following / divides.
        braceStack.push(pendingExprBody || prev === 'operator'
          ? 'expr' : 'block');
        pendingExprBody = false;
        prev = 'operator'; i += 1; continue;
      }
      if (char === '}') {
        if (stopAtBrace && braceDepth === 0) return i + 1;
        braceDepth = Math.max(0, braceDepth - 1);
        if (contextStack.length &&
            contextStack[contextStack.length - 1].kind === '{') {
          contextStack.pop();
        }
        prev = braceStack.pop() === 'expr' ? 'value' : 'operator';
        i += 1;
        continue;
      }
      if (char === '(') {
        if (prev === 'operator') {
          // Grouping paren (not a call): (f.constructor)('...')
          // calls the constructor value. Cheap guard first so
          // ordinary parens do not pay a close-paren scan.
          const ctorAt = text.indexOf('constructor', i);
          if (ctorAt !== -1 && ctorAt - i < 1024 &&
              !/[;{}]/.test(text.slice(i, ctorAt))) {
            const close = findCloseParen(i + 1);
            if (close !== -1 &&
                /(?:\.|\?\.)constructor\s*\)*$/
                  .test(text.slice(i + 1, close).trimEnd()) ||
                (close !== -1 &&
                 /\[\s*['"`]constructor['"`]\s*\]\s*\)*$/
                   .test(text.slice(i + 1, close).trimEnd()))) {
              let j = skipWsComments(close + 1);
              if (text[j] === '?' && text[j + 1] === '.') {
                j = skipWsComments(j + 2);
              }
              const follow = readMember(close + 1);
              if (text[j] === '(' || text[j] === '`' ||
                  (follow && ['call', 'apply', 'bind']
                    .includes(follow.name))) {
                specs.push(NON_LITERAL_SPECIFIER);
              }
            }
          }
        }
        contextStack.push({ kind: '(',
          call: prev === 'value' ||
            text.slice(Math.max(0, i - 2), i) === '?.' });
        parenStack.push(pendingControlParen);
        pendingControlParen = false;
        prev = 'operator';
        i += 1;
        continue;
      }
      if (char === ')') {
        // A control-flow paren (if (a) /'/...) ends in operator
        // context: a following / opens a regex, not division.
        if (contextStack.length &&
            contextStack[contextStack.length - 1].kind === '(') {
          contextStack.pop();
        }
        prev = parenStack.pop() ? 'operator' : 'value';
        i += 1;
        continue;
      }
      if (char === "'" || char === '"' || char === '`') {
        const read = readString(i);
        // Destructured computed factory key, any fragment split:
        // { ['createRequire']: cr }, { ['c' + 'reateRequire']: cr },
        // { [`create` + `Require`]: cr },
        // { ['createRequire'.slice(0)]: cr } — the factory lands
        // under an untracked name.
        if (read.value !== undefined &&
            'createRequire'.startsWith(read.value.trim())) {
          let value = read.value;
          let pos = skipWsComments(read.end);
          for (;;) {
            if (text[pos] === '+') {
              const next = skipWsComments(pos + 1);
              if (text[next] !== "'" && text[next] !== '"' &&
                  text[next] !== '`') break;
              const part = readString(next);
              if (part.value === undefined) break;
              value += part.value;
              pos = skipWsComments(part.end);
              continue;
            }
            if (value.trim() === 'createRequire') {
              // Identity-preserving continuations:
              // .slice(0)/.substring(0)/.trim()/.replace(..),
              // ?? 'x', ('createRequire'), ['createRequire'][0].
              if (text[pos] === '.') {
                const member = readMember(pos);
                if (member && !member.nonLiteral) {
                  const open = skipWsComments(member.end);
                  if (text[open] === '(') {
                    const closeParen = findCloseParen(open + 1);
                    if (closeParen !== -1) {
                      pos = skipWsComments(closeParen + 1);
                      continue;
                    }
                  }
                }
              }
              if (text[pos] === '?' && text[pos + 1] === '?') {
                const next = skipWsComments(pos + 2);
                if (text[next] === "'" || text[next] === '"' ||
                    text[next] === '`') {
                  pos = skipWsComments(readString(next).end);
                  continue;
                }
              }
              if (text[pos] === ')') {
                pos = skipWsComments(pos + 1);
                continue;
              }
              if (text[pos] === '[') {
                const closeBracket = text.indexOf(']', pos);
                if (closeBracket !== -1 &&
                    /^\[\s*\d+\s*\]$/
                      .test(text.slice(pos, closeBracket + 1))) {
                  pos = skipWsComments(closeBracket + 1);
                  continue;
                }
              }
            }
            break;
          }
          if (value.trim() === 'createRequire' &&
              text[pos] === ']' &&
              text[skipWsComments(pos + 1)] === ':') {
            specs.push(NON_LITERAL_SPECIFIER);
          }
        }
        i = char === '`' ? scanTemplate(i) : read.end;
        prev = 'value';
        continue;
      }
      if (char === '/') {
        if (prev === 'operator' ||
            text.slice(Math.max(0, i - 3), i) === '...') {
          // Regex literal: consume to the closing /, honouring
          // escapes and character classes, then flags.
          let j = i + 1;
          let inClass = false;
          while (j < text.length && text[j] !== '\n') {
            if (text[j] === '\\') { j += 2; continue; }
            if (text[j] === '[') inClass = true;
            else if (text[j] === ']') inClass = false;
            else if (text[j] === '/' && !inClass) { j += 1; break; }
            j += 1;
          }
          while (j < text.length && /[a-z]/i.test(text[j])) j += 1;
          i = j;
          prev = 'value';
        } else {
          i += text[i + 1] === '=' ? 2 : 1; // division
          prev = 'operator';
        }
        continue;
      }
      if (prev === 'value' &&
          (char === '[' || text.startsWith('?.[', i))) {
        const computed = readMember(i);
        if (computed && !computed.nonLiteral) {
          if ((computed.name === 'constructor' &&
               constructorReach(computed.end)) ||
              (['setTimeout', 'setInterval'].includes(computed.name) &&
               stringTimerCall(computed.end)) ||
              ['runInNewContext', 'runInThisContext', 'runInContext',
                'compileFunction'].includes(computed.name)) {
            specs.push(NON_LITERAL_SPECIFIER);
          }
        }
        const end = scanComputedFactory(i);
        if (end !== null) { i = end; prev = 'value'; continue; }
      }
      const word = readWord(i);
      if (word) {
        const name = word.name;
        const after = word.end;
        if ((name === 'class' || name === 'function' ||
            name === 'async') && prev === 'operator') {
          pendingExprBody = true;
        }
        const memberAccess = (prev === 'dot' ||
            text[i - 1] === '#') &&
          !text.slice(Math.max(0, i - 4096), i)
            .replace(/\/\*[\s\S]*?\*\//g, ' ')
            .replace(/\/\/[^\n]*/g, ' ')
            .replace(/\s+$/, '').endsWith('...');
        // for await (...) is still a control paren: await must
        // not clear the pending flag the for set.
        if (!(name === 'await' && pendingControlParen)) {
          pendingControlParen = !memberAccess &&
            CONTROL_PAREN_KEYWORDS.has(name);
        }
        if (!memberAccess &&
            (name === 'module' || name === 'process' ||
             name === 'globalThis' || name === 'global' ||
             name === 'window' || name === 'self')) {
          // module.require, module['require'],
          // process.mainModule.require (any member spelling).
          const chain = [];
          let cursor = after;
          let nonLiteralAt = null;
          for (;;) {
            const member = readMember(cursor);
            if (!member) break;
            if (member.nonLiteral) { nonLiteralAt = member; break; }
            chain.push(member.name);
            cursor = member.end;
            if (chain.length > 1000) break;
          }
          if ((name === 'globalThis' || name === 'global' ||
               name === 'window' || name === 'self') &&
              !chain.length && !nonLiteralAt) {
            // (globalThis).process — paren-transparent base.
            let j = skipWsComments(cursor);
            let closed = 0;
            while (text[j] === ')') {
              closed += 1;
              j = skipWsComments(j + 1);
            }
            const member = closed ? readMember(j) : null;
            if (member && (member.nonLiteral ||
                ['eval', 'Function'].includes(member.name))) {
              // (global)['ev' + 'al'] / (globalThis).eval: a
              // computed or eval/Function member behind parens is
              // still a code-compiling reach.
              specs.push(NON_LITERAL_SPECIFIER);
            }
            if (member && !member.nonLiteral &&
                ['require', 'requirejs', 'importShim', 'Worker',
                  'SharedWorker', 'importScripts']
                  .includes(member.name)) {
              // (globalThis).require('evil'): loader behind parens.
              const end = scanCall(member.end,
                member.name === 'require');
              if (end === null) specs.push(NON_LITERAL_SPECIFIER);
            }
            if (member && !member.nonLiteral &&
                member.name === 'process') {
              chain.push('process');
              cursor = member.end;
              for (;;) {
                const follow = readMember(cursor);
                if (!follow) break;
                if (follow.nonLiteral) {
                  nonLiteralAt = follow;
                  break;
                }
                chain.push(follow.name);
                cursor = follow.end;
              }
            }
          }
          let baseName = name;
          if (name === 'globalThis' || name === 'global' ||
              name === 'window' || name === 'self') {
            if (['require', 'requirejs', 'importShim', 'Worker',
                  'SharedWorker', 'importScripts']
                  .includes(chain[0])) {
              // globalThis.require('evil') is a loader call, not
              // window.requirejs(['evil'], cb) and
              // window.importShim('evil') likewise: AMD and
              // es-module-shims loaders under the global object.
              // a benign global read: capture its specifier
              // (bare reference is NON_LITERAL).
              const end = scanCall(cursor, chain[0] === 'require');
              if (end === null) specs.push(NON_LITERAL_SPECIFIER);
              chain.length = 0;
              nonLiteralAt = null;
              baseName = null;
            } else if (['eval', 'Function'].includes(chain[0]) ||
                (chain[0] === 'Reflect' &&
                 ['get', 'apply', 'construct'].includes(chain[1])) ||
                // global['ev' + 'al'] / global[foo]: a computed
                // member directly on the global object can spell
                // eval/Function/process; it is never proven benign.
                // window/self are loader bases only for literal
                // loader members (window.require): a local
                // variable named window (window[at]) is ordinary
                // code, not the browser global.
                (nonLiteralAt && chain.length === 0 &&
                 name !== 'window' && name !== 'self')) {
              specs.push(NON_LITERAL_SPECIFIER);
            }
            // globalThis.process is the process base.
            if (chain[0] !== 'process') {
              chain.length = 0;
              nonLiteralAt = null;
              baseName = null;
            } else {
              chain.shift();
              baseName = 'process';
            }
          }
          if (baseName && nonLiteralAt) {
            // A non-literal member name directly on the base, or
            // where require/mainModule/resolve could sit, could
            // spell the loader: flag it. Deeper non-literal
            // members (process.env[foo], module.exports[foo])
            // are ordinary code and fall through unscanned here.
            const sensitivePosition = chain.length === 0 ||
              (baseName === 'module' && chain[0] === 'require' &&
                chain.length === 1) ||
              (baseName === 'process' && chain[0] === 'mainModule' &&
                chain.length <= 2) ||
              // module.children[0].require: a computed index
              // into a loader-bearing member is sensitive too.
              chain.some((memberName) =>
                ['parent', 'children', 'constructor',
                  'mainModule', 'require'].includes(memberName));
            const afterIndex = nonLiteralAt
              ? /^[^\]]*\]\s*\.\s*(filename|id|path|paths|loaded|exports|length)\b/
                  .test(text.slice(nonLiteralAt.end,
                    nonLiteralAt.end + 40))
              : false;
            if (sensitivePosition && !afterIndex) {
              specs.push(NON_LITERAL_SPECIFIER);
              i = nonLiteralAt.end;
              prev = 'operator';
              continue;
            }
          }
          const isRequireChain = baseName && (
            (baseName === 'module' && chain[0] === 'require') ||
            (baseName === 'process' && chain[0] === 'mainModule' &&
              chain[1] === 'require'));
          if (isRequireChain) {
            const end = scanCall(cursor, true);
            if (end !== null) { i = end; prev = 'value'; continue; }
            // Bare loader reference: (module?.require)('x'),
            // const r = module.require — not a direct call.
            specs.push(NON_LITERAL_SPECIFIER);
          } else if (chain.length && (() => {
            // (module.parent).require('x'): a loader member
            // after closing parens is still a loader chain.
            let at = skipWsComments(cursor);
            let closed = 0;
            while (text[at] === ')') {
              closed += 1;
              at = skipWsComments(at + 1);
            }
            if (!closed) return false;
            const follow = readMember(at);
            return follow && (follow.nonLiteral ||
              ['require', '_load', 'createRequire',
                'mainModule'].includes(follow.name));
          })()) {
            specs.push(NON_LITERAL_SPECIFIER);
          } else if (baseName === 'process' &&
              ['dlopen', 'binding', '_linkedBinding', 'internalBinding']
                .includes(chain[0])) {
            specs.push(NON_LITERAL_SPECIFIER);
          } else if (chain.includes('require') ||
              chain.includes('_load') ||
              (chain.includes('register') &&
               chain.some((memberName) =>
                 ['constructor', 'mainModule', 'parent',
                   'children'].includes(memberName)))) {
            // Loader-bearing member chain: require.main.require,
            // module.parent.require, module.children[0].require,
            // process.mainModule.parent.require,
            // module.constructor._load — capture the specifier.
            const end = scanCall(cursor, true);
            if (end !== null) { i = end; prev = 'value'; continue; }
            specs.push(NON_LITERAL_SPECIFIER);
          } else if (baseName === 'process' &&
              chain.length === 1 && chain[0] === 'mainModule') {
            // process.mainModule === module is a comparison;
            // any other bare use aliases the loader.
            const afterChain = text.slice(cursor, cursor + 8)
              .replace(/^\s+/, '');
            if (!/^(===|!==|==|!=)/.test(afterChain)) {
              specs.push(NON_LITERAL_SPECIFIER);
            }
          } else if (baseName && !nonLiteralAt) {
            // Parenthesized base member: (module).require,
            // ((module))['require'], (process).mainModule —
            // benign members ((module).exports, (process).env)
            // pass; anything else could reach the loader.
            let j = skipWsComments(cursor);
            let parens = 0;
            while (text[j] === ')') {
              parens += 1;
              j = skipWsComments(j + 1);
            }
            const member = parens && !chain.length
              ? readMember(j) : null;
            if (member && (member.nonLiteral ||
                !BENIGN_PAREN_MEMBERS[baseName].has(member.name))) {
              // (module).children.length is a benign read; only
              // a loader-bearing terminal or loader follow flags.
              let benignRead = false;
              if (member.name === 'parent' ||
                  member.name === 'children') {
                let followCursor = member.end;
                let lastName = member.name;
                let loaderFollow = false;
                for (;;) {
                  const follow = readMember(followCursor);
                  if (!follow) break;
                  if (follow.nonLiteral) {
                    // children[0].filename: index then benign
                    // terminal is a read.
                    const rest = text.slice(follow.end,
                      follow.end + 40);
                    const indexed =
                      /^[^\]]*\]\s*\.\s*(filename|id|path|paths|loaded|exports|length)\b/
                        .exec(rest);
                    if (indexed) {
                      lastName = indexed[1];
                      followCursor = follow.end;
                    } else {
                      loaderFollow = true;
                    }
                    break;
                  }
                  if (['require', '_load', 'createRequire',
                      'mainModule'].includes(follow.name)) {
                    loaderFollow = true;
                    break;
                  }
                  lastName = follow.name;
                  followCursor = follow.end;
                }
                benignRead = !loaderFollow &&
                  ['length', 'filename', 'id', 'path', 'paths',
                    'loaded', 'exports', 'map', 'filter',
                    'forEach', 'some', 'every', 'reduce']
                    .includes(lastName) &&
                  lastName !== member.name;
                if (benignRead && ['map', 'filter', 'forEach',
                    'some', 'every', 'reduce'].includes(lastName)) {
                  const cbOpen = skipWsComments(followCursor);
                  if (text[cbOpen] === '(') {
                    const cbClose = findCloseParen(cbOpen + 1);
                    const body = cbClose === -1 ? ''
                      : text.slice(cbOpen + 1, cbClose);
                    if (/(?:\.|\[\s*['"`])(require|_load|parent|children|constructor|mainModule)\b/
                        .test(body)) benignRead = false;
                  }
                }
              }
              if (!benignRead) specs.push(NON_LITERAL_SPECIFIER);
            } else if (member) {
              let followCursor = member.end;
              for (;;) {
                const follow = readMember(followCursor);
                if (!follow) break;
                if (follow.nonLiteral ||
                    ['require', '_load', 'createRequire',
                      'mainModule'].includes(follow.name)) {
                  specs.push(NON_LITERAL_SPECIFIER);
                  break;
                }
                followCursor = follow.end;
              }
            } else {
              // Aliased base or loader-bearing member:
              // const m = module; const p = module.parent;
              // const c = module.constructor; return module;
              // { m: module }; [0, module]; () => module;
              // const m = ((module)); — the variable it lands
              // in is never tracked. Comparisons
              // (require.main === module), object keys, and
              // call arguments stay clean.
              const last = chain[chain.length - 1];
              const iterationMethod = ['map', 'filter', 'forEach',
                'some', 'every', 'reduce', 'reduceRight', 'find',
                'findLast', 'findIndex', 'findLastIndex', 'flatMap']
                .includes(last);
              let benignTerminal = ['exports', 'filename', 'id',
                'path', 'paths', 'loaded', 'env', 'length',
                'includes', 'indexOf', 'join'].includes(last);
              let iterationLoader = false;
              if (iterationMethod) {
                // Benign only when the callback neither reaches
                // a loader nor returns the element itself:
                // children.map(c => c.id) is a read;
                // children.map(c => c.require('x')) is not.
                const cbOpen = skipWsComments(cursor);
                if (text[cbOpen] === '(') {
                  const cbClose = findCloseParen(cbOpen + 1);
                  const body = cbClose === -1 ? ''
                    : text.slice(cbOpen + 1, cbClose);
                  const paramsMatch =
                    /^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*=>/.exec(body) ||
                    /(?:function\s*\w*\s*|async\s+)?\(\s*([^)]*)\)/.exec(body);
                  const params = paramsMatch
                    ? paramsMatch[1].split(',').map((part) =>
                        part.trim().split(/[=\s]/)[0])
                        .filter(Boolean)
                    : [];
                  const elementParam =
                    (last === 'reduce' || last === 'reduceRight')
                      ? params[1] : params[0];
                  const decodedBody = body
                    .replace(/\\u\{([0-9a-fA-F]+)\}/g,
                      (m, hex) =>
                        String.fromCodePoint(parseInt(hex, 16)))
                    .replace(/\\u([0-9a-fA-F]{4})/g,
                      (m, hex) =>
                        String.fromCharCode(parseInt(hex, 16)));
                  const benignContinuation =
                    '(?![\\w$.]|\\?\\.|===|!==|==|!=|\\[|\\s+(?:in|instanceof)\\b)';
                  const arrowAt = decodedBody.indexOf('=>');
                  const bodyTail = arrowAt === -1 ? decodedBody
                    : decodedBody.slice(arrowAt + 2);
                  const returnsElement = elementParam &&
                    (new RegExp(
                      '(?<![\\w$.])' + elementParam +
                      benignContinuation).test(bodyTail) ||
                     new RegExp(
                      'return\\s+\\(?\\s*\\[?\\s*\\(?\\s*\\{?\\s*' +
                      elementParam + benignContinuation +
                      '|\\{[^}]*[:=]\\s*' + elementParam +
                      benignContinuation +
                      '|(?<![\\w$.])[A-Za-z_$][\\w$]*\\s*=(?!=)\\s*' +
                      elementParam + benignContinuation)
                      .test(decodedBody));
                  const identifierCallback =
                    /^\s*[A-Za-z_$][\w$]*\s*$/.test(body);
                  iterationLoader = Boolean(returnsElement) ||
                    identifierCallback ||
                    /(?:\.|\[\s*['"`])(require|_load|parent|children|constructor|mainModule)\b/
                      .test(decodedBody);
                  benignTerminal = !iterationLoader;
                }
              }
              const loaderBearing = !chain.length ||
                (chain.some((memberName) =>
                  ['parent', 'children', 'constructor',
                    'mainModule'].includes(memberName)) &&
                 !benignTerminal);
              // module.children.at(0).require('x'): a call on a
              // loader-bearing chain, then a loader member.
              let callEnd = cursor;
              const openAt = skipWsComments(cursor);
              if (loaderBearing && chain.length &&
                  text[openAt] === '(') {
                const closeParen = findCloseParen(openAt + 1);
                if (closeParen !== -1) {
                  callEnd = closeParen + 1;
                  const follow = readMember(callEnd);
                  if (follow && (follow.nonLiteral ||
                      ['require', '_load'].includes(follow.name))) {
                    if (!follow.nonLiteral) {
                      const end = scanCall(follow.end, true);
                      if (end === null) {
                        specs.push(NON_LITERAL_SPECIFIER);
                      }
                    } else {
                      specs.push(NON_LITERAL_SPECIFIER);
                    }
                  }
                }
              }
              if (iterationLoader) {
                specs.push(NON_LITERAL_SPECIFIER);
              } else if (chain.some((memberName) =>
                  ['parent', 'children', 'constructor',
                    'mainModule'].includes(memberName))) {
                // Walk members/calls/indexes after the chain:
                // children.filter(...).at(0).require,
                // children.values().next().value.require.
                // A benign terminal read stays clean.
                let walk = cursor;
                let sawCall = false;
                for (let hops = 0; hops < 32; hops += 1) {
                  const at = skipWsComments(walk);
                  if (text[at] === '(') {
                    const closeParen = findCloseParen(at + 1);
                    if (closeParen === -1) break;
                    sawCall = true;
                    walk = closeParen + 1;
                    continue;
                  }
                  const follow = readMember(at);
                  if (!follow) break;
                  if (follow.nonLiteral) {
                    const rest = text.slice(follow.end,
                      follow.end + 40);
                    if (/^[^\]]*\]\s*(\.\s*(filename|id|path|paths|loaded|exports|length)\b|;|\)|,|$|&&|\|\|)/
                        .test(rest)) break;
                    if (sawCall) {
                      specs.push(NON_LITERAL_SPECIFIER);
                    }
                    break;
                  }
                  if (['require', '_load'].includes(follow.name)) {
                    const end = scanCall(follow.end, true);
                    if (end === null) {
                      specs.push(NON_LITERAL_SPECIFIER);
                    }
                    break;
                  }
                  if (['filename', 'id', 'path', 'paths',
                      'loaded', 'exports', 'length']
                      .includes(follow.name)) break;
                  if (['map', 'filter', 'forEach', 'some',
                      'every', 'reduce', 'reduceRight', 'find',
                      'findLast', 'flatMap'].includes(follow.name)) {
                    // Chained iteration: filter(...).map(c=>c)
                    const cbOpen = skipWsComments(follow.end);
                    if (text[cbOpen] === '(') {
                      const cbClose = findCloseParen(cbOpen + 1);
                      const body = cbClose === -1 ? ''
                        : text.slice(cbOpen + 1, cbClose);
                      const paramMatch =
                        /^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*=>/.exec(body) ||
                        /\(\s*([A-Za-z_$][\w$]*)/.exec(body);
                      const param = paramMatch && paramMatch[1];
                      if (/^\s*[A-Za-z_$][\w$]*\s*$/.test(body) ||
                          (param && new RegExp(
                            '=>\\s*\\(?\\s*\\[?\\s*\\(?\\s*\\{?\\s*' +
                            param + '(?![\\w$.]|\\?\\.|===|!==|==|!=|\\[)' +
                            '|\\{[^}]*[:=]\\s*' + param +
                            '(?![\\w$.])').test(body)) ||
                          /(?:\.|\[\s*['"`])(require|_load|parent|children|constructor|mainModule)\b/
                            .test(body)) {
                        specs.push(NON_LITERAL_SPECIFIER);
                      }
                    }
                  }
                  walk = follow.end;
                }
              }
              const tamper = (chain.some((memberName) =>
                  ['paths', 'children', 'globalPaths']
                    .includes(memberName)) &&
                (['push', 'unshift', 'splice', 'fill', 'pop', 'shift',
                    'sort', 'reverse', 'copyWithin']
                    .includes(last) ||
                 /^\s*(\[[^\]]*\]\s*)?(?:\?\?|\|\||&&|[+\-*/%])?=(?![=>])/
                   .test(text.slice(cursor, cursor + 200)) ||
                 /^\s*(\+\+|--)/.test(text.slice(cursor,
                   cursor + 20)))) ||
                (chain.includes('constructor') &&
                 chain.some((memberName) =>
                   ['_extensions', 'registerHooks', 'wrap',
                     '_cache', '_pathCache', '_compile', 'load',
                     '_resolveFilename', '_findPath',
                     '_nodeModulePaths', '_resolveLookupPaths']
                    .includes(memberName))) ||
                (['parent', 'filename', 'id', 'loaded', 'path']
                    .includes(last) &&
                 /^\s*(?:\?\?|\|\||&&|[+\-*/%])?=(?![=>])/
                   .test(text.slice(cursor, cursor + 20)) ||
                 /^\s*(\+\+|--)/.test(text.slice(cursor,
                   cursor + 20))) ||
                (['exports', 'children', 'paths', 'parent'].includes(last) &&
                 /\bdelete\s*$/.test(text
                   .slice(Math.max(0, i - 20), i)));
              const iteratorExtract = /^\s*(?:\.\s*(?:values|entries)\s*)?\(\s*\)\s*\.\s*next\s*\(\s*\)\s*\.\s*value\s*(?:\[\s*1\s*\])?/
                .exec(text.slice(cursor, cursor + 200));
              if (iteratorExtract &&
                  aliasPosition(i, cursor + iteratorExtract[0].length)) {
                specs.push(NON_LITERAL_SPECIFIER);
              } else if (tamper) specs.push(NON_LITERAL_SPECIFIER);
              else if (['find', 'findLast', 'filter']
                  .includes(last) &&
                  chain.some((memberName) =>
                    ['parent', 'children', 'constructor',
                      'mainModule'].includes(memberName))) {
                const cbOpen = skipWsComments(cursor);
                if (text[cbOpen] === '(') {
                  const cbClose = findCloseParen(cbOpen + 1);
                  const cbBody = cbClose === -1 ? ''
                    : text.slice(cbOpen + 1, cbClose);
                  if (cbClose !== -1 &&
                      (/=>\s*(?:true|1|'[^']*'|"[^"]*"|\[\]|\(\{\}\)|!!)/.test(cbBody) ||
                       /^\s*[A-Za-z_$][\w$]*\s*$/.test(cbBody) ||
                       iterationLoader) &&
                      aliasPosition(i, cbClose + 1)) {
                    specs.push(NON_LITERAL_SPECIFIER);
                  }
                }
              } else if (loaderBearing &&
                  aliasPosition(i, callEnd)) {
                specs.push(NON_LITERAL_SPECIFIER);
              }
            }
          }
        }
        // System.import('evil') (SystemJS) and AMD
        // define(['evil'], factory) / define('name', ['evil'], f)
        // load packages outside require/import: capture their
        // specifiers like a require. A define with no dependency
        // array (define(factory), define({})) loads nothing.
        if (!memberAccess &&
            (name === 'System' || name === 'SystemJS')) {
          const member = readMember(after);
          if (member && (member.nonLiteral ||
              member.name === 'import')) {
            if (member.nonLiteral) {
              specs.push(NON_LITERAL_SPECIFIER);
            } else {
              const end = scanCall(member.end, false);
              if (end === null) specs.push(NON_LITERAL_SPECIFIER);
            }
          }
        }
        if (!memberAccess && name === 'define') {
          let j = skipWsComments(after);
          if (text[j] === '?' && text[j + 1] === '.') {
            j = skipWsComments(j + 2);
          }
          if (text[j] === '(') {
            let argAt = skipWsComments(j + 1);
            if (text[argAt] === "'" || text[argAt] === '"' ||
                text[argAt] === '`') {
              // define('name', [...], factory): the name is not
              // a dependency; the following array is.
              argAt = skipWsComments(readString(argAt).end);
              if (text[argAt] === ',') {
                argAt = skipWsComments(argAt + 1);
              }
            }
            if (text[argAt] === '[') {
              let elemAt = skipWsComments(argAt + 1);
              while (elemAt < text.length && text[elemAt] !== ']') {
                if (text[elemAt] === "'" || text[elemAt] === '"' ||
                    text[elemAt] === '`') {
                  elemAt = captureAt(elemAt);
                } else {
                  specs.push(NON_LITERAL_SPECIFIER);
                  break;
                }
                elemAt = skipWsComments(elemAt);
                if (text[elemAt] === ',') {
                  elemAt = skipWsComments(elemAt + 1);
                } else break;
              }
            }
          }
        }
        // requirejs(['evil'], cb) / requirejs('evil') is the AMD
        // loader under its other name; requirejs.config paths
        // redirect loads this scan cannot see.
        if (!memberAccess && name === 'requirejs') {
          const member = readMember(after);
          if (member) {
            specs.push(NON_LITERAL_SPECIFIER);
          } else {
            const end = scanCall(after, false);
            if (end === null) specs.push(NON_LITERAL_SPECIFIER);
          }
        }
        // importShim('evil') (es-module-shims) is a dynamic
        // import under another name; importShim.resolve too.
        if (!memberAccess && name === 'importShim') {
          const member = readMember(after);
          if (member && member.name === 'resolve') {
            const end = scanCall(member.end, false);
            if (end === null) specs.push(NON_LITERAL_SPECIFIER);
          } else if (member) {
            specs.push(NON_LITERAL_SPECIFIER);
          } else {
            const end = scanCall(after, false);
            if (end === null) specs.push(NON_LITERAL_SPECIFIER);
          }
        }
        // navigator['serviceWorker'].register('evil.js'): the
        // computed spelling hides the serviceWorker word. The
        // dotted spelling is captured by the handler below, so
        // only the computed form is handled here (no double
        // capture).
        if (!memberAccess && name === 'navigator') {
          const member = readMember(after);
          if (member && member.nonLiteral) {
            specs.push(NON_LITERAL_SPECIFIER);
          } else if (member && member.name === 'serviceWorker' &&
              text[member.start] === '[') {
            const register = readMember(member.end);
            if (register && (register.nonLiteral ||
                register.name === 'register')) {
              if (register.nonLiteral) {
                specs.push(NON_LITERAL_SPECIFIER);
              } else {
                const end = scanCall(register.end, false);
                if (end === null) {
                  specs.push(NON_LITERAL_SPECIFIER);
                }
              }
            }
          }
        }
        // navigator.serviceWorker.register('evil.js') loads a
        // worker script outside require/import.
        if (name === 'serviceWorker') {
          const member = readMember(after);
          if (member && (member.nonLiteral ||
              member.name === 'register')) {
            if (member.nonLiteral) {
              specs.push(NON_LITERAL_SPECIFIER);
            } else {
              const end = scanCall(member.end, false);
              if (end === null) specs.push(NON_LITERAL_SPECIFIER);
            }
          }
        }
        // Worker/importScripts load code outside require/import:
        // new Worker('evil-pkg') and importScripts('evil') are
        // dependency reaches. Capture literal specifiers (every
        // importScripts argument); a non-literal argument is
        // NON_LITERAL via scanCall.
        if ((name === 'Worker' || name === 'SharedWorker') &&
            /\bnew\s+(?:[A-Za-z_$][\w$]*\s*(?:\?\.)?\.\s*)?$/
              .test(text.slice(Math.max(0, i - 128), i))) {
          const end = scanCall(after, false);
          if (end === null) specs.push(NON_LITERAL_SPECIFIER);
        }
        if (name === 'importScripts') {
          let j = skipWsComments(after);
          if (text[j] === '?' && text[j + 1] === '.') {
            j = skipWsComments(j + 2);
          }
          if (text[j] === '(') {
            // Capture each literal argument; any non-literal
            // argument is a loader reach this scan cannot read.
            let argAt = skipWsComments(j + 1);
            while (argAt < text.length && text[argAt] !== ')') {
              if (text[argAt] === "'" || text[argAt] === '"' ||
                  text[argAt] === '`') {
                argAt = captureAt(argAt);
              } else {
                specs.push(NON_LITERAL_SPECIFIER);
                break;
              }
              argAt = skipWsComments(argAt);
              if (text[argAt] === ',') {
                argAt = skipWsComments(argAt + 1);
              } else break;
            }
          } else {
            specs.push(NON_LITERAL_SPECIFIER);
          }
        }
        // eval / Function compile code this scan cannot see
        // (eval("require('evil')"), Function('return require')()):
        // presence in a script defeats the zero-dependency proof,
        // so it is NON_LITERAL. Member forms on the global object
        // (globalThis.eval) are caught in the global chain above
        // via the same names; a bare identifier is the direct form.
        if (!memberAccess && (name === 'eval' || name === 'Function')) {
          specs.push(NON_LITERAL_SPECIFIER);
        }
        if (['setTimeout', 'setInterval'].includes(name) &&
            stringTimerCall(after)) {
          specs.push(NON_LITERAL_SPECIFIER);
        }
        if (memberAccess && name === 'constructor' &&
            constructorReach(after)) {
          specs.push(NON_LITERAL_SPECIFIER);
        }
        if (['runInNewContext', 'runInThisContext', 'runInContext',
              'compileFunction'].includes(name) ||
            (memberAccess && name === 'Script' &&
             /(?:^|[^\w$])vm\s*(?:\?\.)?\.\s*$/
               .test(text.slice(Math.max(0, i - 32), i)))) {
          specs.push(NON_LITERAL_SPECIFIER);
        }
        // Reflect.get(module, 'require').call(...) extracts the
        // loader reflectively; Reflect.apply/construct can invoke
        // an extracted loader. Flag those reflective reaches.
        if (!memberAccess && name === 'Reflect') {
          const member = readMember(after);
          if (member && (member.nonLiteral ||
              ['get', 'apply', 'construct'].includes(member.name))) {
            specs.push(NON_LITERAL_SPECIFIER);
          }
        }
        // Module.prototype.require.call(module, 'evil'): the
        // Module class (imported or named) reaching require/_load
        // through prototype/default hops is a loader reach.
        if (!memberAccess && name === 'Module' &&
            !moduleAliases.has(name)) {
          let member = readMember(after);
          let hops = 0;
          while (member && !member.nonLiteral &&
              ['Module', 'default', 'prototype'].includes(member.name) &&
              hops < 8) {
            member = readMember(member.end);
            hops += 1;
          }
          if (member && (member.nonLiteral ||
              ['require', '_load', 'createRequire']
                .includes(member.name))) {
            if (!member.nonLiteral && member.name !== 'createRequire') {
              const end = scanCall(member.end, true);
              if (end === null) specs.push(NON_LITERAL_SPECIFIER);
            } else {
              specs.push(NON_LITERAL_SPECIFIER);
            }
          }
        }
        if (name === 'createRequire' &&
            !handledFactoryAt.has(i)) {
          // Any createRequire identifier/member use (bare,
          // m.createRequire, destructured or renamed): capture
          // an immediate factory+loader call's specifier, flag
          // every other use — the factory variable is untracked.
          if (!scanFactoryCall(after)) {
            specs.push(NON_LITERAL_SPECIFIER);
          }
        }
        if (!memberAccess && moduleAliases.has(name)) {
          const destructureFrom =
            /\{\s*Module\s*:\s*\{([^}]*)\}\s*\}\s*=\s*\(?\s*$/
              .exec(text.slice(Math.max(0, i - 8192), i)) ||
            /\{([^}]*)\}\s*=\s*\(?\s*$/.exec(text.slice(Math.max(0, i - 8192), i));
          if (destructureFrom &&
              /\b(_load|register|registerHooks)\b/
                .test(destructureFrom[1])) {
            specs.push(NON_LITERAL_SPECIFIER);
          }
          const moduleFrom = destructureFrom &&
            /\bModule\s*(?::\s*([A-Za-z_$][\w$]*))?/
              .exec(destructureFrom[1]);
          if (moduleFrom) {
            moduleAliases.add(moduleFrom[1] || 'Module');
          }
        }
        if (!memberAccess && moduleAliases.has(name) &&
            !new RegExp('function\\s*\\w*\\s*\\([^)]*\\b' +
              name + '\\b[^)]*\\)\\s*\\{[^}]*$')
              .test(text.slice(Math.max(0, i - 8192), i))) {
          let member = readMember(after);
          // Walk Module/default/prototype hops:
          // Module.prototype.require.call(...) reaches the loader.
          for (let hops = 0; member && !member.nonLiteral &&
              ['Module', 'default', 'prototype'].includes(member.name) &&
              hops < 8; hops += 1) {
            const follow = readMember(member.end);
            if (!follow) break;
            member = follow;
          }
          if (member && member.nonLiteral) {
            specs.push(NON_LITERAL_SPECIFIER);
          }
          if (member && ['require', '_load', 'register', 'registerHooks',
              '_extensions', '_cache', '_pathCache', 'globalPaths',
              '_compile', 'load', '_resolveFilename', '_findPath',
              '_nodeModulePaths', '_resolveLookupPaths', 'wrap',
              'builtinModules']
              .includes(member.name)) {
            const end = scanCall(member.end, false);
            if (end === null) specs.push(NON_LITERAL_SPECIFIER);
          } else if (member && member.name === 'createRequire' &&
              !handledFactoryAt.has(member.start)) {
            handledFactoryAt.add(member.start);
            if (!scanFactoryCall(member.end)) {
              specs.push(NON_LITERAL_SPECIFIER);
            }
          }
        }
        if (!memberAccess && (name === 'require' || name === 'import')) {
          const end = scanCall(after, name === 'require');
          if (end !== null) { i = end; prev = 'value'; continue; }
          if (name === 'require') {
            // Bare require reference ((require)('x'),
            // (0, require)('x'), [require][0]('x'),
            // require.call/apply, const r = require): only
            // require.main (also parenthesized) is recognized
            // besides the direct/resolve calls above.
            let j = skipWsComments(after);
            while (text[j] === ')') j = skipWsComments(j + 1);
            const member = readMember(j);
            if (member && ['cache', 'extensions']
                .includes(member.name) &&
                !aliasPosition(i, member.end) &&
                // Poisoning writes through any member/index chain:
                // require.cache.x = ..., require.cache['x'].exports
                // = ..., require.extensions['.js'] = ..., x++.
                // Comparisons (===, ==, <=) stay reads.
                !/^\s*(?:\[(?:[^\[\]]|\[[^\]]*\])*\]|\??\.\s*[A-Za-z_$][\w$]*)*\s*(?:\+\+|--|(?:\?\?|\|\||&&|[+\-*/%&|^])?=(?![=>]))/
                  .test(text.slice(member.end, member.end + 1000)) &&
                !/(?:\bdelete|\+\+|--)\s*$/.test(text
                  .slice(Math.max(0, i - 20), i))) {
              // Object.keys(require.cache) is a read.
            } else if (!member || member.name !== 'main') {
              specs.push(NON_LITERAL_SPECIFIER);
            } else {
              // require.main.require('x') is a loader call, not
              // the recognized require.main value; walk the whole
              // chain (require.main.parent.require,
              // require.main.children[0].require,
              // require.main.constructor._load) and skip closing
              // parens ((require.main).require).
              let cursor = member.end;
              const followChain = [];
              let loaderFound = false;
              for (let hops = 0; hops < 1000; hops += 1) {
                let at = skipWsComments(cursor);
                while (text[at] === ')') at = skipWsComments(at + 1);
                const follow = readMember(at);
                if (!follow) break;
                if (follow.nonLiteral) {
                  specs.push(NON_LITERAL_SPECIFIER);
                  loaderFound = true;
                  break;
                }
                if (follow.name === 'require' ||
                    follow.name === '_load') {
                  const end = scanCall(follow.end, true);
                  if (end === null) {
                    specs.push(NON_LITERAL_SPECIFIER);
                  }
                  loaderFound = true;
                  break;
                }
                followChain.push(follow.name);
                cursor = follow.end;
                const openAt = skipWsComments(cursor);
                if (text[openAt] === '(' &&
                    followChain.some((memberName) =>
                      ['parent', 'children', 'constructor']
                        .includes(memberName))) {
                  const closeParen = findCloseParen(openAt + 1);
                  if (closeParen !== -1) {
                    cursor = closeParen + 1;
                    const afterCall = readMember(cursor);
                    if (afterCall && (afterCall.nonLiteral ||
                        ['require', '_load']
                          .includes(afterCall.name))) {
                      if (!afterCall.nonLiteral) {
                        const end = scanCall(afterCall.end, true);
                        if (end === null) {
                          specs.push(NON_LITERAL_SPECIFIER);
                        }
                      } else {
                        specs.push(NON_LITERAL_SPECIFIER);
                      }
                      loaderFound = true;
                      break;
                    }
                  }
                }
              }
              if (!loaderFound) {
                // const m = require.main; / require.main.parent
                // aliased — untracked loader-bearing value.
                // require.main === module and
                // require.main.filename stay clean.
                const last = followChain[followChain.length - 1];
                const loaderBearing = !followChain.length ||
                  (followChain.some((memberName) =>
                    ['parent', 'children', 'constructor']
                      .includes(memberName)) &&
                   !['filename', 'exports', 'id', 'path', 'paths',
                     'loaded'].includes(last));
                if (loaderBearing && aliasPosition(i, cursor)) {
                  specs.push(NON_LITERAL_SPECIFIER);
                }
              }
            }
          }
          if (name === 'import') {
            // import.meta.resolve('evil-pkg') resolves a package
            // without importing it: capture the specifier.
            // import.meta.url stays a clean read; a non-literal
            // member on import.meta could spell resolve.
            const meta = readMember(after);
            if (meta && !meta.nonLiteral && meta.name === 'meta') {
              const follow = readMember(meta.end);
              if (follow && (follow.nonLiteral ||
                  follow.name === 'resolve')) {
                if (follow.nonLiteral) {
                  specs.push(NON_LITERAL_SPECIFIER);
                } else {
                  const end = scanCall(follow.end, false);
                  if (end === null) {
                    specs.push(NON_LITERAL_SPECIFIER);
                  }
                }
              }
            }
            // Side-effect import: import /*c*/ 'spec'
            const quoteAt = skipWsComments(after);
            if (text[quoteAt] === "'" || text[quoteAt] === '"' ||
                text[quoteAt] === '`') {
              i = captureAt(quoteAt);
              prev = 'value';
              continue;
            }
          }
        }
        if (!memberAccess && name === 'from') {
          // Static import/export-from: from /*c*/ 'spec'. A bare
          // identifier named from followed by a string is the
          // import shape; anything else falls through as a value.
          const quoteAt = skipWsComments(after);
          if (text[quoteAt] === "'" || text[quoteAt] === '"' ||
              text[quoteAt] === '`') {
            const captured = captureValueAt(quoteAt);
            if (captured.value === 'node:module' ||
                captured.value === 'module') {
              const beforeText = text.slice(0, quoteAt);
              const alias = /\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s*(?:,|from\s*$)/
                .exec(beforeText);
              if (alias && /\bimport\b[^;]*$/.test(beforeText)) {
                moduleAliases.add(alias[1]);
              }
              const namespace = /\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s*$/
                .exec(beforeText);
              if (namespace) moduleAliases.add(namespace[1]);
              const destructure = /\{([^}]*)\}\s*from\s*$/
                .exec(beforeText);
              if (destructure) {
                if (/\b(_load|register|registerHooks)\b/
                    .test(destructure[1])) {
                  specs.push(NON_LITERAL_SPECIFIER);
                }
                const moduleClass =
                  /\bModule\s*(?:as\s+([A-Za-z_$][\w$]*))?/
                    .exec(destructure[1]);
                if (moduleClass) {
                  moduleAliases.add(moduleClass[1] || 'Module');
                }
              }
            }
            i = captured.end;
            prev = 'value';
            continue;
          }
        }
        prev = !memberAccess && REGEX_ALLOWED_AFTER.has(name)
          ? 'operator' : 'value';
        i = after;
        continue;
      }
      if (/[0-9]/.test(char)) {
        const number = /^[\w.]+/.exec(text.slice(i));
        i += number ? number[0].length : 1;
        prev = 'value';
        continue;
      }
      if ((char === '+' && text[i + 1] === '+') ||
          (char === '-' && text[i + 1] === '-')) {
        // Postfix ++/-- keeps value-ness; prefix is an operator.
        if (prev !== 'value') prev = 'operator';
        i += 2;
        continue;
      }
      if (char === '[') contextStack.push({ kind: '[' });
      if (char === ']' && contextStack.length &&
          contextStack[contextStack.length - 1].kind === '[') {
        contextStack.pop();
      }
      prev = char === ']' ? 'value'
        : char === '.' ? 'dot' : 'operator';
      i += 1;
    }
    return i;
  };
  scanCode(0, false);
  return specs;
}

const MAX_PKG_BYTES = 1024 * 1024;
const MAX_SCRIPT_BYTES = 4 * 1024 * 1024;
const MAX_SCRIPT_FILES = 5000;

function checkDeps(root) {
  const problems = [];
  const gaps = [];
  const errors = [];
  const resolvedRoot = path.resolve(root);
  const finish = (inspected) => ({
    ok: problems.length === 0 && gaps.length === 0 && errors.length === 0,
    problems, gaps, errors, inspected,
    exitCode: errors.length ? 64 : problems.length ? 1
      : gaps.length ? 10 : 0,
  });
  // A final-component symlinked root is refused (64), like the
  // other checkers; intermediate components stay allowed.
  try {
    if (fs.lstatSync(resolvedRoot).isSymbolicLink()) {
      errors.push('--root is a symlink; refusing to follow it ' +
        '(pass the real directory): ' + resolvedRoot);
      return finish(0);
    }
  } catch (_) { /* missing root: package.json check reports it */ }
  // package.json: bounded, symlink-refusing, shape-validated.
  // A null/array manifest is malformed input (64), not a crash.
  const pkgFile = path.join(resolvedRoot, 'package.json');
  let pkg;
  try {
    const stat = fs.lstatSync(pkgFile);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      errors.push('package.json must be a regular file, not a symlink');
      return finish(0);
    }
    if (stat.size > MAX_PKG_BYTES) {
      errors.push('package.json exceeds size cap');
      return finish(0);
    }
    pkg = parseJsonStrict(fs.readFileSync(pkgFile, 'utf8'));
  } catch (_) {
    errors.push('package.json missing or invalid');
    return finish(0);
  }
  if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) {
    errors.push('package.json must be a JSON object');
    return finish(0);
  }
  for (const field of ['dependencies', 'devDependencies',
    'peerDependencies', 'optionalDependencies', 'overrides']) {
    if (pkg[field] === undefined) continue;
    if (!pkg[field] || typeof pkg[field] !== 'object' ||
        Array.isArray(pkg[field])) {
      errors.push('package.json ' + field + ' must be an object');
      continue;
    }
    if (Object.keys(pkg[field]).length) {
      problems.push('package.json declares ' + field + ': ' +
        Object.keys(pkg[field]).join(', '));
    }
  }
  for (const field of ['bundledDependencies', 'bundleDependencies']) {
    if (pkg[field] === undefined) continue;
    if (!Array.isArray(pkg[field]) ||
        pkg[field].some((name) => typeof name !== 'string')) {
      errors.push('package.json ' + field +
        ' must be an array of package names');
      continue;
    }
    if (pkg[field].length) {
      problems.push('package.json declares ' + field + ': ' +
        pkg[field].join(', '));
    }
  }
  // Dependency redirects and entry surfaces outside the main
  // dependency fields: resolutions / pnpm.overrides redirect
  // installs, workspaces pull in uninspected packages, root
  // install scripts execute at install time, and bin/main/
  // exports/files pointing at unscanned lib/ code ships code
  // this check never inspected.
  for (const field of ['resolutions']) {
    if (pkg[field] === undefined) continue;
    if (!pkg[field] || typeof pkg[field] !== 'object' ||
        Array.isArray(pkg[field])) {
      errors.push('package.json ' + field + ' must be an object');
    } else if (Object.keys(pkg[field]).length) {
      problems.push('package.json declares ' + field + ': ' +
        Object.keys(pkg[field]).join(', '));
    }
  }
  if (pkg.pnpm !== undefined) {
    if (!pkg.pnpm || typeof pkg.pnpm !== 'object' ||
        Array.isArray(pkg.pnpm)) {
      errors.push('package.json pnpm must be an object');
    } else if (pkg.pnpm.overrides !== undefined) {
      if (!pkg.pnpm.overrides ||
          typeof pkg.pnpm.overrides !== 'object' ||
          Array.isArray(pkg.pnpm.overrides)) {
        errors.push('package.json pnpm.overrides must be an object');
      } else if (Object.keys(pkg.pnpm.overrides).length) {
        problems.push('package.json declares pnpm.overrides: ' +
          Object.keys(pkg.pnpm.overrides).join(', '));
      }
    }
  }
  if (pkg.workspaces !== undefined) {
    const workspaceList = Array.isArray(pkg.workspaces)
      ? pkg.workspaces
      : pkg.workspaces && typeof pkg.workspaces === 'object' &&
          Array.isArray(pkg.workspaces.packages)
        ? pkg.workspaces.packages : null;
    if (!workspaceList ||
        workspaceList.some((entry) => typeof entry !== 'string')) {
      errors.push('package.json workspaces must be an array of ' +
        'paths or {packages: [...]}');
    } else if (workspaceList.length) {
      problems.push('package.json declares workspaces: ' +
        workspaceList.join(', ') +
        '; workspace packages are dependencies this scan does ' +
        'not inspect');
    }
  }
  if (pkg.scripts !== undefined) {
    if (!pkg.scripts || typeof pkg.scripts !== 'object' ||
        Array.isArray(pkg.scripts)) {
      errors.push('package.json scripts must be an object');
    } else {
      for (const name of ['preinstall', 'install', 'postinstall',
        'prepare']) {
        if (typeof pkg.scripts[name] === 'string') {
          problems.push('package.json declares scripts.' + name +
            '; install scripts execute at install time outside ' +
            'this scan');
        }
      }
    }
  }
  const unscannedTarget = (field, value) => {
    if (typeof value !== 'string' || !value.trim()) {
      errors.push('package.json ' + field +
        ' must be a path string');
      return;
    }
    const clean = value.trim().replace(/^\.\//, '');
    if (clean === 'package.json' || /\.json$/i.test(clean)) return;
    const first = clean.split('/')[0];
    const codeExt = /\.(js|mjs|cjs|ts|mts|cts|jsx|tsx)$/i
      .test(clean);
    if ((first === 'scripts' || first === 'hooks') && codeExt) {
      return;
    }
    if (codeExt || ['lib', 'src', 'dist', 'build', 'bin', 'out']
        .includes(first) || !/\.[A-Za-z0-9]+$/.test(clean)) {
      gaps.push('package.json ' + field + ' points at unscanned ' +
        'code (' + clean + '); only scripts/ and hooks/ code ' +
        'is inspected by this check');
    }
  };
  if (pkg.main !== undefined) unscannedTarget('main', pkg.main);
  for (const field of ['module', 'unpkg', 'jsdelivr', 'types',
      'typings']) {
    if (pkg[field] !== undefined) {
      unscannedTarget(field, pkg[field]);
    }
  }
  if (pkg.browser !== undefined) {
    if (typeof pkg.browser === 'string') {
      unscannedTarget('browser', pkg.browser);
    } else if (pkg.browser && typeof pkg.browser === 'object' &&
        !Array.isArray(pkg.browser)) {
      for (const [key, value] of Object.entries(pkg.browser)) {
        if (value === false) continue;
        unscannedTarget('browser.' + key, value);
      }
    } else {
      errors.push('package.json browser must be a path string ' +
        'or a remap object');
    }
  }
  if (pkg.sideEffects !== undefined) {
    if (Array.isArray(pkg.sideEffects)) {
      for (const entry of pkg.sideEffects) {
        if (typeof entry !== 'string') {
          errors.push('package.json sideEffects entries must ' +
            'be path strings');
          continue;
        }
        const clean = entry.replace(/^\.\//, '')
          .replace(/\/\*\*.*$/, '').replace(/\/$/, '');
        const first = clean.split('/')[0];
        if (['lib', 'src', 'dist', 'build', 'bin', 'out']
            .includes(first) ||
            (/\.(js|mjs|cjs|ts|mts|cts|jsx|tsx)$/i.test(clean) &&
             first !== 'scripts' && first !== 'hooks')) {
          gaps.push('package.json sideEffects names unscanned ' +
            'code (' + entry + '); only scripts/ and hooks/ ' +
            'code is inspected by this check');
        }
      }
    } else if (typeof pkg.sideEffects !== 'boolean') {
      errors.push('package.json sideEffects must be a boolean ' +
        'or an array of paths');
    }
  }
  // Workspace/import-map carriers beside package.json pull in
  // packages/specifier redirects this scan does not inspect.
  // bunfig.toml (preload/plugins/registry) and .yarnrc.yml /
  // .yarnrc (plugins, yarnPath, registry) are the same shape.
  for (const carrier of ['pnpm-workspace.yaml',
      'pnpm-workspace.yml', 'lerna.json', 'deno.json',
      'deno.jsonc', 'import_map.json', 'importmap.json',
      'import-map.json', 'bunfig.toml', '.yarnrc.yml',
      '.yarnrc']) {
    try {
      fs.lstatSync(path.join(resolvedRoot, carrier));
      gaps.push(carrier + ' declares workspace packages or ' +
        'specifier redirects this scan does not inspect; ' +
        'zero dependencies is not proven for it');
    } catch (_) { /* absent is ordinary */ }
  }
  // tsconfig/jsconfig paths (and an extends chain that may
  // carry them) redirect bare specifiers to unscanned trees:
  // a named gap. A config with neither is ordinary.
  for (const carrier of ['tsconfig.json', 'jsconfig.json']) {
    const carrierPath = path.join(resolvedRoot, carrier);
    let stat = null;
    try { stat = fs.lstatSync(carrierPath); } catch (_) {
      continue; /* absent is ordinary */
    }
    let doc = null;
    try {
      if (stat.isSymbolicLink() || !stat.isFile() ||
          stat.size > MAX_PKG_BYTES) throw new Error('unbounded');
      doc = JSON.parse(fs.readFileSync(carrierPath, 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, ' ')
        .replace(/^\s*\/\/.*$/gm, ' ')
        .replace(/,(\s*[}\]])/g, '$1'));
    } catch (_) { doc = null; }
    const options = doc && typeof doc === 'object' &&
      doc.compilerOptions && typeof doc.compilerOptions ===
        'object' ? doc.compilerOptions : {};
    if (!doc || typeof doc !== 'object' ||
        (options.paths && typeof options.paths === 'object' &&
         Object.keys(options.paths).length) ||
        doc.extends !== undefined) {
      gaps.push(carrier + ' declares compilerOptions.paths or ' +
        'an extends chain (or does not parse); specifier ' +
        'redirects this scan does not inspect, zero ' +
        'dependencies is not proven for it');
    }
  }
  // Tool configs at the root (vite/webpack/babel) execute at
  // build time and import packages exactly like scripts: a
  // bare import there is a dependency, a relative import
  // outside scripts//hooks is unscanned code.
  for (const configName of [
      'vite.config.js', 'vite.config.mjs', 'vite.config.cjs',
      'vite.config.ts', 'vite.config.mts', 'vite.config.cts',
      'webpack.config.js', 'webpack.config.mjs',
      'webpack.config.cjs', 'webpack.config.ts',
      'babel.config.js', 'babel.config.mjs',
      'babel.config.cjs', 'babel.config.ts', '.babelrc.js',
      '.babelrc.cjs', '.babelrc.mjs',
  ]) {
    const configPath = path.join(resolvedRoot, configName);
    let stat = null;
    try { stat = fs.lstatSync(configPath); } catch (_) {
      continue; /* absent is ordinary */
    }
    if (stat.isSymbolicLink() || !stat.isFile() ||
        stat.size > MAX_PKG_BYTES) {
      gaps.push(configName + ' is not a bounded regular file; ' +
        'its imports were not inspected');
      continue;
    }
    let text;
    try {
      text = fs.readFileSync(configPath, 'utf8');
    } catch (_) {
      gaps.push(configName + ' unreadable; its imports were ' +
        'not inspected');
      continue;
    }
    for (const spec of scanSpecifiers(text)) {
      if (spec === NON_LITERAL_SPECIFIER) {
        problems.push(configName + ' uses a non-literal loader ' +
          'specifier; zero dependencies is not proven for it');
      } else if (BUILTINS.has(spec)) {
        continue;
      } else if (spec.startsWith('./') || spec.startsWith('../')) {
        const target = path.resolve(resolvedRoot, spec);
        const rel = path.relative(resolvedRoot, target)
          .split(path.sep).join('/');
        if (!(rel.startsWith('scripts/') ||
              rel.startsWith('hooks/')) ||
            !/\.(js|mjs|cjs|ts|mts|cts|jsx|tsx|json)$/i
              .test(rel)) {
          gaps.push(configName + ' imports unscanned code (' +
            spec + '); only scripts/ and hooks/ code is ' +
            'inspected by this check');
        }
      } else {
        problems.push(configName + ' imports "' + spec +
          '"; a tool-config import is a dependency this ' +
          'zero-dependency check does not allow');
      }
    }
  }
  if (pkg.bin !== undefined) {
    if (typeof pkg.bin === 'string') {
      unscannedTarget('bin', pkg.bin);
    } else if (pkg.bin && typeof pkg.bin === 'object' &&
        !Array.isArray(pkg.bin)) {
      for (const [name, value] of Object.entries(pkg.bin)) {
        unscannedTarget('bin.' + name, value);
      }
    } else {
      errors.push('package.json bin must be a string or object');
    }
  }
  if (pkg.exports !== undefined) {
    const walkExports = (value, field) => {
      if (typeof value === 'string') {
        unscannedTarget(field, value);
      } else if (Array.isArray(value)) {
        value.forEach((entry, index) =>
          walkExports(entry, field + '[' + index + ']'));
      } else if (value && typeof value === 'object') {
        for (const [key, entry] of Object.entries(value)) {
          walkExports(entry, field + '.' + key);
        }
      } else if (value !== null) {
        errors.push('package.json ' + field +
          ' must be a path, array, or conditions object');
      }
    };
    walkExports(pkg.exports, 'exports');
  }
  if (pkg.files !== undefined) {
    if (!Array.isArray(pkg.files) ||
        pkg.files.some((entry) => typeof entry !== 'string')) {
      errors.push('package.json files must be an array of paths');
    } else {
      for (const entry of pkg.files) {
        const clean = entry.replace(/^\.\//, '')
          .replace(/\/\*\*.*$/, '').replace(/\/$/, '');
        const first = clean.split('/')[0];
        if (['lib', 'src', 'dist', 'build', 'bin', 'out']
            .includes(first) ||
            (/\.(js|mjs|cjs|ts|mts|cts|jsx|tsx)$/i.test(clean) &&
             first !== 'scripts' && first !== 'hooks')) {
          gaps.push('package.json files ships unscanned code (' +
            entry + '); only scripts/ and hooks/ code is ' +
            'inspected by this check');
        }
      }
    }
  }
  // Recursive scan of scripts/** and hooks/** code files
  // (.js/.mjs/.cjs/.ts/.mts/.cts/.jsx/.tsx): a top-level-only or
  // scripts-only scan missed scripts/evil.mjs, scripts/evil.ts and
  // hooks/evil.js (hooks run at agent lifecycle time, so they are
  // shipped code exactly like scripts). hooks/ is optional; when
  // present it is scanned. Symlinks are refused, never followed;
  // reads are size-capped; a directory named x.js is descended,
  // not read (no EISDIR crash). Native addons (.node/.wasm) in a
  // scanned tree are a gap: require() can load them and this scan
  // cannot read them.
  const files = [];
  for (const tree of ['scripts', 'hooks']) {
    const treeDir = path.join(resolvedRoot, tree);
    let treeStat = null;
    try { treeStat = fs.lstatSync(treeDir); } catch (_) { /* below */ }
    if (!treeStat) {
      if (tree === 'scripts') {
        gaps.push('scripts/ directory missing; zero scripts inspected');
      }
      continue;
    }
    if (treeStat.isSymbolicLink() || !treeStat.isDirectory()) {
      errors.push(tree + '/ must be a directory, not a symlink');
      continue;
    }
    const stack = [{ dir: treeDir, depth: 0 }];
    while (stack.length) {
      const { dir, depth } = stack.pop();
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch (_) {
        gaps.push('unreadable directory under ' + tree + '/: ' +
          path.relative(resolvedRoot, dir));
        continue;
      }
      entries.sort((a, b) => (a.name < b.name ? -1 : 1));
      for (const entry of entries) {
        const abs = path.join(dir, entry.name);
        const rel = path.relative(resolvedRoot, abs)
          .split(path.sep).join('/');
        if (entry.isSymbolicLink()) {
          problems.push(rel + ' is a symlink; symlinked scripts are ' +
            'not followed and cannot prove zero dependencies');
          continue;
        }
        if (entry.isDirectory()) {
          if (entry.name === 'node_modules') {
            problems.push(rel + ' is a node_modules tree inside a ' +
              'scanned tree; vendored dependencies are dependencies');
            continue;
          }
          if (depth >= 20) {
            gaps.push('depth bound reached, not descended: ' + rel);
          } else stack.push({ dir: abs, depth: depth + 1 });
          continue;
        }
        if (!entry.isFile()) {
          gaps.push('not a regular file, not inspected: ' + rel);
          continue;
        }
        if (/\.(js|mjs|cjs|ts|mts|cts|jsx|tsx)$/i.test(entry.name)) {
          files.push({ abs, rel });
        } else if (/\.(node|wasm)$/i.test(entry.name)) {
          gaps.push(rel + ' is a native/wasm addon this scan cannot ' +
            'inspect; a load of it is not proven dependency-free');
        } else if (/\.(sh|bash|zsh|fish|html?|py|coffee|litcoffee|rb|php|pl|pm|ps1|psm1|bat|cmd|exe|dll|so|dylib|ejs|hbs|pug|erb|jsp|asp|aspx|go|rs|java|kt|kts|swift|c|h|cpp|cc|cs|vue|svelte|astro|mdx)$/i
            .test(entry.name)) {
          // Executable non-code in a scanned tree (a.sh, a.html,
          // a.py, a.coffee in hooks/) runs outside this scan.
          gaps.push(rel + ' is executable non-code in a scanned ' +
            'tree; this scan cannot inspect it, so zero ' +
            'dependencies is not proven for it');
        } else {
          // Extensionless executable or shebang file in a
          // scanned tree (scripts/tool with #!/usr/bin/env
          // node runs code this scan never read).
          try {
            const stat = fs.lstatSync(abs);
            if (!/\.[A-Za-z0-9]+$/.test(entry.name) &&
                stat.isFile()) {
              let shebang = false;
              try {
                const fd = fs.openSync(abs, 'r');
                const buf = Buffer.alloc(2);
                shebang = fs.readSync(fd, buf, 0, 2, 0) === 2 &&
                  buf.toString('latin1') === '#!';
                fs.closeSync(fd);
              } catch (_) { /* unreadable: mode check below */ }
              if (shebang || (stat.mode & 0o111)) {
                gaps.push(rel + ' is an executable/shebang ' +
                  'extensionless file in a scanned tree; this ' +
                  'scan cannot inspect it');
              }
            }
          } catch (_) { /* unreadable handled as gap below */ }
        }
      }
    }
  }
  if (files.length > MAX_SCRIPT_FILES) {
    gaps.push('script file bound reached (' + MAX_SCRIPT_FILES +
      '); scan is partial');
    files.length = MAX_SCRIPT_FILES;
  }
  // Relative-load resolution, following Node: an unknown
  // extension (.txt, .coffee, anything non-data) is executed as
  // JavaScript by require(), so it is unscanned code whatever
  // tree it sits in — rename it to a scanned extension. A
  // directory load resolves through package.json "main" (which
  // can point outside the scanned tree: require('./sub') with
  // sub/package.json main ../../lib/evil.js was exit 0) or an
  // index file; both are classified recursively. Extensionless
  // loads resolve the candidate file Node would pick. Only
  // .json is data; scanned code extensions must live in
  // scripts/ or hooks/.
  const SCANNED_CODE_EXT = new Set(['js', 'mjs', 'cjs', 'ts',
    'mts', 'cts', 'jsx', 'tsx']);
  const lstatOrNull = (target) => {
    try { return fs.lstatSync(target); } catch (_) { return null; }
  };
  const classifyTarget = (target, rel, spec, depth, seen) => {
    const inside = target === resolvedRoot ||
      target.startsWith(resolvedRoot + path.sep);
    if (!inside) {
      problems.push(rel + ' requires "' + spec +
        '" which escapes the repository root');
      return;
    }
    const relTarget = path.relative(resolvedRoot, target)
      .split(path.sep).join('/');
    const segments = relTarget.split('/');
    if (segments.includes('node_modules')) {
      problems.push(rel + ' requires "' + spec +
        '" which resolves into node_modules; a relative path ' +
        'does not make a dependency first-party');
      return;
    }
    const inScannedTree = segments[0] === 'scripts' ||
      segments[0] === 'hooks';
    const stat = lstatOrNull(target);
    if (stat && stat.isSymbolicLink()) {
      problems.push(rel + ' requires "' + spec +
        '", a symlink target this scan does not follow');
      return;
    }
    if (stat && stat.isDirectory()) {
      if (depth > 8 || seen.has(target)) {
        gaps.push(rel + ' requires "' + spec +
          '"; directory main resolution is circular or too deep, ' +
          'entry not inspected');
        return;
      }
      seen.add(target);
      const pkgFile = path.join(target, 'package.json');
      const pkgStat = lstatOrNull(pkgFile);
      if (pkgStat) {
        if (pkgStat.isSymbolicLink() || !pkgStat.isFile() ||
            pkgStat.size > MAX_PKG_BYTES) {
          problems.push(rel + ' requires "' + spec +
            '"; its package.json is not a readable regular file, ' +
            'so the directory entry is uninspected');
          return;
        }
        let dirPkg;
        try {
          dirPkg = parseJsonStrict(fs.readFileSync(pkgFile, 'utf8'));
        } catch (_) {
          problems.push(rel + ' requires "' + spec +
            '"; its package.json does not parse, so the ' +
            'directory entry is uninspected');
          return;
        }
        if (dirPkg && typeof dirPkg === 'object' &&
            dirPkg.main !== undefined) {
          if (typeof dirPkg.main !== 'string' || !dirPkg.main.trim()) {
            problems.push(rel + ' requires "' + spec +
              '"; its package.json main is not a path string, so ' +
              'the directory entry is uninspected');
            return;
          }
          classifyTarget(path.resolve(target, dirPkg.main), rel,
            spec + ' (package.json main)', depth + 1, seen);
          return;
        }
      }
      for (const indexName of ['index.js', 'index.json',
          'index.node', 'index.mjs', 'index.cjs', 'index.ts',
          'index.mts', 'index.cts', 'index.jsx', 'index.tsx']) {
        const candidate = path.join(target, indexName);
        if (lstatOrNull(candidate)) {
          classifyTarget(candidate, rel, spec, depth + 1, seen);
          return;
        }
      }
      gaps.push(rel + ' requires "' + spec +
        '", a directory with no package.json main or index ' +
        'entry this scan can inspect');
      return;
    }
    const extMatch = /\.([A-Za-z0-9]+)$/
      .exec(path.basename(target));
    const ext = extMatch ? extMatch[1].toLowerCase() : '';
    if (ext) {
      if (SCANNED_CODE_EXT.has(ext)) {
        if (!inScannedTree) {
          problems.push(rel + ' requires "' + spec +
            '" which resolves into an unscanned code tree (' +
            (relTarget || '.') + '); only scripts/ and hooks/ ' +
            'code is inspected by this check');
        }
      } else if (ext === 'json') {
        // Data, not code (../package.json).
      } else if (ext === 'node' || ext === 'wasm') {
        problems.push(rel + ' requires "' + spec +
          '", a native/wasm addon this scan cannot inspect');
      } else {
        problems.push(rel + ' requires "' + spec + '", a .' + ext +
          ' file Node executes as JavaScript but this scan does ' +
          'not inspect; rename it to a scanned code extension');
      }
      return;
    }
    if (stat && stat.isFile()) {
      problems.push(rel + ' requires "' + spec +
        '", an extensionless file Node executes as JavaScript ' +
        'but this scan does not inspect');
      return;
    }
    // Extensionless: the candidate Node would pick, in order.
    for (const candidateExt of ['js', 'json', 'node', 'mjs',
        'cjs', 'ts', 'mts', 'cts', 'jsx', 'tsx']) {
      const candidate = target + '.' + candidateExt;
      if (lstatOrNull(candidate)) {
        classifyTarget(candidate, rel, spec, depth + 1, seen);
        return;
      }
    }
    if (!inScannedTree) {
      problems.push(rel + ' requires "' + spec +
        '" which resolves into an unscanned code tree (' +
        (relTarget || '.') + '); only scripts/ and hooks/ ' +
        'code is inspected by this check');
    }
    // Missing inside a scanned tree: lexical pass, as before —
    // a load that resolves nowhere executes nothing.
  };
  let inspected = 0;
  for (const { abs, rel } of files.sort((a, b) =>
      (a.rel < b.rel ? -1 : 1))) {
    let stat;
    try { stat = fs.lstatSync(abs); } catch (_) {
      gaps.push('unreadable script: ' + rel);
      continue;
    }
    if (stat.isSymbolicLink() || !stat.isFile()) {
      problems.push(rel + ' is not a regular file; not inspected');
      continue;
    }
    if (stat.size > MAX_SCRIPT_BYTES) {
      gaps.push(rel + ' exceeds scan size cap; not inspected');
      continue;
    }
    let text;
    try { text = fs.readFileSync(abs, 'utf8'); } catch (_) {
      gaps.push('unreadable script: ' + rel);
      continue;
    }
    inspected += 1;
    for (const spec of scanSpecifiers(text)) {
      if (spec === NON_LITERAL_SPECIFIER) {
        problems.push(rel + ' has a non-literal require/import ' +
          'specifier or loader reach (interpolated, concatenated, ' +
          'computed, eval/Function/Reflect, string timer, ' +
          'constructor chain/call, vm); only literal ' +
          'builtin/relative specifiers are allowed');
        continue;
      }
      if (spec.startsWith('./') || spec.startsWith('../') ||
          spec === '.' || spec === '..') {
        // Relative imports must stay inside the repo root and
        // inside a scanned tree, resolved the way Node resolves
        // them (see classifyTarget): unknown extensions execute
        // as JavaScript, and a directory main can point anywhere.
        const cleanSpec = spec.split(/[?#]/)[0] || spec;
        classifyTarget(path.resolve(path.dirname(abs), cleanSpec),
          rel, spec, 0, new Set());
        continue;
      }
      if (spec === 'vm' || spec === 'node:vm') {
        // node:vm compiles code this scan cannot see, exactly like
        // eval/Function; being a builtin does not make it proven.
        problems.push(rel + ' requires "' + spec +
          '"; vm compiles code outside this scan (runInNewContext, ' +
          'Script, compileFunction) and defeats the ' +
          'zero-dependency proof');
        continue;
      }
      // node: prefix is not a blanket allow: node:left-pad is not
      // a builtin. Validate against the real builtin list.
      if (BUILTINS.has(spec)) continue;
      problems.push(rel + ' requires non-builtin "' + spec + '"');
    }
  }
  if (inspected === 0 && !errors.length) {
    gaps.push('zero scripts inspected; an empty scan proves nothing');
  }
  return finish(inspected);
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-deps-'));
  try {
    fs.mkdirSync(path.join(root, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(root, 'package.json'),
      JSON.stringify({ name: 'fixture' }));
    fs.writeFileSync(path.join(root, 'scripts', 'ok.js'),
      "const fs = require('node:fs');\n");
    const clean = checkDeps(root).ok;
    fs.writeFileSync(path.join(root, 'scripts', 'bad.js'),
      "const x = require('left-pad');\n");
    const flagged = !checkDeps(root).ok;
    const ok = clean && flagged;
    console.log('check-deps self-test: ' + (ok ? 'ok (2 checks)' :
      'FAILED'));
    return ok ? 0 : 1;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const USAGE = 'usage: check-deps.js [--root <dir>] | --self-test';

function main(argv) {
  const gated = cliGate(argv, { valueFlags: ['--root'] }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  let root = '.';
  for (let i = 0; i < gated.args.length; i += 1) {
    if (gated.args[i] === '--root') { root = gated.args[i + 1]; i += 1; }
    else { console.error(USAGE); return 64; }
  }
  const resolvedRoot = path.resolve(root);
  let rootStat = null;
  try { rootStat = fs.statSync(resolvedRoot); } catch (_) { /* below */ }
  if (!rootStat || !rootStat.isDirectory() ||
      !fs.existsSync(path.join(resolvedRoot, 'package.json'))) {
    console.error('check-deps: --root is not a package directory: ' +
      resolvedRoot);
    return 64;
  }
  const result = checkDeps(resolvedRoot);
  if (!result.ok) {
    for (const problem of result.problems) {
      console.error('check-deps: ' + problem);
    }
    for (const gap of result.gaps || []) {
      console.error('check-deps: gap: ' + gap);
    }
    for (const error of result.errors || []) {
      console.error('check-deps: invalid: ' + error);
    }
    return result.exitCode || 1;
  }
  console.log('check-deps: zero dependencies; scripts require ' +
    'builtins/relative only');
  return 0;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { checkDeps, scanSpecifiers, selfTest, main,
  NON_LITERAL_SPECIFIER };
