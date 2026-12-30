#!/usr/bin/env node
'use strict';

// Boundary / cycle checker: the deterministic half of system-design
// review. Parses import / export-from / require / dynamic-import /
// Worker / importScripts specifiers in JS/TS sources, Vue/Svelte
// SFC <script> blocks and template expressions ({#await import()},
// @click="import()"), Astro frontmatter/<script> blocks and
// template expressions ({await import()}), MDX ESM statements and
// <script> blocks, and HTML module/classic <script> blocks,
// builds the module graph, detects import
// cycles (strongly connected components), checks declared boundary
// rules from .loupe/boundaries.json, and reports coupling metrics
// (Ca / Ce / Instability per top-level module). Violations and cycles
// are kind:"design" findings (see scripts/design-findings.js) with
// verdict "confirmed": they are observed in the import graph, not
// inferred by a model, so no verifier judgment is needed to establish
// that the crossing exists — only to decide what to do about it.
//
//   node scripts/boundaries.js [--root <repo>]
//        [--config .loupe/boundaries.json] [--out <report.json>]
//        [--findings-out <findings.json>] [--sarif-out <file.sarif>]
//        [--dependency-cruiser-out <.dependency-cruiser.js>] [--force]
//        [--now <ISO date>] [--trend <old-boundary-report.json>]
//   node scripts/boundaries.js --self-test
//
// Config (.loupe/boundaries.json) is policy, like SECURITY_MODEL.md:
// commit it, review changes to it as policy changes, and never let a
// change under review loosen its own rules to suppress its findings.
//   {
//     "version": 1,
//     "include": ["src/**"],            // optional glob allowlist
//     "exclude": ["**/*.generated.ts"], // optional glob denylist
//     "cycles": { "severity": "major" },// or false to disable
//     "rules": [
//       { "id": "domain-no-infra", "from": "src/domain/**",
//         "to": "src/infrastructure/**", "severity": "major" },
//       { "id": "games-peer-isolation", "from": "games/*/**",
//         "to": "games/*/**", "peer": true }
//     ],
//     "allowlist": [
//       { "rule": "domain-no-infra", "from": "src/domain/legacy.js",
//         "to": "src/infrastructure/db.js",
//         "reason": "migration tracked in ADR-0007",
//         "expires": "2026-12-31" }
//     ],
//     "modules": [{ "name": "domain", "pattern": "src/domain/**" }]
//   }
// Patterns are glob-ish: * stays within a path segment, ** crosses
// segments, ? is one non-separator character, {a,b} alternates. A
// pattern also matches everything under it ("src/domain" covers
// "src/domain/x.js"), and a pattern with no slash matches that segment
// anywhere ("domain" covers "src/domain/x.js"). A peer rule forbids
// crossing between different values of the first * capture, so
// games/*/** with peer:true lets a game import itself but no sibling.
// Allowlist exceptions require a reason and an expiry; an expired
// exception stops suppressing and the violation returns — acceptance
// never silently renews. rule:"cycle" allowlists one import cycle.
//
// Exit codes (shared Loupe checker contract): 0 clean (zone-of-pain
// guidance may still be present; it never blocks), 1 confirmed
// boundary/cycle findings, 10 incomplete (zero files/modules
// inspected, or coverage gaps: caps hit, symlinks not followed,
// unresolved or non-literal dynamic specifiers), 64 invalid
// usage/input. A confirmed finding outranks incompleteness: 1 is
// reported even when gaps also exist, and the gaps stay in the report.
//
// Honest limits: this is a specifier scanner, not a compiler. It does
// not evaluate re-export barrels beyond the edges they declare,
// bundler aliases beyond tsconfig/jsconfig paths + baseUrl and
// package.json "imports" (#subpath) maps, package "exports" maps,
// or non-literal dynamic specifiers (those are named
// gaps, never silently dropped). Type-only imports are boundary
// edges but are excluded from cycle detection (they are erased).
// Abstractness/Distance are deliberately not computed: in TS,
// structural interfaces make abstractness ill-defined, and a distance
// threshold would be a numeric scorecard gate. Zone-of-pain guidance
// (many dependents, low instability) is a minor needs-evidence design
// finding for a human to judge, never auto-blocking.
//
// dependency-cruiser (MIT) is the model for this check, not a
// dependency: Loupe stays zero-dependency and implements the subset
// above itself. --dependency-cruiser-out generates a config for repos
// that want the full external tool. See docs/boundaries.md and NOTICE.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isIsoDate, DESIGN_SEVERITIES } = require('./design-findings');
const { validateFindings } = require('./findings');
const { toSarif } = require('./findings-to-sarif');
const {
  SECRET_NAME, CONTROL_OR_BIDI, skipDirs, relPosix, isPlainObject,
  expiryWithinHorizon, unknownKeyErrors, writeGuarded, cliGate,
  assertNotBackdated,
  DECL_FILE,
  isRepoRelativePath,
  expandBraces, segmentMatchesName, isWildSegment,
  isWholeTreePattern, isMatchAllPattern, parseJsonStrict,
  isSecretCitationPath, symlinkedRoot,
} = require('./lib');

const SKIP_DIRS = skipDirs('vendor', '__mocks__', 'fixtures');
const SOURCE_EXT =
  /\.(js|mjs|cjs|jsx|ts|tsx|mts|cts|vue|svelte|astro|mdx|html|css|scss|sass|less|md)$/i;
// Shape-checked candidates: CoffeeScript (incl. literate
// .litcoffee), Python (incl. .pyi stubs), JSON/YAML $refs.
const CANDIDATE_EXT = /\.(coffee|litcoffee|py|pyi|json|ya?ml)$/i;
const ASSET_EXT = /\.(json|ya?ml|css|scss|sass|less|svg|png|jpe?g|gif|webp|avif|woff2?|ttf|otf|eot|md|txt|wasm|node)$/i;
const RESOLVE_EXTS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx',
  '.mjs', '.cjs', '.vue', '.svelte', '.astro', '.mdx', '.html',
  '.css', '.scss', '.sass', '.less', '.md'];
const MAX_FILES = 20000;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_EDGES = 200000;
const MAX_CONFIG_BYTES = 1024 * 1024;
const RULE_ID = /^[a-z][a-z0-9-]{2,80}$/;

// Paths and specifiers come from the audited repo; control/bidi
// characters in them must not break (or spoof) the findings envelope.
const CONTROL_OR_BIDI_GLOBAL = new RegExp(CONTROL_OR_BIDI.source, 'gu');

function cleanText(value) {
  return String(value).replace(CONTROL_OR_BIDI_GLOBAL, '\ufffd');
}

function locationOf(file, line) {
  return isRepoRelativePath(file) ? { file, lineStart: line } : null;
}

// --- Glob-ish patterns ---

const patternCache = new Map();

function globToRegexSource(pattern) {
  let source = '';
  for (let i = 0; i < pattern.length; i += 1) {
    const char = pattern[i];
    if (char === '*') {
      if (pattern[i + 1] === '*') {
        // ** crosses segments; **/ also matches zero segments.
        if (pattern[i + 2] === '/') { source += '(?:(.*)/)?'; i += 2; }
        else { source += '(.*)'; i += 1; }
      } else source += '([^/]*)';
    } else if (char === '?') source += '([^/])';
    else if (char === '{') {
      const end = pattern.indexOf('}', i);
      if (end === -1) { source += '\\{'; continue; }
      const alternatives = pattern.slice(i + 1, end).split(',')
        .map((part) => globToRegexSource(part));
      source += '(?:' + alternatives.join('|') + ')';
      i = end;
    } else source += char.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return source;
}

function compilePattern(pattern) {
  if (!patternCache.has(pattern)) {
    patternCache.set(pattern,
      new RegExp('^' + globToRegexSource(pattern) + '$'));
  }
  return patternCache.get(pattern);
}

// Returns the capture array on match, null otherwise. A pattern also
// matches everything under it, and a slash-free pattern matches that
// segment anywhere in the path.
function matchPattern(pattern, candidate) {
  const variants = [pattern];
  if (!pattern.endsWith('/**')) variants.push(pattern + '/**');
  if (!pattern.includes('/')) {
    variants.push('**/' + pattern, '**/' + pattern + '/**');
  }
  for (const variant of variants) {
    const match = compilePattern(variant).exec(candidate);
    if (match) return match.slice(1);
  }
  return null;
}

function validPattern(value) {
  // Canonical spelling only, aligned with pr-ledger isScopeGlob:
  // ./src/domain/**, src//domain/**, src/./domain/**, src/domain/
  // and src/domain// validate under a loose check but match
  // nothing, silently disabling the rule they declare. Brace
  // alternatives must each be canonical too, and ** must be a
  // whole segment.
  if (typeof value !== 'string' || !value || value !== value.trim() ||
      value.length > 500) return false;
  const expansions = expandBraces(value);
  if (expansions === null) return false;
  const canonical = expansions.every((expanded) =>
    !expanded.startsWith('/') && !expanded.endsWith('/') &&
    expanded.split('/').every((part) => part && part !== '.' &&
      part !== '..' && (!part.includes('**') || part === '**')));
  return canonical &&
    !CONTROL_OR_BIDI.test(value) &&
    !value.includes('\\') &&
    // Bound regex complexity from a hostile config: few ** and
    // {a,b}, and few single stars overall/per segment — *a repeated
    // compiles to nested [^/]* backtracking (ReDoS).
    (value.match(/\*\*/g) || []).length <= 4 &&
    (value.match(/\*/g) || []).length <= 8 &&
    !value.split('/').some((part) =>
      (part.match(/\*/g) || []).length > 2) &&
    (value.match(/\{/g) || []).length <= 4 &&
    !/\{[^}]*\{/.test(value);
}

// --- Config ---

function validateConfig(config, options = {}) {
  const errors = [];
  if (!isPlainObject(config)) return ['boundaries config must be a JSON object'];
  if (config.version !== 1) errors.push('boundaries config version must be 1');
  // A typo'd key ("rule" for "rules") must not silently check nothing.
  const knownKeys = new Set(['version', 'include', 'exclude', 'cycles',
    'rules', 'allowlist', 'modules', 'metrics']);
  for (const key of Object.keys(config)) {
    if (!knownKeys.has(key)) {
      errors.push('unknown config key "' + cleanText(key) + '"');
    }
  }
  for (const field of ['include', 'exclude']) {
    if (config[field] !== undefined &&
        (!Array.isArray(config[field]) || config[field].length > 200 ||
         config[field].some((pattern) => !validPattern(pattern)))) {
      errors.push(field + ' must be an array of at most 200 glob patterns');
    }
  }
  if (config.cycles !== undefined && config.cycles !== false &&
      config.cycles !== true) {
    errors.push(...unknownKeyErrors(config.cycles,
      new Set(['enabled', 'severity']), 'cycles'));
    if (!isPlainObject(config.cycles) ||
        (config.cycles.severity !== undefined &&
         !DESIGN_SEVERITIES.has(config.cycles.severity)) ||
        (config.cycles.enabled !== undefined &&
         typeof config.cycles.enabled !== 'boolean')) {
      errors.push('cycles must be false, true, or {enabled?, severity?} ' +
        'with severity blocker|major|minor|note');
    }
  }
  const rules = config.rules === undefined ? [] : config.rules;
  if (!Array.isArray(rules) || rules.length > 500) {
    errors.push('rules must be an array of at most 500 rules');
  } else {
    const seen = new Set();
    rules.forEach((rule, index) => {
      const label = 'rules[' + index + ']';
      if (!isPlainObject(rule)) { errors.push(label + ' must be an object'); return; }
      for (const key of Object.keys(rule)) {
        if (!['id', 'from', 'to', 'severity', 'peer', 'message'].includes(key)) {
          errors.push(label + ': unknown key "' + cleanText(key) + '"');
        }
      }
      if (typeof rule.id !== 'string' || !RULE_ID.test(rule.id)) {
        errors.push(label + ': id must be a lowercase slug');
      } else if (seen.has(rule.id)) errors.push(label + ': duplicate id ' + rule.id);
      else seen.add(rule.id);
      for (const field of ['from', 'to']) {
        if (!validPattern(rule[field])) {
          errors.push(label + ': ' + field + ' must be a glob pattern');
        }
      }
      if (rule.severity !== undefined && !DESIGN_SEVERITIES.has(rule.severity)) {
        errors.push(label + ': severity must be blocker|major|minor|note');
      }
      if (rule.peer !== undefined && typeof rule.peer !== 'boolean') {
        errors.push(label + ': peer must be a boolean');
      }
      if (rule.peer === true &&
          (!String(rule.from).includes('*') || !String(rule.to).includes('*'))) {
        errors.push(label + ': peer rules need a * capture in both from and to');
      }
      if (rule.message !== undefined &&
          (typeof rule.message !== 'string' || !rule.message.trim() ||
           rule.message.length > 1000 || CONTROL_OR_BIDI.test(rule.message))) {
        errors.push(label + ': message must be a non-empty string when present');
      }
    });
  }
  const allowlist = config.allowlist === undefined ? [] : config.allowlist;
  if (!Array.isArray(allowlist) || allowlist.length > 1000) {
    errors.push('allowlist must be an array of at most 1000 entries');
  } else {
    allowlist.forEach((entry, index) => {
      const label = 'allowlist[' + index + ']';
      if (!isPlainObject(entry)) { errors.push(label + ' must be an object'); return; }
      for (const key of Object.keys(entry)) {
        if (!['rule', 'from', 'to', 'reason', 'expires'].includes(key)) {
          errors.push(label + ': unknown key "' + cleanText(key) + '"');
        }
      }
      if (entry.rule !== undefined &&
          (typeof entry.rule !== 'string' ||
           (entry.rule !== '*' && entry.rule !== 'cycle' &&
            !RULE_ID.test(entry.rule)))) {
        errors.push(label + ': rule must be a rule id, "cycle", or "*"');
      }
      for (const field of ['from', 'to']) {
        if (!validPattern(entry[field])) {
          errors.push(label + ': ' + field + ' must be a glob pattern');
        }
      }
      if (typeof entry.reason !== 'string' || !entry.reason.trim() ||
          entry.reason.length > 1000 || CONTROL_OR_BIDI.test(entry.reason)) {
        errors.push(label + ': reason is required (an exception without a ' +
          'reason is suppression)');
      }
      if (!isIsoDate(entry.expires)) {
        errors.push(label + ': expires must be an ISO date (an exception ' +
          'without an expiry never gets re-decided)');
      } else if (!expiryWithinHorizon(entry.expires.slice(0, 10),
          options.now || new Date())) {
        errors.push(label + ': expires is more than 2 years out; an ' +
          'exception that far away suppresses without a review date');
      }
    });
  }
  if (config.modules !== undefined) {
    if (!Array.isArray(config.modules) || config.modules.length > 200 ||
        config.modules.some((mod) => !isPlainObject(mod) ||
          Object.keys(mod).some((k) => !['name', 'pattern'].includes(k)) ||
          typeof mod.name !== 'string' || !mod.name.trim() ||
          mod.name.length > 200 || CONTROL_OR_BIDI.test(mod.name) ||
          !validPattern(mod.pattern))) {
      errors.push('modules must be [{name, pattern}] with glob patterns');
    }
  }
  if (config.metrics !== undefined) {
    const zone = isPlainObject(config.metrics) ? config.metrics.zoneOfPain : undefined;
    errors.push(...unknownKeyErrors(config.metrics,
      new Set(['zoneOfPain']), 'metrics'));
    errors.push(...unknownKeyErrors(zone,
      new Set(['minCa', 'maxInstability']), 'metrics.zoneOfPain'));
    if (!isPlainObject(config.metrics) ||
        (zone !== undefined && (!isPlainObject(zone) ||
          (zone.minCa !== undefined &&
            (!Number.isInteger(zone.minCa) || zone.minCa < 1)) ||
          (zone.maxInstability !== undefined &&
            (typeof zone.maxInstability !== 'number' ||
             zone.maxInstability < 0 || zone.maxInstability > 1))))) {
      errors.push('metrics.zoneOfPain must be {minCa?: positive integer, ' +
        'maxInstability?: 0..1}');
    }
  }
  return errors;
}

function loadConfigFile(root, configPath, explicit) {
  const absolute = path.resolve(root, configPath);
  const relative = relPosix(root, absolute);
  if (relative.startsWith('../') || relative === '..' || path.isAbsolute(relative)) {
    throw new Error('--config must stay inside --root');
  }
  // Policy must not be redirectable by a committed symlink.
  let current = root;
  for (const part of relative.split('/')) {
    current = path.join(current, part);
    let stat;
    try { stat = fs.lstatSync(current); } catch (error) {
      if (error.code === 'ENOENT') {
        if (explicit) throw new Error('config not found: ' + configPath);
        return { config: null, configPath: null };
      }
      throw error;
    }
    if (stat.isSymbolicLink()) {
      throw new Error('config path contains a symlink (' + part +
        '); boundary policy must not be redirectable');
    }
  }
  const stat = fs.lstatSync(absolute);
  if (!stat.isFile()) throw new Error('config is not a regular file: ' + configPath);
  if (stat.size > MAX_CONFIG_BYTES) throw new Error('config exceeds size cap');
  let config;
  try {
    config = parseJsonStrict(fs.readFileSync(absolute, 'utf8'));
  } catch (error) {
    throw new Error(configPath + ': ' + error.message);
  }
  const errors = validateConfig(config);
  if (errors.length) {
    throw new Error(configPath + ': ' + errors.slice(0, 10).join('; '));
  }
  return { config, configPath: relative };
}

// --- Specifier scanning ---

// Mask comments, regex literals, and string/template contents so
// specifier-shaped text inside them is never mistaken for an edge.
// Each string literal becomes \u0001<index>\u0002 in the masked text;
// the literal values ride alongside. Newlines are preserved so line
// numbers stay exact.
function maskSource(text) {
  const strings = [];
  let masked = '';
  let prevSignificant = '';
  let wordBuffer = '';
  let memberWord = false;
  let pendingControlParen = false;
  const parenStack = [];
  const braceStack = [];
  let pendingExprBody = false;
  let wordStartPrev = '';
  let i = text.startsWith('#!') ? text.indexOf('\n') : 0;
  if (i === -1) i = text.length;
  masked += ' '.repeat(i);
  const blank = (chunk) => chunk.replace(/[^\n]/g, ' ');
  while (i < text.length) {
    const char = text[i];
    const next = text[i + 1] || '';
    if (char === '/' && next === '/') {
      let end = text.indexOf('\n', i);
      if (end === -1) end = text.length;
      masked += blank(text.slice(i, end));
      i = end;
      continue;
    }
    if (char === '/' && next === '*') {
      let end = text.indexOf('*/', i + 2);
      end = end === -1 ? text.length : end + 2;
      masked += blank(text.slice(i, end));
      i = end;
      continue;
    }
    if (char === "'" || char === '"') {
      let j = i + 1;
      let value = '';
      while (j < text.length && text[j] !== char && text[j] !== '\n') {
        if (text[j] === '\\' && j + 1 < text.length) {
          const esc = text.slice(j + 1, j + 8);
          const hex = /^x([0-9a-fA-F]{2})/.exec(esc) ||
            /^u\{([0-9a-fA-F]+)\}/.exec(esc) ||
            /^u([0-9a-fA-F]{4})/.exec(esc);
          const oct = /^([0-7]{1,3})/.exec(esc);
          if (hex) {
            value += String.fromCodePoint(parseInt(hex[1], 16));
            j += 1 + hex[0].length;
          } else if (oct) {
            value += String.fromCharCode(parseInt(oct[1], 8));
            j += 1 + oct[0].length;
          } else {
            value += text[j + 1];
            j += 2;
          }
        } else { value += text[j]; j += 1; }
      }
      const closed = text[j] === char;
      strings.push({ value, dynamic: false });
      masked += '\u0001' + (strings.length - 1) + '\u0002';
      i = closed ? j + 1 : j;
      prevSignificant = char;
      wordBuffer = '';
      continue;
    }
    if (char === '`') {
      let j = i + 1;
      let value = '';
      let dynamic = false;
      let depth = 0;
      let inner = '';
      let innerQuote = '';
      while (j < text.length) {
        if (depth > 0 && innerQuote) {
          inner += text[j];
          if (text[j] === '\\') {
            inner += text[j + 1] || '';
            j += 2;
            continue;
          }
          if (text[j] === innerQuote) innerQuote = '';
          j += 1;
          continue;
        }
        if (text[j] === '\\') {
          if (depth === 0) {
            const esc = text.slice(j + 1, j + 8);
            const hex = /^x([0-9a-fA-F]{2})/.exec(esc) ||
              /^u\{([0-9a-fA-F]+)\}/.exec(esc) ||
              /^u([0-9a-fA-F]{4})/.exec(esc);
            if (hex) {
              value += String.fromCodePoint(parseInt(hex[1], 16));
              inner += ' '.repeat(1 + hex[0].length);
              j += 1 + hex[0].length;
              continue;
            }
            value += text[j + 1] || '';
            inner += '  ';
          } else inner += text.slice(j, j + 2);
          j += 2;
          continue;
        }
        if (depth === 0 && text[j] === '`') break;
        if (text[j] === '$' && text[j + 1] === '{') {
          dynamic = true; depth += 1; inner += '  '; j += 2;
          continue;
        }
        if (depth > 0 && (text[j] === "'" || text[j] === '"' ||
            text[j] === '`') &&
            /(?:^|[(,=:[!&|?{};+\-*%<>^~])\s*$/.test(inner)) {
          innerQuote = text[j];
          inner += text[j];
          j += 1;
          continue;
        }
        if (depth > 0 && text[j] === '{') depth += 1;
        else if (depth > 0 && text[j] === '}') {
          depth -= 1;
          if (depth === 0) { inner += ' '; j += 1; continue; }
        } else if (depth === 0) value += text[j];
        inner += depth > 0 ? text[j]
          : (text[j] === '\n' ? '\n' : ' ');
        j += 1;
      }
      const chunk = text.slice(i, Math.min(j + 1, text.length));
      strings.push({ value, dynamic });
      const templateIndex = strings.length - 1;
      // Interpolation code is real code: mask it recursively so
      // `${require('./evil.js')}` still yields its edge.
      const innerMasked = maskSource(inner);
      const offset = strings.length;
      for (const entry of innerMasked.strings) strings.push(entry);
      masked += '\u0001' + templateIndex + '\u0002' +
        innerMasked.masked.replace(/\u0001(\d+)\u0002/g,
          (match, index) =>
            '\u0001' + (offset + Number(index)) + '\u0002') +
        '\n'.repeat(Math.max(0,
          (chunk.match(/\n/g) || []).length -
          (inner.match(/\n/g) || []).length));
      i = Math.min(j + 1, text.length);
      prevSignificant = '`';
      wordBuffer = '';
      continue;
    }
    if (char === '/' && next !== '=' &&
        (prevSignificant === '' ||
         '(,=:[!&|?{};+-*%<>^~'.includes(prevSignificant) ||
         masked.replace(/\s+$/, '').endsWith('...'))) {
      // Regex literal: consume to the closing slash outside a class.
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < text.length && text[j] !== '\n') {
        if (text[j] === '\\') { j += 2; continue; }
        if (text[j] === '[') inClass = true;
        else if (text[j] === ']') inClass = false;
        else if (text[j] === '/' && !inClass) { closed = true; break; }
        j += 1;
      }
      if (closed) {
        let end = j + 1;
        while (end < text.length && /[a-z]/i.test(text[end])) end += 1;
        masked += blank(text.slice(i, end));
        i = end;
        prevSignificant = '/';
        wordBuffer = '';
        continue;
      }
    }
    // Escaped keyword: ret\u0075rn is return.
    if (char === '\\' && next === 'u') {
      const esc = /^u\{([0-9a-fA-F]+)\}|^u([0-9a-fA-F]{4})/
        .exec(text.slice(i + 1, i + 9));
      if (esc) {
        const decoded = String.fromCodePoint(
          parseInt(esc[1] || esc[2], 16));
        masked += decoded;
        if (!wordBuffer) {
          memberWord = prevSignificant === '.' ||
            prevSignificant === '#';
        }
        wordBuffer = (wordBuffer + decoded).slice(-12);
        prevSignificant = !memberWord &&
          ['return', 'typeof', 'case', 'delete', 'void',
            'yield', 'await', 'new', 'in', 'of', 'throw', 'do',
            'else', 'instanceof', 'extends', 'default',
            'require', 'import', 'from'].includes(wordBuffer)
          ? '(' : decoded;
        i += 1 + esc[0].length;
        continue;
      }
    }
    masked += char;
    if ((char === '+' && next === '+') ||
        (char === '-' && next === '-')) {
      masked += next;
      prevSignificant = 'x'; // postfix/prefix: value context
      wordBuffer = '';
      i += 2;
      continue;
    }
    if (char === '{') {
      braceStack.push(pendingExprBody ||
        prevSignificant === '' ||
        '(,=:[!&|?;+-*%<>^~'.includes(prevSignificant)
        ? 'expr' : 'block');
      pendingExprBody = false;
    } else if (char === '}') {
      prevSignificant = braceStack.pop() === 'expr' ? 'x' : '}';
      wordBuffer = '';
      memberWord = false;
      i += 1;
      continue;
    }
    if (/[\w$]/.test(char)) {
      // Track the trailing word so `return /re/` masks as a regex.
      // Bounded buffer only: slicing the growing masked string here
      // would make masking quadratic on large files. A keyword as
      // a property name (x.return/2) is a value, not an operator.
      if (!wordBuffer) {
        memberWord = prevSignificant === '.' ||
          prevSignificant === '#';
        wordStartPrev = prevSignificant;
      }
      wordBuffer = (wordBuffer + char).slice(-12);
      if (!memberWord &&
          ['if', 'for', 'while', 'with', 'switch', 'catch']
            .includes(wordBuffer)) {
        pendingControlParen = true;
      }
      if (!memberWord &&
          ['class', 'function', 'async'].includes(wordBuffer) &&
          (wordStartPrev === '' ||
           '(,=:[!&|?;'.includes(wordStartPrev))) {
        pendingExprBody = true;
      }
      prevSignificant = !memberWord &&
        ['return', 'typeof', 'case', 'delete', 'void',
          'yield', 'await', 'new', 'in', 'of', 'throw', 'do',
          'else', 'instanceof', 'extends', 'default']
          .includes(wordBuffer)
        ? '(' : char;
    } else if (!/\s/.test(char)) {
      if (char === '(') {
        parenStack.push(pendingControlParen);
        pendingControlParen = false;
      } else if (char === ')') {
        // After a control paren a slash opens a regex:
        // if (x) /'/.test(y) — division otherwise.
        prevSignificant = parenStack.pop() ? '(' : char;
        wordBuffer = '';
        memberWord = false;
        i += 1;
        continue;
      }
      wordBuffer = '';
      memberWord = false;
      prevSignificant = char;
    }
    i += 1;
  }
  return { masked, strings };
}

function makeLineAt(masked) {
  const starts = [0];
  for (let i = 0; i < masked.length; i += 1) {
    if (masked[i] === '\n') starts.push(i + 1);
  }
  return (index) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (starts[mid] <= index) lo = mid; else hi = mid - 1;
    }
    return lo + 1;
  };
}

// Vue/Svelte SFCs: only <script> blocks carry imports. Blank
// everything else (template/style) length- and line-preserving
// so specifier lines stay true, and surface <script src="...">
// as an edge. An unclosed <script> block is a named dynamic
// gap, not clean. Astro files carry imports in frontmatter
// (--- ... ---) and in client <script> blocks; both are edges,
// the template between them is blanked.
function sfcScriptText(text, label) {
  const chars = [...text];
  const blank = (from, to) => {
    for (let i = from; i < to && i < chars.length; i += 1) {
      if (chars[i] !== '\n') chars[i] = ' ';
    }
  };
  const srcSpecifiers = [];
  let unclosed = false;
  blank(0, text.length);
  const openPattern = /<script\b([^>]*)>/gi;
  let match;
  while ((match = openPattern.exec(text)) !== null) {
    const contentStart = match.index + match[0].length;
    const close = /<\/script\s*>/i.exec(text.slice(contentStart));
    const contentEnd = close ? contentStart + close.index : text.length;
    if (!close) unclosed = true;
    for (let i = contentStart; i < contentEnd; i += 1) {
      chars[i] = text[i];
    }
    const src = /\bsrc\s*=\s*(['"])([^'"]+)\1/i.exec(match[1]);
    if (src) {
      srcSpecifiers.push({
        specifier: src[2], kind: label + '-script-src',
        line: text.slice(0, match.index).split('\n').length,
        typeOnly: false,
      });
    }
    openPattern.lastIndex = close
      ? contentEnd + close[0].length : text.length;
    if (!close) break;
  }
  return { text: chars.join(''), srcSpecifiers, unclosed };
}


function astroText(text) {
  const chars = [...text];
  const blank = (from, to) => {
    for (let i = from; i < to && i < chars.length; i += 1) {
      if (chars[i] !== '\n') chars[i] = ' ';
    }
  };
  const keep = (from, to) => {
    for (let i = from; i < to && i < text.length; i += 1) {
      chars[i] = text[i];
    }
  };
  blank(0, text.length);
  const unclosed = [];
  const open = /^---[^\S\n]*\r?\n/.exec(text);
  if (open) {
    const rest = text.slice(open[0].length);
    const close = /^---[^\S\n]*\r?$/m.exec(rest);
    if (close) {
      keep(open[0].length, open[0].length + close.index);
    } else {
      keep(open[0].length, text.length);
      unclosed.push('astro-frontmatter');
    }
  }
  const script = sfcScriptText(text, 'astro');
  const scriptChars = [...script.text];
  for (let i = 0; i < chars.length; i += 1) {
    if (scriptChars[i] !== ' ' && scriptChars[i] !== '\n') {
      chars[i] = scriptChars[i];
    }
  }
  if (script.unclosed) unclosed.push('astro-script');
  return { text: chars.join(''), srcSpecifiers: script.srcSpecifiers,
    unclosed };
}


// Template dynamic imports are edges too: Svelte
// {#await import('./x.js')}, Astro {await import('./x.js')},
// Vue @click="import('./x.js')" / {{ import('./x.js') }} live
// outside <script>/frontmatter, so blanking the template used
// to drop them silently. Only expression regions count — brace
// expressions (Svelte/Astro/MDX), Vue directive/binding
// attribute values and mustaches, inline on* handler attributes
// — never import-shaped prose text. A non-literal or
// concatenated specifier is a named dynamic gap.
function blankRanges(text, ranges) {
  const chars = [...text];
  for (const [from, to] of ranges) {
    for (let i = from; i < to && i < chars.length; i += 1) {
      if (chars[i] !== '\n') chars[i] = ' ';
    }
  }
  return chars.join('');
}
function scriptRanges(text) {
  const ranges = [];
  const openPattern = /<script\b[^>]*>/gi;
  let match;
  while ((match = openPattern.exec(text)) !== null) {
    const contentStart = match.index + match[0].length;
    const close = /<\/script\s*>/i.exec(text.slice(contentStart));
    const end = close ? contentStart + close.index + close[0].length
      : text.length;
    ranges.push([match.index, end]);
    openPattern.lastIndex = end;
    if (!close) break;
  }
  return ranges;
}
function templateText(text, relative) {
  const ranges = scriptRanges(text);
  if (/\.astro$/i.test(relative)) {
    const open = /^---[^\S\n]*\r?\n/.exec(text);
    if (open) {
      const rest = text.slice(open[0].length);
      const close = /^---[^\S\n]*\r?$/m.exec(rest);
      ranges.push([0, close
        ? open[0].length + close.index + close[0].length
        : text.length]);
    }
  }
  if (/\.mdx$/i.test(relative)) {
    // Fenced code and frontmatter are documentation, not edges.
    let fence = null;
    let offset = 0;
    for (const line of text.split('\n')) {
      const fenceMatch = /^\s*(```+|~~~+)/.exec(line);
      if (fenceMatch && !fence) fence = fenceMatch[1][0];
      else if (fenceMatch && fenceMatch[1][0] === fence) fence = null;
      else if (fence) ranges.push([offset, offset + line.length]);
      offset += line.length + 1;
    }
    const open = /^---[^\S\n]*\r?\n/.exec(text);
    if (open) {
      const rest = text.slice(open[0].length);
      const close = /^---[^\S\n]*\r?$/m.exec(rest);
      if (close) {
        ranges.push([0, open[0].length + close.index +
          close[0].length]);
      }
    }
  }
  return blankRanges(text, ranges);
}
function braceExpressionRanges(text) {
  const ranges = [];
  let i = 0;
  while (i < text.length) {
    if (text[i] !== '{') { i += 1; continue; }
    let depth = 0;
    let quote = null;
    let j = i;
    for (; j < text.length; j += 1) {
      const char = text[j];
      if (quote) {
        if (char === '\\') j += 1;
        else if (char === quote) quote = null;
        continue;
      }
      if (char === "'" || char === '"' || char === '`') quote = char;
      else if (char === '{') depth += 1;
      else if (char === '}') {
        depth -= 1;
        if (depth === 0) { j += 1; break; }
      }
    }
    ranges.push([i, j]);
    i = j;
  }
  return ranges;
}
function templateDynamicImports(text, relative) {
  const template = templateText(text, relative);
  const isVue = /\.vue$/i.test(relative);
  const regions = [];
  if (isVue) {
    // Mustaches and directive/binding/event attribute values are
    // expressions; plain attribute text is not.
    let match;
    const mustache = /\{\{[\s\S]*?\}\}/g;
    while ((match = mustache.exec(template)) !== null) {
      regions.push([match.index, match.index + match[0].length]);
    }
    const attr = /(?:^|[\s<])((?:@|:|v-)[\w:.-]*)\s*=\s*(['"])([\s\S]*?)\2/g;
    while ((match = attr.exec(template)) !== null) {
      const valueAt = match.index + match[0].indexOf(match[2]) + 1;
      regions.push([valueAt, valueAt + match[3].length]);
    }
  } else {
    regions.push(...braceExpressionRanges(template));
    // Inline event-handler attributes: onclick="import('./x')".
    let match;
    const attr = /(?:^|[\s<])on\w+\s*=\s*(['"])([\s\S]*?)\1/gi;
    while ((match = attr.exec(template)) !== null) {
      const valueAt = match.index + match[0].indexOf(match[1]) + 1;
      regions.push([valueAt, valueAt + match[2].length]);
    }
  }
  const specifiers = [];
  const dynamic = [];
  const lineAt = makeLineAt(template);
  for (const [from, to] of regions) {
    const region = template.slice(from, to);
    const pattern = /\bimport\s*\(/g;
    let match;
    while ((match = pattern.exec(region)) !== null) {
      const at = from + match.index;
      const line = lineAt(at);
      let k = match.index + match[0].length;
      while (k < region.length && /\s/.test(region[k])) k += 1;
      const quote = region[k];
      if (quote !== "'" && quote !== '"' && quote !== '`') {
        dynamic.push({ kind: 'dynamic-import', line });
        continue;
      }
      let j = k + 1;
      let value = '';
      let interpolated = false;
      while (j < region.length && region[j] !== quote) {
        if (region[j] === '\\' && j + 1 < region.length) {
          value += region[j + 1];
          j += 2;
          continue;
        }
        if (quote === '`' && region[j] === '$' &&
            region[j + 1] === '{') interpolated = true;
        value += region[j];
        j += 1;
      }
      let after = j + 1;
      while (after < region.length && /\s/.test(region[after])) {
        after += 1;
      }
      if (interpolated || region[after] === '+' || j >= region.length) {
        dynamic.push({ kind: 'dynamic-import', line });
      } else {
        specifiers.push({ specifier: value, kind: 'dynamic-import',
          line, typeOnly: false });
      }
    }
  }
  return { specifiers, dynamic };
}

// MDX carries ESM import/export statements in the document flow
// plus optional <script> blocks. Keep those (and only those):
// prose, JSX text, and fenced examples are blanked, line-true.
function mdxText(text) {
  const script = sfcScriptText(text, 'mdx');
  const chars = [...script.text];
  const template = templateText(text, 'page.mdx');
  const lines = template.split('\n');
  let offset = 0;
  let inStatement = false;
  for (const line of lines) {
    const starts = /^\s*(?:import|export)\b/.test(line) &&
      !/^\s*import\s*\(/.test(line);
    if (starts || inStatement) {
      for (let i = 0; i < line.length; i += 1) {
        chars[offset + i] = line[i];
      }
      inStatement = !/;\s*$/.test(line) &&
        !/\bfrom\s*(['"])[^'"]*\1\s*$/.test(line) &&
        !/^\s*(?:import|export)\s*(['"])[^'"]*\1\s*$/.test(line);
      if (/^\s*export\s+(?:const|let|var|function|class|default)\b/
          .test(line) && !/\bfrom\s*(['"])/.test(line)) {
        inStatement = false;
      }
    }
    offset += line.length + 1;
  }
  return { text: chars.join(''),
    srcSpecifiers: script.srcSpecifiers,
    unclosed: script.unclosed ? ['mdx-script'] : [] };
}

// CSS @import/@use/@forward specifiers, in .css/.scss files
// and in <style> blocks: @import "../infra/b.css" crosses the
// same declared boundary as a JS import of it. External URLs
// are leaves; interpolated/non-literal targets are gaps.
function cssImportSpecifiers(text) {
  const stripped = text.replace(/\/\*[\s\S]*?\*\//g,
    (comment) => comment.replace(/[^\n]/g, ' '));
  const specifiers = [];
  const dynamic = [];
  const lineAt = makeLineAt(stripped);
  const pattern =
    /@(?:import|use|forward)\s+(?:url\(\s*)?(['"])([^'"]+)\1|@import\s+url\(\s*([^\s'")]+)\s*\)|@(?:import|use|forward)\s+([^\s;]+)/g;
  let match;
  while ((match = pattern.exec(stripped)) !== null) {
    const value = match[2] || match[3];
    const line = lineAt(match.index);
    if (value && !value.includes('#{') && !value.includes('${')) {
      specifiers.push({ specifier: value, kind: 'css-import',
        line, typeOnly: false });
    } else {
      dynamic.push({ kind: 'css-import', line });
    }
  }
  // url(...) asset references outside @import cross the same
  // boundary: background: url(../infra/bg.png). Data/remote/
  // fragment URLs are leaves; interpolated ones are gaps.
  const urlPattern =
    /\burl\(\s*(?:(['"])([^'"]+)\1|([^\s'")]+))\s*\)/g;
  while ((match = urlPattern.exec(stripped)) !== null) {
    const value = match[2] || match[3];
    const line = lineAt(match.index);
    if (!value || /^(?:data:|https?:|\/\/|#)/i.test(value)) continue;
    if (value.includes('#{') || value.includes('${') ||
        value.includes('$')) {
      dynamic.push({ kind: 'css-url', line });
    } else if (!specifiers.some((spec) =>
        spec.specifier === value && spec.line === line)) {
      specifiers.push({ specifier: value, kind: 'css-url',
        line, typeOnly: true });
    }
  }
  specifiers.sort((a, b) => a.line - b.line);
  return { specifiers, dynamic };
}

// HTML attribute targets are boundary edges like <script
// src> and <link href>: <img src/srcset>, <iframe src>,
// <form action>, <a href>, <object data> and SVG
// <use href/xlink:href> naming a file across a declared
// boundary cross it. Remote/data/fragment/mail targets are
// leaves; navigation targets (a/form) with an absolute
// site path are routes, not files. A templated attribute
// value ({{...}}, ${...}, {expr}) is a named gap.
function htmlAttrSpecifiers(text, lineAt) {
  const specifiers = [];
  const dynamic = [];
  const attrsFor = {
    img: ['src', 'srcset'], source: ['src', 'srcset'],
    iframe: ['src'], form: ['action'], a: ['href'],
    area: ['href'], object: ['data'], embed: ['src'],
    use: ['href', 'xlink:href'], image: ['href', 'xlink:href'],
    link: ['href'], input: ['src'], video: ['src', 'poster'],
    audio: ['src'], track: ['src'],
  };
  const pushValue = (raw, line, kind, navigation) => {
    const value = String(raw || '').trim();
    if (!value || value.startsWith('#') ||
        /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(value)) return;
    if (navigation && value.startsWith('/')) return;
    if (!specifiers.some((spec) => spec.specifier === value &&
        spec.line === line)) {
      specifiers.push({ specifier: value, kind, line,
        typeOnly: true });
    }
  };
  const pushSrcset = (raw, line) => {
    // srcset candidates: URL then an optional descriptor,
    // comma-separated; a data: URL carries its own comma
    // but no whitespace, so scan URL-then-descriptor.
    let rest = String(raw || '');
    while (rest.trim()) {
      rest = rest.replace(/^[\s,]+/, '');
      if (!rest) break;
      const urlMatch = /^\S+/.exec(rest);
      if (!urlMatch) break;
      let url = urlMatch[0];
      rest = rest.slice(url.length);
      if (url.endsWith(',')) {
        url = url.replace(/,+$/, '');
      } else {
        // Skip the descriptor up to the candidate comma.
        const comma = rest.indexOf(',');
        rest = comma === -1 ? '' : rest.slice(comma + 1);
      }
      pushValue(url, line, 'html-attr', false);
    }
  };
  const tagPattern = new RegExp('<(' +
    Object.keys(attrsFor).join('|') + ')\\b([^>]*)>', 'gi');
  let tag;
  while ((tag = tagPattern.exec(text)) !== null) {
    const name = tag[1].toLowerCase();
    const line = lineAt(tag.index);
    for (const attr of attrsFor[name]) {
      const attrPattern = new RegExp(
        '(?:^|\\s)' + attr.replace(':', '\\:') +
        '\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\s"\'`=<>]+))',
        'gi');
      let found;
      while ((found = attrPattern.exec(tag[2])) !== null) {
        const value = found[1] ?? found[2] ?? found[3] ?? '';
        if (/\{\{|\$\{|^\{/.test(value.trim())) {
          if (!dynamic.some((entry) =>
              entry.kind === 'html-attr' && entry.line === line)) {
            dynamic.push({ kind: 'html-attr', line });
          }
          continue;
        }
        const navigation = ['a', 'area', 'form'].includes(name);
        const kind = ['a', 'area', 'link'].includes(name)
          ? 'html-link' : 'html-attr';
        if (attr === 'srcset') pushSrcset(value, line);
        else pushValue(value, line, kind, navigation);
      }
    }
  }
  return { specifiers, dynamic };
}

// .md ESM imports are line-shaped: import/export statements
// outside fences/frontmatter, plus <script>/<style> blocks.
// Running the full JS specifier suite over blanked prose
// length was quadratic on large documents and treated
// prose braces as template expressions.
function markdownSpecifiers(text) {
  const specifiers = [];
  const dynamic = [];
  const lines = text.split('\n');
  let fence = null;
  let inFrontmatter = lines[0] && /^---\s*$/.test(lines[0]);
  let statement = '';
  let statementLine = 0;
  const definedRefs = new Set();
  const usedRefs = [];
  const pushLink = (raw, lineNo, kind) => {
    const value = String(raw || '').replace(/^<|>$/g, '');
    // Pure anchors (#section), remote/data/mail links are
    // leaves; a relative link/image/reference target is an
    // edge like an import of the same file.
    if (!value || value.startsWith('#') ||
        /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(value)) return;
    if (!specifiers.some((spec) => spec.specifier === value &&
        spec.line === lineNo)) {
      // Document links are boundary edges, not import-cycle
      // edges: docs linking each other cyclically is normal.
      specifiers.push({ specifier: value, kind, line: lineNo,
        typeOnly: true });
    }
  };
  lines.forEach((line, index) => {
    if (inFrontmatter) {
      if (index > 0 && /^---\s*$/.test(line)) inFrontmatter = false;
      return;
    }
    const fenceMatch = /^\s*(```+|~~~+)/.exec(line);
    if (fenceMatch && !fence) { fence = fenceMatch[1][0]; return; }
    if (fenceMatch && fenceMatch[1][0] === fence) {
      fence = null;
      return;
    }
    if (fence) return;
    // Markdown link/image/reference/HTML-link targets.
    let linkMatch;
    const inlineLink =
      /!?\[[^\]]*\]\(\s*(<[^>\s]+>|[^\s)]+)(?:\s+["'][^"']*["'])?\s*\)/g;
    while ((linkMatch = inlineLink.exec(line)) !== null) {
      pushLink(linkMatch[1], index + 1, 'markdown-link');
    }
    const refDef =
      /^\s{0,3}\[([^\]]+)\]:\s*(<[^>\s]+>|\S+)/.exec(line);
    if (refDef) {
      definedRefs.add(refDef[1].trim().toLowerCase());
      pushLink(refDef[2], index + 1, 'markdown-reference');
    }
    const refUse = /!?\[([^\]]+)\]\[([^\]]*)\]/g;
    while ((linkMatch = refUse.exec(line)) !== null) {
      usedRefs.push({ ref: (linkMatch[2] || linkMatch[1])
        .trim().toLowerCase(), line: index + 1 });
    }
    // Inline HTML in Markdown (<a href>, <img src>, …)
    // carries the same edges as in an .html file.
    const htmlAttrs = htmlAttrSpecifiers(line, () => index + 1);
    for (const entry of htmlAttrs.specifiers) {
      pushLink(entry.specifier, index + 1, entry.kind);
    }
    for (const entry of htmlAttrs.dynamic) dynamic.push(entry);
    if (!statement &&
        !/^\s*(?:import|export)\b/.test(line)) return;
    if (!statement) statementLine = index + 1;
    statement += (statement ? ' ' : '') + line.trim();
    const from = /\bfrom\s*(['"])([^'"]+)\1/.exec(statement);
    const sideEffect = /^import\s*(['"])([^'"]+)\1/.exec(statement);
    if (from || sideEffect) {
      specifiers.push({
        specifier: (from || sideEffect)[2],
        kind: statement.startsWith('export')
          ? 'export-from' : 'import',
        line: statementLine,
        typeOnly: /^import\s+type\b/.test(statement),
      });
      statement = '';
    } else if (/;\s*$/.test(line) ||
        /^export\s+(?:const|let|var|function|class|default)\b/
          .test(statement)) {
      statement = '';
    }
  });
  void usedRefs;
  void definedRefs;
  const blockPattern =
    /<(script|style)\b[^>]*>([\s\S]*?)<\/\1\s*>/gi;
  let block;
  while ((block = blockPattern.exec(text)) !== null) {
    const contentAt = block.index + block[0].indexOf(block[2]);
    const lineOffset = text.slice(0, contentAt).split('\n').length - 1;
    const parsed = block[1].toLowerCase() === 'style'
      ? cssImportSpecifiers(block[2])
      : parseSpecifiers(block[2], 'inline.js');
    for (const entry of parsed.specifiers) {
      specifiers.push({ ...entry, line: entry.line + lineOffset });
    }
    for (const entry of parsed.dynamic) {
      dynamic.push({ ...entry, line: entry.line + lineOffset });
    }
  }
  specifiers.sort((a, b) => a.line - b.line);
  return { specifiers, dynamic };
}

// Returns { specifiers: [{specifier, kind, line, typeOnly}],
//           dynamic: [{kind, line}] } — non-literal dynamic specifiers
// are reported, never silently dropped.
function parseSpecifiers(text, relative = '') {
  const originalText = text;
  if (/\.(css|scss|sass|less)$/i.test(relative)) {
    return cssImportSpecifiers(text);
  }
  if (/\.md$/i.test(relative)) {
    return markdownSpecifiers(text);
  }
  // Triple-slash references are edges the comment masker
  // would otherwise erase: /// <reference path="../infra/db.ts" />
  const tripleSlash = [];
  {
    const lineAt = makeLineAt(text);
    const pattern =
      /^[ \t]*\/\/\/\s*<reference\s+(?:path|types)\s*=\s*(['"])([^'"]+)\1/gm;
    let ref;
    while ((ref = pattern.exec(text)) !== null) {
      tripleSlash.push({ specifier: ref[2],
        kind: 'triple-slash-reference',
        line: lineAt(ref.index), typeOnly: true });
    }
    // <reference lib="dom" /> names a builtin lib (leaf);
    // a path-shaped lib value is an edge like path=.
    const libPattern =
      /^[ \t]*\/\/\/\s*<reference\s+lib\s*=\s*(['"])([^'"]+)\1/gm;
    while ((ref = libPattern.exec(text)) !== null) {
      if (/[\/]/.test(ref[2]) || /\.[a-z]+$/i.test(ref[2])) {
        tripleSlash.push({ specifier: ref[2],
          kind: 'triple-slash-reference',
          line: lineAt(ref.index), typeOnly: true });
      }
    }
    // JSDoc type imports live in comments the masker erases:
    // /** @type {import('../infra/db.js').Db} */ is a
    // type-only boundary edge like typeof import(...).
    const commentPattern = /(?:^|\n)[ \t]*\/\*[\s\S]*?\*\//g;
    let comment;
    while ((comment = commentPattern.exec(text)) !== null) {
      const jsdoc =
        /\{\s*import\s*\(\s*(['"])([^'"]+)\1\s*\)/g;
      let found;
      while ((found = jsdoc.exec(comment[0])) !== null) {
        tripleSlash.push({ specifier: found[2],
          kind: 'jsdoc-import',
          line: lineAt(comment.index + found.index),
          typeOnly: true });
      }
    }
  }
  let extraSrc = [];
  let extraDynamic = [];
  let unclosedKinds = [];
  if (/\.(vue|svelte|astro|html|mdx)$/i.test(relative)) {
    // HTML attribute targets (<link href>, <img src/srcset>,
    // <iframe src>, <form action>, <a href>, <object data>,
    // SVG <use href>) are edges like <script src>;
    // remote/fragment targets are leaves.
    const lineAt = makeLineAt(originalText);
    const htmlAttrs = htmlAttrSpecifiers(originalText, lineAt);
    extraSrc.push(...htmlAttrs.specifiers);
    extraDynamic.push(...htmlAttrs.dynamic);
  }
  const sfc = /\.(vue|svelte)$/i.exec(relative);
  let templateImports = { specifiers: [], dynamic: [] };
  if (sfc) {
    const label = sfc[1].toLowerCase();
    templateImports = templateDynamicImports(text, relative);
    const extracted = sfcScriptText(text, label);
    text = extracted.text;
    extraSrc.push(...extracted.srcSpecifiers);
    if (extracted.unclosed) unclosedKinds = [label + '-script'];
  } else if (/\.astro$/i.test(relative)) {
    templateImports = templateDynamicImports(text, relative);
    const extracted = astroText(text);
    text = extracted.text;
    extraSrc.push(...extracted.srcSpecifiers);
    unclosedKinds = extracted.unclosed;
  } else if (/\.html$/i.test(relative)) {
    // HTML module/classic scripts are scanned like SFC scripts:
    // inline imports and <script src> are edges, markup is not.
    const extracted = sfcScriptText(text, 'html');
    text = extracted.text;
    extraSrc.push(...extracted.srcSpecifiers);
    if (extracted.unclosed) unclosedKinds = ['html-script'];
  } else if (/\.mdx$/i.test(relative)) {
    templateImports = templateDynamicImports(text, relative);
    const extracted = mdxText(text);
    text = extracted.text;
    extraSrc.push(...extracted.srcSpecifiers);
    unclosedKinds = extracted.unclosed;
  }
  const { masked, strings } = maskSource(text);
  const lineAt = makeLineAt(masked);
  const specifiers = [];
  const dynamic = [];
  const seen = new Map();
  const seenDynamic = new Set();
  const pushDynamic = (kind, line) => {
    const key = kind + '|' + line;
    if (seenDynamic.has(key)) return;
    seenDynamic.add(key);
    dynamic.push({ kind, line });
  };
  const add = (index, kind, at, typeOnly) => {
    const entry = strings[Number(index)];
    if (!entry) return;
    if (entry.dynamic) { pushDynamic(kind, lineAt(at)); return; }
    // Concatenated specifier: require('../infra/' + 'db.js') is a
    // non-literal specifier, not an edge to '../infra/'. The
    // literal placeholder followed by + is the tell.
    if (['require', 'dynamic-import', 'import-scripts', 'worker',
      'url', 'amd', 'fork', 'spawn-node', 'exec-target',
      'fs-read', 'test-mock', 'jiti', 'jitiFactory',
      'jitiInstance', 'importx', 'tsImport', 'tsx',
      'proxyquire', 'rewire', 'mockRequire', 'rewiremock',
      'importFresh', 'decache', 'clearModule',
      'requireUncached', 'freshRequire'].includes(kind)) {
      const placeholderAt = masked.indexOf(
        '\u0001' + index + '\u0002', at);
      if (placeholderAt !== -1 && /^\s*\+/.test(masked.slice(
          placeholderAt + String(index).length + 2))) {
        pushDynamic(kind, lineAt(at));
        return;
      }
    }
    const line = lineAt(at);
    const key = String(index); // same string literal, many patterns
    // One string literal is one occurrence however many loader
    // patterns match it (typeof import, Worker + URL, member
    // require); the first, most specific pattern wins.
    if (seen.has(key)) return;
    const record = {
      specifier: entry.value, kind, line, typeOnly: Boolean(typeOnly),
    };
    seen.set(key, record);
    specifiers.push(record);
  };
  let match;
  const fromPattern =
    /(?:^|[;{}])\s*(import|export)\b((?:[^{};\u0001]|\{[^{}]*\}){0,20000}?)\bfrom\s*\u0001(\d+)\u0002/gm;
  while ((match = fromPattern.exec(masked)) !== null) {
    const segment = match[2].trim();
    if (segment.includes(';')) continue;
    const typeOnly = /^type\b/.test(segment) && !/^type\s*=/.test(segment);
    // match.index is the statement anchor (often the previous line's
    // end); the keyword offset gives the import's own line.
    add(match[3], match[1] === 'import' ? 'import' : 'export-from',
      match.index + match[0].search(/\b(?:import|export)\b/), typeOnly);
  }
  const sideEffect = /\bimport\s*\u0001(\d+)\u0002/g;
  while ((match = sideEffect.exec(masked)) !== null) {
    add(match[1], 'import', match.index, false);
  }
  const requirePattern =
    /(?<![\w$.])(?:\(\s*)?require(?:\s*\.\s*resolve)?\s*(?:\?\.)?\s*\)?\s*\(\s*\u0001(\d+)\u0002|(?<![\w$.])module\s*\.\s*require\s*\(\s*\u0001(\d+)\u0002/g;
  while ((match = requirePattern.exec(masked)) !== null) {
    add(match[1] || match[2], 'require', match.index, false);
  }
  // Computed-member / aliased require: edge is dynamic, never
  // silently dropped. Literal placeholder still captures.
  const computedRequire =
    /(?<![\w$.])(?:module|require)\s*\[[^\]]*\]\s*\(\s*(?:\u0001(\d+)\u0002)?/g;
  while ((match = computedRequire.exec(masked)) !== null) {
    if (match[1]) add(match[1], 'require', match.index, false);
    else pushDynamic('require', lineAt(match.index));
  }
  const requireAlias =
    /(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:module\s*(?:\?\.)?\s*\.\s*)?require(?![\w$.])|\{\s*require\s*:\s*([A-Za-z_$][\w$]*)\s*\}\s*=\s*module\b|(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:[A-Za-z_$][\w$]*\s*(?:\?\.)?\s*\.\s*)?createRequire\s*(?:\?\.)?\s*\((?:[^()]|\([^()]*\))*\)|(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*\s*(?:\?\.)?\s*(?:\.\s*_load|\[\s*\u0001\d+\u0002\s*\])(?![\w$(])|(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:module\s*\.\s*)?require\s*\.\s*bind\s*\([^)]*\)/g;
  const aliasNames = new Set();
  while ((match = requireAlias.exec(masked)) !== null) {
    aliasNames.add(match[1] || match[2] || match[3] || match[4] || match[5]);
  }
  for (const aliasName of aliasNames) {
    const aliasCall = new RegExp(
      '(?<![\\w$.])' + aliasName +
      '\\s*(?:\\?\\.)?\\s*\\(\\s*\\u0001(\\d+)\\u0002', 'g');
    while ((match = aliasCall.exec(masked)) !== null) {
      add(match[1], 'require', match.index, false);
    }
  }
  const requireCall =
    /(?<![\w$.])require\s*\.\s*call\s*\([^,)]*,\s*\u0001(\d+)\u0002|(?<![\w$.])process\s*\.\s*mainModule\s*\.\s*require\s*\(\s*\u0001(\d+)\u0002/g;
  while ((match = requireCall.exec(masked)) !== null) {
    add(match[1] || match[2], 'require', match.index, false);
  }
  const localLoad = /\bfunction\s+_load\s*\(|\b(?:const|let|var)\s+_load\s*=\s*(?:async\s*)?(?:function|\()/.test(masked);
  const loaderCall = new RegExp(
    '(?<![\\w$.])(?:[A-Za-z_$][\\w$]*\\s*(?:\\?\\.|\\.)\\s*(?:_load|\\[\\s*\\u0001\\d+\\u0002\\s*\\])' +
    (localLoad ? '' : '|_load') +
    ')\\s*(?:\\?\\.)?\\s*\\(\\s*\\u0001(\\d+)\\u0002' +
    '|(?<![\\w$.])(?:[A-Za-z_$][\\w$]*\\s*(?:\\?\\.)?\\s*\\.\\s*)?createRequire\\s*(?:\\?\\.)?\\s*\\((?:[^()]|\\([^()]*\\))*\\)\\s*(?:\\?\\.)?\\s*\\(\\s*\\u0001(\\d+)\\u0002' +
    '|(?<![\\w$.])(?:module\\s*(?:\\?\\.|\\.)\\s*)?require\\s*(?:\\?\\.)?\\s*(?:\\(\\s*\\u0001(\\d+)\\u0002|\\.\\s*(?:call|apply)\\s*\\([^,)]*,\\s*\\[?\\s*\\u0001(\\d+)\\u0002|\\.\\s*bind\\s*\\([^)]*\\)\\s*\\(\\s*\\u0001(\\d+)\\u0002)' +
    '|(?<![\\w$.])Reflect\\s*\\.\\s*apply\\s*\\(\\s*(?:module\\s*\\.\\s*)?require\\s*,[^,)]*,\\s*\\[\\s*\\u0001(\\d+)\\u0002' +
    '|(?<![\\w$.])process\\s*(?:\\?\\.|\\.)\\s*mainModule\\s*(?:\\?\\.|\\.)\\s*require\\s*(?:\\?\\.)?\\s*\\(\\s*\\u0001(\\d+)\\u0002' +
    '|(?<![\\w$.])module\\s*(?:\\?\\.|\\.)\\s*require\\s*\\.\\s*resolve\\s*\\(\\s*\\u0001(\\d+)\\u0002', 'g');
  while ((match = loaderCall.exec(masked)) !== null) {
    add(match.slice(1).find(Boolean), 'require', match.index, false);
  }
  for (const aliasName of aliasNames) {
    const aliasApply = new RegExp(
      '(?<![\\w$.])' + aliasName +
      '\\s*\\.\\s*(?:call|apply)\\s*\\([^,)]*,\\s*\\[?\\s*\\u0001(\\d+)\\u0002',
      'g');
    while ((match = aliasApply.exec(masked)) !== null) {
      add(match[1], 'require', match.index, false);
    }
  }
  // Chained Module._load: the receiver is a call/bracket
  // result, not an identifier, so the loader pattern above
  // cannot see require('node:module')._load('../infra/db.js',
  // module, false) or the bracket spelling
  // require('node:module')['_load']('../infra/db.js', ...).
  // The first argument is the same boundary edge as a
  // require of that specifier; a non-literal target is a
  // named gap, never a false-clean.
  const chainedLoad =
    /[)\]]\s*(?:\?\.)?\s*(?:\.\s*_load|\[\s*\u0001(\d+)\u0002\s*\])\s*(?:\?\.)?\s*\(\s*(?:\u0001(\d+)\u0002)?/g;
  while ((match = chainedLoad.exec(masked)) !== null) {
    if (match[1] &&
        (strings[Number(match[1])] || {}).value !== '_load') {
      continue;
    }
    if (match[2]) add(match[2], 'require', match.index, false);
    else if (!/^\s*\)/.test(masked.slice(
        match.index + match[0].length))) {
      pushDynamic('require', lineAt(match.index));
    }
  }
  const memberLoadDynamic =
    /(?:[A-Za-z_$][\w$]*|[)\]])\s*(?:\?\.)?\s*(?:\.\s*_load|\[\s*\u0001(\d+)\u0002\s*\])\s*(?:\?\.)?\s*\(/g;
  while ((match = memberLoadDynamic.exec(masked)) !== null) {
    if (match[1] &&
        (strings[Number(match[1])] || {}).value !== '_load') {
      continue;
    }
    const rest = masked.slice(match.index + match[0].length);
    if (!/^\s*\u0001\d+\u0002/.test(rest) &&
        !/^\s*\)/.test(rest)) {
      pushDynamic('require', lineAt(match.index));
    }
  }
  if (!localLoad) {
    const bareLoadDynamic = /(?<![\w$.])_load\s*\(/g;
    while ((match = bareLoadDynamic.exec(masked)) !== null) {
      const rest = masked.slice(match.index + match[0].length);
      if (!/^\s*\u0001\d+\u0002/.test(rest) &&
          !/^\s*\)/.test(rest)) {
        pushDynamic('require', lineAt(match.index));
      }
    }
  }
  // Test-framework module references are boundary edges
  // like require/import of the same specifier:
  // jest.mock / vi.mock register (and may load) the named
  // module, jest.requireActual / vi.importActual load it
  // outright, and the doMock/requireMock/unmock/setMock
  // spellings name the same module. Jest's ESM spelling
  // jest.unstable_mockModule and node:test's mock.module
  // (also t.mock.module on a test context) name the same
  // module again, in optional-chain spellings too
  // (jest?.mock, mock?.module, t?.mock?.module,
  // jest.mock?.(...)): the ?. changes nothing about which
  // module is named. A domain file naming
  // ../infrastructure/db.js through any of them crosses a
  // domain->infrastructure rule exactly like an import; a
  // non-literal specifier is a named gap.
  const testMockNames = new Set([
    'mock', 'doMock', 'requireActual', 'importActual',
    'requireMock', 'unmock', 'deepUnmock', 'setMock',
    'unstable_mockModule',
  ]);
  // vitest.mock is the same reference as vi.mock, and a
  // computed concatenated member (jest['do' + 'Mock'])
  // names the same method as jest.doMock.
  const testMock =
    /(?<![\w$])(?:jest|vitest|vi)(?:\s*(?:\?\.|\.)\s*(mock|doMock|requireActual|importActual|requireMock|unmock|deepUnmock|setMock|unstable_mockModule)\b|\s*(?:\?\.)?\s*\[\s*\u0001(\d+)\u0002((?:\s*\+\s*\u0001\d+\u0002)*)\s*\])\s*(?:\?\.)?\s*\(\s*(?:\u0001(\d+)\u0002)?/g;
  const nodeMock =
    /(?<![\w$])(?:[A-Za-z_$][\w$]*\s*(?:\?\.|\.)\s*)?mock(?:\s*(?:\?\.|\.)\s*(module)\b|\s*(?:\?\.)?\s*\[\s*\u0001(\d+)\u0002((?:\s*\+\s*\u0001\d+\u0002)*)\s*\])\s*(?:\?\.)?\s*\(\s*(?:\u0001(\d+)\u0002)?/g;
  for (const [pattern, names] of [
    [testMock, testMockNames],
    [nodeMock, new Set(['module'])],
  ]) {
    while ((match = pattern.exec(masked)) !== null) {
      if (match[2]) {
        const methodName =
          ((strings[Number(match[2])] || {}).value || '') +
          [...String(match[3] || '')
            .matchAll(/\u0001(\d+)\u0002/g)]
            .map((part) =>
              (strings[Number(part[1])] || {}).value || '')
            .join('');
        if (!names.has(methodName)) continue;
      }
      if (match[4]) {
        add(match[4], 'test-mock', match.index, false);
      } else if (!/^\s*\)/.test(masked.slice(
          match.index + match[0].length))) {
        pushDynamic('test-mock', lineAt(match.index));
      }
    }
  }
  // Dependency-injection test loaders name modules the same
  // way: proxyquire(path, stubs) / proxyquire.load /
  // proxyquire.noCallThru()(path, stubs), rewire(path),
  // mockRequire(path, stub) / mockRequire.reRequire(path),
  // and testdouble's td.replace(path[, stub]) all load (or
  // stub) the named module, so a cross-domain specifier
  // through any of them is the same edge as an import, and
  // a non-literal specifier is a named gap. proxyquire stub
  // KEYS are edges too (proxyquire('./order',
  // { '../infrastructure/db.js': stub }) names the infra
  // module it replaces). Aliases bound from the packages
  // (const pq = require('proxyquire'); pq(...),
  // import td from 'testdouble'; td.replace(...)) carry
  // the same meaning. td.replace(obj, 'method') is the
  // object-method form and names no module, so it is
  // ignored rather than gapped. The same loaders in
  // their other spellings name the same module:
  // proxyquireStrict(path, stubs),
  // proxyquire.noPreserveCache()(path, stubs) (and the
  // computed proxyquire['load'] / ['noPreserveCache']
  // forms), a destructured mock-require
  // (const { default: mr } = require('mock-require')),
  // rewiremock(path).with(stub), mockery.registerMock
  // (path, stub), computed stub members
  // (td['replace'](path), mockery['registerMock'](path)),
  // and an Object.assign stub copy
  // (const stub = Object.assign({}, td); stub.replace
  // (path), Object.assign({}, jest).mock(path)).
  // Aliasing carries the loader too: a directly-required
  // loader called in place, a plain/object/array alias,
  // call/apply/Reflect.apply invocation, a destructured
  // or aliased jest, vitest, rewiremock.proxy, and a
  // namespace import's default member. Container reads
  // (a[0], pq = a[0], Object.assign/Object.values
  // aliases), a decided selection
  // (pq = true ? proxyquire : verify), bind/curried
  // chains (proxyquire.bind(null),
  // require('proxyquire').noCallThru()
  // .noPreserveCache()(...)), a jest member alias
  // (m = jest.mock, let m; m = jest.mock), and
  // call/apply/Reflect.apply of a jest member
  // (jest.mock.call(...), Reflect.apply(jest.mock, ...))
  // name the same module again.
  {
    const loaderPackages = new Map([
      ['proxyquire', 'proxyquire'], ['rewire', 'rewire'],
      ['mock-require', 'mockRequire'],
      ['testdouble', 'td'],
      ['rewiremock', 'rewiremock'],
      ['rewiremock/node', 'rewiremock'],
      ['rewiremock/webpack', 'rewiremock'],
      ['mockery', 'mockery'],
      // Cache-busting loaders name the module they load
      // (or evict) exactly like require does:
      // import-fresh(path), decache(path),
      // clear-module(path), require-uncached(path),
      // fresh-require(path) — through an alias, an ESM
      // default/namespace import, or called in place
      // (require('import-fresh')(path)) alike. A
      // same-domain target stays clean and a non-literal
      // specifier is a named gap, as for every loader.
      ['import-fresh', 'importFresh'],
      ['decache', 'decache'],
      ['clear-module', 'clearModule'],
      ['require-uncached', 'requireUncached'],
      ['fresh-require', 'freshRequire'],
      // Runtime TS/ESM loaders: jiti's default export
      // loads a specifier (or, called with a base
      // filename/URL, returns the loader that does),
      // its named createJiti(base) factory returns that
      // loader, and importx(specifier, parent) loads
      // the specifier. Cross-domain targets are edges,
      // same-domain targets stay clean, and a
      // non-literal specifier is a named gap.
      ['jiti', 'jiti'],
      ['importx', 'importx'],
      // tsx's API entry points export tsImport
      // (specifier, base): tsImport(specifier,
      // import.meta.url) from 'tsx/esm/api' and
      // tsImport(specifier, __filename) from
      // 'tsx/cjs/api' load the specifier relative to
      // the base argument, exactly like importx. The
      // package value is the module object; the
      // tsImport member is the loader.
      ['tsx/esm/api', 'tsx'],
      ['tsx/cjs/api', 'tsx'],
    ]);
    const bareLoaders = new Map([
      // require itself is a loader like any other: its
      // aliases, container reads, .bind/.call/.apply
      // forms, and createRequire results name the same
      // specifier, and a non-literal one is a gap.
      ['require', 'require'],
      ['proxyquire', 'proxyquire'], ['rewire', 'rewire'],
      ['mockRequire', 'mockRequire'],
      ['proxyquireStrict', 'proxyquire'],
      ['rewiremock', 'rewiremock'],
      ['importFresh', 'importFresh'],
      ['decache', 'decache'],
      ['clearModule', 'clearModule'],
      ['requireUncached', 'requireUncached'],
      ['freshRequire', 'freshRequire'],
      ['createJiti', 'jitiFactory'],
      ['jiti', 'jiti'],
      ['importx', 'importx'],
      ['tsImport', 'tsImport'],
      // AMD define/requirejs are loaders whose
      // specifier is a dependency array:
      // define([spec], factory), define('name',
      // [spec], factory), and the bind/container
      // spellings define.bind(null, [spec], f)() and
      // [define][0]([spec], f) name the same edge; a
      // non-literal entry is a named gap. A factory/
      // object form with no dependency array names no
      // module.
      ['define', 'amd'],
      ['requirejs', 'amd'],
    ]);
    const replaceObjects = new Set(['td', 'testdouble']);
    const mockeryObjects = new Set(['mockery']);
    const jestObjects = new Set(['jest', 'vi', 'vitest']);
    // Member accesses holding a bare loader:
    // const o = { pq: proxyquire }; o.pq(path), and a
    // namespace import's default
    // (import * as pq from 'proxyquire'; pq.default(path)).
    const objectMemberLoaders = new Map();
    // Arguments bound by .bind on a loader alias:
    // const load = jiti.bind(null, spec); load() loads
    // spec exactly like jiti(spec).
    const boundLoaderArgs = new Map();
    // Bare functions destructured from a loader object:
    // const { replace } = require('testdouble');
    // const { registerMock } = require('mockery');
    const bareMemberLoaders = new Map();
    // Member accesses holding a jest/td/mockery member
    // function (const o = { m: jest.mock }; o.m(path))
    // or a whole jest/td/mockery object
    // (const o = { j: jest }; o.j.mock(path),
    // const a = [jest]; a[0].mock(path)).
    const objectMemberMembers = new Map();
    const memberObjects = new Map();
    const mockeryMembers = new Set([
      'registerMock', 'registerSubstitute',
      'registerAllowable', 'registerAllowables',
    ]);
    // Loader-expression evaluation: an expression that
    // evaluates to a DI loader, a jest/td/mockery member
    // function, or a whole jest/td/mockery object,
    // however it is spelled — a plain alias, a container
    // read (a[0], o.pq, Object.values({ f: proxyquire })
    // [0], Object.assign({}, { f: proxyquire }).f), a
    // decided selection (true ? proxyquire : verify), a
    // bind/curried chain (proxyquire.bind(null),
    // proxyquire.noCallThru().noPreserveCache()), a
    // directly-required loader, or an IIFE returning one.
    // An undecided selection that may yield the loader
    // counts: calling it may load the named module.
    const stripBoundaryParens = (expr) => {
      let text = String(expr || '').trim();
      while (text.startsWith('(')) {
        let depth = 0;
        let close = -1;
        for (let i = 0; i < text.length; i += 1) {
          if ('([{'.includes(text[i])) depth += 1;
          else if (')]}'.includes(text[i])) {
            depth -= 1;
            if (depth === 0) { close = i; break; }
          }
        }
        if (close !== text.length - 1) break;
        text = text.slice(1, -1).trim();
      }
      return text;
    };
    const splitBoundaryTop = (text, separator) => {
      const parts = [];
      let depth = 0;
      let start = 0;
      for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) depth -= 1;
        else if (depth === 0 &&
            text.startsWith(separator, i)) {
          parts.push(text.slice(start, i));
          i += separator.length - 1;
          start = i + 1;
        }
      }
      parts.push(text.slice(start));
      return parts;
    };
    const boundaryCallArgs = (text, open) => {
      let depth = 0;
      for (let i = open; i < text.length; i += 1) {
        if ('([{'.includes(text[i])) depth += 1;
        else if (')]}'.includes(text[i])) {
          depth -= 1;
          if (depth === 0) {
            return { args: splitBoundaryTop(
                text.slice(open + 1, i), ',')
              .map((arg) => arg.trim()).filter(Boolean),
              close: i };
          }
        }
      }
      return null;
    };
    const boundaryStringValue = (expr) => {
      const found = /^\u0001(\d+)\u0002$/
        .exec(String(expr || '').trim());
      return found
        ? (strings[Number(found[1])] || {}).value : null;
    };
    const objectEntriesOf = (expr) => {
      const text = stripBoundaryParens(expr);
      if (text.startsWith('{') && text.endsWith('}')) {
        const members = new Map();
        for (const part of splitBoundaryTop(
            text.slice(1, -1), ',')) {
          const entry = part.trim();
          if (!entry) continue;
          if (entry.startsWith('...')) {
            const spread = objectEntriesOf(
              entry.slice(3).trim());
            if (spread) {
              for (const [key, value] of spread) {
                members.set(key, value);
              }
            } else members.clear();
            continue;
          }
          const pair = /^([A-Za-z_$][\w$]*|\u0001\d+\u0002)\s*:\s*([\s\S]*)$/
            .exec(entry);
          if (pair) {
            const key = boundaryStringValue(pair[1]) || pair[1];
            members.set(key, pair[2].trim());
          } else if (/^[A-Za-z_$][\w$]*$/.test(entry)) {
            members.set(entry, entry);
          }
        }
        return members;
      }
      const assign = /^Object\s*\.\s*assign\s*\(/.exec(text);
      if (assign) {
        const call = boundaryCallArgs(
          text, assign[0].length - 1);
        if (!call || call.close !== text.length - 1) {
          return null;
        }
        const members = new Map();
        for (const arg of call.args) {
          const source = objectEntriesOf(arg);
          if (!source) { members.clear(); continue; }
          for (const [key, value] of source) {
            members.set(key, value);
          }
        }
        return members;
      }
      const fromEntries =
        /^Object\s*\.\s*fromEntries\s*\(/.exec(text);
      if (fromEntries) {
        const call = boundaryCallArgs(
          text, fromEntries[0].length - 1);
        if (!call || call.close !== text.length - 1) {
          return null;
        }
        const pairs = arrayEntriesOf(call.args[0] || '');
        if (!pairs) return null;
        const members = new Map();
        for (const pairText of pairs) {
          const pair = arrayEntriesOf(pairText);
          if (!pair || pair.length < 2) continue;
          const key = boundaryStringValue(pair[0]);
          if (key) members.set(key, pair[1]);
        }
        return members;
      }
      if (/^[A-Za-z_$][\w$]*$/.test(text)) {
        const members = new Map();
        for (const [access, kind] of objectMemberLoaders) {
          if (access.startsWith(text + '.')) {
            members.set(access.slice(text.length + 1),
              { loaderKind: kind });
          }
        }
        for (const [access, member] of objectMemberMembers) {
          if (access.startsWith(text + '.')) {
            members.set(access.slice(text.length + 1),
              { memberName: member });
          }
        }
        return members.size ? members : null;
      }
      const read = containerReadOf(text);
      return read && typeof read === 'string'
        ? objectEntriesOf(read) : null;
    };
    const arrayEntriesOf = (expr) => {
      const text = stripBoundaryParens(expr);
      if (text.startsWith('[') && text.endsWith(']')) {
        const elements = [];
        for (const part of splitBoundaryTop(
            text.slice(1, -1), ',')) {
          const entry = part.trim();
          if (!entry) continue;
          if (entry.startsWith('...')) {
            const spread = arrayEntriesOf(
              entry.slice(3).trim());
            if (spread) elements.push(...spread);
            else elements.push('');
            continue;
          }
          elements.push(entry);
        }
        return elements;
      }
      const factory =
        /^(?:Array\s*\.\s*(of|from)|Object\s*\.\s*(values|entries|keys))\s*\(/
          .exec(text);
      if (factory) {
        const call = boundaryCallArgs(
          text, factory[0].length - 1);
        if (!call || call.close !== text.length - 1) {
          const read = containerReadOf(text);
          return read && typeof read === 'string'
            ? arrayEntriesOf(read) : null;
        }
        if (factory[1] === 'of') return call.args;
        if (factory[1] === 'from') {
          return call.args.length > 1
            ? null : arrayEntriesOf(call.args[0] || '');
        }
        const members = objectEntriesOf(call.args[0] || '');
        if (!members) return null;
        if (factory[2] === 'values') {
          return [...members.values()];
        }
        if (factory[2] === 'keys') return [...members.keys()];
        return [...members].map(([key, value]) =>
          typeof value === 'string'
            ? '[\u0001' + '0\u0002, ' + value + ']'
            : value);
      }
      // Copying/transforming array methods preserve the
      // entries they carry: [require].flatMap(x => [x])
      // [0], [require].map(x => x)[0],
      // [require].filter(() => true)[0],
      // [[require]].flat()[0], [require].slice()[0] and
      // [require].concat([])[0] read require back
      // exactly like [require][0].
      const copying =
        /^([\s\S]+?)\s*(?:\?\.|\.)\s*(map|flatMap|filter|flat|slice|concat|toReversed|reverse|toSorted|sort|with|toSpliced|splice|fill|copyWithin)\s*(?:\?\.)?\s*\(/
          .exec(text);
      if (copying) {
        const open = copying[0].length - 1;
        const call = boundaryCallArgs(text, open);
        if (call && call.close === text.length - 1) {
          const elements = arrayEntriesOf(copying[1]);
          if (!elements) return null;
          const method = copying[2];
          if (method === 'map' || method === 'flatMap') {
            const callback = boundaryCallback(call.args[0]);
            if (!callback) return null;
            const mapped = elements.map((entry) =>
              typeof entry === 'string'
                ? substituteBoundaryParam(callback.returned,
                    callback.param, entry)
                : entry);
            if (method === 'map') return mapped;
            const flattened = [];
            for (const entry of mapped) {
              const inner = typeof entry === 'string'
                ? arrayEntriesOf(entry) : null;
              if (inner) flattened.push(...inner);
              else flattened.push(entry);
            }
            return flattened;
          }
          if (method === 'filter') return elements;
          if (method === 'flat') {
            const flattened = [];
            for (const entry of elements) {
              const inner = typeof entry === 'string'
                ? arrayEntriesOf(entry) : null;
              if (inner) flattened.push(...inner);
              else flattened.push(entry);
            }
            return flattened;
          }
          if (method === 'slice') {
            const numeric = (arg) =>
              /^-?\d+$/.test(String(arg || '').trim())
                ? Number(arg) : undefined;
            return elements.slice(numeric(call.args[0]),
              numeric(call.args[1]));
          }
          if (method === 'concat') {
            const joined = [...elements];
            for (const arg of call.args) {
              const inner = arrayEntriesOf(arg);
              if (inner) joined.push(...inner);
              else joined.push(arg);
            }
            return joined;
          }
          if (method === 'toReversed' ||
              method === 'reverse') {
            return [...elements].reverse();
          }
          if (method === 'with') {
            const at = /^-?\d+$/.test(
                String(call.args[0] || '').trim())
              ? Number(call.args[0]) : null;
            if (at === null) return elements;
            const copy = [...elements];
            copy[at < 0 ? copy.length + at : at] =
              call.args[1];
            return copy;
          }
          if (method === 'fill') {
            return elements.map(() => call.args[0]);
          }
          if (method === 'splice' ||
              method === 'toSpliced') {
            const start = /^-?\d+$/.test(
                String(call.args[0] || '').trim())
              ? Number(call.args[0]) : 0;
            const count = /^-?\d+$/.test(
                String(call.args[1] || '').trim())
              ? Number(call.args[1]) : elements.length;
            return method === 'splice'
              ? elements.slice(start, start + count)
              : [...elements.slice(0, start),
                  ...call.args.slice(2),
                  ...elements.slice(start + count)];
          }
          return elements;
        }
      }
      if (/^[A-Za-z_$][\w$]*$/.test(text)) {
        const elements = [];
        for (const [access, kind] of objectMemberLoaders) {
          const found = new RegExp('^' + text +
            '\\.(\\d+)$').exec(access);
          if (found) {
            elements[Number(found[1])] = { loaderKind: kind };
          }
        }
        for (const [access, member] of objectMemberMembers) {
          const found = new RegExp('^' + text +
            '\\.(\\d+)$').exec(access);
          if (found) {
            elements[Number(found[1])] =
              { memberName: member };
          }
        }
        return elements.length ? elements : null;
      }
      const read = containerReadOf(text);
      return read && typeof read === 'string'
        ? arrayEntriesOf(read) : null;
    };
    // A callback's parameter and returned expression:
    // x => [x], (x) => x, function (x) { return x; }.
    const boundaryCallback = (expr) => {
      const text = stripBoundaryParens(
        String(expr || '').trim());
      const fn =
        /^(?:async\s*)?function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\(\s*([A-Za-z_$][\w$]*)[^)]*\)\s*\{([\s\S]*)\}$/
          .exec(text);
      if (fn) {
        const returned =
          /^\s*return\b\s*([\s\S]*?);?\s*$/
            .exec(fn[2]);
        return returned
          ? { param: fn[1], returned: returned[1].trim() }
          : null;
      }
      let depth = 0;
      for (let i = 0; i + 1 < text.length; i += 1) {
        const char = text[i];
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) depth -= 1;
        else if (depth === 0 && char === '=' &&
            text[i + 1] === '>') {
          const paramsText = stripBoundaryParens(
            text.slice(0, i).trim());
          const param = splitBoundaryTop(paramsText, ',')[0]
            .trim().replace(/\s*=[\s\S]*$/, '');
          if (!/^[A-Za-z_$][\w$]*$/.test(param)) {
            return null;
          }
          let returned = text.slice(i + 2).trim();
          if (returned.startsWith('{')) {
            const inner =
              /^\{\s*return\b\s*([\s\S]*?);?\s*\}$/
                .exec(returned);
            if (!inner) return null;
            returned = inner[1].trim();
          }
          return { param, returned };
        }
      }
      return null;
    };
    const substituteBoundaryParam = (returned, param,
        value) => {
      const text = String(returned).trim();
      if (text === param) return value;
      return text.replace(new RegExp(
        '(?<![\\w$.])' + param + '(?![\\w$])', 'g'),
        '(' + value + ')');
    };
    // The entry expression a container read names:
    // a[0], o.pq, o['pq'], [proxyquire].at(0) / .pop() /
    // .shift(), Object.values({ f: proxyquire })[0].
    const containerReadOf = (expr) => {
      const text = stripBoundaryParens(expr);
      // Search reads return an element:
      // [require].find(() => true),
      // [require].findLast(() => true) and
      // [require].find(x => x) read require back. A
      // literal-false predicate returns undefined; an
      // unknown predicate may return the loader
      // element, so it counts (may-semantics).
      const search =
        /^([\s\S]+?)\s*(?:\?\.|\.)\s*(find|findLast)\s*(?:\?\.)?\s*\(/
          .exec(text);
      if (search) {
        const open = search[0].length - 1;
        const call = boundaryCallArgs(text, open);
        if (call && call.close === text.length - 1) {
          const elements = arrayEntriesOf(search[1]);
          if (!elements || !elements.length) return null;
          const ordered = search[2] === 'findLast'
            ? [...elements].reverse() : elements;
          const callback = boundaryCallback(call.args[0]);
          const returned = callback
            ? stripBoundaryParens(callback.returned) : null;
          if (returned === 'false' || returned === '0' ||
              returned === 'null' ||
              returned === 'undefined') return null;
          if (returned === 'true') return ordered[0];
          if (callback && returned === callback.param) {
            return ordered.find((entry) =>
              typeof entry !== 'string' ||
              exprKind(entry) ||
              boundaryStringValue(entry) ||
              (/^-?\d+(?:\.\d+)?$/.test(entry.trim()) &&
                Number(entry) !== 0)) || null;
          }
          return ordered.find((entry) =>
            typeof entry !== 'string' || exprKind(entry)) ||
            ordered[0];
        }
      }
      const elementMethod =
        /^([\s\S]+?)\s*(?:\?\.|\.)\s*(at|pop|shift)\s*(?:\?\.)?\s*\(([^()]*)\)$/
          .exec(text);
      if (elementMethod) {
        const elements = arrayEntriesOf(elementMethod[1]);
        if (!elements || !elements.length) return null;
        let at = null;
        if (elementMethod[2] === 'pop') {
          at = elements.length - 1;
        } else if (elementMethod[2] === 'shift') at = 0;
        else if (/^-?\d+$/.test(elementMethod[3].trim())) {
          const index = Number(elementMethod[3].trim());
          at = index < 0 ? elements.length + index : index;
        }
        return at === null ? null : elements[at] || null;
      }
      if (text.endsWith(']')) {
        let depth = 0;
        let open = -1;
        for (let i = text.length - 1; i >= 0; i -= 1) {
          if (text[i] === ']') depth += 1;
          else if (text[i] === '[') {
            depth -= 1;
            if (depth === 0) { open = i; break; }
          }
        }
        if (open <= 0) return null;
        const base = stripBoundaryParens(
          text.slice(0, open).replace(/\?\.\s*$/, ''));
        const keyText = text.slice(open + 1, -1).trim();
        if (/^-?\d+$/.test(keyText)) {
          const elements = arrayEntriesOf(base);
          if (!elements) return null;
          const index = Number(keyText);
          return elements[
            index < 0 ? elements.length + index : index] ||
            null;
        }
        const key = boundaryStringValue(keyText);
        if (!key) return null;
        const members = objectEntriesOf(base);
        return members && members.has(key)
          ? members.get(key) : null;
      }
      const memberRead =
        /^([\s\S]+?)\s*(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)$/
          .exec(text);
      if (memberRead) {
        const members = objectEntriesOf(memberRead[1]);
        return members && members.has(memberRead[2])
          ? members.get(memberRead[2]) : null;
      }
      return null;
    };
    const boundaryTruthiness = (expr) => {
      const text = stripBoundaryParens(expr);
      if (/^(?:true|Infinity)$/.test(text) ||
          (/^-?\d+(?:\.\d+)?$/.test(text) &&
            Number(text) !== 0) ||
          /^-?(?:0[xX][0-9a-fA-F_]+|\d[\d_]*)n$/.test(text) &&
            !/^[0_]+n$/.test(text.replace(/^-/, ''))) {
        return true;
      }
      if (/^(?:false|null|undefined|NaN|0|0\.0|0n)$/
          .test(text)) return false;
      const string = boundaryStringValue(text);
      if (string !== null) return string.length > 0;
      if (text.startsWith('!')) {
        const inner = boundaryTruthiness(text.slice(1));
        return inner === null ? null : !inner;
      }
      if ((text.startsWith('[') && text.endsWith(']')) ||
          (text.startsWith('{') && text.endsWith('}')) ||
          /^Symbol\s*\(/.test(text) ||
          /^new\s+/.test(text)) return true;
      const kind = exprKind(text);
      if (kind) return true;
      return null;
    };
    const splitBoundaryTernary = (text) => {
      let depth = 0;
      let question = -1;
      for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) depth -= 1;
        else if (depth === 0 && char === '?' &&
            text[i + 1] !== '.' && text[i + 1] !== '?') {
          question = i;
          break;
        }
      }
      if (question === -1) return null;
      depth = 0;
      let nested = 0;
      for (let i = question + 1; i < text.length; i += 1) {
        const char = text[i];
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) depth -= 1;
        else if (depth === 0 && char === '?' &&
            text[i + 1] !== '.' && text[i + 1] !== '?') {
          nested += 1;
        } else if (depth === 0 && char === ':') {
          if (nested === 0) {
            return [text.slice(0, question),
              text.slice(question + 1, i),
              text.slice(i + 1)];
          }
          nested -= 1;
        }
      }
      return null;
    };
    const mayKind = (kinds) => {
      const present = kinds.filter(Boolean);
      if (!present.length) return null;
      const loader = present.find(
        (kind) => kind.type === 'loader');
      if (loader) return loader;
      const member = present.find(
        (kind) => kind.type === 'member');
      if (member) return member;
      return present[0];
    };
    const isJitiBaseArg = (arg) =>
      /^(?:__filename|__dirname|import\s*\.\s*meta\s*\.\s*(?:url|filename|dirname)|(?:fileURLToPath|pathToFileURL)\s*\([\s\S]*\)|process\s*\.\s*cwd\s*\(\s*\))$/
        .test(stripBoundaryParens(String(arg || '').trim()));
    function exprKind(expr) {
      const text = stripBoundaryParens(
        String(expr || '').trim().replace(/^await\s+/, ''));
      if (!text) return null;
      if (/^[A-Za-z_$][\w$]*$/.test(text)) {
        if (bareLoaders.has(text)) {
          return { type: 'loader',
            kind: bareLoaders.get(text) };
        }
        if (bareMemberLoaders.has(text)) {
          return { type: 'member',
            member: bareMemberLoaders.get(text) };
        }
        if (jestObjects.has(text)) return { type: 'jest' };
        if (replaceObjects.has(text)) return { type: 'td' };
        if (mockeryObjects.has(text)) {
          return { type: 'mockery' };
        }
        return null;
      }
      // createRequire(base) returns a require loader:
      // const r = createRequire(__filename); r(spec),
      // module.createRequire(__filename)(spec), and
      // require('node:module').createRequire(base)(spec)
      // all load spec like require(spec).
      if (/^(?:[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*\s*(?:\?\.|\.)\s*)?createRequire\s*(?:\?\.)?\s*\([\s\S]*\)$/
            .test(text) ||
          /^require\s*(?:\?\.)?\s*\(\s*\u0001\d+\u0002\s*\)\s*(?:\?\.|\.)\s*createRequire\s*(?:\?\.)?\s*\([\s\S]*\)$/
            .test(text)) {
        return { type: 'loader', kind: 'require' };
      }
      if (/^module\s*(?:\?\.|\.)\s*require$/.test(text)) {
        return { type: 'loader', kind: 'require' };
      }
      // Member of a known object: jest.mock, j.doMock,
      // td.replace, mockery.registerMock, o.pq, a[0]
      // (through the container maps below).
      const member =
        /^([A-Za-z_$][\w$]*)\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\s*\[\s*(\u0001\d+\u0002|\d+)\s*\])$/
          .exec(text);
      if (member) {
        const name = member[2] ||
          boundaryStringValue(member[3]) || member[3];
        const access = member[1] + '.' + name;
        if (objectMemberLoaders.has(access)) {
          return { type: 'loader',
            kind: objectMemberLoaders.get(access) };
        }
        if (objectMemberMembers.has(access)) {
          return { type: 'member',
            member: objectMemberMembers.get(access) };
        }
        if (memberObjects.has(access)) {
          return { type: memberObjects.get(access) };
        }
        if (jestObjects.has(member[1]) &&
            testMockNames.has(name)) {
          return { type: 'member', member: name };
        }
        if (replaceObjects.has(member[1]) &&
            name === 'replace') {
          return { type: 'member', member: 'replace' };
        }
        if (mockeryObjects.has(member[1]) &&
            mockeryMembers.has(name)) {
          return { type: 'member', member: name };
        }
        if (bareLoaders.get(member[1]) === 'jiti' &&
            name === 'createJiti') {
          return { type: 'loader', kind: 'jitiFactory' };
        }
        if (bareLoaders.get(member[1]) === 'importx' &&
            name === 'importx') {
          return { type: 'loader', kind: 'importx' };
        }
        if (bareLoaders.get(member[1]) === 'tsx' &&
            name === 'tsImport') {
          return { type: 'loader', kind: 'tsImport' };
        }
        if (['jiti', 'jitiInstance'].includes(
              bareLoaders.get(member[1])) &&
            name === 'import') {
          return { type: 'loader', kind: 'jitiInstance' };
        }
      }
      // Directly-required loader/object, optionally
      // curried/bound/defaulted in a chain:
      // require('proxyquire').noCallThru()
      // .noPreserveCache(), require('proxyquire').bind(x).
      const directRequire =
        /^(?:require|import)\s*(?:\?\.)?\s*\(\s*(\u0001\d+\u0002)\s*\)([\s\S]*)$/
          .exec(text);
      if (directRequire) {
        const pkg = boundaryStringValue(directRequire[1]);
        const kind = loaderPackages.get(pkg);
        if (!kind) return null;
        let current = kind === 'td' ? { type: 'td' }
          : kind === 'mockery' ? { type: 'mockery' }
            : { type: 'loader', kind };
        let rest = directRequire[2].trim();
        while (rest) {
          const invokeStep = /^(?:\?\.)?\s*\(/.exec(rest);
          if (invokeStep) {
            // require('jiti')(__filename) is the loader
            // the factory returns; a called proxyquire/
            // importx is the loaded module, not a loader.
            if (!(current.type === 'loader' &&
                ['jiti', 'jitiFactory'].includes(
                  current.kind))) return null;
            const call = boundaryCallArgs(
              rest, invokeStep[0].length - 1);
            if (!call) return null;
            current = { type: 'loader', kind: 'jitiInstance' };
            rest = rest.slice(call.close + 1).trim();
            continue;
          }
          const step =
            /^(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)/.exec(rest) ||
            /^(?:\?\.)?\s*\[\s*(\u0001\d+\u0002)\s*\]/
              .exec(rest);
          if (!step) return null;
          const name = step[1] &&
              /^[A-Za-z_$]/.test(step[1])
            ? step[1] : boundaryStringValue(step[1]);
          rest = rest.slice(step[0].length).trim();
          let called = false;
          let callArgsList = [];
          const invoke = /^(?:\?\.)?\s*\(/.exec(rest);
          if (invoke) {
            const call = boundaryCallArgs(
              rest, invoke[0].length - 1);
            if (!call) return null;
            called = true;
            callArgsList = call.args;
            rest = rest.slice(call.close + 1).trim();
          }
          if (name === 'default' && !called) continue;
          if (name === 'default' && called &&
              current.type === 'loader' &&
              current.kind === 'jiti' &&
              isJitiBaseArg(callArgsList[0])) {
            current = { type: 'loader',
              kind: 'jitiInstance' };
            continue;
          }
          if (name === 'createJiti' &&
              current.type === 'loader' &&
              current.kind === 'jiti') {
            current = { type: 'loader',
              kind: called ? 'jitiInstance' : 'jitiFactory' };
            continue;
          }
          if (name === 'importx' &&
              current.type === 'loader' &&
              current.kind === 'importx' && !called) {
            continue;
          }
          if (name === 'tsImport' &&
              current.type === 'loader' &&
              current.kind === 'tsx' && !called) {
            current = { type: 'loader', kind: 'tsImport' };
            continue;
          }
          if (name === 'import' &&
              current.type === 'loader' &&
              ['jiti', 'jitiInstance'].includes(current.kind) &&
              !called) {
            current = { type: 'loader',
              kind: 'jitiInstance' };
            continue;
          }
          if (['noCallThru', 'callThru', 'preserveCache',
              'noPreserveCache', 'bind'].includes(name) &&
              called && current.type === 'loader') continue;
          // An uncalled load kin is the loader itself:
          // require('proxyquire').load,
          // require('proxyquire').noCallThru().load,
          // require('mock-require').reRequire. Called, it
          // is the loaded module, not a loader.
          if (['load', 'reRequire', 'stop', 'proxy']
              .includes(name) && !called &&
              current.type === 'loader') continue;
          if (current.type === 'td' && name === 'replace') {
            current = { type: 'member', member: 'replace' };
            continue;
          }
          if (current.type === 'mockery' &&
              mockeryMembers.has(name)) {
            current = { type: 'member', member: name };
            continue;
          }
          return null;
        }
        return current;
      }
      // A jiti factory call returns the loader:
      // createJiti(__filename), make(import.meta.url)
      // through a factory alias, and the default-export
      // spelling jiti(__filename) / load(import.meta.url)
      // through a jiti alias. jiti(specifier) itself is
      // a load, not a factory call, so only a base
      // filename/URL argument counts for the default.
      if (text.endsWith(')')) {
        let depth = 0;
        let open = -1;
        for (let i = text.length - 1; i >= 0; i -= 1) {
          if (text[i] === ')') depth += 1;
          else if (text[i] === '(') {
            depth -= 1;
            if (depth === 0) { open = i; break; }
          }
        }
        if (open > 0) {
          const callee = text.slice(0, open).trim()
            .replace(/\?\.\s*$/, '');
          const calleeKind = callee.length <= 1000
            ? exprKind(callee) : null;
          if (calleeKind && calleeKind.type === 'loader' &&
              calleeKind.kind === 'jitiFactory') {
            return { type: 'loader', kind: 'jitiInstance' };
          }
          if (calleeKind && calleeKind.type === 'loader' &&
              calleeKind.kind === 'jiti') {
            const args = splitBoundaryTop(
              text.slice(open + 1, -1), ',')
              .map((arg) => arg.trim()).filter(Boolean);
            if (isJitiBaseArg(args[0])) {
              return { type: 'loader', kind: 'jitiInstance' };
            }
          }
        }
      }
      // Object.assign copy of a whole jest/td/mockery
      // object: const j = Object.assign({}, jest).
      const assignObject =
        /^Object\s*\.\s*assign\s*\(/.exec(text);
      if (assignObject) {
        const call = boundaryCallArgs(
          text, assignObject[0].length - 1);
        if (call && call.close === text.length - 1) {
          for (const arg of call.args) {
            const kind = exprKind(arg);
            if (kind && ['jest', 'td', 'mockery']
                .includes(kind.type)) return kind;
          }
        }
      }
      // Bind/curried chain on any loader expression, at
      // any depth and in dot or computed spelling:
      // proxyquire.bind(null), o.pq.bind(null),
      // jest.mock.bind(null),
      // proxyquire.noCallThru().noPreserveCache(),
      // proxyquire['noCallThru']()['noPreserveCache']().
      const chain =
        /^([\s\S]+?)(?:\s*(?:\?\.|\.)\s*(bind|noCallThru|callThru|preserveCache|noPreserveCache)|\s*(?:\?\.)?\s*\[\s*(\u0001\d+\u0002)\s*\])\s*(?:\?\.)?\s*\([\s\S]*\)$/
          .exec(text);
      if (chain) {
        const method = chain[2] ||
          boundaryStringValue(chain[3]);
        if (['bind', 'noCallThru', 'callThru',
            'preserveCache', 'noPreserveCache']
            .includes(method)) {
          const base = exprKind(chain[1]);
          if (base && (base.type === 'loader' ||
              (base.type === 'member' &&
                method === 'bind'))) return base;
        }
      }
      // An uncalled load kin or default member of any
      // loader expression is the loader itself:
      // proxyquire.load, proxyquire['load'],
      // proxyquire.noCallThru().load, proxyquire.default
      // (then curried: proxyquire.default.noCallThru()).
      const terminal =
        /^([\s\S]+?)(?:\s*(?:\?\.|\.)\s*(load|reRequire|stop|proxy|default|createJiti|importx|tsImport|import)|\s*(?:\?\.)?\s*\[\s*(\u0001\d+\u0002)\s*\])$/
          .exec(text);
      if (terminal) {
        const method = terminal[2] ||
          boundaryStringValue(terminal[3]);
        if (['load', 'reRequire', 'stop', 'proxy',
            'default', 'createJiti', 'importx', 'tsImport',
            'import']
            .includes(method)) {
          const base = exprKind(terminal[1]);
          if (base && base.type === 'loader' &&
              method === 'createJiti' &&
              base.kind === 'jiti') {
            return { type: 'loader', kind: 'jitiFactory' };
          }
          if (base && base.type === 'loader' &&
              method === 'importx' &&
              base.kind === 'importx') return base;
          if (base && base.type === 'loader' &&
              method === 'tsImport' &&
              base.kind === 'tsx') {
            return { type: 'loader', kind: 'tsImport' };
          }
          if (base && base.type === 'loader' &&
              method === 'import' &&
              ['jiti', 'jitiInstance'].includes(base.kind)) {
            return { type: 'loader', kind: 'jitiInstance' };
          }
          if (base && (base.type === 'loader' ||
              (method === 'default' &&
                ['jest', 'td', 'mockery']
                  .includes(base.type)))) return base;
        }
      }
      // Identity/parameter IIFE: (x => x)(require),
      // ((f) => f)(loader), (function (f) { return f; })
      // (require), a defaulted parameter
      // ((f = require) => f)(), and a destructured
      // parameter (({ f }) => f)({ f: require }) bind
      // the argument/default exactly like a declaration.
      if (text.endsWith(')')) {
        for (let open = text.indexOf('(', 1); open > 0;
            open = text.indexOf('(', open + 1)) {
          const call = boundaryCallArgs(text, open);
          if (!call || call.close !== text.length - 1) {
            continue;
          }
          const callee = stripBoundaryParens(
            text.slice(0, open).trim()
              .replace(/\?\.\s*$/, ''));
          let paramsText = null;
          let returned = null;
          const fn =
            /^(?:async\s*)?function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\(([\s\S]*)\)\s*\{([\s\S]*)\}$/
              .exec(callee);
          if (fn) {
            const body =
              /^\s*return\b\s*([\s\S]*?);?\s*$/
                .exec(fn[2]);
            if (!body) continue;
            paramsText = fn[1];
            returned = body[1].trim();
          } else {
            let depth = 0;
            let arrowAt = -1;
            for (let i = 0; i + 1 < callee.length; i += 1) {
              const char = callee[i];
              if ('([{'.includes(char)) depth += 1;
              else if (')]}'.includes(char)) depth -= 1;
              else if (depth === 0 && char === '=' &&
                  callee[i + 1] === '>') {
                arrowAt = i;
                break;
              }
            }
            if (arrowAt === -1) continue;
            paramsText = stripBoundaryParens(
              callee.slice(0, arrowAt).trim());
            returned = callee.slice(arrowAt + 2).trim();
            if (returned.startsWith('{')) {
              const body =
                /^\{\s*return\b\s*([\s\S]*?);?\s*\}$/
                  .exec(returned);
              if (!body) continue;
              returned = body[1].trim();
            }
          }
          const params = splitBoundaryTop(paramsText, ',')
            .map((part) => part.trim()).filter(Boolean);
          let substituted = returned;
          let bound = true;
          params.forEach((param, at) => {
            const arg = call.args[at];
            const plain =
              /^(?:\.\.\.)?([A-Za-z_$][\w$]*)(?:\s*=\s*([\s\S]+))?$/
                .exec(param);
            if (plain) {
              const value = arg && arg !== 'undefined'
                ? arg : plain[2] || 'undefined';
              substituted = substituteBoundaryParam(
                substituted, plain[1], value);
              return;
            }
            if (param.startsWith('{') &&
                param.endsWith('}')) {
              const members = arg
                ? objectEntriesOf(arg) : null;
              for (const entry of splitBoundaryTop(
                  param.slice(1, -1), ',')) {
                const parsed =
                  /^\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?(?:\s*=\s*([\s\S]+))?$/
                    .exec(entry);
                if (!parsed) { bound = false; continue; }
                const held = members &&
                  members.get(parsed[1]);
                const value = typeof held === 'string'
                  ? held : parsed[3] || 'undefined';
                substituted = substituteBoundaryParam(
                  substituted, parsed[2] || parsed[1],
                  value);
              }
              return;
            }
            if (param.startsWith('[') &&
                param.endsWith(']')) {
              const elements = arg
                ? arrayEntriesOf(arg) : null;
              splitBoundaryTop(param.slice(1, -1), ',')
                .forEach((entry, index) => {
                  const parsed =
                    /^\s*(?:\.\.\.)?([A-Za-z_$][\w$]*)(?:\s*=\s*([\s\S]+))?$/
                      .exec(entry);
                  if (!parsed) { bound = false; return; }
                  const held = elements &&
                    elements[index];
                  const value = typeof held === 'string'
                    ? held : parsed[2] || 'undefined';
                  substituted = substituteBoundaryParam(
                    substituted, parsed[1], value);
                });
              return;
            }
            bound = false;
          });
          if (bound && substituted !== returned) {
            return exprKind(substituted);
          }
          if (bound && !params.length) {
            return exprKind(returned);
          }
        }
      }
      // IIFE returning a loader: (() => proxyquire)(),
      // (function () { return proxyquire; })().
      const iife =
        /^\(\s*(?:async\s*)?(?:function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*\([^()]*\)\s*\{([\s\S]*)\}|\([^()]*\)\s*=>\s*([\s\S]*?))\s*\)\s*(?:\?\.)?\s*\([^()]*\)$/
          .exec(text);
      if (iife) {
        const body = (iife[1] !== undefined
          ? iife[1] : iife[2]).trim();
        const returned = iife[1] !== undefined
          ? (/^return\b\s*([\s\S]*?);?$/.exec(body) || [])[1]
          : body.startsWith('{')
            ? (/^\{\s*return\b\s*([\s\S]*?);?\s*\}$/
                .exec(body) || [])[1]
            : body;
        if (returned) return exprKind(returned);
      }
      // Decided/undecided selection.
      const ternary = splitBoundaryTernary(text);
      if (ternary) {
        const truth = boundaryTruthiness(ternary[0]);
        if (truth === true) return exprKind(ternary[1]);
        if (truth === false) return exprKind(ternary[2]);
        return mayKind([exprKind(ternary[1]),
          exprKind(ternary[2])]);
      }
      for (const operator of ['||', '&&', '??']) {
        const parts = splitBoundaryTop(text, operator);
        if (parts.length < 2) continue;
        const possible = [];
        let decided = null;
        for (let at = 0; at < parts.length; at += 1) {
          const part = parts[at];
          const last = at === parts.length - 1;
          const truth = operator === '??'
            ? (/^(?:null|undefined)$/
                .test(stripBoundaryParens(part))
                ? false
                : boundaryTruthiness(part) === true
                  ? true : null)
            : boundaryTruthiness(part);
          if (operator === '||') {
            if (truth === true) {
              decided = exprKind(part);
              break;
            }
            if (truth === false && !last) continue;
            possible.push(exprKind(part));
          } else if (operator === '&&') {
            if (truth === false) {
              decided = exprKind(part);
              break;
            }
            if (truth === true && !last) continue;
            possible.push(exprKind(part));
          } else {
            if (truth === true) {
              decided = exprKind(part);
              break;
            }
            if (truth === false && !last) continue;
            possible.push(exprKind(part));
          }
        }
        return decided || mayKind(possible);
      }
      const comma = splitBoundaryTop(text, ',');
      if (comma.length > 1 && !text.startsWith('[') &&
          !text.startsWith('{')) {
        return exprKind(comma[comma.length - 1]);
      }
      // Container read: a[0], o.pq, [proxyquire].pop(),
      // Object.values({ f: proxyquire })[0],
      // Object.assign({}, { f: proxyquire }).f.
      const read = containerReadOf(text);
      if (read) {
        if (typeof read === 'string') return exprKind(read);
        if (read.loaderKind) {
          return { type: 'loader', kind: read.loaderKind };
        }
        if (read.memberName) {
          return { type: 'member', member: read.memberName };
        }
      }
      return null;
    }
    const registerKindBinding = (name, kind) => {
      if (!name || !kind) return;
      if (kind.type === 'loader') {
        bareLoaders.set(name, kind.kind);
      } else if (kind.type === 'member') {
        bareMemberLoaders.set(name, kind.member);
      } else if (kind.type === 'jest') jestObjects.add(name);
      else if (kind.type === 'td') replaceObjects.add(name);
      else if (kind.type === 'mockery') {
        mockeryObjects.add(name);
      }
    };
    const registerContainerBinding = (name, rhs) => {
      const registerEntry = (access, entry) => {
        const kind = typeof entry === 'string'
          ? exprKind(entry)
          : entry && entry.loaderKind
            ? { type: 'loader', kind: entry.loaderKind }
            : entry && entry.memberName
              ? { type: 'member', member: entry.memberName }
              : null;
        if (!kind) return;
        if (kind.type === 'loader') {
          objectMemberLoaders.set(access, kind.kind);
        } else if (kind.type === 'member') {
          objectMemberMembers.set(access, kind.member);
        } else memberObjects.set(access, kind.type);
      };
      const elements = arrayEntriesOf(rhs);
      if (elements) {
        elements.forEach((entry, at) =>
          registerEntry(name + '.' + at, entry));
        return;
      }
      const members = objectEntriesOf(rhs);
      if (members) {
        for (const [key, entry] of members) {
          registerEntry(name + '.' + key, entry);
        }
      }
    };
    // Prefilter for the generic scans: an RHS/callee that
    // mentions no known loader/member/object name cannot
    // evaluate to one, so most assignments in most files
    // skip expression evaluation entirely. A directly
    // required loader mentions its package only as a
    // masked string (require('proxyquire') is
    // require(<placeholder>)), so the placeholder of
    // every loader-package string counts as a mention
    // too; without it a curried direct chain
    // (require('proxyquire').noCallThru()
    // .noPreserveCache()(path)) never reaches exprKind.
    const relevantNames = () => {
      const names = new Set([
        ...bareLoaders.keys(), ...bareMemberLoaders.keys(),
        ...jestObjects, ...replaceObjects, ...mockeryObjects,
        'createRequire',
      ]);
      for (const access of [...objectMemberLoaders.keys(),
          ...objectMemberMembers.keys(),
          ...memberObjects.keys()]) {
        names.add(access.slice(0, access.lastIndexOf('.')));
      }
      const placeholders = strings
        .map((entry, index) => loaderPackages.has(entry.value)
          ? '\\u0001' + index + '\\u0002' : null)
        .filter(Boolean);
      return new RegExp('\\b(?:' + [...names]
        .map((name) =>
          name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        .join('|') + ')\\b' +
        (placeholders.length
          ? '|(?:' + placeholders.join('|') + ')' : ''));
    };
    // Every caller discards an RHS longer than 4000
    // chars, so scanning further than a generous cap
    // past that is wasted work: without the cap, each
    // assignment in a terminator-free run
    // (const x = a + const x = a + ...) scans to EOF,
    // which is quadratic (67s on the hostile
    // import-spam pin, 158ms at the previous round).
    // Past the cap an over-long sentinel stands in for
    // the RHS, so callers skip it exactly as they skip
    // any other over-long RHS.
    const extractRhs = (start) => {
      const limit = Math.min(masked.length, start + 8192);
      let depth = 0;
      for (let i = start; i < limit; i += 1) {
        const char = masked[i];
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) {
          if (depth === 0) return masked.slice(start, i);
          depth -= 1;
        } else if (depth === 0 &&
            (char === ';' || char === ',' ||
              char === '\n')) {
          return masked.slice(start, i);
        }
      }
      return limit < masked.length
        ? 'x'.repeat(4001) : masked.slice(start);
    };
    const aliasPattern =
      /(?:\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:require\s*(?:\?\.)?\s*\(\s*|import\s*(?:\?\.)?\s*\(\s*)\u0001(\d+)\u0002|\bimport\s+(\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s*\u0001(\d+)\u0002|(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*require\s*(?:\?\.)?\s*\(\s*\u0001(\d+)\u0002)/g;
    while ((match = aliasPattern.exec(masked)) !== null) {
      const alias = match[1] || match[4] || match[6];
      const pkg = (strings[Number(
        match[2] || match[5] || match[7])] || {}).value;
      const kind = loaderPackages.get(pkg);
      if (!alias || !kind) continue;
      if (match[3]) {
        // Namespace import: the loader is its default
        // member (pq.default(path)), and the namespace
        // itself is called the same way through interop
        // (pq(path)); a td/mockery namespace is the
        // object itself (td.replace(path)).
        if (kind === 'td') replaceObjects.add(alias);
        else if (kind === 'mockery') {
          mockeryObjects.add(alias);
        } else {
          objectMemberLoaders.set(alias + '.default', kind);
          bareLoaders.set(alias, kind);
          if (kind === 'jiti') {
            objectMemberLoaders.set(
              alias + '.createJiti', 'jitiFactory');
          }
          if (kind === 'importx') {
            objectMemberLoaders.set(
              alias + '.importx', 'importx');
          }
          if (kind === 'tsx') {
            objectMemberLoaders.set(
              alias + '.tsImport', 'tsImport');
          }
        }
      } else if (kind === 'td') replaceObjects.add(alias);
      else if (kind === 'mockery') mockeryObjects.add(alias);
      else {
        bareLoaders.set(alias, kind);
        if (kind === 'tsx') {
          objectMemberLoaders.set(
            alias + '.tsImport', 'tsImport');
        }
      }
    }
    // A curried loader bound to a name carries it too:
    // const pq = proxyquire.noPreserveCache(); pq(path).
    const curriedPattern =
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*(?:(?:\?\.|\.)\s*(?:noCallThru|callThru|preserveCache|noPreserveCache)\b|(?:\?\.)?\s*\[\s*\u0001(\d+)\u0002\s*\])\s*(?:\?\.)?\s*\(\s*\)/g;
    while ((match = curriedPattern.exec(masked)) !== null) {
      if (match[3] && !['noCallThru', 'callThru',
          'preserveCache', 'noPreserveCache'].includes(
            (strings[Number(match[3])] || {}).value)) continue;
      if (bareLoaders.get(match[2]) === 'proxyquire') {
        bareLoaders.set(match[1], 'proxyquire');
      }
    }
    // Destructured bindings carry the loader too:
    // const { default: mr } = require('mock-require');
    // const { default: pq } = require('proxyquire');
    // import { default as mr } from 'mock-require';
    // const { replace: rep } = require('testdouble');
    // const { registerMock } = require('mockery');
    const destructurePattern =
      /\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:require\s*(?:\?\.)?\s*\(\s*|import\s*(?:\?\.)?\s*\(\s*)\u0001(\d+)\u0002|\bimport\s*\{([^}]*)\}\s*from\s*\u0001(\d+)\u0002/g;
    while ((match = destructurePattern.exec(masked)) !== null) {
      const pkg = (strings[Number(match[2] || match[4])] || {})
        .value;
      const kind = loaderPackages.get(pkg);
      if (!kind) continue;
      const entries = (match[1] || match[3] || '')
        .split(',').map((entry) => entry.trim())
        .filter(Boolean);
      for (const entry of entries) {
        const parsed =
          /^([A-Za-z_$][\w$]*)(?:\s*(?::|as)\s*([A-Za-z_$][\w$]*))?$/
            .exec(entry);
        if (!parsed) continue;
        const property = parsed[1];
        const alias = parsed[2] || parsed[1];
        if (property === 'default') {
          if (kind === 'td') replaceObjects.add(alias);
          else if (kind === 'mockery') {
            mockeryObjects.add(alias);
          } else bareLoaders.set(alias, kind);
        } else if (kind === 'td' && property === 'replace') {
          bareMemberLoaders.set(alias, 'replace');
        } else if (kind === 'mockery' &&
            ['registerMock', 'registerSubstitute',
              'registerAllowable', 'registerAllowables']
              .includes(property)) {
          bareMemberLoaders.set(alias, 'registerMock');
        } else if (kind === 'jiti' &&
            property === 'createJiti') {
          bareLoaders.set(alias, 'jitiFactory');
        } else if (kind === 'importx' &&
            property === 'importx') {
          bareLoaders.set(alias, 'importx');
        } else if (kind === 'tsx' &&
            property === 'tsImport') {
          bareLoaders.set(alias, 'tsImport');
        }
      }
    }
    // Destructured from a known object in-file:
    // const { replace: rep } = td;
    // const { registerMock } = mockery;
    // const { mock } = jest; const { doMock: dm } = vitest;
    const objectDestructure =
      /\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*([A-Za-z_$][\w$]*)\b/g;
    while ((match = objectDestructure.exec(masked)) !== null) {
      const source = match[2];
      const isTd = replaceObjects.has(source);
      const isMockery = mockeryObjects.has(source);
      const isJest = jestObjects.has(source);
      if (!isTd && !isMockery && !isJest) continue;
      for (const entry of match[1].split(',')
          .map((part) => part.trim()).filter(Boolean)) {
        const parsed =
          /^([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?$/
            .exec(entry);
        if (!parsed) continue;
        const alias = parsed[2] || parsed[1];
        if (isTd && parsed[1] === 'replace') {
          bareMemberLoaders.set(alias, 'replace');
        }
        if (isMockery &&
            ['registerMock', 'registerSubstitute',
              'registerAllowable', 'registerAllowables']
              .includes(parsed[1])) {
          bareMemberLoaders.set(alias, 'registerMock');
        }
        if (isJest && testMockNames.has(parsed[1])) {
          bareMemberLoaders.set(alias, parsed[1]);
        }
      }
    }
    // Plain aliasing carries a loader/object/member to a
    // new name, through object/array containers too:
    // const pq = proxyquire; let pq; pq = proxyquire;
    // const j = jest; j.mock(path);
    // const o = { pq: proxyquire }; o.pq(path);
    // const [pq] = [proxyquire]; pq(path);
    // o.pq = proxyquire; const pq = o.pq;
    // Iterate to a fixed point so chains resolve.
    for (let round = 0; round < 8; round += 1) {
      const before = bareLoaders.size + replaceObjects.size +
        mockeryObjects.size + jestObjects.size +
        bareMemberLoaders.size + objectMemberLoaders.size +
        objectMemberMembers.size + memberObjects.size;
      // Logical assignment binds like plain assignment
      // when it may assign: let r; r ??= require;
      // r(spec) and o.r ??= require; o.r(spec) name the
      // same loader (||= / &&= alike).
      const plainAlias =
        /(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?:\?\?=|\|\|=|&&=|=(?![=>]))\s*([A-Za-z_$][\w$]*)(?:\s*(?:\?\.|\.)\s*([A-Za-z_$][\w$]*))?\s*(?=[;\n,)\]])/g;
      while ((match = plainAlias.exec(masked)) !== null) {
        const [, alias, source, member] = match;
        if (alias === source && !member) continue;
        if (member) {
          const kind = objectMemberLoaders.get(
            source + '.' + member);
          if (kind) bareLoaders.set(alias, kind);
          continue;
        }
        if (bareLoaders.has(source)) {
          bareLoaders.set(alias, bareLoaders.get(source));
        } else if (replaceObjects.has(source)) {
          replaceObjects.add(alias);
        } else if (mockeryObjects.has(source)) {
          mockeryObjects.add(alias);
        } else if (jestObjects.has(source)) {
          jestObjects.add(alias);
        } else if (bareMemberLoaders.has(source)) {
          bareMemberLoaders.set(alias,
            bareMemberLoaders.get(source));
        }
      }
      const objectLiteral =
        /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\{([^}]*)\}/g;
      while ((match = objectLiteral.exec(masked)) !== null) {
        for (const entry of match[2].split(',')) {
          const parsed =
            /^\s*([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)\s*$/
              .exec(entry);
          if (parsed && bareLoaders.has(parsed[2])) {
            objectMemberLoaders.set(
              match[1] + '.' + parsed[1],
              bareLoaders.get(parsed[2]));
          }
        }
      }
      const memberAssignAlias =
        /(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)\s*(?:\?\?=|\|\|=|&&=|=(?![=>]))\s*([A-Za-z_$][\w$]*)\s*(?=[;\n,)])/g;
      while ((match = memberAssignAlias.exec(masked)) !== null) {
        if (bareLoaders.has(match[3])) {
          objectMemberLoaders.set(match[1] + '.' + match[2],
            bareLoaders.get(match[3]));
        }
      }
      const arrayDestructure =
        /\b(?:const|let|var)\s*\[([^\]]*)\]\s*=\s*\[([^\]]*)\]/g;
      while ((match = arrayDestructure.exec(masked)) !== null) {
        const names = match[1].split(',')
          .map((part) => part.trim());
        const sources = match[2].split(',')
          .map((part) => part.trim());
        names.forEach((alias, at) => {
          const source = sources[at];
          if (!/^[A-Za-z_$][\w$]*$/.test(alias) ||
              !source) return;
          if (bareLoaders.has(source)) {
            bareLoaders.set(alias, bareLoaders.get(source));
          } else if (jestObjects.has(source)) {
            jestObjects.add(alias);
          } else if (replaceObjects.has(source)) {
            replaceObjects.add(alias);
          } else if (mockeryObjects.has(source)) {
            mockeryObjects.add(alias);
          }
        });
      }
      // Generic assignment binding: any RHS that
      // evaluates to a loader/member/object binds it
      // (const pq = a[0], pq = true ? proxyquire :
      // verify, const pq = proxyquire.bind(null),
      // const m = jest.mock, let m; m = jest.mock,
      // const pq = Object.values({ f: proxyquire })[0]),
      // and any container RHS registers its members
      // (const a = [proxyquire]; a[0](path),
      // const o = Object.assign({}, { pq: proxyquire });
      // o.pq(path), const o = { m: jest.mock }; o.m(path)).
      const relevant = relevantNames();
      const assignmentScan =
        /(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?:\?\?=|\|\|=|&&=|=(?![=>]))\s*/g;
      while ((match = assignmentScan.exec(masked)) !== null) {
        const rhs = extractRhs(
          match.index + match[0].length).trim();
        if (!rhs || rhs.length > 4000 ||
            !relevant.test(rhs)) continue;
        registerKindBinding(match[1], exprKind(rhs));
        registerContainerBinding(match[1], rhs);
        const bindRhs =
          /^([\s\S]+?)\s*(?:\?\.|\.)\s*bind\s*(?:\?\.)?\s*\(/.exec(rhs);
        if (bindRhs) {
          const bindCall = boundaryCallArgs(
            rhs, bindRhs[0].length - 1);
          const baseKind = exprKind(bindRhs[1]);
          if (bindCall && baseKind &&
              (baseKind.type === 'loader' ||
                baseKind.type === 'member') &&
              bindCall.args.length > 1) {
            boundLoaderArgs.set(match[1],
              bindCall.args.slice(1));
          }
        }
      }
      const memberAssignmentScan =
        /(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\s*\[\s*(\u0001\d+\u0002|\d+)\s*\])\s*(?:\?\?=|\|\|=|&&=|=(?![=>]))\s*/g;
      while ((match =
          memberAssignmentScan.exec(masked)) !== null) {
        const rhs = extractRhs(
          match.index + match[0].length).trim();
        if (!rhs || rhs.length > 4000 ||
            !relevant.test(rhs)) continue;
        const member = match[2] ||
          boundaryStringValue(match[3]) || match[3];
        const access = match[1] + '.' + member;
        const kind = exprKind(rhs);
        if (!kind) continue;
        if (kind.type === 'loader') {
          objectMemberLoaders.set(access, kind.kind);
        } else if (kind.type === 'member') {
          objectMemberMembers.set(access, kind.member);
        } else memberObjects.set(access, kind.type);
      }
      const objectDestructureScan =
        /\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*/g;
      while ((match =
          objectDestructureScan.exec(masked)) !== null) {
        const rhs = extractRhs(
          match.index + match[0].length).trim();
        if (!rhs || rhs.length > 4000 ||
            !relevant.test(rhs)) continue;
        const members = objectEntriesOf(rhs);
        const objectKind = exprKind(rhs);
        for (const entry of match[1].split(',')) {
          const parsed =
            /^\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*(?:=[\s\S]*)?$/
              .exec(entry);
          if (!parsed) continue;
          const alias = parsed[2] || parsed[1];
          const held = members && members.get(parsed[1]);
          if (held) {
            registerKindBinding(alias,
              typeof held === 'string'
                ? exprKind(held)
                : held.loaderKind
                  ? { type: 'loader', kind: held.loaderKind }
                  : held.memberName
                    ? { type: 'member',
                        member: held.memberName }
                    : null);
          } else if (objectKind &&
              objectKind.type === 'jest' &&
              testMockNames.has(parsed[1])) {
            bareMemberLoaders.set(alias, parsed[1]);
          } else if (objectKind &&
              objectKind.type === 'td' &&
              parsed[1] === 'replace') {
            bareMemberLoaders.set(alias, 'replace');
          } else if (objectKind &&
              objectKind.type === 'mockery' &&
              mockeryMembers.has(parsed[1])) {
            bareMemberLoaders.set(alias, parsed[1]);
          }
        }
      }
      const arrayDestructureScan =
        /\b(?:const|let|var)\s*\[([^\]]*)\]\s*=\s*/g;
      while ((match =
          arrayDestructureScan.exec(masked)) !== null) {
        const rhs = extractRhs(
          match.index + match[0].length).trim();
        if (!rhs || rhs.length > 4000 ||
            !relevant.test(rhs)) continue;
        const elements = arrayEntriesOf(rhs);
        if (!elements) continue;
        match[1].split(',').forEach((entry, at) => {
          const alias = entry.trim()
            .replace(/\s*=[\s\S]*$/, '');
          if (!/^[A-Za-z_$][\w$]*$/.test(alias) ||
              !elements[at]) return;
          registerKindBinding(alias,
            typeof elements[at] === 'string'
              ? exprKind(elements[at])
              : elements[at].loaderKind
                ? { type: 'loader',
                    kind: elements[at].loaderKind }
                : elements[at].memberName
                  ? { type: 'member',
                      member: elements[at].memberName }
                  : null);
        });
      }
      const after = bareLoaders.size + replaceObjects.size +
        mockeryObjects.size + jestObjects.size +
        bareMemberLoaders.size + objectMemberLoaders.size +
        objectMemberMembers.size + memberObjects.size;
      if (after === before) break;
    }
    const callArgs = (openParen) => {
      let depth = 0;
      for (let i = openParen; i < masked.length; i += 1) {
        if ('([{'.includes(masked[i])) depth += 1;
        else if (')]}'.includes(masked[i])) {
          depth -= 1;
          if (depth === 0) return masked.slice(openParen + 1, i);
        }
      }
      return masked.slice(openParen + 1);
    };
    const splitArgs = (argsText) => {
      const args = [];
      let depth = 0;
      let start = 0;
      for (let i = 0; i < argsText.length; i += 1) {
        const char = argsText[i];
        if ('([{'.includes(char)) depth += 1;
        else if (')]}'.includes(char)) depth -= 1;
        else if (char === ',' && depth === 0) {
          args.push(argsText.slice(start, i));
          start = i + 1;
        }
      }
      args.push(argsText.slice(start));
      return args;
    };
    const literalIndex = (arg) => {
      const found = /^\s*\u0001(\d+)\u0002\s*$/
        .exec(String(arg || ''));
      return found ? found[1] : null;
    };
    const loaderCallArgs = (at, args, options = {}) => {
      // The gap/edge kind names the loader that named
      // the specifier (jiti/importx/tsImport/require/
      // proxyquire/...), not a blanket test-mock label;
      // only jest/td/mockery member forms are test-mock.
      const label = options.label || 'test-mock';
      if (label === 'amd') {
        // define([spec], factory) / define('name',
        // [spec], factory): the dependency array among
        // the first two arguments names the edges; no
        // array is the factory/object form and names no
        // module. Non-literal entries are gaps.
        const arrayArg = args.slice(0, 2)
          .map((arg) => (arg || '').trim())
          .find((arg) => arg.startsWith('[') &&
            arg.endsWith(']'));
        if (!arrayArg) return;
        const inner = arrayArg.slice(1, -1);
        let found = false;
        for (const ph of inner.matchAll(
            /\u0001(\d+)\u0002/g)) {
          found = true;
          add(ph[1], 'amd', at, false);
        }
        const residue = inner
          .replace(/\u0001\d+\u0002/g, '')
          .replace(/[\s,]/g, '');
        if (residue || (!found && inner.trim())) {
          pushDynamic('amd', lineAt(at));
        }
        return;
      }
      const first = (args[0] || '').trim();
      if (!first) return;
      const index = literalIndex(first);
      if (index !== null) {
        add(index, label, at, false);
      } else if (first.startsWith('[') && first.endsWith(']')) {
        // AMD dependency array: require(['./a'], cb) names
        // each literal entry; non-literal entries are gaps.
        const inner = first.slice(1, -1);
        let found = false;
        for (const ph of inner.matchAll(/\u0001(\d+)\u0002/g)) {
          found = true;
          add(ph[1], label, at, false);
        }
        const residue = inner.replace(/\u0001\d+\u0002/g, '')
          .replace(/[\s,]/g, '');
        if (residue || (!found && inner.trim())) {
          pushDynamic(label, lineAt(at));
        }
      } else if (options.objectForm && args.length > 1) {
        return; // td.replace(obj, 'method'): no module named
      } else {
        pushDynamic(label, lineAt(at));
      }
      if (options.stubKeys && args[1]) {
        // Stub-map keys at the top level of the object
        // literal: { '../infrastructure/db.js': stub }.
        const stubs = args[1].trim();
        if (stubs.startsWith('{')) {
          const topLevelAt = new Set();
          let depth = 0;
          for (let i = 0; i < stubs.length; i += 1) {
            if ('([{'.includes(stubs[i])) depth += 1;
            else if (')]}'.includes(stubs[i])) depth -= 1;
            else if (depth === 1) topLevelAt.add(i);
          }
          const keyPattern = /\u0001(\d+)\u0002\s*:/g;
          let key;
          while ((key = keyPattern.exec(stubs)) !== null) {
            if (topLevelAt.has(key.index)) {
              add(key[1], label, at, false);
            }
          }
        }
      }
    };
    const loaderCall = (at, openParen, options) =>
      loaderCallArgs(at, splitArgs(callArgs(openParen)),
        options);
    const escapeName = (name) =>
      name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // Directly-required loaders called in place:
    // require('proxyquire')(path, stubs),
    // require('proxyquire').noCallThru()(path, stubs),
    // require('mock-require')(path, stub),
    // require('testdouble').replace(path),
    // require('mockery').registerMock(path, stub).
    {
      const directRequire =
        /(?<![\w$.])require\s*(?:\?\.)?\s*\(\s*\u0001(\d+)\u0002\s*\)/g;
      while ((match = directRequire.exec(masked)) !== null) {
        const pkg = (strings[Number(match[1])] || {}).value;
        const kind = loaderPackages.get(pkg);
        if (!kind || kind === 'jiti') continue;
        if (kind === 'tsx') {
          const restAt = match.index + match[0].length;
          const member =
            /^\s*(?:(?:\?\.|\.)\s*(tsImport)\b|(?:\?\.)?\s*\[\s*\u0001(\d+)\u0002\s*\])\s*(?:\?\.)?\s*\(/
              .exec(masked.slice(restAt));
          if (member && (member[1] ||
              (strings[Number(member[2])] || {}).value ===
                'tsImport')) {
            loaderCall(match.index,
              restAt + member[0].length - 1,
              { label: 'tsImport' });
          }
          continue;
        }
        const restAt = match.index + match[0].length;
        const rest = masked.slice(restAt);
        const direct = /^\s*(?:\?\.)?\s*\(/.exec(rest);
        if (direct && kind !== 'td' && kind !== 'mockery') {
          loaderCall(match.index,
            restAt + direct[0].length - 1,
            { stubKeys: kind === 'proxyquire', label: kind });
          continue;
        }
        const member =
          /^\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\s*\[\s*\u0001(\d+)\u0002\s*\])\s*(?:\?\.)?\s*\(/
            .exec(rest);
        if (!member) continue;
        const method = member[1] ||
          (strings[Number(member[2])] || {}).value;
        const openParen = restAt + member[0].length - 1;
        if (['load', 'reRequire', 'stop', 'proxy',
            'replace', 'registerMock', 'registerSubstitute',
            'registerAllowable', 'registerAllowables']
            .includes(method)) {
          loaderCall(match.index, openParen,
            { stubKeys: kind === 'proxyquire' &&
                method === 'load',
              objectForm: method === 'replace',
              label: method === 'replace' ||
                  method.startsWith('register')
                ? 'test-mock' : kind });
        } else if (['noCallThru', 'callThru',
            'preserveCache', 'noPreserveCache', 'default']
            .includes(method)) {
          const inner = callArgs(openParen);
          const chainedAt = openParen + inner.length + 2;
          const chained = /^\s*(?:\?\.)?\s*\(/
            .exec(masked.slice(chainedAt));
          if (chained && kind !== 'td' &&
              kind !== 'mockery') {
            loaderCall(match.index,
              chainedAt + chained[0].length - 1,
              { stubKeys: kind === 'proxyquire',
                label: kind });
          }
        }
      }
    }
    // Member-held loaders: o.pq(path), pq.default(path),
    // a[0](path) for const a = [proxyquire].
    const accessPattern = (access) => {
      const dot = access.lastIndexOf('.');
      const objectName = access.slice(0, dot);
      const memberName = access.slice(dot + 1);
      return /^\d+$/.test(memberName)
        ? '(?<![\\w$.])' + escapeName(objectName) +
            '\\s*(?:\\?\\.)?\\s*\\[\\s*' + memberName +
            '\\s*\\]'
        : '(?<![\\w$.])' + escapeName(objectName) +
            '(?:\\s*(?:\\?\\.|\\.)\\s*' +
            escapeName(memberName) + '\\b' +
            '|\\s*(?:\\?\\.)?\\s*\\[\\s*\\u0001(\\d+)\\u0002\\s*\\])';
    };
    const accessMemberName = (access) =>
      access.slice(access.lastIndexOf('.') + 1);
    for (const [access, kind] of objectMemberLoaders) {
      if (kind === 'jiti' || kind === 'jitiFactory') {
        continue;
      }
      const callPattern = new RegExp(
        accessPattern(access) +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      while ((match = callPattern.exec(masked)) !== null) {
        if (match[1] && (strings[Number(match[1])] || {})
            .value !== accessMemberName(access)) continue;
        loaderCall(match.index,
          match.index + match[0].length - 1,
          { stubKeys: kind === 'proxyquire', label: kind });
      }
    }
    // Member-held member functions and objects:
    // const o = { m: jest.mock }; o.m(path);
    // const a = [jest.mock]; a[0](path);
    // const o = { j: jest }; o.j.mock(path);
    // const a = [jest]; a[0].mock(path).
    for (const [access, member] of objectMemberMembers) {
      const callPattern = new RegExp(
        accessPattern(access) +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      while ((match = callPattern.exec(masked)) !== null) {
        if (match[1] && (strings[Number(match[1])] || {})
            .value !== accessMemberName(access)) continue;
        loaderCall(match.index,
          match.index + match[0].length - 1,
          { objectForm: member === 'replace' });
      }
    }
    for (const [access, type] of memberObjects) {
      const methods = type === 'jest'
        ? 'mock|doMock|requireActual|importActual|' +
          'requireMock|unmock|deepUnmock|setMock|' +
          'unstable_mockModule'
        : type === 'td' ? 'replace'
          : 'registerMock|registerSubstitute|' +
            'registerAllowable|registerAllowables';
      const callPattern = new RegExp(
        accessPattern(access) +
        '\\s*(?:\\?\\.|\\.)\\s*(?:' + methods + ')\\b' +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      while ((match = callPattern.exec(masked)) !== null) {
        if (match[1] && (strings[Number(match[1])] || {})
            .value !== accessMemberName(access)) continue;
        loaderCall(match.index,
          match.index + match[0].length - 1,
          { objectForm: type === 'td' });
      }
    }
    // Jest-object aliases: const j = jest; j.mock(path)
    // (jest/vi/vitest themselves are handled above).
    for (const name of jestObjects) {
      if (['jest', 'vi', 'vitest'].includes(name)) continue;
      const callPattern = new RegExp(
        '(?<![\\w$.])' + escapeName(name) +
        '(?:\\s*(?:\\?\\.|\\.)\\s*' +
        '(mock|doMock|requireActual|importActual|' +
        'requireMock|unmock|deepUnmock|setMock|' +
        'unstable_mockModule)\\b' +
        '|\\s*(?:\\?\\.)?\\s*\\[\\s*\\u0001(\\d+)\\u0002' +
        '((?:\\s*\\+\\s*\\u0001\\d+\\u0002)*)\\s*\\])' +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      while ((match = callPattern.exec(masked)) !== null) {
        if (match[2]) {
          const methodName =
            ((strings[Number(match[2])] || {}).value || '') +
            [...String(match[3] || '')
              .matchAll(/\u0001(\d+)\u0002/g)]
              .map((part) =>
                (strings[Number(part[1])] || {}).value || '')
              .join('');
          if (!testMockNames.has(methodName)) continue;
        }
        loaderCall(match.index,
          match.index + match[0].length - 1, {});
      }
    }
    // Loader invoked through call/apply/Reflect.apply:
    // proxyquire.call(null, path, stubs),
    // proxyquire.apply(null, [path, stubs]),
    // Reflect.apply(proxyquire, null, [path, stubs]),
    // jest.mock.call(null, path),
    // Reflect.apply(jest.mock, null, [path]). The
    // specifier is the first loader argument either
    // way; a non-literal one is a named gap. Direct
    // container/bind/curried calls name it too:
    // Object.assign({}, { pq: proxyquire }).pq(path),
    // Object.values({ f: proxyquire })[0](path),
    // [proxyquire][0](path), proxyquire.bind(null)(path),
    // proxyquire.noCallThru().noPreserveCache()(path),
    // require('proxyquire').noCallThru()
    // .noPreserveCache()(path), jest.mock.bind(null)(path).
    const applyArgs = (at, args, kind, options = {}) => {
      const list = (args[1] || '').trim();
      if (list.startsWith('[') &&
          list.endsWith(']')) {
        loaderCallArgs(at,
          splitArgs(list.slice(1, -1)),
          { stubKeys: kind === 'proxyquire',
            objectForm: Boolean(options.objectForm),
            label: options.label || kind || 'test-mock' });
      } else if (list) {
        pushDynamic(options.label || kind || 'test-mock',
          lineAt(at));
      }
    };
    const balancedCloseAt = (open) => {
      const pairs = { '(': ')', '[': ']', '{': '}' };
      let depth = 0;
      for (let i = open; i < masked.length; i += 1) {
        if ('([{'.includes(masked[i])) depth += 1;
        else if (')]}'.includes(masked[i])) {
          depth -= 1;
          if (depth === 0) return i;
        }
      }
      return -1;
    };
    const kindOptions = (kind, method) => ({
      stubKeys: Boolean(kind && kind.type === 'loader' &&
        kind.kind === 'proxyquire' &&
        (!method || method === 'load')),
      objectForm: Boolean(kind && kind.type === 'member' &&
        kind.member === 'replace') || method === 'replace',
      label: kind && kind.type === 'loader'
        ? kind.kind : 'test-mock',
    });
    const walkRelevant = relevantNames();
    const walkLoaderCall = (start, primaryEnd) => {
      let calleeEnd = primaryEnd;
      // Arguments bound by .bind along the walk:
      // require.bind(null, spec)() loads spec, and
      // jiti.bind(null, spec, base)() likewise; the
      // bound arguments precede the invocation's own.
      let boundArgs = [];
      for (let step = 0; step < 32; step += 1) {
        const rest = masked.slice(calleeEnd);
        const invoke = /^\s*(?:\?\.)?\s*\(/.exec(rest);
        if (invoke) {
          const open = calleeEnd + invoke[0].length - 1;
          const callee = masked.slice(start, calleeEnd);
          const kind = callee.length <= 1000 &&
              walkRelevant.test(callee)
            ? exprKind(callee) : null;
          if (kind && (kind.type === 'loader' ||
              kind.type === 'member')) {
            const close = balancedCloseAt(open);
            if (close === -1) return;
            if (kind.kind === 'tsx') {
              // The tsx API module object is not the
              // loader; its tsImport member is.
              return;
            }
            if (kind.kind === 'jitiFactory') {
              // createJiti(base)(specifier): the factory
              // argument is a base, not a specifier;
              // judge the chained call.
              calleeEnd = close + 1;
              continue;
            }
            if (kind.kind === 'jiti' && !boundArgs.length) {
              // jiti(base)(specifier) / jiti(base).import
              // (specifier) is the factory spelling;
              // jiti(specifier) loads directly.
              const following = masked.slice(close + 1);
              const args = splitArgs(callArgs(open));
              if (isJitiBaseArg(args[0]) ||
                  /^\s*(?:\?\.)?\s*(?:\(|(?:\?\.|\.)\s*import\b)/
                    .test(following)) {
                calleeEnd = close + 1;
                continue;
              }
            }
            const bound = boundLoaderArgs.get(
              callee.trim()) || [];
            loaderCallArgs(start,
              [...boundArgs, ...bound,
                ...splitArgs(callArgs(open))],
              kindOptions(kind));
            return;
          }
          // An IIFE step: (() => proxyquire)()(path) —
          // consume this invocation and judge the next.
          const close = balancedCloseAt(open);
          if (close === -1) return;
          calleeEnd = close + 1;
          const nextKind = exprKind(
            masked.slice(start, calleeEnd));
          if (!nextKind &&
              !/^\s*(?:\?\.)?\s*(?:\(|\.)/.test(
                masked.slice(calleeEnd))) return;
          continue;
        }
        const read =
          /^\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\s*\[\s*(\u0001\d+\u0002|\d+)\s*\])/
            .exec(rest);
        if (!read) return;
        const member = read[1] ||
          boundaryStringValue(read[2]) || read[2];
        const afterRead = calleeEnd + read[0].length;
        const following = masked.slice(afterRead);
        const memberInvoke = /^\s*(?:\?\.)?\s*\(/
          .exec(following);
        if (!memberInvoke) {
          calleeEnd = afterRead;
          continue;
        }
        const open = afterRead + memberInvoke[0].length - 1;
        if (member === 'call' || member === 'apply') {
          const kind = exprKind(
            masked.slice(start, calleeEnd));
          if (!kind || (kind.type !== 'loader' &&
              kind.type !== 'member')) return;
          if (kind.kind === 'jitiFactory') {
            const close = balancedCloseAt(open);
            if (close === -1) return;
            calleeEnd = close + 1;
            continue;
          }
          const args = splitArgs(callArgs(open));
          if (member === 'call') {
            loaderCallArgs(start,
              [...boundArgs, ...args.slice(1)],
              kindOptions(kind));
          } else if (boundArgs.length) {
            const list = (args[1] || '').trim();
            const listed = list.startsWith('[') &&
                list.endsWith(']')
              ? splitArgs(list.slice(1, -1)) : [];
            loaderCallArgs(start,
              [...boundArgs, ...listed],
              kindOptions(kind));
          } else {
            applyArgs(start, args,
              kind.type === 'loader' ? kind.kind : '',
              kindOptions(kind));
          }
          return;
        }
        if (['load', 'proxy', 'reRequire', 'stop',
            'replace', 'registerMock', 'registerSubstitute',
            'registerAllowable', 'registerAllowables']
            .includes(member)) {
          const kind = exprKind(
            masked.slice(start, calleeEnd));
          if (!kind) return;
          if (member === 'proxy' &&
              !(kind.type === 'loader' &&
                kind.kind === 'rewiremock')) return;
          loaderCallArgs(start,
            [...boundArgs, ...splitArgs(callArgs(open))],
            kindOptions(kind, member));
          return;
        }
        if (['at', 'pop', 'shift', 'bind', 'noCallThru',
            'callThru', 'preserveCache', 'noPreserveCache',
            'find', 'findLast', 'map', 'flatMap', 'filter',
            'flat', 'slice', 'concat', 'toReversed',
            'reverse', 'toSorted', 'sort', 'with',
            'toSpliced', 'splice', 'fill', 'copyWithin']
            .includes(member)) {
          const close = balancedCloseAt(open);
          if (close === -1) return;
          if (member === 'bind') {
            const bindArgs = splitArgs(callArgs(open));
            if (bindArgs.length > 1) {
              boundArgs = [...boundArgs,
                ...bindArgs.slice(1)];
            }
          }
          calleeEnd = close + 1;
          continue;
        }
        const kind = exprKind(masked.slice(start, afterRead));
        if (kind && kind.kind === 'jitiFactory') {
          const close = balancedCloseAt(open);
          if (close === -1) return;
          calleeEnd = close + 1;
          continue;
        }
        if (kind && (kind.type === 'loader' ||
            kind.type === 'member')) {
          loaderCallArgs(start,
            [...boundArgs, ...splitArgs(callArgs(open))],
            kindOptions(kind));
        }
        return;
      }
    };
    {
      const candidates = [];
      const candidateScan =
        /Object\s*\.\s*(?:assign|values|entries|fromEntries)\s*\(|Array\s*\.\s*of\s*\(|\[|\(\s*\{|\(\s*\(|\(\s*(?:async\s*)?function\b|\(/g;
      while ((match = candidateScan.exec(masked)) !== null) {
        // A parenthesized callee:
        // (require('proxyquire').noCallThru()
        // .noPreserveCache())(path). Only a grouping
        // paren counts; a call's argument list does not
        // (verify(proxyquire)(path) calls verify's
        // result, not proxyquire).
        if (match[0] === '(') {
          // Only the trailing token before the paren
          // decides grouping vs call: scan back over
          // whitespace and that one word. Slicing and
          // regexing the whole prefix per paren is
          // quadratic on large files (the own-repo
          // self-scan took ~27s, 24s of it in that
          // one trailing-word regex).
          let end = match.index;
          while (end > 0 && /\s/.test(masked[end - 1])) {
            end -= 1;
          }
          const last = end > 0 ? masked[end - 1] : '';
          let start = end;
          while (start > 0 &&
              /[\w$]/.test(masked[start - 1])) {
            start -= 1;
          }
          // The trailing identifier, as
          // /([A-Za-z_$][\w$]*)$/ on the prefix would
          // find it: from the first letter/_/$ of the
          // trailing word-character run (1abc -> abc,
          // 123 -> none). Only keyword equality and
          // existence matter, so a long word needs no
          // slice.
          let word = null;
          for (let at = start; at < end; at += 1) {
            if (/[A-Za-z_$]/.test(masked[at])) {
              word = end - at <= 6
                ? masked.slice(at, end) : 'x';
              break;
            }
          }
          if (last === '.' ||
              /[\d)\]\u0002]/.test(last) ||
              (word && !['return', 'typeof', 'void',
                'delete', 'await', 'yield', 'case', 'do',
                'else', 'throw', 'in', 'of']
                .includes(word))) continue;
        }
        const open = match.index + match[0].length - 1;
        const close = balancedCloseAt(
          match[0].startsWith('[') ? match.index
            : match[0].startsWith('(') ? match.index
              : open);
        if (close !== -1) {
          candidates.push([match.index, close + 1]);
        }
      }
      const requireScan =
        /(?<![\w$.])require\s*(?:\?\.)?\s*\(\s*\u0001(\d+)\u0002\s*\)/g;
      while ((match = requireScan.exec(masked)) !== null) {
        const pkg = (strings[Number(match[1])] || {}).value;
        if (loaderPackages.has(pkg)) {
          candidates.push(
            [match.index, match.index + match[0].length]);
        }
      }
      const nameCandidates = [
        ...bareLoaders.keys(), ...bareMemberLoaders.keys(),
        ...jestObjects, ...replaceObjects, ...mockeryObjects,
        'createRequire',
      ];
      for (const name of nameCandidates) {
        const scan = new RegExp(
          '(?<![\\w$.])' + escapeName(name) + '(?![\\w$])',
          'g');
        while ((match = scan.exec(masked)) !== null) {
          candidates.push(
            [match.index, match.index + name.length]);
        }
      }
      for (const access of [...objectMemberLoaders.keys(),
          ...objectMemberMembers.keys(),
          ...memberObjects.keys()]) {
        const scan = new RegExp(accessPattern(access), 'g');
        while ((match = scan.exec(masked)) !== null) {
          if (match[1] && (strings[Number(match[1])] || {})
              .value !== accessMemberName(access)) continue;
          candidates.push(
            [match.index, match.index + match[0].length]);
        }
      }
      for (const [start, primaryEnd] of candidates) {
        walkLoaderCall(start, primaryEnd);
      }
      const reflectApply =
        /(?<![\w$.])Reflect\s*(?:\?\.|\.)\s*apply\s*(?:\?\.)?\s*\(/g;
      while ((match = reflectApply.exec(masked)) !== null) {
        const args = splitArgs(callArgs(
          match.index + match[0].length - 1));
        const kind = exprKind(args[0] || '');
        if (kind && (kind.type === 'loader' ||
            kind.type === 'member')) {
          const bound = boundLoaderArgs.get(
            (args[0] || '').trim()) || [];
          if (bound.length) {
            const list = (args[2] || '').trim();
            const listed = list.startsWith('[') &&
                list.endsWith(']')
              ? splitArgs(list.slice(1, -1)) : [];
            loaderCallArgs(match.index,
              [...bound, ...listed], kindOptions(kind));
          } else {
            applyArgs(match.index, args.slice(1),
              kind.type === 'loader' ? kind.kind : '',
              kindOptions(kind));
          }
        }
      }
    }
    for (const [name, kind] of bareLoaders) {
      if (kind === 'jiti' || kind === 'jitiFactory' ||
          kind === 'require' || kind === 'amd') {
        // require and its aliases are judged by the
        // walk above (literal, dynamic, bind, call,
        // container forms alike).
        continue;
      }
      const bare = new RegExp(
        '(?<![\\w$.])' + escapeName(name) +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      while ((match = bare.exec(masked)) !== null) {
        // A declaration (function proxyquire() {}) is not
        // a loader call.
        if (/\bfunction\s*$/.test(
            masked.slice(0, match.index))) continue;
        loaderCall(match.index,
          match.index + match[0].length - 1,
          { stubKeys: kind === 'proxyquire', label: kind });
      }
      // proxyquire.load(path, stubs) and the curried
      // proxyquire.noCallThru()(path, stubs) spellings;
      // mockRequire.reRequire/stop(path) name a module too.
      const member = new RegExp(
        '(?<![\\w$.])' + escapeName(name) +
        '(?:\\s*(?:\\?\\.|\\.)\\s*' +
        '(load|noCallThru|callThru|preserveCache|' +
        'noPreserveCache|reRequire|stop|proxy)\\b' +
        '|\\s*(?:\\?\\.)?\\s*\\[\\s*\\u0001(\\d+)\\u0002\\s*\\])' +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      while ((match = member.exec(masked)) !== null) {
        const method = match[1] ||
          (strings[Number(match[2])] || {}).value;
        if (!['load', 'noCallThru', 'callThru',
            'preserveCache', 'noPreserveCache', 'reRequire',
            'stop', 'proxy'].includes(method)) continue;
        if (method === 'proxy' && kind !== 'rewiremock') {
          continue;
        }
        const openParen = match.index + match[0].length - 1;
        if (['load', 'reRequire', 'stop', 'proxy']
            .includes(method)) {
          loaderCall(match.index, openParen,
            { stubKeys: kind === 'proxyquire' &&
                method === 'load' });
        } else {
          const inner = callArgs(openParen);
          const restAt = openParen + inner.length + 2;
          const chained = /^\s*(?:\?\.)?\s*\(/
            .exec(masked.slice(restAt));
          if (chained) {
            loaderCall(match.index,
              restAt + chained[0].length - 1,
              { stubKeys: kind === 'proxyquire' });
          }
        }
      }
    }
    // Object.assign stub copies: const stub =
    // Object.assign({}, td); stub.replace(path) and
    // Object.assign({}, jest).mock(path) name the module
    // through the copied stub object, as does a member
    // copy (Object.assign({}, { replace: td.replace })).
    const assignStubObjects = new Map();
    const stubKindOf = (source) => {
      if (replaceObjects.has(source)) return 'td';
      if (mockeryObjects.has(source)) return 'mockery';
      if (source === 'jest' || source === 'vi') return 'jest';
      if (source === 'mock') return 'nodeMock';
      return null;
    };
    const assignPattern =
      /\bObject\s*(?:\?\.|\.)\s*assign\s*(?:\?\.)?\s*\(\s*\{\s*\}\s*,\s*(?:([A-Za-z_$][\w$]*)|\{\s*([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\s*\[\s*\u0001(\d+)\u0002\s*\])\s*\})\s*\)/g;
    const assignDirect = [];
    while ((match = assignPattern.exec(masked)) !== null) {
      let kind = null;
      let memberName = null;
      if (match[1]) {
        kind = stubKindOf(match[1]);
      } else {
        memberName = match[2];
        const sourceKind = stubKindOf(match[3]);
        const sourceMember = match[4] ||
          (strings[Number(match[5])] || {}).value;
        if (sourceKind && sourceMember === memberName) {
          kind = sourceKind;
        }
      }
      if (!kind) continue;
      const end = match.index + match[0].length;
      const before = masked.slice(
        Math.max(0, match.index - 80), match.index);
      const bound =
        /(?:\b(?:const|let|var)\s+|(?<![\w$.]))([A-Za-z_$][\w$]*)\s*=\s*$/
          .exec(before);
      if (bound) {
        assignStubObjects.set(bound[1],
          { kind, memberName });
      } else {
        assignDirect.push({ end, kind, memberName,
          at: match.index });
      }
    }
    const stubMemberCall = (kind, memberName, at,
        openParen) => {
      if (memberName && !['replace', 'mock', 'module',
          'registerMock', 'registerSubstitute',
          'registerAllowable', 'registerAllowables',
          'doMock', 'requireActual', 'importActual',
          'requireMock', 'unmock', 'deepUnmock', 'setMock',
          'unstable_mockModule'].includes(memberName)) {
        return;
      }
      loaderCall(at, openParen,
        { objectForm: kind === 'td' });
    };
    for (const direct of assignDirect) {
      const rest = masked.slice(direct.end);
      const call =
        /^\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\s*\[\s*\u0001(\d+)\u0002\s*\])\s*(?:\?\.)?\s*\(/
          .exec(rest);
      if (!call) continue;
      const memberName = call[1] ||
        (strings[Number(call[2])] || {}).value;
      if (direct.memberName &&
          memberName !== direct.memberName) continue;
      stubMemberCall(direct.kind, memberName, direct.at,
        direct.end + call[0].length - 1);
    }
    for (const [name, stub] of assignStubObjects) {
      const callPattern = new RegExp(
        '(?<![\\w$.])' + escapeName(name) +
        '(?:\\s*(?:\\?\\.|\\.)\\s*([A-Za-z_$][\\w$]*)' +
        '|\\s*(?:\\?\\.)?\\s*\\[\\s*\\u0001(\\d+)\\u0002\\s*\\])' +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      while ((match = callPattern.exec(masked)) !== null) {
        const memberName = match[1] ||
          (strings[Number(match[2])] || {}).value;
        if (stub.memberName &&
            memberName !== stub.memberName) continue;
        stubMemberCall(stub.kind, memberName, match.index,
          match.index + match[0].length - 1);
      }
    }
    // Computed / plain stub assignment then call:
    // stub.replace = td.replace; stub.replace(path) and
    // stub['registerMock'] = mockery.registerMock.
    const stubAssign =
      /(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\s*\[\s*\u0001(\d+)\u0002\s*\])\s*=\s*([A-Za-z_$][\w$]*)\s*(?:(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\s*\[\s*\u0001(\d+)\u0002\s*\])/g;
    while ((match = stubAssign.exec(masked)) !== null) {
      const memberName = match[2] ||
        (strings[Number(match[3])] || {}).value;
      const sourceMember = match[5] ||
        (strings[Number(match[6])] || {}).value;
      const kind = stubKindOf(match[4]);
      if (!kind || memberName !== sourceMember) continue;
      assignStubObjects.set(match[1], { kind, memberName });
      const callPattern = new RegExp(
        '(?<![\\w$.])' + escapeName(match[1]) +
        '(?:\\s*(?:\\?\\.|\\.)\\s*' +
        escapeName(memberName) + '\\b' +
        '|\\s*(?:\\?\\.)?\\s*\\[\\s*\\u0001(\\d+)\\u0002\\s*\\])' +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      let call;
      while ((call = callPattern.exec(masked)) !== null) {
        if (call[1] && (strings[Number(call[1])] || {})
            .value !== memberName) continue;
        if (call.index < match.index) continue;
        stubMemberCall(kind, memberName, call.index,
          call.index + call[0].length - 1);
      }
    }
    for (const name of mockeryObjects) {
      const register = new RegExp(
        '(?<![\\w$.])' + escapeName(name) +
        '(?:\\s*(?:\\?\\.|\\.)\\s*' +
        '(registerMock|registerSubstitute|' +
        'registerAllowable|registerAllowables)\\b' +
        '|\\s*(?:\\?\\.)?\\s*\\[\\s*\\u0001(\\d+)\\u0002\\s*\\])' +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      while ((match = register.exec(masked)) !== null) {
        const method = match[1] ||
          (strings[Number(match[2])] || {}).value;
        if (!['registerMock', 'registerSubstitute',
            'registerAllowable', 'registerAllowables']
            .includes(method)) continue;
        loaderCall(match.index,
          match.index + match[0].length - 1, {});
      }
    }
    for (const [name, memberName] of bareMemberLoaders) {
      const bare = new RegExp(
        '(?<![\\w$.])' + escapeName(name) +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      while ((match = bare.exec(masked)) !== null) {
        if (/\bfunction\s*$/.test(
            masked.slice(0, match.index))) continue;
        loaderCall(match.index,
          match.index + match[0].length - 1,
          { objectForm: memberName === 'replace' });
      }
    }
    for (const name of replaceObjects) {
      const replace = new RegExp(
        '(?<![\\w$.])' + escapeName(name) +
        '(?:\\s*(?:\\?\\.|\\.)\\s*replace\\b|' +
        '\\s*(?:\\?\\.)?\\s*\\[\\s*\\u0001(\\d+)\\u0002\\s*\\])' +
        '\\s*(?:\\?\\.)?\\s*\\(', 'g');
      while ((match = replace.exec(masked)) !== null) {
        if (match[1] && (strings[Number(match[1])] || {})
            .value !== 'replace') continue;
        loaderCall(match.index,
          match.index + match[0].length - 1,
          { objectForm: true });
      }
    }
  }
  // typeof import('./b.js') is a type query: erased at runtime,
  // so it is a boundary edge but never a cycle edge.
  const typeofImport = /\btypeof\s+import\s*\(\s*\u0001(\d+)\u0002/g;
  while ((match = typeofImport.exec(masked)) !== null) {
    add(match[1], 'dynamic-import', match.index, true);
  }
  const dynamicLiteral = /\bimport\s*\(\s*\u0001(\d+)\u0002/g;
  while ((match = dynamicLiteral.exec(masked)) !== null) {
    add(match[1], 'dynamic-import', match.index, false);
  }
  // Member require (obj.require('./x')) and webpack's loader are
  // edges like require; non-literal forms are dynamic gaps.
  const memberRequire =
    /[A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*\s*(?:\?\.)?\s*\.\s*require\s*(?:\?\.)?\s*\(\s*\u0001(\d+)\u0002|\b__webpack_require__\s*\(\s*\u0001(\d+)\u0002|\b__non_webpack_require__\s*\(\s*\u0001(\d+)\u0002/g;
  while ((match = memberRequire.exec(masked)) !== null) {
    add(match[1] || match[2] || match[3], 'require', match.index, false);
  }
  const memberRequireDynamic =
    /[A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*\s*(?:\?\.)?\s*\.\s*require\s*(?:\?\.)?\s*\(|\b__webpack_require__\s*\(/g;
  while ((match = memberRequireDynamic.exec(masked)) !== null) {
    const rest = masked.slice(match.index + match[0].length);
    if (!/^\s*\u0001\d+\u0002/.test(rest) && !/^\s*\)/.test(rest) &&
        !/^\s*\[/.test(rest)) {
      pushDynamic('require', lineAt(match.index));
    }
  }
  // AMD / RequireJS dependency arrays: define(['./a', './b'], f),
  // define('name', ['./a'], f), require(['./a'], cb).
  const amdCall = /\b(?:define|require|requirejs)\s*\(/g;
  while ((match = amdCall.exec(masked)) !== null) {
    let rest = masked.slice(match.index + match[0].length);
    const named = /^\s*\u0001\d+\u0002\s*,/.exec(rest);
    if (named) rest = rest.slice(named[0].length);
    const arrayOpen = /^\s*\[/.exec(rest);
    if (!arrayOpen) continue;
    const arrayStart = match.index + match[0].length +
      (named ? named[0].length : 0) + arrayOpen[0].length;
    let depth = 1;
    let i = arrayStart;
    while (i < masked.length && depth > 0) {
      if (masked[i] === '[') depth += 1;
      else if (masked[i] === ']') depth -= 1;
      i += 1;
    }
    const arrayText = masked.slice(arrayStart, i - 1);
    let found = false;
    for (const placeholder of arrayText.matchAll(/\u0001(\d+)\u0002/g)) {
      found = true;
      add(placeholder[1], 'amd', match.index, false);
    }
    // Non-literal entries in the array are unresolved edges.
    const residue = arrayText.replace(/\u0001\d+\u0002/g, '')
      .replace(/[\s,]/g, '');
    if (residue) pushDynamic('amd', lineAt(match.index));
    else if (!found && arrayText.trim()) {
      pushDynamic('amd', lineAt(match.index));
    }
  }
  // Workers and relative URL assets: new Worker(new
  // URL('./worker.js', import.meta.url)), new Worker('./w.js'),
  // new SharedWorker(...). A non-literal worker target is a gap.
  const workerLiteral = new RegExp(
    '\\bnew\\s+(?:Worker|SharedWorker)\\s*\\(\\s*' +
    '(?:new\\s+URL\\s*\\(\\s*)?\\u0001(\\d+)\\u0002', 'g');
  while ((match = workerLiteral.exec(masked)) !== null) {
    add(match[1], 'worker', match.index, false);
  }
  const workerCall = /\bnew\s+(?:Worker|SharedWorker)\s*\(/g;
  while ((match = workerCall.exec(masked)) !== null) {
    const rest = masked.slice(match.index + match[0].length);
    if (!/^\s*(?:new\s+URL\s*\(\s*)?\u0001\d+\u0002/.test(rest)) {
      pushDynamic('worker', lineAt(match.index));
    }
  }
  // Worker importScripts('./a.js', './b.js'): every literal
  // argument is an edge like a Worker target; a non-literal or
  // concatenated argument is a named gap, never silently dropped.
  const importScriptsCall =
    /\bimportScripts\s*(?:\?\.)?\s*\(/g;
  while ((match = importScriptsCall.exec(masked)) !== null) {
    if (/\bfunction\s*$/.test(masked.slice(0, match.index))) continue;
    let depth = 1;
    let i = match.index + match[0].length;
    const argsStart = i;
    while (i < masked.length && depth > 0) {
      if (masked[i] === '(') depth += 1;
      else if (masked[i] === ')') depth -= 1;
      i += 1;
    }
    const argsText = masked.slice(argsStart, depth === 0 ? i - 1 : i);
    const args = [];
    let argDepth = 0;
    let argStart = 0;
    for (let j = 0; j < argsText.length; j += 1) {
      const char = argsText[j];
      if ('([{'.includes(char)) argDepth += 1;
      else if (')]}'.includes(char)) argDepth -= 1;
      else if (char === ',' && argDepth === 0) {
        args.push(argsText.slice(argStart, j));
        argStart = j + 1;
      }
    }
    args.push(argsText.slice(argStart));
    for (const arg of args) {
      const trimmed = arg.trim();
      if (!trimmed) continue;
      const literal = /^\u0001(\d+)\u0002$/.exec(trimmed);
      if (literal) add(literal[1], 'import-scripts', match.index, false);
      else pushDynamic('import-scripts', lineAt(match.index));
    }
  }
  const urlLiteral =
    /\bnew\s+URL\s*\(\s*\u0001(\d+)\u0002\s*,\s*import\s*\.\s*meta\s*\.\s*url\s*\)/g;
  while ((match = urlLiteral.exec(masked)) !== null) {
    add(match[1], 'url', match.index, false);
  }
  // Non-literal dynamic specifiers: import(expr), require(expr).
  const dynamicCall = /\bimport\s*\(|(?<![\w$.])require(?:\s*\.\s*resolve)?\s*\(/g;
  while ((match = dynamicCall.exec(masked)) !== null) {
    const rest = masked.slice(match.index + match[0].length);
    if (!/^\s*\u0001\d+\u0002/.test(rest) && !/^\s*\)/.test(rest) &&
        !/^\s*\[/.test(rest)) {
      pushDynamic(
        match[0].startsWith('import') ? 'dynamic-import' : 'require',
        lineAt(match.index));
    }
  }
  // Dynamic-code surfaces are named gaps, never invisible:
  // eval/Function execute code no specifier names. Literal
  // process.dlopen / serviceWorker.register /
  // import.meta.resolve targets are edges like Worker;
  // non-literal targets are gaps.
  const dynamicCode = [
    ['eval', /(?<![\w$])(?:[A-Za-z_$][\w$]*\s*(?:\?\.)?\s*\.\s*)?eval\s*(?:\?\.)?\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\(/g],
    ['function-constructor', /\bnew\s+Function\s*\(|(?<![\w$.])Function\s*\(|[A-Za-z_$][\w$]*\s*\.\s*Function\s*\(/g],
  ];
  for (const [kind, pattern] of dynamicCode) {
    while ((match = pattern.exec(masked)) !== null) {
      if (/\bfunction\s*$/.test(masked.slice(0, match.index))) {
        continue;
      }
      pushDynamic(kind, lineAt(match.index));
    }
  }
  const literalLoaders = [
    ['dlopen',
      /\bprocess\s*(?:\?\.)?\s*\.\s*dlopen\s*\([^,)]*,\s*\u0001(\d+)\u0002/g,
      /\bprocess\s*(?:\?\.)?\s*\.\s*dlopen\s*\(/g],
    ['service-worker',
      /\bserviceWorker\s*(?:\?\.)?\s*\.\s*register\s*(?:\?\.)?\s*\(\s*\u0001(\d+)\u0002/g,
      /\bserviceWorker\s*(?:\?\.)?\s*\.\s*register\s*(?:\?\.)?\s*\(/g],
    ['import-meta-resolve',
      /\bimport\s*\.\s*meta\s*\.\s*resolve\s*\(\s*\u0001(\d+)\u0002/g,
      /\bimport\s*\.\s*meta\s*\.\s*resolve\s*\(/g],
  ];
  for (const [kind, literalPattern, callPattern] of literalLoaders) {
    const literalAt = new Set();
    while ((match = literalPattern.exec(masked)) !== null) {
      literalAt.add(match.index);
      add(match[1], kind, match.index, false);
    }
    while ((match = callPattern.exec(masked)) !== null) {
      if (!literalAt.has(match.index)) {
        pushDynamic(kind, lineAt(match.index));
      }
    }
  }
  // Process/file loader targets are edges like Worker:
  // child_process.fork('../infra/worker.js'),
  // spawn('node', ['../infra/worker.js']),
  // execFile('node', ['../infra/worker.js']) and
  // fs.readFileSync('../infra/data.json') all depend on the
  // named file. Non-literal targets are named gaps.
  {
    const memberFork =
      /[A-Za-z_$][\w$]*(?:\s*(?:\?\.)?\s*\.\s*[A-Za-z_$][\w$]*)*\s*(?:\?\.)?\s*\.\s*fork\s*(?:\?\.)?\s*\(\s*(?:\u0001(\d+)\u0002)?/g;
    while ((match = memberFork.exec(masked)) !== null) {
      if (match[1]) add(match[1], 'fork', match.index, false);
      else if (!/^\s*\)/.test(masked.slice(
          match.index + match[0].length))) {
        pushDynamic('fork', lineAt(match.index));
      }
    }
    // Chained loader: require('child_process').fork(target)
    // and (await import('node:child_process')).fork(target)
    // name the same edge; the member pattern above cannot see
    // past the closing paren.
    const chainedFork =
      /\)\s*(?:\?\.)?\s*\.\s*fork\s*(?:\?\.)?\s*\(\s*(?:\u0001(\d+)\u0002)?/g;
    while ((match = chainedFork.exec(masked)) !== null) {
      if (match[1]) add(match[1], 'fork', match.index, false);
      else if (!/^\s*\)/.test(masked.slice(
          match.index + match[0].length))) {
        pushDynamic('fork', lineAt(match.index));
      }
    }
    if (/child_process/.test(originalText)) {
      const bareFork =
        /(?<![\w$.])fork\s*\(\s*(?:\u0001(\d+)\u0002)?/g;
      while ((match = bareFork.exec(masked)) !== null) {
        if (/\bfunction\s*$/.test(masked.slice(0, match.index))) {
          continue;
        }
        if (match[1]) add(match[1], 'fork', match.index, false);
        else if (!/^\s*\)/.test(masked.slice(
            match.index + match[0].length))) {
          pushDynamic('fork', lineAt(match.index));
        }
      }
    }
    const spawnCall = new RegExp(
      '(?:[A-Za-z_$][\\w$]*\\s*(?:\\?\\.)?\\s*\\.\\s*)?' +
      '(spawn|spawnSync|execFile|execFileSync)\\s*(?:\\?\\.)?\\s*\\(\\s*' +
      '(?:\\u0001(\\d+)\\u0002|(process\\s*\\.\\s*execPath))', 'g');
    while ((match = spawnCall.exec(masked)) !== null) {
      const command = match[3] ? 'node'
        : (strings[Number(match[2])] || {}).value;
      const rest = masked.slice(match.index + match[0].length);
      if (command === 'node' || command === 'nodejs' ||
          /(?:^|\/)node(?:\.exe)?$/.test(command || '')) {
        const argArray = /^\s*,\s*\[\s*(?:\u0001(\d+)\u0002)?/.exec(rest);
        if (argArray && argArray[1]) {
          add(argArray[1], 'spawn-node', match.index, false);
        }
        // Non-literal node targets (test runners spawning a
        // variable script) are not gaps: only the literal
        // target is a provable dependency edge.
      } else if (typeof command === 'string' &&
          (command.startsWith('./') || command.startsWith('../'))) {
        add(match[2], 'exec-target', match.index, false);
      }
    }
    // Shell-string node targets are edges like spawn node
    // args: exec('node ../infra/worker.js'),
    // execSync('node ../infra/worker.js --flag') and
    // spawn('node ../infra/worker.js', { shell: true })
    // depend on the named file. A non-literal shell string
    // (exec(cmd), exec('node ' + target),
    // spawn(cmd, { shell: true })) is a named gap; a plain
    // spawn(cmd, args) without a shell and a shell string
    // naming no node target (exec('ls -la')) stay clean.
    const shellCall = new RegExp(
      '(?:(?<![\\w$.])|\\b(?:cp|childProcess|child_process)' +
      '\\s*(?:\\?\\.)?\\s*\\.\\s*)' +
      '(exec|execSync|spawn|spawnSync)\\s*(?:\\?\\.)?\\s*\\(\\s*' +
      '(?:\\u0001(\\d+)\\u0002)?', 'g');
    while ((match = shellCall.exec(masked)) !== null) {
      if (/\bfunction\s*$/.test(masked.slice(0, match.index))) {
        continue;
      }
      const fn = match[1];
      const rest = masked.slice(match.index + match[0].length);
      const shellTrue = /\bshell\s*:\s*true\b/
        .test(rest.slice(0, 500));
      const isExec = fn === 'exec' || fn === 'execSync';
      if (!match[2]) {
        if (!/^\s*\)/.test(rest) && (isExec || shellTrue)) {
          pushDynamic('exec-shell', lineAt(match.index));
        }
        continue;
      }
      const entry = strings[Number(match[2])] || {};
      const concatenated = /^\s*\+/.test(rest);
      if (entry.dynamic || concatenated) {
        if (isExec || shellTrue ||
            /\bnode\b/.test(entry.value || '')) {
          pushDynamic('exec-shell', lineAt(match.index));
        }
        continue;
      }
      const nodeRun = /(?:^|[\s;&|])(?:[^\s;&|]*\/)?node(?:\.exe)?\s+([^\s;&|]+(?:\s+[^\s;&|]+)*)/
        .exec(entry.value || '');
      if (!nodeRun) continue;
      let target = null;
      for (const token of nodeRun[1].split(/\s+/)) {
        const clean = token.replace(/^['"]|['",;]+$/g, '');
        if (['-e', '--eval', '-p', '--print'].includes(clean)) {
          target = null;
          break;
        }
        if (clean.startsWith('-')) continue;
        target = clean;
        break;
      }
      if (!target) continue;
      if (/[$*]/.test(target)) {
        pushDynamic('exec-shell', lineAt(match.index));
      } else if (target.includes('/') ||
          /\.(js|mjs|cjs|ts|mts|cts)$/i.test(target)) {
        const line = lineAt(match.index);
        if (!specifiers.some((spec) =>
            spec.specifier === target && spec.line === line)) {
          specifiers.push({ specifier: target,
            kind: 'exec-node', line, typeOnly: false });
        }
      }
    }
    const fsRead = new RegExp(
      '(?:\\b(?:fs|fsp|promises)\\s*(?:\\?\\.)?\\s*\\.\\s*' +
      '(?:readFileSync|readFile|createReadStream)' +
      '|(?<![\\w$.])(?:readFileSync|createReadStream))' +
      '\\s*(?:\\?\\.)?\\s*\\(\\s*(?:\\u0001(\\d+)\\u0002)?', 'g');
    while ((match = fsRead.exec(masked)) !== null) {
      if (/\bfunction\s*$/.test(masked.slice(0, match.index))) {
        continue;
      }
      const rest = masked.slice(match.index + match[0].length);
      if (match[1]) {
        add(match[1], 'fs-read', match.index, false);
      }
      // Non-literal fs targets are not gaps: reading a
      // variable path is ordinary code, only a literal
      // target is a provable dependency edge (new URL(...)
      // targets are already edges via the url pattern).
    }
    // vm code execution is dynamic code like eval: the code
    // it runs is not checked against boundaries.
    const vmCode =
      /\bvm\s*(?:\?\.)?\s*\.\s*(?:runInNewContext|runInContext|runInThisContext|compileFunction)\s*\(|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(|(?<![\w$.])(?:runInNewContext|runInContext|runInThisContext)\s*\(/g;
    while ((match = vmCode.exec(masked)) !== null) {
      pushDynamic('vm-code', lineAt(match.index));
    }
  }
  for (const entry of tripleSlash) {
    if (!specifiers.some((spec) => spec.specifier === entry.specifier &&
        spec.line === entry.line)) {
      specifiers.push(entry);
    }
  }
  if (/\.(vue|svelte|astro|html|mdx)$/i.test(relative) &&
      /<style\b/i.test(originalText)) {
    // <style> @import in component/document files crosses
    // the same boundary; extract style blocks from the
    // original text (script extraction blanks them),
    // line-preserving.
    const chars = [...originalText].map((char) =>
      char === '\n' ? '\n' : ' ');
    const stylePattern = /<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi;
    let styleMatch;
    while ((styleMatch = stylePattern.exec(originalText)) !== null) {
      const contentAt = styleMatch.index +
        styleMatch[0].indexOf(styleMatch[1]);
      for (let i = 0; i < styleMatch[1].length; i += 1) {
        chars[contentAt + i] = styleMatch[1][i];
      }
    }
    const styleImports = cssImportSpecifiers(chars.join(''));
    for (const entry of styleImports.specifiers) {
      if (!specifiers.some((spec) =>
          spec.specifier === entry.specifier &&
          spec.line === entry.line)) {
        specifiers.push(entry);
      }
    }
    for (const entry of styleImports.dynamic) {
      pushDynamic(entry.kind, entry.line);
    }
  }
  for (const entry of extraSrc) {
    if (!specifiers.some((spec) => spec.specifier === entry.specifier &&
        spec.line === entry.line)) {
      specifiers.push(entry);
    }
  }
  for (const entry of extraDynamic) {
    pushDynamic(entry.kind, entry.line);
  }
  for (const entry of templateImports.specifiers) {
    if (!specifiers.some((spec) => spec.specifier === entry.specifier &&
        spec.line === entry.line)) {
      specifiers.push(entry);
    }
  }
  for (const entry of templateImports.dynamic) {
    pushDynamic(entry.kind, entry.line);
  }
  for (const kind of unclosedKinds) pushDynamic(kind, 1);
  specifiers.sort((a, b) => a.line - b.line);
  return { specifiers, dynamic };
}

// --- tsconfig / jsconfig paths (simple subset) ---

function stripJsonComments(text) {
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (inString) {
      out += char;
      if (char === '\\') { out += text[i + 1] || ''; i += 1; }
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') { inString = true; out += char; continue; }
    if (char === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i += 1;
      out += '\n';
      continue;
    }
    if (char === '/' && text[i + 1] === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] === '\n') out += '\n';
        i += 1;
      }
      i += 1;
      continue;
    }
    out += char;
  }
  return out.replace(/,\s*([}\]])/g, '$1');
}

function loadTsConfig(root, gaps) {
  for (const name of ['tsconfig.json', 'jsconfig.json']) {
    const absolute = path.join(root, name);
    let stat;
    try { stat = fs.lstatSync(absolute); } catch (_) { continue; }
    if (stat.isSymbolicLink() || !stat.isFile()) {
      gaps.push({ scope: name, reason: 'symlinked or non-regular config not read; path aliases unresolved' });
      return null;
    }
    const merged = { baseUrl: null, paths: Object.create(null) };
    // Stack for cycles, visited set for merges: array
    // extends (TS >= 5) may reach a common parent through
    // two entries (diamond), which is not a cycle — but
    // re-merging the common parent on the second branch
    // clobbers the first branch's override, so each
    // config merges once and branch overrides are
    // preserved (PR #19 r4 SHOULD 9).
    const mergedFiles = new Set();
    let rootReal = root;
    try { rootReal = fs.realpathSync(root); } catch (_) { /* root checked by caller */ }
    const visit = (file, depth, stack = new Set()) => {
      const rel = relPosix(root, file);
      if (depth > 5 || stack.has(file)) {
        gaps.push({ scope: rel, reason: 'tsconfig extends chain is cyclic or too deep; path aliases from it unresolved' });
        return;
      }
      if (mergedFiles.has(file)) return;
      mergedFiles.add(file);
      stack = new Set(stack).add(file);
      // Every config in the extends chain gets the entry
      // config's guards (PR #19 r1): a parent reached via
      // extends used to be read with a bare readFileSync --
      // no lstat, size cap, or secret-name check, and the
      // lexical root check let a symlinked directory escape
      // the repository. A refused parent is a named gap,
      // never silently trusted aliases.
      let stat;
      try {
        stat = fs.lstatSync(file);
      } catch (error) {
        gaps.push({ scope: rel, reason: 'config not read (' + error.message + '); path aliases from it unresolved' });
        return;
      }
      if (stat.isSymbolicLink() || !stat.isFile()) {
        gaps.push({ scope: rel, reason: 'symlinked or non-regular config not read; path aliases from it unresolved' });
        return;
      }
      if (stat.size > MAX_CONFIG_BYTES) {
        gaps.push({ scope: rel, reason: 'config exceeds size cap (' + MAX_CONFIG_BYTES + ' bytes); not read, path aliases from it unresolved' });
        return;
      }
      let real;
      try {
        real = fs.realpathSync(file);
        if (real !== rootReal &&
            !real.startsWith(rootReal + path.sep)) {
          gaps.push({ scope: rel, reason: 'config escapes the repository through a symlinked path; not read, path aliases from it unresolved' });
          return;
        }
      } catch (error) {
        gaps.push({ scope: rel, reason: 'config not read (' + error.message + '); path aliases from it unresolved' });
        return;
      }
      // Secret judgement runs on the realpath relative to
      // the root too: a nested symlinked directory into an
      // in-repo secret dir (configs/link -> secrets/) has a
      // clean lexical path and an in-root realpath, and
      // used to be read (PR #19 r2).
      const relReal = path.relative(rootReal, real)
        .split(path.sep).join('/');
      if (SECRET_NAME.test(path.basename(file)) ||
          isSecretCitationPath(rel) || underSecretDir(rel) ||
          isSecretCitationPath(relReal) ||
          underSecretDir(relReal)) {
        gaps.push({ scope: rel, reason: 'secret-named config not read; path aliases from it unresolved' });
        return;
      }
      let parsed;
      try {
        parsed = parseJsonStrict(stripJsonComments(fs.readFileSync(file, 'utf8')));
      } catch (error) {
        gaps.push({ scope: rel, reason: 'unparseable config (' + error.message + '); path aliases from it unresolved' });
        return;
      }
      if (parsed.extends !== undefined) {
        // String form and array form (TS >= 5,
        // extends: ["./base.json", "./base2.json"]): every
        // entry gets the same guards, later entries
        // override earlier ones, and this config overrides
        // all (it merges after visiting parents). A
        // package/parent extends (@tsconfig/node20) stays
        // a named gap: aliases from it are unresolved,
        // never silently trusted.
        const extendsList = Array.isArray(parsed.extends)
          ? parsed.extends : [parsed.extends];
        if (!extendsList.length) {
          gaps.push({ scope: relPosix(root, file), reason: 'tsconfig extends is an empty array; aliases from the parent config unresolved' });
        }
        for (const entry of extendsList) {
          if (typeof entry === 'string' &&
              (entry.startsWith('./') || entry.startsWith('../'))) {
            let parent = path.resolve(path.dirname(file), entry);
            if (!parent.endsWith('.json')) parent += '.json';
            if (parent.startsWith(root + path.sep)) {
              visit(parent, depth + 1, stack);
            } else {
              gaps.push({ scope: relPosix(root, file), reason: 'tsconfig extends escapes the repository; aliases from it unresolved' });
            }
          } else {
            gaps.push({ scope: relPosix(root, file), reason: 'tsconfig extends is not a relative path; aliases from the parent config unresolved' });
          }
        }
      }
      const options = isPlainObject(parsed.compilerOptions)
        ? parsed.compilerOptions : {};
      if (typeof options.baseUrl === 'string') {
        merged.baseUrl = relPosix(root,
          path.resolve(path.dirname(file), options.baseUrl)) || '.';
      }
      if (isPlainObject(options.paths)) {
        for (const [pattern, targets] of Object.entries(options.paths)) {
          if (Array.isArray(targets) &&
              targets.every((target) => typeof target === 'string')) {
            merged.paths[pattern] = targets;
          }
        }
      }
    };
    visit(absolute, 0);
    return merged;
  }
  return null;
}

// --- File collection ---

function configPathScope() {
  return '.loupe/boundaries.json';
}

// Secret-store directory segments: the shared
// isSecretCitationPath confirms the path, but a directory
// merely named for the concept (insecure-default-secret-
// fallback fixtures, env-fallback-secrets.md docs) is not a
// secret store and must not gap a clean tree.
const SECRET_DIR_SEGMENT =
  /^(\.aws|\.ssh|\.gnupg|\.kube|\.docker|\.azure|secrets|credentials|\.password-store|password-store|vault|otp|keychain|truststore|\.env([._-].*)?|id_(rsa|ed25519|ecdsa|dsa)([._-].*)?)$/i;
function underSecretDir(relative) {
  return relative.split('/').slice(0, -1)
    .some((segment) => SECRET_DIR_SEGMENT.test(segment)) &&
    isSecretCitationPath(relative);
}

function collectFiles(root, config, gaps) {
  const files = [];
  // .coffee/.py/.json are not scanned as JS modules, but a
  // CoffeeScript require, a Python from-import or a JSON
  // $ref beside clean JS must not exit 0 unchecked:
  // candidates are shape-checked in checkBoundaries.
  const candidates = [];
  const walk = (dir, depth = 0) => {
    if (depth > 100) {
      gaps.push({ scope: relPosix(root, dir) || '.',
        reason: 'directory tree deeper than 100 levels; not traversed' });
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      gaps.push({ scope: relPosix(root, dir) || '.', reason: 'unreadable directory: ' + error.message });
      return;
    }
    for (const entry of entries) {
      const absolute = path.join(dir, entry.name);
      const relative = relPosix(root, absolute);
      if (entry.isSymbolicLink()) {
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) {
          gaps.push({ scope: relative, reason: 'symlink not followed; modules behind it are not inspected' });
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name.toLowerCase())) {
          // vendored/build/test trees: out of scope by design
        } else if (SECRET_DIR_SEGMENT.test(entry.name) &&
            isSecretCitationPath(relative)) {
          gaps.push({ scope: relative,
            reason: 'secret path not inspected; modules ' +
              'under it are not checked against boundaries' });
        } else walk(absolute, depth + 1);
      } else if (entry.isFile() &&
          (SOURCE_EXT.test(entry.name) ||
           CANDIDATE_EXT.test(entry.name)) &&
          underSecretDir(relative) &&
          !DECL_FILE.test(entry.name)) {
        gaps.push({ scope: relative,
          reason: 'secret path not inspected; its imports ' +
            'are not checked against boundaries' });
      } else if (entry.isFile() && SOURCE_EXT.test(entry.name) &&
          !DECL_FILE.test(entry.name) && !SECRET_NAME.test(entry.name)) {
        files.push(relative);
      } else if (entry.isFile() &&
          CANDIDATE_EXT.test(entry.name) &&
          !SECRET_NAME.test(entry.name)) {
        candidates.push(relative);
      }
    }
  };
  walk(root);
  files.sort();
  const include = config && config.include;
  const exclude = (config && config.exclude) || [];
  const kept = files.filter((file) =>
    (!include || include.some((pattern) => matchPattern(pattern, file))) &&
    !exclude.some((pattern) => matchPattern(pattern, file)));
  // Narrowing the scan with include/exclude removes files from
  // cycle and rule checking alike: with no rules at all, an
  // exclude that hides a cycle still must not read clean. Any
  // removed source file is a named gap.
  const keptSetAll = new Set(kept);
  const removedByNarrowing = files.filter((file) => !keptSetAll.has(file));
  if ((include || exclude.length) && removedByNarrowing.length) {
    gaps.push({ scope: configPathScope(config),
      reason: 'include/exclude patterns remove ' +
        removedByNarrowing.length + ' source file(s) from inspection ' +
        '(e.g. ' + removedByNarrowing[0] + '); cycles and crossings ' +
        'involving them are not checked' });
  }
  // Excluding a rule's target (or source) silently disables the rule
  // for those files: name it as a gap, never a clean pass.
  const rules = (config && config.rules) || [];
  if (exclude.length && rules.length) {
    const keptSet = new Set(kept);
    const excludedTargets = files.filter((file) => !keptSet.has(file) &&
      exclude.some((pattern) => matchPattern(pattern, file)) &&
      rules.some((rule) => matchPattern(rule.to, file) ||
        matchPattern(rule.from, file)));
    if (excludedTargets.length) {
      gaps.push({ scope: configPathScope(config),
        reason: 'exclude patterns remove ' + excludedTargets.length +
          ' file(s) that boundary rules name as source/target (e.g. ' +
          excludedTargets[0] + '); those crossings are not checked' });
    }
  }
  // Same for include: narrowing the scan to src/domain/** silently
  // disables every rule whose target lives outside the include set.
  if (include && include.length && rules.length) {
    const keptSet = new Set(kept);
    const narrowedTargets = files.filter((file) => !keptSet.has(file) &&
      !include.some((pattern) => matchPattern(pattern, file)) &&
      rules.some((rule) => matchPattern(rule.to, file) ||
        matchPattern(rule.from, file)));
    if (narrowedTargets.length) {
      gaps.push({ scope: configPathScope(config),
        reason: 'include patterns (' + include.join(', ') +
          ') narrow the scan so ' + narrowedTargets.length +
          ' file(s) that boundary rules name as source/target (e.g. ' +
          narrowedTargets[0] + ') are not inspected; those crossings ' +
          'are not checked' });
    }
  }
  kept.candidates = candidates.filter((file) =>
    (!include || include.some((pattern) => matchPattern(pattern, file))) &&
    !exclude.some((pattern) => matchPattern(pattern, file))).sort();
  return kept;
}

// --- Resolution ---

function probeCandidates(base) {
  const candidates = [base];
  for (const ext of RESOLVE_EXTS) candidates.push(base + ext);
  // TypeScript ESM style: ./foo.js names ./foo.ts on disk.
  const swap = { '.js': ['.ts', '.tsx'], '.mjs': ['.mts'], '.cjs': ['.cts'], '.jsx': ['.tsx'] };
  for (const [from, tos] of Object.entries(swap)) {
    if (base.endsWith(from)) {
      for (const to of tos) candidates.push(base.slice(0, -from.length) + to);
    }
  }
  for (const ext of RESOLVE_EXTS) candidates.push(base + '/index' + ext);
  // Sass partial convention: @use 'variables' names
  // _variables.scss on disk.
  const slash = base.lastIndexOf('/');
  const partial = (slash === -1 ? '_' : base.slice(0, slash + 1) + '_') +
    base.slice(slash + 1);
  candidates.push(partial);
  for (const ext of RESOLVE_EXTS) candidates.push(partial + ext);
  return candidates;
}

function makeResolver(root, fileSet, tsConfig) {
  const existsOnDisk = (relative) => {
    if (relative.startsWith('../') || relative === '..') return false;
    try {
      const stat = fs.lstatSync(path.join(root, relative));
      return stat.isFile() && !stat.isSymbolicLink();
    } catch (_) { return false; }
  };
  const probe = (base, seenManifests = new Set()) => {
    // Trailing slash (require('../infra/')) must not produce
    // src/infra//index.js candidates that miss the file set.
    const normalized = path.posix.normalize(base)
      .replace(/\/+$/, '') || '.';
    if (normalized.startsWith('../') || normalized === '..') {
      return { kind: 'unresolved', reason: 'resolves outside the repository root' };
    }
    for (const candidate of probeCandidates(normalized)) {
      if (fileSet.has(candidate)) return { kind: 'internal', target: candidate };
    }
    for (const candidate of probeCandidates(normalized)) {
      if (existsOnDisk(candidate)) {
        return { kind: 'excluded', target: candidate };
      }
    }
    // Directory with package.json main/module (simple subset).
    // The manifest read is size-capped like the imports-map
    // read, and main/module recursion carries a visited set:
    // a manifest whose main points back at its own directory
    // (or a cycle of directories) used to recurse until the
    // stack overflow was swallowed as unresolved (PR #19 r1).
    const manifest = normalized + '/package.json';
    if (existsOnDisk(manifest)) {
      if (seenManifests.has(normalized)) {
        return { kind: 'unresolved',
          reason: 'package.json main/module cycle at ' + manifest };
      }
      let manifestSize = 0;
      try {
        manifestSize = fs.lstatSync(
          path.join(root, manifest)).size;
      } catch (_) { /* existsOnDisk just proved it */ }
      if (manifestSize > MAX_CONFIG_BYTES) {
        return { kind: 'unresolved',
          reason: 'package.json exceeds size cap (' +
            MAX_CONFIG_BYTES + ' bytes); main/module not read' };
      }
      try {
        const parsed = parseJsonStrict(
          fs.readFileSync(path.join(root, manifest), 'utf8'));
        const entry = parsed.module || parsed.main;
        if (typeof entry === 'string') {
          seenManifests.add(normalized);
          return probe(path.posix.join(normalized, entry),
            seenManifests);
        }
      } catch (_) { /* fall through to unresolved */ }
    }
    return { kind: 'unresolved', reason: 'no matching file' };
  };
  // package.json "imports" (#subpath) maps: Node resolves a
  // #-specifier through the nearest package.json's imports
  // field, never as an external package. Exact keys win, then
  // the pattern key with the longest prefix before its single
  // '*'; targets are strings, condition objects, or fallback
  // arrays, resolved relative to that package.json. A missing
  // map, key, or target is an unresolved gap, never external.
  const packageCache = new Map();
  const packageImportsFor = (fromFile) => {
    let dir = path.posix.dirname(fromFile);
    if (dir === '.') dir = '';
    for (;;) {
      if (!packageCache.has(dir)) {
        const manifest = dir ? dir + '/package.json' : 'package.json';
        let result = null;
        try {
          const stat = fs.lstatSync(path.join(root, manifest));
          if (stat.isSymbolicLink() || !stat.isFile()) {
            result = { dir, imports: null,
              error: 'nearest package.json is symlinked or ' +
                'non-regular; # imports unresolved' };
          } else if (stat.size > MAX_CONFIG_BYTES) {
            result = { dir, imports: null,
              error: 'nearest package.json exceeds ' +
                MAX_CONFIG_BYTES + ' bytes; # imports unresolved' };
          } else {
            const parsed = parseJsonStrict(
              fs.readFileSync(path.join(root, manifest), 'utf8'));
            result = { dir,
              imports: isPlainObject(parsed.imports)
                ? parsed.imports : null,
              error: null };
          }
        } catch (error) {
          if (error.code !== 'ENOENT') {
            result = { dir, imports: null,
              error: 'unparseable nearest package.json (' +
                error.message + '); # imports unresolved' };
          }
        }
        packageCache.set(dir, result);
      }
      const hit = packageCache.get(dir);
      if (hit) return hit;
      if (!dir) return null;
      dir = path.posix.dirname(dir);
      if (dir === '.') dir = '';
    }
  };
  const resolveImportsTarget = (target, pkgDir, captured) => {
    if (Array.isArray(target)) {
      if (!target.length) {
        return { kind: 'unresolved',
          reason: 'package.json imports target array is empty' };
      }
      // Fallback array: a missing earlier target is a gap, not a
      // safe re-edge to a later fallback. The first target names
      // where the import is meant to land; silently resolving to
      // the fallback can move an edge across a boundary (or hide
      // that the intended target vanished). Only the first entry
      // is judged; later entries are named in the gap reason.
      const first = resolveImportsTarget(target[0], pkgDir, captured);
      if (first.kind === 'unresolved' && target.length > 1) {
        return { kind: 'unresolved',
          reason: 'package.json imports array fallback: first ' +
            'target unresolved (' + first.reason + '); later ' +
            'fallback target(s) are not trusted as a safe ' +
            're-edge — fix the first target or remove it' };
      }
      return first;
    }
    if (isPlainObject(target)) {
      const order = ['node', 'import', 'require', 'default',
        ...Object.keys(target).filter((key) =>
          !['node', 'import', 'require', 'default'].includes(key))];
      let last = { kind: 'unresolved',
        reason: 'package.json imports condition object is empty' };
      for (const key of order) {
        if (!(key in target)) continue;
        const resolved = resolveImportsTarget(
          target[key], pkgDir, captured);
        if (resolved.kind !== 'unresolved') return resolved;
        last = resolved;
      }
      return last;
    }
    if (typeof target !== 'string') {
      return { kind: 'unresolved',
        reason: 'package.json imports target is not a string, ' +
          'condition object, or array' };
    }
    const substituted = target.replace(/\\/g, '/')
      .replace('*', captured);
    if (!substituted.startsWith('./') &&
        !substituted.startsWith('../')) {
      return { kind: 'unresolved',
        reason: 'package.json imports target "' +
          substituted.slice(0, 120) +
          '" does not start with ./ or ../' };
    }
    const base = path.posix.normalize(
      path.posix.join(pkgDir || '.', substituted));
    if (ASSET_EXT.test(base)) {
      if (base.startsWith('../') || base === '..') {
        return { kind: 'unresolved',
          reason: 'package.json imports asset target resolves ' +
            'outside the repository root' };
      }
      if (!existsOnDisk(base)) {
        return { kind: 'unresolved',
          reason: 'package.json imports asset target not found' };
      }
      return { kind: 'asset', target: base };
    }
    return probe(base);
  };
  const resolveHashImport = (specifier, fromFile) => {
    const pkg = packageImportsFor(fromFile);
    if (!pkg) {
      return { kind: 'unresolved',
        reason: 'no package.json found for # specifier; ' +
          'imports map unresolved' };
    }
    if (pkg.error) return { kind: 'unresolved', reason: pkg.error };
    if (!pkg.imports) {
      return { kind: 'unresolved',
        reason: 'nearest package.json has no imports map; ' +
          '# specifier unresolved' };
    }
    if (Object.prototype.hasOwnProperty.call(pkg.imports, specifier)) {
      return resolveImportsTarget(pkg.imports[specifier], pkg.dir, '');
    }
    let best = null;
    for (const [key, target] of Object.entries(pkg.imports)) {
      const star = key.indexOf('*');
      if (star === -1) continue;
      if (!specifier.startsWith(key.slice(0, star)) ||
          !specifier.endsWith(key.slice(star + 1))) continue;
      const captured = specifier.slice(star,
        specifier.length - (key.length - star - 1));
      if (!best || star > best.star ||
          (star === best.star && key.length > best.key.length)) {
        best = { key, target, captured, star };
      }
    }
    if (!best) {
      return { kind: 'unresolved',
        reason: '# specifier not in package.json imports map' };
    }
    return resolveImportsTarget(best.target, pkg.dir, best.captured);
  };
  const dirPrefixes = new Set();
  for (const file of fileSet) {
    const parts = file.split('/');
    for (let i = 1; i < parts.length; i += 1) {
      dirPrefixes.add(parts.slice(0, i).join('/'));
    }
  }
  return function resolve(rawSpecifier, fromFile) {
    // Backslash separators (require('..\\infrastructure\\db.js')
    // on Windows) normalize to slashes so a relative-looking
    // specifier resolves or gaps, never reads as external.
    // Percent-encoded specifiers decode once the same way
    // ('../%69nfra/db.js', '..%2finfra%2fdb.js',
    // '..%5cinfra%5cdb.js' name the infra tree, never an
    // external package). Query/hash suffixes strip without
    // eating a leading '#': '#infra/db.js?query' is a
    // subpath import, './db.js#hash' is a relative file
    // with a fragment.
    let specifier = rawSpecifier.replace(/\\/g, '/')
      .replace(/%([0-9a-fA-F]{2})/g, (match, hex) =>
        String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\/g, '/');
    const queryAt = specifier.indexOf('?');
    if (queryAt !== -1) specifier = specifier.slice(0, queryAt);
    const hashAt = specifier.indexOf('#', 1);
    if (hashAt !== -1) specifier = specifier.slice(0, hashAt);
    if (!specifier) return { kind: 'leaf' };
    if (specifier.startsWith('#')) {
      return resolveHashImport(specifier, fromFile);
    }
    if (specifier.startsWith('/') || /^[A-Za-z]:\//.test(specifier)) {
      return { kind: 'unresolved',
        reason: 'absolute specifier not resolved' };
    }
    const aliasShaped = specifier.startsWith('@/') ||
      specifier.startsWith('~/');
    if (ASSET_EXT.test(specifier) &&
        (specifier.startsWith('./') || specifier.startsWith('../'))) {
      // Asset leaves are boundary edges too: importing
      // ../infrastructure/config.json or a native .node addon
      // crosses the same declared boundary as importing code.
      // Relative assets resolve here; alias/bare assets fall
      // through to alias resolution below, package assets
      // (pkg/style.css) end as external leaves.
      const target = path.posix.normalize(
        path.posix.join(path.posix.dirname(fromFile), specifier));
      if (target.startsWith('../') || target === '..') {
        return { kind: 'unresolved',
          reason: 'asset resolves outside the repository root' };
      }
      if (!existsOnDisk(target)) {
        return { kind: 'unresolved', reason: 'asset file not found' };
      }
      return { kind: 'asset', target };
    }
    if (specifier.startsWith('./') || specifier.startsWith('../') ||
        specifier === '.' || specifier === '..') {
      return probe(path.posix.join(path.posix.dirname(fromFile), specifier));
    }
    if (tsConfig) {
      let best = null;
      for (const [pattern, targets] of Object.entries(tsConfig.paths)) {
        const star = pattern.indexOf('*');
        let captured = null;
        if (star === -1) {
          if (pattern === specifier) captured = '';
        } else if (specifier.startsWith(pattern.slice(0, star)) &&
            specifier.endsWith(pattern.slice(star + 1))) {
          captured = specifier.slice(star,
            specifier.length - (pattern.length - star - 1));
        }
        if (captured !== null &&
            (!best || pattern.length > best.pattern.length)) {
          best = { pattern, targets, captured };
        }
      }
      if (best) {
        for (const target of best.targets) {
          const substituted = target.replace('*', best.captured);
          const base = tsConfig.baseUrl && tsConfig.baseUrl !== '.'
            ? path.posix.join(tsConfig.baseUrl, substituted)
            : substituted;
          if (ASSET_EXT.test(base)) {
            const normalized = path.posix.normalize(base);
            if (!normalized.startsWith('../') &&
                existsOnDisk(normalized)) {
              return { kind: 'asset', target: normalized };
            }
            continue;
          }
          const resolved = probe(base);
          if (resolved.kind !== 'unresolved') return resolved;
        }
        return { kind: 'unresolved', reason: 'tsconfig paths target not found' };
      }
      if (tsConfig.baseUrl) {
        const resolved = probe(path.posix.join(tsConfig.baseUrl, specifier));
        if (resolved.kind !== 'unresolved') return resolved;
      }
    }
    // Bare/alias specifiers that name a repo directory
    // resolve or gap, never read as external packages:
    // @infra/db.js, ~infra/db.js, $lib/infra/db.js,
    // src/infra/db.js and infra/db.js all name the infra
    // tree when it exists in the repo. A scoped package
    // (@scope/pkg) with no matching repo directory stays
    // external, as does a bare package (lodash/fp).
    const aliasProbe = (bases) => {
      for (const base of bases) {
        const normalized = path.posix.normalize(base)
          .replace(/\/+$/, '');
        if (normalized.startsWith('../') || normalized === '..') {
          continue;
        }
        if (ASSET_EXT.test(normalized)) {
          if (existsOnDisk(normalized)) {
            return { kind: 'asset', target: normalized };
          }
          continue;
        }
        const resolved = probe(normalized);
        if (resolved.kind !== 'unresolved') return resolved;
      }
      return null;
    };
    const segments = specifier.split('/').filter(Boolean);
    const first = segments[0] || '';
    let aliasBases = null;
    let aliasGap = false;
    if (/^~[^/]+\//.test(specifier)) {
      const rest = specifier.slice(1);
      aliasBases = [rest, 'src/' + rest];
      aliasGap = true;
    } else if (/^\$[^/]+\//.test(specifier)) {
      const word = first.slice(1);
      const rest = segments.slice(1).join('/');
      aliasBases = ['src/' + word + '/' + rest,
        word + '/' + rest, 'src/' + rest, rest];
      aliasGap = true;
    } else if (/^@[^/]+\//.test(specifier) &&
        !specifier.startsWith('@/')) {
      const word = first.slice(1);
      const rest = segments.slice(1).join('/');
      aliasBases = [word + '/' + rest, 'src/' + word + '/' + rest];
      aliasGap = dirPrefixes.has(word) ||
        dirPrefixes.has('src/' + word);
    } else if (segments.length >= 1 &&
        (dirPrefixes.has(first) ||
         dirPrefixes.has('src/' + first))) {
      aliasBases = [specifier, 'src/' + specifier];
      aliasGap = true;
    }
    if (aliasBases) {
      const resolved = aliasProbe(aliasBases);
      if (resolved) return resolved;
      if (aliasGap) {
        return { kind: 'unresolved',
          reason: 'alias specifier names a repository ' +
            'directory but no matching file was found' };
      }
    }
    // @/... and ~/... are bundler aliases, not packages:
    // unresolved by tsconfig/jsconfig paths they are gaps,
    // never external leaves that hide a crossing. Scoped
    // packages (@scope/pkg) stay external.
    if (aliasShaped) {
      return { kind: 'unresolved',
        reason: 'alias specifier not resolved by ' +
          'tsconfig/jsconfig paths' };
    }
    if (ASSET_EXT.test(specifier)) return { kind: 'leaf' };
    const name = specifier.startsWith('@')
      ? specifier.split('/').slice(0, 2).join('/')
      : specifier.split('/')[0];
    return { kind: 'external', name };
  };
}

// --- Graph ---

// Iterative Tarjan SCC (recursion would cap graph size by stack).
function stronglyConnectedComponents(nodes, adjacency) {
  const index = new Map();
  const lowlink = new Map();
  const onStack = new Set();
  const stack = [];
  const components = [];
  let counter = 0;
  for (const start of nodes) {
    if (index.has(start)) continue;
    const work = [[start, 0]];
    while (work.length) {
      const frame = work[work.length - 1];
      const [node, childAt] = frame;
      if (childAt === 0) {
        index.set(node, counter);
        lowlink.set(node, counter);
        counter += 1;
        stack.push(node);
        onStack.add(node);
      }
      const neighbours = adjacency.get(node) || [];
      if (childAt < neighbours.length) {
        frame[1] += 1;
        const next = neighbours[childAt];
        if (!index.has(next)) work.push([next, 0]);
        else if (onStack.has(next)) {
          lowlink.set(node, Math.min(lowlink.get(node), index.get(next)));
        }
      } else {
        work.pop();
        if (work.length) {
          const parent = work[work.length - 1][0];
          lowlink.set(parent, Math.min(lowlink.get(parent), lowlink.get(node)));
        }
        if (lowlink.get(node) === index.get(node)) {
          const component = [];
          let member;
          do {
            member = stack.pop();
            onStack.delete(member);
            component.push(member);
          } while (member !== node);
          components.push(component.sort());
        }
      }
    }
  }
  return components;
}

// One concrete cycle path inside an SCC, for evidence.
function cyclePath(members, adjacency) {
  const memberSet = new Set(members);
  const start = members[0];
  const visited = new Set([start]);
  const pathSoFar = [start];
  const dfs = (node) => {
    for (const next of adjacency.get(node) || []) {
      if (!memberSet.has(next)) continue;
      if (next === start) return [...pathSoFar, start];
      if (!visited.has(next)) {
        visited.add(next);
        pathSoFar.push(next);
        const found = dfs(next);
        if (found) return found;
        pathSoFar.pop();
      }
    }
    return null;
  };
  return dfs(start) || members;
}

function moduleOf(file, config) {
  if (config && Array.isArray(config.modules)) {
    for (const mod of config.modules) {
      if (matchPattern(mod.pattern, file)) return mod.name;
    }
  }
  const parts = file.split('/');
  if (parts.length === 1) return '(root)';
  if (parts[0] === 'src' && parts.length > 2) return 'src/' + parts[1];
  return parts[0];
}

function designFinding(fields) {
  return {
    kind: 'design',
    axis: 'boundaries-ownership',
    confidence: 'CONFIRMED',
    evidenceKind: { state: 'implemented', source: 'code', strength: 'observed' },
    flow: 'module dependencies',
    reversibility: 'reversible',
    blastRadius: 'component',
    status: 'open',
    verdict: 'confirmed',
    ...fields,
  };
}

// --- Main check ---

function checkBoundaries(root, options = {}) {
  const now = options.now || new Date();
  const gaps = [];
  let config = options.config || null;
  let configPath = options.configPath || null;
  if (!config && !options.config) {
    const loaded = loadConfigFile(root,
      options.configFile || '.loupe/boundaries.json',
      Boolean(options.configFile));
    config = loaded.config;
    configPath = loaded.configPath;
  }
  if (config) {
    const errors = validateConfig(config, { now });
    if (errors.length) throw new Error('boundaries config: ' + errors.join('; '));
  }
  const rules = (config && config.rules) || [];
  const allowlist = ((config && config.allowlist) || []).map((entry) => ({
    ...entry,
    rule: entry.rule || '*',
    expired: Date.parse(entry.expires.length === 10
      ? entry.expires + 'T23:59:59.999Z' : entry.expires) <= now.getTime(),
    matched: false,
  }));
  const cyclesEnabled = !config || config.cycles === undefined ||
    config.cycles === true ||
    (isPlainObject(config.cycles) && config.cycles.enabled !== false);
  const cycleSeverity = config && isPlainObject(config.cycles) &&
    config.cycles.severity ? config.cycles.severity : 'major';
  // A config FILE omitting rules declares a policy that
  // checks nothing (incomplete, like rules: []); a
  // programmatic cycles-only config is explicit in code.
  if (config && ((config.rules === undefined && configPath) ||
      (Array.isArray(config.rules) && config.rules.length === 0))) {
    gaps.push({ scope: configPath || '.loupe/boundaries.json',
      reason: config.rules === undefined
        ? 'boundaries config omits rules; no declared ' +
          'boundary was checked, so the run is incomplete, ' +
          'not clean (like an empty rules list)'
        : 'boundaries config declares an empty rules ' +
          'list (rules: []); no declared boundary was checked, ' +
          'so the run is incomplete, not clean' });
  }
  if (config && !cyclesEnabled) {
    gaps.push({ scope: configPath || '.loupe/boundaries.json',
      reason: 'cycle detection is disabled in config (cycles: false); ' +
        'import cycles are not checked' });
  }
  // Broad allowlist entries are gaps, never clean: an entry that
  // matches everything on either side (**, ?*), covers a whole
  // source tree on EITHER side (src/** -> src/infra/**,
  // src/domain/** -> src/**, web/** -> server/**, brace/wild
  // spellings {src,lib}/**, sr?/**, s*/** — shared TREE_NAMES in
  // lib), or covers a whole declared rule on EITHER side
  // (src/domain/** -> src/infra/db.js and src/domain/a.js ->
  // src/infra/** are gaps exactly like the both-sides entry:
  // one whole rule side suppresses crossings wholesale, the
  // narrow other side does not save it) disables the rule it
  // names instead of excepting one crossing. Covering any one
  // declared brace alternative wholesale is covering the rule
  // (rule {src/domain,src/app}/**, entry src/domain/** ->
  // src/infra/db.js is a gap). Slash-free patterns match that
  // segment anywhere (domain -> infra, *.js -> db.js, a.js ->
  // infra all cover a rule side); a *-segment with a literal
  // part covers only its subset, not a rule ** (**/a.* ->
  // **/db.js, src/domain/a.* -> src/infra/db.js, a*.js ->
  // db.js stay narrow, like **/a.js); a specific file on both
  // sides (src/domain/a.js -> src/infra/db.js, **/a.js ->
  // **/db.js) stays clean.
  const files = collectFiles(root, config, gaps);
  const patternCovers = (entryPattern, rulePattern) => {
    const coversSegments = (entrySegs, ruleSegs) => {
      if (!entrySegs.length) return true; // prefix covers under it
      if (!ruleSegs.length) {
        return entrySegs.every((seg) =>
          seg === '**' || isWildSegment(seg));
      }
      const [head, ...rest] = entrySegs;
      if (head === '**') {
        // ** consumes zero or more rule segments, then the rest
        // must still cover what remains: **/a.js does not cover
        // src/domain/** just because it starts with **.
        if (!rest.length) return true;
        for (let skip = 0; skip <= ruleSegs.length; skip += 1) {
          if (coversSegments(rest, ruleSegs.slice(skip))) return true;
        }
        return false;
      }
      if (ruleSegs[0] === '**') {
        // Only a wild entry segment covers a rule ** (the
        // crossing files under it: *, ?*, *.js, *.*); a
        // specific name (a.js, db.js) or a *-segment with a
        // literal part (a.*, a*.js) covers a subset, not the
        // subtree.
        if ((isWildSegment(head) ||
            /^[?*]*\*(\.([A-Za-z0-9]+|\*))?$/.test(head)) &&
          coversSegments(rest, ruleSegs.slice(1))) return true;
        // A literal head eaten by the rule ** (entry
        // src/domain/** against rule **/domain/**) covers when
        // the remaining entry still covers the whole rule; a
        // specific file (src/a.js) does not.
        return rest.some((seg) => seg === '**' ||
            isWildSegment(seg)) &&
          coversSegments(rest, ruleSegs);
      }
      if (isWildSegment(head)) {
        return coversSegments(rest, ruleSegs.slice(1));
      }
      // A literal entry segment covers one alternative of a
      // rule wildcard segment (entry src/domain/** against
      // rule src/*/** suppresses the domain branch wholesale,
      // like one brace alternative) when the rest covers the
      // rest; a specific file under it does not.
      if (isWildSegment(ruleSegs[0])) {
        // Wholesale rest only: src/domain/a.js under a
        // src/*/a.js rule is a specific file, not a branch.
        return rest.some((seg) => seg === '**' ||
            isWildSegment(seg)) &&
          coversSegments(rest, ruleSegs.slice(1));
      }
      return segmentMatchesName(head, ruleSegs[0]) &&
        coversSegments(rest, ruleSegs.slice(1));
    };
    const segmentsOf = (pattern) => String(pattern)
      .replace(/^\.\//, '').split('/').filter((part) => part !== '');
    // Slash-free entry patterns match that segment anywhere in
    // the path (matchPattern semantics): model them with a
    // leading ** so domain aligns with src/domain/** and *.js
    // with the files under it, while a.js aligns with nothing
    // whole. Brace expansions that are slash-free get the same
    // treatment (*.{js,ts}).
    // A specific-file entry (src/domain/a.js, brace spellings
    // included) excepts exactly that crossing, even when the
    // rule names the same file; it never covers wholesale.
    const isSpecificFile = (segs) => segs.length &&
      segs.every((seg) => !/[*?{}]/.test(seg)) &&
      /\.[A-Za-z0-9]+$/.test(segs[segs.length - 1]);
    if (expandBraces(entryPattern) === null ||
        expandBraces(rulePattern) === null) return true;
    const ruleLastSegs = expandBraces(rulePattern)
      .map((expanded) => segmentsOf(expanded).at(-1));
    const entrySegsList = expandBraces(entryPattern)
      .map((expanded) => segmentsOf(expanded));
    // A dotted entry with real files under it is a directory
    // branch (src/domain.js/a.js), whatever the rule shape.
    const hasFilesUnder = files.some((file) => {
      const fsegs = segmentsOf(file);
      for (let k = 1; k < fsegs.length; k += 1) {
        if (matchPattern(entryPattern, fsegs.slice(0, k)
            .join('/'))) return true;
      }
      return false;
    });
    if (!hasFilesUnder && entrySegsList.every((segs) =>
        isSpecificFile(segs) &&
        ruleLastSegs.includes(segs[segs.length - 1]))) {
      return false;
    }
    const entryExpansions = expandBraces(entryPattern)
      .map((expanded) => {
        const segs = segmentsOf(expanded);
        const base = expanded.includes('/') ? segs : ['**', ...segs];
        // matchPattern also matches everything under a prefix
        // pattern: src/domain, domain, src/dom* suppress the
        // whole branch, so model the appended /**.
        const last = segs[segs.length - 1];
        // Dotted directories (src/domain.v2, src/domain.js as a
        // directory) still match under themselves; only a
        // file-like last segment that the rule also names, a
        // **-prefixed file glob, or a slash-free file stays
        // un-appended.
        const knownExt = /\.(js|ts|mjs|cjs|mts|cts|jsx|tsx|json|md)$/
          .test(last || '');
        const fileLike = !hasFilesUnder &&
          (knownExt || /\.\*$/.test(last || '')) &&
          (ruleLastSegs.includes(last) ||
           ruleLastSegs.includes('**') || segs.includes('**') ||
           !expanded.includes('/'));
        return last && last !== '**' && !fileLike
          ? [...base, '**'] : base;
      });
    // Covering any one declared brace alternative wholesale
    // suppresses that branch of the rule: some, not every.
    return expandBraces(rulePattern).some((ruleExpanded) =>
      entryExpansions.some((entrySegs) =>
        coversSegments(entrySegs, segmentsOf(ruleExpanded))));
  };
  for (const entry of allowlist) {
    if (entry.expired) continue;
    const coversRuleSide = rules.some((rule) =>
      (entry.rule === '*' || entry.rule === rule.id) &&
      (patternCovers(entry.from, rule.from) ||
        patternCovers(entry.to, rule.to)));
    if (isMatchAllPattern(entry.from) ||
        isMatchAllPattern(entry.to) ||
        isWholeTreePattern(entry.from) ||
        isWholeTreePattern(entry.to) || coversRuleSide) {
      gaps.push({ scope: configPath || '.loupe/boundaries.json',
        reason: 'broad allowlist entry (rule "' + entry.rule + '", from "' +
          entry.from + '", to "' + entry.to + '") suppresses crossings ' +
          'wholesale (a whole rule side or tree on either side) until ' +
          entry.expires + '; narrow it to the specific crossing it means' });
    }
  }

  const fileSet = new Set(files);
  const tsConfig = loadTsConfig(root, gaps);
  const resolve = makeResolver(root, fileSet, tsConfig);

  const edges = [];
  const external = new Set();
  let filesInspected = 0;
  let totalBytes = 0;
  let excludedEdges = 0;
  let leafEdges = 0;
  for (const file of files) {
    if (filesInspected >= MAX_FILES || totalBytes >= MAX_TOTAL_BYTES ||
        edges.length >= MAX_EDGES) {
      gaps.push({ scope: file, reason: 'scan cap reached; remaining files not inspected' });
      break;
    }
    let text;
    try {
      const stat = fs.lstatSync(path.join(root, file));
      if (!stat.isFile()) continue;
      if (stat.size > MAX_FILE_BYTES) {
        gaps.push({ scope: file, reason: 'file exceeds ' + MAX_FILE_BYTES + ' bytes; not inspected' });
        continue;
      }
      text = fs.readFileSync(path.join(root, file), 'utf8');
      totalBytes += stat.size;
    } catch (error) {
      gaps.push({ scope: file, reason: 'unreadable: ' + error.message });
      continue;
    }
    // Markdown is scanned for import edges but does not
    // count as inspected source: a README-only tree is
    // zero inspected, incomplete, never clean.
    if (!/\.md$/i.test(file)) filesInspected += 1;
    // Literate CoffeeScript (.coffee.md) is collected as
    // Markdown, but its indented code is CoffeeScript:
    // a require/import in it is a named gap like .coffee.
    if (/\.coffee\.md$/i.test(file) &&
        /\brequire\s*\(?\s*['"]|\bimport\b[^\n]*\bfrom\s*['"]/
          .test(text)) {
      gaps.push({ scope: file,
        reason: 'CoffeeScript require/import not inspected; ' +
          'its dependencies are not checked against ' +
          'boundaries — trace them manually' });
    }
    const { specifiers, dynamic } = parseSpecifiers(text, file);
    for (const entry of dynamic) {
      gaps.push({
        scope: cleanText(file) + ':' + entry.line,
        reason: ['eval', 'function-constructor', 'vm-code']
          .includes(entry.kind)
          ? 'dynamic code (' + entry.kind + '); code it runs ' +
            'is not checked against boundaries'
          : 'non-literal ' + entry.kind + ' specifier; target not ' +
            'resolved, so this edge is not checked',
      });
    }
    for (const spec of specifiers) {
      if (edges.length >= MAX_EDGES) {
        gaps.push({ scope: cleanText(file), reason: 'edge cap reached; remaining specifiers not checked' });
        break;
      }
      const resolved = resolve(spec.specifier, file);
      if (resolved.kind === 'internal' || resolved.kind === 'asset') {
        edges.push({
          from: file, to: resolved.target, specifier: spec.specifier,
          kind: spec.kind, line: spec.line, typeOnly: spec.typeOnly,
          // A collected target (css/md) is a graph node, not
          // a leaf: css @import cycles are real cycles.
          asset: resolved.kind === 'asset' &&
            !fileSet.has(resolved.target),
        });
        if (resolved.kind === 'asset' &&
            !fileSet.has(resolved.target)) leafEdges += 1;
      } else if (resolved.kind === 'external') {
        external.add(resolved.name);
      } else if (resolved.kind === 'excluded' &&
          ['markdown-link', 'markdown-reference', 'html-link']
            .includes(spec.kind) &&
          !SOURCE_EXT.test(resolved.target) &&
          !ASSET_EXT.test(resolved.target)) {
        leafEdges += 1; // doc link to LICENSE/NOTICE and kin
      } else if (resolved.kind === 'excluded') {
        excludedEdges += 1;
        // The target exists but was not inspected (skip directory,
        // include/exclude narrowing, secret/decl name): the edge
        // is unchecked, which is a named gap — never a silent
        // drop that leaves the run clean.
        gaps.push({
          scope: cleanText(file) + ':' + spec.line,
          reason: 'edge to existing but uninspected target "' +
            cleanText(resolved.target).slice(0, 200) +
            '" (excluded from inspection); this crossing is ' +
            'not checked',
        });
      } else if (resolved.kind === 'leaf') {
        leafEdges += 1;
      } else {
        gaps.push({
          scope: cleanText(file) + ':' + spec.line,
          reason: 'unresolved specifier "' +
            cleanText(spec.specifier).slice(0, 200) + '" (' +
            resolved.reason + '); edge not checked',
        });
      }
    }
  }
  // Candidate files (.coffee/.py/.json): shape-checked, never
  // silently unchecked beside clean JS. CoffeeScript require
  // and Python imports are named gaps (this checker parses
  // JS/TS modules); a JSON $ref to another file is an edge.
  {
    let candidateBytes = 0;
    for (const file of files.candidates || []) {
      let text;
      try {
        const stat = fs.lstatSync(path.join(root, file));
        if (!stat.isFile()) continue;
        if (stat.size > MAX_FILE_BYTES ||
            candidateBytes + stat.size > MAX_TOTAL_BYTES) {
          gaps.push({ scope: file,
            reason: 'candidate file exceeds scan cap; its ' +
              'imports/$refs are not checked' });
          continue;
        }
        text = fs.readFileSync(path.join(root, file), 'utf8');
        candidateBytes += stat.size;
      } catch (error) {
        gaps.push({ scope: file,
          reason: 'unreadable: ' + error.message });
        continue;
      }
      if (/\.(coffee|litcoffee)$/i.test(file)) {
        if (/\brequire\s*\(?\s*['"]|\bimport\b[^\n]*\bfrom\s*['"]/
            .test(text)) {
          gaps.push({ scope: file,
            reason: 'CoffeeScript require/import not inspected; ' +
              'its dependencies are not checked against ' +
              'boundaries — trace them manually' });
        }
      } else if (/\.pyi?$/i.test(file)) {
        if (/^\s*(?:from\s+[\w.]+\s+import\b|import\s+[\w.]+)/m
            .test(text)) {
          gaps.push({ scope: file,
            reason: 'Python import/from-import not inspected; ' +
              'its dependencies are not checked against ' +
              'boundaries — trace them manually' });
        }
      } else if (/\.(json|ya?ml)$/i.test(file)) {
        // JSON Schema $ref/$dynamicRef/$recursiveRef and
        // YAML $ref: (quoted or bare) name another file
        // the same way; internal anchors and remote
        // schemas are leaves.
        const isYaml = /\.ya?ml$/i.test(file);
        const refPattern = isYaml
          ? /["']?\$(?:ref|dynamicRef|recursiveRef)["']?\s*:\s*(?:["']([^"']+)["']|([^\s#]+))/g
          : /"\$(?:ref|dynamicRef|recursiveRef)"\s*:\s*"([^"]+)"/g;
        let refMatch;
        while ((refMatch = refPattern.exec(text)) !== null) {
          const value = (refMatch[1] || refMatch[2] || '')
            .replace(/[,}\]]+$/, '');
          if (!value || value.startsWith('#') ||
              /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(value)) {
            continue; // internal anchor / remote schema: leaf
          }
          const line = text.slice(0, refMatch.index)
            .split('\n').length;
          const resolved = resolve(value, file);
          if (resolved.kind === 'internal' ||
              resolved.kind === 'asset') {
            edges.push({ from: file, to: resolved.target,
              specifier: value,
              kind: isYaml ? 'yaml-ref' : 'json-ref', line,
              typeOnly: true,
              asset: resolved.kind === 'asset' &&
                !fileSet.has(resolved.target) });
          } else if (resolved.kind === 'external') {
            external.add(resolved.name);
          } else if (resolved.kind === 'leaf') {
            leafEdges += 1;
          } else {
            gaps.push({ scope: cleanText(file) + ':' + line,
              reason: 'unresolved $ref "' +
                cleanText(value).slice(0, 200) + '" (' +
                (resolved.reason || resolved.kind) +
                '); edge not checked' });
          }
        }
      }
    }
  }
  // One edge per (from, to, typeOnly): importing the same forbidden
  // module twice is one crossing, not two findings with one identity.
  const dedupedEdges = [];
  const edgeKeys = new Set();
  for (const edge of edges) {
    const key = [edge.from, edge.to, edge.typeOnly, edge.asset].join('\n');
    if (edgeKeys.has(key)) continue;
    edgeKeys.add(key);
    dedupedEdges.push(edge);
  }
  edges.length = 0;
  edges.push(...dedupedEdges);
  if (filesInspected === 0) {
    gaps.push({ scope: '.', reason: 'zero source files inspected; boundary check is incomplete, not clean' });
  }

  // Allowlist application. Expired entries match for reporting but
  // suppress nothing.
  const allowed = [];
  const applyAllowlist = (ruleId, from, to, describe) => {
    for (const entry of allowlist) {
      if ((entry.rule === '*' || entry.rule === ruleId) &&
          matchPattern(entry.from, from) && matchPattern(entry.to, to)) {
        entry.matched = true;
        if (!entry.expired) {
          allowed.push({
            rule: ruleId, from, to, reason: entry.reason,
            expires: entry.expires, ...(describe ? { detail: describe } : {}),
          });
          return true;
        }
      }
    }
    return false;
  };

  const findings = [];
  // Boundary rules, with a work budget so a hostile config/graph
  // cannot make the checker quadratic without bound.
  let ruleChecks = 0;
  let ruleBudgetHit = false;
  for (const edge of edges) {
    for (const rule of rules) {
      ruleChecks += 1;
      if (ruleChecks > 5000000) { ruleBudgetHit = true; break; }
      const fromCaptures = matchPattern(rule.from, edge.from);
      if (!fromCaptures) continue;
      const toCaptures = matchPattern(rule.to, edge.to);
      if (!toCaptures) continue;
      if (rule.peer && fromCaptures[0] === toCaptures[0]) continue;
      if (applyAllowlist(rule.id, edge.from, edge.to)) continue;
      findings.push(designFinding({
        id: 'pending',
        ruleId: 'boundary-' + rule.id,
        severity: rule.severity || 'major',
        title: 'Boundary crossing: ' + cleanText(edge.from) + ' imports ' +
          cleanText(edge.to) + ' (rule ' + rule.id + ')',
        component: cleanText(edge.from),
        invariant: cleanText(edge.from) + ' must not depend on ' +
          cleanText(edge.to) +
          ' (' + rule.from + ' must not depend on ' + rule.to +
          (rule.peer ? ', peer isolation' : '') + '; rule ' + rule.id + ')',
        consequence: rule.message ||
          'The declared boundary is crossed, so the two sides can no ' +
          'longer change independently; every later crossing gets cheaper.',
        smallestFix: 'Remove the import, move the shared piece to a ' +
          'module both sides may depend on, or record a reasoned, ' +
          'expiring allowlist exception in .loupe/boundaries.json.',
        ...(locationOf(edge.from, edge.line)
          ? { location: locationOf(edge.from, edge.line) } : {}),
      }));
    }
    if (ruleBudgetHit) break;
  }
  if (ruleBudgetHit) {
    gaps.push({ scope: '.', reason: 'rule-check budget reached; remaining boundary rules not checked' });
  }

  // Cycles over runtime edges (type-only edges are erased;
  // asset edges are leaves). A cycle allowlist entry excepts
  // the specific edge(s) it names: those edges are removed and
  // cycles are recomputed on what remains, so one narrow entry
  // cannot suppress a whole SCC that contains a second cycle.
  const adjacency = new Map(files.map((file) => [file, []]));
  const edgeByPair = new Map();
  for (const edge of edges) {
    if (edge.typeOnly || edge.asset) continue;
    if (cyclesEnabled && applyAllowlist('cycle', edge.from, edge.to,
        'cycle edge ' + cleanText(edge.from) + ' -> ' +
        cleanText(edge.to))) {
      continue;
    }
    if (!adjacency.has(edge.from)) adjacency.set(edge.from, []);
    adjacency.get(edge.from).push(edge.to);
    const key = edge.from + '\n' + edge.to;
    if (!edgeByPair.has(key)) edgeByPair.set(key, edge);
  }
  for (const neighbours of adjacency.values()) {
    neighbours.sort();
    for (let i = neighbours.length - 1; i > 0; i -= 1) {
      if (neighbours[i] === neighbours[i - 1]) neighbours.splice(i, 1);
    }
  }
  const cycles = [];
  if (cyclesEnabled && files.length > 0) {
    for (const component of stronglyConnectedComponents(files, adjacency)) {
      const selfLoop = component.length === 1 &&
        (adjacency.get(component[0]) || []).includes(component[0]);
      if (component.length < 2 && !selfLoop) continue;
      const cycle = cyclePath(component, adjacency);
      cycles.push(component);
      const firstEdge = edgeByPair.get(cycle[0] + '\n' + cycle[1]);
      const cycleDisplay = cycle.length > 21
        ? cycle.slice(0, 20).map(cleanText).join(' -> ') +
          ' -> ... (' + (cycle.length - 20) + ' more) -> ' +
          cleanText(cycle[0])
        : cycle.map(cleanText).join(' -> ');
      findings.push(designFinding({
        id: 'pending',
        ruleId: 'import-cycle',
        severity: cycleSeverity,
        title: 'Import cycle: ' + cycleDisplay,
        component: cleanText(component[0]),
        invariant: 'no import cycles; cycle ' + cycleDisplay,
        consequence: 'Cyclic modules cannot be understood, tested, or ' +
          'extracted independently, and load order becomes implicit ' +
          'shared state.',
        smallestFix: 'Break the cycle at its weakest edge: extract the ' +
          'shared piece, invert one dependency, or merge modules that ' +
          'are really one.',
        ...(firstEdge && locationOf(firstEdge.from, firstEdge.line)
          ? { location: locationOf(firstEdge.from, firstEdge.line) }
          : {}),
      }));
    }
  }

  // Coupling metrics per top-level module (trend-ready). Ca = modules
  // that depend on this one, Ce = modules this one depends on,
  // Instability = Ce / (Ca + Ce). No Abstractness/Distance (see header).
  const moduleFiles = new Map();
  for (const file of files) {
    const mod = moduleOf(file, config);
    if (!moduleFiles.has(mod)) moduleFiles.set(mod, []);
    moduleFiles.get(mod).push(file);
  }
  const caSets = new Map([...moduleFiles.keys()].map((mod) => [mod, new Set()]));
  const ceSets = new Map([...moduleFiles.keys()].map((mod) => [mod, new Set()]));
  const moduleCache = new Map();
  const cachedModuleOf = (file) => {
    if (!moduleCache.has(file)) moduleCache.set(file, moduleOf(file, config));
    return moduleCache.get(file);
  };
  for (const edge of edges) {
    if (edge.asset) continue;
    const fromModule = cachedModuleOf(edge.from);
    const toModule = cachedModuleOf(edge.to);
    if (fromModule === toModule) continue;
    ceSets.get(fromModule).add(toModule);
    caSets.get(toModule).add(fromModule);
  }
  const zoneConfig = (config && config.metrics && config.metrics.zoneOfPain) || {};
  const minCa = zoneConfig.minCa || 3;
  const maxInstability = zoneConfig.maxInstability === undefined
    ? 0.2 : zoneConfig.maxInstability;
  const modules = [...moduleFiles.keys()].sort().map((mod) => {
    const ca = caSets.get(mod).size;
    const ce = ceSets.get(mod).size;
    const instability = ca + ce === 0 ? 0
      : Math.round((ce / (ca + ce)) * 10000) / 10000;
    return {
      module: mod,
      files: moduleFiles.get(mod).length,
      ca, ce, instability,
      dependsOn: [...ceSets.get(mod)].sort(),
      dependedOnBy: [...caSets.get(mod)].sort(),
      zoneOfPain: ca >= minCa && instability <= maxInstability,
    };
  });
  // Zone of pain is guidance for a human, never a gate: minor,
  // needs-evidence, excluded from the exit code and from SARIF.
  for (const mod of modules) {
    if (!mod.zoneOfPain) continue;
    findings.push(designFinding({
      id: 'pending',
      ruleId: 'coupling-zone-of-pain',
      severity: 'minor',
      confidence: 'POSSIBLE',
      verdict: 'needs-evidence',
      status: 'needs-evidence',
      title: 'Zone-of-pain candidate: ' + mod.module + ' (Ca=' + mod.ca +
        ', Ce=' + mod.ce + ', instability=' + mod.instability + ')',
      component: mod.module,
      invariant: 'stable modules with many dependents stay easy to ' +
        'change or are deliberately frozen; ' + mod.module +
        ' has Ca=' + mod.ca + ' and instability=' + mod.instability,
      consequence: 'If this module is concrete and still changing, ' +
        'every change ripples to its dependents. If it is a stable ' +
        'abstraction or frozen, this is fine — the metric cannot tell.',
      smallestFix: 'Judge it: extract an interface dependents can ' +
        'rely on, split the changing parts out, or record it as a ' +
        'deliberately stable module. Guidance only; never blocking.',
    }));
  }

  findings.sort((a, b) =>
    a.ruleId.localeCompare(b.ruleId) ||
    a.component.localeCompare(b.component) ||
    a.invariant.localeCompare(b.invariant));
  if (findings.length > 10000) {
    gaps.push({ scope: '.', reason: 'findings capped at 10000 of ' +
      findings.length + '; fix the first crossings and re-run' });
    findings.length = 10000;
  }
  findings.forEach((finding, index) => {
    finding.id = 'BND-' + String(index + 1).padStart(3, '0');
  });
  allowed.sort((a, b) => a.rule.localeCompare(b.rule) ||
    a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
  gaps.sort((a, b) => a.scope.localeCompare(b.scope) ||
    a.reason.localeCompare(b.reason));
  if (gaps.length > 1000) {
    const total = gaps.length;
    gaps.length = 999;
    gaps.push({ scope: '.', reason: 'gaps capped at 1000 of ' + total +
      '; the run is partial regardless' });
  }
  if (allowed.length > 10000) allowed.length = 10000;

  const confirmed = findings.filter((finding) =>
    finding.verdict === 'confirmed');
  const exitCode = confirmed.length ? 1 : gaps.length ? 10 : 0;
  const report = {
    version: 1,
    kind: 'boundary-report',
    generatedAt: now.toISOString(),
    config: configPath,
    configured: Boolean(config),
    ...(config ? {
      configHash: crypto.createHash('sha256')
        .update(JSON.stringify(config)).digest('hex').slice(0, 16),
    } : {}),
    limits: [
      'Specifier scanner, not a compiler: re-export barrels contribute ' +
        'only the edges they declare; bundler aliases beyond ' +
        'tsconfig/jsconfig paths + baseUrl and package.json "imports" ' +
        '(#subpath) maps, and package "exports" maps, are not resolved ' +
        '(monorepo aliases may read as external; a # specifier with no ' +
        'matching imports entry is an unresolved gap, never external).',
      'Loader specifiers are edges through bind/container/alias forms (require.bind(null, spec)(), [require][0](spec), const o = { r: require }; o.r(spec), createRequire results, jiti/importx/tsImport .bind forms); a non-literal specifier through a require alias or call/apply/Reflect.apply form is a named gap naming that loader. Non-literal dynamic specifiers and unresolved specifiers are ' +
        'named gaps; their edges are not checked. Unresolved ' +
        '@/ and ~/ alias specifiers are gaps, never external ' +
        '(tsconfig/jsconfig paths resolution still applies; ' +
        'scoped packages stay external). eval/Function are ' +
        'dynamic-code gaps; literal process.dlopen, ' +
        'serviceWorker.register and import.meta.resolve ' +
        'targets are edges, non-literal ones gaps. ' +
        'Triple-slash reference path/types (and path-shaped ' +
        'lib=) and JSDoc {import(...)} are type edges. CSS ' +
        '@import/@use/@forward and url(...) (in .css/.scss ' +
        'files and <style> blocks), .md ESM imports, ' +
        'Markdown link/image/reference targets and inline ' +
        'HTML <a href>, HTML <link href>, <img src/srcset>, ' +
        '<iframe src>, <form action>, <a href>, <object ' +
        'data> and SVG <use href>, child_process.fork, ' +
        'spawn/execFile node targets, exec/spawn shell-string ' +
        'node targets (non-literal shell strings are gaps) ' +
        'and fs.readFileSync targets are edges; ' +
        'vm.runInNewContext is a dynamic-code gap. Bare/alias ' +
        'specifiers naming a repo directory (@infra/, ' +
        '~infra/, $lib/, src/infra/, infra/) resolve or gap; ' +
        'scoped packages (@scope/pkg) stay external. ' +
        'Backslash and percent-encoded specifiers decode ' +
        'before resolution. CoffeeScript (incl. .litcoffee/' +
        '.coffee.md) require and Python (incl. .pyi) ' +
        'from-imports are named gaps, JSON ' +
        '$ref/$dynamicRef/$recursiveRef and YAML $ref ' +
        'targets are edges, secret ' +
        'paths are not read and are named gaps, and a config ' +
        'omitting rules is incomplete like rules: [].',
      'Type-only imports (including typeof import(...)) count as ' +
        'boundary edges but are excluded from cycle detection ' +
        '(erased at runtime).',
      'Edges to existing but uninspected targets (skip ' +
        'directories, include/exclude narrowing) are named gaps; ' +
        'concatenated specifiers are non-literal gaps. ' +
        'Include/exclude narrowing that removes source files is ' +
        'itself a gap: cycles in removed files are not checked.',
      'Vue/Svelte SFC <script> blocks (including <script src>) ' +
        'and template-expression dynamic imports ' +
        '({#await import()}, @click="import()"), Astro ' +
        'frontmatter/<script> imports and template-expression ' +
        'dynamic imports ({await import()}), MDX ESM statements ' +
        'and <script> blocks, HTML <script> blocks, and Worker ' +
        'importScripts literal arguments are edges like imports; ' +
        'import-shaped prose, style blocks, and non-literal ' +
        'template/importScripts specifiers are not edges (the ' +
        'latter are named gaps, as are unclosed script/frontmatter ' +
        'blocks). Backslash specifiers normalize to slashes ' +
        'before resolution.',
      'Relative asset imports (json/css/native .node/wasm and ' +
        'similar leaves) are boundary edges checked against ' +
        'rules, but are leaves for cycle/coupling purposes; ' +
        'package assets are external.',
      'A cycle allowlist entry excepts only the edge(s) it ' +
        'names; cycles are recomputed without them, so a second ' +
        'cycle in the same component still reports.',
      'node_modules, vendored, build output, fixtures, symlinks, ' +
        'declaration files, and secret-named files are not inspected.',
      'Zone-of-pain findings are needs-evidence guidance and never ' +
        'affect the exit code; no Abstractness/Distance is computed.',
      ...(config ? [] : ['No .loupe/boundaries.json found: only import ' +
        'cycles and coupling metrics were checked, no declared rules.']),
    ],
    filesInspected,
    modulesInspected: filesInspected,
    edges: edges.length,
    excludedEdges,
    leafEdges,
    externalDependencies: [...external].map(cleanText).sort().slice(0, 1000),
    summary: {
      rules: rules.length,
      cycles: cycles.length,
      boundaryViolations: confirmed.filter((finding) =>
        finding.ruleId.startsWith('boundary-')).length,
      cycleFindings: confirmed.filter((finding) =>
        finding.ruleId === 'import-cycle').length,
      zoneOfPain: findings.length - confirmed.length,
      allowed: allowed.length,
      gaps: gaps.length,
    },
    findings,
    gaps,
    allowed,
    expiredAllowlist: allowlist.filter((entry) => entry.expired)
      .map((entry) => ({
        rule: entry.rule, from: entry.from, to: entry.to,
        reason: entry.reason, expires: entry.expires,
        matched: entry.matched,
      })),
    unusedAllowlist: allowlist.filter((entry) => !entry.expired && !entry.matched)
      .map((entry) => ({
        rule: entry.rule, from: entry.from, to: entry.to,
        reason: entry.reason, expires: entry.expires,
      })),
    metrics: { modules },
    exitCode,
  };
  // The report is findings.json-compatible; prove it before returning.
  const errors = validateFindings({
    version: 1, generatedAt: report.generatedAt,
    findings: report.findings, gaps: report.gaps,
  });
  if (errors.length) {
    throw new Error('internal: boundary findings failed validation: ' +
      errors.slice(0, 5).join('; '));
  }
  return report;
}

// Coupling trend vs a previous boundary report: per-module Ca/Ce/
// Instability deltas, new/removed modules. A trend is evidence for
// a human judgement (is this module accreting dependents?), never a
// gate by itself — no threshold here blocks anything.
function couplingTrend(oldModules, newModules) {
  const clean = (list) => (Array.isArray(list) ? list : [])
    .filter((mod) => mod && typeof mod.module === 'string' &&
      Number.isFinite(mod.ca) && Number.isFinite(mod.ce) &&
      Number.isFinite(mod.instability));
  const before = new Map(clean(oldModules).map((m) => [m.module, m]));
  const after = new Map(clean(newModules).map((m) => [m.module, m]));
  const modules = [...new Set([...before.keys(), ...after.keys()])]
    .sort().map((name) => {
      const oldMod = before.get(name) || null;
      const newMod = after.get(name) || null;
      return {
        module: name,
        status: !oldMod ? 'new' : !newMod ? 'removed' : 'present',
        ca: { before: oldMod ? oldMod.ca : null,
          after: newMod ? newMod.ca : null,
          delta: oldMod && newMod ? newMod.ca - oldMod.ca : null },
        ce: { before: oldMod ? oldMod.ce : null,
          after: newMod ? newMod.ce : null,
          delta: oldMod && newMod ? newMod.ce - oldMod.ce : null },
        instability: {
          before: oldMod ? oldMod.instability : null,
          after: newMod ? newMod.instability : null,
          delta: oldMod && newMod
            ? Math.round((newMod.instability - oldMod.instability) *
              10000) / 10000 : null },
      };
    });
  return {
    modules,
    summary: {
      newModules: modules.filter((m) => m.status === 'new').length,
      removedModules: modules.filter((m) => m.status === 'removed').length,
      caIncreased: modules.filter((m) => m.ca.delta > 0).length,
      ceIncreased: modules.filter((m) => m.ce.delta > 0).length,
    },
  };
}

// Optional generator for repos that want the full external tool.
// dependency-cruiser is MIT and is NOT bundled or required by Loupe.
function anchoredGlob(pattern) {
  const suffix = pattern.endsWith('/**') ? '' : '(?:/.*)?';
  return '^' + globToRegexSource(pattern) + suffix + '$';
}

function generateDependencyCruiser(config) {
  const rules = ((config && config.rules) || [])
    .filter((rule) => !rule.peer)
    .map((rule) => ({
      name: rule.id,
      severity: rule.severity === 'blocker' || rule.severity === 'major'
        ? 'error' : 'warn',
      comment: rule.message ||
        rule.from + ' must not depend on ' + rule.to,
      from: { path: anchoredGlob(rule.from) },
      to: { path: anchoredGlob(rule.to) },
    }));
  const peerRules = ((config && config.rules) || []).filter((rule) => rule.peer);
  const lines = [
    '/**',
    ' * Generated by Loupe scripts/boundaries.js from .loupe/boundaries.json.',
    ' * For the optional external dependency-cruiser tool (MIT); Loupe',
    ' * itself does not bundle or require it. Regenerate after rule changes.',
    ...(peerRules.length
      ? [' * Peer-isolation rules are not translated (capture comparison',
        ' * is Loupe-side): ' + peerRules.map((rule) => rule.id).join(', ') + '.']
      : []),
    ' * Allowlist exceptions are not translated; express them with',
    ' * from.pathNot / to.pathNot here if you adopt the tool.',
    ' */',
    'module.exports = {',
    '  forbidden: [',
    "    { name: 'no-circular', severity: 'error',",
    "      comment: 'no import cycles', from: {}, to: { circular: true } },",
    ...rules.map((rule) => '    ' + JSON.stringify(rule) + ','),
    '  ],',
    '  options: { doNotFollow: { path: \'node_modules\' } },',
    '};',
    '',
  ];
  return lines.join('\n');
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-boundaries-'));
  try {
    const write = (relative, text) => {
      fs.mkdirSync(path.dirname(path.join(root, relative)), { recursive: true });
      fs.writeFileSync(path.join(root, relative), text);
    };
    write('src/domain/order.js',
      "import { db } from '../infrastructure/db.js';\n" +
      "import { helper } from './helper.js';\nexport const order = db;\n");
    write('src/domain/helper.js',
      "import { order } from './order.js';\nexport const helper = order;\n");
    write('src/infrastructure/db.js', 'export const db = {};\n');
    write('games/blocks/main.js',
      "import { rail } from '../lanternrail/main.js';\nexport const b = rail;\n");
    write('games/lanternrail/main.js', 'export const rail = 1;\n');
    write('src/app.js',
      'const name = process.argv[2];\n' +
      'export const load = () => import(name);\n');
    const config = {
      version: 1,
      rules: [
        { id: 'domain-no-infra', from: 'src/domain/**', to: 'src/infrastructure/**' },
        { id: 'games-peer-isolation', from: 'games/*/**', to: 'games/*/**', peer: true },
      ],
    };
    const report = checkBoundaries(root, { config });
    const ruleIds = report.findings.map((finding) => finding.ruleId);
    const allowedReport = checkBoundaries(root, {
      config: {
        ...config,
        allowlist: [{
          rule: 'domain-no-infra', from: 'src/domain/order.js',
          to: 'src/infrastructure/db.js', reason: 'tracked migration',
          expires: new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10),
        }],
      },
    });
    const expiredReport = checkBoundaries(root, {
      config: {
        ...config,
        allowlist: [{
          rule: 'domain-no-infra', from: 'src/domain/order.js',
          to: 'src/infrastructure/db.js', reason: 'tracked migration',
          expires: '2020-01-01',
        }],
      },
      now: new Date('2026-01-01T00:00:00Z'),
    });
    const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-boundaries-empty-'));
    let emptyExit;
    try {
      emptyExit = checkBoundaries(empty, { config: { version: 1 } }).exitCode;
    } finally {
      fs.rmSync(empty, { recursive: true, force: true });
    }
    const checks = [
      ['boundary violation is a confirmed design finding',
        ruleIds.includes('boundary-domain-no-infra') &&
        report.findings.every((finding) => finding.kind === 'design')],
      ['peer isolation crossing detected',
        ruleIds.includes('boundary-games-peer-isolation')],
      ['import cycle detected via SCC', ruleIds.includes('import-cycle')],
      ['dynamic non-literal specifier is a named gap',
        report.gaps.some((gap) => gap.reason.includes('non-literal'))],
      ['confirmed findings exit 1', report.exitCode === 1],
      ['unexpired allowlist suppresses with reason recorded',
        !allowedReport.findings.some((finding) =>
          finding.ruleId === 'boundary-domain-no-infra') &&
        allowedReport.allowed.length === 1],
      ['expired allowlist stops suppressing',
        expiredReport.findings.some((finding) =>
          finding.ruleId === 'boundary-domain-no-infra') &&
        expiredReport.expiredAllowlist.length === 1],
      ['zero inspected is incomplete (10)', emptyExit === 10],
      ['metrics carry Ca/Ce/instability',
        report.metrics.modules.every((mod) =>
          Number.isInteger(mod.ca) && Number.isInteger(mod.ce) &&
          typeof mod.instability === 'number')],
      ['coupling trend reports deltas and new modules',
        (() => {
          const trend = couplingTrend(
            [{ module: 'src', ca: 1, ce: 1, instability: 0.5 }],
            report.metrics.modules);
          return trend.modules.some((m) => m.module === 'src' &&
            typeof m.ca.delta === 'number') &&
            trend.summary.newModules >= 1;
        })()],
      ['findings validate against the envelope',
        validateFindings({ version: 1, findings: report.findings }).length === 0],
    ];
    const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
    if (failed.length) {
      console.error('boundaries self-test FAILED: ' + failed.join('; '));
      return 1;
    }
    console.log('boundaries self-test: ok (' + checks.length + ' checks)');
    return 0;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const USAGE = 'usage: node scripts/boundaries.js [--root <repo>] ' +
  '[--config .loupe/boundaries.json] [--out <report.json>] ' +
  '[--findings-out <findings.json>] [--sarif-out <file.sarif>] ' +
  '[--dependency-cruiser-out <.dependency-cruiser.js>] [--force] ' +
  '[--now <ISO date>] [--trend <old-report.json>] | --self-test';

function main(argv) {
  const valueFlags = ['root', 'config', 'out', 'findings-out',
    'sarif-out', 'dependency-cruiser-out', 'now', 'trend'];
  const gated = cliGate(argv.slice(2), {
    valueFlags: valueFlags.map((f) => '--' + f), boolFlags: ['--force'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  const args = {};
  for (let i = 0; i < gated.args.length; i += 1) {
    const arg = gated.args[i];
    if (arg === '--force') { args.force = true; continue; }
    if (!valueFlags.includes(arg.slice(2))) {
      console.error(USAGE);
      return 64;
    }
    args[arg.slice(2)] = gated.args[++i];
  }
  if (args.force && !args['dependency-cruiser-out']) {
    console.error('--force only applies to --dependency-cruiser-out\n' +
      USAGE);
    return 64;
  }
  const root = path.resolve(args.root || '.');
  try {
    // Symlinked --root refused (64) however spelled,
    // aligned across checkers (PR #19 r3): following an
    // intermediate link (link/sub) inspects a tree the
    // caller did not name. Judge the raw spelling.
    if (symlinkedRoot(args.root || '.')) {
      throw new Error('--root is a symlink (or traverses ' +
        'one); refusing to follow it (pass the real ' +
        'directory): ' + (args.root || '.'));
    }
    if (!fs.statSync(root).isDirectory()) {
      throw new Error('--root is not a directory: ' + root);
    }
  } catch (error) {
    console.error(error.message);
    return 64;
  }
  let now = new Date();
  if (args.now) {
    if (!isIsoDate(args.now)) {
      console.error('--now must be an ISO date or date-time');
      return 64;
    }
    try {
      assertNotBackdated('--now', args.now);
    } catch (error) {
      console.error(error.message);
      return 64;
    }
    now = new Date(args.now.length === 10 ? args.now + 'T00:00:00Z' : args.now);
  }
  let report;
  try {
    report = checkBoundaries(root, {
      configFile: args.config, now,
    });
  } catch (error) {
    console.error(error.message);
    return 64;
  }
  if (args.trend) {
    try {
      const trendFile = path.resolve(args.trend);
      const trendStat = fs.lstatSync(trendFile);
      if (trendStat.isSymbolicLink() || !trendStat.isFile() ||
          trendStat.size > 16 * 1024 * 1024) {
        throw new Error('--trend must be a regular file under 16 MB');
      }
      const oldReport = parseJsonStrict(fs.readFileSync(trendFile, 'utf8'));
      const oldModules = oldReport && oldReport.metrics &&
        oldReport.metrics.modules;
      if (!Array.isArray(oldModules)) {
        throw new Error('--trend file has no metrics.modules ' +
          '(not a boundary report)');
      }
      report.trend = couplingTrend(oldModules, report.metrics.modules);
    } catch (error) {
      console.error(error.message);
      return 64;
    }
  }
  const writeOut = (file, text) => {
    writeGuarded(file, text, { force: true, root });
  };
  try {
    if (args['dependency-cruiser-out']) {
      const target = path.resolve(args['dependency-cruiser-out']);
      if (fs.existsSync(target) && !args.force) {
        console.error(args['dependency-cruiser-out'] +
          ' already exists (pass --force to overwrite)');
        return 64;
      }
      const loaded = loadConfigFile(root,
        args.config || '.loupe/boundaries.json', Boolean(args.config));
      writeOut(target, generateDependencyCruiser(loaded.config));
    }
    if (args['findings-out']) {
      writeOut(args['findings-out'], JSON.stringify({
        version: 1, generatedAt: report.generatedAt,
        findings: report.findings, gaps: report.gaps,
      }, null, 2) + '\n');
    }
    if (args['sarif-out']) {
      let version;
      try { version = require('../package.json').version; } catch (_) { version = undefined; }
      writeOut(args['sarif-out'], JSON.stringify(toSarif({
        version: 1, generatedAt: report.generatedAt,
        findings: report.findings, gaps: report.gaps,
      }, version), null, 2) + '\n');
    }
    if (args.out) writeOut(args.out, JSON.stringify(report, null, 2) + '\n');
  } catch (error) {
    console.error(error.message);
    return 64;
  }
  const anyOut = args.out || args['findings-out'] || args['sarif-out'] ||
    args['dependency-cruiser-out'];
  if (anyOut) {
    console.error('boundaries: ' + report.filesInspected + ' files, ' +
      report.edges + ' edges, ' + report.summary.boundaryViolations +
      ' boundary violation(s), ' + report.summary.cycleFindings +
      ' cycle(s), ' + report.summary.allowed + ' allowed, ' +
      report.gaps.length + ' gap(s), exit ' + report.exitCode);
  } else {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  }
  return report.exitCode;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = {
  checkBoundaries, validateConfig, parseSpecifiers, matchPattern,
  generateDependencyCruiser, couplingTrend, main,
};
