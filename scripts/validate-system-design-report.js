#!/usr/bin/env node
'use strict';

// Validate a system-design evidence report (JSON) against the repo
// it claims to have inspected.
//   node scripts/validate-system-design-report.js --repo <dir>
//     --report <evidence.json> [--mode existing|proposed|greenfield|compare]
//     [--depth focused|standard|deep] [--must-inspect <path>]...
//     [--must-not-inspect <path-or-directory>]...
//   node scripts/validate-system-design-report.js --self-test
// Vocabulary in this report format is lowercase (severity:
// critical|high|medium|low|info; confidence: high|medium|low) —
// deliberately distinct from findings.json uppercase severities;
// do not copy values between the two formats.
// Exit codes: 0 valid, 1 validation failed, 64 invalid usage/input
// (missing repo/report, malformed JSON, unknown flags).
// Non-greenfield modes require at least one inspected file:
// zero inspected is incomplete, never a clean pass. The
// design object is greenfield-only and unknown fields inside
// it are rejected like unknown fields elsewhere.

const fs = require('node:fs');
const path = require('node:path');
const {
  inside, isPlainObject, unknownKeyErrors: unknownKeyErrorsRaw,
  cliGate, symlinkedRoot,
} = require('./lib');
// Unknown field names are attacker-controlled text and may be
// secret-shaped; report them by count, never echoed (the lib
// helper names each key, so wrap it here until lib redacts).
function unknownKeyErrors(record, allowedInput, label) {
  const raw = unknownKeyErrorsRaw(record, allowedInput, label);
  if (!raw.length) return raw;
  const allowed = allowedInput instanceof Set
    ? allowedInput : new Set(allowedInput);
  return [label + ': ' + raw.length + ' unknown field(s) ' +
    '(names redacted; allowed: ' + [...allowed].join(', ') + ')'];
}

// Pre-screen argv before cliGate: an unknown flag (or a value
// flag followed by another flag) is usage-only, so a
// secret-shaped flag name is never echoed by any parser layer.
function hasUnknownFlag(args, valueFlags, boolFlags = []) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    const name = eq === -1 ? arg : arg.slice(0, eq);
    if (name === '--help' || name === '--self-test') continue;
    if (valueFlags.includes(name)) {
      if (eq === -1) {
        const next = args[i + 1];
        if (next === undefined || next.startsWith('--')) return true;
        i += 1;
      }
    } else if (!boolFlags.includes(name)) return true;
  }
  return false;
}


const MAX_REPORT_BYTES = 16 * 1024 * 1024;
const MAX_SOURCE_BYTES = 16 * 1024 * 1024;

class Invalid extends Error {}

const MODES = new Set(['existing', 'proposed', 'greenfield', 'compare']);
const DEPTHS = new Set(['focused', 'standard', 'deep']);
const CLASSIFICATIONS = new Set(['verified', 'inferred', 'assumed', 'unknown']);
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const CONFIDENCES = new Set(['high', 'medium', 'low']);

function normalizeConstraint(repoPath) {
  if (typeof repoPath !== 'string' || !repoPath.trim() || repoPath.includes('\0')) {
    throw new Error('scope path must be a non-empty repository-relative path');
  }
  const normalized = repoPath.replace(/\\/g, '/');
  if (path.posix.isAbsolute(normalized) || /^[A-Za-z]:\//.test(normalized)) {
    throw new Error('scope path must be repository-relative: ' + repoPath);
  }
  const clean = path.posix.normalize(normalized);
  if (clean === '..' || clean.startsWith('../') || clean === '.') {
    throw new Error('scope path escapes the repository: ' + repoPath);
  }
  return clean.replace(/\/$/, '');
}

function countPhysicalLines(contents) {
  if (contents.length === 0) return 0;
  const lines = contents.split(/\r\n|\r|\n/);
  if (/(?:\r\n|\r|\n)$/.test(contents)) lines.pop();
  return lines.length;
}

function resolveRepoFile(repoRoot, repoPath) {
  const clean = normalizeConstraint(repoPath);
  const absolute = path.resolve(repoRoot, ...clean.split('/'));
  if (!inside(repoRoot, absolute)) throw new Error('source path escapes the repository: ' + repoPath);
  const real = fs.realpathSync(absolute);
  if (!inside(repoRoot, real)) throw new Error('source path resolves outside the repository: ' + repoPath);
  const stat = fs.statSync(real);
  if (!stat.isFile()) throw new Error('source path is not a regular file: ' + repoPath);
  return { normalized: clean, absolute: real, identity: stat.dev + ':' + stat.ino,
    canonical: path.relative(repoRoot, real).split(path.sep).join('/') };
}

function normalizeHeading(value) {
  return String(value).trim().replace(/^#+\s*/, '').replace(/\s+#+\s*$/, '')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/[*_`]/g, '').replace(/\s+/g, ' ').toLowerCase();
}

function readTextChunks(absolute, onChunk) {
  const { StringDecoder } = require('node:string_decoder');
  const decoder = new StringDecoder('utf8');
  const fd = fs.openSync(absolute, 'r');
  try {
    const buffer = Buffer.alloc(65536);
    let bytes;
    let heldCr = '';
    while ((bytes = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
      let text = heldCr + decoder.write(buffer.subarray(0, bytes));
      heldCr = '';
      if (text.endsWith('\r')) { heldCr = '\r'; text = text.slice(0, -1); }
      if (text) onChunk(text);
    }
    const tail = heldCr + decoder.end();
    if (tail) onChunk(tail);
  } finally { fs.closeSync(fd); }
}

const LINE_COUNT_CACHE = new Map();
function countFileLines(absolute) {
  let cacheKey = absolute;
  try {
    const stat = fs.statSync(absolute);
    cacheKey = absolute + ':' + stat.dev + ':' + stat.ino + ':' + stat.size + ':' + stat.mtimeMs;
  } catch { /* read below will surface */ }
  if (LINE_COUNT_CACHE.has(cacheKey)) return LINE_COUNT_CACHE.get(cacheKey);
  let lines = 0;
  let sawAny = false;
  let lastWasNewline = false;
  let previousEndedCr = false;
  readTextChunks(absolute, (chunk) => {
    if (!chunk) return;
    sawAny = true;
    let text = chunk;
    if (previousEndedCr && text.startsWith('\n')) text = text.slice(1);
    const matches = text.match(/\r\n|\r|\n/g);
    if (matches) lines += matches.length;
    previousEndedCr = text.endsWith('\r');
    lastWasNewline = /(?:\r\n|\r|\n)$/.test(chunk);
  });
  const total = !sawAny ? 0 : (lastWasNewline ? lines : lines + 1);
  if (LINE_COUNT_CACHE.size >= 500) LINE_COUNT_CACHE.clear();
  LINE_COUNT_CACHE.set(cacheKey, total);
  return total;
}

const HEADING_CACHE = new Map();
function fileHeadings(absolute) {
  let cacheKey = absolute;
  try {
    const stat = fs.statSync(absolute);
    cacheKey = absolute + ':' + stat.dev + ':' + stat.ino + ':' + stat.size + ':' + stat.mtimeMs;
  } catch { /* read below will surface */ }
  if (HEADING_CACHE.has(cacheKey)) return HEADING_CACHE.get(cacheKey);
  const headings = new Set();
  let pending = '';
  let previous = '';
  let lineNumber = 0;
  let inFence = false;
  let fenceMarker = '';
  let fenceLength = 0;
  let inPre = false;
  let inAdocBlock = false;
  let adocDelimiter = '';
  let inRstComment = false;
  let inFrontmatter = false;
  let inComment = false;
  let inJsxComment = false;
  let inTomlFrontmatter = false;
  let inRstLiteral = false;
  const isAdoc = absolute.toLowerCase().endsWith('.adoc');
  const consume = (rawLine) => {
    lineNumber += 1;
    let line = rawLine;
    if (lineNumber === 1 && line.trim() === '---') { inFrontmatter = true; previous = ''; return; }
    if (lineNumber === 1 && line.trim() === '+++') { inTomlFrontmatter = true; previous = ''; return; }
    if (inTomlFrontmatter) {
      if (line.trim() === '+++') inTomlFrontmatter = false;
      previous = ''; return;
    }
    if (inJsxComment) {
      const endMatch = line.match(/\*\/\s*\}/); const end = endMatch ? endMatch.index : -1;
      if (end === -1) { previous = ''; return; }
      line = line.slice(end + endMatch[0].length); inJsxComment = false;
    }
    line = line.replace(/\{\s*\/\*[\s\S]*?\*\/\s*\}/g, '');
    const jsxStart = line.search(/\{\s*\/\*/);
    if (jsxStart !== -1) { line = line.slice(0, jsxStart); inJsxComment = true; }
    if (inRstLiteral) {
      if (/^\s+\S/.test(line) || !line.trim()) { previous = ''; return; }
      inRstLiteral = false;
    }
    if (/::\s*$/.test(line) && absolute.toLowerCase().endsWith('.rst')) inRstLiteral = true;
    if (inFrontmatter) {
      if (line.trim() === '---' || line.trim() === '...') inFrontmatter = false;
      previous = '';
      return;
    }
    if (/<(pre|script|style|textarea|code)[\s>]/i.test(line)) inPre = true;
    if (inPre) {
      if (/<\/(pre|script|style|textarea|code)>/i.test(line)) inPre = false;
      previous = '';
      return;
    }
    const adocDelim = line.match(/^(\/{4,}|-{4,}|\.{4,}|\+{4,}|\*{4,}|={4,})\s*$/);
    if (adocDelim && (adocDelim[1][0] === '/' || isAdoc)) {
      if (!inAdocBlock) { inAdocBlock = true; adocDelimiter = adocDelim[1]; }
      else if (adocDelim[1] === adocDelimiter) inAdocBlock = false;
      previous = '';
      return;
    }
    if (absolute.toLowerCase().endsWith('.rst')) {
      if (/^\.\.\s*$/.test(line)) inRstComment = true;
      else if (inRstComment && /^\S/.test(line)) inRstComment = false;
      if (inRstComment) { previous = ''; return; }
    }
    if (inAdocBlock) { previous = ''; return; }
    const fence = line.match(/^\s{0,3}(```+|~~~+)(.*)$/);
    if (fence) {
      if (!inFence) {
        inFence = true; fenceMarker = fence[1][0]; fenceLength = fence[1].length;
      } else if (fence[1][0] === fenceMarker && fence[1].length >= fenceLength &&
          !fence[2].trim()) {
        inFence = false;
      }
      previous = '';
      return;
    }
    if (inFence) { previous = ''; return; }
    if (inComment) {
      const end = line.indexOf('-->');
      if (end === -1) { previous = ''; return; }
      line = line.slice(end + 3);
      inComment = false;
    }
    line = line.replace(/<!--[\s\S]*?-->/g, '');
    if (line.includes('<!--')) {
      line = line.slice(0, line.indexOf('<!--'));
      inComment = true;
    }
    const atx = line.match(/^\s{0,3}#{1,6}\s+(.+?)\s*$/) ||
      line.match(/^\s{0,3}={1,6}\s+(.+?)\s*$/);
    if (atx) headings.add(normalizeHeading(atx[1]));
    if (/^\s{0,3}(=+|-+|~+|\^+)\s*$/.test(line) && previous.trim() && !/^\s{4,}/.test(previous) &&
        !/^\s*([-*+]|\d+[.)])\s/.test(previous) && !previous.includes('|')) {
      headings.add(normalizeHeading(previous));
    }
    previous = line;
  };
  readTextChunks(absolute, (chunk) => {
    pending += chunk;
    const lines = pending.split(/\r\n|\r|\n/);
    pending = lines.pop();
    lines.forEach(consume);
  });
  if (pending) consume(pending);
  if (HEADING_CACHE.size >= 500) HEADING_CACHE.clear();
  HEADING_CACHE.set(cacheKey, headings);
  return headings;
}

function pdfPageCount(absolute) {
  let text = '';
  readTextChunks(absolute, (chunk) => {
    if (text.length < 8388608) text += chunk;
  });
  if (!text.startsWith('%PDF-')) return 0;
  const eof = text.lastIndexOf('%%EOF');
  if (eof !== -1) text = text.slice(0, eof);
  text = text.replace(/stream\r?\n[\s\S]*?endstream/g, 'stream endstream');
  const rootMatches = [...text.matchAll(/\/Root\s+(\d+)\s+\d+\s+R/g)];
  const rootMatch = rootMatches[rootMatches.length - 1];
  if (!rootMatch) return 0;
  const objectBody = (number, generation) => {
    const matches = [...text.matchAll(new RegExp('(?:^|\\n)' + number + '\\s+' + (generation || '\\d+') + '\\s+obj\\b([\\s\\S]*?)endobj', 'g'))];
    const body = matches.length ? matches[matches.length - 1][1] : '';
    let stripped = '';
    for (let i = 0; i < body.length; i += 1) {
      if (body[i] === '(') {
        let depth = 1; i += 1;
        while (i < body.length && depth > 0) {
          if (body[i] === '\\') i += 1;
          else if (body[i] === '(') depth += 1;
          else if (body[i] === ')') depth -= 1;
          i += 1;
        }
        i -= 1; stripped += '()';
      } else stripped += body[i];
    }
    return stripped.replace(/%[^\r\n]*/g, '');
  };
  const catalog = objectBody(rootMatch[1]);
  const pagesMatch = catalog.match(/\/Pages\s+(\d+)\s+(\d+)\s+R/);
  if (!pagesMatch) return 0;
  const pages = objectBody(pagesMatch[1], pagesMatch[2]);
  if (!/\/Type\s*\/Pages\b/.test(pages)) return 0;
  const countMatch = pages.match(/\/Count\s+(\d+)/);
  return countMatch ? Number(countMatch[1]) : 0;
}

function structuredNodeExists(resolved, node) {
  const extension = path.posix.extname(resolved.canonical).toLowerCase();
  const escaped = node.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (extension === '.json') {
    let text = '';
    let tooLarge = false;
    readTextChunks(resolved.absolute, (chunk) => {
      if (tooLarge) return;
      text += chunk;
      if (text.length > 5242880) { tooLarge = true; text = ''; }
    });
    if (tooLarge) return false;
    try {
      const parsed = JSON.parse(text);
      const visit = (value) => {
        if (!value || typeof value !== 'object') return false;
        if (!Array.isArray(value) && value.id === node) return true;
        return Object.values(value).some(visit);
      };
      return visit(parsed);
    } catch { return false; }
  }
  if (extension === '.drawio') {
    let text = '';
    readTextChunks(resolved.absolute, (chunk) => { if (text.length < 5242880) text += chunk; });
    const diagrams = [...text.matchAll(/<diagram[^>]*>([^<]+)<\/diagram>/g)];
    if (diagrams.length) {
      const zlib = require('node:zlib');
      for (const match of diagrams) {
        let decoded;
        try {
          decoded = decodeURIComponent(zlib.inflateRawSync(
            Buffer.from(match[1].trim(), 'base64'), { maxOutputLength: 5242880 }).toString('utf8'));
        } catch { continue; }
        const stripped = decoded.replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, '').replace(/<!--[\s\S]*?-->/g, '')
          .replace(/>([^<]*)</g, '><')
          .replace(/([\w-]+)\s*=\s*"[^"]*"/g, (m, name) =>
            name === 'id' ? m : name + '=""').replace(/([\w-]+)\s*=\s*'[^']*'/g, (m, name) =>
            name === 'id' ? m : name + "=''");
        if (new RegExp('(?:^|\\s)id\\s*=\\s*["\']' + escaped + '["\']').test(stripped)) return true;
      }
    }
  }
  let found = false;
  let pending = '';
  let inBlockScalar = false;
  let inXmlComment = false;
  let inCdata = false;
  let inYamlQuote = false;
  let yamlQuoteChar = '"';
  let inMermaidNote = false;
  let yamlPlainIndent = -1;
  const consume = (rawLine) => {
    let line = rawLine;
    if (inXmlComment) {
      const end = line.indexOf('-->');
      if (end === -1) return;
      line = line.slice(end + 3);
      inXmlComment = false;
    }
    line = line.replace(/<!--[\s\S]*?-->/g, '');
    if (line.includes('<!--')) {
      line = line.slice(0, line.indexOf('<!--'));
      inXmlComment = true;
    }
    if (inCdata) {
      const end = line.indexOf(']]>');
      if (end === -1) return;
      line = line.slice(end + 3); inCdata = false;
    }
    line = line.replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, '');
    if (line.includes('<![CDATA[')) { line = line.slice(0, line.indexOf('<![CDATA[')); inCdata = true; }
    if (/^\s*note\s+(over|left|right)\b/.test(line)) inMermaidNote = true;
    if (inMermaidNote) {
      if (/^\s*end\s+note\b/.test(line)) inMermaidNote = false;
      return;
    }
    if (inYamlQuote) {
      const count = yamlQuoteChar === '"'
        ? (line.replace(/\\"/g, '').match(/"/g) || []).length
        : (line.match(/'/g) || []).length;
      if (count % 2 === 1) inYamlQuote = false;
      return;
    }
    if (yamlPlainIndent >= 0) {
      const indent = line.match(/^\s*/)[0].length;
      if (!line.trim() || indent > yamlPlainIndent) return;
      yamlPlainIndent = -1;
    }
    if (inBlockScalar) {
      if (/^\s+/.test(line) || !line.trim()) return;
      inBlockScalar = false;
    }
    if (['.yaml', '.yml'].includes(extension)) {
      const quoted = line.match(/:\s*(["'])(?:[^"']*)$/);
      if (quoted && !line.trimStart().startsWith('id')) {
        inYamlQuote = true; yamlQuoteChar = quoted[1]; return;
      }
      const plain = line.match(/^(\s*)[^\s#][^:]*:\s+\S/);
      if (plain && !/^\s*(?:-\s*)?["']?id["']?\s*:/.test(line)) {
        yamlPlainIndent = plain[1].length;
      }
    }
    if (/:\s*[|>][+-]?\d*\s*(?:#.*)?$/.test(line)) { inBlockScalar = true; return; }
    if (['.yaml', '.yml'].includes(extension)) {
      if (new RegExp('^\\s*(?:-\\s*)?["\\\']?id["\\\']?\\s*:\\s*["\\\']?' + escaped + '["\\\']?\\s*(?:#.*)?$').test(line) ||
          new RegExp('\\{\\s*["\\\']?id["\\\']?\\s*:\\s*["\\\']?' + escaped + '["\\\']?\\s*[,}]').test(line)) found = true;
    } else if (extension === '.drawio') {
      const withoutAttrValues = line.replace(/([\w-]+)\s*=\s*"[^"]*"/g, (m, name) =>
        name === 'id' ? m : name + '=""').replace(/([\w-]+)\s*=\s*'[^']*'/g, (m, name) =>
        name === 'id' ? m : name + "=''");
      if (line.includes('<') &&
          new RegExp('(?:^|\\s)id\\s*=\\s*["\']' + escaped + '["\']').test(withoutAttrValues)) found = true;
    } else if (new RegExp('^\\s*(?:participant|actor|component|node|state|class)?\\s*(?:\\[)?' +
        escaped + '(?:\\])?\\s*(?:\\[|\\(|\\{|::|:|\\s+as\\s|-->|->)').test(line) ||
        new RegExp('^\\s*(?:participant|actor|component)\\s+\\S+\\s+as\\s+' + escaped + '\\s*$').test(line)) {
      found = true;
    }
  };
  readTextChunks(resolved.absolute, (chunk) => {
    pending += chunk;
    const lines = pending.split(/\r\n|\r|\n/);
    pending = lines.pop();
    lines.forEach(consume);
  });
  if (pending) consume(pending);
  return found;
}


function credentialTokens(rel) {
  return rel.replace(/\.[^.]+$/, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1-$2').toLowerCase()
    .split(/[^a-z0-9]+/).filter(Boolean)
    .map((token) => token.replace(/\d+$/, '').replace(/(?<!s)s$/, ''));
}
function isCredentialPath(rel) {
  rel = rel.replace(/\.(bak|old|orig|save|swp)$/i, '');
  const segments = rel.split('/');
  const lowerSegments = segments.map((segment) => segment.toLowerCase());
  const basename = segments[segments.length - 1] || '';
  const lowerBase = basename.toLowerCase();
  if (lowerSegments.some((segment) => ['secrets', 'secret', 'private',
        'credentials', 'credential', '.aws', '.ssh', '.gnupg', '.kube',
        '.docker', '.azure', '.git', '.config'].includes(segment) || segment.startsWith('.hidden') ||
        segment.startsWith('.env'))) return true;
  if (/\.(pem|key|p12|pfx|jks|keystore|env|envrc|p8|ppk|kdbx|pkcs12|pkcs8|jceks|bks|gpg|keychain-db|agilekeychain|opvault|keytab|truststore)$/i.test(basename)) return true;
  if (/^\.?(npmrc|netrc|pypirc|pgpass|dockercfg|boto|git-credentials|my\.cnf)$/i.test(basename)) return true;
  if (/^id_(rsa|dsa|ecdsa|ed25519)(\.|$)/i.test(basename)) return true;
  if (/^(kubeconfig|shadow|gshadow|cacerts)(\.|$)/i.test(basename)) return true;
  if (/^wallet\.dat$/i.test(basename)) return true;
  // Credential material named in suffix position (prod.kubeconfig,
  // prod.npmrc, x.netrc, prod.tfstate) is hidden by extension stripping
  // in the token checks below, so match every dot-separated part.
  if (/\.(kubeconfig|npmrc|netrc|pypirc|pgpass|dockercfg|envrc|htpasswd|tfstate|tfvars)(\.|$)/i.test(basename)) return true;
  // docker/kube trees hold credential material (docker/config.json,
  // kube/config) but also legitimate design docs (docker/architecture.md);
  // block the material, not the topic. .docker/.kube are blocked above.
  if (lowerSegments.slice(0, -1).some((segment) => ['docker', 'kube'].includes(segment)) &&
      !/\.(md|mdx|rst|adoc)$/i.test(basename) &&
      (/\.(json|ya?ml|toml|ini|cfg|conf|env)$/i.test(basename) ||
       /^(config|auth|credentials?|creds?|hosts|settings)(\.|$)/i.test(basename))) return true;
  // gh CLI hosts.yml/yaml (hosts.yml, gh-hosts.yml, config/gh/hosts.yml)
  // holds OAuth tokens; hosts.md topic docs stay inspectable.
  if (/hosts\.ya?ml(\.|$)/i.test(basename)) return true;
  const stripExceptions = (value) => value
    .replace(/secretary/g, '').replace(/tokenization/g, '').replace(/passwordless/g, '')
    .replace(/monkey/g, '').replace(/donkey/g, '').replace(/turkey/g, '')
    .replace(/hockey/g, '').replace(/whiskey/g, '').replace(/keyboard/g, '')
    .replace(/keystone/g, '').replace(/keynote/g, '')
    .replace(/compass/g, '').replace(/bypass/g, '').replace(/surpass/g, '')
    .replace(/trespass/g, '').replace(/overpass/g, '').replace(/underpass/g, '');
  const tokens = credentialTokens(rel);
  const basenameTokens = credentialTokens(basename);
  const compactBase = basename.toLowerCase().replace(/\.[^.]+$/, '').replace(/[^a-z]/g, '');
  const designWordsAll = ['design', 'architecture', 'policy', 'management',
    'rotation', 'service', 'cloud', 'control', 'store', 'network'];
  const topicWords = ['rotation', 'management', 'policy', 'service', 'cloud',
    'control', 'store', 'network', 'lifecycle', 'governance'];
  const genericTopic = ['token', 'secret', 'password', 'credential', 'vault',
    'private', 'session', 'access', 'key', 'cred', 'passcode', 'dbpass',
    'adminpass', 'loginpass', 'rootpass', 'masterpass', 'apppass',
    'servicepass', 'userpass'];
  const basenameDesign = /\.(md|mdx|rst|adoc|txt)$/i.test(basename) &&
    designWordsAll.includes(basenameTokens[basenameTokens.length - 1]) &&
    topicWords.includes(basenameTokens[basenameTokens.length - 2]) &&
    ((basenameTokens.length === 3 && genericTopic.includes(basenameTokens[0])) ||
     (basenameTokens.length === 4 && basenameTokens[1] === 'pass' &&
      ['db', 'database', 'user', 'username', 'login', 'account', 'admin']
        .includes(basenameTokens[0])));
  // One-time-code material (otp.json, totp.yaml, backup-code.txt,
  // recovery-code.json, myotp.json) is credential-like; topic/design
  // documents (otp-design.md, otp-rotation-design.md) stay inspectable.
  if (!/\.(md|mdx|rst|adoc|ts|tsx|js|jsx|mjs|cjs|py|rb|go|java|php|cs|rs)$/i.test(basename) &&
      (tokens.includes('otp') || tokens.includes('totp') ||
       /(?:otp|totp)$/.test(compactBase) ||
       /(backup|recovery)codes?/.test(compactBase) ||
       lowerSegments.slice(0, -1).some((segment) =>
         /(?:otp|totp)$/.test(segment.replace(/[^a-z]/g, ''))))) return true;
  const segmentCredential = segments.slice(0, -1).some((segment) => {
    const segmentTokens = credentialTokens(segment.replace(/\./g, '-'));
    return segmentTokens.some((token) => ['token', 'secret', 'password',
      'credential', 'passwd', 'vault', 'apikey', 'keystore', 'kubeconfig',
      'passphrase', 'mnemonic', 'htpasswd', 'key', 'cred', 'passcode'].includes(token)) ||
      /(accesstoken|clientsecret|serviceaccount|privatekey|apikey|jwtsecret|signingkey|masterkey|encryptionkey|sshkey|dbpassword|databasepassword|refreshtoken|masterpassword|awscredential|secret|token|password|credential|passwd|passcode|creds|credfile|(?:admin|login|root|master|app|service|user|database|account|username|db)pass|pass$|cred$)/.test(stripExceptions(segment.toLowerCase().replace(/[^a-z]/g, '')));
  });
  const compactCompounds = ['accesstoken', 'clientsecret', 'serviceaccount',
    'awscredential', 'privatekey', 'dbpassword', 'signingkey', 'masterkey',
    'refreshtoken', 'databasepassword', 'masterpassword', 'jwtsecret', 'apikey'];
  if (compactCompounds.some((compound) => compactBase.includes(compound))) return true;
  if (!basenameDesign && /(secret|token|password|credential|passwd|passphrase|seedphrase|mnemonic|keystore|vault|private|kubeconfig|envrc|npmrc|encryptionkey|sshkey|connectionstring|keyfile|adminsdk|boto|dockercfg|shadow|dotenv|keyring|keychain|keytab|truststore|accesskey|authkey|sessionkey|passkey|keypair|keymaterial|recoveryphrase|backupcodes|dockerconfig|certstore|passcode|creds|credfile|(?:admin|login|root|master|app|service|user|database|account|username|db)pass|pass$|cred$|netrc|tfstate|tfvars)/.test(stripExceptions(compactBase))) return true;
  if (!basenameDesign && /(^|[^a-z])creds?([^a-z]|$)/.test(lowerBase.replace(/\.[^.]+$/, ''))) return true;
  if (!basenameDesign && basenameTokens.includes('pass') &&
      basenameTokens.some((token) => ['db', 'database', 'user', 'username',
        'login', 'account', 'admin'].includes(token))) return true;
  if (basenameDesign && /\d/.test(basename)) return true;
  const segmentSubstring = lowerSegments.slice(0, -1).some((segment) =>
    /(secret|token|password|credential|passwd|passphrase|seedphrase|mnemonic|keystore|vault|private|kubeconfig|envrc|npmrc|netrc|pypirc|pgpass|encryptionkey|sshkey|connectionstring|keyfile|adminsdk|boto|dockercfg|shadow|dotenv|keyring|keychain|keytab|truststore|accesskey|authkey|sessionkey|passkey|keypair|keymaterial|passcode|creds|tfstate|tfvars)/.test(stripExceptions(segment.replace(/[^a-z]/g, ''))));
  if (segmentSubstring || segmentCredential) return true;
  if (lowerSegments.slice(0, -1).some((segment) =>
      /key/.test(stripExceptions(segment.replace(/[^a-z]/g, ''))))) return true;
  if (!basenameDesign && /key/.test(stripExceptions(compactBase))) return true;
  if (!basenameDesign && (basenameTokens.includes('key') ||
      /(^|[^a-z])key([^a-z]|$)/.test(basename.toLowerCase()) ||
      /[a-z]key(s)?(\.|$)/i.test(basename.replace(/\.[^.]+$/, '')) &&
      !/^(monkey|keyboard|keystone|turkey|donkey|hockey|whiskey)/i.test(basename))) return true;
  if (lowerSegments.slice(0, -1).some((segment) => {
      const compactSegment = segment.replace(/[^a-z]/g, '');
      return /(^|[._-])keys?\d*([._-]|$)/.test(segment) ||
        /(keybackup|keysbackup|keyvalue)/.test(compactSegment) ||
        (/[a-z]keys?$/.test(compactSegment) &&
          !['monkey', 'donkey', 'turkey', 'hockey', 'whiskey'].includes(compactSegment)) ||
        /^keys?(dump|data|export|archive|prod|backup|value|material|file|pair|ring|chain|tab)/.test(compactSegment) ||
        /^key\d/.test(compactSegment);
    })) return true;
  if (!basenameDesign && /^keys?(dump|data|export|archive|prod|backup|value|material|file|pair|ring|chain|tab)/.test(compactBase)) return true;
  if (!basenameDesign && /(keybackup|keysbackup|keyvalue)/.test(compactBase)) return true;
  if (basenameDesign && !segmentCredential) return false;
  const has = (token) => tokens.includes(token);
  const compounds = ['accesstoken', 'clientsecret', 'serviceaccount',
    'awscredentials', 'privatekey', 'dbpassword', 'signingkey', 'masterkey',
    'passphrase', 'seedphrase', 'adminsdk', 'htpasswd', 'envrc', 'apikey',
    'refreshtoken', 'databasepassword', 'masterpassword', 'jwtsecret'];
  if (tokens.some((token) => compounds.some((compound) => token.includes(compound)))) return true;
  const compact = basename.toLowerCase().replace(/\.[^.]+$/, '').replace(/[^a-z]/g, '');
  const designWords = ['design', 'architecture', 'policy', 'management', 'rotation', 'service', 'cloud', 'control', 'store'];
  const isDesignDoc = basenameDesign;
  if (!isDesignDoc && !['monkey', 'keyboard', 'tokenization', 'secretary', 'passwordless'].some((word) => compact.startsWith(word)) &&
      /(token|secret|password|credential|passwd|keyfile|connectionstring|adminsdk)$/.test(compact)) return true;
  if (!isDesignDoc && /^(token|secret|password|credential|passwd)/.test(compact) &&
      /(file|key|hash|store|vault)$/.test(compact)) return true;
  if (!isDesignDoc && /(secret|encryption|ssh|access|account|storage|cert|tls|stripe)key$/.test(compact)) return true;
  if (has('htpasswd') || has('envrc') || has('passphrase') || has('mnemonic')) return true;
  if (/^env\./i.test(basename) || /\.env\./i.test(basename)) return true;
  const designTopic = basenameDesign;
  if (/\.(ts|tsx|js|jsx|mjs|cjs|py|rb|go|java|php|cs|rs)$/i.test(basename) &&
      !tokens.some((token) => ['token', 'secret', 'credential', 'password',
        'passwd', 'apikey'].includes(token))) {
    return false;
  }
  if (tokens.some((token) => ['token', 'secret', 'credential', 'password',
        'passwd', 'private', 'vault', 'apikey', 'kubeconfig', 'npmrc', 'netrc',
        'pypirc', 'pgpass', 'dockercfg', 'boto', 'keystore', 'cred',
        'passcode', 'tfstate', 'tfvars'].includes(token))) return true;
  if (has('service') && has('account')) return true;
  if (has('api') && has('key')) return true;
  if (has('auth') && (lowerBase.startsWith('.') || /\.(json|ya?ml|toml|ini|cfg)$/i.test(basename))) return true;
  if ((has('session') || has('cookie') || has('access')) &&
      /\.(json|ya?ml|toml|ini|cfg|txt)$/i.test(basename)) return true;
  if (has('key') && (tokens.length <= 3 || has('signing') || has('encryption') ||
      has('master') || has('ssh') || has('private'))) return true;
  if (has('firebase') && has('adminsdk')) return true;
  return false;
}

function validateSourceLocation(resolved, source, label, errors, allowNode, mode) {
  if (isCredentialPath(resolved.canonical) || isCredentialPath(resolved.normalized)) {
    errors.push(label + '.path is credential-like and out of scope: ' + resolved.normalized);
    return;
  }
  if (['proposed', 'greenfield', 'compare'].includes(mode)) {
    const segments = resolved.canonical.toLowerCase().split('/');
    if (mode !== 'compare' && (!/\.(md|mdx|rst|adoc|txt|pdf|ya?ml|json|mmd|puml|drawio)$/i.test(resolved.canonical) ||
        segments.some((segment) => ['src', 'source', 'config', 'data',
          'node_modules', 'vendor', 'fixtures', 'test', 'tests', 'examples',
          'archive', 'generated', 'internal', 'demo', 'fixture', 'deploy',
          'terraform', 'workers', 'integrations', 'dist', 'build', 'coverage',
          'tmp', 'old', 'e2e', 'out', 'target'].includes(segment) ||
          segment.startsWith('.')))) {
      errors.push(label + '.path is out of scope for ' + mode + ' mode: ' + resolved.normalized);
      return;
    }
    if (mode !== 'compare' && /\.(json|ya?ml)$/i.test(resolved.canonical) &&
        !/^(openapi|asyncapi|api[-_ ]?(spec|contract)|data[-_ ]?model|schema)([-_ .].*)?\.(ya?ml|json)$/i
          .test(path.posix.basename(resolved.canonical)) &&
        !segments.some((segment) => ['contracts', 'schemas', 'data-model',
          'data-models', 'openapi', 'asyncapi', 'api-spec', 'api-specs']
          .includes(segment.replace(/_/g, '-')))) {
      errors.push(label + '.path is out of scope for ' + mode + ' mode: ' + resolved.normalized);
      return;
    }
    try {
      if (fs.statSync(resolved.absolute).nlink !== 1) {
        errors.push(label + '.path is hardlinked and out of scope: ' + resolved.normalized);
        return;
      }
    } catch { /* existence elsewhere */ }
  }
  const extension = path.posix.extname(resolved.canonical).toLowerCase();
  let located = false;
  if (source.line !== undefined) {
    located = true;
    if (!Number.isInteger(source.line) || source.line < 1) {
      errors.push(label + '.line must be a positive integer');
    } else if (source.line > countFileLines(resolved.absolute)) {
      errors.push(label + '.line exceeds file length: ' + resolved.normalized);
    }
  }
  if (source.heading !== undefined) {
    located = true;
    if (typeof source.heading !== 'string' || !source.heading.trim()) {
      errors.push(label + '.heading must be a non-empty string');
    } else if (!['.md', '.mdx', '.rst', '.adoc', '.txt'].includes(extension)) {
      errors.push(label + '.heading is only verifiable in a text document: ' + resolved.normalized);
    } else if (!fileHeadings(resolved.absolute).has(normalizeHeading(source.heading))) {
      errors.push(label + '.heading does not exist in the source file: ' + source.heading);
    }
  }
  if (source.page !== undefined) {
    located = true;
    if (!Number.isInteger(source.page) || source.page < 1) {
      errors.push(label + '.page must be a positive integer');
    } else if (extension !== '.pdf') {
      errors.push(label + '.page is only valid for PDF sources: ' + resolved.normalized);
    } else if (source.page > pdfPageCount(resolved.absolute)) {
      errors.push(label + '.page exceeds PDF page count: ' + resolved.normalized);
    }
  }
  if (allowNode && source.node !== undefined) {
    located = true;
    if (typeof source.node !== 'string' || !source.node.trim()) {
      errors.push(label + '.node must be a non-empty string');
    } else if (!['.mmd', '.puml', '.drawio', '.json', '.yaml', '.yml'].includes(extension)) {
      errors.push(label + '.node is only valid for diagram or structured sources: ' + resolved.normalized);
    } else if (!structuredNodeExists(resolved, source.node)) {
      errors.push(label + '.node does not exist in the source file: ' + source.node);
    }
  }
  if (!located) {
    errors.push(label + (allowNode
      ? ' needs line, heading, page, or node evidence location'
      : ' needs line, heading, or page'));
  }
}

// A bare "test", "a.b" or "tests passed" is not evidence. Require a
// substantive, positive reference form: a URL with a host (localhost
// counts), a file path/name with a real extension, a named test command
// in command position, a numbered or named positive test result, or a
// PR/commit reference. Failed and zero-pass results are not positive
// evidence. Existence and truth are not verified here.
function isEvidenceReference(value) {
  if (typeof value !== 'string') return false;
  const text = value.trim();
  if (text.length < 7) return false;
  const cleaned = text
    .replace(/\b0\s+(?:tests?\s+)?(?:failed|failures?)\b/gi, '')
    .replace(/\bno\s+(?:test\s+)?failures?\b/gi, '');
  if (/\b0\s+(?:tests?\s+)?(?:passed|passing)\b/i.test(cleaned) ||
      /\b\d+\s+tests?\s+(?:failed|failing)\b/i.test(cleaned) ||
      /\btests?\s+(?:suite\s+)?(?:are\s+)?(?:failed|failing)\b/i.test(cleaned) ||
      /\b(?:npm|pnpm|yarn|node|go|cargo|dotnet|bazel|mvn|gradle|make|gradlew|mvnw|pytest|jest|vitest|mocha|ava|rspec|phpunit|ctest)\b[^\n;]{0,60}?\b(?:failed|failing)\b/i.test(cleaned)) {
    return false;
  }
  const ext = 'md|mdx|rst|adoc|txt|pdf|csv|tsv|log|html?|xml|jsonl?|ya?ml|toml|ini' +
    '|docx|xlsx|pptx|png|jpe?g|gif|svg|webp|js|jsx|ts|tsx|mjs|cjs|py|rb|go|java|rs|sh|sql|ipynb';
  // Commands count only in command position (start, after a separator or
  // shell prompt, or after ran/run/via/with/using), with the test
  // subcommand adjacent to the tool: prose such as "make sure to test
  // this", "go to store and test it" or "npm is great test later" is not
  // a test command, and neither is a command reported as failed.
  const commandPosition = '(?:^|[;:(\'"`$\\n]|\\s[-\\u2013\\u2014]\\s|' +
    '\\b(?:ran|run|running|via|with|using|executed|execute)\\s+)\\s*';
  const command = new RegExp(commandPosition + '(?:' +
    '(?:npm|pnpm|yarn)\\s+(?:run\\s+)?test[\\w:-]*' +
    '|node\\s+--test\\b' +
    '|(?:go|cargo|dotnet|bazel)\\s+test\\b' +
    '|(?:mvn|gradle|make)\\s+(?:test|check|verify)\\b' +
    '|(?:\\./)?(?:gradlew|mvnw)\\s+(?:test|check|verify)\\b' +
    '|python3?\\s+-m\\s+(?:pytest|unittest)\\b' +
    '|(?:pytest|jest|vitest|mocha|ava|rspec|phpunit|ctest)\\s+' +
      '(?:--?[\\w][\\w-]*|run|passed|passing|green|\\S+/\\S*|\\S+\\.\\w+)' +
    ')\\b', 'i');
  return /https?:\/\/(?:localhost(?::\d+)?|[^\s/]+\.[^\s/]+)/i.test(cleaned) ||
    new RegExp('(?:^|[\\s(\'"`])[\\w.-]+(?:/[\\w.-]+)+\\.(?:' + ext + ')\\b', 'i').test(cleaned) ||
    new RegExp('(?:^|[\\s(\'"`])[\\w-]{2,}(?:\\.[\\w-]+)*\\.(?:' + ext + ')\\b', 'i').test(cleaned) ||
    command.test(cleaned) ||
    /\b[1-9]\d*\s+(?:tests?\s+)?(?:passed|passing|green|ok)\b/i.test(cleaned) ||
    /\b(?:unit|integration|e2e|smoke|regression|contract|load|performance|security|acceptance|functional|api|ui)\s+tests?\s+(?:passed|passing|green)\b/i.test(cleaned) ||
    /\b[\w]*[-_][\w-]*\s+(?:test\s+suite|tests?)\s+(?:passed|passing|green)\b/i.test(cleaned) ||
    /\b(?:pr|pull\s+request)\s*#\d+\b/i.test(cleaned) ||
    /\bcommit\s+[0-9a-f]{7,40}\b/i.test(cleaned);
}

function nonEmptyStringArray(value) {
  return Array.isArray(value) && value.length > 0 &&
    value.every((item) => typeof item === 'string' && item.trim());
}

function validateGreenfieldDesign(design, context, errors) {
  context = context || {};
  context.inspected = context.inspected || new Set();
  context.inspectedCanonical = context.inspectedCanonical || new Set();
  context.inspectedIdentities = context.inspectedIdentities || new Set();
  context.uninspected = context.uninspected || new Set();
  context.uninspectedCanonical = context.uninspectedCanonical || new Set();
  context.uninspectedIdentities = context.uninspectedIdentities || new Set();
  if (!design || typeof design !== 'object' || Array.isArray(design)) {
    errors.push('greenfield report must include a design object');
    return;
  }
  const checkUnknown = (item, allowed, label) => {
    if (isPlainObject(item)) {
      errors.push(...unknownKeyErrors(item, allowed, label));
    }
  };
  checkUnknown(design,
    ['readiness', 'readinessRationale', 'conversationBrief',
      'optionsRationale', 'recommendedArchitecture',
      'requirements', 'options', 'decisions', 'assumptions',
      'openQuestions', 'validationPlan', 'implementationSlices'],
    'design');

  const readinessValues = new Set(['ready', 'ready-with-open-decisions', 'not-ready']);
  if (!readinessValues.has(design.readiness)) {
    errors.push('design.readiness must be ready, ready-with-open-decisions, or not-ready');
  }
  if (typeof design.readinessRationale !== 'string' || !design.readinessRationale.trim()) {
    errors.push('design.readinessRationale is required');
  }

  const arrayFields = [
    'requirements', 'options', 'decisions', 'assumptions',
    'openQuestions', 'validationPlan', 'implementationSlices',
  ];
  for (const field of arrayFields) {
    if (!Array.isArray(design[field])) errors.push('design.' + field + ' must be an array');
  }
  if (arrayFields.some((field) => !Array.isArray(design[field]))) return;
  if (!design.requirements.length) errors.push('greenfield design needs at least one requirement');
  if (design.options.length === 0) errors.push('greenfield design needs at least one architecture option');
  if (design.options.length < 2 &&
      (typeof design.optionsRationale !== 'string' || !design.optionsRationale.trim())) {
    errors.push('greenfield design needs at least two architecture options or an optionsRationale');
  }
  if (!design.decisions.length) errors.push('greenfield design needs at least one architecture decision');
  if (!design.validationPlan.length) errors.push('greenfield design needs a validationPlan');
  if (!design.implementationSlices.length) errors.push('greenfield design needs implementationSlices');

  const requirementIds = new Set();
  const optionIds = new Set();
  const decisionIds = new Set();
  const architectureElementIds = new Set();
  const dataOwnershipIds = new Set();
  const implementationSliceIds = new Set();
  const registeredDesignIds = new Map();
  const collectIds = (items, label, destination) => {
    items.forEach((item, index) => {
      if (!item || typeof item !== 'object' || Array.isArray(item) ||
          typeof item.id !== 'string' || !item.id.trim()) {
        errors.push(label + '[' + index + '] needs a non-empty id');
        return;
      }
      if (item.id !== item.id.trim()) {
        errors.push(label + '[' + index + '] id must not have surrounding whitespace');
      }
      const previous = registeredDesignIds.get(item.id.trim().toLowerCase());
      if (previous) {
        errors.push(label + '[' + index + '] id "' + item.id + '" duplicates ' + previous);
      } else {
        registeredDesignIds.set(item.id.trim().toLowerCase(), label + '[' + index + ']');
      }
      destination.add(item.id);
    });
  };
  collectIds(design.requirements, 'design.requirements', requirementIds);
  collectIds(design.options, 'design.options', optionIds);
  collectIds(design.decisions, 'design.decisions', decisionIds);

  const architecture = design.recommendedArchitecture;
  if (!architecture || typeof architecture !== 'object' || Array.isArray(architecture)) {
    errors.push('greenfield design needs a recommendedArchitecture object');
  }

  const componentIds = new Set();
  const relationshipIds = new Set();
  if (architecture && typeof architecture === 'object' && !Array.isArray(architecture)) {
    checkUnknown(architecture,
      ['summary', 'chosenOptionId', 'components', 'relationships',
        'relationshipsRationale', 'dataOwnership',
        'dataOwnershipRationale'],
      'design.recommendedArchitecture');
    if (typeof architecture.summary !== 'string' || !architecture.summary.trim()) {
      errors.push('design.recommendedArchitecture.summary is required');
    }
    if (typeof architecture.chosenOptionId !== 'string' ||
        !optionIds.has(architecture.chosenOptionId)) {
      errors.push('design.recommendedArchitecture.chosenOptionId must reference an existing option');
    }
    if (!Array.isArray(architecture.components) || architecture.components.length === 0) {
      errors.push('design.recommendedArchitecture.components must contain at least one component');
    } else {
      collectIds(architecture.components, 'design.recommendedArchitecture.components', componentIds);
      for (const id of componentIds) architectureElementIds.add(id);
      architecture.components.forEach((component, index) => {
        const label = 'design.recommendedArchitecture.components[' + index + ']';
        if (!component || typeof component !== 'object' || Array.isArray(component)) return;
        checkUnknown(component, ['id', 'name', 'responsibility'], label);
        for (const field of ['name', 'responsibility']) {
          if (typeof component[field] !== 'string' || !component[field].trim()) {
            errors.push(label + '.' + field + ' is required');
          }
        }
      });
    }

    if (!Array.isArray(architecture.relationships)) {
      errors.push('design.recommendedArchitecture.relationships must be an array');
    } else {
      if (architecture.relationships.length === 0 &&
          (typeof architecture.relationshipsRationale !== 'string' || !architecture.relationshipsRationale.trim())) {
        errors.push(componentIds.size > 1
          ? 'design.recommendedArchitecture.relationships must describe interactions between components or provide relationshipsRationale'
          : 'design.recommendedArchitecture.relationshipsRationale is required when no relationships are listed');
      }
      collectIds(architecture.relationships, 'design.recommendedArchitecture.relationships', relationshipIds);
      for (const id of relationshipIds) architectureElementIds.add(id);
      architecture.relationships.forEach((relationship, index) => {
        const label = 'design.recommendedArchitecture.relationships[' + index + ']';
        if (!relationship || typeof relationship !== 'object' || Array.isArray(relationship)) return;
        checkUnknown(relationship,
          ['id', 'from', 'to', 'interaction', 'purpose'], label);
        for (const field of ['from', 'to', 'interaction', 'purpose']) {
          if (typeof relationship[field] !== 'string' || !relationship[field].trim()) {
            errors.push(label + '.' + field + ' is required');
          }
        }
        if (relationship.from && !componentIds.has(relationship.from)) {
          errors.push(label + '.from references unknown component: ' + relationship.from);
        }
        if (relationship.to && !componentIds.has(relationship.to)) {
          errors.push(label + '.to references unknown component: ' + relationship.to);
        }
        if (relationship.from && relationship.to && relationship.from === relationship.to) {
          errors.push(label + ' must connect two different components');
        }
      });
    }

    if (!Array.isArray(architecture.dataOwnership)) {
      errors.push('design.recommendedArchitecture.dataOwnership must be an array');
    } else {
      collectIds(architecture.dataOwnership, 'design.recommendedArchitecture.dataOwnership', dataOwnershipIds);
      for (const id of dataOwnershipIds) architectureElementIds.add(id);
      if (architecture.dataOwnership.length === 0 &&
          (typeof architecture.dataOwnershipRationale !== 'string' || !architecture.dataOwnershipRationale.trim())) {
        errors.push('design.recommendedArchitecture.dataOwnershipRationale is required when no data ownership is listed');
      }
      architecture.dataOwnership.forEach((ownership, index) => {
        const label = 'design.recommendedArchitecture.dataOwnership[' + index + ']';
        if (!ownership || typeof ownership !== 'object' || Array.isArray(ownership)) return;
        checkUnknown(ownership, ['id', 'ownerComponentId', 'data'], label);
        for (const field of ['id', 'ownerComponentId', 'data']) {
          if (typeof ownership[field] !== 'string' || !ownership[field].trim()) {
            errors.push(label + '.' + field + ' is required');
          }
        }
        if (ownership.ownerComponentId && !componentIds.has(ownership.ownerComponentId)) {
          errors.push(label + '.ownerComponentId references unknown component: ' + ownership.ownerComponentId);
        }
      });
    }
  }

  design.requirements.forEach((item, index) => {
    const label = 'design.requirements[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    checkUnknown(item,
      ['id', 'statement', 'priority', 'status', 'coverage',
        'coveredBy', 'validation', 'source'], label);
    checkUnknown(item.source,
      ['kind', 'reference', 'path', 'line', 'heading', 'page',
        'node'], label + '.source');
    for (const field of ['statement', 'coverage', 'validation']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (!['must', 'should', 'could'].includes(item.priority)) errors.push(label + '.priority is invalid');
    if (!['addressed', 'partial', 'open'].includes(item.status)) errors.push(label + '.status is invalid');
    if (!Array.isArray(item.coveredBy)) {
      errors.push(label + '.coveredBy must be an array of architecture element IDs');
    } else {
      if (item.status === 'addressed' &&
          !item.coveredBy.some((id) => architectureElementIds.has(id))) {
        errors.push(label + '.coveredBy must link an addressed requirement to architecture elements');
      }
      if (new Set(item.coveredBy).size !== item.coveredBy.length) {
        errors.push(label + '.coveredBy contains duplicate references');
      }
      for (const id of item.coveredBy) {
        if (!architectureElementIds.has(id) && !decisionIds.has(id)) {
          errors.push(label + '.coveredBy references unknown architecture element: ' + id);
        }
      }
    }
    const source = item.source;
    if (!source || typeof source !== 'object' || Array.isArray(source)) {
      errors.push(label + '.source must identify conversation or file input');
    } else if (source.kind === 'conversation') {
      if (typeof source.reference !== 'string' || !source.reference.trim()) {
        errors.push(label + '.source.reference is required for conversation input');
      }
    } else if (source.kind === 'file') {
      if (typeof source.path !== 'string' || !source.path.trim()) {
        errors.push(label + '.source.path is required for file input');
      } else {
        try {
          const resolved = resolveRepoFile(context.repoRoot, source.path);
          if (context.isForbiddenSource && context.isForbiddenSource(resolved)) {
            errors.push(label + '.source is in must-not-inspect scope: ' + resolved.normalized);
          }
          if (!context.inspected.has(resolved.normalized) &&
              !context.inspectedCanonical.has(resolved.canonical) &&
              !context.inspectedIdentities.has(resolved.identity)) {
            errors.push(label + '.source file must appear in inspectedFiles: ' + resolved.normalized);
          }
          validateSourceLocation(resolved, source, label + '.source', errors, false, 'greenfield');
        } catch (error) {
          errors.push(label + '.source: ' + error.message);
        }
      }
    } else {
      errors.push(label + '.source.kind must be conversation or file');
    }
  });

  design.options.forEach((item, index) => {
    const label = 'design.options[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    checkUnknown(item, ['id', 'name', 'summary', 'tradeoffs'], label);
    for (const field of ['name', 'summary', 'tradeoffs']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
  });

  const optionSignatures = new Set();
  design.options.forEach((item, index) => {
    if (!item || typeof item !== 'object') return;
    const signature = [item.summary, item.tradeoffs]
      .map((value) => String(value || '').trim().toLowerCase()).join('|');
    if (optionSignatures.has(signature)) {
      errors.push('design.options[' + index + '] duplicates another option');
    }
    optionSignatures.add(signature);
  });
  design.decisions.forEach((item, index) => {
    const label = 'design.decisions[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    checkUnknown(item,
      ['id', 'title', 'choice', 'rationale',
        'alternativesConsidered', 'requirementIds', 'status'], label);
    for (const field of ['id', 'title', 'choice', 'rationale']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (!['proposed', 'accepted', 'deferred'].includes(item.status)) errors.push(label + '.status is invalid');
    if (!nonEmptyStringArray(item.alternativesConsidered)) {
      errors.push(label + '.alternativesConsidered must be a non-empty array');
    }
    if (!Array.isArray(item.requirementIds) || item.requirementIds.length === 0) {
      errors.push(label + '.requirementIds must be a non-empty array');
    } else {
      if (new Set(item.requirementIds).size !== item.requirementIds.length) {
        errors.push(label + '.requirementIds contains duplicate references');
      }
      for (const id of item.requirementIds) {
        if (!requirementIds.has(id)) errors.push(label + ' references unknown requirement id: ' + id);
      }
    }
  });

  const assumptionIds = new Set();
  collectIds(design.assumptions, 'design.assumptions', assumptionIds);
  design.assumptions.forEach((item, index) => {
    const label = 'design.assumptions[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    checkUnknown(item,
      ['id', 'statement', 'impact', 'validation', 'owner',
        'duePoint', 'validated', 'validationEvidence'], label);
    for (const field of ['id', 'statement', 'impact', 'validation', 'owner', 'duePoint']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (item.validated !== undefined && typeof item.validated !== 'boolean') {
      errors.push(label + '.validated must be a boolean');
    }
    if (item.validated === true &&
        !isEvidenceReference(item.validationEvidence)) {
      errors.push(label + '.validationEvidence must cite a file, test, or URL when validated is true');
    }
  });
  const openQuestionIds = new Set();
  collectIds(design.openQuestions, 'design.openQuestions', openQuestionIds);
  design.openQuestions.forEach((item, index) => {
    const label = 'design.openQuestions[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    checkUnknown(item,
      ['id', 'question', 'whyItMatters', 'blocking', 'owner',
        'duePoint'], label);
    for (const field of ['id', 'question', 'whyItMatters']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (typeof item.blocking !== 'boolean') errors.push(label + '.blocking must be a boolean');
    for (const field of ['owner', 'duePoint']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
  });
  const validationIds = new Set();
  collectIds(design.validationPlan, 'design.validationPlan', validationIds);
  design.validationPlan.forEach((item, index) => {
    const label = 'design.validationPlan[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    checkUnknown(item,
      ['id', 'area', 'method', 'successCriteria',
        'requirementIds'], label);
    for (const field of ['id', 'area', 'method', 'successCriteria']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (!Array.isArray(item.requirementIds) || item.requirementIds.length === 0) {
      errors.push(label + '.requirementIds must be a non-empty array');
    } else {
      if (new Set(item.requirementIds).size !== item.requirementIds.length) {
        errors.push(label + '.requirementIds contains duplicate references');
      }
      for (const id of item.requirementIds) {
        if (!requirementIds.has(id)) errors.push(label + ' references unknown requirement id: ' + id);
      }
    }
  });
  collectIds(design.implementationSlices, 'design.implementationSlices', implementationSliceIds);
  const dependencyGraph = new Map();
  design.implementationSlices.forEach((item, index) => {
    const label = 'design.implementationSlices[' + index + ']';
    if (!item || typeof item !== 'object' || Array.isArray(item)) return;
    checkUnknown(item,
      ['id', 'name', 'outcome', 'acceptanceCriteria',
        'requirementIds', 'dependsOn'], label);
    for (const field of ['id', 'name', 'outcome']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (!nonEmptyStringArray(item.acceptanceCriteria)) {
      errors.push(label + '.acceptanceCriteria must be a non-empty array');
    }
    if (!Array.isArray(item.requirementIds) || item.requirementIds.length === 0) {
      errors.push(label + '.requirementIds must be a non-empty array');
    } else {
      if (new Set(item.requirementIds).size !== item.requirementIds.length) {
        errors.push(label + '.requirementIds contains duplicate references');
      }
      for (const id of item.requirementIds) {
        if (!requirementIds.has(id)) errors.push(label + ' references unknown requirement id: ' + id);
      }
    }
    if (!Array.isArray(item.dependsOn)) {
      errors.push(label + '.dependsOn must be an array');
      return;
    }
    const sliceId = typeof item.id === 'string' ? item.id : '';
    const seenDependencies = new Set();
    const validDependencies = [];
    item.dependsOn.forEach((dependencyId) => {
      if (typeof dependencyId !== 'string' || !dependencyId.trim()) {
        errors.push(label + '.dependsOn entries must be non-empty implementation slice IDs');
      } else if (seenDependencies.has(dependencyId)) {
        errors.push(label + '.dependsOn contains duplicate reference: ' + dependencyId);
      } else if (dependencyId === sliceId) {
        errors.push(label + ' cannot depend on itself');
      } else if (!implementationSliceIds.has(dependencyId)) {
        errors.push(label + '.dependsOn references unknown implementation slice: ' + dependencyId);
      } else {
        seenDependencies.add(dependencyId);
        validDependencies.push(dependencyId);
      }
    });
    if (sliceId && implementationSliceIds.has(sliceId)) dependencyGraph.set(sliceId, validDependencies);
  });

  const sliceState = new Map();
  let hasCycle = false;
  for (const startId of implementationSliceIds) {
    if (sliceState.get(startId) === 'done') continue;
    const stack = [[startId, 0]];
    while (stack.length && !hasCycle) {
      const frame = stack[stack.length - 1];
      const [sliceId, childIndex] = frame;
      if (childIndex === 0) {
        if (sliceState.get(sliceId) === 'visiting') { hasCycle = true; break; }
        if (sliceState.get(sliceId) === 'done') { stack.pop(); continue; }
        sliceState.set(sliceId, 'visiting');
      }
      const dependencies = dependencyGraph.get(sliceId) || [];
      if (childIndex < dependencies.length) {
        frame[1] += 1;
        const next = dependencies[childIndex];
        if (sliceState.get(next) === 'visiting') { hasCycle = true; break; }
        if (sliceState.get(next) !== 'done') stack.push([next, 0]);
      } else {
        sliceState.set(sliceId, 'done');
        stack.pop();
      }
    }
    if (hasCycle) break;
  }
  if (hasCycle) errors.push('design.implementationSlices dependencies contain a cycle');

  const blockingRequirement = design.requirements.some((item) =>
    item && item.priority === 'must' && ['partial', 'open'].includes(item.status));
  const blockingQuestion = design.openQuestions.some((item) => item && item.blocking === true);
  const findings = Array.isArray(context.findings) ? context.findings : [];
  const unknowns = Array.isArray(context.unknowns) ? context.unknowns : [];
  const openSevereFinding = findings.some((item) => item &&
    ['critical', 'high'].includes(item.severity) &&
    ['open', 'deferred'].includes(item.status));
  const acceptedSevereFinding = findings.some((item) => item &&
    ['critical', 'high'].includes(item.severity) && item.status === 'accepted');
  const blockingUnknown = unknowns.some((item) => item && item.blocking === true);
  const explicitBrief = (rel) =>
    /^(product[-_ ]?brief|prd|brief|requirements?)([-_ ]?.*)?\.(md|mdx|rst|adoc|txt|pdf)$/i
      .test(path.posix.basename(rel));
  const genericBrief = (rel) =>
    /^(readme|overview)([-_ ].*)?\.(md|mdx|rst|adoc|txt)$/i.test(path.posix.basename(rel));
  const anchoredBriefPath = (rel) => {
    const segments = rel.split('/');
    return segments.length === 1 || segments.slice(0, -1).some((segment) =>
      ['docs', 'architecture', 'architectures', 'design', 'designs', 'capabilities',
        'capability', 'domain', 'domains', 'adr', 'adrs', 'rfc', 'rfcs',
        'requirements', 'requirement', 'spec', 'specs', 'specification',
        'specifications', 'api', 'apis', 'api-spec', 'api-specs', 'contracts',
        'schemas', 'data-model', 'data-models', 'database-design', 'openapi',
        'asyncapi', 'security-design', 'security-architecture', 'threat-model',
        'threat-models', 'integration-design', 'event-design',
        'infrastructure-design', 'deployment-design', 'product', 'features',
        'feature', 'modules', 'module', 'services', 'service', 'proposals',
        'proposal'].includes(segment.toLowerCase().replace(/_/g, '-')));
  };
  const nonEmptyInspected = (rel) => {
    try {
      const stat = fs.statSync(path.join(context.repoRoot, rel));
      if (stat.nlink !== 1 || stat.size < 20) return false;
      const absolute = path.join(context.repoRoot, rel);
      if (!inside(context.repoRoot, fs.realpathSync(absolute))) return false;
      if (rel.toLowerCase().endsWith('.pdf')) return pdfPageCount(absolute) >= 1;
      const fd = fs.openSync(absolute, 'r');
      const buffer = Buffer.alloc(4096);
      const bytes = fs.readSync(fd, buffer, 0, 4096, 0);
      fs.closeSync(fd);
      return buffer.toString('utf8', 0, bytes).trim().split(/\s+/).filter(Boolean).length >= 3;
    } catch { return false; }
  };
  const inspectedPaths = [...new Set([...(context.inspected || []), ...(context.inspectedCanonical || [])])];
  const uninspectedPaths = [...new Set([...(context.uninspected || []), ...(context.uninspectedCanonical || [])])];
  const explicitInspected = inspectedPaths.some((rel) =>
    explicitBrief(rel) && anchoredBriefPath(rel) && nonEmptyInspected(rel));
  const repoCandidates = [];
  let scannedEntries = 0;
  const scanRepo = (dir, prefix, depth) => {
    if (depth > 12 || repoCandidates.length > 50000 || scannedEntries > 50000) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      scannedEntries += 1;
      if (scannedEntries > 50000) return;
      if (['node_modules', '.git', '.config', 'vendor', 'examples', 'example', 'archive',
          'archived', 'src', 'source', 'fixtures', 'test', 'tests', 'internal',
          'demo', 'generated', 'secrets', 'secret', 'private', 'credentials',
          'credential', '.aws', '.ssh', '.gnupg', '.kube', '.docker', '.azure',
          'dist', 'build', 'coverage', 'tmp', 'old', 'e2e', 'out', 'target'].includes(entry.name.toLowerCase()) || entry.name.startsWith('.hidden')) continue;
      const rel = prefix ? prefix + '/' + entry.name : entry.name;
      if (entry.isDirectory()) scanRepo(path.join(dir, entry.name), rel, depth + 1);
      else if (entry.isFile() || entry.isSymbolicLink()) repoCandidates.push(rel);
    }
  };
  if (context.repoRoot) scanRepo(context.repoRoot, '', 0);
  const constraintsName = (rel) =>
    /^(constraints?|non[-_ ]?functional[-_ ]?requirements?)([-_ ].*)?\.(md|mdx|rst|adoc|txt|pdf)$/i
      .test(path.posix.basename(rel));
  const omittedExplicitBrief = repoCandidates.some((rel) =>
    explicitBrief(rel) && anchoredBriefPath(rel) && !inspectedPaths.includes(rel) &&
    !(() => { try { const st = fs.statSync(path.join(context.repoRoot, rel)); return context.inspectedIdentities && context.inspectedIdentities.has(st.dev + ':' + st.ino); } catch { return false; } })() &&
    !isCredentialPath(rel) && nonEmptyInspected(rel));
  const omittedConstraints = repoCandidates.some((rel) =>
    constraintsName(rel) && anchoredBriefPath(rel) && !inspectedPaths.includes(rel) &&
    !(() => { try { const st = fs.statSync(path.join(context.repoRoot, rel)); return context.inspectedIdentities && context.inspectedIdentities.has(st.dev + ':' + st.ino); } catch { return false; } })() &&
    !isCredentialPath(rel) && (() => {
      try {
        const absolute = path.join(context.repoRoot, rel);
        const stat = fs.statSync(absolute);
        if (stat.nlink !== 1 || stat.size < 10) return false;
        if (!inside(context.repoRoot, fs.realpathSync(absolute))) return false;
        if (rel.toLowerCase().endsWith('.pdf')) return true;
        let text = '';
        readTextChunks(path.join(context.repoRoot, rel), (chunk) => {
          if (text.length < 4096) text += chunk;
        });
        return text.trim().split(/\s+/).filter(Boolean).length >= 2;
      } catch { return false; }
    })());
  const explicitUninspected = omittedExplicitBrief || uninspectedPaths.some((rel) =>
    explicitBrief(rel) && anchoredBriefPath(rel));
  const genericInspected = inspectedPaths.some((rel) =>
    genericBrief(rel) && anchoredBriefPath(rel) && nonEmptyInspected(rel));
  const inspectedBrief = explicitInspected || (genericInspected && !explicitUninspected);
  const uninspectedBrief = explicitUninspected;
  const conversationWords = typeof design.conversationBrief === 'string'
    ? design.conversationBrief.trim().split(/\s+/).filter(Boolean) : [];
  const hasConversationBrief = conversationWords.length >= 8 &&
    new Set(conversationWords.map((word) => word.toLowerCase())).size >= 6 &&
    conversationWords.reduce((sum, word) => sum + word.length, 0) / conversationWords.length >= 3;
  if (design.conversationBrief !== undefined && !hasConversationBrief) {
    errors.push('design.conversationBrief must describe the product goal in at least eight words');
  }
  if (!inspectedBrief && !hasConversationBrief) {
    errors.push('greenfield design needs an inspected product brief or a substantive conversationBrief declaration');
  }
  const designExtensions = /\.(md|mdx|rst|adoc|txt|pdf|ya?ml|json|mmd|puml|drawio)$/i;
  const coreName = (rel) => explicitBrief(rel) || genericBrief(rel) || constraintsName(rel);
  for (const rel of inspectedPaths) {
    const segments = rel.toLowerCase().split('/');
    const stem = segments.join('/').replace(/\.[^.]+$/, '');
    const tokens = stem.replace(/([a-z0-9])([A-Z])/g, '$1-$2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1-$2').toLowerCase()
      .split(/[^a-z0-9]+/).filter(Boolean)
      .map((token) => token.replace(/\d+$/, '').replace(/s$/, ''));
    let hardlinked = false;
    try { hardlinked = fs.statSync(path.join(context.repoRoot, rel)).nlink !== 1; } catch { /* existence checked elsewhere */ }
    const supportingContext = segments.slice(0, -1).some((segment) =>
      ['adr', 'adrs', 'api', 'apis', 'api-spec', 'api-specs', 'architecture',
        'architectures', 'asyncapi', 'capabilities', 'capability', 'contracts',
        'data-model', 'data-models', 'database-design', 'design', 'designs',
        'domain', 'domains', 'event-design', 'integration-design',
        'infrastructure-design', 'deployment-design', 'openapi', 'requirement',
        'requirements', 'rfc', 'rfcs', 'schemas', 'spec', 'specs',
        'specification', 'specifications', 'security-design',
        'security-architecture', 'threat-model', 'threat-models', 'features',
        'feature', 'modules', 'module', 'services', 'service', 'proposals', 'proposal']
        .includes(segment.replace(/_/g, '-')));
    const structured = /\.(json|ya?ml)$/i.test(rel);
    const structuredName = /^(openapi|asyncapi|api[-_ ]?(spec|contract)|data[-_ ]?model|schema)([-_ .].*)?\.(ya?ml|json)$/i
      .test(path.posix.basename(rel));
    const structuredContext = segments.some((segment) => ['contracts', 'schemas',
      'data-model', 'data-models', 'openapi', 'asyncapi', 'api-spec', 'api-specs']
      .includes(segment.replace(/_/g, '-')));
    const structuredOk = !structured || structuredName || structuredContext;
    const rootSupporting = segments.length === 1 &&
      /^(architecture|design|proposal|spec|openapi|asyncapi|api[-_ ]?spec)([-_ .].*)?\.(md|mdx|rst|adoc|ya?ml|json|mmd|puml|drawio)$/i
        .test(path.posix.basename(rel));
    const depthOk = context.depth !== 'standard' || coreName(rel);
    const credential = isCredentialPath(rel);
    const designDoc = /\.(md|mdx|rst|adoc|txt)$/i.test(rel) &&
      credentialTokens(path.posix.basename(rel)).some((token) =>
        ['design', 'architecture', 'policy', 'management', 'rotation',
         'service', 'cloud', 'control', 'store', 'network'].includes(token));
    if (hardlinked || credential || !designExtensions.test(rel) || !anchoredBriefPath(rel) ||
        !(coreName(rel) || supportingContext || rootSupporting) || !structuredOk || !depthOk ||
        (rel.toLowerCase().endsWith('.txt') && !coreName(rel)) ||
        segments.some((segment) => ['src', 'source', 'secrets', 'secret', 'private',
          'credentials', 'credential', 'node_modules', 'vendor', 'fixtures', '__tests__',
          'test', 'tests', 'examples', 'example', 'samples', 'archive', 'generated',
          'internal', 'demo', 'fixture', 'data', 'integrations', 'deploy', 'terraform',
          'workers', 'config', '.aws', '.ssh', '.gnupg', '.kube', 'dist', 'build',
          'coverage', 'tmp', 'old', 'e2e', 'out', 'target'].includes(segment) ||
          segment.startsWith('.env') || segment.startsWith('.secret')) ||
        (!designDoc && tokens.some((token) => ['token', 'secret', 'credential', 'password', 'private',
          'apikey', 'access', 'session', 'cookie', 'vault', 'internal', 'demo', 'fixture',
          'example', 'archive', 'generated', 'template', 'backup', 'key', 'config',
          'runbook', 'guide', 'changelog'].includes(token))) ||
        (!designDoc && tokens.some((token, index) => token === 'api' && tokens[index + 1] === 'key')) ||
        /(^|\/)\.?(service-account|kubeconfig|npmrc|netrc|pgpass|dockercfg|boto)(\.|$)/i.test(rel) ||
        /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.|$)/i.test(rel) ||
        segments.some((segment) => segment.startsWith('.hidden') || segment.startsWith('.'))) {
      errors.push('greenfield inspected file is out of scope: ' + rel);
    }
  }
  if (context.depth === 'standard') {
    const canonicalPaths = context.inspectedCanonical
      ? [...context.inspectedCanonical] : inspectedPaths;
    const briefCount = canonicalPaths.filter((rel) => explicitBrief(rel) || genericBrief(rel)).length;
    const constraintsCount = canonicalPaths.filter((rel) => constraintsName(rel)).length;
    if (briefCount > 1 || constraintsCount > 1) {
      errors.push('greenfield standard depth inspects only the canonical brief and constraints');
    }
  }
  const constraintsInspected = inspectedPaths.some((rel) =>
    constraintsName(rel) && anchoredBriefPath(rel) && (() => {
      try {
        const stat = fs.statSync(path.join(context.repoRoot, rel));
        if (stat.nlink !== 1 || stat.size < 10) return false;
        if (rel.toLowerCase().endsWith('.pdf')) return pdfPageCount(path.join(context.repoRoot, rel)) >= 1;
        let text = '';
        readTextChunks(path.join(context.repoRoot, rel), (chunk) => {
          if (text.length < 4096) text += chunk;
        });
        return text.trim().split(/\s+/).filter(Boolean).length >= 2;
      } catch { return false; }
    })());
  const constraintsUninspected = uninspectedPaths.some((rel) =>
    /^(constraints?|non[-_ ]?functional[-_ ]?requirements?)([-_ ].*)?\.(md|mdx|rst|adoc|txt|pdf)$/i
      .test(path.posix.basename(rel)) && anchoredBriefPath(rel));
  const unresolved = design.requirements.some((item) => item && item.status !== 'addressed') ||
    design.decisions.some((item) => item && item.status === 'deferred') ||
    design.openQuestions.length > 0 ||
    design.assumptions.some((item) => item && item.validated !== true) ||
    unknowns.length > 0 || uninspectedBrief || acceptedSevereFinding ||
    (constraintsUninspected || omittedConstraints) || (!constraintsInspected && !hasConversationBrief);
  if ((blockingRequirement || blockingQuestion || openSevereFinding || blockingUnknown) &&
      design.readiness !== 'not-ready') {
    errors.push('design.readiness must be not-ready while a must requirement, blocking question, open critical/high finding, or blocking unknown remains');
  } else if (!blockingRequirement && !blockingQuestion && !openSevereFinding &&
      !blockingUnknown && unresolved && design.readiness === 'ready') {
    errors.push('design.readiness cannot be ready while requirements, deferred decisions, questions, unvalidated assumptions, unknowns, accepted critical/high findings, an uninspected or omitted brief, or missing, uninspected, or omitted constraints remain open');
  }
}
function validateReport(report, options = {}) {
  const errors = [];
  if (!report || typeof report !== 'object' || Array.isArray(report)) {
    return ['report must be a JSON object'];
  }

  errors.push(...unknownKeyErrors(report,
    ['schemaVersion', 'mode', 'depth', 'scope', 'inspectedFiles',
      'uninspectedFiles', 'findings', 'unknowns', 'diagrams', 'design'],
    'report'));
  // A symlinked --repo is refused (64) however spelled,
  // like every checker CLI (PR #19 r4 MUST 2): judge the
  // raw spelling before resolve/realpath launders an
  // intermediate link (link/sub, link/../real).
  if (options.repoRoot && symlinkedRoot(options.repoRoot)) {
    throw new Invalid('--repo is a symlink (or traverses ' +
      'one); refusing to follow it (pass the real ' +
      'directory): ' + options.repoRoot);
  }
  let repoRoot;
  try {
    repoRoot = fs.realpathSync(
      path.resolve(options.repoRoot || process.cwd()));
  } catch (_) {
    throw new Invalid('--repo does not exist: ' +
      (options.repoRoot || process.cwd()));
  }
  if (!MODES.has(report.mode)) errors.push('mode must be existing, proposed, greenfield, or compare');
  if (!DEPTHS.has(report.depth)) errors.push('depth must be focused, standard, or deep');
  if (typeof report.scope !== 'string' || !report.scope.trim()) errors.push('scope must be a non-empty string');
  if (report.schemaVersion !== 1) errors.push('schemaVersion must be 1');

  if (options.mode && report.mode !== options.mode) errors.push('report mode does not match expected mode ' + options.mode);
  if (options.depth && report.depth !== options.depth) errors.push('report depth does not match expected depth ' + options.depth);

  for (const field of ['inspectedFiles', 'uninspectedFiles', 'findings', 'unknowns', 'diagrams']) {
    if (!Array.isArray(report[field])) errors.push(field + ' must be an array');
  }
  if (errors.some((error) => /must be an array/.test(error))) return errors;

  const inspected = new Set();
  const inspectedCanonical = new Set();
  const inspectedIdentities = new Set();
  const uninspected = new Set();
  const uninspectedCanonical = new Set();
  const uninspectedIdentities = new Set();

  function checkFileList(values, label, destination, canonicalDestination, identityDestination) {
    for (const value of values) {
      try {
        const resolved = resolveRepoFile(repoRoot, value);
        if (destination.has(resolved.normalized) ||
            canonicalDestination.has(resolved.canonical) ||
            identityDestination.has(resolved.identity)) {
          errors.push(label + ' contains duplicate path: ' + resolved.normalized);
        }
        destination.add(resolved.normalized);
        canonicalDestination.add(resolved.canonical);
        identityDestination.add(resolved.identity);
      } catch (error) {
        errors.push(label + ': ' + error.message);
      }
    }
  }

  checkFileList(report.inspectedFiles, 'inspectedFiles', inspected, inspectedCanonical, inspectedIdentities);
  checkFileList(report.uninspectedFiles, 'uninspectedFiles', uninspected, uninspectedCanonical, uninspectedIdentities);
  // An empty report (zero inspected, zero findings, zero
  // unknowns) used to pass in existing/proposed/compare: a
  // review that inspected nothing is incomplete, not clean,
  // at every depth. Greenfield may inspect zero files only
  // via the conversationBrief path, judged in the design
  // validator below.
  if (MODES.has(report.mode) && report.mode !== 'greenfield' &&
      inspected.size === 0) {
    errors.push('inspectedFiles must contain at least one ' +
      'inspected file in ' + report.mode + ' mode (zero ' +
      'inspected is incomplete, not clean)');
  }
  for (const file of inspected) {
    if (uninspected.has(file)) errors.push('path is both inspected and uninspected: ' + file);
  }
  for (const file of inspectedCanonical) {
    if (uninspectedCanonical.has(file) && !uninspected.has(file)) {
      errors.push('path is both inspected and uninspected: ' + file);
    }
  }
  for (const identity of inspectedIdentities) {
    if (uninspectedIdentities.has(identity)) {
      errors.push('same file is both inspected and uninspected (alias or hardlink)');
      break;
    }
  }


  const forbiddenScopes = [];
  for (const forbiddenPath of options.mustNotInspect || []) {
    try {
      const forbidden = normalizeConstraint(forbiddenPath);
      const forbiddenAbsolute = path.resolve(repoRoot, ...forbidden.split('/'));
      if (!inside(repoRoot, forbiddenAbsolute)) throw new Error('scope path escapes the repository: ' + forbiddenPath);
      let forbiddenCanonical = forbidden;
      try {
        forbiddenCanonical = path.relative(repoRoot, fs.realpathSync(forbiddenAbsolute)).split(path.sep).join('/');
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
      const forbiddenIdentities = new Set();
      const visitedDirectories = new Set();
      let forbiddenWalkCapped = false;
      let forbiddenWalkEntries = 0;
      const capForbiddenWalk = () => {
        if (!forbiddenWalkCapped) {
          forbiddenWalkCapped = true;
          errors.push('must-not-inspect: forbidden scope too large to verify: ' + forbidden);
        }
      };
      const collectIdentities = (absolute, depth = 0) => {
        if (depth > 32 || forbiddenIdentities.size > 50000 ||
            visitedDirectories.size > 50000 || forbiddenWalkEntries > 50000) {
          capForbiddenWalk();
          return;
        }
        let stat;
        try { stat = fs.lstatSync(absolute); } catch (error) {
          if (error.code !== 'ENOENT') {
            errors.push('must-not-inspect: cannot inspect forbidden path ' + absolute);
          }
          return;
        }
        if (stat.isSymbolicLink()) {
          try {
            const real = fs.realpathSync(absolute);
            stat = fs.statSync(real);
            if (!inside(repoRoot, real)) {
              if (stat.isFile()) forbiddenIdentities.add(stat.dev + ':' + stat.ino);
              else if (stat.isDirectory()) {
                const collectOutside = (dir, depth) => {
                  // Fail closed: an outside tree past the depth/entry caps
                  // cannot be fully identity-checked, so report it instead
                  // of silently collecting a partial identity set.
                  if (depth > 6 || forbiddenIdentities.size > 50000 ||
                      forbiddenWalkEntries > 50000) {
                    capForbiddenWalk();
                    return;
                  }
                  let names;
                  try { names = fs.readdirSync(dir); } catch { capForbiddenWalk(); return; }
                  for (const name of names) {
                    forbiddenWalkEntries += 1;
                    if (forbiddenWalkEntries > 50000) { capForbiddenWalk(); return; }
                    const child = path.join(dir, name);
                    let childStat;
                    try { childStat = fs.statSync(child); } catch { continue; }
                    if (childStat.isFile()) forbiddenIdentities.add(childStat.dev + ':' + childStat.ino);
                    else if (childStat.isDirectory()) collectOutside(child, depth + 1);
                    if (forbiddenWalkCapped) return;
                  }
                };
                collectOutside(real, 0);
              }
              return;
            }
            absolute = real;
          } catch { return; }
        }
        if (stat.isFile()) { forbiddenIdentities.add(stat.dev + ':' + stat.ino); return; }
        if (!stat.isDirectory()) return;
        const directoryIdentity = stat.dev + ':' + stat.ino;
        if (visitedDirectories.has(directoryIdentity)) return;
        visitedDirectories.add(directoryIdentity);
        let names;
        try { names = fs.readdirSync(absolute); } catch {
          errors.push('must-not-inspect: cannot read forbidden directory ' + absolute);
          return;
        }
        for (const name of names) {
          forbiddenWalkEntries += 1;
          if (forbiddenWalkEntries > 50000) { capForbiddenWalk(); return; }
          collectIdentities(path.join(absolute, name), depth + 1);
          if (forbiddenWalkCapped) return;
        }
      };
      collectIdentities(forbiddenAbsolute);
      forbiddenScopes.push({ forbidden, forbiddenCanonical, forbiddenIdentities });
    } catch (error) {
      errors.push('must-not-inspect: ' + error.message);
    }
  }
  const isForbiddenSource = (resolved) => forbiddenScopes.some((scope) =>
    resolved.normalized === scope.forbidden ||
    resolved.normalized.startsWith(scope.forbidden + '/') ||
    resolved.canonical === scope.forbiddenCanonical ||
    resolved.canonical.startsWith(scope.forbiddenCanonical + '/') ||
    scope.forbiddenIdentities.has(resolved.identity));

  if (report.mode !== 'greenfield') {
    for (const rel of new Set([...inspected, ...inspectedCanonical])) {
      const segments = rel.toLowerCase().split('/');
      const tokens = segments.join('/').replace(/\.[^.]+$/, '')
        .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
        .replace(/([A-Z]+)([A-Z][a-z])/g, '$1-$2').toLowerCase()
        .split(/[^a-z0-9]+/).filter(Boolean)
        .map((token) => token.replace(/\d+$/, '').replace(/s$/, ''));
      const designDoc = /\.(md|mdx|rst|adoc|txt)$/i.test(rel) &&
        credentialTokens(path.posix.basename(rel)).some((token) =>
          ['design', 'architecture', 'policy', 'management', 'rotation',
           'service', 'cloud', 'control', 'store', 'network'].includes(token));
      let hardlinked = false;
      try { hardlinked = (report.mode === 'proposed' || report.mode === 'compare') && fs.statSync(path.join(repoRoot, rel)).nlink !== 1; } catch { /* elsewhere */ }
      if (hardlinked || isCredentialPath(rel) ||
          segments.some((segment) => ['secrets', 'secret', 'private', 'credentials',
            'credential', '.aws', '.ssh', '.gnupg', '.kube'].includes(segment) ||
            segment.startsWith('.env') || segment.startsWith('.secret')) ||
          (!designDoc && tokens.some((token) => ['token', 'secret', 'credential', 'password',
            'private', 'apikey', 'vault', 'passwd', 'keystore', 'npmrc', 'netrc'].includes(token))) ||
          /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.|$)/i.test(rel) ||
          /\.(p12|pfx|keystore|jks)$/i.test(rel) ||
          /(^|\/)\.?(service-account|kubeconfig|npmrc|netrc|pgpass|dockercfg|boto|pypirc)(\.|$)/i.test(rel) || segments.some((segment) => segment.startsWith('.hidden')) ||
          (report.mode === 'proposed' &&
            ((report.depth === 'standard' && segments.length > 2 &&
              !/^(product[-_ ]?brief|prd|brief|requirements?|readme|overview|constraints?)([-_ ].*)?\.(md|mdx|rst|adoc|txt|pdf)$/i
                .test(path.posix.basename(rel))) ||
             !/\.(md|mdx|rst|adoc|txt|pdf|ya?ml|json|mmd|puml|drawio)$/i.test(rel) ||
             segments.some((segment) => ['src', 'source', 'config', 'data',
               'node_modules', 'vendor', 'fixtures', 'test', 'tests', 'examples',
               'archive', 'generated', 'internal', 'demo', 'fixture', 'deploy',
               'terraform', 'workers', 'integrations', 'dist', 'build', 'coverage',
               'tmp', 'old', 'e2e', 'out', 'target'].includes(segment) ||
               segment.startsWith('.')) ||
             tokens.some((token) => ['runbook', 'guide', 'changelog', 'config'].includes(token)) ||
             (/\.(json|ya?ml)$/i.test(rel) &&
              !/^(openapi|asyncapi|api[-_ ]?(spec|contract)|data[-_ ]?model|schema)([-_ .].*)?\.(ya?ml|json)$/i
                .test(path.posix.basename(rel)) &&
              !segments.some((segment) => ['contracts', 'schemas', 'data-model',
                'data-models', 'openapi', 'asyncapi', 'api-spec', 'api-specs']
                .includes(segment.replace(/_/g, '-')))))) ||
          (!designDoc && tokens.some((token, index) => token === 'api' && tokens[index + 1] === 'key')) ||
          /\.(pem|key|env)$/i.test(rel)) {
        errors.push('inspected file is credential-like, hardlinked, or out of scope: ' + rel);
      }
    }
  }
  if (report.mode !== 'greenfield' && report.design !== undefined) {
    // A design object outside greenfield was allowed at the
    // top level and never validated: reject it instead of
    // silently ignoring unvalidated architecture claims.
    errors.push('design is only allowed in greenfield mode; ' +
      'remove it or use mode greenfield');
  }
  if (report.mode === 'greenfield') {
    validateGreenfieldDesign(report.design, {
      repoRoot, inspected, inspectedCanonical, inspectedIdentities,
      uninspected, uninspectedCanonical, uninspectedIdentities,
      isForbiddenSource,
      findings: report.findings, unknowns: report.unknowns, depth: report.depth,
    }, errors);
  }

  for (const required of options.mustInspect || []) {
    try {
      const resolved = resolveRepoFile(repoRoot, required);
      if (!inspected.has(resolved.normalized) &&
          !inspectedCanonical.has(resolved.canonical) &&
          !inspectedIdentities.has(resolved.identity)) {
        errors.push('required path was not inspected: ' + resolved.normalized);
      }
    } catch (error) {
      errors.push('must-inspect: ' + error.message);
    }
  }

  for (const scope of forbiddenScopes) {
    const match = [...inspected].find((file) =>
        file === scope.forbidden || file.startsWith(scope.forbidden + '/')) ||
      [...inspectedCanonical].find((file) =>
        file === scope.forbiddenCanonical || file.startsWith(scope.forbiddenCanonical + '/')) ||
      ([...inspectedIdentities].some((identity) => scope.forbiddenIdentities.has(identity))
        ? scope.forbidden + ' (same file via alias or hardlink)' : null);
    if (match) errors.push('out-of-scope path was inspected: ' + match + ' (blocked by ' + scope.forbidden + ')');
  }

  const findingIds = new Set();
  report.findings.forEach((finding, index) => {
    const label = 'findings[' + index + ']';
    if (!finding || typeof finding !== 'object' || Array.isArray(finding)) {
      errors.push(label + ' must be an object');
      return;
    }
    if (typeof finding.id === 'string' && finding.id.trim()) {
      const findingKey = finding.id.trim().toLowerCase();
      if (findingIds.has(findingKey)) {
        errors.push(label + '.id duplicates another finding id: ' + finding.id);
      }
      findingIds.add(findingKey);
    }
    errors.push(...unknownKeyErrors(finding,
      ['id', 'category', 'title', 'observation', 'impact',
        'qualityAttribute', 'recommendation', 'tradeoffs',
        'validation', 'status', 'severity', 'confidence',
        'classification', 'sources', 'supportingObservations',
        'assumption', 'unknownReason', 'resolution',
        'acceptanceRationale', 'owner'], label));
    for (const field of ['id', 'category', 'title', 'observation', 'impact', 'qualityAttribute', 'recommendation', 'tradeoffs', 'validation', 'status']) {
      if (typeof finding[field] !== 'string' || !finding[field].trim()) errors.push(label + '.' + field + ' is required');
    }
    if (!SEVERITIES.has(finding.severity)) errors.push(label + '.severity is invalid');
    if (!CONFIDENCES.has(finding.confidence)) errors.push(label + '.confidence is invalid');
    if (!CLASSIFICATIONS.has(finding.classification)) errors.push(label + '.classification is invalid');
    if (!['open', 'resolved', 'closed', 'fixed', 'accepted', 'deferred'].includes(finding.status)) {
      errors.push(label + '.status is invalid');
    }
    if (!Array.isArray(finding.sources) || finding.sources.length === 0) {
      errors.push(label + '.sources must contain at least one evidence reference');
      return;
    }

    if (['resolved', 'closed', 'fixed'].includes(finding.status) &&
        !isEvidenceReference(finding.resolution)) {
      errors.push(label + '.resolution must cite a file, test, or URL for resolved/closed/fixed findings');
    }
    if (finding.status === 'accepted' &&
        (typeof finding.acceptanceRationale !== 'string' || !finding.acceptanceRationale.trim() ||
         typeof finding.owner !== 'string' || !finding.owner.trim())) {
      errors.push(label + '.acceptanceRationale and .owner are required for accepted findings');
    }
    if (finding.classification === 'inferred' &&
        !nonEmptyStringArray(finding.supportingObservations)) {
      errors.push(label + ' inferred finding needs supportingObservations');
    }
    if (finding.classification === 'assumed' &&
        (typeof finding.assumption !== 'string' || !finding.assumption.trim())) {
      errors.push(label + ' assumed finding needs a disclosed assumption');
    }
    if (finding.classification === 'unknown' &&
        (typeof finding.unknownReason !== 'string' || !finding.unknownReason.trim())) {
      errors.push(label + ' unknown finding needs unknownReason');
    }

    finding.sources.forEach((source, sourceIndex) => {
      const sourceLabel = label + '.sources[' + sourceIndex + ']';
      if (isPlainObject(source)) {
        errors.push(...unknownKeyErrors(source,
          ['path', 'line', 'heading', 'page', 'node'], sourceLabel));
      }
      if (!source || typeof source !== 'object' || typeof source.path !== 'string') {
        errors.push(sourceLabel + ' needs a repository-relative path');
        return;
      }
      try {
        const resolved = resolveRepoFile(repoRoot, source.path);
        if (isForbiddenSource(resolved)) {
          errors.push(sourceLabel + ' is in must-not-inspect scope: ' + resolved.normalized);
        }
        const sourceInspected = inspected.has(resolved.normalized) ||
          inspectedCanonical.has(resolved.canonical) ||
          inspectedIdentities.has(resolved.identity);
        const sourceDeclaredUninspected = uninspected.has(resolved.normalized) ||
          uninspectedCanonical.has(resolved.canonical) ||
          uninspectedIdentities.has(resolved.identity);
        if (finding.classification === 'verified' && !sourceInspected) {
          errors.push(sourceLabel + ' is verified but its file is not in inspectedFiles: ' + resolved.normalized);
        }
        if (finding.classification !== 'verified' && !sourceInspected && !sourceDeclaredUninspected) {
          errors.push(sourceLabel + ' must be declared in inspectedFiles or uninspectedFiles: ' + resolved.normalized);
        }
        validateSourceLocation(resolved, source, sourceLabel, errors, true, report.mode);
      } catch (error) {
        errors.push(sourceLabel + ': ' + error.message);
      }
    });
  });

  report.unknowns.forEach((unknown, index) => {
    if (isPlainObject(unknown)) {
      errors.push(...unknownKeyErrors(unknown,
        ['topic', 'reason', 'impact', 'nextStep', 'blocking'],
        'unknowns[' + index + ']'));
    }
    if (!unknown || typeof unknown !== 'object' ||
        typeof unknown.reason !== 'string' || !unknown.reason.trim() ||
        typeof unknown.topic !== 'string' || !unknown.topic.trim()) {
      errors.push('unknowns[' + index + '] must include a topic and a reason');
    }
    if (unknown && unknown.blocking !== undefined && typeof unknown.blocking !== 'boolean') {
      errors.push('unknowns[' + index + '].blocking must be a boolean');
    }
  });

  report.diagrams.forEach((diagram, index) => {
    if (isPlainObject(diagram)) {
      errors.push(...unknownKeyErrors(diagram,
        ['type', 'mermaid', 'title'], 'diagrams[' + index + ']'));
    }
    if (!diagram || typeof diagram !== 'object' ||
        typeof diagram.type !== 'string' || !diagram.type.trim() || typeof diagram.mermaid !== 'string' ||
        !diagram.mermaid.trim()) {
      errors.push('diagrams[' + index + '] must include type and Mermaid source');
    }
  });

  return errors;
}

const USAGE = 'Usage: node scripts/validate-system-design-report.js ' +
  '--repo <repository> --report <evidence.json> ' +
  '[--mode existing|proposed|greenfield|compare] ' +
  '[--depth focused|standard|deep] [--must-inspect <path>] ' +
  '[--must-not-inspect <path-or-directory>]';

function parseArgs(argv) {
  // argv is process.argv-shaped (node, script, ...flags) for
  // compatibility; flags go through the shared CLI convention.
  if (hasUnknownFlag(argv.slice(2),
      ['--repo', '--report', '--mode', '--depth',
        '--must-inspect', '--must-not-inspect'])) {
    const options = { mustInspect: [], mustNotInspect: [] };
    options.exitCode = 64;
    console.error(USAGE);
    return options;
  }
  const gated = cliGate(argv.slice(2), {
    valueFlags: ['--repo', '--report', '--mode', '--depth',
      '--must-inspect', '--must-not-inspect'],
    repeatable: ['--must-inspect', '--must-not-inspect'],
  }, USAGE);
  if (gated.exitCode !== undefined) {
    const options = { mustInspect: [], mustNotInspect: [] };
    options.exitCode = gated.exitCode;
    return options;
  }
  const options = { mustInspect: [], mustNotInspect: [] };
  const args = gated.args;
  for (let index = 0; index < args.length; index += 1) {
    const name = args[index];
    const value = args[index + 1];
    if (name === '--repo') { options.repoRoot = value; index += 1; }
    else if (name === '--report') { options.reportPath = value; index += 1; }
    else if (name === '--mode') { options.mode = value; index += 1; }
    else if (name === '--depth') { options.depth = value; index += 1; }
    else if (name === '--must-inspect') { options.mustInspect.push(value); index += 1; }
    else if (name === '--must-not-inspect') { options.mustNotInspect.push(value); index += 1; }
    else throw new Invalid('unknown argument (redacted)');
  }
  return options;
}

function selfTest() {
  const checks = [
    ['rejects an invalid report',
      validateReport({ mode: 'bogus', depth: 'standard' }).length > 0],
    ['rejects an escaping scope path', (() => {
      try { normalizeConstraint('../outside'); return false; } catch (_) { return true; }
    })()],
  ];
  const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length) {
    console.error('validate-system-design-report self-test FAILED: ' + failed.join('; '));
    return 1;
  }
  console.log('validate-system-design-report self-test: ok (' + checks.length + ' checks)');
  return 0;
}

function main(argv = process.argv) {
  if (argv.length === 3 && argv[2] === '--self-test') return selfTest();
  let options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    console.error('validate-system-design-report: ' + error.message);
    return 64;
  }
  if (options.exitCode !== undefined) return options.exitCode;
  if (!options.repoRoot || !options.reportPath) {
    console.error('Both --repo and --report are required. ' +
      'Use --help for usage.');
    return 64;
  }
  const reportPath = path.resolve(options.reportPath);
  let report;
  try {
    const stat = fs.lstatSync(reportPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Invalid('--report must be a regular file: ' + reportPath);
    }
    if (stat.size > MAX_REPORT_BYTES) {
      throw new Invalid('--report exceeds size cap: ' + reportPath);
    }
    report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  } catch (error) {
    console.error('validate-system-design-report: invalid: ' +
      (error instanceof Invalid ? error.message
        : 'cannot read/parse --report: ' + reportPath));
    return 64;
  }
  let errors;
  try {
    errors = validateReport(report, options);
  } catch (error) {
    if (error instanceof Invalid) {
      console.error('validate-system-design-report: invalid: ' +
        error.message);
      return 64;
    }
    throw error;
  }
  if (errors.length) {
    console.error('System Design report validation failed:');
    for (const error of errors) console.error('- ' + error);
    return 1;
  }

  console.log('System Design report validation passed.');
  console.log('- Mode: ' + report.mode);
  console.log('- Depth: ' + report.depth);
  console.log('- Inspected files: ' + report.inspectedFiles.length);
  console.log('- Findings: ' + report.findings.length);
  console.log('- Unknowns: ' + report.unknowns.length);
  return 0;
}

if (require.main === module) {
  try {
    process.exitCode = main();
  } catch (error) {
    console.error(error.message || error);
    process.exitCode = 64;
  }
}

module.exports = { main, parseArgs, normalizeConstraint, countPhysicalLines, resolveRepoFile, validateReport, validateGreenfieldDesign, Invalid };
