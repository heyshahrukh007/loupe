#!/usr/bin/env node
'use strict';

// Semgrep tripwire generator (docs/scanner-leads-fp-loop.md).
//
//   node scripts/semgrep-tripwire.js --findings .loupe/findings.json \
//     --category injection --id loupe-no-eval-user-input \
//     --pattern 'eval($X)' --message 'eval on traced user input' \
//     --languages javascript,typescript --cwe CWE-94 \
//     --positive 'eval(req.query.code);' \
//     --negative 'eval("1 + 1"); // constant, traced safe' \
//     --out-dir .semgrep/loupe [--force]
//   node scripts/semgrep-tripwire.js --self-test
//
// When the same confirmed finding class recurs, a tripwire rule makes
// the next instance cheap to catch. The target opts in: Loupe only
// emits the rule YAML plus positive/negative fixtures — it never runs
// Semgrep, never bundles it, and the rule is a lead generator for the
// user's own CI, not a Loupe core check. A tripwire hit still goes
// through scanner-lead triage; a clean tripwire run proves only that
// this one pattern was absent (canary it like any scanner).
//
// Recurrence is enforced, not asserted: --findings must contain at
// least two confirmed/conditional findings in --category (one instance
// is a fix, not a pattern). The pattern itself is supplied by the
// human/agent who traced the class — Loupe does not invent a pattern
// from prose. Generated YAML is shape-checked here by string structure
// (zero dependencies, no YAML parser); run `semgrep --validate` in
// your own CI before relying on it.
//
// Exit codes: 0 generated, 10 not recurring yet (incomplete evidence
// for a tripwire), 64 invalid usage/input or refused output.

const fs = require('node:fs');
const path = require('node:path');
const { loadFindings, verdictOf, CWE_ID } = require('./findings');
// CWE ids are allocated well under 2000; a larger number is
// a typo or an invented id, not a weakness class a tripwire
// can cite. Range-sanity only: existence of a specific id
// inside the range is the reviewer's trace, not this check.
const CWE_MAX = 2000;
function cweInRange(value) {
  const match = /^CWE-(\d+)$/.exec(String(value || ''));
  return Boolean(match) && Number(match[1]) >= 1 &&
    Number(match[1]) <= CWE_MAX;
}
const { CONTROL_OR_BIDI, writeGuarded, cliGate,
  symlinkedRoot, isSecretShapedUrlSegment,
  credentialValueRedacts } = require('./lib');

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

const LANGUAGES = new Set([
  'javascript', 'typescript', 'python', 'go', 'java', 'ruby', 'php',
  'c', 'cpp', 'csharp', 'rust', 'generic', 'kotlin', 'swift',
  'scala', 'html',
]);
const COMMENT_PREFIX = {
  javascript: '//', typescript: '//', go: '//', java: '//', php: '//',
  c: '//', cpp: '//', csharp: '//', rust: '//', kotlin: '//',
  swift: '//', scala: '//',
  python: '#', ruby: '#', generic: '#',
};
const EXTENSION = {
  javascript: 'js', typescript: 'ts', python: 'py', go: 'go',
  java: 'java', ruby: 'rb', php: 'php', c: 'c', cpp: 'cpp',
  csharp: 'cs', rust: 'rs', generic: 'txt', kotlin: 'kt',
  swift: 'swift', scala: 'scala', html: 'html',
};
function annotationFor(language, kind, id) {
  if (language === 'html') {
    return '<!-- ' + kind + ': ' + id + ' -->';
  }
  return (COMMENT_PREFIX[language] || '#') + ' ' + kind +
    ': ' + id;
}
// Duplicate languages dedupe (order preserved); unknown or
// alias spellings (js, py, JavaScript, regex) are invalid,
// never generated with a guessed fixture shape.
function normalizeLanguages(languages) {
  if (!Array.isArray(languages)) return null;
  const deduped = [...new Set(languages)];
  if (!deduped.length ||
      deduped.some((language) => !LANGUAGES.has(language))) {
    return null;
  }
  return deduped;
}
const SEVERITIES = new Set(['ERROR', 'WARNING', 'INFO']);
const RULE_ID = /^[a-z][a-z0-9-]{2,80}$/;
// A finding id (or rule id) that is itself secret-shaped
// (sk-live-..., ghp_..., AKIA..., a JWT) must never be
// echoed into the generated YAML metadata, the fixture
// annotations, or an error message: it is rejected with
// the value redacted. Ordinary slugs (F-1, AUTH-001,
// loupe-no-eval-user-input) are unaffected.
const SECRET_SHAPED_ID =
  /(?:^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}$|^(?:sk|rk)[-_](?:live|test)[-_][A-Za-z0-9_-]{8,}$|^sk-ant-[A-Za-z0-9_-]{20,}$|^sk-(?:proj-)?[A-Za-z0-9_-]{32,}$|^gh[pousr]_[A-Za-z0-9]{20,}$|^github_pat_[A-Za-z0-9_]{22,}$|^(?:AKIA|ASIA)[0-9A-Z]{16}$|^xox[baprs]-[A-Za-z0-9-]{10,}$|^AIza[0-9A-Za-z_-]{35}$|^glpat-[A-Za-z0-9_-]{20,}$|^npm_[A-Za-z0-9]{20,}$|^pypi-[A-Za-z0-9_-]{20,}$|^hf_[A-Za-z0-9]{16,}$|^SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$)/;
function isSecretShapedId(id) {
  return typeof id === 'string' && SECRET_SHAPED_ID.test(id);
}
// A secret-shaped value anywhere in the message, pattern,
// or a fixture (a live key pasted into the rule text, a
// credential assignment in the canary) must never ride
// into generated YAML or fixture files: rejected with the
// value redacted, exactly like a secret-shaped id. Use a
// placeholder in the fixture/pattern instead. Ordinary
// code (eval($X), token = getToken(), "Bearer token
// expiry") carries no credential and stays valid.
const SECRET_SHAPED_TEXT =
  /(?:\b(?:sk|rk)[-_](?:live|test)[-_][A-Za-z0-9_-]{8,}\b|\bsk-ant-[A-Za-z0-9_-]{20,}\b|\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bglpat-[A-Za-z0-9_-]{20,}\b|\bnpm_[A-Za-z0-9]{20,}\b|\bpypi-[A-Za-z0-9_-]{20,}\b|\bhf_[A-Za-z0-9]{16,}\b|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b|\bwhsec_[A-Za-z0-9_-]{16,}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|[a-z][a-z0-9+.-]*:\/\/[^\s/@:]+:[^\s/@]{4,}@)/i;
function isSecretShapedText(value) {
  if (typeof value !== 'string') return false;
  if (SECRET_SHAPED_TEXT.test(value)) return true;
  if (/\b(?:phpsessid|jsessionid|sessid|sessionid|connect\.sid)\s*=\s*[^\s;"']{8,}/i
      .test(value)) return true;
  // Name judgement is by credential name TOKENS (shared
  // lib rule), never substring: author:/tokenize: beside
  // a secret-shaped value is prose, while myToken,
  // access_token, secretName=<secret>, and signing key:
  // <secret> carry the credential (PR #19 r4 SHOULD 6).
  // Weak names need a secret-shaped value, so state:
  // California, code: NotFound404, auth: enabled123, and
  // token: required stay valid; strong names reject
  // short values too (otp: 123456, token: abc1234).
  const secretShaped = (candidate) =>
    candidate.length >= 8 &&
    !/^(?:required|documented|redacted|placeholder|example|enabled|disabled|active|pending)\d*$/i
      .test(candidate) &&
    !/^[A-Z][a-z]+$/.test(candidate) &&
    (/[0-9]/.test(candidate) ||
     (/[a-z]/.test(candidate) && /[A-Z]/.test(candidate)) ||
     candidate.length >= 16);
  const decodeName = (raw) => raw.replace(
    /%([0-9A-Fa-f]{2})/g, (match, hex) => {
      const char = String.fromCharCode(parseInt(hex, 16));
      return /[A-Za-z0-9_-]/.test(char) ? char : match;
    });
  // Credential assignment with a literal value:
  // token = "abc123...", password: '...'.
  for (const match of value.matchAll(
      /\b([A-Za-z][A-Za-z0-9_-]*)["'`]?\s*(?:=>|:=|[:=])\s*["'`]([^"'`\s]{3,})["'`]/g)) {
    if (credentialValueRedacts(match[1], match[2],
        { pair: true })) return true;
  }
  // XML credential element: <token><v></token>.
  for (const match of value.matchAll(
      /<([A-Za-z][A-Za-z0-9_-]*)>([^<]{3,})<\/\1>/g)) {
    if (credentialValueRedacts(match[1], match[2].trim(),
        { pair: true })) return true;
  }
  // Unquoted and residual spellings: token: <v>,
  // token=<v>, token is <v>, token=><v>, token%3D<v>,
  // %74oken=<v>, token\<v>, token -> <v>, token|<v>.
  // The exotic separators (|, \, ->) need a secret-shaped
  // value, so a union type (token | string) stays valid.
  for (const match of value.matchAll(
      /(?<![A-Za-z0-9_%-])((?:%(?!25(?:3[dD]|2[fF])|3[dD]|2[fF]|3[bB])[0-9A-Fa-f]{2}|[A-Za-z][A-Za-z0-9_-]*))["'`]?\s*(=>|:=|->|[:=|\\]|\bis\b|(?:%25(?:3[dD]|2[fF])|%3[dD]|%2[fF]))\s*["'`]?([A-Za-z0-9_~+\/=-]{3,})(?![A-Za-z0-9_~+\/=-])(?!\s*\()/gi)) {
    const name = decodeName(match[1]);
    const separator = match[2];
    if (['|', '\\', '->'].includes(separator) &&
        !secretShaped(match[3])) continue;
    if (credentialValueRedacts(name, match[3],
        { pair: true })) return true;
  }
  // URL credential segments (/token/<v>) and bare
  // token-shaped segments (/<v>) must not emit either;
  // terminal routes (/auth/callback), dated report files,
  // and a 40-hex SHA segment stay valid via the shared
  // lib judgement.
  for (const chunk of value.split(/[\s"'`()]+/)) {
    if (!chunk.includes('/')) continue;
    const segments = chunk.split('/');
    for (let i = 0; i < segments.length; i += 1) {
      const segment = segments[i]
        .replace(/[.,;:!?|*~]+$/, '');
      if (isSecretShapedUrlSegment(segment)) return true;
      if (i > 0 &&
          credentialValueRedacts(segments[i - 1], segment)) {
        return true;
      }
    }
  }
  for (const match of value.matchAll(
      /[?&#;]([A-Za-z][A-Za-z0-9_-]*)=([A-Za-z0-9_~+\/=-]{3,})/g)) {
    if (credentialValueRedacts(match[1], match[2],
        { pair: true })) return true;
  }
  if (/(?:^|[\s"'(=])\/\/[^\s/@:]+:[^\s/@]{4,}@/.test(value)) {
    return true;
  }
  // Bearer/Basic/Token/ApiKey/Digest credential token
  // (Authorization: Token <v>); prose words exempt, and
  // the non-Bearer forms need a secret-shaped value.
  for (const match of value.matchAll(
      /\b(Bearer|Basic|Token|ApiKey|Digest)\s+([A-Za-z0-9._~+\/=-]{8,})/gi)) {
    if (/^(?:authentication|authorization|credentials?|security|scheme|header|challenge|token|session|validation|verification|expiry|rotation|handling|management|required|refresh)$/i
        .test(match[2])) continue;
    if (/^(?:Bearer|Basic)$/i.test(match[1])
        ? match[2].length >= 12
        : secretShaped(match[2])) return true;
  }
  return false;
}
// Known finding categories: the review-pack domains plus the
// insecure-defaults corpus categories. An unknown category can
// never match recurring findings, so a tripwire for it would
// generate a rule no recurrence evidence supports — invalid,
// never silently generated. Extra input fields are likewise
// invalid: a smuggled metadata/pattern key must not ride into
// the generated YAML unexamined.
const CATEGORIES = new Set([
  'authz', 'injection', 'transport', 'dos', 'business-logic',
  'api-surface', 'frontend', 'supply-config',
  'insecure-defaults', 'integrations', 'privacy-ops',
  'assurance', 'advanced', 'reliability', 'other',
  'auth-open-by-default', 'cookie-session-defaults',
  'cors-wildcard', 'debug-and-dev-bypass',
  'env-fallback-secrets', 'hardcoded-default-secrets',
  'mongo-mcp-permissive-defaults', 'network-bind-exposure',
  'registration-privilege-defaults',
  'security-controls-disabled', 'tls-verification-off',
]);
const INPUT_FIELDS = new Set([
  'id', 'category', 'pattern', 'message', 'languages',
  'severity', 'cwe', 'positive', 'negative', 'findingIds',
]);

// Double-quoted JSON strings are valid YAML scalars; quoting every
// free-text value this way makes YAML injection through a hostile
// pattern/message structurally impossible (no newlines can escape).
function yamlString(value) {
  return JSON.stringify(String(value));
}

// Strip comments (including HTML comments), ruleid/ok
// annotations, and string literals: what remains must be
// code. An HTML-comment-only fixture (<!-- eval(x) -->) or a
// string-literal-only fixture ("eval(x)") executes nothing
// and canaries nothing.
function fixtureHasCode(text) {
  const stripped = String(text)
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .split('\n')
    .map((line) => line
      .replace(/^\s*(\/\/|#|--)\s*(ruleid|ok|todoruleid)\s*:.*$/i, '')
      .replace(/^\s*(\/\/|#).*$/, ''))
    .join('\n')
    .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g,
      ' ')
    .trim();
  return /[A-Za-z0-9_$]/.test(stripped);
}

function validateTripwireInput(input) {
  const errors = [];
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return ['tripwire input must be an object'];
  }
  // Unknown field names may be secret-shaped: count, not echo.
  const unknownFields = Object.keys(input)
    .filter((key) => !INPUT_FIELDS.has(key));
  if (unknownFields.length) {
    errors.push(unknownFields.length + ' unknown field(s) ' +
      '(names redacted); tripwire input fields are ' +
      [...INPUT_FIELDS].join(', '));
  }
  if (!RULE_ID.test(input.id || '')) {
    errors.push('--id must be a lowercase slug (a-z, 0-9, -)');
  } else if (isSecretShapedId(input.id)) {
    errors.push('--id is secret-shaped (value redacted); ' +
      'a rule id must not be a credential');
  }
  // Category is echoed into YAML metadata and matched against
  // findings: it must be a known category (an unknown one can
  // never recur), bounded, no control/bidi.
  if (typeof input.category !== 'string' ||
      !CATEGORIES.has(input.category)) {
    errors.push('--category must be a known category (' +
      [...CATEGORIES].join(', ') + '); unknown categories ' +
      'cannot match recurring findings');
  }
  for (const field of ['pattern', 'message', 'positive', 'negative']) {
    const value = input[field];
    // Multiline patterns and tabbed fixtures are ordinary code:
    // newline/tab (and CRLF) are allowed there, every other
    // control/bidi character is still refused. The message is a
    // single-line scalar and stays strict.
    const checked = typeof value === 'string' && field !== 'message'
      ? value.replace(/\r\n/g, '\n').replace(/[\n\t]/g, '')
      : value;
    if (typeof value !== 'string' || !value.trim() ||
        value.length > 2000 || CONTROL_OR_BIDI.test(checked)) {
      errors.push('--' + field + ' must be a non-empty string <=2000 chars ' +
        'without control/bidi characters' +
        (field === 'message' ? '' : ' (newline/tab allowed)'));
    }
  }
  // A literal "undefined"/"null" pattern or message is the
  // rendered form of a missing value, never a traced pattern.
  for (const field of ['pattern', 'message']) {
    if (typeof input[field] === 'string' &&
        ['undefined', 'null'].includes(input[field].trim())) {
      errors.push('--' + field + ' must not be the literal ' +
        '"undefined"/"null" (a missing value rendered as text)');
    }
  }
  if (typeof input.pattern === 'string' &&
      /^\s*(?:patterns|pattern-either|pattern-not|metavariable-regex)\s*:/m
        .test(input.pattern)) {
    errors.push('--pattern is a single Semgrep pattern, not a YAML block; ' +
      'complex rules are written by hand, not generated');
  }
  if (!normalizeLanguages(input.languages)) {
    errors.push('--languages must be values from ' +
      [...LANGUAGES].join(', ') +
      ' (duplicates dedupe; aliases like js/py/JavaScript ' +
      'and unsupported languages like regex are invalid)');
  }
  if (!SEVERITIES.has(input.severity || 'WARNING')) {
    errors.push('--severity must be one of ' + [...SEVERITIES].join(', '));
  }
  if (input.cwe !== undefined &&
      (typeof input.cwe !== 'string' || !CWE_ID.test(input.cwe) ||
       !cweInRange(input.cwe))) {
    errors.push('--cwe must be a CWE-<n> id in range ' +
      'CWE-1..CWE-' + CWE_MAX + ' when present');
  }
  if (input.findingIds !== undefined &&
      (!Array.isArray(input.findingIds) ||
       input.findingIds.length > 1000 ||
       input.findingIds.some((id) => typeof id !== 'string' ||
         !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id)))) {
    errors.push('findingIds must be an array of finding id slugs');
  } else if (Array.isArray(input.findingIds) &&
      input.findingIds.some((id) => isSecretShapedId(id))) {
    // Count only, never the value: the id would otherwise
    // land verbatim in the YAML loupe-findings metadata.
    errors.push('findingIds contains a secret-shaped id ' +
      '(value redacted); rename the finding before ' +
      'generating a tripwire');
  } else if (Array.isArray(input.findingIds) &&
      new Set(input.findingIds).size !== input.findingIds.length) {
    errors.push('findingIds must not contain duplicates; a ' +
      'duplicated id inflates the recurrence evidence');
  }
  for (const field of ['pattern', 'message', 'positive',
    'negative']) {
    if (isSecretShapedText(input[field])) {
      errors.push('--' + field + ' contains a secret-shaped ' +
        'value (value redacted); a tripwire names the class, ' +
        'never a credential — use a placeholder');
    }
  }
  for (const field of ['positive', 'negative']) {
    if (typeof input[field] === 'string' &&
        !fixtureHasCode(input[field])) {
      errors.push('--' + field + ' fixture is annotation/comment ' +
        'only; it must contain actual code beyond a ruleid/ok ' +
        'annotation or it proves nothing');
    }
  }
  // Annotation polarity: a positive fixture carrying its own
  // `ok:` annotation (or a negative carrying `ruleid:`) would
  // teach Semgrep the opposite of what the fixture claims.
  const annotation = (text, names) => typeof text === 'string' &&
    text.split('\n').some((line) => new RegExp(
      '(?:^|//|#|--|/\\*)\\s*(?:' + names + ')\\s*:', 'i').test(line));
  if (annotation(input.positive, 'ok')) {
    errors.push('--positive fixture must not contain an ok: ' +
      'annotation; it is the should-fire example');
  }
  if (annotation(input.negative, 'ruleid|todoruleid')) {
    errors.push('--negative fixture must not contain a ruleid: ' +
      'annotation; it is the should-not-fire example');
  }
  if (input.positive && input.negative &&
      input.positive.trim() === input.negative.trim()) {
    errors.push('--positive and --negative fixtures must differ ' +
      '(a fixture pair that agrees proves nothing)');
  }
  return errors;
}

function generateTripwire(input) {
  const languages = normalizeLanguages(input && input.languages);
  if (!languages) {
    throw new Error('invalid languages: must be values from ' +
      [...LANGUAGES].join(', '));
  }
  // Full input validation is enforced here too, not only in
  // the CLI: a direct API caller passing pattern: undefined
  // (rendered as the literal pattern "undefined"), a YAML-block
  // pattern, a malformed CWE, or missing fixtures must not
  // generate a rule the CLI would have refused. The one
  // relaxation is message newlines: the message is emitted as
  // a quoted YAML scalar, so a newline in it cannot inject a
  // key and stays generate's own quoting guarantee (the CLI
  // argv surface keeps its stricter single-line rule).
  const shapeErrors = validateTripwireInput(
    input && typeof input.message === 'string'
      ? { ...input, message: input.message.replace(/\r\n|\r|\n/g, ' ') }
      : input);
  if (shapeErrors.length) {
    throw new Error('invalid tripwire input: ' +
      shapeErrors.join('; '));
  }
  const severity = input.severity || 'WARNING';
  const lines = [
    '# Loupe tripwire: generated from a confirmed recurring finding class.',
    '# Target-opt-in lead generator for your own CI. Loupe never runs',
    '# Semgrep; a hit is a scanner lead that still needs a Loupe trace,',
    '# and a clean run proves only this pattern was absent (canary it).',
    'rules:',
    '  - id: ' + input.id,
    '    languages: [' + languages.join(', ') + ']',
    '    severity: ' + severity,
    '    message: ' + yamlString(input.message),
    '    pattern: ' + yamlString(input.pattern),
    '    metadata:',
    '      loupe-tripwire: true',
    '      category: ' + yamlString(input.category || 'uncategorized'),
  ];
  if (input.cwe) lines.push('      cwe: ' + yamlString(input.cwe));
  if (input.findingIds && input.findingIds.length) {
    lines.push('      loupe-findings: ' +
      yamlString(input.findingIds.join(',')));
  }
  const yaml = lines.join('\n') + '\n';
  // Canary fixtures for EVERY language in the rule, each with
  // its own comment syntax/extension: a python+javascript rule
  // with only a .js fixture canaries half the rule.
  const fixtures = languages.map((language) => {
    const ext = EXTENSION[language] || 'txt';
    return {
      language,
      positive: annotationFor(language, 'ruleid', input.id) +
        '\n' + input.positive.trim() + '\n',
      negative: annotationFor(language, 'ok', input.id) +
        '\n' + input.negative.trim() + '\n',
      files: {
        positive: input.id + '.positive.' + ext,
        negative: input.id + '.negative.' + ext,
      },
    };
  });
  return {
    yaml,
    positive: fixtures[0].positive,
    negative: fixtures[0].negative,
    fixtures,
    files: {
      rule: input.id + '.yml',
      positive: fixtures[0].files.positive,
      negative: fixtures[0].files.negative,
    },
  };
}

// Structural shape check of generated YAML without a YAML parser:
// exactly one rule, required keys at the expected indentation, quoted
// scalars single-line, no tabs, no document markers smuggled in.
function validateTripwireYaml(yaml, id) {
  const errors = [];
  if (typeof yaml !== 'string' || !yaml.endsWith('\n')) {
    errors.push('rule YAML must be a string ending in a newline');
    return errors;
  }
  if (yaml.includes('\t')) errors.push('rule YAML must not contain tabs');
  if (/^---/m.test(yaml) || /^\.\.\./m.test(yaml)) {
    errors.push('rule YAML must not contain document markers');
  }
  const body = yaml.split('\n').filter((line) => line && !line.startsWith('#'));
  // Duplicate key lines are a parser differential (the last
  // pattern/severity/category wins in YAML): reject any key
  // that appears twice, not only a second rule id.
  const keyCounts = new Map();
  for (const line of body) {
    const key = /^(?:  - )?(\s*[a-z][a-z-]*):/.exec(line);
    if (!key) continue;
    const name = key[1].trim();
    keyCounts.set(name, (keyCounts.get(name) || 0) + 1);
  }
  for (const [name, count] of keyCounts) {
    if (count > 1) {
      errors.push('rule YAML has duplicate ' + name +
        ' lines; a duplicated key is a parser differential');
    }
  }
  // Languages must be known, non-empty, and duplicate-free:
  // [bogus], [], and [javascript, javascript] are not rules
  // Semgrep can run as written.
  const languagesLine = body.find((line) =>
    /^    languages: \[(.*)\]$/.exec(line));
  if (languagesLine) {
    const listed = /^    languages: \[(.*)\]$/
      .exec(languagesLine)[1]
      .split(',').map((entry) => entry.trim()).filter(Boolean);
    if (!listed.length ||
        listed.some((language) => !LANGUAGES.has(language)) ||
        new Set(listed).size !== listed.length) {
      errors.push('rule YAML languages must be known, ' +
        'non-empty, and duplicate-free (' +
        [...LANGUAGES].join(', ') + ')');
    }
  }
  const escapedId = String(id == null ? '' : id)
    .replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const required = [
    /^rules:$/,
    new RegExp('^  - id: ' + escapedId + '$'),
    /^    languages: \[[a-z, ]+\]$/,
    /^    severity: (ERROR|WARNING|INFO)$/,
    /^    message: ".*"$/,
    /^    pattern: ".*"$/,
    /^    metadata:$/,
    /^      loupe-tripwire: true$/,
  ];
  for (const pattern of required) {
    if (!body.some((line) => pattern.test(line))) {
      errors.push('rule YAML is missing a line matching ' + pattern);
    }
  }
  if (body.filter((line) => /^  - id: /.test(line)).length !== 1) {
    errors.push('rule YAML must contain exactly one rule');
  }
  // Every body line must be a known generated shape, and the
  // quoted scalars must carry valid values, not just parse:
  // a malformed cwe ("CWE-abc"), an empty/"undefined" pattern
  // or message, a YAML-block pattern, or an unknown category
  // is invalid YAML for a tripwire however clean it looks.
  const knownLine =
    /^(?:rules:|  - id: [a-z][a-z0-9-]{2,80}|    languages: \[[a-z, ]+\]|    severity: (?:ERROR|WARNING|INFO)|    (?:message|pattern): ".*"|    metadata:|      loupe-tripwire: true|      (?:category|cwe|loupe-findings): ".*")$/;
  for (const line of body) {
    if (!knownLine.test(line)) {
      // No line echo: an unknown line may carry a secret.
      errors.push('rule YAML has an unknown line (redacted)');
    }
    const scalar = /^ {4,6}(message|pattern|category|cwe|loupe-findings): (".*")$/
      .exec(line);
    if (!scalar) continue;
    let value;
    try {
      value = JSON.parse(scalar[2]);
    } catch (_) {
      errors.push('quoted scalar does not parse (redacted)');
      continue;
    }
    if (typeof value !== 'string' || !value.trim() ||
        value === 'undefined' || value === 'null') {
      errors.push('rule YAML ' + scalar[1] +
        ' must be a non-empty string');
    } else if (scalar[1] === 'pattern' &&
        /^\s*(?:patterns|pattern-either|pattern-not|metavariable-regex)\s*:/m
          .test(value)) {
      errors.push('rule YAML pattern is a YAML block, not a ' +
        'single Semgrep pattern');
    } else if (scalar[1] === 'cwe' &&
        (!CWE_ID.test(value) || !cweInRange(value))) {
      errors.push('rule YAML cwe must be a CWE-<n> id in ' +
        'range CWE-1..CWE-' + CWE_MAX);
    } else if (scalar[1] === 'category' &&
        !CATEGORIES.has(value)) {
      errors.push('rule YAML category must be a known category');
    } else if (scalar[1] === 'loupe-findings' &&
        value.split(',').some((findingId) =>
          !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(findingId))) {
      errors.push('rule YAML loupe-findings must be finding id slugs');
    } else if (scalar[1] === 'loupe-findings' &&
        value.split(',').some((findingId) =>
          isSecretShapedId(findingId))) {
      errors.push('rule YAML loupe-findings contains a ' +
        'secret-shaped id (value redacted)');
    } else if (['message', 'pattern'].includes(scalar[1]) &&
        isSecretShapedText(value)) {
      errors.push('rule YAML ' + scalar[1] + ' contains a ' +
        'secret-shaped value (value redacted)');
    }
  }
  return errors;
}

function recurringFindings(doc, category) {
  return doc.findings.filter((finding) =>
    finding.kind !== 'design' &&
    finding.category === category &&
    ['confirmed', 'conditional'].includes(verdictOf(finding)));
}

function selfTest() {
  const input = {
    id: 'loupe-no-eval-user-input', category: 'injection',
    pattern: 'eval($X)', message: 'eval: "quoted" \n not a new key',
    languages: ['javascript'], severity: 'ERROR', cwe: 'CWE-94',
    positive: 'eval(req.query.code);', negative: 'eval("1+1");',
    findingIds: ['F-1', 'F-2'],
  };
  const generated = generateTripwire(input);
  const checks = [
    ['generated YAML shape is valid',
      validateTripwireYaml(generated.yaml, input.id).length === 0],
    ['hostile message cannot inject a YAML key',
      !/^    injected:/m.test(generated.yaml) &&
      generated.yaml.split('\n').filter((l) => l.startsWith('    message:')).length === 1],
    ['fixtures carry ruleid/ok annotations',
      generated.positive.startsWith('// ruleid: ' + input.id) &&
      generated.negative.startsWith('// ok: ' + input.id)],
    ['identical fixtures are rejected',
      validateTripwireInput({ ...input, negative: input.positive }).length > 0],
    ['YAML-block pattern is rejected',
      validateTripwireInput({ ...input, pattern: 'patterns:\n  - pattern: eval($X)' }).length > 0],
    ['recurrence needs two confirmed in the category',
      recurringFindings({ findings: [
        { category: 'injection', verdict: 'confirmed' },
        { category: 'injection', verdict: 'refuted' },
      ] }, 'injection').length === 1],
  ];
  const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length) {
    console.error('semgrep-tripwire self-test FAILED: ' + failed.join('; '));
    return 1;
  }
  console.log('semgrep-tripwire self-test: ok (' + checks.length + ' checks)');
  return 0;
}

const USAGE = 'usage: node scripts/semgrep-tripwire.js --findings <file> ' +
  '--category <cat> --id <slug> --pattern <pattern> --message <msg> ' +
  '--languages <list> --positive <code> --negative <code> ' +
  '--out-dir <dir> [--root <repo>] [--force] | --self-test';

function main(argv) {
  const valueFlags = [
    'findings', 'category', 'id', 'pattern', 'message', 'languages',
    'severity', 'cwe', 'positive', 'negative', 'out-dir', 'root',
  ];
  if (hasUnknownFlag(argv.slice(2),
      valueFlags.map((f) => '--' + f), ['--force'])) {
    console.error(USAGE);
    return 64;
  }
  const gated = cliGate(argv.slice(2), {
    valueFlags: valueFlags.map((f) => '--' + f), boolFlags: ['--force'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  const args = {};
  try {
    for (let i = 0; i < gated.args.length; i += 1) {
      const arg = gated.args[i];
      if (arg === '--force') { args.force = true; continue; }
      const key = arg.startsWith('--') ? arg.slice(2) : null;
      if (!key || !valueFlags.includes(key)) {
        throw new Error('unknown argument (redacted)');
      }
      args[key] = gated.args[++i];
    }
    for (const required of ['findings', 'category', 'id', 'pattern',
      'message', 'languages', 'positive', 'negative', 'out-dir']) {
      if (!args[required]) throw new Error('--' + required + ' is required');
    }
    const input = {
      id: args.id, category: args.category, pattern: args.pattern,
      message: args.message,
      languages: args.languages.split(',').map((s) => s.trim()).filter(Boolean),
      severity: args.severity ? args.severity.toUpperCase() : 'WARNING',
      cwe: args.cwe, positive: args.positive, negative: args.negative,
    };
    const inputErrors = validateTripwireInput(input);
    if (inputErrors.length) throw new Error(inputErrors.join('; '));
    const { doc, errors } = loadFindings(args.findings);
    if (errors.length) {
      throw new Error(args.findings + ': ' + errors.slice(0, 5).join('; '));
    }
    const recurring = recurringFindings(doc, args.category);
    if (recurring.length < 2) {
      console.error('category "' + args.category + '" has ' +
        recurring.length + ' confirmed/conditional finding(s); a ' +
        'tripwire needs a recurring class (>=2). Fix the instance; ' +
        'generate the tripwire when it recurs.');
      return 10;
    }
    input.findingIds = recurring.map((finding) => finding.id);
    const generated = generateTripwire(input);
    const yamlErrors = validateTripwireYaml(generated.yaml, input.id);
    if (yamlErrors.length) {
      throw new Error('generated rule failed shape check: ' +
        yamlErrors.join('; '));
    }
    if (symlinkedRoot(args.root || '.')) {
      throw new Error('--root is a symlink (or traverses ' +
        'one); refusing to follow it (pass the real ' +
        'directory): ' + (args.root || '.'));
    }
    const root = path.resolve(args.root || '.');
    const outDir = path.resolve(root, args['out-dir']);
    const relative = path.relative(root, outDir);
    if (relative.startsWith('..' + path.sep) || relative === '..' ||
        path.isAbsolute(relative)) {
      throw new Error('--out-dir must stay inside --root');
    }
    const targets = [
      [generated.files.rule, generated.yaml],
      ...generated.fixtures.flatMap((fixture) => [
        [path.join('fixtures', fixture.files.positive),
          fixture.positive],
        [path.join('fixtures', fixture.files.negative),
          fixture.negative],
      ]),
    ];
    // Preflight every target before writing any: a fixtures path
    // that is a regular file (or a symlinked component) must fail
    // before the rule YAML is written, not after (partial write).
    const preflightDir = (dir) => {
      const rel = path.relative(root, dir);
      let current = root;
      for (const part of rel.split(path.sep).filter(Boolean)) {
        current = path.join(current, part);
        let stat;
        try { stat = fs.lstatSync(current); } catch (_) { return; }
        if (stat.isSymbolicLink()) {
          throw new Error('refusing symlinked output component: ' +
            current);
        }
        if (!stat.isDirectory()) {
          throw new Error('output component is not a directory: ' +
            current);
        }
      }
    };
    preflightDir(outDir);
    preflightDir(path.join(outDir, 'fixtures'));
    for (const [name] of targets) {
      const target = path.join(outDir, name);
      let stat = null;
      try { stat = fs.lstatSync(target); } catch (_) { /* new file */ }
      if (stat && (stat.isSymbolicLink() || !stat.isFile())) {
        throw new Error('output target is not a regular file: ' + target);
      }
      if (stat && !args.force) {
        throw new Error(target +
          ' already exists (pass --force to overwrite)');
      }
    }
    for (const [name, content] of targets) {
      // Guarded: symlinked out-dir or fixtures subdir is refused.
      writeGuarded(path.join(outDir, name), content,
        { force: true, root });
    }
    console.log(JSON.stringify({
      tripwire: input.id,
      category: args.category,
      basedOnFindings: input.findingIds,
      files: targets.map(([name]) =>
        path.relative(root, path.join(outDir, name)).split(path.sep).join('/')),
      note: 'opt-in lead generator for your CI; Loupe does not run ' +
        'Semgrep. Validate with semgrep --validate and canary the ' +
        'positive fixture before trusting a clean run.',
    }, null, 2));
    return 0;
  } catch (error) {
    console.error(error.message);
    return 64;
  }
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = {
  validateTripwireInput, generateTripwire, validateTripwireYaml,
  fixtureHasCode,
  recurringFindings, main,
};
