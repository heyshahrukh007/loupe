#!/usr/bin/env node
'use strict';

// SECURITY_MODEL.md support: resolve root -> component policy files,
// parse invariants (INV-n), exclusions, and accepted risks, and check
// the model still describes the repo (stale references, hidden/bidi
// characters, escaping symlinks, expired accepted risks).
//
//   node scripts/security-model.js check   --root <repo> [--for <path>]
//                                          [--today YYYY-MM-DD]
//   node scripts/security-model.js resolve --root <repo> --for <path>
//   node scripts/security-model.js --self-test
//
// Exit codes (shared Loupe checker contract, docs/findings-baseline-sarif.md):
//   0 clean · 1 findings (problems in the model) ·
//   10 incomplete (nothing inspected, gaps, overdue policy review) ·
//   64 invalid usage/input
// A checker that inspected zero items fails incomplete, never passes.
// Design adapted from Sentry's Apache-2.0 security-model skill;
// implementation and wording are Loupe's own. See docs/security-model.md.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  CONTROL_OR_BIDI, validCalendarDate, skipDirs, relPosix,
  inside, expiryWithinHorizon, cliGate, assertNotBackdated,
  QUALIFIER_NEGATIONS, QUALIFIER_PHRASES, SCOPE_STATE_PHRASES,
  ILLUSTRATIVE_QUALIFIERS,
  FORWARD_NEGATIONS,
  REVOKED_QUALIFIERS,
  foldConfusables, hasNegationGlyph, isSecretCitationPath,
  isWholeTreePattern,
  stripBenignClauses, benignClauseLength, CLAIM_NOUNS,
  INVISIBLE_STRIP, symlinkedRoot,
} = require('./lib');
const {
  PLACEHOLDER_OWNER_TOKENS, ROLE_OWNER_TOKENS,
  PLACEHOLDER_NUMERIC_STEMS, validOwner,
} = require('./findings');
// One shared negation/qualifier vocabulary (lib.js): exclusion
// scope and confirmation consume the same set baseline
// scopeCovers and disposition suppression use.
const SCOPE_NEGATIONS = QUALIFIER_NEGATIONS;
// Separator-revocation patterns for exclusionScope, compiled
// once from the FULL shared qualifier set (not per mention,
// and not the REVOKED subset).
// but/however are the conjunctions the separator pattern
// itself consumes ("`src/b.js` but `src/a.js` excluded" must
// not self-trip on "but"); the revocation word after them
// still trips. Prose determiners/modals in the full set
// (other/next/following/after/when/if/may/will/...) likewise
// do not revoke by themselves after a conjunction —
// "category: authz and other words here" is prose, while
// "category: authz and invalidated" still revokes.
const SEPARATOR_PROSE = new Set([
  'but', 'however', 'other', 'next', 'following', 'after',
  'when', 'if', 'may', 'will', 'shall', 'should', 'could',
  'would', 'must', 'kind', 'apart', 'aside', 'beyond', 'out',
]);
const QUALIFIER_ALT = [...QUALIFIER_NEGATIONS]
  .filter((token) => !SEPARATOR_PROSE.has(token))
  .sort((a, b) => b.length - a.length).join('|');
const SEPARATOR_REVOCATION_RES = [
  new RegExp('^\\s*(?:(?:is|are|was|were)\\s+)?' +
    '(?:covered|included)\\s*,?\\s+(?:and|but|then)\\s+' +
    '(?:also\\s+|now\\s+)?(?:' + QUALIFIER_ALT +
    '|not\\s+(?:covered|included))\\b', 'i'),
  new RegExp('^\\s*(?:[\u2014\u2013-]{1,2}|;|,|/)?\\s*' +
    '(?:(?:and|but|then|however)\\s+)?' +
    '(?:also\\s+|now\\s+|currently\\s+)?(?:' + QUALIFIER_ALT +
    '|not\\s+(?:covered|included)|' +
    'outside(?:\\s+(?:coverage|scope))?|' +
    '(?:covered|included|coverage)\\?)\\b', 'i'),
];

// Shared qualifier phrases (shut down, rolled back, dead
// letter, wind/winding down, roll back, ...) revoke a
// scope/confirmation although no single token qualifies.
function hasQualifierPhrase(tokens) {
  return QUALIFIER_PHRASES.some((phrase) =>
    tokens.some((token, at) => phrase.every((word, offset) =>
      tokens[at + offset] === word)));
}
const MODEL_NAME = 'SECURITY_MODEL.md';
const SKIP_DIRS = skipDirs('vendor');
const MAX_MODEL_BYTES = 1024 * 1024;
const MAX_CORPUS_FILES = 20000;
const MAX_CORPUS_BYTES = 64 * 1024 * 1024;
const MAX_CORPUS_FILE_BYTES = 1024 * 1024;
const MAX_SYMBOLS_CHECKED = 1000;
const BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|woff2?|ttf|eot|mp[34]|mov|wasm|so|dll|dylib|class|jar)$/i;
const PATH_EXT = /\.(js|mjs|cjs|jsx|ts|tsx|mts|cts|json|md|ya?ml|toml|py|go|rs|java|rb|php|sql|sh|html|css|lock)$/i;
const REVIEW_BY = /review[-\s]by[:\s]*(\d{4}-\d{2}-\d{2})/i;
const EXPIRES = /expires?[:\s]*(\d{4}-\d{2}-\d{2})/i;
const OWNER = /owner[:\s]+([^.;\n]+)/i;

// Walk the tree once: collect model files, warnings, and (lazily, only
// when a symbol reference needs it) a text corpus for symbol lookup.
// Symlinks are never followed. A symlinked SECURITY_MODEL.md is refused
// outright: policy must be a real file in the tree it governs, so a
// committed link cannot import policy from outside the repo.
function walkTree(root) {
  const models = [];
  const warnings = [];
  const gaps = [];
  const files = [];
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
        if (SKIP_DIRS.has(entry.name.toLowerCase())) continue;
        if (entry.name === MODEL_NAME) {
          let target = '';
          try { target = fs.readlinkSync(absolute); } catch (_) { /* unreadable link */ }
          const resolved = path.resolve(dir, target);
          warnings.push({
            kind: inside(root, resolved) ? 'symlinked-model' : 'escaping-symlink-model',
            file: relative,
            message: 'SECURITY_MODEL.md is a symlink (' + (target || 'unreadable') +
              '); refused and ignored — policy must be a regular file in the repo',
          });
        } else {
          // A model under a symlinked directory is invisible to the
          // resolver; say so instead of silently missing policy.
          let isDirLink = false;
          try { isDirLink = fs.statSync(absolute).isDirectory(); } catch (_) { /* dangling */ }
          if (isDirLink) {
            warnings.push({
              kind: 'symlinked-directory-ignored',
              file: relative,
              message: 'symlinked directory is not traversed; any SECURITY_MODEL.md ' +
                'under it does not apply',
            });
          }
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name.toLowerCase())) walk(absolute, depth + 1);
      } else if (entry.isFile()) {
        files.push(relative);
        if (entry.name === MODEL_NAME) models.push(relative);
      }
    }
  };
  walk(root);
  models.sort((a, b) => a.split('/').length - b.split('/').length || a.localeCompare(b));
  return { models, warnings, gaps, files };
}

// Models governing a target path: root first, then each ancestor
// component down to the target's directory. Sibling models never apply.
function applicableModels(models, target) {
  if (!target) return models;
  const targetDir = path.posix.dirname(target.split('\\').join('/'));
  return models.filter((model) => {
    const dir = path.posix.dirname(model);
    return dir === '.' || targetDir === dir || targetDir.startsWith(dir + '/');
  });
}

// A negated or not-yet-live policy heading ("Not exclusions",
// "Exclusions we rejected", "No accepted risks", "Proposed /
// draft / pending / inactive / disabled / suspended /
// unconfirmed / formerly / expired exclusions", "We do not
// accept exclusions") is prose about policy that does NOT
// apply: it opens no section and ends any live one, at any
// heading level. Numbering and appendix prefixes ("1. Draft
// exclusions", "Appendix A — proposed exclusions") do not
// launder the qualifier; a plain numbered/appendix heading
// ("1. Exclusions", "Appendix: Exclusions") stays live.
const POLICY_QUALIFIERS = 'proposed|draft|pending|inactive|' +
  'disabled|suspended|unconfirmed|formerly|expired|tentative|' +
  'provisional|planned|archived|superseded|obsolete|retired|' +
  'paused|rejected|revoked|removed|withdrawn|denied|refused|' +
  'invalid|void|unaccepted|deprecated|former|previous|' +
  // Round 37: cancelled/canceled, rescinded, unapproved,
  // under-review, deactivated, annulled, terminated, lapsed,
  // unreviewed, awaiting, nonactive headings are not live
  // policy either, in prefix, trailing, or bare position.
  'cancelled|canceled|rescinded|unapproved|under[- ]review|' +
  'deactivated|annulled|terminated|lapsed|unreviewed|' +
  'awaiting|non[- ]?active|non[- ]?live';
// Descriptive qualifiers (round 37): historical / legacy /
// outdated / stale / future / upcoming / old / past close a
// section only as the heading's qualifier — prefix
// ("Legacy exclusions"), trailing parenthetical/dash
// ("Exclusions (historical)"), or bare ("### Historical").
// Trailing descriptive prose stays live: "Exclusions for
// legacy API" and "Accepted risks from past incidents" are
// scoped live policy, not dead headings.
const POLICY_WEAK_QUALIFIERS =
  'historical|legacy|outdated|stale|future|upcoming|old|past|' +
  // Round 38: prior/defunct/discontinued/sunset and the
  // example/sample/template/illustrative/hypothetical and
  // forthcoming/anticipated/coming/next families, plus
  // out-of-date/earlier/voided/invalidated/retiring/dated,
  // close a section in the same qualifier positions
  // ("Prior exclusions", "Exclusions (example)",
  // "Exclusions — discontinued", "Exclusions: prior",
  // bare "### Template"). Trailing descriptive prose
  // ("Exclusions for prior incidents") stays live.
  'prior|defunct|discontinued|sunset|example|sample|' +
  'template|illustrative|hypothetical|forthcoming|' +
  'anticipated|out[- ]of[- ]date|earlier|voided|' +
  'invalidated|retiring|dated|next|coming|' +
  // Round 39: the demo/mock/placeholder and dead/future
  // families close a section in the same qualifier
  // positions. Weak, not strong: descriptive prose stays
  // live ("Exclusions for demo tenants", "Exclusions for
  // prior incidents" are scoped live policy).
  'demo|mock|placeholder|dummy|fictitious|specimen|' +
  'illustration|exemplar|bygone|erstwhile|abandoned|' +
  'discarded|scrapped|shelved|dormant|frozen|halted|' +
  'ended|inoperative|dead|prospective|imminent|' +
  'intended|envisioned|wip|work[- ]in[- ]progress|' +
  // Round 40: prototype/fictional/simulated/fake/test/
  // sandbox/trial/toy/null/extinct/EOL headings are not
  // live policy in qualifier position either; descriptive
  // prose stays live ("Exclusions for test tenants",
  // "Exclusions for archived records").
  'prototype|fictional|simulated|fake|test|sandbox|' +
  'trial|toy|null|extinct|eol|eg|ie|' +
  // Round 43: the illustrative/uncertain family
  // (counterfeit/synthetic/artificial/forged/spoofed/
  // mocked/stub/fixture/seed/beta/alpha/pilot/poc/
  // experimental/throwaway/disposable/ephemeral/
  // stopgap/sham/bogus/workaround and kin, shared
  // ILLUSTRATIVE_QUALIFIERS in lib.js) and the
  // uncertain family (unknown/unsure/dubious/
  // questionable/suspect/suspicious/unauthorized/
  // unvalidated) close a heading in qualifier
  // position; scoped prose ("Exclusions for demo
  // tenants", "Exclusions for beta tenants") and
  // "Active exclusions" stay live.
  ILLUSTRATIVE_QUALIFIERS.join('|') +
  '|unknown|unsure|dubious|questionable|suspect|' +
  'suspicious|unauthorized|unauthorised|unvalidated';
function stripHeadingPrefix(text) {
  let out = text;
  for (let i = 0; i < 3; i += 1) {
    const next = out.replace(
      /^(?:\d+(?:\.\d+)*[.)]?|appendix(?:\s+[a-z0-9]+)?|annex(?:\s+[a-z0-9]+)?|section\s+\d+(?:\.\d+)*)\s*[:.\-\u2014\u2013)]?\s+/, '');
    if (next === out) break;
    out = next;
  }
  return out;
}
// Deleted text is not policy (round 43): strikethrough
// (~~confirmed~~, ~~Exclusions~~), <s>/<del>/<strike>
// element text, and combining-struck words confirm,
// open, and close nothing. Judging strips deleted spans
// first, so a deleted qualifier beside live policy
// ("Exclusions ~~demo~~", "confirmed ~~pending~~")
// also does not void the live text.
// Round 44 deleted shapes, same judgement in every
// rendering: a line-through style or class on any
// element (<span style="text-decoration:
// line-through">confirmed</span>, <span
// class="line-through">, strikeout/strikethrough
// class kin), Pandoc bracketed spans
// ([confirmed]{.strikeout} and kin), and
// entity-encoded tildes (&#126;&#126;confirmed
// &#126;&#126;, hex and &tilde; spellings) are
// deleted text exactly like ~~confirmed~~.
function stripDeletedText(text) {
  return String(text)
    .replace(/&#0*126;|&#x0*7e;|&tilde;/gi, '~')
    .replace(/<(s|del|strike)(?:\s[^>]*)?>[\s\S]*?<\/\1\s*>/gi,
      ' ')
    .replace(
      /<([a-z][a-z0-9-]*)\b[^>]*(?:style\s*=\s*["'][^"']*line-through|class\s*=\s*["'][^"']*(?:line-through|strikeout|strikethrough))[^>]*>[\s\S]*?<\/\1\s*>/gi,
      ' ')
    .replace(
      /\[[^\]]*\]\{[^}]*\.(?:strikeout|strikethrough|del|deleted|s)(?![a-z0-9_-])[^}]*\}/gi,
      ' ')
    .replace(/~~[\s\S]*?~~/g, ' ');
}
function isNegatedPolicyHeading(heading) {
  // Confusable folding first: a qualifier spelled with a
  // Cyrillic/fullwidth lookalike or a zero-width joiner
  // ("Pr\u043etotype exclusions", fullwidth, proto\u200btype)
  // judges as the word it reads as.
  const text = stripHeadingPrefix(foldConfusables(
    stripDeletedText(heading))
    .toLowerCase()
    // Round 41: quoted qualifiers ('demo' / "demo") and
    // the e.g./i.e. abbreviations judge as the qualifier
    // words they read as; quotes are separators, not
    // laundering. Descriptive prose ("for 'demo' tenants")
    // is still neutralized below and stays live.
    .replace(/\be\.g\.?\b/g, 'eg')
    .replace(/\bi\.e\.?\b/g, 'ie')
    .replace(/[*_`#"'\u201c\u201d\u2018\u2019\[\](){}<>]/g, ' ')
    .replace(/\s+/g, ' ').trim());
  const noun = '(?:invariants?|exclusions?|accepted\\s+risks?)';
  if (new RegExp('^(?:not|no|never|non[- ]?|we\\s+(?:do\\s+not|don.t|reject|refuse)|do\\s+not\\s+accept|' +
      POLICY_QUALIFIERS + '|' + POLICY_WEAK_QUALIFIERS +
      ')\\b[^.]*\\b' + noun +
      '\\b').test(text)) return true;
  // Trailing qualifier behind any separator spelling
  // ("Exclusions {example}", "| example", "/ example",
  // "(not active)", "— for example"): the separator, not
  // the bracket shape, marks the qualifier position.
  if (new RegExp('\\b' + noun +
      '\\b\\s*[^\\w\\s]+\\s*' +
      '(?:(?:not\\s+(?:active|live|current|in\\s+effect|' +
      'real|actual|genuine))|' +
      '(?:for\\s+(?:example|instance|illustration|' +
      POLICY_WEAK_QUALIFIERS + '))|' +
      '(?:' + POLICY_WEAK_QUALIFIERS + '))\\b')
      .test(text)) return true;
  // A bare trailing qualifier at the end of the heading
  // ("Exclusions demo", quoted '"demo"'/'demo' once the
  // quotes normalize away, "Exclusions for demo") is the
  // qualifier position without a separator glyph; scoped
  // prose with a noun after it ("for demo tenants") is
  // not end-anchored and stays live below.
  if (new RegExp('\\b' + noun +
      '\\s+(?:for\\s+)?(?:' + POLICY_WEAK_QUALIFIERS +
      ')[:.]?$').test(text)) return true;
  // Descriptive scope prose is live policy, not a dead
  // heading: "Exclusions for archived records" scopes the
  // exclusions to archived records exactly like "for demo
  // tenants" scopes them to demo tenants. Only a qualifier
  // in qualifier position (prefix, separator, trailing
  // predicate) closes the section, so the for-phrase is
  // neutralized before the trailing-strong check.
  const scopedText = text.replace(new RegExp(
    '\\bfor\\s+(?:' + POLICY_QUALIFIERS + '|' +
    POLICY_WEAK_QUALIFIERS + ')\\s+[a-z][a-z-]*\\b', 'g'),
    'for scoped');
  if (new RegExp('\\b' + noun + '\\b[^.]*\\b(?:' +
      POLICY_QUALIFIERS + '|not accepted|no longer|we reject|' +
      'we do not|not granted|not approved|do not accept|' +
      "don't accept|not in effect|not active|not live|" +
      'not real|in abeyance)\\b')
      .test(scopedText)) return true;
  // A bare qualifier/rejection subheading ("### Draft",
  // "### Expired") inside a live section ends it the same way.
  // Bare forms carry trailing punctuation or an
  // only/version tail ("Example:", "Example.",
  // "Example only", "Prior version", "Template only",
  // "Draft version") and still end the section.
  return new RegExp('^(?:(?:' + POLICY_QUALIFIERS + '|' +
    POLICY_WEAK_QUALIFIERS +
    ')(?:\\s+(?:only|version))?|' +
    'for\\s+(?:example|instance|illustration)|' +
    'not accepted|no longer accepted|on hold|' +
    'not in effect|not active|not real|in abeyance)[:.]?$')
    .test(text);
}

function sectionOf(heading) {
  if (isNegatedPolicyHeading(heading)) return null;
  const text = foldConfusables(stripDeletedText(heading))
    .toLowerCase();
  if (/invariant/.test(text)) return 'invariants';
  if (/exclusion/.test(text)) return 'exclusions';
  if (/accepted\s+risks?/.test(text)) return 'acceptedRisks';
  return null;
}

function backtickSpans(line) {
  const spans = [];
  const pattern = /`([^`\n]+)`/g;
  let match;
  while ((match = pattern.exec(line)) !== null) spans.push(match[1].trim());
  return spans;
}

function parseEntryFields(text) {
  // Multiple distinct review-by/expires dates are ambiguous (one
  // superseded the other, or they disagree): conservative = no
  // resolved date, so the entry suppresses nothing / is a problem
  // until the stale date is removed.
  const dates = [];
  for (const pattern of [REVIEW_BY, EXPIRES]) {
    const global = new RegExp(pattern.source, 'gi');
    let match;
    while ((match = global.exec(text)) !== null) dates.push(match[1]);
  }
  const distinct = [...new Set(dates)];
  const review = distinct.length === 1 ? distinct[0] : null;
  const owner = OWNER.exec(text);
  // Duplicate Owner:/Status: fields are ambiguous (one superseded
  // the other): first-win would let "Owner: Alice. Owner: nobody.
  // Status: confirmed. Status: pending" resolve. Ambiguous =
  // unresolved until the stale field is removed.
  const ownerFields = text.match(/\bowner\s*:/gi) || [];
  const statusFields = text.match(/\bstatus\s*:/gi) || [];
  return {
    reviewBy: review && validCalendarDate(review) ? review : null,
    reviewByRaw: dates[0] || null,
    ambiguousReviewBy: distinct.length > 1,
    ambiguousOwner: ownerFields.length > 1,
    ambiguousStatus: statusFields.length > 1,
    owner: ownerFields.length > 1 ? null
      : (owner ? stripDeletedText(owner[1]).trim() : null),
  };
}

// Fence-length-aware tracking: a ```` fence containing ``` does not
// close at the inner ```. Returns the new fence state, or undefined
// when the line is not a fence delimiter.
function fenceTransition(line, fence) {
  const match = /^\s*(`{3,}|~{3,})(.*)$/.exec(line);
  if (!match) return undefined;
  const marker = match[1];
  if (!fence) {
    if (marker[0] === '`' && match[2].includes('`')) return undefined;
    return { char: marker[0], length: marker.length };
  }
  if (marker[0] === fence.char && marker.length >= fence.length &&
      !match[2].trim()) return null;
  return undefined;
}

// HTML comments and hidden/collapsed blocks are not policy: a
// commented-out, collapsed (<details> without open), templated
// (<template>), scripted (<script>/<style>), or hidden
// (<div hidden>, display:none, aria-hidden) exclusion must not
// resolve or suppress, and a confirmation inside one confirms
// nothing. Visible markup is not policy either way: an open
// <details open> and a plain <div> show their contents, and a
// self-closing <details/> hides nothing after it. Tags may
// span lines (<details\n hidden>), nest on one line, and a
// close tag inside a comment or a code span/fence
// (<!-- </details> -->, `</details>`) closes nothing — the
// hidden block runs to its real close. Fence-aware: comment
// markers inside a fenced code block are literal example
// text, and a fence opener inside a comment opens nothing
// (inside a hidden block it fences the hidden text, so a
// fenced </details> example cannot end the block early).
const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed',
  'hr', 'img', 'input', 'link', 'meta', 'param', 'source',
  'track', 'wbr']);
// HTML entities decode before judging style/class (and
// every other attribute): display:&#110;one, display:
// &Tab;none, visibility:hid&#100;en, class="hid&#100;en"
// are the hidden spellings they read as. Numeric (decimal
// and hex) references decode generally; named references
// cover the punctuation/whitespace vocabulary a style or
// class value can hide behind. Round 41: a numeric
// reference needs no semicolon in HTML (&#110one is
// "none", &#x6eone likewise); the digit run ends the
// reference exactly as a browser parses it.
const NAMED_ENTITIES = {
  tab: '\t', newline: '\n', colon: ':', semi: ';',
  comma: ',', period: '.', sol: '/', bsol: '\\',
  lpar: '(', rpar: ')', lsqb: '[', rsqb: ']',
  lcub: '{', rcub: '}', equals: '=', plus: '+',
  minus: '-', lowbar: '_', hyphen: '-', amp: '&',
  quot: '"', apos: "'", lt: '<', gt: '>', nbsp: ' ',
  verbar: '|', ast: '*', num: '#', percnt: '%',
  dollar: '$', commat: '@', excl: '!', quest: '?',
  hat: '^', grave: '`', tilde: '~',
};
function decodeHtmlEntities(text) {
  return String(text).replace(
    /&(?:#(\d+);?|#[xX]([0-9a-fA-F]+);?|([A-Za-z][A-Za-z0-9]+);)/g,
    (match, decimal, hex, name) => {
      if (decimal !== undefined || hex !== undefined) {
        const code = decimal !== undefined
          ? parseInt(decimal, 10) : parseInt(hex, 16);
        return code > 0 && code <= 0x10ffff
          ? String.fromCodePoint(code) : match;
      }
      const value = NAMED_ENTITIES[name.toLowerCase()];
      return value === undefined ? match : value;
    });
}
function tagAttributes(inner) {
  const attrs = new Map();
  const pattern = /(?:^|\s)([A-Za-z_:][-A-Za-z0-9_:.]*)(\s*=\s*("[^"]*"|'[^']*'|[^\s"'=<>`]+))?/g;
  let match;
  while ((match = pattern.exec(inner)) !== null) {
    const raw = match[3] || '';
    attrs.set(decodeHtmlEntities(match[1]).toLowerCase(),
      decodeHtmlEntities(raw.replace(/^["']|["']$/g, '')));
  }
  return attrs;
}
// CSS escapes decode before judging (display:\6e one and
// displ\61y:none are display:none; .g\6fne is .gone): a
// hex escape takes 1-6 digits plus one optional space
// terminator, any other escaped char is itself. Decoding
// must precede whitespace removal or the terminator that
// separates the escape from a following hex letter is lost.
function cssUnescape(text) {
  return String(text).replace(
    /\\(?:([0-9a-fA-F]{1,6})[ \t\n\f\r]?|([\s\S]))/g,
    (match, hex, char) => {
      if (hex === undefined) return char;
      const code = parseInt(hex, 16);
      return code === 0 || code > 0x10ffff
        ? '\uFFFD' : String.fromCodePoint(code);
    });
}
function normalizeStyle(raw) {
  // Collapse whitespace but keep single spaces between
  // value arguments (clip-path:inset(50% 0),
  // rgb(0 0 0 / 0%)); spaces around punctuation go, so
  // "display : none" still reads display:none.
  return cssUnescape(decodeHtmlEntities(String(raw || ''))
    .replace(/\/\*[\s\S]*?\*\//g, ''))
    .toLowerCase().replace(/\s+/g, ' ')
    .replace(/\s*([:;,()])\s*/g, '$1').trim();
}
// Tiny calc() evaluator: numbers (units ignored — zero is
// zero in any unit), + - * /, parentheses, calc/min/max/
// clamp nesting. Returns null for anything it cannot
// evaluate (var(), division by zero), never a guess.
function evalCalc(value) {
  const text = String(value).replace(/\s+/g, '')
    .replace(/!important$/, '');
  let at = 0;
  const peek = () => text[at] || '';
  function parseExpr() {
    let left = parseTerm();
    while (left !== null && (peek() === '+' || peek() === '-')) {
      const op = text[at]; at += 1;
      const right = parseTerm();
      if (right === null) return null;
      left = op === '+' ? left + right : left - right;
    }
    return left;
  }
  function parseTerm() {
    let left = parseFactor();
    while (left !== null && (peek() === '*' || peek() === '/')) {
      const op = text[at]; at += 1;
      const right = parseFactor();
      if (right === null || (op === '/' && right === 0)) {
        return null;
      }
      left = op === '*' ? left * right : left / right;
    }
    return left;
  }
  function parseFactor() {
    if (peek() === '+' || peek() === '-') {
      const sign = peek() === '-' ? -1 : 1;
      at += 1;
      const inner = parseFactor();
      return inner === null ? null : sign * inner;
    }
    if (peek() === '(') {
      at += 1;
      const inner = parseExpr();
      if (peek() !== ')') return null;
      at += 1;
      return inner;
    }
    const fn = /^(calc|min|max|clamp)\(/.exec(text.slice(at));
    if (fn) {
      at += fn[0].length;
      const args = [];
      for (;;) {
        const arg = parseExpr();
        if (arg === null) return null;
        args.push(arg);
        if (peek() === ',') { at += 1; continue; }
        break;
      }
      if (peek() !== ')') return null;
      at += 1;
      if (fn[1] === 'calc') return args.length === 1 ? args[0] : null;
      if (fn[1] === 'min') return Math.min(...args);
      if (fn[1] === 'max') return Math.max(...args);
      return args.length === 3
        ? Math.min(Math.max(args[1], args[0]), args[2]) : null;
    }
    const num = /^(?:\d+(?:\.\d+)?|\.\d+)(?:[a-z%]+)?/
      .exec(text.slice(at));
    if (!num) return null;
    at += num[0].length;
    return parseFloat(num[0]);
  }
  const result = parseExpr();
  return result !== null && at === text.length ? result : null;
}
// A value that is exactly zero: 0, .0, 0%, 0px, calc(0),
// calc(1-1), min(0,1px). Nonzero near-invisible values
// (opacity:.01, rgba 50%, scale(1,1)) stay visible.
function isZeroValue(value) {
  const text = String(value).replace(/\s+/g, '')
    .replace(/!important$/, '');
  if (/^[+-]?(?:0(?:\.0+)?|\.0+)(?:[a-z%]+)?$/.test(text)) {
    return true;
  }
  return /^(?:calc|min|max|clamp)\(/.test(text) &&
    evalCalc(text) === 0;
}
function splitTopLevel(text, separator) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (char === '(' || char === '[') depth += 1;
    else if (char === ')' || char === ']') depth -= 1;
    else if (char === separator && depth === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}
// One invisible-declaration judgement for inline style and
// <style>-block rules alike. Input is normalizeStyle()d
// (escapes decoded, lowercased, whitespace removed).
// Round 38 siblings: opacity:.0, filter:opacity(0), color
// rgba(...,0) / #0000 / #00000000, font-size:.0px,
// font:0/0, transform scale(0,0)/scaleX(0)/
// translateX(-9999px), margin-left:-9999px,
// height/max-height:0 with overflow:hidden, clip-path
// inset(50% 50%) / inset(100% ...). Round 39 generalizes
// the shapes: alpha zero in any color function, comma or
// slash, number or percent (rgba(0,0,0,0%),
// rgb(0 0 0 / 0%), hsl(... / 0%)); calc() zero for
// opacity/font-size; scale with ANY zero axis
// (scale(0,1), scale(1,0), scale(0%)); translate3d and
// kin with a far-off axis; a zero-determinant matrix;
// clip-path inset whose opposite sides sum to >=100%
// (inset(50% 0), inset(0 50%)) and circle(0).
// Split a CSS value into top-level arguments: whitespace
// at depth 0 separates, and so does a closing paren glued
// to the next argument (normalizeStyle removes the space
// in "calc(0px) calc(0px)", leaving calc(0px)calc(0px) --
// two zero coordinates, not one unparseable token).
function splitValueArgs(text) {
  const args = [];
  let depth = 0;
  let current = '';
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (char === '(') depth += 1;
    else if (char === ')') depth = Math.max(0, depth - 1);
    if (depth === 0 && /\s/.test(char)) {
      if (current) args.push(current);
      current = '';
      continue;
    }
    current += char;
    if (char === ')' && depth === 0 &&
        /[A-Za-z0-9.+-]/.test(text[i + 1] || '')) {
      args.push(current);
      current = '';
    }
  }
  if (current) args.push(current);
  return args;
}
function styleDeclHides(style) {
  const zero = '(?:0(?:\\.0+)?|\\.0+)';
  if (/display:none|visibility:(?:hidden|collapse)/.test(style) ||
      /content-visibility:hidden/.test(style) ||
      // Deleted rendering (round 44): a line-through
      // declaration strikes the text it styles, inline
      // or in a <style> rule, like <s> element text.
      /text-decoration(?:-line)?:[^;]*line-through/
        .test(style)) {
    return true;
  }
  if (new RegExp('opacity:' + zero + '(?:%|;|$|!)').test(style) ||
      new RegExp('filter:[^;]*opacity\\(' + zero + '%?\\)')
        .test(style) ||
      new RegExp('font-size:' + zero +
        '(?:px|em|rem|%|pt|vh|vw)?(?:;|$|!)').test(style) ||
      new RegExp('font:' + zero +
        '(?:px|em|rem|%|pt)?(?:/[^;]*)?(?:;|$)').test(style) ||
      /color:transparent(?:;|$|!)/.test(style) ||
      /color:#(?:[0-9a-f]{3}0|[0-9a-f]{6}00)(?:;|$|!)/
        .test(style) ||
      /text-indent:-[1-9]\d{2,}/.test(style) ||
      /margin(?:-left|-right)?:-[1-9]\d{2,}/.test(style) ||
      /position:(?:absolute|fixed)[^;]*;?(?:left|top):-[1-9]\d{2,}/.test(style) ||
      /(?:left|top):-[1-9]\d{2,}[^;]*;?position:(?:absolute|fixed)/.test(style) ||
      /clip:rect\(0(?:px)?[, ]0(?:px)?[, ]0(?:px)?[, ]0(?:px)?\)/.test(style)) {
    return true;
  }
  // Declaration-level shapes the regexes above cannot see.
  let zeroBox = false;
  let overflowHidden = false;
  for (const decl of splitTopLevel(style, ';')) {
    const colon = decl.indexOf(':');
    if (colon === -1) continue;
    const prop = decl.slice(0, colon);
    const value = decl.slice(colon + 1)
      .replace(/!important$/, '');
    if (prop === 'overflow' || prop === 'overflow-x' ||
        prop === 'overflow-y') {
      if (value === 'hidden' || value === 'clip') {
        overflowHidden = true;
      }
      continue;
    }
    if (['width', 'max-width', 'height', 'max-height']
        .includes(prop) && isZeroValue(value)) {
      zeroBox = true;
      continue;
    }
    if ((prop === 'opacity' || prop === 'font-size') &&
        isZeroValue(value)) return true;
    if (prop === 'color' || prop === 'background-color' ||
        prop === '-webkit-text-fill-color') {
      // Alpha is the slash part, or the last comma part of
      // a 4-component comma color; zero in either spelling
      // (0, 0%, calc(0)) is transparent.
      const fn = /^(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\((.*)\)$/
        .exec(value);
      if (fn) {
        const slash = splitTopLevel(fn[1], '/');
        let alpha = null;
        if (slash.length > 1) alpha = slash[slash.length - 1];
        else {
          const parts = splitTopLevel(fn[1], ',');
          if (parts.length === 4) alpha = parts[3];
        }
        if (alpha !== null && isZeroValue(alpha)) return true;
      }
      continue;
    }
    if (prop === 'scale') {
      if (splitValueArgs(value.replace(/,/g, ' '))
          .some(isZeroValue)) return true;
      continue;
    }
    if (prop === 'translate') {
      if (splitValueArgs(value.replace(/,/g, ' '))
          .some((arg) => /^-[1-9]\d{2,}/.test(arg))) {
        return true;
      }
      continue;
    }
    if (prop === 'transform') {
      for (const fn of value.matchAll(
          /([a-z][a-z0-9]*)\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) {
        const name = fn[1];
        const args = splitTopLevel(fn[2], ',')
          .flatMap((part) => part.split(/\s+/))
          .filter(Boolean);
        if (/^scale/.test(name) && args.some(isZeroValue)) {
          return true;
        }
        if (/^translate/.test(name) && args.some((arg) =>
            /^-[1-9]\d{2,}/.test(arg))) return true;
        if (name === 'matrix' || name === 'matrix3d') {
          const nums = args.map((arg) => evalCalc(arg));
          if (nums.every((num) => num !== null)) {
            // Zero determinant collapses the box to a line
            // or point: matrix(0,0,0,0,0,0) renders nothing.
            const det = name === 'matrix'
              ? nums[0] * nums[3] - nums[1] * nums[2]
              : nums[0] * nums[5] - nums[1] * nums[4];
            if (det === 0) return true;
          }
        }
      }
      continue;
    }
    if (prop === 'clip-path') {
      const inset = /^inset\((.*)\)$/.exec(value);
      if (inset) {
        const args = splitValueArgs(inset[1])
          .filter((arg) => arg !== 'round');
        const pct = args.map((arg) => {
          const match = /^([+-]?(?:\d+(?:\.\d+)?|\.\d+))%$/
            .exec(arg);
          if (match) return parseFloat(match[1]);
          return isZeroValue(arg) ? 0 : null;
        });
        if (pct.length >= 1 && pct.length <= 4 &&
            pct.every((num) => num !== null)) {
          const [top, right = top, bottom = top, left = right] =
            pct;
          if (top + bottom >= 100 || left + right >= 100) {
            return true;
          }
        }
      }
      const polygon = /^polygon\((.*)\)$/.exec(value);
      if (polygon) {
        // A zero-area polygon (all points zero, identical,
        // or collinear: polygon(0 0,0 0,0 0)) clips the
        // box to nothing exactly like inset(50% 50%).
        const points = splitTopLevel(polygon[1], ',')
          .map((part) => part.trim())
          .filter((part) => part &&
            !/^(?:evenodd|nonzero)$/.test(part))
          .map((part) => splitValueArgs(part)
            .map((coord) => evalCalc(coord)));
        if (points.length &&
            points.every((point) => point.length === 2 &&
              point.every((num) => num !== null))) {
          let area = 0;
          points.forEach((point, at) => {
            const next = points[(at + 1) % points.length];
            area += point[0] * next[1] - next[0] * point[1];
          });
          if (area === 0) return true;
        }
      }
      const round = /^(?:circle|ellipse)\((.*)\)$/.exec(value);
      if (round) {
        const radii = splitValueArgs(
          round[1].split(/\s+at\s+/)[0].replace(/,/g, ' '));
        if (radii.some(isZeroValue)) return true;
      }
      continue;
    }
    if (prop === 'filter') {
      const opacity = /opacity\(([^()]*)\)/.exec(value);
      if (opacity && isZeroValue(opacity[1])) return true;
    }
  }
  return zeroBox && overflowHidden;
}
// <style>-block rules hide exactly like an inline style,
// judged as selectors, not class-name lists: element
// (section, DIV.gone — element names are case-insensitive,
// class/id names are not: .Gone matches class="Gone"
// only), universal (*.gone), compound (.gone.also needs
// both), descendant/child/sibling combinators
// (.wrap .gone, .wrap > .gone), attribute selectors
// ([data-x=gone]), and :is()/:where()/:not() argument
// lists. A rule inside a fenced example is literal text
// and hides nothing. Unsupported pseudo-classes match
// nothing (visible), never a guess.
function parseCompound(text) {
  const compound = { tag: null, classes: [], ids: [],
    attrs: [], pseudos: [] };
  let rest = text;
  const ident = '-?(?:[A-Za-z_]|[^\\x00-\\x7F])' +
    '(?:[A-Za-z0-9_-]|[^\\x00-\\x7F])*';
  const tag = new RegExp('^(\\*|' + ident + ')').exec(rest);
  if (tag) {
    compound.tag = tag[1] === '*' ? '*' : tag[1].toLowerCase();
    rest = rest.slice(tag[0].length);
  }
  while (rest) {
    let match;
    if ((match = new RegExp('^\\.(' + ident + ')')
        .exec(rest))) {
      compound.classes.push(match[1]);
    } else if ((match = new RegExp('^#(' + ident + ')')
        .exec(rest))) {
      compound.ids.push(match[1]);
    } else if ((match = /^\[\s*([A-Za-z_][-A-Za-z0-9_:.]*)\s*(?:([~|^$*]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\s\]]+))\s*([isIS])?)?\]/
        .exec(rest))) {
      compound.attrs.push({ name: match[1].toLowerCase(),
        op: match[2] || null,
        value: match[3] ?? match[4] ?? match[5] ?? null,
        ci: Boolean(match[6] && match[6].toLowerCase() === 'i') });
    } else if ((match = /^::?([A-Za-z-]+)(?:\(([\s\S]*)\))?$/
        .exec(rest)) && match[2] !== undefined ||
        (match = /^::?([A-Za-z-]+)/.exec(rest))) {
      // Pseudo with a parenthesized argument list consumes
      // to its matching close; a bare pseudo is one name.
      const open = rest.indexOf('(');
      if (open !== -1 && /^::?[A-Za-z-]+\(/.test(rest)) {
        let depth = 0;
        let end = -1;
        for (let i = open; i < rest.length; i += 1) {
          if (rest[i] === '(') depth += 1;
          else if (rest[i] === ')') {
            depth -= 1;
            if (depth === 0) { end = i; break; }
          }
        }
        if (end === -1) return null;
        compound.pseudos.push({
          name: match[1].toLowerCase(),
          args: rest.slice(open + 1, end),
        });
        rest = rest.slice(end + 1);
        continue;
      }
      compound.pseudos.push({ name: match[1].toLowerCase(),
        args: null });
      rest = rest.slice(match[0].length);
      continue;
    } else {
      return null;
    }
    rest = rest.slice(match[0].length);
  }
  return compound;
}
// A selector chain: compounds left-to-right, each with the
// combinator joining it to the previous compound.
function parseSelector(text) {
  const parts = [];
  let depth = 0;
  let current = '';
  let combinator = null;
  const flush = () => {
    const trimmed = current.trim();
    current = '';
    if (!trimmed) return true;
    const compound = parseCompound(trimmed);
    if (!compound) return false;
    parts.push({ combinator, compound });
    combinator = ' ';
    return true;
  };
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (char === '(' || char === '[') depth += 1;
    else if (char === ')' || char === ']') depth -= 1;
    if (depth === 0 && (char === '>' || char === '+' ||
        char === '~')) {
      if (!flush()) return null;
      combinator = char;
      continue;
    }
    if (depth === 0 && /\s/.test(char)) {
      if (current.trim() && !flush()) return null;
      continue;
    }
    current += char;
  }
  if (!flush() || !parts.length) return null;
  parts[0].combinator = null;
  return parts;
}
function elementDescriptor(tag, attrs, siblings) {
  const classes = (attrs.get('class') || '')
    .split(/\s+/).filter(Boolean);
  return { tag, attrs, classes: new Set(classes),
    id: (attrs.get('id') || '').trim() || null,
    siblings: siblings || [] };
}
function compoundMatches(compound, element, ancestors) {
  if (compound.tag && compound.tag !== '*' &&
      compound.tag !== element.tag) return false;
  if (!compound.classes.every((name) =>
      element.classes.has(name))) return false;
  if (!compound.ids.every((id) => element.id === id)) {
    return false;
  }
  for (const attr of compound.attrs) {
    const raw = element.attrs.get(attr.name);
    if (raw === undefined) return false;
    if (!attr.op) continue;
    const value = attr.ci ? raw.toLowerCase() : raw;
    const wanted = attr.ci ? attr.value.toLowerCase()
      : attr.value;
    const ok = attr.op === '=' ? value === wanted
      : attr.op === '~=' ? value.split(/\s+/).includes(wanted)
      : attr.op === '|=' ? value === wanted ||
          value.startsWith(wanted + '-')
      : attr.op === '^=' ? wanted !== '' &&
          value.startsWith(wanted)
      : attr.op === '$=' ? wanted !== '' &&
          value.endsWith(wanted)
      : wanted !== '' && value.includes(wanted);
    if (!ok) return false;
  }
  for (const pseudo of compound.pseudos) {
    if (['is', 'where', 'matches'].includes(pseudo.name)) {
      const options = splitTopLevel(pseudo.args || '', ',')
        .map((part) => parseSelector(part.trim()))
        .filter(Boolean);
      if (!options.some((chain) =>
          selectorMatches(chain, element, ancestors))) {
        return false;
      }
    } else if (pseudo.name === 'not') {
      const options = splitTopLevel(pseudo.args || '', ',')
        .map((part) => parseSelector(part.trim()))
        .filter(Boolean);
      if (options.some((chain) =>
          selectorMatches(chain, element, ancestors))) {
        return false;
      }
    } else if (pseudo.name === 'root') {
      if (element.tag !== 'html') return false;
    } else {
      return false;
    }
  }
  return true;
}
function selectorMatches(chain, element, ancestors) {
  const matchFrom = (at, el, above) => {
    if (!compoundMatches(chain[at].compound, el, above)) {
      return false;
    }
    if (at === 0) return true;
    const combinator = chain[at].combinator || ' ';
    if (combinator === '>') {
      return above.length > 0 &&
        matchFrom(at - 1, above[above.length - 1],
          above.slice(0, -1));
    }
    if (combinator === '+') {
      const prev = el.siblings[el.siblings.length - 1];
      return Boolean(prev) && matchFrom(at - 1, prev, above);
    }
    if (combinator === '~') {
      return el.siblings.some((sibling) =>
        matchFrom(at - 1, sibling, above));
    }
    for (let i = above.length - 1; i >= 0; i -= 1) {
      if (matchFrom(at - 1, above[i], above.slice(0, i))) {
        return true;
      }
    }
    return false;
  };
  return matchFrom(chain.length - 1, element, ancestors);
}
function styleBlockRules(lines) {
  const rules = [];
  let fence = null;
  const text = lines.filter((line) => {
    const transition = fenceTransition(line, fence);
    if (transition !== undefined) {
      fence = transition;
      return false;
    }
    return !fence;
  }).join('\n');
  for (const block of text.matchAll(
      /<style(?:\s[^>]*)?>([\s\S]*?)(?:<\/style\s*>|$)/gi)) {
    const css = cssUnescape(decodeHtmlEntities(block[1])
      .replace(/\/\*[\s\S]*?\*\//g, ''));
    for (const rule of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
      const declarations = normalizeStyle(rule[2]);
      if (!styleDeclHides(declarations)) continue;
      for (const selector of splitTopLevel(rule[1], ',')) {
        const chain = parseSelector(selector.trim());
        if (chain) rules.push(chain);
      }
    }
  }
  return rules;
}
function isHiddenTag(tag, attrs, rules, ancestors, siblings) {
  // Round 37: noscript/iframe/object/xmp/head/title content
  // is not rendered policy either (fallback, raw-text, or
  // document-head content), like template/script/style.
  // Round 38: datalist options, canvas/video/audio fallback,
  // and an SVG <desc> are not rendered either.
  if (['template', 'script', 'style', 'noscript', 'iframe',
    'object', 'xmp', 'head', 'title', 'textarea', 'noframes',
    'datalist', 'canvas', 'video', 'audio', 'desc',
    // Round 43: deleted text (<s>/<del>/<strike>) is
    // not policy, like a comment.
    's', 'del', 'strike']
    .includes(tag)) {
    return true;
  }
  if (attrs.has('hidden')) return true;
  if (tag === 'details' && !attrs.has('open')) return true;
  // A closed <dialog> renders nothing; <dialog open> shows.
  if (tag === 'dialog' && !attrs.has('open')) return true;
  // Spaced aria-hidden (aria-hidden = " true ") hides too;
  // tagAttributes already absorbs the spaces around "=".
  if ((attrs.get('aria-hidden') || '').trim().toLowerCase() ===
      'true') {
    return true;
  }
  // CSS comments and escapes cannot launder a declaration
  // (display/*x*/:none, displ\61y:none).
  if (styleDeclHides(normalizeStyle(attrs.get('style')))) {
    return true;
  }
  const element = elementDescriptor(tag, attrs, siblings);
  if (rules && rules.some((chain) =>
      selectorMatches(chain, element, ancestors || []))) {
    return true;
  }
  // Utility classes, variant/important spellings included
  // (!hidden, hidden!, sm:!hidden, sm:[display:none]):
  // the hidden/invisible family, collapse (Bootstrap,
  // unless .show), is-hidden/hide, text-transparent,
  // scale-0 kin, opacity-0, and arbitrary-property classes
  // ([display:none], [opacity:0]) judged by the same
  // declaration rule as inline style. A zero-size box
  // class pair with overflow-hidden/clip (w-0 h-0
  // overflow-hidden) collapses like the inline spelling.
  const baseClass = (name) => {
    const arbitrary = name.indexOf(':[');
    const base = name.startsWith('[') ? name
      : arbitrary !== -1
        ? name.slice(arbitrary + 1)
        : name.split(':').pop();
    return base.replace(/^!+|!+$/g, '');
  };
  const classes = [...element.classes].map(baseClass);
  const lower = classes.map((name) => name.toLowerCase());
  const HIDDEN_CLASSES = ['hidden', 'invisible', 'd-none',
    'sr-only', 'visually-hidden', 'visuallyhidden',
    'screen-reader-only', 'opacity-0', 'display-none',
    'is-hidden', 'hide', 'text-transparent', 'scale-0',
    'scale-x-0', 'scale-y-0', 'visibility-hidden'];
  if (lower.some((name) => HIDDEN_CLASSES.includes(name) ||
      /^(?:is-|has-)?(?:hidden|hide|invisible)$/.test(name) ||
      /^scale(?:-[xy])?-0$/.test(name) ||
      // Round 42 utility spellings, by shape: a short
      // prefix and/or responsive suffix around the hidden
      // stem (u-hidden, hidden-xs, uHidden, hiddenXs),
      // and the screen-reader-only camel/kebab family
      // (srOnly, sr-only, visuallyHidden). Negated forms
      // (not-hidden, unhidden) and overflow-hidden alone
      // stay visible.
      /^(?!(?:not|un|no)[-_])(?:[a-z]{1,3}[-_])?(?:hidden|invisible|hide)(?:[-_](?:xs|sm|md|lg|xl|xxl|only|all|up|down|mobile|desktop|print|screen))?$/
        .test(name) ||
      /^(?:sr|screen[-_]?reader|visually)[-_]?only$/.test(name) ||
      /^visually[-_]?hidden$/.test(name))) {
    return true;
  }
  // Camel spellings judge by their segments: srOnly,
  // visuallyHidden, uHidden, hiddenXs hide like the
  // kebab spellings above.
  const camelHidden = classes.some((name) => {
    const segments = name
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const joined = segments.join('-');
    return joined === 'sr-only' ||
      joined === 'visually-hidden' ||
      (/^(?:[a-z]{1,3}-)?(?:hidden|invisible|hide)(?:-(?:xs|sm|md|lg|xl|xxl|only|all|up|down|mobile|desktop|print|screen))?$/
        .test(joined) &&
       !segments.includes('overflow') &&
       !segments.includes('not') &&
       !segments.includes('un'));
  });
  if (camelHidden) return true;
  // Round 43 utility spellings, by segment shape: a
  // hidden/hide/invisible segment anywhere in the class
  // name hides (text-hide, text-hidden, a11y-hidden,
  // accessibility-hidden, aria-hidden-class,
  // clip-hidden, hide-text, hidden-x, hidden-xx,
  // is-sr-only, sr-only-focusable), as do the
  // display-none responsive family (d-md-none,
  // d-lg-none), opacity-0 with a responsive suffix
  // (opacity-0-md), offscreen/off-screen, and
  // collapsed. Negated forms (not-hidden, unhidden,
  // no-hide) and overflow-hidden alone stay visible.
  const segmentHidden = classes.some((name) => {
    const segments = name
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    if (!segments.length) return false;
    if (['not', 'un', 'no', 'non'].includes(segments[0])) {
      return false;
    }
    if (segments.join('-') === 'overflow-hidden' ||
        /^overflow-[xy]-hidden$/.test(segments.join('-'))) {
      return false;
    }
    if (segments.some((segment) =>
        ['hidden', 'hide', 'invisible', 'collapsed',
          'collapsing', 'offscreen', 'clipped',
          'strikeout', 'strikethrough'].includes(segment))) {
      return true;
    }
    // Round 44 hidden utility shapes: a11y-only /
    // accessibility-only (screen-reader-only kin),
    // transparent text, opacity-00, font-size-0,
    // clip, visibility-collapse, and a line-through
    // class (deleted text) hide like sr-only.
    if (segments.includes('only') &&
        segments.some((segment) =>
          ['sr', 'a11y', 'accessibility', 'visually',
            'screen', 'reader'].includes(segment))) {
      return true;
    }
    if (segments.join('-') === 'transparent' ||
        segments.join('-') === 'clip' ||
        segments.join('-') === 'line-through' ||
        segments.join('-') === 'visibility-collapse' ||
        segments.join('-') === 'font-size-0') return true;
    if (segments[0] === 'opacity' &&
        /^0+$/.test(segments[1] || '')) return true;
    if (segments.includes('sr') &&
        segments.includes('only')) return true;
    if (segments[0] === 'd' &&
        segments[segments.length - 1] === 'none') {
      return true;
    }
    if (segments[0] === 'opacity' && segments[1] === '0') {
      return true;
    }
    if (segments[0] === 'off' && segments[1] === 'screen') {
      return true;
    }
    if (segments[0] === 'display' &&
        segments[segments.length - 1] === 'none') {
      return true;
    }
    return false;
  });
  if (segmentHidden) return true;
  if (lower.includes('collapse') && !lower.includes('show')) {
    return true;
  }
  for (const name of classes) {
    const arbitrary = /^\[([A-Za-z-]+):([\s\S]+)\]$/.exec(name);
    if (arbitrary && styleDeclHides(normalizeStyle(
        arbitrary[1] + ':' +
        arbitrary[2].replace(/_/g, ' ')))) {
      return true;
    }
    // Tailwind arbitrary font size: text-[0px] / text-[0].
    const textSize = /^text-\[(.+)\]$/.exec(name);
    if (textSize && isZeroValue(
        normalizeStyle(textSize[1]))) return true;
  }
  // Round 44: a far-off arbitrary position
  // (left-[-9999px] and kin) renders off-screen, and
  // a zero-size box class alone (w-0, h-0, size-0)
  // collapses its content like the overflow-clipped
  // pair always did.
  if (lower.some((name) =>
      /^-?(?:left|top|right|bottom|indent|ml|mr|mt|mb|translate-x|translate-y)-\[-\d{3,}(?:px|rem|em)?\]$/
        .test(name))) return true;
  const zeroWidth = lower.some((name) =>
    ['w-0', 'size-0', 'max-w-0', 'width-0'].includes(name));
  const zeroHeight = lower.some((name) =>
    ['h-0', 'size-0', 'max-h-0', 'height-0'].includes(name));
  return zeroWidth || zeroHeight;
}
function visibleLines(lines) {
  const rules = styleBlockRules(lines);
  const state = { comment: false, stack: [], pending: null,
    codeRun: 0, fence: null, fenceHidden: false,
    rootChildren: [] };
  const isHidden = () => state.stack.some((entry) => entry.hidden);
  const rawTag = () => {
    const top = state.stack[state.stack.length - 1];
    return top && top.raw ? top.tag : null;
  };
  return lines.map((line) => {
    if (state.fence) {
      const transition = fenceTransition(line, state.fence);
      if (transition !== undefined) state.fence = transition;
      return state.fenceHidden ? '' : line;
    }
    if (!line.trim() && state.codeRun && !state.comment &&
        !state.pending) {
      // A blank line ends the paragraph: an unmatched code-span
      // delimiter before it was literal text, not an open span
      // swallowing the policy below.
      state.codeRun = 0;
      return '';
    }
    if (!state.comment && !state.codeRun && !state.pending &&
        !rawTag()) {
      const transition = fenceTransition(line, null);
      if (transition !== undefined) {
        state.fence = transition;
        state.fenceHidden = isHidden();
        return state.fenceHidden ? '' : line;
      }
    }
    let rest = state.pending ? state.pending + ' ' + line : line;
    state.pending = null;
    let visible = '';
    const emit = (text) => { if (!isHidden()) visible += text; };
    while (rest) {
      if (state.comment) {
        const close = /--!?>/.exec(rest);
        if (!close) { rest = ''; break; }
        state.comment = false;
        rest = rest.slice(close.index + close[0].length);
        continue;
      }
      const raw = rawTag();
      if (raw) {
        const close = new RegExp('</' + raw + '(?:\\s[^>]*)?>', 'i')
          .exec(rest);
        if (!close) {
          // A close tag split across lines (</script\n>) is
          // still the close; carry the partial tag over.
          const partial = new RegExp('</' + raw + '\\s*$', 'i')
            .exec(rest);
          if (partial) state.pending = partial[0];
          rest = '';
          break;
        }
        state.stack.pop();
        rest = rest.slice(close.index + close[0].length);
        continue;
      }
      if (state.codeRun) {
        const runs = /`+/g;
        let run;
        let closed = false;
        while ((run = runs.exec(rest)) !== null) {
          if (run[0].length === state.codeRun) {
            emit(rest.slice(0, run.index + run[0].length));
            rest = rest.slice(run.index + run[0].length);
            state.codeRun = 0;
            closed = true;
            break;
          }
        }
        if (!closed) { emit(rest); rest = ''; }
        continue;
      }
      const commentAt = rest.indexOf('<!--');
      const tagMatch = /<\/?[A-Za-z][A-Za-z0-9-]*(?=[\s/>]|$)/
        .exec(rest);
      const codeMatch = /`+/.exec(rest);
      const candidates = [
        [commentAt, 'comment'],
        [tagMatch ? tagMatch.index : -1, 'tag'],
        [codeMatch ? codeMatch.index : -1, 'code'],
      ].filter(([at]) => at !== -1)
        .sort((a, b) => a[0] - b[0]);
      if (!candidates.length) { emit(rest); rest = ''; break; }
      const [at, kind] = candidates[0];
      emit(rest.slice(0, at));
      rest = rest.slice(at);
      if (kind === 'code') {
        const run = /^`+/.exec(rest)[0];
        emit(run);
        state.codeRun = run.length;
        rest = rest.slice(run.length);
        continue;
      }
      if (kind === 'comment') {
        // Abrupt comment closes (<!--> and <!--->) end the
        // comment immediately; what follows is visible policy.
        if (rest.startsWith('<!-->')) { rest = rest.slice(5); continue; }
        if (rest.startsWith('<!--->')) { rest = rest.slice(6); continue; }
        state.comment = true;
        rest = rest.slice(4);
        continue;
      }
      // A tag: find its end outside quoted attribute values; a
      // tag with no end on this line continues on the next.
      let end = -1;
      let quote = null;
      for (let i = 1; i < rest.length; i += 1) {
        const char = rest[i];
        if (quote) { if (char === quote) quote = null; }
        else if (char === '"' || char === "'") quote = char;
        else if (char === '>') { end = i; break; }
      }
      // A "<word" whose would-be attributes are prose
      // ("category: <authz — legacy. Owner: ...", a
      // comparison) is literal text, not a tag swallowing
      // the entry: attribute interiors are name[=value]
      // pairs, never sentence punctuation outside quotes.
      const proseInterior = (inner) => /[\u2014\u2013]|\.\s|:\s/
        .test(inner.replace(/"[^"]*"|'[^']*'/g, ''));
      if (end === -1) {
        if (proseInterior(rest.slice(1))) {
          emit('<');
          rest = rest.slice(1);
          continue;
        }
        state.pending = rest; rest = ''; break;
      }
      const tagText = rest.slice(0, end + 1);
      const parsed = /^<(\/?)([A-Za-z][A-Za-z0-9-]*)([\s\S]*?)\/?>$/
        .exec(tagText);
      if (!parsed || proseInterior(parsed[3])) {
        emit('<');
        rest = rest.slice(1);
        continue;
      }
      rest = rest.slice(end + 1);
      const tag = parsed[2].toLowerCase();
      // Round 42: a qualifier spelled as an angle tag
      // ("Status: confirmed <draft>", "<prototype>
      // confirmed") is qualifier TEXT, not markup to
      // strip: stripping it laundered the status into a
      // plain confirmation. Emit it as visible text (a
      // hidden-attributed spelling still hides normally
      // below). The vocabulary is the shared qualifier
      // set plus the illustrative/policy families.
      const qualifierTag = QUALIFIER_NEGATIONS.has(tag) ||
        ILLUSTRATIVE_QUALIFIERS.includes(tag) ||
        /^(?:prototype|mock|demo|fake|test|sandbox|trial|fictional|simulated|example|sample|placeholder|hypothetical|illustrative|dummy|specimen|exemplar|toy|pretend|fabricated|imaginary|nonexistent|prior|historical|legacy|outdated|future|upcoming|old|past|draft|pending|proposed|inactive|revoked|void|withdrawn|suspended|lapsed|expired|unverified|tentative|conditional|partial|stale|deprecated|cancelled|canceled|rejected|denied|disputed|uncertain|unresolved|open)$/
          .test(tag);
      if (qualifierTag && parsed[1] === '/') {
        emit(tagText);
        continue;
      }
      if (qualifierTag && parsed[1] !== '/') {
        const tagAttrs = tagAttributes(parsed[3]);
        const hiddenSpelling = tagAttrs.has('hidden') ||
          (tagAttrs.get('aria-hidden') || '').trim()
            .toLowerCase() === 'true' ||
          styleDeclHides(normalizeStyle(tagAttrs.get('style')));
        if (!hiddenSpelling) {
          emit(tagText);
          continue;
        }
      }
      if (parsed[1] === '/') {
        // Close the matching open element (and anything left
        // unclosed inside it); a stray close closes nothing.
        for (let i = state.stack.length - 1; i >= 0; i -= 1) {
          if (state.stack[i].tag === tag) {
            state.stack.length = i;
            break;
          }
        }
        continue;
      }
      const selfClosing = /\/\s*>$/.test(tagText);
      if (selfClosing || VOID_TAGS.has(tag)) continue;
      const attrs = tagAttributes(parsed[3]);
      // Ancestor/sibling descriptors let <style> selector
      // combinators (.wrap .gone, .wrap > .gone, .a + .b)
      // judge the element in its real position.
      const parent = state.stack[state.stack.length - 1];
      const siblings = parent ? parent.children
        : state.rootChildren;
      const descriptor = elementDescriptor(tag, attrs,
        [...siblings]);
      const hidden = isHiddenTag(tag, attrs, rules,
        state.stack.map((entry) => entry.descriptor),
        descriptor.siblings);
      siblings.push(descriptor);
      state.stack.push({
        tag, descriptor, children: [], hidden,
        raw: ['script', 'style', 'xmp', 'title', 'textarea',
          'iframe'].includes(tag),
      });
    }
    if (!state.fence && !state.comment && !state.codeRun &&
        !state.pending && !isHidden()) {
      const transition = fenceTransition(visible, null);
      if (transition !== undefined) {
        state.fence = transition;
        state.fenceHidden = false;
      }
    }
    return visible;
  });
}

// Parse one model file into invariants / exclusions / accepted risks.
// Entries are bullets under their section heading; indented
// continuation lines belong to the entry above them.
function parseModel(relative, text) {
  const parsed = { file: relative, invariants: [], exclusions: [],
    acceptedRisks: [], unparsed: [] };
  let section = null;
  let sectionLevel = 0;
  let current = null;
  let fence = null;
  let indentedCode = false;
  let blankSeen = true;
  const rawLines = text.split(/\r?\n/);
  const lines = visibleLines(rawLines);
  // Setext headings: a text line underlined with === (level 1) or
  // --- (level 2) is a heading ("Accepted risks\n---"), not prose
  // the parser may skip past an expired risk.
  const setext = new Map();
  for (let i = 0; i + 1 < lines.length; i += 1) {
    const underline = /^\s{0,3}(=+|-+)\s*$/.exec(lines[i + 1]);
    const title = lines[i].trim();
    if (underline && title && !/^(#{1,6}\s|[-*+]\s|\d+[.)]\s|>|```|~~~)/.test(title) &&
        !/^\s{4}/.test(lines[i])) {
      setext.set(i, underline[1][0] === '=' ? 1 : 2);
    }
  }
  lines.forEach((line, index) => {
    const transition = fenceTransition(line, fence);
    if (transition !== undefined) { fence = transition; current = null; return; }
    if (fence) return;
    if (setext.has(index)) {
      // Judge the raw heading text: visibleLines strips
      // tags, so "Exclusions <demo>" would lose its
      // qualifier. The visible line being a heading at
      // all proves it is not hidden.
      const headingText = rawLines[index] || line;
      const named = sectionOf(headingText);
      const level = setext.get(index);
      if (isNegatedPolicyHeading(headingText)) {
        section = null;
        sectionLevel = 0;
      } else if (named) {
        section = named;
        sectionLevel = level;
      } else if (!section || level <= sectionLevel) {
        section = null;
        sectionLevel = 0;
      }
      current = null;
      blankSeen = false;
      return;
    }
    if (index > 0 && setext.has(index - 1)) return; // underline
    const rawHeadingLine = /^(#{1,6})\s+(.*)$/
      .exec(rawLines[index] || '');
    // A heading whose whole text is deleted/hidden
    // markup (## <span class="line-through">
    // Exclusions</span>) renders as a bare marker in
    // the visible line; judge the raw heading so it
    // closes any live section instead of leaving the
    // entries below it in the previous one.
    const heading = /^(#{1,6})\s+(.*)$/.exec(line) ||
      (/^#{1,6}$/.test(line.trim()) ? rawHeadingLine : null);
    if (heading) {
      const rawHeading = /^(#{1,6})\s+(.*)$/
        .exec(rawLines[index] || '');
      const headingText = rawHeading ? rawHeading[2]
        : heading[2];
      const named = sectionOf(headingText);
      if (isNegatedPolicyHeading(headingText)) {
        section = null;
        sectionLevel = 0;
      } else if (named) {
        section = named;
        sectionLevel = heading[1].length;
      } else if (!section || heading[1].length <= sectionLevel) {
        section = null;
        sectionLevel = 0;
      }
      // A deeper subheading inside a section keeps the section.
      current = null;
      blankSeen = false;
      return;
    }
    if (!line.trim()) { blankSeen = true; return; }
    // Indented code blocks are examples, not policy: a bullet
    // indented 4+ spaces with no live entry above it (or after a
    // blank line) is code, and following indented lines stay code
    // until dedent. It must not resolve as an exclusion.
    const indent = /^(\t| *)/.exec(line)[1].replace(/\t/g, '    ').length;
    if (indentedCode && indent >= 4) return;
    indentedCode = false;
    if (indent >= 4 && (!current || blankSeen)) {
      indentedCode = true;
      current = null;
      blankSeen = false;
      return;
    }
    blankSeen = false;
    if (!section) return;
    // -, *, + and numbered (1. / 1)) list items are all entries.
    const bullet = /^\s*(?:[-*+]|\d{1,9}[.)])\s+(.*)$/.exec(line);
    if (bullet) {
      current = { text: bullet[1].trim(), line: index + 1, file: relative };
      parsed[section].push(current);
    } else if (current && /^\s+\S/.test(line) &&
        !/^\s*\|/.test(line)) {
      current.text += ' ' + line.trim();
    } else if (line.trim()) {
      // A non-bullet block inside a named section (a table row,
      // a paragraph accepted risk) is policy the bullet parser
      // cannot see: record it as unparsed so check surfaces it
      // as a gap instead of silently exiting clean over an
      // expired table-row risk. Contiguous lines are one block.
      current = null;
      const last = parsed.unparsed[parsed.unparsed.length - 1];
      if (last && last.section === section &&
          last.endLine === index) {
        last.text += ' ' + line.trim();
        last.endLine = index + 1;
      } else {
        parsed.unparsed.push({ section, text: line.trim(),
          line: index + 1, endLine: index + 1, file: relative });
      }
    }
  });
  for (const invariant of parsed.invariants) {
    const id = /\bINV-[1-9]\d{0,8}\b/.exec(invariant.text);
    invariant.id = id ? id[0] : null;
  }
  for (const list of [parsed.exclusions, parsed.acceptedRisks]) {
    for (const entry of list) {
      const id = /\b(?:EXC|AR|RISK)-[1-9]\d{0,8}\b/.exec(entry.text);
      entry.id = id ? id[0] : null;
      Object.assign(entry, parseEntryFields(entry.text));
    }
  }
  return parsed;
}

function hiddenCharProblems(relative, text) {
  const problems = [];
  text.split(/\r?\n/).forEach((line, index) => {
    const found = new Set();
    for (const char of line) {
      if (char !== '\t' && CONTROL_OR_BIDI.test(char)) {
        found.add('U+' + char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0'));
      }
    }
    if (found.size) {
      problems.push({
        kind: 'hidden-characters',
        file: relative,
        line: index + 1,
        message: 'hidden/control/bidi characters (' + [...found].join(', ') +
          ') in policy file — text a reviewer cannot see must not steer a review',
      });
    }
  });
  return problems;
}

function isPathLike(span) {
  if (/^[a-z][a-z0-9+.-]*:/i.test(span)) return false;
  const bare = span.replace(/:\d+(-\d+)?$/, '');
  // Space paths (`src/my file.js`) are paths: a backticked
  // span with a slash and a path extension (or a trailing
  // slash) is one mention, spaces included. Prose spans
  // (`require owner`, `src/a.js covered`) have no extension
  // at the end and stay prose.
  if (/\s/.test(span)) {
    return bare.includes('/') &&
      (PATH_EXT.test(bare) || bare.endsWith('/'));
  }
  // Extensionless well-known files are paths too: a scope of
  // `Makefile` / `Dockerfile` must not drop to category-only.
  if (/^(?:Makefile|makefile|GNUmakefile|Dockerfile|dockerfile|Containerfile|Jenkinsfile|Procfile|Gemfile|Rakefile|Podfile|Brewfile|Vagrantfile|LICENSE|LICENCE|NOTICE|README|CHANGELOG|AUTHORS|COPYING|INSTALL)$/
      .test(bare)) return true;
  if (/^\.[A-Za-z][A-Za-z0-9_-]*$/.test(bare)) return true;
  return bare.includes('/') || PATH_EXT.test(bare);
}

function isSymbolLike(span) {
  const bare = span.replace(/\(\)$/, '');
  if (!/^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$/.test(bare)) return false;
  if (/^(INV|EXC|AR|RISK)-\d+$/.test(bare)) return false;
  const last = bare.split('.').pop();
  // Only check names that look like code, not plain English words:
  // camelCase, PascalCase, snake_case, SCREAMING_CONST, or dotted access.
  return bare.includes('.') || /[a-z][A-Z]/.test(last) || /^[A-Z][a-z]/.test(last) ||
    last.includes('_');
}

// Build the symbol corpus from repo text files, excluding the model
// files themselves (a symbol named only in the model is exactly the
// stale reference we are hunting) and secret/binary files.
function buildCorpus(root, files, modelSet) {
  const chunks = [];
  const gaps = [];
  let bytes = 0;
  let count = 0;
  for (const relative of files) {
    // ONE secret definition: the shared isSecretCitationPath
    // (lib.js). A citation-secret file (.pgpass, client.ovpn,
    // a/id_rsa/b, .config/gh/hosts.yml, ...) is never read
    // into the symbol corpus, exactly as it is never cited or
    // content-hashed by the baseline.
    if (modelSet.has(relative) || BINARY_EXT.test(relative) ||
        isSecretCitationPath(relative)) continue;
    if (count >= MAX_CORPUS_FILES || bytes >= MAX_CORPUS_BYTES) {
      gaps.push({ scope: 'symbol-corpus', reason: 'corpus cap reached; symbol check is partial' });
      break;
    }
    try {
      const absolute = path.join(root, relative);
      const stat = fs.lstatSync(absolute);
      if (!stat.isFile() || stat.size > MAX_CORPUS_FILE_BYTES) continue;
      chunks.push(fs.readFileSync(absolute, 'utf8'));
      bytes += stat.size;
      count += 1;
    } catch (_) {
      gaps.push({ scope: relative, reason: 'unreadable during symbol check' });
    }
  }
  return { text: chunks.join('\n'), gaps, filesChecked: count };
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Stale-reference check: every backticked path must exist (relative to
// the repo root or the model's directory) and every backticked code
// symbol must occur somewhere in the repo outside the model files.
function staleProblems(root, modelFile, text, corpus, symbolCache) {
  const problems = [];
  const modelDir = path.posix.dirname(modelFile);
  let fence = null;
  visibleLines(text.split(/\r?\n/)).forEach((line, index) => {
    const transition = fenceTransition(line, fence);
    if (transition !== undefined) { fence = transition; return; }
    if (fence) return;
    for (const span of backtickSpans(line)) {
      if (isPathLike(span)) {
        const lineRef = /:(\d+)(?:-\d+)?$/.exec(span);
        const bare = span.replace(/:\d+(-\d+)?$/, '').replace(/^\.\//, '');
        if (path.isAbsolute(bare) || bare.split('/').includes('..')) {
          problems.push({
            kind: 'escaping-reference', file: modelFile, line: index + 1,
            message: 'reference `' + span + '` escapes the repository; not followed',
          });
          continue;
        }
        const globAt = bare.indexOf('*');
        const checkPath = globAt === -1 ? bare : bare.slice(0, globAt).replace(/\/[^/]*$/, '');
        const candidates = [checkPath, modelDir === '.' ? checkPath : modelDir + '/' + checkPath];
        let found = null;
        for (const candidate of candidates) {
          try {
            const stat = fs.lstatSync(path.join(root, candidate));
            found = { candidate, stat };
            break;
          } catch (_) { /* try next candidate */ }
        }
        if (!found) {
          problems.push({
            kind: 'stale-path', file: modelFile, line: index + 1,
            message: 'referenced path `' + span + '` does not exist',
          });
          continue;
        }
        if (found.stat.isSymbolicLink()) {
          let resolved = null;
          try {
            resolved = path.resolve(path.dirname(path.join(root, found.candidate)),
              fs.readlinkSync(path.join(root, found.candidate)));
          } catch (_) { /* dangling */ }
          if (!resolved || !inside(root, resolved)) {
            problems.push({
              kind: 'escaping-symlink-reference', file: modelFile, line: index + 1,
              message: 'referenced path `' + span + '` is a symlink escaping the repository',
            });
            continue;
          }
        }
        if (lineRef && found.stat.isFile() && found.stat.size <= MAX_CORPUS_FILE_BYTES) {
          try {
            const lineCount = fs.readFileSync(path.join(root, found.candidate), 'utf8')
              .split('\n').length;
            if (Number(lineRef[1]) > lineCount) {
              problems.push({
                kind: 'stale-line', file: modelFile, line: index + 1,
                message: 'referenced line `' + span + '` is past end of file (' +
                  lineCount + ' lines)',
              });
            }
          } catch (_) { /* unreadable target: existence already proven */ }
        }
      } else if (isSymbolLike(span) && corpus) {
        const bare = span.replace(/\(\)$/, '');
        const last = bare.split('.').pop();
        // Cache per symbol and cap unique symbols: a hostile model must
        // not turn the checker into an unbounded corpus scan.
        if (!symbolCache.has(last)) {
          if (symbolCache.size >= MAX_SYMBOLS_CHECKED) {
            symbolCache.set(last, null); // over budget: gap recorded by caller
          } else {
            symbolCache.set(last,
              new RegExp('\\b' + escapeRegExp(last) + '\\b').test(corpus.text));
          }
        }
        if (symbolCache.get(last) === false) {
          problems.push({
            kind: 'stale-symbol', file: modelFile, line: index + 1,
            message: 'referenced symbol `' + span + '` does not occur in the repository',
          });
        }
      }
    }
  });
  return problems;
}

function todayString(options) {
  if (options.today) return options.today;
  return new Date().toISOString().slice(0, 10);
}

function daysBetween(fromYmd, toYmd) {
  return Math.round((Date.parse(toYmd + 'T00:00:00Z') -
    Date.parse(fromYmd + 'T00:00:00Z')) / 86400000);
}

// Glob scope paths: an anchored glob (a literal directory
// prefix before the first wild segment: `src/admin/**`,
// `src/*.js`, `src/**/a.js`) matches the files it names —
// `*`/`?` stay inside one segment, `**` crosses segments.
// An unanchored or brace/class glob (`**/*.js`, `{src,lib}/**`)
// is not matched and not inert: exclusionScope reports it
// broad, so the exclusion is unresolved and suppresses
// nothing until it is narrowed to an anchored scope.
function isSupportedGlob(scopePath) {
  if (!/[*?]/.test(scopePath)) return true;
  if (/[{}\[\]\\]/.test(scopePath)) return false;
  const segments = scopePath.split('/');
  const firstWild = segments.findIndex((segment) =>
    /[*?]/.test(segment));
  if (firstWild === -1) return true;
  // A lone root segment with literal text (`*.js`) matches
  // root files only; a bare `*`/`**` first segment with more
  // path after it is unanchored.
  if (firstWild === 0) {
    return segments.length === 1 &&
      segments[0].replace(/[*?]/g, '').length > 0;
  }
  return true;
}

function scopePathMatches(scopePath, file) {
  if (!/[*?]/.test(scopePath)) {
    return file === scopePath ||
      file.startsWith(scopePath.replace(/\/?$/, '/'));
  }
  if (!isSupportedGlob(scopePath)) return false;
  if (scopePath.endsWith('/**') &&
      file === scopePath.slice(0, -3)) return true;
  let pattern = '^';
  for (let i = 0; i < scopePath.length; i += 1) {
    const char = scopePath[i];
    if (char === '*') {
      if (scopePath[i + 1] === '*') {
        if (scopePath[i + 2] === '/') {
          pattern += '(?:.*/)?';
          i += 2;
        } else {
          pattern += '.*';
          i += 1;
        }
      } else {
        pattern += '[^/]*';
      }
    } else if (char === '?') {
      pattern += '[^/]';
    } else {
      pattern += char.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(pattern + '$').test(file);
}

// A bare filename scope in a nested model names the file
// beside the model: `auth.js` in src/SECURITY_MODEL.md is
// src/auth.js, never the root auth.js. Paths with a slash
// stay repository-relative, as before.
function resolvedScopePaths(entry, paths) {
  const modelDir = entry && entry.file
    ? path.posix.dirname(String(entry.file).split('\\').join('/'))
    : '.';
  if (!modelDir || modelDir === '.') return paths;
  return paths.map((scopePath) =>
    scopePath.includes('/') ? scopePath
      : modelDir + '/' + scopePath);
}

// An exclusion suppresses only when it is resolved: confirmed status,
// a named owner, an unexpired review-by date, and a scope (paths
// and/or categories) that matches the finding. Anything unresolved
// suppresses nothing — it is a question, not a permission.
function exclusionScope(entry) {
  // Negation-aware, with the same vocabulary as baseline
  // scopeCovers (SCOPE_NEGATIONS from findings.js), erring wide:
  // any negation token in the scope clause around a mention
  // negates that mention. The clause is bounded by the previous
  // / next scope mention and by sentence boundaries, so
  // "Scope: `src/b.js` only, explicitly not `src/a.js`" scopes
  // b and negates a, while long negation phrases still bind:
  // "not in any way shape or form covering `src/a.js`",
  // "`src/a.js` is in no way covered / by no means covered /
  // remains entirely outside coverage / has never been
  // covered", "category: authz is in no way covered", and
  // "not in any way shape or form category: authz" all negate.
  // A mention negated anywhere removes that path/category
  // (ambiguous = not scoped), and a scope that only negates
  // (no positive path or category left) resolves nothing.
  // Zero-width/control characters must not defeat negation
  // ("ex\u200bcluded"): strip them before tokenizing. The
  // model checker separately flags hidden characters.
  // Confusable folding first: a negation spelled with a
  // Cyrillic/Greek lookalike, fullwidth letters, or accents
  // ("\u0435xcluded", "p\u0435nding") tokenizes as the word
  // it reads as, so it cannot slip past the qualifier set.
  // foldConfusables maps \u2260 to "=" and \u2209 to the
  // in-sign; preserve both through the fold or a negated
  // scope ("category \u2260 authz", "\u2260`src/a.js`") reads
  // as a plain separator/assignment. Round 41: the
  // overlay-negated glyphs (\u220c \u2262 \u21ae and kin)
  // decompose to their positive base plus a combining
  // slash the fold strips, so preserve them the same way
  // or "\u220c`src/a.js`" reads as membership, not negation.
  const NEGATED_GLYPHS = ['\u220c', '\u2262', '\u21ae',
    '\u2249', '\u2204', '\u2284', '\u2285', '\u226d',
    '\u2224', '\u2226', '\u2288', '\u2289'];
  // Deleted scope text (~~`src/a.js`~~, Pandoc
  // [`src/a.js`]{.strikeout}, entity-tilde and
  // line-through spellings, round 44) is removed
  // before mention judging; the empty Scope: field
  // left behind is unresolved below, never widened
  // to category-only.
  let rawText = stripDeletedText(String(entry.text || ''))
    .replace(/\u2260/g, '\uE002').replace(/\u2209/g, '\uE003');
  NEGATED_GLYPHS.forEach((glyph, at) => {
    rawText = rawText.split(glyph)
      .join(String.fromCharCode(0xE006 + at));
  });
  let text = foldConfusables(rawText)
    .replace(/\uE002/g, '\u2260').replace(/\uE003/g, '\u2209');
  NEGATED_GLYPHS.forEach((glyph, at) => {
    text = text.split(String.fromCharCode(0xE006 + at))
      .join(glyph);
  });
  text = text.replace(/[\u0000-\u001f\u007f-\u009f]/g, '')
    .replace(INVISIBLE_STRIP, '');
  const isNegToken = (token) => token.replace(/'/g, '').split('-')
    .some((part) => SCOPE_NEGATIONS.has(part));
  const clauseTokens = (chunk) => chunk.toLowerCase()
    .replace(/[‘’]/g, "'").split(/[^a-z']+/).filter(Boolean);
  // Collect every scope mention (backticked path, bare Scope:
  // value, category list) with its span, so negation windows
  // stop at neighbouring mentions instead of bleeding across
  // them. A bare scope name (`admin`, Scope: admin,
  // Scope: Makefile, Scope: src/admin) is a path restriction:
  // dropping it would widen the exclusion to category-only,
  // suppressing that category across the whole tree.
  const mentions = [];
  const spanPattern = /`([^`\n]+)`/g;
  let spanMatch;
  while ((spanMatch = spanPattern.exec(text)) !== null) {
    const span = spanMatch[1].trim();
    const broadSpan = ['.', './', '*', '**', '/', '**/*', './**']
      .includes(span);
    const bareName = /^[a-z][a-z0-9_-]*$/.test(span);
    const beforeSpan = text.slice(0, spanMatch.index)
      .split(/[.;\n]/).pop();
    const afterSpan = text.slice(
      spanMatch.index + spanMatch[0].length,
      spanMatch.index + spanMatch[0].length + 60);
    const inScopePosition = /\bscope\b/i.test(beforeSpan) ||
      /^\s*(?:categor(?:y|ies)|owner|review[-\s]by|status)\b/i
        .test(afterSpan);
    if (!broadSpan && !isPathLike(span) &&
        !(bareName && inScopePosition)) continue;
    mentions.push({
      kind: 'path',
      value: span.replace(/:\d+(-\d+)?$/, '').replace(/^\.\//, ''),
      start: spanMatch.index,
      end: spanMatch.index + spanMatch[0].length,
      // Round 38: Scope: !`src/a.js` negates the file;
      // the symbol is not a token, so mark it on the mention.
      // Round 39: any attached negation-symbol cluster
      // (-`src/a.js`, ^`src/a.js`, !=`src/a.js`,
      // <>`src/a.js`) negates the same way; benign wrappers
      // (**`src/a.js`**, (`src/a.js`)) do not.
      symbolNegated: (() => {
        const before = text.slice(0, spanMatch.index);
        // Attached symbol cluster (round 40: the full
        // \u2260\u2209\u2212\u2014+*\u2717\u00d7 family joins
        // !~^\u00ac-; round 41: the not-a-member / not-
        // identical / no-entry / empty-set / cross and
        // set-minus glyphs \u220c\u2262\u21ae\u2298\u2205
        // \u2718\u2715\u2573\u2a2f\u2013\u2010\u2216 join
        // too): any of them negates the file; bold
        // (**`src/a.js`**) is a benign wrapper.
        const cluster = /([^\w\s`]+)$/.exec(before);
        if (cluster && !/^(\*\*|__)$/.test(cluster[1]) &&
            (hasNegationGlyph(cluster[1]) ||
             /[!~^\u2260\u00ac\u2209\u2212\u2014+*\u2717\u00d7\-\u220c\u2262\u21ae\u2298\u2205\u2718\u2715\u2573\u2a2f\u2013\u2010\u2216\u2249\u2204\u2284\u2285\u226d\u2224\u2226\u2288\u2289]/
              .test(cluster[1]) ||
             (cluster[1].includes('<') &&
              cluster[1].includes('>')))) return true;
        // A spaced unambiguous negation sign ("\u2260
        // `src/a.js`", "! `src/a.js`", "!! / \u2260\u2260 /
        // ^^ / -- `src/a.js`", round 41) negates the same
        // way; a spaced plus/star is list punctuation.
        // Round 43: any negation glyph by shape family
        // (hasNegationGlyph, lib.js), spaced as its own
        // token -- including a letter/digit base carrying
        // a combining stroke/solidus overlay (x\u0336
        // `src/a.js`) -- negates the mention.
        const spaced = /(\S+)\s+$/.exec(before);
        if (spaced && !spaced[1].includes('/') &&
            (hasNegationGlyph(spaced[1]) ||
             ['!=', '<>', '--'].includes(spaced[1]))) {
          return true;
        }
        return /(?:[\u2260\u2209\u2717\u00d7!~^\u00ac\u220c\u2262\u21ae\u2298\u2205\u2718\u2715\u2573\u2a2f\u2013\u2010\u2216\u2249\u2204\u2284\u2285\u226d\u2224\u2226\u2288\u2289\u2716\u274c\u26d4\u2300\u2296\u229d\u233d\u2349\u235c\u2572\u29b8\u29bb\u29bc\u29f5\u29f6\u29f7\u2a38\u2012\u2015\u2e3a\u2e3b\ufe58\ufe63\u{1f5d9}\u{1f6ab}]+|[^\w\s`][\u0334-\u0338\u20d2\u20d3\u20e0\u20e5\u20e6\u20eb]|!=|<>|--)\s+$/u
          .test(before);
      })(),
    });
  }
  // Unbackticked Scope: values, up to the next field or the
  // rationale dash. Backticked tokens are already mentions;
  // quoted/bare tokens (admin, "admin", Makefile, src/admin)
  // join them only in bare-value position — before the first
  // backticked mention. Prose after a backticked path ("`a.js`
  // is in no way covered", "`b.js` only, explicitly not
  // `a.js`") is negation/qualifier text, never extra paths:
  // minting it widened a negated scope back into a positive
  // one. Prose/negation words are not paths — a negation word
  // still negates the token after it via the mention window —
  // and all/everything is a broad scope, never a dropped one,
  // except in the "everything but/except X" construction,
  // where the broad remainder is unscoped and only X negates.
  const SCOPE_STOPWORDS = new Set(['only', 'and', 'or', 'plus',
    'the', 'a', 'an', 'this', 'that', 'these', 'those', 'area',
    'areas', 'surface', 'surfaces', 'module', 'modules',
    'component', 'components', 'file', 'files', 'directory',
    'directories', 'path', 'paths', 'tree', 'repo',
    'repository', 'codebase', 'application', 'app', 'system',
    'service', 'services', 'scope', 'category', 'categories',
    'owner', 'status', 'review', 'covered', 'included',
    'coverage', 'but', 'except', 'excluding',
    'is', 'are', 'was', 'were', 'be', 'been', 'in', 'on', 'of',
    'to', 'for', 'with', 'by', 'at', 'as', 'way', 'means',
    'shape', 'form', 'entirely', 'explicitly', 'remains',
    'remain', 'has', 'have', 'had', 'covering', 'outside',
    'every', 'each', 'including', 'includes', 'include',
    'limited', 'restricted', 'applies', 'apply']);
  const scopeFieldPattern = /\bscope\s*[:=]\s*/gi;
  let scopeField;
  while ((scopeField = scopeFieldPattern.exec(text)) !== null) {
    const valueStart = scopeField.index + scopeField[0].length;
    let segment = text.slice(valueStart);
    // A dash before a path-like token is scope negation
    // ("src/ -- src/a.js", round 41), not the rationale
    // boundary; a dash before prose still bounds the value.
    const boundary = /\b(?:categor(?:y|ies)|owner|review[-\s]by|expires?|status)\s*[:=]|\s(?:[—–]|--)\s+(?![A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+)|\.\s+(?=[A-Z*])/
      .exec(segment);
    if (boundary) segment = segment.slice(0, boundary.index);
    const firstTick = segment.indexOf('`');
    const bareTokens = [];
    // A spaced negation sign ("src/ ! src/a.js",
    // "src/ -- src/a.js") negates the next bare token
    // exactly like the attached spelling (round 41).
    let pendingSymbolNegation = false;
    const tokenPattern = /[^\s,;]+/g;
    let tokenMatch;
    while ((tokenMatch = tokenPattern.exec(segment)) !== null) {
      const raw = tokenMatch[0];
      if (raw.includes('`')) continue;
      for (const piece of raw.split('+')) {
        // A bare negation glyph token (src/ \u274e src/a.js,
        // src/ x\u0336 src/a.js) negates the next bare
        // token, like the spaced sign before a backticked
        // path; a glyph/overlay cluster attached to a bare
        // path (\u274esrc/a.js, x\u0336src/a.js) negates
        // that path. Judged by shape family, not a list.
        if (!piece.includes('/') &&
            hasNegationGlyph(piece) &&
            (/^[^A-Za-z0-9]+$/.test(piece) ||
             /^[A-Za-z0-9][\u0334-\u0338\u20d2\u20d3\u20e0\u20e5\u20e6\u20eb]+$/
               .test(piece))) {
          pendingSymbolNegation = true;
          continue;
        }
        const overlayAt = piece.search(
          /[\u0334-\u0338\u20d2\u20d3\u20e0\u20e5\u20e6\u20eb]/);
        if (overlayAt !== -1 && overlayAt <= 2 &&
            piece.includes('/')) {
          const rest = piece.slice(overlayAt + 1);
          if (rest) {
            bareTokens.push({ token: rest,
              lower: rest.toLowerCase(),
              symbolNegated: true,
              index: tokenMatch.index,
              rawLength: raw.length });
            pendingSymbolNegation = false;
            continue;
          }
        }
        const symbolCluster = /^[^\w\s"'(\[{<>#>|]+/
          .exec(piece);
        const symbolNegated = raw.startsWith('+') ||
          (Boolean(symbolCluster) &&
          !/^(\*\*|__)$/.test(symbolCluster[0]) &&
          (hasNegationGlyph(symbolCluster[0]) ||
           /[!~^\u2260\u00ac\u2209\u2212\u2014*\u2717\u00d7\-=\u220c\u2262\u21ae\u2298\u2205\u2718\u2715\u2573\u2a2f\u2013\u2010\u2216\u2249\u2204\u2284\u2285\u226d\u2224\u2226\u2288\u2289]/
            .test(symbolCluster[0]) ||
           (symbolCluster[0].includes('<') &&
            symbolCluster[0].includes('>'))));
        const token = piece
          .replace(/^[^\w\s"'(\[{<>#>|]+/, '')
          .replace(/^["'([{<*_~#>|]+/, '')
          .replace(/["')\]}>*_~!?….:;]+$/, '');
        if (!token || !/[A-Za-z*]/.test(token)) {
          if (symbolNegated) pendingSymbolNegation = true;
          continue;
        }
        bareTokens.push({ token, lower: token.toLowerCase(),
          symbolNegated: symbolNegated ||
            pendingSymbolNegation,
          index: tokenMatch.index, rawLength: raw.length });
        pendingSymbolNegation = false;
      }
    }
    bareTokens.forEach((entry, position) => {
      const { token, lower } = entry;
      if (SCOPE_STOPWORDS.has(lower) || isNegToken(lower)) return;
      const broadWord = ['all', 'everything', 'anywhere',
        'entire', 'whole'].includes(lower);
      if (broadWord) {
        const prev = bareTokens[position - 1];
        const next = bareTokens[position + 1];
        // "everything but/except X" scopes nothing positively;
        // "not everything" is a negated broad word, not a scope.
        if ((prev && isNegToken(prev.lower)) ||
            (next && isNegToken(next.lower))) return;
      } else if (firstTick !== -1 && entry.index > firstTick) {
        return;
      }
      mentions.push({
        kind: 'path',
        value: broadWord ? '*'
          : token.replace(/:\d+(-\d+)?$/, '')
            .replace(/^\.\//, ''),
        start: valueStart + entry.index,
        end: valueStart + entry.index + entry.rawLength,
        symbolNegated: entry.symbolNegated,
      });
    });
  }
  // Category forms: category: authz, category=authz,
  // category: `authz`, category: "authz", category: [authz,
  // xss], and the empty/placeholder forms category="",
  // category='', category: - — an empty category is a parsed
  // restriction (broad/unresolved below), never a dropped one
  // that widens the exclusion to path-only. Round 38:
  // symbol negation (!authz, ~authz, not-equal authz --
  // foldConfusables maps the not-equal sign to "=", hence
  // the adjacent "=" in the symbol class, while the
  // category=authz separator is consumed before the value)
  // and sans/non_ forms are negated values, unresolved
  // below, never dropped to path-only.
  // Round 39: ANY leading symbol cluster (^authz,
  // !=authz, <>authz, !!authz, not-in authz) is a negated
  // value, not only the listed negation glyphs; the plain
  // category=authz / category authz separators still
  // resolve. An unparseable value token is captured too,
  // so it resolves broad below instead of dropping to
  // path-only.
  const categoryPattern = new RegExp(
    'categor(?:y|ies)\\s*(?:[:=]\\s*|\\s+)(?:' +
    '([`"\\\'])([^`"\\\']*)\\1|\\[([^\\]]*)\\]|\\(([^)]*)\\)|' +
    '(\\*\\*?(?![a-z])|[-\\u2014\\u2013](?![a-z])|' +
    '(?:(?:not|excluding|except|never|no|non|sans)[-_\\s]+' +
    '|[^\\w\\s,;\\])}`"\']+\\s*)?' +
    '[a-z][a-z0-9_-]*(?:\\s*,\\s*' +
    '(?:(?:not|excluding|except|never|no|non|sans)[-_\\s]+' +
    '|[^\\w\\s,;\\])}`"\']+\\s*)?' +
    '[a-z][a-z0-9_-]*)*|[^\\s,;.]+))',
    'gi');
  let categoryMatch;
  while ((categoryMatch = categoryPattern.exec(text)) !== null) {
    const rawValue = categoryMatch[2] ?? categoryMatch[3] ??
      categoryMatch[4] ?? categoryMatch[5] ?? '';
    let items = rawValue.split(',').map((raw) => raw.trim()
      .replace(/^["'`]+|["'`]+$/g, '').toLowerCase())
      .filter((item) => item !== '');
    if (!items.length || items.every((item) =>
        ['-', '—', '–', 'owner', 'status', 'scope', 'review',
          'expires'].includes(item))) {
      items = [''];
    }
    mentions.push({
      kind: 'category',
      items,
      start: categoryMatch.index,
      end: categoryMatch.index + categoryMatch[0].length,
    });
  }
  mentions.sort((a, b) => a.start - b.start);
  // FORWARD_NEGATIONS is the shared lib.js set (but + outside
  // included), the same one baseline scopeCovers uses.
  const mentionNegated = (mention, index) => {
    if (mention.symbolNegated) return true;
    const prevEnd = index > 0 ? mentions[index - 1].end : 0;
    let before = text.slice(prevEnd, mention.start);
    // A sentence boundary resets the clause: negation in the
    // previous sentence does not bind this mention.
    before = before.split(/[.;\n]/).pop();
    // Wide window: "not in any way shape or form at all
    // whatsoever under any circumstances covering …" puts the
    // negation fourteen tokens out; a 12-token window let the
    // long phrase escape. Bounded to the clause's last 2000
    // chars so a huge entry stays linear.
    const beforeJudged = stripBenignClauses(
      clauseTokens(before.slice(-2000)).slice(-32));
    if (beforeJudged.some(isNegToken) ||
        hasQualifierPhrase(beforeJudged)) return true;
    const nextStart = index + 1 < mentions.length
      ? mentions[index + 1].start : text.length;
    const afterRaw = text.slice(mention.end, nextStart);
    // A BARE negation immediately after a dash / "--" /
    // semicolon / conjunction negates the mention ("`src/a.js`
    // — excluded", "-- excluded", "— not covered", "and
    // excluded", "; excluded", "category: authz — excluded"):
    // the separator must not strip it. Rationale prose after
    // the separator ("— reports hold no member data") does not
    // start with a bare negation and stays positive.
    // The bare-negation vocabulary is the FULL shared
    // qualifier set, not the REVOKED subset (round 25):
    // revoked/lapsed/suspended/denied/rejected/paused/
    // proposed/formerly/previously/was covered/covered? and
    // invalidated/forbidden/removed/deferred/barred/
    // disallowed/deleted/dropped/ignored/bypassed/blocked/
    // postponed/incomplete/rescinded/declined/refused/vetoed/
    // annulled/overturned/terminated/undecided/undetermined/
    // inconclusive all negate after a separator, like
    // excluded always did. The regexes are hoisted module
    // scope (SEPARATOR_REVOCATION_RES), not recompiled per
    // mention.
    // Predicate-position binding: a benign trailing clause
    // after the mention ("`src/a.js` — deprecated API
    // removed", "covered, stale cache checked", "expiry
    // handling verified", "denial paths tested") does not
    // negate the mention; the separator word modifies an
    // unrelated noun, not the scope.
    const afterWords = clauseTokens(afterRaw)
      .filter((word) => !['covered', 'included', 'coverage',
        'and', 'but', 'then', 'also', 'now', 'currently']
        .includes(word));
    const benignAfter = benignClauseLength(afterWords, 0) > 0 &&
      stripBenignClauses(afterWords).length === 0;
    if (!benignAfter && (SEPARATOR_REVOCATION_RES.some((pattern) =>
          pattern.test(afterRaw)) ||
        /^\s*(?:[—–-]{1,2}|;|,)?\s*(?:covered|included|coverage)\?/i
          .test(afterRaw))) return true;
    let after = afterRaw.split(/[.;\n]/)[0];
    // A dash starts the rationale ("category: authz — reports
    // hold no member data"); negation there describes the
    // rationale, not the scope mention before it.
    after = after.split(/\s[—–]\s|\s--\s/)[0];
    // Stop at a conjunction: "category: authz and other words"
    // is prose after the mention, not a negation of it (the
    // negation phrases that bind — "is in no way covered",
    // "by no means covered" — sit before any "and").
    const afterTokens = clauseTokens(after).slice(0, 16);
    const andAt = afterTokens.indexOf('and');
    if (andAt !== -1) afterTokens.length = andAt;
    // Strip benign trailing clauses before judging the
    // tokens after the mention (see separator rule above).
    const judgedAfter = stripBenignClauses(afterTokens);
    // A trailing forward-binding negation governs the NEXT
    // mention ("`src/b.js` only, explicitly not `src/a.js`"),
    // not this one: strip it before judging. A predicate
    // negation ("`src/a.js` excluded, `src/b.js` covered")
    // is not forward-binding and still negates this mention.
    if (index + 1 < mentions.length) {
      const stripped = [...judgedAfter];
      let sawForward = false;
      while (stripped.length) {
        const last = stripped[stripped.length - 1];
        if (FORWARD_NEGATIONS.has(last)) sawForward = true;
        else if (!['only', 'explicitly', 'also', 'just', 'and']
          .includes(last)) break;
        stripped.pop();
      }
      if (sawForward) {
        return stripped.some(isNegToken) ||
          hasQualifierPhrase(stripped);
      }
    }
    return judgedAfter.some(isNegToken) ||
      hasQualifierPhrase(judgedAfter);
  };
  const positivePaths = new Set();
  const negatedPaths = new Set();
  const positiveCategories = new Set();
  const negatedCategories = new Set();
  mentions.forEach((mention, index) => {
    const negated = mentionNegated(mention, index);
    if (mention.kind === 'path') {
      (negated ? negatedPaths : positivePaths).add(mention.value);
      return;
    }
    // "category: authz, excluded" — a negation word in the list
    // negates the names in that list, it is not a category.
    // Round 37: negation INSIDE the category value
    // (category: not/excluding/except/non- authz, or a negated
    // list item) is an unresolved restriction: mark it with
    // the empty category (broad below) so it never widens to
    // path-only. Negation before the mention ("Not category:
    // authz; category: injection") is mention-level and the
    // later positive category still resolves.
    const negatedValue = (item) =>
      /^[^\w\s]+\s*[a-z]/.test(item) ||
      /^(?:not|excluding|except|never|no|non|sans)[-_\s]+[a-z]/
        .test(item) ||
      ['not', 'excluding', 'except', 'never', 'non', 'sans']
        .includes(item);
    const stripNegation = (item) => item.replace(
      /^(?:[^\w\s]+\s*|(?:not|excluding|except|never|no|non|sans)[-_\s]+)/,
      '');
    const listNegated = mention.items.some((item) =>
      isNegToken(stripNegation(item)));
    if (!negated && (listNegated ||
        mention.items.some(negatedValue) ||
        mention.items.some((item) =>
          !/^[a-z][a-z0-9_-]*$/.test(stripNegation(item)) &&
          stripNegation(item) !== '*'))) {
      positiveCategories.add('');
    }
    for (const item of mention.items) {
      const itemNegated = negated || listNegated ||
        negatedValue(item);
      const name = stripNegation(item);
      if (isNegToken(name) && name !== '*') continue;
      if (['not', 'excluding', 'except', 'never', 'non', 'sans']
        .includes(item)) continue;
      (itemNegated ? negatedCategories : positiveCategories).add(name);
    }
  });
  const paths = [...positivePaths].filter((scopePath) =>
    !negatedPaths.has(scopePath));
  const categories = [...positiveCategories].filter((name) =>
    !negatedCategories.has(name));
  // Broad includes a whole source tree (`src/`, `src/**`,
  // `lib/**` — the shared TREE_NAMES via isWholeTreePattern):
  // an exclusion covering src/ wholesale, even with a
  // category, suppresses a tree, not a named surface, so it
  // is reported broad/unresolved and suppresses nothing.
  // An empty Scope: value (the path was deleted, hidden,
  // or commented out: "Scope: <s>`src/a.js`</s> category:
  // authz" arrives here with nothing between the fields)
  // is an unresolved restriction, never a category-only
  // exclusion widened by the removal.
  const emptyScopeField =
    /\bscope\s*[:=]\s*(?=categor(?:y|ies)\b|owner\b|review[-\s]by\b|status\b|$)/i
      .test(text) && !paths.length;
  const broad = emptyScopeField || paths.some((scopePath) =>
    ['.', '', '*', '**', '/', '**/*'].includes(scopePath) ||
    !isSupportedGlob(scopePath) ||
    isWholeTreePattern(scopePath)) ||
    categories.some((name) => ['*', '**', '.', ''].includes(name));
  return {
    paths, categories, broad,
    negatedPaths: [...negatedPaths],
    negatedCategories: [...negatedCategories],
  };
}

// Placeholder owners, structurally: an owner is rejected when ANY
// token in it is a placeholder token (the full set below, an
// assign* form, or a placeholder stem with a numeric suffix like
// tbd123), wherever it sits — "TBA", "t.b.d.", "to be determined",
// "alice — to be confirmed", "awaiting owner", "no assignee",
// "{none}", '"none"', "alice (pending)", "alice (former)",
// "anybody", "somebody", "everyone", "whoever", "undecided",
// "unallocated", "anonymous", "na", "to be named/appointed",
// "alice (left)", "alice (resigned)", "ex-alice" are all
// no owner. An owner with no letter/digit token ("...", "—", "?")
// is no owner; a Unicode-letter name (CJK, accented) is a name.
// Conservative by design: a suppression needs a named owner, so
// the owner field must be a name, not a sentence about the future.
// The full token set is listed in docs/security-model.md.
// PLACEHOLDER_* / validOwner live in findings.js (shared with
// outcomeOwner validation); re-exported below.


// Confirmation, structurally: the word "confirmed" must appear
// unqualified. Any negation/future/pending/modal/qualifier token
// (the full set below, a "?" in the same sentence, a qualifier
// phrase — in progress / under review / to follow — or a
// be/being/get/gets immediately before it) within 32 tokens on
// either side of "confirmed" in the same sentence means it is
// not confirmed: "confirmed (pending)", "confirmed — later",
// "provisionally confirmed", "almost/nearly/barely/mostly
// confirmed", "confirmed subject to review", "confirmed in
// principle", "confirmed except for X", "confirmed temporarily",
// "confirmed for now", "confirmed if the owner agrees",
// "nobody has confirmed", "must be confirmed", "pre-confirmed",
// "confirmed-ish", "confirmed but not yet" all fail. Ordinary
// words are in the set on purpose (may/after/next/when/if/unless
// within 32 tokens void it: "confirmed after review" fails), so
// write a plain "Status: confirmed" with owner and date; a
// sentence boundary resets the window ("confirmed. Owner: May
// Chen" and "confirmed. Next review: June" confirm) — but a
// semicolon is not a boundary ("confirmed; pending review"
// fails), and neither is an abbreviation or date period
// ("confirmed by Dr. May, pending" and "confirmed on
// 2026.12.24, pending" fail). The one
// exception is "no issues/problems/findings/concerns" after it
// ("confirmed — no issues found" is a confirmation). The full
// token set is listed in docs/security-model.md.
// The qualifier set is the shared QUALIFIER_NEGATIONS (lib.js)
// — the same set scopeCovers/exclusionScope/disposition use —
// and the phrases are the shared QUALIFIER_PHRASES. Historical
// export names alias them for the doc-token tests.
const CONFIRMATION_QUALIFIERS = QUALIFIER_NEGATIONS;
const CONFIRMATION_QUALIFIER_PHRASES = QUALIFIER_PHRASES;
// Phrase lookup precomputed once: joined-phrase set + max
// phrase length, so isConfirmedText checks window n-grams by
// set lookup (short-circuiting on the first hit) instead of
// scanning every phrase against every window position for
// every "confirmed" in a large model file.
const CONFIRMATION_PHRASE_SET = new Set(
  QUALIFIER_PHRASES.map((phrase) => phrase.join(' ')));
const CONFIRMATION_PHRASE_MAX = Math.max(
  ...QUALIFIER_PHRASES.map((phrase) => phrase.length));
// A period after one of these (or a single-letter initial, or
// between digits in a date/decimal) is not a sentence boundary.
const SENTENCE_ABBREVIATIONS = new Set([
  'dr', 'mr', 'mrs', 'ms', 'prof', 'sr', 'jr', 'st', 'vs', 'etc',
  'eg', 'ie', 'approx', 'dept', 'fig', 'no', 'vol', 'pp', 'jan',
  'feb', 'mar', 'apr', 'jun', 'jul', 'aug', 'sep', 'sept', 'oct',
  'nov', 'dec', 'inc', 'ltd', 'corp', 'al',
  'capt', 'lt', 'col', 'gen', 'rev', 'hon', 'sgt', 'cmdr',
]);

function isConfirmedText(text, today) {
  // Confusable folding first (Cyrillic/Greek lookalikes,
  // fullwidth, accents): "c\u043enfirmed p\u0435nding" and
  // fullwidth spellings judge as the words they read as, so a
  // lookalike qualifier cannot evaporate and a lookalike
  // "confirmed" cannot sneak past the qualifier window.
  // Deleted confirmation text (~~confirmed~~,
  // <s>confirmed</s>, combining-struck letters via the
  // preserved stroke overlays) confirms nothing.
  const folded = foldConfusables(stripDeletedText(text));
  // "confirmed*" is a footnoted/qualified confirmation, not a
  // plain one (markdown bold **confirmed** still confirms).
  if (/(?<!\*)\bconfirmed\*(?!\*)/i.test(folded)) return false;
  // Round 38: "confirmed (example|prior|template)" is an
  // illustrative/historical confirmation, not a live one.
  // Round 42, generalized: an illustrative qualifier
  // ADJACENT to "confirmed" -- any non-word separator
  // (middle dot, bullet, plus, emphasis/code/angle
  // wrappers, &, #, @, ~, !, ellipsis, backslash,
  // underscore emphasis), a bare space, or the qualifier
  // first ("prototype confirmed", "(prototype)
  // confirmed") -- confirms nothing. Substantive text
  // after the separator still confirms ("confirmed:
  // authz guard verified"): only the qualifier word
  // itself, adjacent, voids it. Strong qualifiers
  // (draft/pending/revoked/...) already void via the
  // qualifier window below; their angle-bracket spelling
  // in an entry is preserved as text by visibleLines.
  const ILLUSTRATIVE =
    'examples?|prior|templates?|samples?|illustrative|' +
    'illustrations?|hypothetical|demos?|mocks?|dummy|' +
    'dummies|fictitious|fictional|specimens?|exemplars?|' +
    'placeholders?|prototypes?|simulated|simulation|' +
    'fakes?|test|sandbox(?:es)?|trials?|toys?|pretend|' +
    'shams?|bogus|fabricated|imaginary|nonexistent|' +
    'bygone|prospective|erstwhile|imminent|intended|' +
    'envisioned|wip|null|extinct|eol|' +
    ILLUSTRATIVE_QUALIFIERS.join('|') + '|' +
    'unknown|unsure|dubious|questionable|suspect|' +
    'suspicious|unauthorized|unauthorised|unvalidated|' +
    'not\\s+(?:active|real|live)';
  const SEPARATOR = '(?:[^\\w]|_)*';
  if (new RegExp('(?<![A-Za-z0-9])confirmed(?![A-Za-z0-9])' +
        SEPARATOR +
        '(?:(?:for|as|in|on|under)\\s+(?:the\\s+|a\\s+|an\\s+)?)?(?<![A-Za-z0-9])(?:' +
        ILLUSTRATIVE + ')(?![A-Za-z0-9])|' +
        '(?<![A-Za-z0-9])(?:' + ILLUSTRATIVE + ')' +
        '(?![A-Za-z0-9])' + SEPARATOR +
        'confirmed(?![A-Za-z0-9])', 'i').test(folded)) {
    return false;
  }
  // The strong-qualifier separator spellings that predate
  // the adjacency rule (abandoned/discarded/scrapped/
  // shelved/dormant/frozen/halted/ended/inoperative/dead
  // behind a separator) still void; a benign trailing
  // clause in its own sentence ("confirmed. Stale cache
  // checked.") is judged by the window/sentence rules.
  if (/\bconfirmed\s*(?:[({[<]|:|\u2014|\u2013|-|--|\/|"|\u201c|'|\u2018|,|;|=|\|)\s*(?:for\s+)?(?:abandoned|discarded|scrapped|shelved|dormant|frozen|halted|ended|inoperative|dead)\b/i
      .test(folded)) return false;
  const cleaned = folded
    .replace(/\bno\s+(issues?|problems?|findings?|concerns?)\b/gi,
      'noissues')
    // A Review-by date field is policy metadata, not a
    // qualifier: "Review by: 2027-06-30. Status: confirmed"
    // confirms ("review" is in the shared set for scope text
    // like "src/a.js review", so the field spelling is
    // neutralized here, and only here).
    .replace(/\breview[-\s]by\s*:\s*\d{4}-\d{2}-\d{2}/gi,
      'reviewbydate');
  // Tokens carry a sentence id: [.!?] and newlines end a
  // sentence, so a qualifier in the next sentence ("confirmed.
  // Owner: May Chen") does not void this one. A semicolon does
  // not ("confirmed; pending review" fails), and neither does
  // an abbreviation/date/initial period ("confirmed by Dr.
  // May, pending", "confirmed on 2026.12.24, pending"), nor a
  // period glued to the next word. A "?" belongs to the
  // sentence it ends ("confirmed?" fails).
  const lower = cleaned.toLowerCase();
  const tokens = [];
  let sentence = 0;
  // Track the previous word incrementally: slicing the prefix for
  // every period made this quadratic on large model files.
  let prevWord = '';
  let prevWordEnd = -1;
  for (const match of lower.matchAll(/[a-z0-9]+|[.!?\n]/g)) {
    const token = match[0];
    if (token === '.') {
      const word = prevWordEnd === match.index ? prevWord : '';
      const nextChar = lower[match.index + 1] || '';
      const isBoundary = !/[a-z0-9.]/.test(nextChar) &&
        word.length > 1 &&
        !SENTENCE_ABBREVIATIONS.has(word) &&
        !/^\d+$/.test(word);
      if (isBoundary) sentence += 1;
      continue;
    }
    if (/^[!\n]$/.test(token)) { sentence += 1; continue; }
    if (token !== '?') {
      prevWord = token;
      prevWordEnd = match.index + token.length;
    }
    tokens.push({ token, sentence });
    if (token === '?') sentence += 1;
  }
  // Predicate-position binding, both ways. A revocation
  // sentence revokes wherever it sits — between scope and
  // status, as a third sentence, as a Note:/owner sentence,
  // and in path/category/field-mention form: "category
  // exclusion revoked", "Next review: revoked/cancelled/
  // withdrawn", "Path/File/`src/a.js` exclusion revoked",
  // "covering src revoked", "Do not rely/use this
  // exclusion", "Entered in error", "Owner: Alice revoked
  // it" (consistent with "Owner Alice revoked this") all
  // revoke. A benign trailing clause does not: "deprecated
  // API removed", "stale cache checked", "expiry handling
  // verified", "denial/withdrawal paths tested" modify an
  // unrelated noun, and "the guard denies cross-tenant
  // reads" predicates denial of the guard, not of this
  // confirmation. Scope prose that merely negates another
  // mention ("`src/b.js` but `src/a.js` excluded") still
  // scopes b: excluded/omitted/waived beside a path is
  // exclusionScope's judgement, not a revocation verb.
  // Field sentences with no revocation ("Owner: May Chen",
  // "Next review: June") are metadata and confirm.
  const STRONG_REVOCATION = new Set([...REVOKED_QUALIFIERS]
    .filter((token) => !['was', 'sometimes', 'however',
      'unless', 'until', 'formerly', 'previously',
      'proposed', 'paused', 'uncertain', 'unclear',
      'ambiguous', 'doubtful', 'inconclusive',
      'undetermined'].includes(token)));
  // Claim subject/object words: the shared CLAIM_NOUNS
  // (lib.js, plurals derived there) plus covering/covered,
  // so "the revoked approvals were documented in the
  // register" revokes exactly like "exclusion revoked".
  const CLAIM_WORDS = new Set([
    ...CLAIM_NOUNS, 'covering', 'covered',
  ]);
  const SCOPE_ONLY = new Set([
    'excluded', 'uncovered', 'omitted', 'waived', 'exempt',
    'exempted', 'disputed', 'incomplete',
  ]);
  const sentenceRevokes = (sentenceText) => {
    const words = stripBenignClauses(
      sentenceText.match(/[a-z0-9]+/g) || []);
    const joined = ' ' + words.join(' ') + ' ';
    const hasStrong = words.some((word) =>
      STRONG_REVOCATION.has(word));
    const hasClaim = words.some((word) => CLAIM_WORDS.has(word));
    // Revocation phrases bound to the claim (or bare).
    // "read only" is deliberately absent: it is a rationale
    // state ("category: authz \u2014 read-only. Owner: ...
    // Status: confirmed" confirms), binding only when
    // attached to the claim itself ("confirmed, read-only"
    // voids via the qualifier-phrase window, "covered,
    // read-only" voids the scope).
    if (/\bdo not (rely|use|trust)\b/.test(joined) &&
        (hasClaim || words.includes('this') ||
         words.includes('it') || words.length <= 4)) {
      return true;
    }
    if (joined.includes(' entered in error ') ||
        joined.includes(' dead letter ') ||
        joined.includes(' struck down ') ||
        joined.includes(' rolled back ') ||
        joined.includes(' roll back ') ||
        joined.includes(' rolling back ') ||
        joined.includes(' rolls back ') ||
        joined.includes(' shut down ') ||
        joined.includes(' shutting down ') ||
        joined.includes(' wind down ') ||
        joined.includes(' winding down ') ||
        joined.includes(' wound down ') ||
        // Scope-state phrases revoke a confirmation like
        // the maintenance phrases: the generated shared
        // set (round 34), every in/under permutation
        // (under repair, in servicing, under upkeep, in
        // mothball, ...), never a hand-copied subset.
        SCOPE_STATE_PHRASES.some((phrase) =>
          joined.includes(' ' + phrase.join(' ') + ' ')) ||
        /\bno longer (valid|applies|in effect)\b/.test(joined)) {
      return true;
    }
    // A bare read-only sentence revokes ("Status:
    // confirmed. read-only." confirms nothing), while a
    // structured exclusion rationale mentioning read-only
    // ("category: authz \u2014 read-only. Owner: ... Status:
    // confirmed") still confirms: only the bare/predicate
    // form binds, exactly like "confirmed, read-only".
    const bareWords = words.filter((word) =>
      !['it', 'this', 'that', 'is', 'was', 'are', 'were',
        'now', 'currently'].includes(word));
    if (bareWords.join(' ') === 'read only' ||
        bareWords.join(' ') === 'readonly') return true;
    if (!hasStrong) return false;
    // Functional guard predicate: "the guard denies
    // cross-tenant reads" / "control rejects ..." predicates
    // denial OF the attacker, not revocation of the claim —
    // guard/control/protection are claim nouns for the
    // modifier position ("invalid guard verified" revokes),
    // but as subject of an active denial verb they are the
    // control working. Only when every strong word is such
    // a predicate; any other revocation word still revokes.
    const FUNCTIONAL = new Set(['denies', 'deny', 'rejects',
      'forbids']);
    const GUARD_SUBJECTS = new Set(['guard', 'guards',
      'control', 'controls', 'protection', 'safeguard',
      'safeguards']);
    const strongAt = words.map((word, at) => at)
      .filter((at) => STRONG_REVOCATION.has(words[at]));
    if (strongAt.every((at) => FUNCTIONAL.has(words[at]) &&
        GUARD_SUBJECTS.has(words[at - 1]))) {
      return false;
    }
    // Field-mention revocation: "Next review: revoked",
    // "Owner: Alice revoked it", "Status: cancelled".
    if (/^\s*(next\s+review|review|status|owner|scope|path|file|category|exclusion|coverage|confirmation|decision|approval)\b[^:]*:/.test(sentenceText)) {
      return true;
    }
    // Claim subject/object: "category exclusion revoked",
    // "path exclusion revoked", "covering src revoked".
    if (hasClaim) return true;
    // Path mention + revocation verb (not scope-only words).
    if ((sentenceText.includes('`') ||
         sentenceText.includes('/')) &&
        words.some((word) => STRONG_REVOCATION.has(word) &&
          !SCOPE_ONLY.has(word))) {
      return true;
    }
    // Agent + revocation of this/it: "Owner Alice revoked
    // this", "Alice revoked it".
    if (words.some((word, at) =>
        STRONG_REVOCATION.has(word) &&
        (words[at + 1] === 'this' || words[at + 1] === 'it' ||
         words.slice(0, at).includes('owner')))) {
      return true;
    }
    // Bare / predicate position: sentence opener, subject
    // it/this/that + optional copula, copula opener, or a
    // short revocation sentence ("Note: revoked").
    if (STRONG_REVOCATION.has(words[0])) return true;
    if (['it', 'this', 'that'].includes(words[0])) {
      const at = ['is', 'was', 'has', 'have', 'been', 'are',
        'were'].includes(words[1]) ? 2 : 1;
      if (STRONG_REVOCATION.has(words[at]) ||
          STRONG_REVOCATION.has(words[1])) return true;
    }
    if (['is', 'was', 'has', 'have', 'been', 'are', 'were']
        .includes(words[0]) &&
        STRONG_REVOCATION.has(words[1])) return true;
    if (words.length <= 4) return true;
    return false;
  };
  for (const sentenceText of cleaned.toLowerCase()
      .split(/(?<=[.!?])\s+|\n+/)) {
    if (sentenceRevokes(sentenceText)) return false;
  }
  let found = false;
  for (let index = 0; index < tokens.length; index += 1) {
    if (tokens[index].token !== 'confirmed') continue;
    found = true;
    const window = stripBenignClauses(tokens
      .slice(Math.max(0, index - 32), index + 33)
      .filter((entry) => entry.sentence === tokens[index].sentence)
      .map((entry) => entry.token));
    if (window.some((token) => token === '?' ||
        CONFIRMATION_QUALIFIERS.has(token) ||
        /^q[1-4]$/.test(token))) return false;
    // A revocation opening the next sentence revokes this
    // confirmation ("confirmed. disputed", "confirmed.
    // invalidated.", "confirmed. Revoked by the owner",
    // "confirmed. It was forbidden"): the sentence boundary
    // resets ordinary qualifiers in field sentences
    // ("confirmed. Owner: May Chen", "confirmed. Next review:
    // June" confirm), never a revocation of the confirmation
    // itself. The vocabulary is the FULL shared qualifier set
    // (round 25), checked in predicate position — sentence
    // opener, after a subject (it/this/status/coverage/...),
    // after a copula, or anywhere in a short revocation
    // sentence — so a name/date field sentence ("Owner: May
    // Chen", where May is a name) still confirms.
    const nextSentence = stripBenignClauses(
      tokens.slice(index + 1, index + 13)
        .filter((entry) =>
          entry.sentence === tokens[index].sentence + 1)
        .map((entry) => entry.token));
    const fieldSentence =
      nextSentence[0] === 'owner' ||
      (nextSentence[0] === 'next' && nextSentence[1] === 'review');
    if (!fieldSentence && nextSentence.length) {
      const predicateAt = [0];
      if (['it', 'this', 'that', 'status', 'coverage',
          'confirmation', 'exclusion', 'scope', 'also', 'now',
          'currently', 'then'].includes(nextSentence[0])) {
        predicateAt.push(1);
        if (['is', 'was', 'has', 'have', 'been', 'are', 'were']
            .includes(nextSentence[1])) predicateAt.push(2);
      }
      if (['is', 'was', 'has', 'have', 'been', 'are', 'were']
          .includes(nextSentence[0])) predicateAt.push(1);
      const nextQualifier = (token) =>
        QUALIFIER_NEGATIONS.has(token) &&
        !['but', 'however', 'other', 'following'].includes(token);
      if (predicateAt.some((at) =>
            nextQualifier(nextSentence[at])) ||
          (nextSentence.length <= 4 &&
           nextSentence.some(nextQualifier))) return false;
    }
    // Future-dated confirmation is not confirmed: "confirmed
    // effective/for/during/starting 2027", "confirmed on
    // 2027-01-01" (after today) take effect later, not now.
    const todayStr = today || new Date().toISOString().slice(0, 10);
    const afterTokens = tokens.slice(index + 1, index + 8)
      .filter((entry) => entry.sentence === tokens[index].sentence)
      .map((entry) => entry.token);
    for (let at = 0; at < afterTokens.length; at += 1) {
      const year = /^20\d{2}$/.test(afterTokens[at])
        ? afterTokens[at] : null;
      if (!year) continue;
      const month = /^\d{1,2}$/.test(afterTokens[at + 1] || '')
        ? afterTokens[at + 1].padStart(2, '0') : null;
      const day = month && /^\d{1,2}$/.test(afterTokens[at + 2] || '')
        ? afterTokens[at + 2].padStart(2, '0') : null;
      if (day && validCalendarDate(year + '-' + month + '-' + day) &&
          year + '-' + month + '-' + day > todayStr) return false;
      // A bare future year after "confirmed" ("confirmed 2027")
      // is a future-dated confirmation with or without a
      // preposition; write the confirmation in its own sentence
      // and the review-by date in the next.
      if (!day && year > todayStr.slice(0, 4)) return false;
    }
    if (window.some((token, at) =>
        /^(by|in)$/.test(token) &&
        /^20\d{2}$/.test(window[at + 1] || '') &&
        !/^\d{1,2}$/.test(window[at + 2] || ''))) return false;
    // Precomputed phrase set: window n-grams by lookup,
    // short-circuit on the first qualifier phrase found.
    for (let at = 0; at < window.length; at += 1) {
      let gram = '';
      for (let len = 1; len <= CONFIRMATION_PHRASE_MAX &&
          at + len <= window.length; len += 1) {
        gram = len === 1 ? window[at]
          : gram + ' ' + window[at + len - 1];
        if (len > 1 && CONFIRMATION_PHRASE_SET.has(gram)) {
          return false;
        }
      }
    }
    const before = tokens[index - 1];
    if (before && before.sentence === tokens[index].sentence &&
        ['be', 'being', 'get', 'gets'].includes(before.token)) {
      return false;
    }
  }
  return found;
}

function exclusionState(entry, today) {
  const reasons = [];
  if (/\bunresolved\b|\btbd\b|pending confirmation|needs confirmation|review needed|signoff awaited|awaiting signoff|not yet confirmed/i.test(foldConfusables(entry.text))) {
    reasons.push('marked unresolved');
  }
  if (entry.ambiguousReviewBy) {
    reasons.push('multiple distinct review-by dates (superseded or ' +
      'disagreeing); remove the stale date');
  }
  if (entry.ambiguousOwner ||
      (entry.text.match(/\bowner\s*:/gi) || []).length > 1) {
    reasons.push('multiple Owner: fields (ambiguous owner)');
  }
  if (entry.ambiguousStatus ||
      (entry.text.match(/\bstatus\s*:/gi) || []).length > 1) {
    reasons.push('multiple Status: fields (ambiguous status)');
  }
  if (!isConfirmedText(entry.text, today)) reasons.push('not marked confirmed');
  if (!validOwner(entry.owner)) reasons.push('no owner');
  if (!entry.reviewBy) reasons.push('no valid review-by date');
  else if (entry.reviewBy < today) reasons.push('review-by date passed (' + entry.reviewBy + ')');
  else if (!expiryWithinHorizon(entry.reviewBy, today)) {
    reasons.push('review-by date more than 2 years out (' + entry.reviewBy + ')');
  }
  const scope = exclusionScope(entry);
  if (scope.broad) {
    reasons.push('broad scope (root/wildcard path or category); ' +
      'narrow it to the paths/categories it means — a broad ' +
      'exclusion suppresses nothing');
  }
  if ((scope.negatedPaths.length && !scope.paths.length) ||
      (scope.negatedCategories.length && !scope.categories.length)) {
    reasons.push('scope only negates a path/category with no ' +
      'positive scope left; it suppresses nothing');
  }
  if (!scope.paths.length && !scope.categories.length) reasons.push('no scope');
  return { resolved: reasons.length === 0, reasons, scope };
}

function exclusionSuppresses(entry, finding, today) {
  const state = exclusionState(entry, today);
  if (!state.resolved) return false;
  const { paths, categories } = state.scope;
  if (paths.length) {
    const file = finding.file || '';
    const pathMatches = resolvedScopePaths(entry, paths)
      .some((scopePath) => scopePathMatches(scopePath, file));
    if (!pathMatches) return false;
  }
  if (categories.length && !categories.includes(String(finding.category || '').toLowerCase())) {
    return false;
  }
  return true;
}

function isSuspectedInvariantBreak(entry) {
  const text = String((entry && entry.text) || '');
  const breakWords =
    /suspected|break|broken|breach|violat|bypass|compromis|defeated|circumvent|not enforced|unenforced|not holding|does not hold|failure observed|observed failure|failing|failed|leak|exposure|exposed/i;
  if ((/\bINV-[1-9]\d*\b/.test(text) ||
       /\binvariant\b/i.test(text)) && breakWords.test(text)) {
    return true;
  }
  // The same break stated without the word "invariant": a
  // named control surface (auth/authz/authorization/access
  // control/owner or permission check/guard/isolation/
  // boundary/owner-only) with a break predicate (failing,
  // failed, leak, exposure, bypassed, missing, absent,
  // ignored, skipped, broken, failure) on either side of it —
  // "auth failing", "authz check missing", "guard missing",
  // "access control failing", "authorization missing",
  // "isolation leak", "failure in authz", "boundary broken",
  // "owner-only broken", "cross-tenant possible".
  const subject = '(?:tenant isolation|isolation|authz|auth|' +
    'authorization|authentication|access control|owner check|' +
    'permission check|tenant boundary|trust boundary|boundary|' +
    'owner-only|guard)';
  const predicate = '(?:broken|breaks?|breached?|violated?|' +
    'bypassed?|compromised|defeated|circumvented|failing|failed|' +
    'failure|leaks?|leaking|exposure|exposed|missing|absent|' +
    'ignored|skipped|not enforced|unenforced)';
  if (new RegExp('\\b' + subject + '\\b[^.;]{0,60}\\b' +
        predicate + '\\b', 'i').test(text) ||
      new RegExp('\\b' + predicate + '\\b[^.;]{0,40}\\b' +
        subject + '\\b', 'i').test(text)) return true;
  if (/\bcross[- ]tenant\b[^.;]*\b(possible|access|leak|exposure|broken|bypass)/i
        .test(text) ||
      /\b(possible|suspected)\b[^.;]*\bcross[- ]tenant\b/i
        .test(text)) return true;
  if (/\b(ignored|skipped)\b[^.;]*\b(admin|route|path|endpoint)\b/i
        .test(text) ||
      /\b(admin|route|path|endpoint)\b[^.;]*\b(ignored|skipped)\b/i
        .test(text)) return true;
  if (/\bfailure observed\b|\bobserved failure\b/i
      .test(text)) return true;
  return /\b(might|may|could|suspected|possibly|already)\b[^.;]*\b(broken|violated|breached|bypassed|compromised|defeated|circumvented)\b/i
    .test(text);
}

// Full check. Returns a report object; `exitCode` follows the contract.
function checkSecurityModel(root, options = {}) {
  const today = todayString(options);
  const walked = walkTree(root);
  const applicable = applicableModels(walked.models, options.forPath);
  const problems = [];
  const warnings = [...walked.warnings];
  const gaps = [...walked.gaps];
  const models = [];
  const texts = new Map();

  for (const relative of applicable) {
    const absolute = path.join(root, relative);
    let text;
    try {
      const stat = fs.lstatSync(absolute);
      if (!stat.isFile()) throw new Error('not a regular file');
      if (stat.size > MAX_MODEL_BYTES) {
        gaps.push({ scope: relative, reason: 'model exceeds ' + MAX_MODEL_BYTES + ' bytes; not inspected' });
        continue;
      }
      text = fs.readFileSync(absolute, 'utf8');
    } catch (error) {
      gaps.push({ scope: relative, reason: 'unreadable: ' + error.message });
      continue;
    }
    texts.set(relative, text);
    models.push(parseModel(relative, text));
    problems.push(...hiddenCharProblems(relative, text));
  }

  // Symbol corpus only when some model actually names a symbol.
  let corpus = null;
  const needsCorpus = [...texts.values()].some((text) =>
    text.split('\n').some((line) => backtickSpans(line).some(isSymbolLike)));
  if (needsCorpus) {
    corpus = buildCorpus(root, walked.files, new Set(walked.models));
    gaps.push(...corpus.gaps);
  }
  const symbolCache = new Map();
  for (const [relative, text] of texts) {
    problems.push(...staleProblems(root, relative, text, corpus, symbolCache));
  }
  if ([...symbolCache.values()].includes(null)) {
    gaps.push({
      scope: 'symbol-corpus',
      reason: 'more than ' + MAX_SYMBOLS_CHECKED +
        ' unique symbols referenced; symbol check is partial',
    });
  }

  const invariants = models.flatMap((model) => model.invariants);
  const seenInvariants = new Map();
  for (const invariant of invariants) {
    if (!invariant.id) {
      warnings.push({
        kind: 'invariant-without-id', file: invariant.file, line: invariant.line,
        message: 'invariant bullet has no INV-n id; findings cannot cite it',
      });
      continue;
    }
    if (seenInvariants.has(invariant.id)) {
      problems.push({
        kind: 'duplicate-invariant', file: invariant.file, line: invariant.line,
        message: invariant.id + ' is defined more than once (first in ' +
          seenInvariants.get(invariant.id) + '); ids are stable and never reused',
      });
    } else {
      seenInvariants.set(invariant.id, invariant.file);
    }
    if (!backtickSpans(invariant.text).some(isPathLike)) {
      warnings.push({
        kind: 'invariant-without-enforcement', file: invariant.file, line: invariant.line,
        message: invariant.id + ' names no enforcing code path; logging/monitoring ' +
          'alone is not enforcement',
      });
    }
  }

  const exclusions = models.flatMap((model) => model.exclusions);
  const unresolvedExclusions = [];
  for (const exclusion of exclusions) {
    const state = exclusionState(exclusion, today);
    exclusion.resolved = state.resolved;
    exclusion.unresolvedReasons = state.reasons;
    if (state.scope.broad || (state.resolved &&
      resolvedScopePaths(exclusion, state.scope.paths)
        .some((scopePath) =>
          scopePath === '.' ||
          (!scopePath.replace(/\/$/, '').includes('/') &&
            !state.scope.categories.length)))) {
      warnings.push({
        kind: 'broad-exclusion', file: exclusion.file, line: exclusion.line,
        message: 'exclusion ' + (exclusion.id || '(no id)') +
          ' has a very broad scope; narrow it to the paths/categories it means',
      });
    }
    if (!state.resolved) {
      unresolvedExclusions.push({
        id: exclusion.id, file: exclusion.file, line: exclusion.line,
        reasons: state.reasons,
      });
      warnings.push({
        kind: 'unresolved-exclusion', file: exclusion.file, line: exclusion.line,
        message: 'exclusion ' + (exclusion.id || '(no id)') + ' is unresolved (' +
          state.reasons.join('; ') + ') and suppresses nothing',
      });
    }
  }

  // Duplicate EXC/AR ids: ids are stable and never reused, the
  // same rule invariants already enforce. A second EXC-1 with a
  // wider scope must not hide behind the first one's review.
  for (const [list, kind, label] of [
    [exclusions, 'duplicate-exclusion', 'exclusion'],
    [models.flatMap((model) => model.acceptedRisks),
      'duplicate-accepted-risk', 'accepted risk'],
  ]) {
    const seenIds = new Map();
    for (const entry of list) {
      if (!entry.id) continue;
      if (seenIds.has(entry.id)) {
        problems.push({
          kind, file: entry.file, line: entry.line,
          message: entry.id + ' is defined more than once (first in ' +
            seenIds.get(entry.id) + '); ' + label +
            ' ids are stable and never reused',
        });
      } else {
        seenIds.set(entry.id, entry.file);
      }
    }
  }
  // Non-bullet entries in named sections are uninspected policy:
  // a gap (incomplete) plus a named warning, never invisible.
  for (const model of models) {
    for (const block of model.unparsed || []) {
      warnings.push({
        kind: 'unparsed-model-entry', file: block.file,
        line: block.line,
        message: 'non-bullet entry in the ' + block.section +
          ' section is not parsed as policy (table rows and ' +
          'paragraphs are invisible to the checker); rewrite it ' +
          'as a bullet entry or move the prose out of the section',
      });
      gaps.push({
        scope: block.file + ':' + block.line,
        reason: 'unparsed non-bullet entry in ' + block.section +
          ' section; policy there was not inspected',
      });
    }
  }

  const acceptedRisks = [];
  const expiredAcceptedRisks = [];
  for (const model of models) {
    for (const risk of model.acceptedRisks) {
      if (isSuspectedInvariantBreak(risk)) {
        problems.push({
          kind: 'suspected-invariant-break-accepted', file: risk.file, line: risk.line,
          message: 'a suspected invariant break must be reported as a finding, ' +
            'never recorded as an accepted risk',
        });
        continue;
      }
      acceptedRisks.push(risk);
      if (!risk.reviewBy) {
        problems.push({
          kind: 'accepted-risk-without-review-by', file: risk.file, line: risk.line,
          message: 'accepted risk ' + (risk.id || '(no id)') +
            ' has no valid review-by date; acceptance without expiry is permanent suppression',
        });
      } else if (!expiryWithinHorizon(risk.reviewBy, today)) {
        problems.push({
          kind: 'accepted-risk-review-by-too-far', file: risk.file, line: risk.line,
          message: 'accepted risk ' + (risk.id || '(no id)') +
            ' review-by date (' + risk.reviewBy + ') is more than 2 ' +
            'years out; that is permanent suppression wearing a date',
        });
      } else if (risk.reviewBy < today) {
        expiredAcceptedRisks.push({
          id: risk.id, file: risk.file, line: risk.line, reviewBy: risk.reviewBy,
        });
        problems.push({
          kind: 'expired-accepted-risk', file: risk.file, line: risk.line,
          message: 'accepted risk ' + (risk.id || '(no id)') + ' passed its review-by ' +
            'date (' + risk.reviewBy + '); re-decide it, do not silently renew',
        });
      } else if (daysBetween(today, risk.reviewBy) <= 30) {
        warnings.push({
          kind: 'accepted-risk-expiring-soon', file: risk.file, line: risk.line,
          message: 'accepted risk ' + (risk.id || '(no id)') + ' is due for review by ' +
            risk.reviewBy,
        });
      }
      if (!validOwner(risk.owner)) {
        problems.push({
          kind: 'accepted-risk-without-owner', file: risk.file, line: risk.line,
          message: 'accepted risk ' + (risk.id || '(no id)') +
            ' has no owner; accepted risks always carry a named owner',
        });
      }
    }
  }

  const itemsInspected = invariants.length + exclusions.length +
    models.reduce((sum, model) => sum + model.acceptedRisks.length, 0);
  if (!applicable.length) {
    gaps.push({
      scope: 'SECURITY_MODEL.md',
      reason: options.forPath
        ? 'no SECURITY_MODEL.md governs ' + options.forPath
        : 'no SECURITY_MODEL.md found in the repository',
    });
  } else if (itemsInspected === 0) {
    gaps.push({
      scope: 'SECURITY_MODEL.md',
      reason: 'model file(s) contain no invariants, exclusions, or accepted risks; nothing was inspected',
    });
  }

  const symlinkWarnings = warnings.some((warning) =>
    /symlinked-model|escaping-symlink-model/.test(warning.kind));
  // Unresolved exclusions and id-less invariants are
  // incomplete policy, never a clean check (round 25): the
  // exclusion suppresses nothing and the invariant cannot be
  // cited, so the model has open questions — exit 10, the
  // same incomplete the baseline check already reported for
  // these warnings.
  const incompletePolicy = unresolvedExclusions.length > 0 ||
    warnings.some((warning) =>
      warning.kind === 'invariant-without-id');
  const exitCode = problems.length ? 1
    : gaps.length || symlinkWarnings || incompletePolicy ? 10 : 0;
  return {
    root,
    forPath: options.forPath || null,
    today,
    models: applicable,
    invariants: invariants.map(({ id, file, line, text }) => ({ id, file, line, text })),
    exclusions: exclusions.map(({ id, file, line, text, owner, reviewBy, resolved }) =>
      ({ id, file, line, text, owner, reviewBy, resolved })),
    acceptedRisks: acceptedRisks.map(({ id, file, line, text, owner, reviewBy }) =>
      ({ id, file, line, text, owner, reviewBy })),
    unresolvedExclusions,
    expiredAcceptedRisks,
    unparsedEntries: models.flatMap((model) => model.unparsed || []),
    problems,
    warnings,
    gaps,
    itemsInspected,
    exitCode,
  };
}

// Resolve = the applicable model text, root first, for the reviewer to
// read. A model with hidden characters is refused, not emitted: unseen
// text must not steer the review that reads it.
function resolveSecurityModel(root, options = {}) {
  const walked = walkTree(root);
  const applicable = applicableModels(walked.models, options.forPath);
  const parts = [];
  const problems = [];
  for (const relative of applicable) {
    let text;
    try {
      const stat = fs.lstatSync(path.join(root, relative));
      if (!stat.isFile() || stat.size > MAX_MODEL_BYTES) {
        problems.push({ kind: 'unreadable-model', file: relative, message: 'not a readable regular file within size cap' });
        continue;
      }
      text = fs.readFileSync(path.join(root, relative), 'utf8');
    } catch (error) {
      problems.push({ kind: 'unreadable-model', file: relative, message: error.message });
      continue;
    }
    const hidden = hiddenCharProblems(relative, text);
    if (hidden.length) {
      problems.push(...hidden);
      continue;
    }
    parts.push('<!-- ' + relative + ' -->\n' + text.trimEnd());
  }
  return {
    models: applicable,
    text: parts.join('\n\n'),
    warnings: walked.warnings,
    problems,
    exitCode: problems.some((problem) => problem.kind === 'hidden-characters') ? 1
      : problems.length || !applicable.length || !parts.length ||
        walked.warnings.some((warning) =>
          /symlinked-model|escaping-symlink-model/.test(warning.kind))
        ? 10 : 0,
  };
}

function selfTest() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-security-model-'));
  try {
    fs.mkdirSync(path.join(root, 'src'));
    fs.writeFileSync(path.join(root, 'src', 'authz.js'),
      'function requireOwner() {}\nmodule.exports = { requireOwner };\n');
    fs.writeFileSync(path.join(root, MODEL_NAME), [
      '# Security model',
      '## Invariants',
      '- **INV-1** Only the owner reads a record. Enforced by `src/authz.js` (`requireOwner`).',
      '- **INV-2** Stale path. Enforced by `src/gone.js`.',
      '## Exclusions',
      '- **EXC-1** Scope: `src/authz.js` category: authz — legacy. Owner: team. Review by: 2027-06-01. Status: unresolved',
      '## Accepted risks',
      '- **AR-1** Old risk. Owner: team. Review by: 2000-01-01.',
      '',
    ].join('\n'));
    const report = checkSecurityModel(root, { today: '2026-12-24' });
    const kinds = report.problems.map((problem) => problem.kind);
    const checks = [
      ['stale path detected', kinds.includes('stale-path')],
      ['expired accepted risk detected', kinds.includes('expired-accepted-risk')],
      ['unresolved exclusion suppresses nothing',
        report.unresolvedExclusions.length === 1 &&
        !exclusionSuppresses(
          { text: 'Scope: `src/authz.js` category: authz. Owner: t. Review by: 2027-06-01. Status: unresolved',
            owner: 't', reviewBy: '2027-06-01' },
          { file: 'src/authz.js', category: 'authz' }, '2026-12-24')],
      ['zero-model repo is incomplete, not clean', (() => {
        const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-empty-'));
        try {
          return checkSecurityModel(empty, { today: '2026-12-24' }).exitCode === 10;
        } finally {
          fs.rmSync(empty, { recursive: true, force: true });
        }
      })()],
    ];
    const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
    if (failed.length) {
      console.error('security-model self-test FAILED: ' + failed.join('; '));
      return 1;
    }
    console.log('security-model self-test: ok (' + checks.length + ' checks)');
    return 0;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function parseArgs(argv) {
  const args = { _: [] };
  const valueFlags = new Set(['root', 'for', 'today']);
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) { args._.push(arg); continue; }
    const eq = arg.indexOf('=');
    const key = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
    if (Object.hasOwn(args, key)) {
      throw new Error(valueFlags.has(key)
        ? 'duplicate flag --' + key
        : 'duplicate unknown flag (name redacted)');
    }
    if (!valueFlags.has(key)) {
      throw new Error('unknown flag (name redacted)');
    }
    // argv is cliGate-normalized: a --value here came
    // from --flag=--value and is consumed as the value.
    const value = eq === -1 ? argv[++i] : arg.slice(eq + 1);
    if (!value) throw new Error('--' + key + ' needs a value');
    args[key] = value;
  }
  return args;
}

const USAGE = 'usage: node scripts/security-model.js check|resolve ' +
  '--root <repo> [--for <repo-relative-path>] [--today YYYY-MM-DD] | --self-test';

function main(argv) {
  const gated = cliGate(argv.slice(2),
    { valueFlags: ['--root', '--for', '--today'] }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  let args;
  try {
    args = parseArgs([argv[0], argv[1], ...gated.args]);
    if (args.today) assertNotBackdated('--today', args.today);
  } catch (error) {
    console.error(error.message);
    return 64;
  }
  const command = args._[0] || 'check';
  const root = path.resolve(args.root || '.');
  const forPath = args.for ? args.for.split('\\').join('/').replace(/^\.\//, '') : undefined;
  if (!['check', 'resolve'].includes(command) || args._.length > 1 ||
      (command === 'resolve' && (!forPath || args.today)) ||
      (args.today && (!/^\d{4}-\d{2}-\d{2}$/.test(args.today) ||
        !validCalendarDate(args.today))) ||
      (forPath && (path.isAbsolute(forPath) || forPath.split('/').includes('..')))) {
    console.error(USAGE);
    return 64;
  }
  try {
    // A symlinked --root is refused (64) however spelled,
    // like every checker (PR #19 r3): an intermediate
    // link (link/sub) inspects a tree the caller did not
    // name. Judge the raw spelling; on macOS pass the
    // real directory (/private/tmp/...), not /tmp/...
    if (symlinkedRoot(args.root || '.')) {
      throw new Error('--root is a symlink (or traverses ' +
        'one); refusing to follow it (pass the real ' +
        'directory): ' + (args.root || '.'));
    }
    const stat = fs.lstatSync(root);
    if (!stat.isDirectory()) throw new Error('--root is not a directory: ' + root);
  } catch (error) {
    console.error(error.message);
    return 64;
  }
  if (command === 'resolve') {
    const resolved = resolveSecurityModel(root, { forPath });
    for (const warning of resolved.warnings) {
      console.error('warning: ' + warning.file + ': ' + warning.message);
    }
    for (const problem of resolved.problems) {
      console.error('problem: ' + problem.file + ': ' + problem.message);
    }
    if (resolved.text) console.log(resolved.text);
    if (!resolved.models.length) {
      console.error('no SECURITY_MODEL.md governs ' + forPath + ' (incomplete, not clean)');
    }
    return resolved.exitCode;
  }
  const report = checkSecurityModel(root, { forPath, today: args.today });
  console.log(JSON.stringify(report, null, 2));
  return report.exitCode;
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = {
  checkSecurityModel,
  resolveSecurityModel,
  parseModel,
  applicableModels,
  exclusionSuppresses,
  exclusionState,
  isSuspectedInvariantBreak,
  exclusionScope,
  parseEntryFields,
  validOwner,
  isConfirmedText,
  PLACEHOLDER_OWNER_TOKENS,
  ROLE_OWNER_TOKENS,
  PLACEHOLDER_NUMERIC_STEMS,
  CONFIRMATION_QUALIFIERS,
  CONFIRMATION_QUALIFIER_PHRASES,
  SENTENCE_ABBREVIATIONS,
  main,
};
