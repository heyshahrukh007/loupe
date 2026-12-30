'use strict';

// Coverage honesty: the coverage ledger-lite inside findings.json.
//
// CLI: scripts/coverage.js validate|summary <findings.json> [--gate].
// This ledger module is a leaf (standards + lib only) so findings.js
// can validate the coverage block without a require cycle.
//
// A findings list alone cannot say what was NOT looked at. The ledger
// records coverage units — entry surface × trust boundary × attack
// class (edition-pinned OWASP ids, see scripts/standards.js) — plus a
// not_inspected list for surfaces/checks that did not happen (a missing
// or failed scanner is not a clean result). "covered" is an evidence
// claim: it requires reviewed paths and at least one check naming the
// invariant, method, and result. Any planned / in-progress / candidate
// / blocked / deferred unit, any not_inspected entry, or any recorded
// gap makes the run partial: the report header says partial, never
// "no issues found", and a coverage percentage is only ever shown next
// to the deferred/blocked list, never alone.
//
// Exit codes (shared Loupe checker contract): 0 complete, 1 partial
// under --gate (CI gate), 10 partial/incomplete (including a document
// with no coverage ledger at all — absence of a ledger is not proof of
// coverage), 64 invalid usage/input.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { isAttackClass } = require('./standards');
const {
  isPlainObject, CONTROL_OR_BIDI, isRepoRelativePath, unknownKeyErrors,
  isPlaceholderText, isSecretCitationPath, cliGate,
} = require('./lib');

const COVERAGE_STATUSES = new Set([
  'planned', 'in_progress', 'blocked', 'covered', 'candidate',
  'deferred', 'out_of_scope', 'not_applicable',
]);
// Statuses that mean the run did not finish looking: partial.
const INCOMPLETE_STATUSES = new Set(
  ['planned', 'in_progress', 'blocked', 'candidate', 'deferred']);
// Statuses that are a decision not to look: they must carry a reason.
const REASON_REQUIRED = new Set(
  ['blocked', 'deferred', 'out_of_scope', 'not_applicable']);
const CHECK_RESULTS = new Set(['no_issue_found', 'finding_raised', 'inconclusive']);
const MAX_UNITS = 5000;
const MAX_NOT_INSPECTED = 1000;
const UNIT_ID = /^[a-z0-9][a-z0-9._/-]{0,127}$/;

// Placeholder evidence/reason text is the shared
// isPlaceholderText in lib.js (same definition disposition
// reasons use): TODO/tbd anywhere, undecided markers alone
// (unknown/none/xxx/wip/unreviewed/n/a as check evidence), and
// leading not-yet-checked phrases (pending review, not
// checked, will check/decide, no check, not yet) are invalid.
// "n/a" and "later" stay valid only as decided-away reasons
// (terseReason), never as check evidence. Placeholder errors
// never echo the raw value: a placeholder reason can carry a
// pasted secret ("TODO sk-live-..."), and echoing it would
// publish the secret into every report that prints the
// validation error. Position/field only, value redacted.

// FIXME is a placeholder marker exactly like TODO; the
// shared isPlaceholderText does not know it, so the ledger
// adds it locally (anywhere in the value, like TODO).
function isPlaceholder(value, options) {
  return isPlaceholderText(value, options) ||
    (typeof value === 'string' && /\bfixme\b/i.test(value));
}

// Ledger prose may use "todo" / "placeholder" / "fixme" as
// the domain nouns they are in a todo app, an image
// service, or a comment linter ("todo items are
// owner-scoped", "a todo can only be read by its owner",
// "POST /api/todo-items", "todo owner boundary", "todo
// deletion requires owner", "placeholder images are
// public", "placeholder profile image is public",
// "placeholder text is escaped before rendering", "fixme
// comments are not shipped", "fixme reports are triaged
// weekly", "todo app surface reviewed"): a noun modifier
// before a concrete head noun (todo deletion, placeholder
// image, optionally through a domain modifier --
// placeholder profile/user image), a meta head noun with
// a predicate (placeholder text is escaped, fixme reports
// are triaged -- a bare "placeholder text" / "fixme
// comments" is no claim), an article + marker noun, or
// the marker noun as subject names a real
// surface/invariant/reason, not a placeholder marker.
// Marker spellings stay placeholders, hyphenated variants
// included (place-holder, to-do: check, fix-me):
// "TODO: check isolation", "TODO check isolation",
// "TODO - items", a bare TODO/FIXME/placeholder, "todo
// reason", or a noun use beside another undecided marker
// ("todo items pending review", "placeholder images
// tbd"). Bare/filler shapes name no invariant either:
// a reference with no claim ("see ticket", "refer to the
// issue", "as discussed/agreed/noted") or a generic
// assurance with no specific subject ("standard checks
// apply", "usual invariant holds", "normal controls
// pass", "the invariant holds"). Rescue replaces the
// modifier with a neutral noun and re-judges the rest
// with the shared definition, so other placeholder
// phrases in the same field still void it; at least two
// tokens must remain besides the modifier, so a bare noun
// phrase ("todo items") is no claim. In check prose only,
// "requires owner / authorization / permission / consent"
// and, with a named subject, "todo deletion requires
// owner approval" state the invariant's actor or control,
// not the deferral template lib.js reads them as; a bare
// "requires owner approval", and the same words in a
// reason, defer and stay placeholders.
const NOUN_MODIFIER_HEADS =
  'items?|lists?|tasks?|subtasks?|entr(?:y|ies)|records?|' +
  'apps?|applications?|features?|endpoints?|routes?|' +
  'handlers?|models?|tables?|collections?|services?|apis?|' +
  'pages?|screens?|components?|modules?|flows?|surfaces?|' +
  'owners?|ownership|tenants?|users?|accounts?|' +
  'boundar(?:y|ies)|deletion|creation|completion|' +
  'assignments?|visibility|permissions?|reminders?|' +
  'notifications?|projects?|boards?|dashboards?|widgets?|' +
  'categor(?:y|ies)|tags?|labels?|groups?|status|' +
  'priorit(?:y|ies)|archives?|history|images?|avatars?|' +
  'photos?|pictures?|thumbnails?|icons?|assets?|media|' +
  'graphics?|illustrations?|banners?|logos?|sprites?|' +
  'backgrounds?|wallpapers?|covers?|galler(?:y|ies)|' +
  'videos?|audio';
// Status words are domain nouns the same way, in surface/
// scope/invariant fields only: "GET /api/pending-orders",
// "GET /api/unknown-devices", "GET /api/unverified-users",
// "GET /api/in-progress-orders", "GET /api/wip-items",
// "GET /api/coming-soon", "pending orders are
// owner-scoped", "pending payments are not marked paid",
// "unknown devices require step-up authentication", and
// "unverified users cannot post" name a real surface or
// invariant, like todo-items/draft-posts. The rescue is
// field-scoped (options.statusNoun): a reason is a
// deferral explanation, so "pending review" and kin stay
// placeholders there however they are phrased, and the
// meta heads (review/approval/confirmation/decision/
// evidence/check/verification/signoff/status, singular)
// never rescue anywhere -- plural queue nouns (pending
// reviews/approvals are owner-scoped) are domain nouns.
// A bare pending/unknown, and a bare noun phrase with no
// claim ("pending orders"), stay placeholders.
const STATUS_NOUN_HEADS =
  'items?|lists?|tasks?|subtasks?|entr(?:y|ies)|records?|' +
  'apps?|applications?|features?|endpoints?|routes?|' +
  'handlers?|models?|tables?|collections?|services?|apis?|' +
  'pages?|screens?|components?|modules?|flows?|surfaces?|' +
  'owners?|tenants?|users?|accounts?|boundar(?:y|ies)|' +
  'deletion|creation|completion|assignments?|visibility|' +
  'permissions?|reminders?|notifications?|projects?|' +
  'boards?|dashboards?|widgets?|categor(?:y|ies)|tags?|' +
  'labels?|groups?|priorit(?:y|ies)|archives?|history|' +
  'images?|avatars?|photos?|pictures?|thumbnails?|icons?|' +
  'assets?|media|videos?|audio|orders?|payments?|' +
  'invoices?|transactions?|devices?|posts?|drafts?|' +
  'comments?|messages?|uploads?|files?|documents?|' +
  'requests?|registrations?|invitations?|invites?|' +
  'shipments?|deliveries|bookings?|reservations?|' +
  'tickets?|alerts?|events?|jobs?|queues?|batches|' +
  'imports?|exports?|transfers?|refunds?|charges?|' +
  'subscriptions?|listings?|products?|sessions?|tokens?|' +
  'emails?|addresses|domains?|members?|customers?|' +
  'signups?|callers?|errors?|sources?|origins?|hosts?|' +
  'clients?|agents?|actors?|senders?|recipients?|' +
  'numbers?|locations?|networks?|browsers?|platforms?|' +
  'versions?|values?|inputs?|fields?|parameters?|' +
  'headers?|cookies?|claims?|identities|principals?|' +
  'approvals|reviews|verifications|work|changes?|' +
  'builds?|releases?|deployments?|migrations?|' +
  'workflows?|runs?|operations?|branches|commits?|' +
  'checkouts?|launches|data|' +
  // Money nouns are domain heads the same way:
  // "pending balance cannot be spent", "pending
  // withdrawal requires owner approval", pending
  // deposits/payouts/funds/settlements name the money
  // state under review, not a deferral. A bare noun
  // phrase ("pending balance") is still no claim.
  'balances?|withdrawals?|deposits?|payouts?|' +
  'settlements?|funds?|credits?|debits?|holds?|' +
  'loans?|amounts?|earnings|proceeds|wallets?|' +
  'ledgers?';
const STATUS_NOUN_MARKER =
  '(?:pending|unknown|unverified|wip|' +
  '(?:work[\\s\\-_]+)?in[\\s\\-_]+progress|inprogress|' +
  'coming[\\s\\-_]+soon|comingsoon)';
// Bare/filler field shapes: a reference or generic
// assurance standing alone names no surface, invariant,
// or reason, however it is spelled. Bounded to the whole
// value, so a specific claim merely mentioning a ticket
// or a discussion still validates: "verified email is
// required before posting", "clean shutdown drains
// in-flight requests", "secure cookie flag is set",
// "safe redirect targets are allowlisted", "existing
// invariant: tenant isolation holds", and "controls in
// place for tenant isolation" name a subject and a
// claim, while the bare assurances below (verified/
// passed/reviewed/checked/tested, looks fine, works as
// intended, everything is fine, nothing to report,
// clean/secure/safe, properly handled, in place,
// controls/security controls in place or apply, best
// practices followed, industry standard, common sense,
// obvious, trust me, ditto, same as before, unchanged,
// existing invariant, and their kin) name neither. The
// attestation families generalise the same way: an
// adverb/participle assurance (manually verified,
// carefully checked, properly secured, adequately/
// appropriately handled, double-checked, signed off),
// a generic subject with a handled/works/exist/in-place
// predicate (security/auth is handled, access control/
// permissions/validation works, defenses in place,
// safeguards exist), a first-person attestation (we
// checked/reviewed/verified), a generic check outcome
// (audit passed, scan clean, tests pass), a requirement
// appeal (meets requirements), a nothing/no-findings
// assurance (nothing suspicious, no vulns), a flawless
// claim (issue-free, risk-free, bulletproof, rock
// solid, good to go, lgtm), and a reference with no
// claim (see previous, identical, example/sample
// invariant) name no subject or invariant either. A
// specific subject claim still validates: "security
// headers are set on every response", "auth tokens
// expire after one hour", "access control denies
// cross-tenant reads", "permissions are owner-scoped",
// "validation rejects oversized payloads", "password
// policy meets requirements for length and rotation".
function isFillerField(text) {
  const joined = text.split(/[^a-z0-9]+/).filter(Boolean)
    .join(' ');
  return /^(?:see|refer to|check|consult) (?:the |a )?(?:ticket|issue|discussion|doc|document|link|notes?|thread|record|above|below|elsewhere|previous|prior|earlier|preceding|(?:previous|prior|earlier|last) (?:check|review|invariant|entry|result|one))$/
      .test(joined) ||
    /^as (?:discussed|agreed|noted|mentioned|above|below|expected|usual|before|planned)$/
      .test(joined) ||
    /^(?:the )?(?:standard|usual|normal|regular|typical|common|generic|default|ordinary) (?:checks?|invariants?|controls?|rules?|validations?|tests?|guards?)(?: apply| applies| holds?| pass| passes| passed| are in place| in place)?$/
      .test(joined) ||
    /^(?:the |all )?(?:invariant|check|control|rule|checks|controls|invariants) (?:holds?|applies|apply|passes|pass|passed)$/
      .test(joined) ||
    // Bare attestation/assurance: an optional pronoun,
    // copula, or looks/seems, an optional adverb, and a
    // participle or assurance adjective, alone.
    /^(?:(?:it|this|that|everything|all) )?(?:(?:is|are|was|were|looks|seems|appears) )?(?:(?:properly|correctly|fully|thoroughly|well|manually|carefully|adequately|appropriately|duly|formally|independently|rigorously|closely|double) )?(?:verified|confirmed|validated|reviewed|checked|tested|inspected|examined|audited|assessed|evaluated|approved|passed|passing|clean|secure|secured|safe|fine|ok|okay|good|correct|proper|sound|solid|rock solid|robust|hardened|compliant|complete|done|finished|clear|obvious|evident|self evident|trivial|unchanged|handled|implemented|enforced|configured|protected|covered|addressed|resolved|mitigated|fixed|signed off|bulletproof|bullet proof|flawless|faultless|identical)(?: (?:properly|correctly|fully|thoroughly|well|manually|carefully|adequately|appropriately))?$/
      .test(joined) ||
    // First-person attestation, alone.
    /^(?:we|i|the team) (?:double )?(?:checked|reviewed|verified|tested|audited|inspected|examined|confirmed|validated|signed off)(?: (?:it|this|that|everything|all))?$/
      .test(joined) ||
    // Requirement appeal with no requirement named.
    /^(?:(?:it|this|that) )?(?:meets?|met|satisf(?:y|ies|ied)|compl(?:y|ies|ied)(?: with)?|conforms? to) (?:the |all )?(?:requirements?|standards?|criteria|policy|policies|specifications?|specs?|guidelines?|rules?)$/
      .test(joined) ||
    // Generic check outcome, alone.
    /^(?:the )?(?:audit|scan|tests?|checks?|review|inspection|suite|ci)(?: (?:is|are|was|were))? (?:passed|passes|pass|clean|complete|completed|successful|succeeded|green|ok|fine|done)$/
      .test(joined) ||
    // Flawless / ready claim, alone.
    /^(?:issue|risk|bug|error|flaw|vulnerability|vuln) free$/
      .test(joined) ||
    /^(?:good|ready) to (?:go|ship|merge|deploy)$/
      .test(joined) ||
    /^(?:lgtm|looks good(?: to me)?)$/.test(joined) ||
    /^identical(?: to (?:before|above|previous|previously|last time))?$/
      .test(joined) ||
    // Works-as-intended family, alone.
    /^(?:(?:it|this|that|everything) )?(?:works|worked|working|functions|functioning|behaves|behaving|operates|operating)(?: (?:fine|correctly|properly|well|as intended|as expected|as designed|as specified))?$/
      .test(joined) ||
    // Nothing/no-findings family, alone.
    /^(?:nothing(?: (?:suspicious|concerning|alarming|unusual|amiss|wrong|to report|found|detected|identified|here))?|no (?:issues?|findings?|problems?|concerns?|errors?|vulnerabilities|vulns?|flaws?|defects?|holes?|risks?)(?: (?:to report|found|detected|identified|wrong|here))?)$/
      .test(joined) ||
    // In-place/apply family: controls with no subject
    // they protect name no invariant.
    /^(?:(?:the|all|security|access|authentication|authorization) )?(?:(?:controls?|safeguards?|protections?|measures?|checks?|guards?|polic(?:y|ies)) )?(?:(?:is|are) )?(?:in place|in order|apply|applies|applied|enforced|implemented)$/
      .test(joined) ||
    // Generic-subject handled/works/exist family: a
    // security/auth/access-control/permissions/
    // validation/defenses/safeguards subject with only
    // a handled/works/exist/in-place predicate names no
    // invariant it protects.
    /^(?:the )?(?:security|auth|authentication|authorization|access control|permissions?|validation|defenses?|defences?|safeguards?|controls?|protections?|measures?|guards?|checks?|polic(?:y|ies))(?: (?:is|are))? (?:handled|enforced|implemented|configured|in place|in order|applied|covered|addressed|works?|exists?|apply|applies|holds?|pass|passes|passed)$/
      .test(joined) ||
    // Best-practice/industry-standard/common-sense
    // appeals, alone or with a follows/per lead-in.
    /^(?:(?:follows?|following|per|according to|in line with) )?(?:best practices?|industry standards?|standard practice|common sense|accepted practice|usual practice)(?: (?:followed|applied|used|observed))?$/
      .test(joined) ||
    // Trust/ditto/same-as-before reference family.
    /^trust (?:me|us)$/.test(joined) ||
    /^ditto$/.test(joined) ||
    /^same(?: as (?:before|above|previous|previously|last time|the previous(?: check| review)?))?$/
      .test(joined) ||
    /^(?:as before|no changes?|still (?:valid|holds|applies|unchanged))$/
      .test(joined) ||
    // Existing/current/example invariant with no
    // invariant named.
    /^(?:the )?(?:existing|current|same|usual|standard|example|sample|demo|illustrative|template) (?:invariants?|checks?|controls?|rules?)(?: (?:holds?|applies|apply|passes|passed|unchanged))?$/
      .test(joined);
}
function isPlaceholderField(value, options = {}) {
  if (typeof value !== 'string') {
    return isPlaceholder(value, options);
  }
  // Hyphenated marker variants are the same markers:
  // place-holder / to-do / fix-me judge as placeholder /
  // todo / fixme (so a bare place-holder and to-do: check
  // are placeholders, while to-do list claims rescue like
  // todo list claims). Spaced variants count with marker
  // punctuation or standing alone.
  const text = value.trim().toLowerCase()
    .replace(/\bplace-holder\b/g, 'placeholder')
    .replace(/\bto-do\b/g, 'todo')
    .replace(/\bfix-me\b/g, 'fixme')
    .replace(/^(place holder|to do|fix me)(?=\s*(?:[:\-–—]|$))/,
      (match) => match.replace(' ', ''));
  if (isFillerField(text)) return true;
  if (!isPlaceholder(text, options)) return false;
  // Marker punctuation: a colon or a spaced dash after the
  // word is the TODO: / TODO - spelling, never a compound
  // (todo-items, with no space around the hyphen, is one).
  if (/\b(?:todos?|placeholders?|fixmes?)(?:\s*:|\s+[-–—]|\s*[-–—]\s)/.test(text)) {
    return true;
  }
  if (options.statusNoun &&
      /\b(?:pending|unknown|unverified|wip)(?:\s*:|\s+[-–—]|\s*[-–—]\s)/
        .test(text)) {
    return true;
  }
  let rescued = 0;
  let rescuedTokens = 0;
  let segmentRescued = false;
  const rescue = (match) => {
    rescued += 1;
    rescuedTokens += String(match || '')
      .split(/[^a-z0-9]+/).filter(Boolean).length || 1;
    return 'record';
  };
  // Meta head + predicate (placeholder text is escaped,
  // fixme reports are triaged), then modifier-through-
  // domain-modifier + concrete head (placeholder profile
  // image), then direct concrete head.
  let transformed = text.replace(
    /\b(?:todos?|placeholders?|fixmes?)(?=[\s\-_/]+(?:text|content|values?|names?|titles?|descriptions?|messages?|comments?|reports?|profiles?)\s+(?:is|are|was|were|must|can|cannot|contains?|requires?|never|only)\b)/g,
    rescue);
  transformed = transformed.replace(
    new RegExp('\\b(?:todos?|placeholders?|fixmes?)' +
      '(?=[\\s\\-_/]+(?:profile|user|account|tenant|customer|member|default|public|private)' +
      '[\\s\\-_/]+(?:' + NOUN_MODIFIER_HEADS + ')\\b)', 'g'),
    rescue);
  transformed = transformed.replace(
    new RegExp('\\b(?:todos?|placeholders?|fixmes?)' +
      '(?=[\\s\\-_/]+(?:' + NOUN_MODIFIER_HEADS + ')\\b)', 'g'),
    rescue);
  transformed = transformed.replace(
    /\b(a|an|the|each|every|another|owner'?s|user'?s)\s+(?:todos?|placeholders?|fixmes?)\b/g,
    (match, article) => {
      rescued += 1; rescuedTokens += 1;
      return article + ' record';
    });
  transformed = transformed.replace(
    /\b(?:todos?|placeholders?|fixmes?)\s+(?=(?:are|is|can|must|only|belong|belongs)\b)/g,
    () => { rescued += 1; rescuedTokens += 1; return 'record '; });
  if (options.statusNoun) {
    // Status modifier before a concrete domain head
    // (pending-orders, unknown devices, in-progress
    // orders, coming-soon features), then a compound
    // status name as a path segment (GET /api/coming-
    // soon, GET /api/in-progress) or as a subject with a
    // predicate (coming-soon is not reachable, work in
    // progress is not public).
    transformed = transformed.replace(
      new RegExp('\\b' + STATUS_NOUN_MARKER +
        '(?=[\\s\\-_/]+(?:' + STATUS_NOUN_HEADS + ')\\b)', 'g'),
      rescue);
    const segmentRescue = (match) => {
      segmentRescued = true;
      return rescue(match);
    };
    if (text.includes('/')) {
      transformed = transformed.replace(
        /\b(?:coming[-_]+soon|comingsoon|(?:work[-_]+)?in[-_]+progress|inprogress)\b/g,
        segmentRescue);
    }
    transformed = transformed.replace(
      /\b(?:coming[\s\-_]+soon|comingsoon|(?:work[\s\-_]+)?in[\s\-_]+progress|inprogress)(?=\s+(?:is|are|was|were|must|can|cannot|never|only|remains?|stays?)\b)/g,
      segmentRescue);
  }
  let approvalRescued = false;
  if (options.check) {
    // A named subject requiring an actor's approval is a
    // control claim ("todo deletion requires owner
    // approval"); a bare "requires owner approval" has
    // no subject and stays a deferral.
    transformed = transformed.replace(
      /\b(needs?|requires?)\s+(?:a\s+|an\s+|the\s+)?(?:owner|admin|administrator|manager|approver)(?:'s)?\s+(approval|consent|authorization|authorisation|sign-?off)\b/g,
      (match, verb, noun, offset) => {
        const subject = transformed.slice(0, offset)
          .split(/[^a-z0-9]+/).filter(Boolean);
        if (subject.length < 2) return match;
        approvalRescued = true;
        return verb + ' actor ' + noun;
      });
    transformed = transformed.replace(
      /\b(needs?|requires?)\s+(?:a\s+|an\s+|the\s+)?(owner|authorization|authorisation|permission|consent)\b(?!\s*(?:'s\b|approval|signoff|sign-off|decision|review|confirmation|input|feedback|reply|to\s+(?:approve|sign|confirm|decide|review)\b))/g,
      '$1 actor');
  }
  if (!rescued && !approvalRescued) return true;
  // Any unrescued marker token (bare, trailing, or
  // numeric-suffixed) is still the marker it reads as.
  if (/\b(?:todos?|placeholders?|fixmes?)\d*\b/.test(transformed)) {
    return true;
  }
  if (options.statusNoun &&
      (/\b(?:pending|unknown|unverified|wip)\d*\b/
        .test(transformed) ||
       /\b(?:(?:work[\s\-_]+)?in[\s\-_]+progress|inprogress|coming[\s\-_]+soon|comingsoon)\b/
        .test(transformed))) {
    return true;
  }
  const tokens = text.split(/[^a-z0-9]+/).filter(Boolean);
  const remaining = tokens.length - rescuedTokens;
  // A compound status segment (GET /coming-soon) is the
  // surface name itself; the method/api token beside it
  // is enough context, where a bare noun phrase is not.
  if (remaining < 2 &&
      !(segmentRescued && tokens.length >= 3 &&
        remaining >= 1)) {
    return true;
  }
  return isPlaceholder(transformed, options);
}
function isPlaceholderCheck(value, extra = {}) {
  return isPlaceholderField(value, { check: true, ...extra });
}

// A reviewed path with a directory and an extension is a
// real filename however placeholder-shaped its stem reads
// (src/todo.js, src/todo-list.js, src/Placeholder.tsx,
// src/unknown.js, src/coming-soon.tsx,
// example/demo/pending.js are files a todo/demo app really
// ships), and so is a bare filename whose stem is merely
// placeholder-shaped (Placeholder.tsx, unknown.js) or a
// compound name (todo-list, coming-soon). Only a bare
// exact marker stem (TODO, tbd.js, fixme.js) or a bare
// undecided word with no extension to make it a filename
// (unknown, placeholder, src/TODO) names no reviewed file.
function isPlaceholderPath(file) {
  const segments = String(file).split('/');
  const base = segments[segments.length - 1] || '';
  const dot = base.lastIndexOf('.');
  const hasExtension = dot > 0 && dot < base.length - 1;
  const stem = hasExtension ? base.slice(0, dot) : base;
  if (segments.length > 1 && hasExtension) return false;
  const compact = stem.toLowerCase().replace(/[^a-z0-9]+/g, '');
  if (['todo', 'tbd', 'tba', 'tbc', 'fixme', 'wip', 'xxx',
    'xxxx'].includes(compact)) return true;
  if (hasExtension) return false;
  if (/[-_]/.test(stem)) return false;
  return isPlaceholder(stem) ||
    segments.some((segment) => isPlaceholder(segment));
}

// A secret-shaped value pasted into any ledger text field
// (surface, trust_boundary, invariant, method, reason,
// scope, id): a
// live key, a bearer token, a credential assignment) must
// not ride into the ledger or its exports. Ordinary prose
// about secrets ("token refresh flow", "secret scanning",
// "password reset") names a surface, not a credential,
// and stays valid. Errors never echo the value.
function secretShapedText(value) {
  if (typeof value !== 'string') return false;
  if (/\bsk-(?:live|test|proj|ant)-[A-Za-z0-9_-]{8,}/.test(value) ||
      /\bsk-[A-Za-z0-9_-]{20,}/.test(value) ||
      /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/.test(value) ||
      /\bgithub_pat_[A-Za-z0-9_]{20,}/.test(value) ||
      /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(value) ||
      /\bxox[baprs]-[A-Za-z0-9-]{10,}/.test(value) ||
      /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(value) ||
      /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/.test(value) ||
      /[a-z][a-z0-9+.-]*:\/\/[^\s/@:]+:[^\s/@]{4,}@/i.test(value)) {
    return true;
  }
  // A value is secret-shaped when it carries a digit, an
  // internal capital, or credential punctuation — or is
  // simply long. A plain lowercase word, or hyphenated /
  // underscored lowercase prose ("rotation-policy",
  // "scanning-enabled", "reset-flow"), is a label's prose,
  // not a credential: "token: rotation-policy reviewed"
  // names a surface. An "=" assignment (or a quoted value)
  // is a literal assignment, so any long-enough value
  // counts there however word-like it looks.
  const secretValue = (raw) => {
    const text = raw.replace(/[.,;:)\]}>]+$/, '');
    return /\d/.test(text) || /[a-z][A-Z]|[A-Z]{2}/.test(text) ||
      /[.+~\/=]/.test(text.replace(/^[A-Za-z]+[-_]/, '')) ||
      (/^[A-Za-z]+$/.test(text) && text.length >= 16);
  };
  // Bearer/Basic credentials: the b64token charset, judged
  // by shape below the old 16-char floor so a short real
  // token ("Bearer abc12345") still counts while "Bearer
  // authentication flow" stays prose. Session/jwt/bearer/
  // authorization/cookie assignments count like api_key.
  // A following ordinary prose word ("Basic authentication
  // flow", "Bearer token expiry") is a surface name; any
  // other long-enough token after Basic/Bearer is the
  // credential itself, however word-like its base64 reads.
  const authProse = new Set(['authentication', 'authorization',
    'credentials', 'credential', 'security', 'scheme', 'header',
    'headers', 'challenge', 'response', 'request', 'encoding',
    'encoded', 'username', 'password', 'session', 'token',
    'tokens', 'auth', 'login', 'access', 'refresh', 'expiry',
    'policy', 'flow', 'handling', 'support', 'enabled']);
  for (const match of value.matchAll(
      /\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+\/=-]{8,})/gi)) {
    const token = match[1].replace(/[.,;:)\]}>]+$/, '');
    if (authProse.has(token.toLowerCase())) continue;
    if (token.length >= 12 || secretValue(token)) return true;
  }
  // Credential assignments count however the key is spelled:
  // compound keys (access_token, user_totp), short stems
  // (pwd, otp, connect.sid), and JSON-quoted keys
  // ("token": "...") are the same literal assignment.
  // Short stems (sid/otp) must stand alone or in a compound,
  // never inside an ordinary word ("consider=...").
  const assignment = (separator, quote, raw) => {
    const text = raw.replace(/[.,;:)\]}>]+$/, '');
    if (separator === '=' || quote) {
      return text.length >= 8 || secretValue(text);
    }
    return text.length >= 8 && secretValue(text);
  };
  for (const match of value.matchAll(
      /\b[A-Za-z0-9_-]*(?:api[_-]?key|secret|token|password|passwd|passphrase|pwd|totp|passcode|credential|phpsessid|jsessionid|sessid|sessionid|auth[_-]?code|mfa[_-]?code|recovery[_-]?code|backup[_-]?code|private[_-]?key|refresh|session|jwt|bearer|authorization|cookie)[A-Za-z0-9_-]*["']?\s*([:=])\s*(["'])?([^\s"']{4,})/gi)) {
    if (assignment(match[1], match[2], match[3])) return true;
  }
  for (const match of value.matchAll(
      /(?:^|[^A-Za-z0-9])(?:connect\.sid|sid|otp)(?=$|[^A-Za-z0-9]|[_-][A-Za-z0-9]|[A-Z])[A-Za-z0-9_-]*["']?\s*([:=])\s*(["'])?([^\s"']{4,})/gi)) {
    if (assignment(match[1], match[2], match[3])) return true;
  }
  // A bare numeric one-time code is a credential at any
  // separator: "otp: 123456" names no surface.
  if (/\b(?:otp|totp|passcode)\s*[:=]\s*["']?\d{4,8}\b/i
      .test(value)) return true;
  // Space-separated credential ("token <value>") counts
  // only when the value is secret-shaped (letter+digit,
  // mixed case, credential punctuation, or a long alpha
  // run; a bare digit run only after an otp-class key):
  // "token refresh flow" and "bearer token expiry policy"
  // stay prose.
  for (const match of value.matchAll(
      /\b(api[_-]?key|secret|token|password|passwd|passphrase|pwd|otp|totp|passcode|credential|phpsessid|jsessionid|sessid|sessionid|session|jwt|cookie)\s+([A-Za-z0-9._~+\/=\-]{8,})/gi)) {
    const text = match[2].replace(/[.,;:)\]}>]+$/, '');
    const otpClass = /^(?:otp|totp|passcode|pwd)$/i.test(match[1]);
    if (/^\d+$/.test(text)) {
      if (otpClass) return true;
    } else if (/^[A-Za-z]+$/.test(text)) {
      if (text.length >= 20) return true;
    } else if (secretValue(text)) return true;
  }
  return false;
}

function checkString(errors, value, label, max = 10000) {
  if (typeof value !== 'string' || !value.trim()) {
    errors.push(label + ' must be a non-empty string');
  } else if (value.length > max) {
    errors.push(label + ' exceeds ' + max + ' characters');
  } else if (CONTROL_OR_BIDI.test(value)) {
    errors.push(label + ' must not contain control or bidi characters');
  }
}

function validateUnit(unit, index) {
  const label = 'coverage.units[' + index + ']';
  if (!isPlainObject(unit)) return [label + ' must be an object'];
  const errors = unknownKeyErrors(unit, new Set([
    'id', 'surface', 'trust_boundary', 'attack_class', 'status',
    'reason', 'reviewed_paths', 'checks',
  ]), label);
  if (typeof unit.id !== 'string' || !UNIT_ID.test(unit.id) ||
      unit.id.split('/').some((part) => !part || part === '.' || part === '..')) {
    errors.push(label + ': id must be a stable slug (lowercase letters, digits, ' +
      '".", "_", "-", "/"; derive it from surface/boundary/class, never renumber)');
  }
  if (secretShapedText(unit.id)) {
    // A secret-shaped slug (sk-live-...) passes the slug
    // shape; it is still a credential, never an id.
    errors.push(label + ': id carries a secret-shaped value ' +
      '(value redacted); a coverage unit id is a stable ' +
      'slug, never a credential');
  }
  checkString(errors, unit.surface, label + ': surface', 500);
  checkString(errors, unit.trust_boundary, label + ': trust_boundary', 500);
  for (const field of ['surface', 'trust_boundary']) {
    if (isPlaceholderField(unit[field],
        field === 'surface' ? { statusNoun: true } : {})) {
      errors.push(label + ': ' + field +
        ' is a placeholder (value redacted); a coverage unit names ' +
        'a real surface and trust boundary, not a TODO');
    }
    if (secretShapedText(unit[field])) {
      errors.push(label + ': ' + field +
        ' carries a secret-shaped value (value redacted); ' +
        'a coverage unit names a surface, never a credential');
    }
  }
  if (!isAttackClass(unit.attack_class)) {
    errors.push(label + ': attack_class must be an edition-pinned OWASP id ' +
      '(A01:2025, API1:2023, or LLM01:2025 style; bare ids are ambiguous)');
  }
  if (!COVERAGE_STATUSES.has(unit.status)) {
    errors.push(label + ': status must be one of ' + [...COVERAGE_STATUSES].join(', '));
  }
  if (REASON_REQUIRED.has(unit.status) || unit.reason !== undefined) {
    checkString(errors, unit.reason, label + ': reason');
    if (isPlaceholderField(unit.reason, { terseReason: true })) {
      errors.push(label + ': reason is a placeholder ' +
        '(value redacted); a decided-away / ' +
        'deferred / blocked unit needs a real reason a reviewer ' +
        'can check');
    }
    if (secretShapedText(unit.reason)) {
      errors.push(label + ': reason carries a secret-shaped ' +
        'value (value redacted); a reason explains the ' +
        'decision, never a credential');
    }
  }
  if (unit.reviewed_paths !== undefined) {
    if (!Array.isArray(unit.reviewed_paths) || unit.reviewed_paths.length > 200 ||
        unit.reviewed_paths.some((file) => !isRepoRelativePath(file)) ||
        new Set(unit.reviewed_paths).size !== unit.reviewed_paths.length) {
      errors.push(label + ': reviewed_paths must be an array of at most 200 unique ' +
        'canonical repository-relative paths');
    } else if (unit.reviewed_paths.some((file) => {
      // A private/secret path is not reviewed source: claiming
      // coverage over .loupe/, .env, or a credentials file would
      // mint a 100% ledger out of files nobody may inspect.
      // Shared isSecretCitationPath (lib.js), plus .loupe/.git.
      const segments = file.split('/');
      return segments.some((segment) =>
        ['.loupe', '.git'].includes(segment.toLowerCase())) ||
        isSecretCitationPath(file) || secretShapedText(file);
    })) {
      errors.push(label + ': reviewed_paths must not name private or ' +
        'secret paths (.loupe/, .git/, .env, credentials/secrets, key ' +
        'files); coverage over uninspectable files is not coverage');
    } else if (unit.reviewed_paths.some(
      (file) => isPlaceholderPath(file))) {
      errors.push(label + ': reviewed_paths must not name ' +
        'placeholder paths (TODO, tbd.js); coverage over a ' +
        'placeholder is not coverage');
    }
  }
  if (unit.checks !== undefined) {
    if (!Array.isArray(unit.checks) || unit.checks.length > 50) {
      errors.push(label + ': checks must be an array of at most 50 entries');
    } else {
      unit.checks.forEach((check, checkIndex) => {
        const checkLabel = label + '.checks[' + checkIndex + ']';
        if (!isPlainObject(check)) {
          errors.push(checkLabel + ' must be an object with invariant, method, result');
          return;
        }
        errors.push(...unknownKeyErrors(check,
          new Set(['invariant', 'method', 'result']), checkLabel));
        checkString(errors, check.invariant, checkLabel + ': invariant', 1000);
        checkString(errors, check.method, checkLabel + ': method', 1000);
        for (const field of ['invariant', 'method']) {
          if (isPlaceholderCheck(check[field],
              field === 'invariant'
                ? { statusNoun: true } : {})) {
            errors.push(checkLabel + ': ' + field +
              ' is a placeholder (value redacted); ' +
              'a covered check must name the real invariant ' +
              'and method, not a TODO');
          }
          if (secretShapedText(check[field])) {
            errors.push(checkLabel + ': ' + field +
              ' carries a secret-shaped value (value ' +
              'redacted); a covered check names its method, ' +
              'never a credential');
          }
        }
        if (!CHECK_RESULTS.has(check.result)) {
          errors.push(checkLabel + ': result must be one of ' +
            [...CHECK_RESULTS].join(', '));
        }
      });
    }
  }
  // The evidence rule: covered without reviewed paths and a named check
  // is a claim nobody can audit, so the validator refuses it. An
  // inconclusive check cannot support covered either.
  if (unit.status === 'covered') {
    if (!Array.isArray(unit.reviewed_paths) || unit.reviewed_paths.length === 0) {
      errors.push(label + ': status "covered" requires non-empty reviewed_paths');
    }
    if (!Array.isArray(unit.checks) || unit.checks.length === 0) {
      errors.push(label + ': status "covered" requires at least one check naming ' +
        'invariant, method, and result');
    } else if (unit.checks.some(
      (check) => isPlainObject(check) && check.result === 'inconclusive')) {
      errors.push(label + ': status "covered" cannot rest on an inconclusive check');
    }
  }
  return errors;
}

// Prose scope naming credential material (see the
// not_inspected check below). "private key rotation
// policy" is the one private-key scope that stays valid:
// it names a policy surface, not key material.
function secretScopeProse(scope) {
  const text = String(scope).trim().toLowerCase();
  const privateKeyPolicy =
    /^private[-\s]key\s+(rotation|policy)(\s+policy)?$/
      .test(text);
  const patterns = [
    /\bid_(rsa|ed25519|ecdsa|dsa)\b/,
    /\bdocker\s+config\b/,
    /\b(?:gh|github)\s+hosts\b/,
    /\baws\s+credentials?\b/,
    /\bcredentials\b/,
    /\benv\s+file\b/,
    /\bsecrets\s+handling\b/,
    /\b(?:kubeconfig|netrc|pgpass|htpasswd|keystore|truststore|keychain)\b/,
    /\b(?:mnemonic|seed\s+phrase|recovery\s+phrase|backup\s+codes?)\b/,
    /\bservice\s+account\s+key\b/,
    /\b(?:credential|secret|token|password)s?\s+store\b/,
    /\b(?:connection\s+string|dsn|database\s+url)\b/,
  ];
  if (!privateKeyPolicy &&
      /\bprivate[-\s]key\b/.test(text)) return true;
  return patterns.some((pattern) => pattern.test(text));
}

// Validate the optional top-level coverage block of a findings document.
function validateCoverage(coverage) {
  if (coverage === undefined) return [];
  if (!isPlainObject(coverage)) return ['coverage must be an object'];
  const errors = [];
  Object.keys(coverage).forEach((field, at) => {
    if (!['not_inspected', 'units'].includes(field)) {
      // Never echo the raw unknown name (may be secret-shaped).
      errors.push('coverage: unknown field at position ' +
        (at + 1) + ' (name redacted; known fields: ' +
        'not_inspected, units)');
    }
  });
  const notInspected = coverage.not_inspected === undefined ? [] : coverage.not_inspected;
  const units = coverage.units === undefined ? [] : coverage.units;
  if (!Array.isArray(notInspected) || notInspected.length > MAX_NOT_INSPECTED) {
    errors.push('coverage.not_inspected must be an array of at most ' +
      MAX_NOT_INSPECTED + ' entries');
  } else {
    notInspected.forEach((entry, index) => {
      const label = 'coverage.not_inspected[' + index + ']';
      if (!isPlainObject(entry)) {
        errors.push(label + ' must be an object with scope and reason');
        return;
      }
      errors.push(...unknownKeyErrors(entry,
        new Set(['scope', 'reason', 'id']), label));
      checkString(errors, entry.scope, label + ': scope', 1000);
      checkString(errors, entry.reason, label + ': reason');
      // The scope names the uninspected surface: a
      // placeholder scope ("tbd", "awaiting review") names
      // nothing, and a secret/private path scope (".env",
      // "src/credentials.json", "gh/hosts.yaml",
      // "docker/config.json") must not ride into the ledger
      // or its exports — same shared definitions as
      // reviewed_paths. A path-like token inside a surface
      // phrase ("config/.env handling") trips too; ordinary
      // surface words ("token refresh flow", "GET /y") do
      // not.
      if (typeof entry.scope === 'string' && entry.scope.trim()) {
        if (isPlaceholderField(entry.scope,
            { statusNoun: true })) {
          errors.push(label + ': scope is a placeholder ' +
            '(value redacted); a not_inspected entry ' +
            'names the real surface that was not inspected');
        }
        const scopeTokens = entry.scope.split(/\s+/)
          .map((token) => token.replace(/^[`'"([{<]+|[`'")\]}>.,;:]+$/g, ''))
          .filter(Boolean);
        const secretScope = scopeTokens.some((token) =>
          (scopeTokens.length === 1 || token.includes('/') ||
           token.startsWith('.') || /\.[A-Za-z0-9]+$/.test(token)) &&
          isSecretCitationPath(token)) ||
          // Prose naming a credential store/file is still
          // naming it: "id_rsa handling", "docker config",
          // "gh hosts", "github hosts", "aws credential",
          // "private-key handling", "env file handling",
          // "secrets handling", "kubeconfig/netrc/pgpass/
          // htpasswd/keystore/truststore/keychain handling",
          // "mnemonic/seed phrase/recovery phrase/backup
          // codes handling", "service account key",
          // "credential/secret/token/password store",
          // "connection string/dsn/database url handling".
          // Ordinary surface words stay valid: "private key
          // rotation policy", "api key rotation", "secret
          // scanning", "token refresh flow", "password reset
          // flow" discuss a surface, not a store.
          secretScopeProse(entry.scope);
        if (secretScope) {
          errors.push(label + ': scope must not name a secret ' +
            'or private path (.env, credentials/secrets, key ' +
            'files, gh/hosts.yaml, docker/config.json); a ' +
            'private file is not an inspectable surface and ' +
            'its path must not ride into exports');
        }
      }
      // A not_inspected reason is evidence text like any
      // other: a placeholder ("awaiting review", "review
      // pending", "tbd") explains nothing about why the
      // surface was not inspected.
      if (isPlaceholderField(entry.reason)) {
        errors.push(label + ': reason is a placeholder ' +
          '(value redacted); a not_inspected ' +
          'entry needs a real reason a reviewer can check');
      }
      // A credential assignment or secret-shaped value in
      // the scope, reason, or id publishes exactly like
      // one in a surface/method: invalid, value redacted.
      for (const field of ['scope', 'reason', 'id']) {
        if (secretShapedText(entry[field])) {
          errors.push(label + ': ' + field +
            ' carries a secret-shaped value (value ' +
            'redacted); a not_inspected entry names a ' +
            'surface and a reason, never a credential');
        }
      }
      if (entry.id !== undefined) checkString(errors, entry.id, label + ': id', 200);
    });
  }
  if (!Array.isArray(units) || units.length > MAX_UNITS) {
    errors.push('coverage.units must be an array of at most ' + MAX_UNITS + ' entries');
  } else {
    const seenIds = new Set();
    const seenTriples = new Set();
    units.forEach((unit, index) => {
      errors.push(...validateUnit(unit, index));
      if (!isPlainObject(unit)) return;
      if (typeof unit.id === 'string') {
        if (seenIds.has(unit.id)) {
          // Never echo the raw id: it may itself be
          // secret-shaped. Position only.
          errors.push('coverage.units[' + index +
            ']: duplicate unit id (id redacted)');
        }
        seenIds.add(unit.id);
      }
      // Case/whitespace variants of the same triple are the same
      // unit ("GET /x " vs "get  /x"): normalize before deduping,
      // or a ledger can double-count one unit as two.
      const norm = (value) => String(value || '').trim()
        .replace(/\s+/g, ' ').toLowerCase();
      // JSON tuple, not a delimiter join: a surface containing
      // "|" must not collide with a different triple.
      const triple = JSON.stringify([norm(unit.surface),
        norm(unit.trust_boundary), norm(unit.attack_class)]);
      if (seenTriples.has(triple)) {
        errors.push('coverage.units[' + index + ']: duplicate unit (same surface, ' +
          'trust_boundary, and attack_class as an earlier unit)');
      }
      seenTriples.add(triple);
    });
  }
  if (Array.isArray(notInspected) && Array.isArray(units) &&
      notInspected.length === 0 && units.length === 0) {
    errors.push('coverage records zero units and zero not_inspected entries: ' +
      'an empty ledger is not coverage — record the units, or omit coverage');
  }
  return errors;
}

function coverageOf(doc) {
  return doc && isPlainObject(doc.coverage) ? doc.coverage : null;
}

function unitsOf(doc) {
  const coverage = coverageOf(doc);
  return coverage && Array.isArray(coverage.units) ? coverage.units : [];
}

function notInspectedOf(doc) {
  const coverage = coverageOf(doc);
  return coverage && Array.isArray(coverage.not_inspected)
    ? coverage.not_inspected : [];
}

// Why a run is partial, as short machine-readable reasons. Gaps (the
// older findings-vs-gaps list) count too: both mean coverage that did
// not happen. No ledger at all is its own reason only when the caller
// asks for ledger honesty (requireLedger) — older documents without a
// ledger stay valid findings documents, they just cannot claim coverage.
// Covered units are unverified until the caller proves their
// reviewed_paths exist under a real tree (options.pathsVerified,
// set only after reviewedPathProblems(doc, root) came back empty):
// fabricated reviewed_paths validated complete 100% on every
// sibling surface that never checked them (PR #19 r2), so the
// default is partial, never complete/clean/100%.
function partialReasons(doc, options = {}) {
  const reasons = [];
  if (doc && Array.isArray(doc.findings) &&
      doc.findings.some((finding) => finding &&
        finding.kind !== 'design' && finding.verdict === 'unclear')) {
    reasons.push('unclear_findings');
  }
  if (doc && Array.isArray(doc.gaps) && doc.gaps.length) reasons.push('gaps');
  if (notInspectedOf(doc).length) reasons.push('not_inspected');
  const statuses = new Set(unitsOf(doc).map((unit) => unit && unit.status));
  for (const status of INCOMPLETE_STATUSES) {
    if (statuses.has(status)) reasons.push(status);
  }
  if (options.requireLedger && !coverageOf(doc)) reasons.push('no_coverage_ledger');
  // Denominator sanity: a ledger where every unit was decided away
  // (all out_of_scope/not_applicable) or nothing was actually covered
  // is not a complete audit, however tidy the decisions look. The
  // explicit --allow-no-covered flag is the recorded exception.
  const units = unitsOf(doc);
  if (!options.allowNoCovered && units.length > 0 &&
      !units.some((unit) => unit && unit.status === 'covered')) {
    reasons.push('no_covered_units');
  }
  // A check that raised a finding in a document with no security
  // findings is a contradiction (the validator rejects it; the
  // summary must at least never call it complete).
  if (units.some((unit) => unit && Array.isArray(unit.checks) &&
        unit.checks.some((check) => check &&
          check.result === 'finding_raised')) &&
      !(doc && Array.isArray(doc.findings) && doc.findings.some(
        (finding) => finding && finding.kind !== 'design' &&
          finding.verdict !== 'refuted'))) {
    reasons.push('finding_raised_without_findings');
  }
  // Placeholder evidence/decisions are incomplete even when a
  // caller skipped validation: a TODO invariant/method or a
  // "tbd" decided-away reason never reads as complete.
  if (units.some((unit) => unit && Array.isArray(unit.checks) &&
      unit.checks.some((check) => check &&
        (isPlaceholderCheck(check.invariant,
           { statusNoun: true }) ||
         isPlaceholderCheck(check.method))))) {
    reasons.push('placeholder_coverage_check');
  }
  if (units.some((unit) => unit &&
      ['not_applicable', 'out_of_scope', 'blocked', 'deferred']
        .includes(unit.status) &&
      isPlaceholderField(unit.reason, { terseReason: true }))) {
    reasons.push('placeholder_decided_away_reason');
  }
  // Mirror validation: an empty or otherwise invalid ledger is
  // partial/invalid, never complete — summarizeCoverage must
  // not call complete what validateCoverage rejects.
  if (doc && doc.coverage !== undefined &&
      validateCoverage(doc.coverage).length) {
    reasons.push('invalid_coverage_ledger');
  }
  // Denominator honesty: a ledger that decided most units away
  // (not_applicable/out_of_scope) and covered a sliver is not
  // "100% complete" — the applicable denominator is tiny and
  // the decisions themselves are the uninspected surface. It
  // stays partial until the decided-away majority is justified
  // by covering more, not by shrinking the denominator.
  const decidedAway = units.filter((unit) => unit &&
    ['not_applicable', 'out_of_scope'].includes(unit.status)).length;
  const covered = units.filter((unit) => unit &&
    unit.status === 'covered').length;
  if (covered > 0 && options.pathsVerified !== true) {
    reasons.push('unverified_reviewed_paths');
  }
  if (!options.allowNoCovered && units.length > 0 &&
      decidedAway > units.length / 2 && decidedAway > covered) {
    reasons.push('mostly_decided_away');
  }
  return reasons;
}

function isPartial(doc, options) {
  return partialReasons(doc, options).length > 0;
}

// Summary for reports. coveragePercent is meaningless alone (a run can
// be 100% of a trivial ledger), so it is always emitted in the same
// object as the deferred/blocked/not-inspected lists, and the human
// header names partial state before any percentage.
function summarizeCoverage(doc, options = {}) {
  const units = unitsOf(doc);
  const counts = {};
  for (const status of COVERAGE_STATUSES) counts[status] = 0;
  for (const unit of units) {
    if (unit && Object.hasOwn(counts, unit.status)) counts[unit.status] += 1;
  }
  const idsWith = (status) => units
    .filter((unit) => unit && unit.status === status &&
      typeof unit.id === 'string').map((unit) => unit.id);
  const denominator = units.length - counts.not_applicable - counts.out_of_scope;
  const reasons = partialReasons(doc, {
    requireLedger: options.requireLedger !== false,
    allowNoCovered: options.allowNoCovered === true,
    pathsVerified: options.pathsVerified === true,
  });
  const partial = reasons.length > 0;
  // No percentage over unverified reviewed_paths: 100% of a
  // fabricated ledger is the claim being refused.
  const unverified = reasons.includes('unverified_reviewed_paths');
  return {
    partial,
    header: partial
      ? 'partial — coverage incomplete (' + reasons.join(', ') + '); ' +
        'do not report as "no issues found"'
      : 'complete — every ledger unit is covered or decided not applicable/out of scope',
    reasons,
    units: units.length,
    counts,
    coveragePercent: !unverified && denominator > 0
      ? Math.round((counts.covered / denominator) * 1000) / 10 : null,
    // The honest denominator, always next to the percent: how
    // many units were applicable, how many were decided away,
    // and coverage of the whole ledger (not just the sliver
    // that survived the decisions).
    denominator,
    applicableUnits: denominator,
    decidedAway: counts.not_applicable + counts.out_of_scope,
    coveredOfTotalPercent: !unverified && units.length > 0
      ? Math.round((counts.covered / units.length) * 1000) / 10 : null,
    deferred: idsWith('deferred'),
    blocked: idsWith('blocked'),
    notInspected: notInspectedOf(doc)
      .map((entry) => (entry && typeof entry.scope === 'string'
        ? entry.scope : '[invalid scope]')),
    gaps: doc && Array.isArray(doc.gaps) ? doc.gaps.length : 0,
  };
}

// Stable unit id derivation: slug of surface + boundary + class, so the
// same unit keeps its id across runs without a registry.
function unitId(surface, trustBoundary, attackClass) {
  const slug = (value) => {
    const text = String(value || '');
    const ascii = text.toLowerCase()
      .replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    // Unicode letters (CJK surfaces/boundaries) slug away to
    // nothing and distinct units would collide: keep the id
    // slug-shaped with a stable hash suffix for the lost text.
    if (/[^\x00-\x7f]/.test(text) && /\p{L}|\p{N}/u.test(text)) {
      const hash = crypto.createHash('sha256').update(text)
        .digest('hex').slice(0, 8);
      return ascii ? ascii + '-' + hash : 'u-' + hash;
    }
    return ascii;
  };
  return [slug(surface), slug(trustBoundary), slug(attackClass)]
    .filter(Boolean).join('/');
}


// Existence check for covered units' reviewed_paths against a
// real tree (coverage.js --root): a covered claim over paths
// that do not exist is fabricated coverage, however tidy the
// ledger looks. Symlinked parents/files do not count — the
// reviewed file must be a regular file in the tree.
function reviewedPathProblems(doc, root) {
  const problems = [];
  for (const unit of unitsOf(doc)) {
    if (!unit || unit.status !== 'covered' ||
        !Array.isArray(unit.reviewed_paths)) continue;
    for (const file of unit.reviewed_paths) {
      let ok = false;
      try {
        let current = path.resolve(root);
        for (const part of String(file).split('/').slice(0, -1)) {
          current = path.join(current, part);
          if (fs.lstatSync(current).isSymbolicLink()) throw new Error('symlink');
        }
        ok = fs.lstatSync(path.join(root, file)).isFile();
      } catch (_) { ok = false; }
      if (!ok) {
        problems.push('coverage unit ' + (unit.id || '(no id)') +
          ': reviewed_path ' + file + ' does not exist as a ' +
          'regular file under --root; covered over a nonexistent ' +
          'path is not coverage');
      }
    }
  }
  return problems;
}

// Library only: running it directly is invalid usage (64),
// never a silent exit 0 that reads as a clean check.
if (require.main === module) {
  const usage = 'usage: coverage-ledger.js is a library ' +
    '(coverage ledger validation); run scripts/coverage.js ' +
    'instead';
  const gated = cliGate(process.argv.slice(2), {}, usage);
  process.exitCode = gated.exitCode !== undefined
    ? gated.exitCode : 64;
  if (gated.exitCode === undefined) console.error(usage);
}

module.exports = {
  validateCoverage,
  reviewedPathProblems,
  unitsOf,
  coverageOf,
  isPartial,
  partialReasons,
  summarizeCoverage,
  unitId,
  isPlaceholderText,
};
