'use strict';

// Shared leaf module: constants and small helpers every checker agrees
// on, so copies cannot drift (one SECRET_NAME, one CONTROL_OR_BIDI,
// one CLI convention, one guarded writer). Imports nothing from the
// other checkers; the only dependency is atomic-file.js (also a leaf).

const fs = require('node:fs');
const path = require('node:path');
const { writeFileAtomic } = require('./atomic-file');

// Strongest secret-file name pattern (formerly boundaries.js): skips
// credentials(.json), secrets(.json), service-account* as well as the
// classic .env/key material names. Compound names match with or
// without a separator, so camelCase spellings (secretKey.json,
// serviceAccountKey.json, mysecret, authToken.json) are secret-named
// while source files that merely discuss secrets (secretary.js,
// token.py, monkey.js, auth-token.js, credential-store.js) stay
// inspected via the source-extension guard. Bare key/seed/bearer/
// cookie/session/shadow names (key.json, gcp-key.json, ssh_key,
// seed.txt, session.txt, shadow) match at a separator or the start,
// never as a substring of a longer word (monkey.json is not a key).
// Camel-suffix value/hash/data/id/cookie forms (tokenValue,
// passwordHash, accessKeyId, sessionCookie, privateKeyData)
// and credential stores (prod.tfstate, pgpass, _netrc,
// .my.cnf, .curlrc/.wgetrc/.s3cfg, admin.kubeconfig,
// .auth.json, gshadow, .pg_service.conf, wg0/wireguard.conf,
// .terraformrc) are secret-named too; leading/trailing space
// and a Windows ADS suffix (.env:stream) do not launder the
// name. Secret-named files are never read for content.
const SECRET_NAME = /^\s*(\.env([._-].*)?|.*\.env([._-].*)?|\.envrc.*|\.npmrc.*|[._]?netrc.*|\.git-credentials.*|\.pypirc.*|(.*[._-])?auth\.json.*|id_(rsa|ed25519|ecdsa|dsa)([._-].*)?|.*(credentials?|secrets?|tokens?|passwords?|passwd|htpasswd|top[_-]?secrets?|client[_-]?secrets?|service[_-]?accounts?|private[_-]?keys?|api[_-]?keys?|apikeys?|signing[_-]?keys?|access[_-]?keys?|encryption[_-]?keys?|secret[_-]?keys?|service[_-]?account[_-]?keys?|auth[_-]?keys?|master[_-]?keys?|session[_-]?keys?|jwt[_-]?keys?|wallet|mnemonic|seed[_-]?phrase|recovery[_-]?phrase|passphrase|ssh[_-]?key|deploy[_-]?key|key[_-]?pair|session[_-]?id|cookie[_-]?jar)(?:[_-]?(?:value|hash|data|id|cookie|jar|token|key|secret|phrase|code|material))*\d*(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)$)([._-].*)?|(.*[._-])?(keys?|seed|bearer|cookies?|sessions?|shadow|gshadow)(?:[_-]?(?:value|hash|data|id|cookie|jar|token|key|secret|phrase|code|material))*\d*(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)$)([._-].*)?|(.*[._-])?kubeconfig.*|\.vault-token.*|firebase-adminsdk.*|.*\.tfstate([._-].*)?|(.*[._-])?keytab([._-].*)?|\.htpasswd.*|\.dockercfg.*|service-account.*|.*\.(pem|p12|pfx|keystore|jks|kdbx|ppk|tfvars)([._-].*)?|(.*[._-])?pgpass([._-].*)?|(.*[._-])?authinfo([._-].*)?|.*\.ovpn([._-].*)?|.*(recovery|backup)[_-]?codes?(?:[_-]?(?:value|hash|data|id|material))*\d*(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)$)([._-].*)?|.*\.keyring([._-].*)?|(.*[._-])?keystore\d*(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)$)([._-].*)?|logins\.json.*|(.*[._-])?my\.cnf.*|[._](curlrc|wgetrc|s3cfg|terraformrc).*|(.*[._-])?pg_service\.conf.*|(wg\d+|wireguard)\.conf.*|wg\d+(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)$)([._-].*)?|.*\.key($|\.(?!js$|ts$|tsx$|jsx$|mjs$|cjs$).*))\s*(?::.*)?$/i;

// Control, bidi-override, zero-width and Unicode tag characters
// (U+E0000-E007F): invisible text that can hide instructions or
// spoof identifiers. One set for every checker.
const CONTROL_OR_BIDI = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;


// --- Shared negation/qualifier vocabulary ---------------------------
// ONE token set for every "is this really covered/confirmed/
// decided" judgement: baseline scopeCovers, security-model
// exclusionScope + isConfirmedText, and disposition suppression
// (via scopeCovers + the placeholder-reason check below) all
// consume QUALIFIER_NEGATIONS, so the vocabularies cannot drift
// apart again (round 24 root cause: "revoked/lapsed/proposed"
// negated a scope but not a confirmation, and vice versa).
// Tokens are apostrophe-free spellings (doesnt, isnt): consumers
// strip apostrophes before lookup. The full set is listed in
// docs/security-model.md; r5/r6 doc-token tests pin the sync.
// Err wide by design: a qualifier token near the claim voids it,
// so write plain "Status: confirmed" / "src/a.js covered".
const QUALIFIER_NEGATIONS = new Set([
  'absent', 'afaik', 'after', 'ain', 'allegedly', 'almost',
  'ambiguous', 'anticipated', 'apart', 'apparently', 'appears',
  'annulled', 'approval', 'aside', 'assumed', 'assuming', 'await',
  'awaited', 'awaits',
  'awaiting', 'backlog', 'barely', 'barred', 'barring',
  'basically', 'being', 'believed', 'beyond', 'blocked', 'but',
  'bypass', 'bypassed', 'cancel', 'cancels', 'canceled',
  'cancelled', 'cannot', 'cant', 'carved', 'caveats',
  'challenge', 'challenged', 'challenges', 'coming',
  'conditional', 'conditionally', 'contested', 'contesting',
  'contingent', 'could', 'couldn', 'declined', 'deferred', 'delayed',
  'delete', 'deleted', 'depending', 'denied', 'denies', 'deny',
  'disallowed', 'dispute', 'disputed', 'disputes', 'disregard',
  'disregarded', 'doesnt', 'don', 'dont', 'doubt', 'doubtful',
  'doubts', 'draft', 'drop', 'dropped', 'dropping', 'drops',
  'due', 'effectively', 'ended', 'eventually', 'except',
  'excepted', 'excepting', 'exception', 'exceptions', 'exclude',
  'excluded', 'excludes', 'excluding', 'exclusion', 'exempt',
  'exempted', 'exempting', 'exemption', 'exemptions', 'expected',
  'expire', 'expired', 'expires', 'expiring', 'fall', 'falls',
  'false', 'falsely', 'follow', 'following', 'forbidden',
  'former', 'formerly', 'forthcoming', 'future', 'gap', 'gone',
  'hadnt', 'half', 'hardly', 'hasn', 'hasnt', 'haven', 'havent',
  'historical', 'historically', 'hold', 'hopefully', 'however',
  'hypothetically', 'if', 'ignore', 'ignored', 'ignores',
  'ignoring', 'incomplete', 'inconclusive', 'ineligible', 'intend', 'intends',
  'interim', 'intermittently', 'invalid', 'invalidated', 'ish',
  'isn', 'isnt', 'kept', 'kind', 'lacking', 'lapse', 'lapsed',
  'lapsing', 'largely', 'later', 'left', 'likely', 'looks',
  'mainly', 'may', 'maybe', 'might', 'minus', 'missing',
  'mistakenly', 'moment', 'mostly', 'must', 'nearly', 'need',
  'needed', 'needs', 'neither', 'never', 'next', 'no', 'nobody',
  'nominally', 'non', 'none', 'nor', 'not', 'occasionally',
  'off', 'omit', 'omits', 'omitted', 'omitting', 'once', 'open',
  'ostensibly', 'other', 'out', 'outside', 'outstanding',
  'overdue', 'overturned', 'paper', 'partial', 'partially', 'partly',
  'past', 'pause', 'paused', 'pauses', 'pending', 'perhaps',
  'pipeline', 'placeholder', 'planned', 'possibly', 'postponed',
  'pre', 'preliminary', 'presumably', 'presumptively',
  'previous', 'previously', 'principle', 'probably', 'progress',
  'promised', 'propose', 'proposed', 'proposes', 'provided',
  'provisional', 'provisionally', 'purportedly', 'question',
  'questioned', 'questions', 'rejected', 'reject', 'rejects',
  'removal', 'remove', 'removed', 'removes', 'removing',
  'refused', 'reportedly', 'reputedly', 'required', 'requires',
  'rescinded', 'retract',
  'retracted', 'retracts', 'review', 'revocable', 'revoke',
  'revoked', 'revokes', 'revoking', 'roadmap', 'ruled',
  'scheduled', 'seemingly', 'seems', 'semi', 'shall', 'shortly',
  'should', 'shouldn', 'skip', 'skipped', 'skipping', 'skips',
  'someday', 'sometimes', 'soon', 'sorta', 'subject',
  'supersede', 'superseded', 'supersedes', 'supposedly',
  'suspend', 'suspended', 'suspends', 'taken', 'tba', 'tbc',
  'tbd', 'technically', 'temp', 'terminated', 'temporarily', 'temporary',
  'tentative', 'tentatively', 'theoretically', 'theory', 'todo',
  'tomorrow', 'un', 'unaudited', 'uncertain', 'uncertainty', 'undecided',
  'undetermined',
  'unchecked', 'unclear', 'unconfirmed', 'uncovered', 'underway',
  'unexamined', 'uninspected', 'unless', 'unresolved',
  'unreviewed', 'unstarted', 'untested', 'until', 'untracked',
  'unverified', 'upcoming', 'upon', 'void', 'voided', 'waiting',
  'waive', 'waived', 'waiver', 'waives', 'waiving', 'wanted',
  'was', 'wasn', 'wasnt', 'weren', 'werent', 'when', 'will',
  'vetoed', 'wip', 'withdrawn', 'withdrawing', 'without', 'won', 'would',
  'wouldn', 'yet', 'zero',
  // Revocation morphology (round 26): noun, adjective, and
  // third-person verb forms revoke like the past participles
  // above ("revocation", "veto", "rescinds", "obsolete").
  'revocation', 'cancellation', 'veto', 'rescinding',
  'declining', 'refusing', 'annulling', 'overturning',
  'terminating', 'expiry', 'expiration', 'suspension',
  'deferral', 'postponement', 'rejection', 'denial',
  'refusal', 'withdrawal', 'retraction', 'invalidation',
  'obsolete', 'deprecated', 'stale', 'outdated', 'archived',
  'repealed', 'abrogated', 'nullified', 'negated',
  'disavowed', 'repudiated', 'renounced', 'recalled',
  'quashed', 'overruled', 'abandoned', 'rescinds',
  'declines', 'refuses', 'vetoes', 'annuls', 'overturns',
  'terminates', 'invalidates', 'withdraws', 'defers',
  'postpones', 'lapses', 'voids',
]);
// Strong revocation subset of the shared set: a claim followed
// (even in the next sentence, or after "covered") by one of
// these is revoked, not merely qualified ("covered, excluded",
// "confirmed. disputed"). Every entry is in QUALIFIER_NEGATIONS.
const REVOKED_QUALIFIERS = new Set([
  'excluded', 'uncovered', 'omitted', 'waived', 'exempt',
  'exempted', 'disputed', 'expired', 'retracted', 'invalid',
  'revoked', 'void', 'withdrawn', 'contested', 'uncertain',
  'unclear', 'ambiguous', 'questioned', 'challenged', 'doubtful',
  'cancelled', 'canceled', 'superseded', 'lapsed', 'suspended',
  'denied', 'rejected', 'paused', 'proposed', 'formerly',
  'previously', 'was', 'sometimes', 'however', 'unless', 'until',
  'ended', 'rescinded', 'declined', 'refused', 'vetoed',
  'annulled', 'overturned', 'terminated', 'undecided',
  'undetermined', 'inconclusive', 'invalidated', 'forbidden',
  'removed', 'deferred', 'barred', 'disallowed', 'deleted',
  'dropped', 'ignored', 'bypassed', 'blocked', 'postponed',
  'incomplete',
  'revocation', 'cancellation', 'veto', 'rescinding',
  'declining', 'refusing', 'annulling', 'overturning',
  'terminating', 'expiry', 'expiration', 'suspension',
  'deferral', 'postponement', 'rejection', 'denial',
  'refusal', 'withdrawal', 'retraction', 'invalidation',
  'obsolete', 'deprecated', 'stale', 'outdated', 'archived',
  'repealed', 'abrogated', 'nullified', 'negated',
  'disavowed', 'repudiated', 'renounced', 'recalled',
  'quashed', 'overruled', 'abandoned', 'rescinds',
  'declines', 'refuses', 'vetoes', 'annuls', 'overturns',
  'terminates', 'invalidates', 'withdraws', 'defers',
  'postpones', 'lapses', 'voids',
]);
// Qualifier phrases (token sequences) shared the same way.
const QUALIFIER_PHRASES = [
  ['in', 'progress'], ['under', 'review'], ['to', 'follow'],
  ['subject', 'to'], ['in', 'principle'], ['except', 'for'],
  ['for', 'now'], ['in', 'part'], ['with', 'exceptions'],
  ['in', 'due', 'course'], ['at', 'some', 'point'],
  ['to', 'come'], ['post', 'release'], ['kind', 'of'],
  ['to', 'be', 'reviewed'], ['once', 'reviewed'],
  ['in', 'name', 'only'], ['one', 'day'],
  ['down', 'the', 'line'], ['in', 'the', 'pipeline'],
  ['sort', 'of'], ['as', 'far', 'as'],
  ['on', 'the', 'roadmap'],
  ['with', 'caveats'], ['provided', 'that'],
  ['review', 'needed'], ['review', 'required'],
  ['signoff', 'awaited'], ['sign', 'off', 'awaited'],
  ['awaiting', 'signoff'], ['awaiting', 'review'],
  ['for', 'the', 'time', 'being'], ['in', 'name'],
  ['until', 'revoked'], ['time', 'being'],
  ['in', 'error'], ['in', 'dispute'], ['under', 'dispute'],
  ['for', 'the', 'moment'],
  ['is', 'it', 'confirmed'], ['is', 'this', 'confirmed'],
  ['was', 'it', 'confirmed'],
  ['no', 'longer'], ['in', 'a', 'week'], ['in', 'a', 'month'],
  ['in', 'a', 'day'], ['by', 'tomorrow'],
];

// Forward-binding negations, ONE set for baseline scopeCovers
// and security-model exclusionScope: a trailing one of these
// governs the NEXT path mention ("src/b.js only, explicitly
// not src/a.js", "`src/b.js` only, outside `src/a.js`",
// "src/b.js but src/a.js excluded"), not the mention before
// it. Both consumers import this set so "but"/"outside"
// cannot drift between them again.
const FORWARD_NEGATIONS = new Set([
  'except', 'excluding', 'excepting', 'without', 'not', 'no',
  'never', 'minus', 'omitting', 'skipping', 'ignoring',
  'waiving', 'dropping', 'removing', 'exempting', 'apart',
  'other', 'outside', 'beyond', 'non', 'but',
]);

// Unicode confusable folding for the confirmation / scope /
// owner / placeholder tokenizers: NFKC (fullwidth, ligatures,
// mathematical letters), accent stripping (pend\u00edng ->
// pending), and Cyrillic/Greek lookalikes mapped to the Latin
// letter they imitate (Cyrillic \u0435 in "p\u0435nding",
// \u043e in "c\u043enfirmed", Greek \u03bf, ...). Without
// this, a qualifier spelled with a lookalike tokenizes as an
// unknown word and the negation silently evaporates while the
// text still reads as negated to a human reviewer. Folding is
// for judgement only; stored text is never rewritten. A real
// Unicode name still folds to a name (Jose Garcia, CJK names
// pass through untouched), so validOwner keeps accepting them.
const CONFUSABLES = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
  '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
  '\u0458': 'j', '\u0455': 's', '\u04bb': 'h', '\u043a': 'k',
  '\u043c': 'm', '\u0442': 't', '\u0432': 'b', '\u043d': 'h',
  '\u0454': 'e', '\u0451': 'e',
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K',
  '\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P',
  '\u0421': 'C', '\u0422': 'T', '\u0425': 'X', '\u0406': 'I',
  '\u0408': 'J', '\u0405': 'S',
  '\u03b1': 'a', '\u03b2': 'b', '\u03b5': 'e', '\u03b7': 'n',
  '\u03b9': 'i', '\u03ba': 'k', '\u03bc': 'u', '\u03bd': 'v',
  '\u03bf': 'o', '\u03c1': 'p', '\u03c4': 't', '\u03c5': 'u',
  '\u03c7': 'x', '\u03c9': 'w', '\u03b6': 'z',
  '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H',
  '\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N',
  '\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T', '\u03a7': 'X',
  '\u0396': 'Z',
  // IPA / phonetic lookalikes: epsilon, dotless i, script g.
  '\u025b': 'e', '\u0190': 'E', '\u0131': 'i',
  '\u0261': 'g', '\u0262': 'g',
  // Small caps (ᴘᴇɴᴅɪɴɢ, ᴛʙᴅ) fold to the letter they print as.
  '\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c',
  '\u1d05': 'd', '\u1d07': 'e', '\ua730': 'f',
  '\u029c': 'h', '\u026a': 'i', '\u1d0a': 'j',
  '\u1d0b': 'k', '\u029f': 'l', '\u1d0d': 'm',
  '\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p',
  '\u01eb': 'q', '\u0280': 'r', '\ua731': 's',
  '\u1d1b': 't', '\u1d1c': 'u', '\u1d20': 'v',
  '\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z',
  // Komi de (ԁ) prints as d.
  '\u0501': 'd', '\u0500': 'D',
  // Cherokee syllabary lookalikes (ᏢᎬnding, ᎢᏴᎠ = TBD):
  // the glyphs that imitate Latin capitals.
  '\u13aa': 'A', '\u13f4': 'B', '\u13df': 'C',
  '\u13a0': 'D', '\u13ac': 'E', '\u13bb': 'H',
  '\u13a5': 'i', '\u13de': 'L', '\u13b7': 'M',
  '\u13be': 'O', '\u13e2': 'P', '\u13c6': 'Q',
  '\u13d2': 'R', '\u13da': 'S', '\u13cd': 'S',
  '\u13a2': 'T', '\u13d9': 'V', '\u13d4': 'W',
  '\u13ed': 'X', '\u13ef': 'Y', '\u13c3': 'Z',
  '\u13c0': 'G', '\u13c1': 'N',
};
const CONFUSABLE_RE = new RegExp(
  '[\\u0430-\\u044f\\u0451\\u0454-\\u0458\\u04bb' +
  '\\u0410-\\u042f\\u0401\\u0404-\\u0408' +
  '\\u03b1-\\u03c9\\u0391-\\u03a9\\u025b\\u0190\\u0131' +
  '\\u0261\\u0262\\u1d00-\\u1d22\\u0299\\u029c\\u029f' +
  '\\u0274\\u0280\\u028f\\u026a\\ua730\\ua731\\u01eb' +
  '\\u0500\\u0501\\u13a0-\\u13f5]', 'g');
function foldConfusables(value) {
  // Map before NFKC too: NFKC decomposes some lookalikes
  // (ǫ -> o + ogonek) before the map could claim them.
  const map = (text) => text.replace(CONFUSABLE_RE,
    (char) => CONFUSABLES[char] || char);
  return map(map(String(value)).normalize('NFKC'))
    .normalize('NFD').replace(/\p{M}/gu, '')
    .normalize('NFC');
}

// Placeholder evidence/reason text, one definition for coverage
// checks, decided-away reasons, disposition reasons
// (outcomeReason/verdictReason), trace fields, pocWaiver
// reasons, conditions, and CVSS justifications: "TODO"/"tbd"/
// "wip" anywhere (numeric-suffixed stems too: tbd123), an
// undecided marker alone ("unknown", "none", "xxx", "wip",
// "later", "unreviewed", "n/a" as check evidence), a leading
// deferral ("unknown - check", "wip - later", "later"), or a
// not-yet-checked / pending-decision phrase ("pending review",
// "not checked", "will check/decide", "no check", "not yet",
// "under review", "awaiting review/signoff") is not evidence
// and not a decision. Terse real reasons stay valid only where
// documented: "n/a" and "later" as a decided-away reason
// (options.terseReason), never as check evidence or a
// disposition reason (an accepted-risk reason of "later" or
// "awaiting review" suppresses nothing).
const PLACEHOLDER_ANYWHERE = new Set(
  ['todo', 'tbd', 'tba', 'tbc', 'xxx', 'xxxx', 'wip']);
// Placeholder stems that also reject with a numeric suffix
// (tbd123, pending2, wip3): the owner rule already knew these;
// evidence/reason text now shares the shape.
const PLACEHOLDER_NUMERIC = /^(?:tbd|tba|tbc|todo|pending|placeholder|unknown|wip|xxx+)\d+$/;
const PLACEHOLDER_EXACT = new Set([
  'todo', 'tbd', 'tba', 'tbc', 'pending', 'placeholder', 'example',
  'dummy', 'undecided', 'unknown', 'none', 'xxx', 'wip',
  'unreviewed', 'unchecked', 'skipped', 'skip', 'deferred',
  'assumed', 'na', 'later', 'awaiting', 'unverified',
  'unconfirmed', 'postponed', 'xxxx',
]);
const PLACEHOLDER_LEADING = new Set([
  'todo', 'tbd', 'tba', 'tbc', 'placeholder', 'undecided',
  'skip', 'skipped', 'deferred', 'unreviewed', 'unchecked',
  'unknown', 'wip', 'later', 'pending', 'awaiting',
  'unverified', 'unconfirmed', 'postponed',
]);
// Placeholder phrases DERIVE from the shared qualifier phrases
// (QUALIFIER_PHRASES above): the pending-decision subset —
// under review, awaiting review/signoff, signoff awaited,
// review needed/required, to be reviewed, once reviewed, in
// progress, to follow/come, in due course, at some point, down
// the line, in the pipeline, on the roadmap, one day, post
// release, in a week/month/day, by tomorrow — is placeholder
// evidence/reason text by the same definition that voids a
// confirmation, so the two vocabularies cannot drift (round
// 25: "awaiting review" voided a confirmation but passed as
// coverage evidence and as an accepted-risk reason). The
// explicit not-yet-checked phrases stay alongside.
const PLACEHOLDER_QUALIFIER_PHRASES = new Set([
  'under review', 'awaiting review', 'awaiting signoff',
  'signoff awaited', 'sign off awaited', 'review needed',
  'review required', 'to be reviewed', 'once reviewed',
  'in progress', 'to follow', 'to come', 'in due course',
  'at some point', 'down the line', 'in the pipeline',
  'on the roadmap', 'one day', 'post release', 'in a week',
  'in a month', 'in a day', 'by tomorrow', 'for now',
]);
const PLACEHOLDER_PHRASES = [
  ['pending', 'review'], ['not', 'checked'], ['not', 'reviewed'],
  ['will', 'check'], ['will', 'decide'], ['no', 'check'],
  ['not', 'yet'], ['to', 'be', 'determined'], ['to', 'be', 'decided'],
  ['to', 'be', 'confirmed'], ['to', 'be', 'checked'],
  ['check', 'later'], ['review', 'later'], ['decide', 'later'],
  ['verify', 'later'], ['evidence', 'later'],
  // Trailing / short deferral forms (round 26): "review
  // pending", "still undecided", "not verified", "needs
  // review", "waiting for review", "await review", "in
  // review", "being reviewed", "on hold", "no evidence",
  // "example text" name no evidence and no decision.
  ['review', 'pending'], ['approval', 'pending'],
  ['evidence', 'pending'], ['decision', 'pending'],
  ['status', 'pending'], ['signoff', 'pending'],
  ['sign', 'off', 'pending'], ['still', 'pending'],
  ['still', 'undecided'], ['still', 'unknown'],
  ['not', 'verified'], ['not', 'confirmed'],
  ['not', 'decided'], ['needs', 'review'],
  ['waiting', 'for', 'review'], ['await', 'review'],
  ['in', 'review'], ['being', 'reviewed'],
  ['on', 'hold'], ['no', 'evidence'],
  ['example', 'text'],
  ...QUALIFIER_PHRASES.filter((phrase) =>
    PLACEHOLDER_QUALIFIER_PHRASES.has(phrase.join(' '))),
];
function isPlaceholderText(value, options = {}) {
  if (typeof value !== 'string') return false;
  const tokens = foldConfusables(value).toLowerCase()
    .split(/[^a-z0-9]+/).filter(Boolean);
  if (!tokens.length) return true;
  const compact = tokens.join('');
  if (options.terseReason &&
      (compact === 'na' || compact === 'notapplicable' ||
       (tokens.length === 1 && tokens[0] === 'later'))) {
    return false;
  }
  if (['tbd', 'todo', 'tobedetermined', 'tobedecided', 'na',
      'notapplicable'].includes(compact)) {
    return true;
  }
  if (tokens.some((token) => PLACEHOLDER_ANYWHERE.has(token) ||
      PLACEHOLDER_NUMERIC.test(token))) return true;
  if (tokens.length === 1) return PLACEHOLDER_EXACT.has(tokens[0]);
  if (PLACEHOLDER_LEADING.has(tokens[0])) return true;
  // Short deferrals are placeholders wherever the deferral sits
  // ("evidence later", "check unknown", "wip - later" via wip
  // above, "unknown - check" via the leading rule): a handful
  // of tokens naming no evidence, only a future check. Longer
  // text mentioning "later" in passing stays a real reason.
  if (tokens.length <= 4 &&
      tokens.some((token) => ['later', 'unknown', 'pending',
        'undecided', 'unverified', 'unconfirmed',
        'postponed'].includes(token))) {
    return true;
  }
  if (options.terseReason &&
      ['unknown', 'none', 'xxx'].includes(tokens[0])) return true;
  // Leading phrase always; a pending-decision phrase inside a
  // short text ("evidence awaiting review", "status: under
  // review") is placeholder too. Long prose that merely
  // mentions a phrase ("input not checked before the query")
  // is a real reason and stays valid.
  return PLACEHOLDER_PHRASES.some((phrase) =>
    phrase.every((word, at) => tokens[at] === word) ||
    (tokens.length <= phrase.length + 2 &&
     tokens.some((token, at) =>
       phrase.every((word, offset) => tokens[at + offset] === word))));
}

// Secret/private citation paths: a poc artifact, control,
// regression test, scanner-evidence file, or reviewed path must
// never point at credential material (its path would ride into
// SARIF/baseline exports). One definition for every consumer:
// findings/coverage/SARIF citations, baseline hashTree (a
// citation-secret file hashes as secret:present, never content)
// and controlHash, and the security-model symbol corpus (never
// read). ANY path segment matching SECRET_NAME trips, not just
// the basename: config/.env/prod, a/id_rsa/b, and a/secret/b
// are secret paths however innocent the final component looks.
const SECRET_DIRS = new Set([
  '.aws', '.ssh', '.gnupg', '.kube', '.docker', '.azure',
  'secrets', 'credentials', '.password-store',
]);
const SOURCE_EXT = /\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)$/i;
function isSecretSegment(segment) {
  // Confusable / zero-width / fullwidth spellings judge as
  // the name they read as (Cyrillic credentials.json, .env
  // with a Cyrillic e, fullwidth, cred\u200bentials): strip
  // invisible characters (never space-break them), fold
  // lookalikes, and trim space / a Windows ADS suffix before
  // matching, so the citation, hash, and corpus definitions
  // cannot be laundered by spelling.
  segment = foldConfusables(String(segment)
    .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu, ''))
    .trim().replace(/\s+$/, '');
  const lower = segment.toLowerCase();
  if (SECRET_DIRS.has(lower)) return true;
  if (SECRET_NAME.test(segment) ||
      /access[-_]?tokens?/i.test(segment) ||
      /\.(pem|key|p12|pfx|keystore|jks|kdbx|ppk|tfvars|ovpn|keyring)$/i
        .test(segment)) {
    return true;
  }
  // Credential stores whose names SECRET_NAME does not carry:
  // truststore, keychain / login.keychain-db, recovery-phrase,
  // otp/totp/2fa and vault files, bare dockercfg, and the
  // Firebase google-services.json. Source files merely named
  // for the concept (otp.js, vault.ts) stay citable.
  if (/(^|[._-])google[-_]services\.json$/i.test(segment)) return true;
  if (SOURCE_EXT.test(segment)) return false;
  return /(^|[._-])(truststore|keychain|recovery[-_]?phrase|otp|totp|2fa|vault|dockercfg)([._-]|$)/i
    .test(segment);
}
function isSecretCitationPath(file) {
  if (typeof file !== 'string') return true;
  const segments = file.split(/[/\\]/);
  // The GitHub CLI credential store: .config/gh/hosts.yml (any
  // gh/hosts.yml tail is the same store).
  const lower = segments.map((segment) =>
    foldConfusables(segment).trim().toLowerCase());
  for (let at = 0; at + 1 < lower.length; at += 1) {
    if (lower[at] === 'gh' && lower[at + 1] === 'hosts.yml') {
      return true;
    }
  }
  return segments.some(isSecretSegment);
}

// A control citation names its control on a code line, not
// in a comment: "// sanitizeText runs per result" above an
// unrelated constant is a mention, not the definition the
// registry claims to cite. Comment-only lines (//, /*, *,
// #, <!--) and the comment tail of a code line do not count.
function controlNameOnCodeLine(lines, name) {
  let inBlock = false;
  return lines.some((line) => {
    let text = String(line);
    if (inBlock) {
      const end = text.indexOf('*/');
      if (end === -1) return false;
      inBlock = false;
      text = text.slice(end + 2);
    }
    const trimmed = text.trim();
    if (/^(\/\/|#|<!--)/.test(trimmed)) return false;
    if (trimmed.startsWith('/*')) {
      const end = trimmed.indexOf('*/', 2);
      if (end === -1) { inBlock = true; return false; }
      text = trimmed.slice(end + 2);
      if (!text.trim()) return false;
    }
    const code = text.split('//')[0];
    return code.includes(name);
  });
}

const SEVERITY_RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

// Base directory skip set; callers add their own extras explicitly
// (e.g. entry-points also skips test trees, corpus also skips out/).
const BASE_SKIP_DIRS = [
  '.git', 'node_modules', '.loupe', 'dist', 'build', '.next',
  'coverage', '.turbo',
];
function skipDirs(...extra) {
  return new Set([...BASE_SKIP_DIRS, ...extra]);
}
const SKIP_DIRS = skipDirs('vendor');

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function relPosix(root, absolute) {
  return path.relative(root, absolute).split(path.sep).join('/');
}

function inside(parent, child) {
  const relative = path.relative(parent, child);
  return relative === '' ||
    (!relative.startsWith('..' + path.sep) && relative !== '..' &&
     !path.isAbsolute(relative));
}

function validCalendarDate(ymd) {
  if (typeof ymd !== 'string') return false;
  const parts = ymd.split('-').map(Number);
  if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n))) {
    return false;
  }
  const [y, m, d] = parts;
  const date = new Date(Date.UTC(y, m - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === m - 1 &&
    date.getUTCDate() === d;
}

// Expiry horizon: an acceptance/rejection/exception may suppress for
// at most two years from the validation date. A 9999-12-31 expiry is
// forever wearing a date costume. `from` is a YYYY-MM-DD string (or
// Date); returns true when `ymd` is a valid date within the horizon
// (past dates are within it — they are expired, not invalid).
const MAX_EXPIRY_YEARS = 2;
function expiryWithinHorizon(ymd, from = new Date()) {
  if (!validCalendarDate(ymd)) return false;
  const fromDay = typeof from === 'string'
    ? from.slice(0, 10)
    : from.toISOString().slice(0, 10);
  if (!validCalendarDate(fromDay)) return false;
  const [y, m, d] = fromDay.split('-').map(Number);
  // Two calendar years later (Feb 29 clamps to Feb 28).
  const limit = new Date(Date.UTC(y + MAX_EXPIRY_YEARS, m - 1, d));
  if (limit.getUTCMonth() !== m - 1) limit.setUTCDate(0);
  return ymd <= limit.toISOString().slice(0, 10);
}

// Canonical repository-relative POSIX path only: no schemes, drive
// letters, dot segments, duplicate slashes, percent-encoding, or
// whitespace/invisible characters — one spelling per file.
function isRepoRelativePath(value) {
  if (typeof value !== 'string' || !value || value.length > 1024) return false;
  if (/[\0-\x20\x7f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}\\:%#?]/u.test(value)) return false;
  if (value.startsWith('/') || value.endsWith('/')) return false;
  return value.split('/').every((part) => part && part !== '.' && part !== '..');
}

function todayUtc(now = new Date()) {
  return now.toISOString().slice(0, 10);
}

// Reject unknown keys in a nested record: an unrecognized field is
// either a typo (silently dropping intent) or smuggled payload that
// an exporter would copy verbatim. Returns error strings.
function unknownKeyErrors(record, allowedInput, label) {
  if (!isPlainObject(record)) return [];
  const allowed = allowedInput instanceof Set
    ? allowedInput : new Set(allowedInput);
  return Object.keys(record)
    .filter((key) => !allowed.has(key))
    .map((key) => label + ': unknown field "' + key + '" (allowed: ' +
      [...allowed].join(', ') + ')');
}

// Pick only the named fields (when present) — exporters copy through
// this so unknown keys can never ride into SARIF/baseline output even
// if a validator missed them.
function pickFields(record, fields) {
  const out = {};
  if (!isPlainObject(record)) return out;
  for (const field of fields) {
    if (record[field] !== undefined) out[field] = record[field];
  }
  return out;
}

// --- Guarded writer -------------------------------------------------
// Every --out write goes through here: refuse a symlinked final file
// and any symlinked parent directory component (a committed symlink
// .loupe -> /elsewhere must not redirect the write), then write
// atomically. `force` keeps the caller's overwrite semantics: without
// it an existing regular file is refused; with it, replaced.
function assertNoSymlinkDirs(targetPath, boundPath) {
  const target = path.resolve(targetPath);
  // Only components at/below the bound (repo root, default cwd) are
  // checked: a committed symlink inside the repo is the attack; the
  // user's own home/tmp symlinks above the repo are their environment.
  const bound = boundPath ? path.resolve(boundPath) : process.cwd();
  // The bound root itself must not be a symlink when explicitly
  // named: root -> /elsewhere would redirect every guarded write
  // while each component below it looks clean.
  if (boundPath) {
    try {
      if (fs.lstatSync(bound).isSymbolicLink()) {
        throw new Error('refusing to write through symlinked root: ' +
          bound);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
  const base = inside(bound, target) ? bound : path.parse(target).root;
  const parts = path.relative(base, path.dirname(target))
    .split(path.sep).filter((part) => part && part !== '.');
  let current = base;
  for (const part of parts) {
    current = path.join(current, part);
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch (error) {
      if (error.code === 'ENOENT') return; // rest will be created fresh
      throw error;
    }
    if (stat.isSymbolicLink()) {
      throw new Error('refusing to write through symlinked directory: ' +
        current);
    }
    if (!stat.isDirectory()) {
      throw new Error('output parent is not a directory: ' + current);
    }
  }
}

function writeGuarded(targetPath, contents, options = {}) {
  const target = path.resolve(targetPath);
  assertNoSymlinkDirs(target, options.root);
  let existing = null;
  try {
    existing = fs.lstatSync(target);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (existing) {
    if (existing.isSymbolicLink()) {
      throw new Error('refusing to replace a symbolic-link file: ' + target);
    }
    if (!existing.isFile()) {
      throw new Error('output destination is not a regular file: ' + target);
    }
    if (!options.force) {
      throw new Error('output already exists (pass --force to replace): ' +
        target);
    }
  }
  // The parent chain was verified above; mkdir only creates the
  // missing tail, which cannot be a symlink yet.
  if (options.dirMode !== undefined) {
    fs.mkdirSync(path.dirname(target),
      { recursive: true, mode: options.dirMode });
  }
  writeFileAtomic(target, contents, options);
  return target;
}

// --- Shared CLI convention ------------------------------------------
// One parser shape for every checker:
//   --help / -h            -> help (exit 0), alone or with nothing else
//   --self-test            -> only alone; extra args are invalid (64)
//   --flag=value           -> accepted for value flags everywhere
//   duplicate flags        -> invalid (repeatable flags opt in)
//   value flag + --flag    -> invalid in space form (a flag is
//                             never a value); --flag=--value is the
//                             explicit = form and IS consumed
// normalizeCliArgs rewrites argv (the args after `node script.js`)
// into canonical `--flag value` form for each checker's own parser,
// or throws CliUsageError. Returns { help: true } for --help.
class CliUsageError extends Error {}

function normalizeCliArgs(argv, spec = {}) {
  const valueFlags = new Set(spec.valueFlags || []);
  const boolFlags = new Set(spec.boolFlags || []);
  const repeatable = new Set(spec.repeatable || []);
  // A lone --help/-h anywhere with no other args prints usage, exit 0.
  if (argv.length === 1 && (argv[0] === '--help' || argv[0] === '-h')) {
    return { help: true, args: [] };
  }
  if (argv.includes('--self-test')) {
    if (argv.length !== 1) {
      throw new CliUsageError('--self-test takes no other arguments');
    }
    return { help: false, args: argv.slice() };
  }
  const seen = new Set();
  const out = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      throw new CliUsageError('--help takes no other arguments');
    }
    if (!arg.startsWith('--')) {
      out.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    const name = eq === -1 ? arg : arg.slice(0, eq);
    const inlineValue = eq === -1 ? undefined : arg.slice(eq + 1);
    if (valueFlags.has(name)) {
      if (seen.has(name) && !repeatable.has(name)) {
        throw new CliUsageError('duplicate flag ' + name);
      }
      seen.add(name);
      if (inlineValue !== undefined) {
        if (inlineValue === '') {
          throw new CliUsageError(name + ' requires a non-empty value');
        }
        // --flag=--value splits like any = form: the = spelling is
        // the explicit "this is a value" signal, and every checker
        // parser consumes the token after a value flag as its
        // value (the space form above still rejects a following
        // flag, so a forgotten value cannot swallow the next flag).
        out.push(name, inlineValue);
      } else {
        const next = argv[i + 1];
        if (next === undefined || next.startsWith('--')) {
          throw new CliUsageError(name + ' requires a value (got ' +
            (next === undefined ? 'nothing' : next) + ')');
        }
        out.push(name, next);
        i++;
      }
    } else if (boolFlags.has(name)) {
      if (inlineValue !== undefined) {
        throw new CliUsageError(name + ' takes no value');
      }
      if (seen.has(name) && !repeatable.has(name)) {
        throw new CliUsageError('duplicate flag ' + name);
      }
      seen.add(name);
      out.push(name);
    } else {
      // Unknown flag: pass through untouched so the checker's own
      // parser rejects it with its usage message (still exit 64).
      // A duplicate unknown is still a duplicate.
      if (seen.has(name) && !repeatable.has(name)) {
        throw new CliUsageError('duplicate flag ' + name);
      }
      seen.add(name);
      out.push(arg);
    }
  }
  return { help: false, args: out };
}

// Convenience for main(): normalize or print usage + return 64.
// Returns { args } on success, { exitCode } when the caller should
// return immediately (help printed, or usage error).
function cliGate(argv, spec, usage) {
  try {
    const normalized = normalizeCliArgs(argv, spec);
    if (normalized.help) {
      console.log(usage);
      return { exitCode: 0 };
    }
    return { args: normalized.args };
  } catch (error) {
    if (error instanceof CliUsageError) {
      console.error(error.message + '\n' + usage);
      return { exitCode: 64 };
    }
    throw error;
  }
}

// Backdating guard (SS2): a --now/--today in the past revives expired
// suppressions silently. CLI dates must not precede the real today;
// tests inject clocks through the library API, not the CLI.
function assertNotBackdated(flag, ymd, now = new Date()) {
  if (typeof ymd === 'string' && ymd.slice(0, 10) < todayUtc(now)) {
    throw new CliUsageError(flag + ' ' + ymd.slice(0, 10) +
      ' is in the past; backdating revives expired suppressions and ' +
      'is refused (inject a clock via the library API in tests)');
  }
}


// Whole source-tree names, shared by scanner-leads (broad scanner
// allowlists) and boundaries (broad allowlist entries) so the two
// cannot drift: an allowlist covering one of these trees wholesale
// (src/**, web/**, {src,lib}/**, sr?/**, s*/**) suppresses a whole
// tree, not a specific crossing/lead. Documented in
// docs/boundaries.md and docs/scanner-leads-fp-loop.md.
const TREE_NAMES = [
  'src', 'app', 'apps', 'lib', 'packages', 'services', 'scripts', 'tests',
  'hooks', 'server', 'backend', 'source', 'code', 'internal', 'pkg',
  'web', 'api', 'client', 'frontend',
];

// Expand {a,b} brace groups (bounded); a pattern with no braces
// expands to itself. Iterative over sequential groups: a pattern
// like '{a}' repeated 20000 times is one result, not 20000 stack
// frames (the recursive form died with RangeError). Nesting is
// capped at 32 and total expanded output is capped, so hostile
// patterns return null (callers treat null as broad/invalid)
// instead of crashing or allocating without bound.
function expandBraces(pattern, cap = 4096) {
  const value = String(pattern);
  if (value.length > 100000) return null;
  // Match braces in one pass; unmatched '{' stays literal.
  const closeOf = new Map();
  const openStack = [];
  let maxDepth = 0;
  for (let i = 0; i < value.length; i += 1) {
    if (value[i] === '{') {
      openStack.push(i);
      maxDepth = Math.max(maxDepth, openStack.length);
      if (maxDepth > 32) return null;
    } else if (value[i] === '}' && openStack.length) {
      closeOf.set(openStack.pop(), i);
    }
  }
  // Parse [start, end) into a sequence of literal strings and
  // choice nodes {alts: [sequence, ...]}. Recursion follows brace
  // nesting only (<= 32); sequential groups are a flat loop.
  const parseSeq = (start, end) => {
    const seq = [];
    let literalStart = start;
    let i = start;
    const flush = (to) => {
      if (to > literalStart) seq.push(value.slice(literalStart, to));
    };
    while (i < end) {
      if (value[i] === '{' && closeOf.has(i) && closeOf.get(i) < end) {
        flush(i);
        const close = closeOf.get(i);
        const alts = [];
        let altStart = i + 1;
        let j = i + 1;
        while (j < close) {
          if (value[j] === '{' && closeOf.has(j)) {
            j = closeOf.get(j) + 1;
            continue;
          }
          if (value[j] === ',') {
            alts.push(parseSeq(altStart, j));
            altStart = j + 1;
          }
          j += 1;
        }
        alts.push(parseSeq(altStart, close));
        seq.push({ alts });
        i = close + 1;
        literalStart = i;
      } else {
        i += 1;
      }
    }
    flush(end);
    return seq;
  };
  const MAX_TOTAL_CHARS = 8 * 1024 * 1024;
  const expandSeq = (seq) => {
    let results = [''];
    let resultChars = 0;
    for (const node of seq) {
      if (typeof node === 'string') {
        resultChars += results.length * node.length;
        if (resultChars > MAX_TOTAL_CHARS) return null;
        results = results.map((prefix) => prefix + node);
        continue;
      }
      const altExpansions = [];
      for (const alt of node.alts) {
        const expanded = expandSeq(alt);
        if (expanded === null) return null;
        altExpansions.push(...expanded);
        if (altExpansions.length > cap) return null;
      }
      if (results.length * altExpansions.length > cap) return null;
      const altChars = altExpansions.reduce(
        (sum, text) => sum + text.length, 0);
      resultChars = resultChars * altExpansions.length +
        results.length * altChars;
      if (resultChars > MAX_TOTAL_CHARS) return null;
      const next = [];
      for (const prefix of results) {
        for (const alt of altExpansions) next.push(prefix + alt);
      }
      results = next;
    }
    return results;
  };
  return expandSeq(parseSeq(0, value.length));
}

// Duplicate JSON keys are a parser differential: JSON.parse keeps
// the last value, another consumer may keep the first, so a
// document can mean two things (a duplicated "resolved" can hide a
// git source from one reader and show it to another). Every JSON
// input loader in these checkers rejects duplicates via
// parseJsonStrict (exit 64 / named gap at the call site). The
// scanner assumes JSON.parse already accepted the text; it only
// walks structure, decoding object keys to compare them, and is
// iterative so deeply nested documents cannot overflow the stack.
function findDuplicateJsonKeys(raw) {
  const duplicates = [];
  let i = 0;
  const skipWs = () => {
    while (i < raw.length && ' \t\n\r'.includes(raw[i])) i += 1;
  };
  const readString = () => {
    const start = i;
    i += 1; // opening quote
    while (i < raw.length) {
      if (raw[i] === '\\') { i += 2; continue; }
      if (raw[i] === '"') { i += 1; break; }
      i += 1;
    }
    try { return JSON.parse(raw.slice(start, i)); }
    catch (_) { return raw.slice(start, i); }
  };
  // Frame: {kind: 'object'|'array', seen: Set|null,
  //         state: 'key'|'colon'|'value'|'comma'}
  const stack = [];
  let rootDone = false;
  const valueDone = () => {
    if (!stack.length) { rootDone = true; return; }
    stack[stack.length - 1].state = 'comma';
  };
  while (!rootDone) {
    skipWs();
    const top = stack[stack.length - 1];
    if (top && top.kind === 'object' && top.state === 'key') {
      if (raw[i] === '}') {
        i += 1;
        stack.pop();
        valueDone();
        continue;
      }
      const key = readString();
      if (top.seen.has(key)) duplicates.push(key);
      top.seen.add(key);
      top.state = 'colon';
      continue;
    }
    if (top && top.state === 'colon') {
      i += 1; // ':'
      top.state = 'value';
      continue;
    }
    if (top && top.state === 'comma') {
      if (raw[i] === ',') {
        i += 1;
        top.state = top.kind === 'object' ? 'key' : 'value';
        continue;
      }
      i += 1; // '}' or ']'
      stack.pop();
      valueDone();
      continue;
    }
    // A value is expected (root, array element, or object value).
    if (top && top.kind === 'array' && raw[i] === ']') {
      i += 1;
      stack.pop();
      valueDone();
      continue;
    }
    const char = raw[i];
    if (char === '{') {
      i += 1;
      stack.push({ kind: 'object', seen: new Set(), state: 'key' });
    } else if (char === '[') {
      i += 1;
      stack.push({ kind: 'array', seen: null, state: 'value' });
    } else if (char === '"') {
      readString();
      valueDone();
    } else {
      while (i < raw.length && !',}] \t\n\r'.includes(raw[i])) i += 1;
      valueDone();
    }
  }
  return duplicates;
}

function parseJsonStrict(raw) {
  const doc = JSON.parse(raw);
  const duplicates = findDuplicateJsonKeys(raw);
  if (duplicates.length) {
    throw new Error('duplicate JSON key(s): ' +
      [...new Set(duplicates)].slice(0, 5).join(', ') +
      ' (duplicate keys are a parser differential; refusing to guess)');
  }
  return doc;
}

// Does a glob segment (with * / ?) match a literal name?
function segmentMatchesName(segment, name) {
  if (String(segment).includes('*') &&
      String(segment).includes('[')) return false;
  let source = '';
  const text = String(segment);
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (char === '*') source += '[^/]*';
    else if (char === '?') source += '[^/]';
    else if (char === '[') {
      let j = i + 1;
      if (text[j] === '!' || text[j] === '^') j += 1;
      if (text[j] === ']') j += 1;
      while (j < text.length && text[j] !== ']') j += 1;
      if (j >= text.length) { source += '\\['; continue; }
      let body = text.slice(i + 1, j);
      const negated = body.startsWith('!') || body.startsWith('^');
      if (negated) body = body.slice(1);
      source += '[' + (negated ? '^' : '') + body + ']';
      i = j;
    } else if (char === '\\' && text[i + 1] === 'p' &&
        text[i + 2] === '{') {
      const close = text.indexOf('}', i + 3);
      if (close === -1) { source += '\\\\'; continue; }
      source += '[\\p{' + text.slice(i + 3, close) + '}]';
      i = close;
    } else {
      source += char.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  try {
    return new RegExp('^' + source + '$', 'u').test(name);
  } catch {
    return false;
  }
}

// A segment that matches (nearly) any name: *, **, ?*, *?, ???* ...
function isWildSegment(segment) {
  return /^[?*]+$/.test(segment) && segment.includes('*');
}

// Whole-tree pattern: a tree name (possibly glob-spelled, possibly
// one brace alternative) followed only by wild segments, optionally
// behind a leading **/. A bare tree name counts: patterns cover
// everything under them. Any brace alternative being whole-tree
// makes the pattern whole-tree (it suppresses that tree).
function isWholeTreePattern(pattern) {
  const protectedPattern = String(pattern).trim()
    .replace(/\\p\{[^}]+\}/g, '[\\p{L}]')
    .replace(/\[\\p\{L\}\]/g, '\u0001');
  const expansions = expandBraces(protectedPattern)
    ?.map((expanded) => expanded.replace(/\u0001/g, '[\\p{L}]'));
  if (expansions === null) return true;
  return expansions.some((expanded) => {
    const segments = expanded.replace(/^\.\//, '')
      .split('/').filter((part) => part !== '');
    const check = (parts) => parts.length > 0 &&
      TREE_NAMES.some((name) => segmentMatchesName(parts[0], name)) &&
      parts.slice(1).every(isWildSegment);
    return check(segments) ||
      (segments.length >= 2 && segments[0] === '**' &&
        check(segments.slice(1)));
  });
}

// Matches-everything pattern: every segment wild (*, **, ?*, ...),
// in any brace alternative.
function isMatchAllPattern(pattern) {
  const expansions = expandBraces(String(pattern).trim());
  if (expansions === null) return true;
  return expansions.some((expanded) => {
    const segments = expanded.replace(/^\.\//, '')
      .split('/').filter((part) => part !== '');
    return segments.length > 0 && segments.every(isWildSegment);
  });
}

// TypeScript declaration files are not runtime source; one
// definition so checkers cannot drift (.d.ts/.d.mts/.d.cts).
const DECL_FILE = /\.d\.(ts|mts|cts)$/i;

module.exports = {
  DECL_FILE,
  SECRET_NAME,
  QUALIFIER_NEGATIONS,
  REVOKED_QUALIFIERS,
  QUALIFIER_PHRASES,
  FORWARD_NEGATIONS,
  foldConfusables,
  PLACEHOLDER_PHRASES,
  isPlaceholderText,
  isSecretCitationPath,
  controlNameOnCodeLine,
  CONTROL_OR_BIDI,
  SEVERITY_RANK,
  SKIP_DIRS,
  skipDirs,
  isPlainObject,
  relPosix,
  inside,
  validCalendarDate,
  isRepoRelativePath,
  MAX_EXPIRY_YEARS,
  expiryWithinHorizon,
  todayUtc,
  unknownKeyErrors,
  pickFields,
  assertNoSymlinkDirs,
  writeGuarded,
  CliUsageError,
  normalizeCliArgs,
  cliGate,
  assertNotBackdated,
  TREE_NAMES,
  expandBraces,
  findDuplicateJsonKeys,
  parseJsonStrict,
  segmentMatchesName,
  isWildSegment,
  isWholeTreePattern,
  isMatchAllPattern,
};
