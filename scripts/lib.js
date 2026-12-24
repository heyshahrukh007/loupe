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
// Camel-suffix forms: a secret stem plus ANY capitalized
// suffix (tokenText, passwordString, apiKeyRaw, tokenValue,
// passwordHash, accessKeyId, sessionCookie, privateKeyData)
// on a non-source extension is secret-named, while the same
// stem run into a lowercase word (secretary, keyboard,
// monkey, tokenizer) or a source file (tokenValue.js) is
// not. Code stems (authCodeValue, verificationCode,
// securityCode, accessCode, loginCode, oneTimeCode, otpCode,
// otpValue, pinValue, cvvValue, jwt, pin, cvv, psk,
// preSharedKey, hmacKey) are secret-named the same way, and
// a trailing ~ editor backup (.env~, credentials~) does not
// launder the name.
// and credential stores (prod.tfstate, pgpass, _netrc,
// .my.cnf, .curlrc/.wgetrc/.s3cfg, admin.kubeconfig,
// .auth.json, gshadow, .pg_service.conf, wg0/wireguard.conf,
// .terraformrc) are secret-named too; leading/trailing space
// and a Windows ADS suffix (.env:stream) do not launder the
// name. Secret-named files are never read for content.
const SECRET_NAME = /^\s*(\.env([._-].*)?|.*\.env([._-].*)?|\.envrc.*|\.npmrc.*|[._]?netrc.*|\.git-credentials.*|\.pypirc.*|(.*[._-])?auth\.json.*|id_(rsa|ed25519|ecdsa|dsa)([._-].*)?|.*(credentials?|secrets?|tokens?|passwords?|passwd|htpasswd|top[_-]?secrets?|client[_-]?secrets?|service[_-]?accounts?|private[_-]?keys?|api[_-]?keys?|apikeys?|signing[_-]?keys?|access[_-]?keys?|encryption[_-]?keys?|secret[_-]?keys?|service[_-]?account[_-]?keys?|auth[_-]?keys?|master[_-]?keys?|session[_-]?keys?|jwt[_-]?keys?|wallet|mnemonic|seed[_-]?phrase|recovery[_-]?phrase|passphrase|ssh[_-]?key|deploy[_-]?key|key[_-]?pair|session[_-]?id|cookie[_-]?jar|auth[_-]?codes?|verification[_-]?codes?|security[_-]?codes?|access[_-]?codes?|login[_-]?codes?|one[_-]?time[_-]?codes?|otp[_-]?codes?|otp|pin|cvv|jwt|psk|pre[_-]?shared[_-]?keys?|hmac[_-]?keys?)(?:[_-]?(?:value|hash|data|id|cookie|jar|token|key|secret|phrase|code|material)|(?-i:[A-Z])[A-Za-z0-9]*)*\d*(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)~*$)([._-].*)?|(.*[._-])?(keys?|seed|bearer|cookies?|sessions?|shadow|gshadow)(?:[_-]?(?:value|hash|data|id|cookie|jar|token|key|secret|phrase|code|material)|(?-i:[A-Z])[A-Za-z0-9]*)*\d*(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)~*$)([._-].*)?|(.*[._-])?kubeconfig.*|\.vault-token.*|firebase-adminsdk.*|.*\.tfstate([._-].*)?|(.*[._-])?keytab([._-].*)?|\.htpasswd.*|\.dockercfg.*|service-account.*|.*\.(pem|p12|pfx|keystore|jks|kdbx|ppk|tfvars)([._-].*)?|(.*[._-])?pgpass([._-].*)?|(.*[._-])?authinfo([._-].*)?|.*\.ovpn([._-].*)?|.*(recovery|backup)[_-]?codes?(?:[_-]?(?:value|hash|data|id|material)|(?-i:[A-Z])[A-Za-z0-9]*)*\d*(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)~*$)([._-].*)?|.*\.keyring([._-].*)?|(.*[._-])?keystore\d*(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)$)([._-].*)?|logins\.json.*|(.*[._-])?my\.cnf.*|[._](curlrc|wgetrc|s3cfg|terraformrc).*|(.*[._-])?pg_service\.conf.*|(wg\d+|wireguard)\.conf.*|wg\d+(?!.*\.(js|ts|tsx|jsx|mjs|cjs|py|rb|go|java|php)$)([._-].*)?|.*\.key($|\.(?!js$|ts$|tsx$|jsx$|mjs$|cjs$).*))~*\s*(?::.*)?$/i;

// Control, bidi-override, zero-width and Unicode tag characters
// (U+E0000-E007F): invisible text that can hide instructions or
// spoof identifiers. One set for every checker.
const CONTROL_OR_BIDI = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;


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
// Strong revocation subset, defined ONCE: a claim followed
// (even in the next sentence, or after "covered") by one of
// these in predicate position is revoked, not merely
// qualified ("covered, excluded", "confirmed. disputed").
// Every revocation verb family carries its full morphology
// here — base, -s, -ing, past participle, noun, and plural
// (cancel/cancels/cancelling/cancelled/cancellation(s),
// repeal/repeals/repealing/repealed, rescission(s),
// expiry/expiries) — plus the ceased/reverted/undone/
// overridden/countermanded/rollback/struck-down/defunct/
// inoperative/frozen/halted/stopped/killed/scrapped/
// shelved/tabled/parked/retired/sunset/shutdown/abeyance/
// dead-letter forms, so a sibling spelling cannot slip past
// the participle that was listed first. QUALIFIER_NEGATIONS
// below DERIVES from this set (weak qualifiers + every
// revocation token); the two lists are never pasted twice.
const REVOKED_QUALIFIERS = new Set([
  'abandon', 'abandoned', 'abandoning', 'abandonment', 'abandonments',
  'abandons', 'abeyance', 'abrogate', 'abrogated', 'abrogates',
  'abrogating', 'abrogation', 'abrogations', 'ambiguous', 'annul',
  'annulled', 'annulling', 'annulment', 'annulments', 'annuls', 'archived',
  'barred', 'blocked', 'bypassed', 'canceled', 'canceling', 'cancellation',
  'cancellations', 'cancelled', 'cancelling', 'cease', 'ceased', 'ceases',
  'ceasing', 'cessation', 'cessations', 'challenged', 'challenging',
  'contest', 'contested', 'contesting', 'contests', 'countermand',
  'countermanded', 'countermanding', 'countermands', 'declination',
  'declinations', 'decline', 'declined', 'declines', 'declining', 'defer',
  'deferral', 'deferrals', 'deferred', 'defers', 'defunct', 'deleted',
  'deletion', 'deletions', 'denial', 'denials', 'denied', 'denying',
  'deprecated', 'disallowed', 'disavow', 'disavowal', 'disavowals',
  'disavowed', 'disavowing', 'disavows', 'disputed', 'disputing',
  'doubtful', 'dropped', 'end', 'ended', 'ending', 'endings', 'ends',
  'excluded', 'exempt', 'exempted', 'expiration', 'expirations', 'expired',
  'expiries', 'expiry', 'forbid', 'forbidden', 'forbidding', 'forbids',
  'formerly', 'frozen', 'halted', 'however', 'ignored', 'incomplete',
  'inconclusive', 'inoperative', 'invalid', 'invalidate', 'invalidated',
  'invalidates', 'invalidating', 'invalidation', 'invalidations',
  'invalidity', 'killed', 'lapse', 'lapsed', 'lapses', 'lapsing', 'negate',
  'negated', 'negates', 'negating', 'negation', 'negations',
  'nullification', 'nullifications', 'nullified', 'nullifies', 'nullify',
  'nullifying', 'obsolete', 'omitted', 'outdated', 'overridden',
  'override', 'overrides', 'overriding', 'overrule', 'overruled',
  'overrules', 'overruling', 'overturn', 'overturned', 'overturning',
  'overturns', 'parked', 'paused', 'pausing', 'postpone', 'postponed',
  'postponement', 'postponements', 'postpones', 'previously', 'proposed',
  'quash', 'quashed', 'quashes', 'quashing', 'questioned', 'recall',
  'recalled', 'recalling', 'recalls', 'refusal', 'refusals', 'refuse',
  'refused', 'refuses', 'refusing', 'rejected', 'rejecting', 'rejection',
  'rejections', 'removed', 'renounce', 'renounced', 'renounces',
  'renouncing', 'renunciation', 'renunciations', 'repeal', 'repealed',
  'repealing', 'repeals', 'repudiate', 'repudiated', 'repudiates',
  'repudiating', 'repudiation', 'repudiations', 'rescind', 'rescinded',
  'rescinding', 'rescinds', 'rescission', 'rescissions', 'retired',
  'retract', 'retracted', 'retracting', 'retraction', 'retractions',
  'reversion', 'reversions', 'revert', 'reverted', 'reverting', 'reverts',
  'revocation', 'revocations', 'revoke', 'revoked', 'revoking', 'rollback',
  'rollbacks', 'scrapped', 'shelved', 'shutdown', 'shutdowns', 'sometimes',
  'stale', 'stopped', 'struck', 'sunset', 'sunsets', 'superseded',
  'superseding', 'suspended', 'suspending', 'suspension', 'tabled',
  'terminated', 'terminates', 'terminating', 'termination', 'terminations',
  'uncertain', 'unclear', 'uncovered', 'undecided', 'undetermined', 'undo',
  'undoes', 'undoing', 'undone', 'unless', 'until', 'veto', 'vetoed',
  'vetoes', 'vetoing', 'void', 'voided', 'voiding', 'voids', 'waived',
  'was', 'withdraw', 'withdrawal', 'withdrawals', 'withdrawing',
  'withdrawn', 'withdraws',
  'cancels', 'challenges', 'disputes', 'denies', 'pauses', 'retracts', 'revokes', 'rejects', 'supersedes', 'suspends', 'expires', 'expiring', 'cancel', 'challenge', 'deny', 'dispute', 'pause', 'reject', 'expire', 'supersede', 'suspend',
  'deferring', 'postponing', 'terminate', 'suspensions',
  'supersession', 'supersessions', 'omission', 'omissions',
  'prohibition', 'prohibitions', 'exclusions', 'removals',
  'waivers',
]);
// The full shared qualifier set: weak negation/future/modal
// tokens plus every strong revocation token above.
const QUALIFIER_NEGATIONS = new Set([
  'absent', 'afaik', 'after', 'ain', 'allegedly', 'almost', 'anticipated',
  'apart', 'apparently', 'appears', 'approval', 'aside', 'assumed',
  'assuming', 'await', 'awaited', 'awaiting', 'awaits', 'backlog',
  'barely', 'barring', 'basically', 'being', 'believed', 'beyond', 'blank',
  'but', 'bypass', 'cannot', 'cant', 'carved',
  'caveats', 'coming', 'conditional',
  'conditionally', 'contingent', 'could', 'couldn', 'delayed', 'delete',
  'deletes', 'deleting', 'depending', 'disregard', 'disregarded', 'doesnt', 'don', 'dont', 'doubt',
  'doubts', 'draft', 'drop', 'dropping', 'drops', 'due', 'effectively',
  'empty', 'eventually', 'except', 'excepted', 'excepting', 'exception',
  'exceptions', 'exclude', 'excludes', 'excluding', 'exclusion',
  'exempting', 'exemption', 'exemptions', 'expected', 'fall', 'falls', 'false', 'falsely', 'follow', 'following',
  'former', 'forthcoming', 'future', 'gap', 'gone', 'hadnt', 'half',
  'hardly', 'hasn', 'hasnt', 'haven', 'havent', 'held', 'historical',
  'historically', 'hold', 'hopefully', 'hypothetically', 'if', 'ignore',
  'ignores', 'ignoring', 'ineligible', 'intend', 'intends', 'interim',
  'intermittently', 'ish', 'isn', 'isnt', 'kept', 'kind', 'lacking',
  'largely', 'later', 'left', 'likely', 'looks', 'mainly', 'may', 'maybe',
  'might', 'minus', 'missing', 'mistakenly', 'moment', 'mostly', 'must',
  'nearly', 'need', 'needed', 'needs', 'neither', 'never', 'next', 'no',
  'nobody', 'nominally', 'non', 'none', 'nor', 'not', 'occasionally',
  'off', 'omit', 'omits', 'omitting', 'once', 'open', 'ostensibly',
  'other', 'out', 'outside', 'outstanding', 'overdue', 'paper', 'partial',
  'partially', 'partly', 'past', 'pending', 'perhaps',
  'pipeline', 'placeholder', 'planned', 'possibly', 'pre', 'preliminary',
  'presumably', 'presumptively', 'previous', 'principle', 'probably',
  'progress', 'promised', 'propose', 'proposes', 'proposing', 'provided',
  'provisional', 'provisionally', 'purportedly', 'question', 'questions',
  'removal', 'remove', 'removes', 'removing',
  'reportedly', 'reputedly', 'required', 'requires', 'review',
  'revocable', 'roadmap', 'ruled', 'scheduled', 'seemingly',
  'seems', 'semi', 'shall', 'shortly', 'should', 'shouldn', 'skip',
  'skipped', 'skipping', 'skips', 'someday', 'soon', 'sorta', 'subject',
  'supposedly', 'taken',
  'tba', 'tbc', 'tbd', 'technically', 'temp', 'temporarily', 'temporary',
  'tentative', 'tentatively', 'theoretically', 'theory', 'todo',
  'tomorrow', 'un', 'unassessed', 'unaudited', 'uncertainty', 'unchecked',
  'unconfirmed', 'underway', 'unevaluated', 'unexamined', 'uninspected',
  'unproven', 'unresolved', 'unreviewed', 'unstarted', 'untested',
  'untracked', 'unverified', 'upcoming', 'upon', 'waiting', 'waive',
  'waiver', 'waives', 'waiving', 'wanted', 'wasn', 'wasnt', 'weren',
  'werent', 'when', 'will', 'wip', 'without', 'won', 'would', 'wouldn',
  'yet', 'zero',
  'exempts', 'proposal', 'proposals', 'bar', 'bars',
  'block', 'blocks', 'blocking', 'bypasses', 'bypassing',
  'disallow', 'disallows', 'disallowing', 'disallowance',
  'disallowances',
  ...REVOKED_QUALIFIERS,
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
  ['under', 'consideration'], ['under', 'investigation'],
  ['held', 'for', 'review'], ['open', 'question'],
  ['dead', 'letter'], ['struck', 'down'], ['rolled', 'back'],
  ['shut', 'down'], ['entered', 'in', 'error'],
  ['do', 'not', 'rely'], ['do', 'not', 'use'],
  ['in', 'abeyance'], ['awaiting', 'approval'],
  ['awaiting', 'decision'], ['awaiting', 'confirmation'],
  ['awaiting', 'evidence'],
];

// Benign trailing clauses, predicate-position binding: a
// revocation/qualifier word that merely MODIFIES an unrelated
// noun whose own predicate is a check/removal verb does not
// revoke the claim before it — "covered, deprecated API
// removed", "confirmed. Stale cache checked.", "expiry
// handling verified", "denial/withdrawal paths tested" are
// trailing facts about the API/cache/handling/paths, not a
// revocation of coverage or confirmation. The same word in
// predicate position ("covered, deprecated", "confirmed.
// Deprecated.", "exclusion deprecated/removed") still
// revokes: the noun must be a non-claim noun (not exclusion/
// coverage/confirmation/scope/status/decision/approval/
// review/category/path/file) and a benign verb must follow
// it (optionally through a copula). One helper for baseline
// scopeCovers, security-model exclusionScope/isConfirmedText.
const CLAIM_NOUNS = new Set([
  'exclusion', 'coverage', 'confirmation', 'scope', 'status',
  'decision', 'approval', 'review', 'category', 'path',
  'file', 'claim', 'finding', 'risk', 'acceptance',
  'disposition', 'signoff', 'evidence', 'it', 'this', 'that',
]);
const BENIGN_CLAUSE_VERBS = new Set([
  'checked', 'tested', 'verified', 'removed', 'handled',
  'reviewed', 'inspected', 'audited', 'assessed',
  'evaluated', 'proven', 'deleted',
  'documented', 'noted', 'recorded', 'tracked', 'listed',
]);
// Length of the benign clause starting at tokens[at], or 0.
function benignClauseLength(tokens, at) {
  const modifier = tokens[at];
  const noun = tokens[at + 1];
  if (!modifier || !noun) return 0;
  if (!QUALIFIER_NEGATIONS.has(modifier)) return 0;
  if (CLAIM_NOUNS.has(noun) || QUALIFIER_NEGATIONS.has(noun) ||
      ['of', 'the', 'a', 'an', 'to', 'in', 'on', 'for', 'and',
       'or', 'with', 'by', 'at', 'from', 'as'].includes(noun)) {
    return 0;
  }
  let verbAt = at + 2;
  if (['is', 'was', 'are', 'were', 'has', 'have', 'been']
    .includes(tokens[verbAt])) {
    verbAt += 1;
    if (tokens[verbAt] === 'been') verbAt += 1;
  }
  return BENIGN_CLAUSE_VERBS.has(tokens[verbAt])
    ? verbAt - at + 1 : 0;
}
// Tokens with benign trailing clauses removed, so qualifier
// scans judge the claim, not the trailing fact.
function stripBenignClauses(tokens) {
  const out = [];
  for (let at = 0; at < tokens.length; at += 1) {
    const length = benignClauseLength(tokens, at);
    if (length) { at += length - 1; continue; }
    out.push(tokens[at]);
  }
  return out;
}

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
  // Zero-width/invisible characters (U+200B joiner, U+180E
  // Mongolian vowel separator, bidi controls, tags) are
  // stripped, never space-broken: "pend\u200bing",
  // "pend\u180eing", "t\u200bbd", and "cred\u180eentials"
  // judge as the words they read as in every consumer
  // (qualifier, confirmation, owner, placeholder, secret
  // name), so an invisible character cannot launder a
  // qualifier or a placeholder owner.
  const stripped = String(value).replace(
    /[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu, '');
  // Map before NFKC too: NFKC decomposes some lookalikes
  // (ǫ -> o + ogonek) before the map could claim them.
  const map = (text) => text.replace(CONFUSABLE_RE,
    (char) => CONFUSABLES[char] || char);
  return map(map(stripped).normalize('NFKC'))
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
  // Sibling undecided markers: unresolved / untested /
  // uninspected / unexamined / unaudited / unassessed /
  // unevaluated / unproven, blank, empty, awaited.
  'unresolved', 'untested', 'uninspected', 'unexamined',
  'unaudited', 'unassessed', 'unevaluated', 'unproven',
  'blank', 'empty', 'awaited', 'sample',
]);
const PLACEHOLDER_LEADING = new Set([
  'todo', 'tbd', 'tba', 'tbc', 'placeholder', 'undecided',
  'skip', 'skipped', 'deferred', 'unreviewed', 'unchecked',
  'unknown', 'wip', 'later', 'pending', 'awaiting',
  'unverified', 'unconfirmed', 'postponed',
  'unresolved', 'untested', 'uninspected', 'unexamined',
  'unaudited', 'unassessed', 'unevaluated', 'unproven',
  'awaited',
]);
// Placeholder phrases DERIVE from the shared qualifier phrases
// (QUALIFIER_PHRASES above): the pending-decision subset —
// under review/consideration/investigation, awaiting
// review/signoff/approval/decision/confirmation/evidence,
// signoff awaited, review needed/required, held for review,
// open question, to be reviewed, once reviewed, in progress,
// to follow/come, in due course, at some point, down the
// line, in the pipeline, on the roadmap, one day, post
// release, in a week/month/day, by tomorrow — is placeholder
// evidence/reason text by the same definition that voids a
// confirmation, so the two vocabularies cannot drift (round
// 25: "awaiting review" voided a confirmation but passed as
// coverage evidence and as an accepted-risk reason). The
// explicit not-yet-checked phrases stay alongside, generated
// from sibling templates so one listed form cannot leave its
// siblings behind: approval/decision/review/evidence
// awaited; needs/requires verification/confirmation/
// approval/decision/evidence/checking/review; waiting
// for/on approval/decision/review/confirmation; await
// approval/decision/confirmation/review; being
// verified/checked/considered/reviewed; no
// verification/confirmation/decision/proof/reason/evidence;
// none provided/given; example/sample/dummy reason, sample
// text, lorem ipsum, reason/evidence here, insert/add
// reason, fill this in; evidence/proof needed,
// incomplete/insufficient/missing evidence, evidence
// incomplete/missing; will/shall review/verify/confirm/
// check/decide; yet to / to review/verify/confirm/check;
// not tested/inspected/examined/audited/assessed/evaluated/
// proven/verified/confirmed/decided/checked/reviewed; still
// unresolved/pending/undecided/unknown.
const PLACEHOLDER_QUALIFIER_PHRASES = new Set([
  'under review', 'under consideration', 'under investigation',
  'awaiting review', 'awaiting signoff', 'awaiting approval',
  'awaiting decision', 'awaiting confirmation',
  'awaiting evidence', 'signoff awaited', 'sign off awaited',
  'review needed', 'review required', 'held for review',
  'open question', 'to be reviewed', 'once reviewed',
  'in progress', 'to follow', 'to come', 'in due course',
  'at some point', 'down the line', 'in the pipeline',
  'on the roadmap', 'one day', 'post release', 'in a week',
  'in a month', 'in a day', 'by tomorrow', 'for now',
]);
const PLACEHOLDER_PHRASES = (() => {
  const phrases = [
    ['pending', 'review'], ['no', 'check'], ['not', 'yet'],
    ['to', 'be', 'determined'], ['to', 'be', 'decided'],
    ['to', 'be', 'confirmed'], ['to', 'be', 'checked'],
    ['in', 'review'], ['on', 'hold'], ['example', 'text'],
    ['sample', 'text'], ['lorem', 'ipsum'],
    ['none', 'provided'], ['none', 'given'],
    ['reason', 'here'], ['evidence', 'here'],
    ['insert', 'reason'], ['add', 'reason'],
    ['fill', 'this', 'in'], ['open', 'question'],
    ...QUALIFIER_PHRASES.filter((phrase) =>
      PLACEHOLDER_QUALIFIER_PHRASES.has(phrase.join(' '))),
  ];
  const add = (...words) => phrases.push(words);
  for (const noun of ['approval', 'decision', 'review',
    'evidence', 'confirmation', 'signoff', 'status']) {
    add(noun, 'awaited'); add(noun, 'pending');
    add('await', noun); add('awaiting', noun);
    add('waiting', 'for', noun); add('waiting', 'on', noun);
  }
  for (const noun of ['verification', 'confirmation',
    'approval', 'decision', 'evidence', 'checking', 'review']) {
    add('needs', noun); add('requires', noun);
    add('need', noun); add('require', noun);
  }
  for (const verb of ['verified', 'checked', 'considered',
    'reviewed', 'confirmed', 'decided', 'tested',
    'inspected', 'examined', 'audited', 'assessed',
    'evaluated', 'proven']) {
    add('being', verb); add('not', verb);
    add('not', 'yet', verb);
  }
  for (const noun of ['verification', 'confirmation',
    'decision', 'proof', 'reason', 'evidence', 'check']) {
    add('no', noun);
  }
  for (const word of ['example', 'sample', 'dummy']) {
    add(word, 'reason'); add(word, 'evidence');
    add(word, 'text');
  }
  for (const noun of ['evidence', 'proof']) {
    add(noun, 'needed'); add(noun, 'required');
    add(noun, 'incomplete'); add(noun, 'missing');
    add(noun, 'insufficient');
    add(noun, 'is', 'missing'); add(noun, 'is', 'incomplete');
    add(noun, 'is', 'needed');
  }
  for (const noun of ['verification', 'confirmation',
    'approval', 'decision', 'evidence', 'review']) {
    add('needs', 'more', noun); add('requires', 'more', noun);
    add('waiting', 'for', 'the', noun);
    add('waiting', 'on', 'the', noun);
  }
  for (const word of ['incomplete', 'insufficient',
    'missing']) {
    add(word, 'evidence'); add(word, 'proof');
  }
  for (const verb of ['review', 'verify', 'confirm',
    'check', 'decide']) {
    add('will', verb); add('shall', verb);
    add('yet', 'to', verb); add('to', verb);
    add(verb, 'later');
  }
  add('check', 'later'); add('evidence', 'later');
  add('sign', 'off', 'pending'); add('sign', 'off', 'awaited');
  for (const word of ['pending', 'undecided', 'unknown',
    'unresolved', 'unverified', 'unconfirmed']) {
    add('still', word);
  }
  // Dedupe template overlaps (awaiting review is both a
  // qualifier phrase and a template product).
  const seen = new Set();
  return phrases.filter((phrase) => {
    const key = phrase.join(' ');
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
})();
// Length bound (Ponytail): a placeholder phrase only voids
// SHORT text. Long real evidence that merely opens with a
// deferral-shaped phrase ("under review of the owner guard,
// traced the handler and confirmed the cross-tenant read is
// blocked before the record is returned", "to review the
// guard, ...", "not checked before the query, the id flows
// ...") is evidence, not a placeholder; the same phrase in
// a short reason ("under review", "evidence: review
// pending", "status awaiting approval") names no evidence.
// TODO/tbd/wip/xxx anywhere stay placeholders at any length:
// those markers never open real evidence.
const PLACEHOLDER_MAX_TOKENS = 12;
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
  if (tokens.length > PLACEHOLDER_MAX_TOKENS) return false;
  if (PLACEHOLDER_LEADING.has(tokens[0])) return true;
  // Short deferrals are placeholders wherever the deferral sits
  // ("evidence later", "check unknown", "wip - later" via wip
  // above, "unknown - check" via the leading rule): a handful
  // of tokens naming no evidence, only a future check. Longer
  // text mentioning "later" in passing stays a real reason.
  if (tokens.length <= 4 &&
      tokens.some((token) => ['later', 'unknown', 'pending',
        'undecided', 'unverified', 'unconfirmed',
        'postponed', 'unresolved', 'untested',
        'awaited'].includes(token))) {
    return true;
  }
  if (options.terseReason &&
      ['unknown', 'none', 'xxx'].includes(tokens[0])) return true;
  // A pending-decision phrase leading a short text, or inside
  // a short text ("evidence awaiting review", "status: under
  // review"), is placeholder. Long prose that merely mentions
  // a phrase ("input not checked before the query") is a real
  // reason and stays valid (length bound above).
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
    .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu, ''))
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
  // Credential-store path pairs whose parts are innocent
  // alone: the GitHub CLI store .config/gh/hosts.yml (and
  // the .yaml spelling, any gh/hosts.* tail), and the Docker
  // client config docker/config.json / .docker/config.json
  // (registry auths live there; a bare config.json elsewhere
  // stays citable).
  const lower = segments.map((segment) =>
    foldConfusables(segment).trim().toLowerCase()
      .replace(/~+$/, ''));
  for (let at = 0; at + 1 < lower.length; at += 1) {
    if (lower[at] === 'gh' &&
        ['hosts.yml', 'hosts.yaml'].includes(lower[at + 1])) {
      return true;
    }
    if (['docker', '.docker'].includes(lower[at]) &&
        lower[at + 1] === 'config.json') {
      return true;
    }
  }
  return segments.some(isSecretSegment);
}

// A control citation names its control at its DEFINITION,
// not at a mention: "// sanitizeText runs per result" above
// an unrelated constant, a string literal "requireOwner", a
// property read guard.requireOwner, a call requireOwner(req),
// an import { requireOwner }, a registration
// app.use(requireOwner), a dead-code definition inside
// if (false) { ... }, and a substring symbol
// (requireOwnerExtra / myRequireOwner) are all mentions, not
// the guard the registry claims to cite. Comments (//,
// /* */, Python #, HTML <!-- -->), string/template/regex
// literals, and triple-quoted strings are blanked with
// state carried across lines, so a definition after a URL
// string (const u = "https://x"; function requireOwner()
// {}) still counts — the // inside the string is not a
// comment — while a citation into the middle of a block
// comment counts for neither the baseline hash nor the
// registry check (both scan from the file start via
// controlNameAt, so they cannot disagree).
function codeOnlyLines(lines) {
  let state = null; // block | html | template | triple' | triple" | ' | "
  return lines.map((rawLine) => {
    const line = String(rawLine);
    let out = '';
    let at = 0;
    const blank = (from, to) => { out += ' '.repeat(to - from); };
    while (at < line.length) {
      if (state === 'block' || state === 'html') {
        const close = state === 'block' ? '*/' : '-->';
        const end = line.indexOf(close, at);
        if (end === -1) { blank(at, line.length); at = line.length; }
        else {
          blank(at, end + close.length);
          at = end + close.length;
          state = null;
        }
        continue;
      }
      if (state && state.startsWith('triple')) {
        const quote = state.slice(6).repeat(3);
        const end = line.indexOf(quote, at);
        if (end === -1) { blank(at, line.length); at = line.length; }
        else {
          blank(at, end + 3);
          at = end + 3;
          state = null;
        }
        continue;
      }
      if (state === 'template' || state === "'" || state === '"') {
        const quote = state === 'template' ? '`' : state;
        let cursor = at;
        let closed = false;
        while (cursor < line.length) {
          if (line[cursor] === '\\') { cursor += 2; continue; }
          if (line[cursor] === quote) { closed = true; break; }
          cursor += 1;
        }
        const stop = closed ? cursor + 1 : line.length;
        blank(at, stop);
        at = stop;
        if (closed || quote !== '`') state = null;
        continue;
      }
      const rest = line.slice(at);
      if (rest.startsWith('/*')) {
        state = 'block'; blank(at, at + 2); at += 2; continue;
      }
      if (rest.startsWith('<!--')) {
        state = 'html'; blank(at, at + 4); at += 4; continue;
      }
      if (rest.startsWith('"""') || rest.startsWith("'''")) {
        state = 'triple' + rest[0];
        blank(at, at + 3); at += 3; continue;
      }
      if (rest.startsWith('//')) {
        blank(at, line.length); at = line.length; continue;
      }
      const char = line[at];
      if (char === '#' &&
          !/^#[A-Za-z_$][\w$]*\s*[(=]/.test(rest) &&
          !/^#define\s/.test(rest)) {
        blank(at, line.length); at = line.length; continue;
      }
      if (char === "'" || char === '"' || char === '`') {
        state = char === '`' ? 'template' : char;
        blank(at, at + 1); at += 1; continue;
      }
      if (char === '/') {
        // Regex literal (after an operator/keyword), blanked
        // like a string; division keeps its operands.
        const before = out.replace(/\s+$/, '');
        const prev = before[before.length - 1] || '';
        if (!prev || '(=,:[!&|?{};+-*%<>^~'.includes(prev) ||
            /\b(return|typeof|case|in|of)$/.test(before)) {
          let cursor = at + 1;
          let inClass = false;
          let closed = false;
          while (cursor < line.length) {
            if (line[cursor] === '\\') { cursor += 2; continue; }
            if (line[cursor] === '[') inClass = true;
            if (line[cursor] === ']') inClass = false;
            if (line[cursor] === '/' && !inClass) {
              closed = true; break;
            }
            cursor += 1;
          }
          if (closed) {
            blank(at, cursor + 1);
            at = cursor + 1;
            continue;
          }
        }
      }
      out += char;
      at += 1;
    }
    if (state === "'" || state === '"') state = null;
    return out;
  });
}
function controlDefinitionAt(code, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (!/^[A-Za-z_$][\w$]*$/.test(name)) {
    // A non-identifier control name: exact phrase on a code
    // line (comments/strings already blanked) is the claim.
    return new RegExp('(^|[^\\w$])' + escaped + '([^\\w$]|$)')
      .test(code) ? 0 : -1;
  }
  const patterns = [
    // function/func/def/fn NAME(, Go receiver method,
    // C++ Class::NAME( ... ) {
    new RegExp('\\b(?:function|func|def|fn)\\s+\\*?\\s*' +
      escaped + '\\s*[(<]'),
    new RegExp('\\bfunc\\s*\\([^)]*\\)\\s*' + escaped + '\\s*\\('),
    new RegExp('::' + escaped +
      '\\s*\\([^)]*\\)\\s*(?:const\\s*)?\\{'),
    // const/let/var NAME [: Type] = (not an import alias)
    new RegExp('\\b(?:const|let|var)\\s+' + escaped +
      '\\b\\s*(?::[^=;]+)?=(?!\\s*(?:require\\s*\\(|import\\b))'),
    // NAME = function/arrow/lambda/class, exports.NAME = ...,
    // NAME: function/arrow (object property definition)
    new RegExp('(?:^|[^\\w$.])' + escaped +
      '\\s*=\\s*(?:async\\s+)?(?:function\\b|class\\b|lambda\\b|' +
      '\\([^)]*\\)\\s*=>|[A-Za-z_$][\\w$]*\\s*=>)'),
    new RegExp('\\b(?:exports|module\\.exports|prototype|this)\\.' +
      escaped + '\\s*=(?!\\s*require\\s*\\()'),
    new RegExp('(?:^|[{,;])\\s*' + escaped +
      '\\s*:\\s*(?:async\\s+)?(?:function\\b|' +
      '\\([^)]*\\)\\s*=>|[A-Za-z_$][\\w$]*\\s*=>)'),
    // Method shorthand / typed method declaration:
    //   async NAME(args) {   public boolean NAME(args) {
    new RegExp('^\\s*(?:(?:public|private|protected|static|' +
      'async|final|override|abstract|get|set|\\*)\\s+)*' +
      escaped + '\\s*\\([^)]*\\)\\s*(?::[^{;]+)?\\{'),
    new RegExp('^\\s*(?:[\\w<>\\[\\].]+\\s+){1,4}' + escaped +
      '\\s*\\([^)]*\\)\\s*(?:throws\\s+[^{;]+)?[{;]'),
    // class/interface/struct/enum/type NAME, #define NAME(
    new RegExp('\\b(?:class|interface|struct|enum|trait|' +
      'protocol|type)\\s+' + escaped + '\\b'),
    new RegExp('^\\s*#define\\s+' + escaped + '\\s*\\('),
    // Private member definition: #NAME(args) { / #NAME = ...
    new RegExp('#' + escaped + '\\s*(?:\\([^)]*\\)\\s*\\{|=)'),
  ];
  for (const pattern of patterns) {
    const match = pattern.exec(code);
    if (!match) continue;
    const nameAt = code.indexOf(name, match.index);
    const before = code.slice(0, nameAt === -1
      ? match.index : nameAt);
    // Dead code: a definition guarded by if/while (false)
    // or after a return/throw on the same line defines
    // nothing that runs (a hoisted function declaration
    // after return is the one exception). Dead is final:
    // no sibling pattern may resurrect the same mention.
    if (/\b(?:if|while)\s*\(\s*(?:false|0|null|undefined)\s*\)/
        .test(before) || /\bfalse\s*&&/.test(before) ||
        (/\b(?:return|throw)\b[^;]*;/.test(before) &&
         !/\bfunction\s+\*?\s*$/.test(before))) {
      return -1;
    }
    return match.index;
  }
  return -1;
}
function controlNameOnCodeLine(lines, name) {
  if (typeof name !== 'string' || !name.trim()) return false;
  return codeOnlyLines(lines).some((code) =>
    controlDefinitionAt(code, name.trim()) !== -1);
}
// Range form: scan from the file start so block-comment /
// HTML-comment / string state at the cited lines is known
// (a citation into a comment's middle is stale for the
// baseline hash and the registry check alike), and track
// if (false) { ... } dead blocks across lines.
function controlNameAt(lines, start, end, name) {
  if (typeof name !== 'string' || !name.trim()) return false;
  const code = codeOnlyLines(lines.slice(0, end));
  let deadDepth = 0;
  for (let at = 0; at < code.length; at += 1) {
    const line = code[at];
    const opensDead = /\b(?:if|while)\s*\(\s*(?:false|0|null|undefined)\s*\)\s*\{/
      .test(line);
    if (at + 1 >= start && at + 1 <= end && deadDepth === 0 &&
        controlDefinitionAt(line, name.trim()) !== -1) {
      return true;
    }
    if (opensDead && deadDepth === 0) {
      const braceAt = line.indexOf('{', line.search(
        /\b(?:if|while)\s*\(/));
      const rest = line.slice(braceAt + 1);
      const balance = (rest.match(/\{/g) || []).length -
        (rest.match(/\}/g) || []).length;
      deadDepth = Math.max(0, 1 + balance);
      continue;
    }
    if (deadDepth > 0) {
      deadDepth += (line.match(/\{/g) || []).length -
        (line.match(/\}/g) || []).length;
      if (deadDepth < 0) deadDepth = 0;
    }
  }
  return false;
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
  if (/[\0-\x20\x7f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}\\:%#?]/u.test(value)) return false;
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
  benignClauseLength,
  stripBenignClauses,
  PLACEHOLDER_PHRASES,
  isPlaceholderText,
  isSecretCitationPath,
  controlNameOnCodeLine,
  controlNameAt,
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
