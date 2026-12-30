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
// Shared source-extension set (a superset of the corpus-check
// CODE_LIKE_EXT / boundaries / entry-points lists, which are
// narrower because they classify differently): a secret-stem
// name on one of these is source that discusses secrets
// (tokenValue.mts, passwordHash.swift, secretKey.kt,
// src/token.rs, src/token.fish), not credential material;
// .txt/.json/.yaml stay non-source, so passwordtext.txt and
// tokenValue.txt remain secret-named. One exception: a BARE
// secret stem (credentials/passwords/secret/token/api_key
// exact, no suffix) on a document/data extension
// (.md/.html/.css/.sql/.sh and kin) is a data dump, not
// source discussing secrets — credentials.md, token.sh are
// secret-named, while suffixed source names (tokenValue.md,
// password-policy.md, cookie-consent.css) and bare stems on
// code extensions (src/token.rs, src/token.fish) stay
// citable. Round 30: the bare-stem stems also cover
// passphrase/mnemonic/wallet/otp/jwt/magic-link/
// recovery-codes/seed-phrase/auth and the extensions cover
// document/data/shell kin (markdown/htm/ps1/fish/bat/cmd,
// yaml/yml/txt/json/xml/...), so passphrase.md, auth.txt,
// credentials.ps1 and a root token.fish are dumps, not
// source. Round 31: pin/cvv/psk/session/cookie/key/seed/
// bearer/shadow join the bare stems (pin.md, session.css,
// key.md are dumps; cookie-consent.css, keyboard.txt stay
// citable). One design-token exception, widened: token/
// tokens with a design prefix (design/my/brand/color/
// spacing/theme/ui/style/font/typography/layout) on
// .css/.scss/.sass/.less (plus a .css.map tail) is a
// design-token stylesheet (tokens.sass, my-tokens.css,
// spacing-tokens.scss, tokens.css.map), never a credential;
// credentials.scss stays secret. A bare
// password.html/credentials.html likewise stays secret: a
// suffixed login page (password-login.html, and the
// forgot-/reset-/change-password.html kin) is citable, the
// bare stem is a saved dump. Percent-encoded spellings are
// judged decoded in isSecretCitationPath. Lowercase run-on suffixes (passwordtext,
// passworddump, passwordinfo, secretplain, keydump,
// tokenfile, keytext) and code/link stems (passcode,
// mfaCode, smsCode, magicLink, verificationLink, passkey,
// authenticatorCode, securityAnswer) are secret-named the
// same way; secretary/keyboard/monkey/tokenizer stay citable.
const SOURCE_EXTS = 'js|mjs|cjs|jsx|ts|tsx|mts|cts|vue|svelte|' +
  'astro|mdx|html|htm|css|scss|sass|less|md|markdown|py|pyi|pyw|' +
  'rb|go|java|php|asp|aspx|rs|cs|kt|kts|scala|fs|c|h|cpp|cc|hpp|swift|' +
  'sh|bash|zsh|fish|ex|exs|erl|hrl|lua|pl|pm|hs|ml|dart|' +
  'groovy|clj|cljs|sql|sol|vb|r|jl|nim|zig|proto|graphql|' +
  'coffee|litcoffee|ps1|psm1|bat|cmd|m|mm|v|sv|cr|elm|hx|' +
  'move|prisma|nix|ejs|erb|jsp|tcl|d|pas|rkt|el|awk|hbs|pug|' +
  'styl|purs|lean|f90|asm|scm|lisp|cl|vim|jinja2|mustache|twig|' +
  'liquid|njk|idr|vhd|ada|cairo|gleam|agda|wat|cob|fe|odin|' +
  'pony|roc|thy';
// Bare secret stem on a document/data extension (see above).
// Round 32 design-token exception, exact tails only: a
// stylesheet token file (design/my/brand/color/spacing/
// theme/ui/style/font/typography/layout/app/base/core/
// global/semantic/component/palette/auth prefix, .css/
// .scss/.sass/.less, optional .map) and a design-token
// data file (tokens/design-tokens/theme-tokens on
// .json/.yaml/.yml/.toml) are citable; any further tail
// (tokens.css.txt, my-tokens.css.bak,
// design-tokens.scss.old, tokens.less.txt,
// tokens.css.map.txt) is tail laundering and stays secret.
const DESIGN_TOKEN_EXCEPTION =
  '(?!(?:(?:design|my|brand|colou?r|spacing|theme|ui|' +
  'style|font|typography|layout|app|base|core|global|' +
  'semantic|component|palette|auth)[_-])?tokens?\\.' +
  '(?:css|scss|sass|less|stylus|postcss)(?:\\.map)?$)' +
  '(?!(?:(?:design|theme|my|brand|colou?r)[_-])?tokens\\.' +
  '(?:json|ya?ml|toml)$)';
const BARE_STEM_DATA = DESIGN_TOKEN_EXCEPTION +
  // Round 34: a *-code stem on a document/data extension
  // is a credential dump (backup-code.md, auth-code.md,
  // session-code.md, secret-code.md), whatever the prefix;
  // only the benign code nouns (error/status/source/http/
  // exit/response/zip/postal/area/country/language/
  // currency/color/qr/bar-code) stay citable documents.
  '(?!(?:.*[._-])?(?:error|status|source|http|exit|' +
  'response|zip|postal|area|country|language|currency|' +
  'colou?r|qr|bar)[_-]codes?\\.)' +
  '(?!(?:forgot|reset|change|login|signin|enter|create|' +
  'set|update|confirm|new|recover|recovery)[_-]passwords?' +
  '\\.(?:html?|aspx?)$)' +
  '(?!(?:signup[_-]auth|auth[_-]login)\\.html?$)' +
  '(.*[._-])?(credentials?|passwords?|secrets?|tokens?|' +
  'api[_-]?keys?|apikeys?|passwd|htpasswd|private[_-]?keys?|' +
  'access[_-]?tokens?|auth[_-]?tokens?|client[_-]?secrets?|' +
  'session[_-]?keys?|passkeys?|passphrases?|mnemonics?|' +
  'wallets?|otp|jwt|magic[_-]?links?|recovery[_-]?codes?|' +
  'seed[_-]?phrases?|auth|pin|cvv|psk|sessions?|cookies?|' +
  'keys?|seed|bearer|shadow|totp|mfa|2fa|passcodes?|' +
  'private|salt|signing[_-]?keys?|encryption[_-]?keys?|' +
  'master[_-]?keys?|auth[_-]?keys?|key[_-]?pairs?|' +
  'ssh[_-]?keys?|deploy[_-]?keys?|' +
  '(?:[a-z0-9]+[_-])?codes?)\\.' +
  '(md|mdx|markdown|html|htm|css|scss|sass|less|sql|sh|bash|' +
  'zsh|fish|ps1|psm1|bat|cmd|txt|json|ya?ml|xml|toml|ini|cfg|' +
  'conf|properties|rst|adoc|bak|old|orig|log|csv|tsv|zip|' +
  // Round 34 data tails: auth.dist / auth.sqlite3 (and
  // dump/ndjson/jsonl kin) are data dumps like auth.db.
  'tar|gz|config|db|sqlite|sqlite3|dist|dump|ndjson|' +
  'jsonl|asp|aspx)' +
  '([._-].*)?';
// Node 22 has no regex modifier groups ((?-i:...)), but engines
// promise >=22. caseExactRegExp compiles a pattern written for the
// i flag with (?-i:...) exact-case islands: letters outside an
// island expand to both cases, island content stays verbatim, and
// the result needs no i flag. Semantics match the modifier form.
function caseExactRegExp(pattern, flags) {
  let out = '';
  let inClass = false;
  let exactDepth = 0;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '\\') { out += ch + (pattern[i + 1] || ''); i += 1; continue; }
    if (exactDepth > 0) {
      if (ch === '(') exactDepth += 1;
      else if (ch === ')') exactDepth -= 1;
      out += ch; continue;
    }
    if (!inClass && pattern.startsWith('(?-i:', i)) {
      out += '(?:'; exactDepth = 1; i += 4; continue;
    }
    if (!inClass && ch === '(' && pattern[i + 1] === '?') {
      // Group syntax (?: (?= (?! (?<= (?<! (?<name> — copy verbatim
      // through the syntax chars / group name.
      let j = i + 2;
      if (pattern[j] === '<' && pattern[j + 1] !== '=' && pattern[j + 1] !== '!') {
        while (j < pattern.length && pattern[j] !== '>') j += 1;
        j += 1;
      } else {
        while (j < pattern.length && ':!=<'.includes(pattern[j])) j += 1;
      }
      out += pattern.slice(i, j); i = j - 1; continue;
    }
    if (ch === '[' && !inClass) { inClass = true; out += ch; continue; }
    if (ch === ']' && inClass) { inClass = false; out += ch; continue; }
    if (inClass) {
      if (pattern.startsWith('a-z', i)) { out += 'a-zA-Z'; i += 2; continue; }
      if (pattern.startsWith('A-Z', i)) { out += 'A-Za-z'; i += 2; continue; }
      if (/[a-zA-Z]/.test(ch) && pattern[i - 1] !== '-' && pattern[i + 1] !== '-') {
        out += ch.toLowerCase() + ch.toUpperCase(); continue;
      }
      out += ch; continue;
    }
    if (/[a-zA-Z]/.test(ch)) {
      out += '[' + ch.toLowerCase() + ch.toUpperCase() + ']'; continue;
    }
    out += ch;
  }
  return new RegExp(out, flags);
}

const SECRET_NAME = caseExactRegExp(
  '^\\s*' + DESIGN_TOKEN_EXCEPTION +
  "(" + BARE_STEM_DATA + "|\\.env([._-].*)?|.*\\.env([._-].*)?|\\.envrc.*|\\.npmrc.*|[._]?netrc.*|\\.git-credentials.*|\\.pypirc.*|(.*[._-])?auth\\.json.*|id_(rsa|ed25519|ecdsa|dsa)([._-].*)?|.*(credentials?|secrets?|tokens?|passwords?|passwd|htpasswd|top[_-]?secrets?|client[_-]?secrets?|service[_-]?accounts?|private[_-]?keys?|api[_-]?keys?|apikeys?|signing[_-]?keys?|access[_-]?keys?|encryption[_-]?keys?|secret[_-]?keys?|service[_-]?account[_-]?keys?|auth[_-]?keys?|auth[_-]?(?:value|data|creds|store)|master[_-]?keys?|session[_-]?keys?|jwt[_-]?keys?|wallet|mnemonic|seed[_-]?phrase|recovery[_-]?phrase|passphrase|ssh[_-]?key|deploy[_-]?key|key[_-]?pair|session[_-]?id|cookie[_-]?jar|auth[_-]?codes?|verification[_-]?codes?|security[_-]?codes?|access[_-]?codes?|login[_-]?codes?|pass[_-]?codes?|mfa[_-]?codes?|2fa[_-]?codes?|totp[_-]?codes?|two[_-]?factor[_-]?codes?|sms[_-]?codes?|email[_-]?codes?|reset[_-]?codes?|confirmation[_-]?codes?|device[_-]?codes?|pairing[_-]?codes?|invite[_-]?codes?|activation[_-]?codes?|unlock[_-]?codes?|magic[_-]?links?|(verification|login|reset|invite|one[_-]?time)[_-]?links?|authenticator[_-]?codes?|phone[_-]?codes?|passkeys?|security[_-]?answers?|one[_-]?time[_-]?codes?|otp[_-]?codes?|otp|pin|cvv|jwt|psk|pre[_-]?shared[_-]?keys?|hmac[_-]?keys?)(?:[_-]?(?:value|hash|data|id|cookie|jar|token|key|secret|phrase|code|link|material|text|string|content|raw|backup|file|store|dump|info|details|detail|list|plain|full)|(?-i:[A-Z])[A-Za-z0-9]*)*\\d*(?!.*\\." +
  '(?:' + SOURCE_EXTS + ')' +
  "~*$)([._-].*)?|(.*[._-])?(keys?|seed|bearer|cookies?|sessions?|shadow|gshadow)(?:[_-]?(?:value|hash|data|id|cookie|jar|token|key|secret|phrase|code|link|material|text|string|content|raw|backup|file|store|dump|info|details|detail|list|plain|full)|(?-i:[A-Z])[A-Za-z0-9]*)*\\d*(?!.*\\." +
  '(?:' + SOURCE_EXTS + ')' +
  "~*$)([._-].*)?|(.*[._-])?kubeconfig.*|\\.vault-token.*|firebase-adminsdk.*|.*\\.tfstate([._-].*)?|(.*[._-])?keytab([._-].*)?|\\.htpasswd.*|\\.dockercfg.*|service-account.*|.*\\.(pem|p12|pfx|keystore|jks|kdbx|ppk|tfvars)([._-].*)?|(.*[._-])?pgpass([._-].*)?|(.*[._-])?authinfo([._-].*)?|.*\\.ovpn([._-].*)?|.*(recovery|backup)[_-]?codes?(?:[_-]?(?:value|hash|data|id|material|text|string|content|raw|backup|file|store)|(?-i:[A-Z])[A-Za-z0-9]*)*\\d*(?!.*\\." +
  '(?:' + SOURCE_EXTS + ')' +
  "~*$)([._-].*)?|.*\\.keyring([._-].*)?|(.*[._-])?keystore\\d*(?!.*\\." +
  '(?:' + SOURCE_EXTS + ')' +
  "$)([._-].*)?|logins\\.json.*|(.*[._-])?my\\.cnf.*|[._](curlrc|wgetrc|s3cfg|terraformrc).*|(.*[._-])?pg_service\\.conf.*|(wg\\d+|wireguard)\\.conf.*|wg\\d+(?!.*\\." +
  '(?:' + SOURCE_EXTS + ')' +
  "$)([._-].*)?|.*\\.key($|\\.(?!" +
  '(?:' + SOURCE_EXTS + ')' +
  "$).*))~*\\s*(?::.*)?$", '');

// Control, bidi-override, zero-width and Unicode tag characters:
// invisible text that can hide instructions or spoof identifiers.
// One set for every checker. The invisible class is the whole
// Unicode Cf (format) category — U+206A-206F, U+FFF9-FFFB,
// U+1BCA0, U+070F, U+0890, U+08E2, tags, bidi controls — plus
// non-Cf fillers (U+061D, U+115F/1160, U+180E, U+2800, U+3164,
// U+FFA0), MINUS the legit joiners ZWNJ/ZWJ (U+200C/U+200D),
// which Persian/Arabic-script names and emoji sequences need:
// a field carrying them is text, not spoofing. Judgement
// folding (foldConfusables) strips joiners too, so a qualifier
// spelled with one still judges as the word it reads as; the
// stored text is never rewritten.
const CONTROL_OR_BIDI = new RegExp(
  '[\\u0000-\\u001f\\u007f-\\u009f\\u061d\\u115f\\u1160' +
  '\\u180e\\u2800\\u3164\\uffa0]|(?![\\u200c\\u200d])\\p{Cf}',
  'u');
// Invisible characters stripped before judgement (joiners
// included: "pend\u200ding" is "pending").
const INVISIBLE_STRIP =
  /[\p{Cf}\u061d\u115f\u1160\u180e\u2800\u3164\uffa0]/gu;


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
  // Sibling morphology (round 28): discontinue/dissolve/
  // vacate/abolish/eliminate/extinguish families, single-l
  // cancelation(s), deprecate/retire/sunsetting, freeze/
  // halt/stop/kill/scrap/shelve/parking, disapprove/
  // unapproved/unratified/unendorsed, questioning/doubting,
  // archive/obsolescence, erroneous/mistake/error.
  'discontinue', 'discontinues', 'discontinuing',
  'discontinued', 'discontinuation', 'discontinuations',
  'dissolve', 'dissolves', 'dissolving', 'dissolved',
  'dissolution', 'dissolutions', 'vacate', 'vacates',
  'vacating', 'vacated', 'abolish', 'abolishes',
  'abolishing', 'abolished', 'abolition', 'abolitions',
  'eliminate', 'eliminates', 'eliminating', 'eliminated',
  'elimination', 'extinguish', 'extinguishes',
  'extinguishing', 'extinguished', 'cancelation',
  'cancelations', 'deprecate', 'deprecates', 'deprecating',
  'deprecation', 'deprecations', 'retire', 'retires',
  'retiring', 'retirement', 'retirements', 'sunsetting',
  'freeze', 'freezes', 'freezing', 'halt', 'halts',
  'halting', 'stop', 'stops', 'stopping', 'kill', 'kills',
  'killing', 'scrap', 'scraps', 'scrapping', 'shelve',
  'shelves', 'shelving', 'park', 'parks', 'parking',
  'disapprove', 'disapproves', 'disapproving',
  'disapproved', 'disapproval', 'unapproved',
  'unratified', 'unendorsed', 'questioning', 'doubting',
  'archive', 'archives', 'archiving', 'obsolescence',
  'erroneous', 'mistake', 'mistakes', 'error', 'errors',
  'rolling', 'rolls', 'shutting', 'shuts', 'wound',
  // Round 29 morphology: errors, froze, discontinuance,
  // vacatur, abolishment, extinguishment, disapprovals,
  // doubted, obsolescent (and their plurals/siblings).
  // "entered"/"relying" are NOT revocations alone ("data
  // entered", "relying on guard" are benign fragments);
  // they revoke only inside phrases (entered in error,
  // stop relying) via QUALIFIER_PHRASES / the error/stop
  // tokens those phrases carry.
  'froze', 'discontinuance', 'discontinuances', 'vacatur',
  'vacaturs', 'abolishment', 'abolishments',
  'extinguishment', 'extinguishments', 'disapprovals',
  'doubted', 'obsolescent',
  // Round 31 revocation morphology: decommission/descope/
  // backburner/deprioritize/grandfather families, plus
  // "old" — an old claim noun disposed of ("old approvals
  // purged") is a superseded claim, while a benign old-
  // artifact clause ("old sessions terminated") is stripped
  // as a trailing lifecycle fact before qualifier scans.
  'decommission', 'decommissions', 'decommissioning',
  'decommissioned', 'descope', 'descopes', 'descoping',
  'descoped', 'backburner', 'backburners',
  'deprioritize', 'deprioritizes', 'deprioritizing',
  'deprioritized', 'deprioritise', 'deprioritises',
  'deprioritising', 'deprioritised', 'grandfather',
  'grandfathers', 'grandfathering', 'grandfathered', 'old',
  'unattested',
  // Round 32 scope states: mothballed/dormant/inactive
  // scopes and confirmations revoke like decommissioned.
  'mothballed', 'dormant', 'inactive',
  // Round 33 scope states: quarantined/hibernating/bare
  // caretaker/unmaintained/unsupported/readonly (the
  // run-on spelling of read-only) revoke likewise.
  'quarantined', 'hibernating', 'caretaker',
  'unmaintained', 'unsupported', 'readonly',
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
  // Round 43 uncertain qualifiers: an unknown/unsure/
  // dubious/questionable/suspect/suspicious or
  // unauthorized/unvalidated claim confirms nothing,
  // wherever the token sits in the window.
  'unknown', 'unsure', 'dubious', 'questionable',
  'suspect', 'suspicious', 'unauthorized',
  'unauthorised', 'unvalidated',
  ...REVOKED_QUALIFIERS,
]);
// Illustrative / not-yet-real qualifier family (round
// 43), ONE list for confirmation adjacency, heading
// qualifiers, and angle-tag qualifiers in
// security-model.js: counterfeit/synthetic/artificial/
// forged/spoofed/mocked/stub/fixture/seed/beta/alpha/
// pilot/poc/experimental/throwaway/disposable/
// ephemeral/stopgap/sham/bogus/workaround and their
// morphology/kin (imitation/replica/clone/ersatz/phony/
// faux/pseudo/makeshift/one-off/scaffold/prerelease/
// exploratory) mark a claim or heading as not live
// policy when they qualify it, in either order.
const ILLUSTRATIVE_QUALIFIERS = [
  'counterfeit', 'counterfeits', 'counterfeited',
  'counterfeiting', 'synthetic', 'synthetics',
  'artificial', 'forged', 'forging', 'forgery',
  'spoofed', 'spoofing', 'spoof', 'mocked', 'mocking',
  'stub', 'stubs', 'stubbed', 'fixture', 'fixtures',
  'seed', 'seeds', 'seeded', 'beta', 'alpha', 'pilot',
  'pilots', 'piloted', 'piloting', 'poc',
  'experimental', 'experiment', 'experiments',
  'throwaway', 'throw-away', 'disposable',
  'ephemeral', 'stopgap', 'stop-gap', 'sham', 'shams',
  'bogus', 'workaround', 'workarounds', 'imitation',
  'imitated', 'replica', 'replicated', 'clone',
  'cloned', 'ersatz', 'phony', 'faux', 'pseudo',
  'makeshift', 'one-off', 'oneoff', 'single-use',
  'scaffold', 'scaffolding', 'prerelease',
  'pre-release', 'exploratory', 'incubating',
  'notional', 'speculative', 'conjectural',
  'unauthenticated',
  // Round 44 qualifier-adjective morphology: the
  // alleged/apparent/ostensible/nominal/purported/
  // supposed/presumed/reported/reputed/seeming/
  // theoretical family (a claim that is only said to
  // be so), the virtual/quasi/titular/unofficial/
  // informal/illegitimate/indeterminate/lookalike/
  // make-believe/rehearsal/iffy/sketchy family (a
  // claim that is not really so), and the pretend/
  // simulation/temporary/unverified/disputed/
  // deleted/killed heading family, each with its
  // -ly/-s/-ing/-ed siblings, qualify a confirmation
  // or heading in either order like the families
  // above.
  'alleged', 'allegedly', 'allegation', 'allegations',
  'apparent', 'apparently', 'ostensible', 'ostensibly',
  'nominal', 'nominally', 'purported', 'purportedly',
  'supposed', 'supposedly', 'presumed', 'presumably',
  'presumptive', 'presumptively', 'reported',
  'reportedly', 'reputed', 'reputedly', 'seeming',
  'seemingly', 'theoretical', 'theoretically',
  'virtual', 'virtually', 'quasi', 'titular',
  'unofficial', 'unofficially', 'informal',
  'informally', 'illegitimate', 'illegitimately',
  'indeterminate', 'indeterminately', 'lookalike',
  'lookalikes', 'look-alike', 'look-alikes',
  'make-believe', 'makebelieve', 'rehearsal',
  'rehearsals', 'iffy', 'sketchy', 'pretend',
  'pretended', 'pretending', 'pretends', 'simulation',
  'simulations', 'temporary', 'temporarily',
  'unverified', 'disputed', 'disputing', 'deleted',
  'killed',
];
// Scope-state phrases, generated (round 34): every
// in/under permutation of every state noun binds alike
// (in upkeep / under upkeep / in servicing / under
// servicing / in repair / under repair / in overhaul /
// under overhaul / in mothball / under mothballs /
// in maintenance / under maintenance), so one listed
// preposition cannot leave its sibling scope covering.
// security-model's sentence revocation consumes this same
// generated set, never a hand-copied subset.
const SCOPE_STATE_PHRASES = [];
for (const prep of ['in', 'under']) {
  for (const state of ['maintenance', 'upkeep',
    'servicing', 'repair', 'overhaul', 'mothball',
    'mothballs']) {
    SCOPE_STATE_PHRASES.push([prep, state]);
  }
}
SCOPE_STATE_PHRASES.push(['maintenance', 'mode'],
  ['maintenance', 'window'], ['cold', 'storage'],
  ['caretaker', 'mode'], ['on', 'ice'], ['back', 'burner'],
  ['closing', 'down'], ['closed', 'down']);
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
  ['rolling', 'back'], ['rolls', 'back'], ['roll', 'back'],
  ['shutting', 'down'], ['shuts', 'down'],
  ['wound', 'down'], ['wind', 'down'], ['winding', 'down'],
  ['entered', 'by', 'mistake'], ['created', 'in', 'error'],
  ['filed', 'in', 'error'], ['a', 'mistake'],
  ['stop', 'relying'],
  ['read', 'only'],
  // Scope states (rounds 31-34, generated above):
  // closing/closed down, maintenance mode/window, on
  // ice, back burner, caretaker mode, cold storage, and
  // every in/under state permutation.
  ...SCOPE_STATE_PHRASES,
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
  // Claim synonyms: a revocation modifying one of these is
  // a revocation of the claim itself, however benign the
  // trailing verb ("revoked authorization documented",
  // "stale control checked", "invalid guard verified",
  // "removed protection tested", "expired endorsement
  // listed") — the clause must not be stripped.
  'authorization', 'authorisation', 'permission',
  'permissions', 'consent', 'agreement', 'agreements',
  'policy', 'policies', 'control', 'controls', 'guard',
  'guards', 'protection', 'protections', 'entitlement',
  'entitlements', 'sanction', 'sanctions', 'mandate',
  'mandates', 'endorsement', 'endorsements', 'credential',
  'credentials', 'access', 'license', 'licence',
  'certificate', 'certificates', 'token', 'tokens',
  'session', 'sessions', 'waiver', 'waivers', 'exception',
  'exceptions', 'account', 'accounts',
  // Round 29 claim synonyms: clearance (incl. "security
  // clearance"), attestation, assurance, guarantee, ruling,
  // determination, safeguard, privilege, immunity, warranty,
  // membership, key, password, user, role, verdict, grant.
  'clearance', 'attestation', 'assurance', 'guarantee',
  'ruling', 'determination', 'safeguard', 'privilege',
  'immunity', 'warranty', 'membership', 'key', 'password',
  'user', 'role', 'verdict', 'grant',
  // Round 31 abstract claim nouns: disposing of a
  // ratification/certification/undertaking/dispensation/
  // accreditation/charter/covenant (or its records) is
  // disposing of the claim itself, not an artifact.
  'ratification', 'certification', 'undertaking',
  'dispensation', 'accreditation', 'charter', 'covenant',
  // Round 32 abstract claim nouns: disposing of a
  // warrant/exemption/approbation/blessing is disposing
  // of the claim itself.
  'warrant', 'exemption', 'approbation', 'blessing',
  // Round 33: disposing of a concession is disposing of
  // the claim itself, like a warrant/sanction/dispensation.
  'concession',
  // Round 34: clemency nouns alike — "revoked pardon/
  // indulgence/amnesty/reprieve/clemency/stay purged"
  // disposes of the claim, never a routine artifact
  // ("expired sessions purged" stays a lifecycle fact).
  'pardon', 'indulgence', 'amnesty', 'reprieve',
  'clemency', 'stay',
]);
// Plurals of every claim noun are claim nouns too ("revoked
// approvals/decisions/findings/files/paths/reviews/signoffs/
// scopes/statuses/claims/risks/dispositions/confirmations/
// authorizations documented" launders exactly like the
// singular): derive them, never list them by hand.
for (const noun of [...CLAIM_NOUNS]) {
  if (['it', 'this', 'that'].includes(noun)) continue;
  CLAIM_NOUNS.add(/[^aeiou]y$/.test(noun)
    ? noun.slice(0, -1) + 'ies'
    : /(?:s|x|z|ch|sh)$/.test(noun) ? noun + 'es'
      : noun + 's');
}
const BENIGN_CLAUSE_VERBS = new Set([
  'checked', 'tested', 'verified', 'removed', 'handled',
  'reviewed', 'inspected', 'audited', 'assessed',
  'evaluated', 'proven', 'deleted',
  'documented', 'noted', 'recorded', 'tracked', 'listed',
  'passed', 'disabled', 'migrated', 'replaced', 'fixed',
  'purged', 'addressed', 'cleared', 'patched', 'resolved',
  'updated', 'rotated', 'blocked', 'enforced', 'closed',
  // Terminal/functional predicates for non-claim nouns:
  // "deprecated API endpoints retired", "stale cache entries
  // expired", "expiry handling logic works", "denial paths
  // return forbidden".
  'retired', 'expired', 'works', 'return', 'returns',
  'rejected', 'destroyed', 'wiped',
  // Routine lifecycle predicates (round 30): "stale cache
  // entries are evicted hourly", "denied requests logged
  // for audit", "old sessions terminated after timeout".
  'evicted', 'logged', 'terminated',
]);
// Disposal verbs: the ONLY predicates that make a clause
// about a CLAIM noun benign. "Expired sessions purged",
// "revoked tokens purged", "invalid credentials rejected"
// describe destroying the revoked artifacts — a trailing
// fact. Weak reporting verbs (documented/noted/recorded/
// tracked/listed/checked/verified/tested) merely report the
// revoked claim, so "revoked approvals documented" is the
// revocation itself wearing a benign costume and must not
// be stripped. Expired/retired are not disposal: "stale
// control expired" is a revocation, not a cleanup.
const DISPOSAL_VERBS = new Set([
  'purged', 'rejected', 'removed', 'deleted', 'destroyed',
  'wiped', 'cleared',
]);
// Round 30: disposal laundering through ABSTRACT claim
// nouns is still a revocation — "revoked approvals purged",
// "revoked decision deleted", "expired coverage purged",
// "withdrawn consent removed", "invalid confirmation
// destroyed" dispose of the claim itself, not of an
// artifact. Only a concrete artifact head (sessions,
// tokens, credentials, keys, passwords, certificates,
// cookies, cache) makes a disposal/routine predicate a
// trailing lifecycle fact ("expired sessions purged",
// "stale tokens rotated weekly", "old sessions terminated
// after timeout"); an abstract head (approval, decision,
// coverage, consent, confirmation, control, guard, ...)
// never does, however terminal the verb.
const CONCRETE_ARTIFACTS = new Set([
  'session', 'sessions', 'token', 'tokens', 'credential',
  'credentials', 'key', 'keys', 'password', 'passwords',
  'certificate', 'certificates', 'cookie', 'cookies',
  'cache', 'secret', 'secrets',
  // Round 31 routine heads: expired grants purged, revoked
  // permissions removed, expired files deleted are lifecycle
  // disposal of artifacts, like sessions/tokens.
  'grant', 'grants', 'permission', 'permissions',
  'file', 'files',
]);
// "Old" + a grant/permission/file disposed of reads as a
// superseded claim ("old grants purged" revokes), unlike
// old sessions/tokens/credentials terminated/purged, which
// stay routine. Only the original concrete heads are
// routine under "old".
const OLD_ROUTINE_ARTIFACTS = new Set([
  'session', 'sessions', 'token', 'tokens', 'credential',
  'credentials', 'key', 'keys', 'password', 'passwords',
  'certificate', 'certificates', 'cookie', 'cookies',
  'cache', 'secret', 'secrets',
]);
const ROUTINE_VERBS = new Set([
  ...DISPOSAL_VERBS, 'rotated', 'evicted', 'terminated',
  'logged',
]);
// Length of the benign clause starting at tokens[at], or 0.
// The noun phrase may be multi-word ("deprecated API
// endpoints removed", "stale cache entries checked",
// "expiry handling logic verified", "denial path tests
// passed"): 1-3 noun tokens, none a qualifier, an optional
// prepositional phrase ("endpoints in v1 removed"), an
// optional copula chain/adverb ("was fully removed", "are
// being removed"), then a benign verb. A claim-noun head
// needs a disposal verb (DISPOSAL_VERBS above).
function benignClauseLength(tokens, at) {
  const modifier = tokens[at];
  // "old" is a routine-lifecycle modifier, not a qualifier:
  // "old sessions terminated after timeout" is a trailing
  // fact; the claim-head rules below still bind it.
  if (!modifier || (!QUALIFIER_NEGATIONS.has(modifier) &&
      modifier !== 'old')) return 0;
  const stop = ['of', 'the', 'a', 'an', 'to', 'in', 'on',
    'for', 'and', 'or', 'with', 'by', 'at', 'from', 'as'];
  for (let nouns = 1; nouns <= 3; nouns += 1) {
    const phrase = tokens.slice(at + 1, at + 1 + nouns);
    if (phrase.length < nouns) return 0;
    const head = phrase[phrase.length - 1];
    const claimAt = phrase.findIndex((noun) =>
      CLAIM_NOUNS.has(noun));
    const bad = phrase.some((noun) =>
      QUALIFIER_NEGATIONS.has(noun) || stop.includes(noun) ||
      BENIGN_CLAUSE_VERBS.has(noun));
    if (bad) continue;
    // A claim noun anywhere but the head ("revoked approval
    // records documented", "revoked ratification records
    // purged") is laundering through a wrapper noun: never
    // benign. The one compound exception is a concrete
    // artifact head ("expired access/session/grant tokens
    // purged"): the claim noun modifies the artifact being
    // disposed of. A claim head is benign only with a
    // routine verb, or as functional path behaviour
    // ("denial paths tested/return forbidden").
    const wrapperClaim = claimAt !== -1 &&
      claimAt !== phrase.length - 1 &&
      !(phrase[claimAt] === 'path' &&
        claimAt < phrase.length - 1);
    if (wrapperClaim && !CONCRETE_ARTIFACTS.has(head)) {
      return 0;
    }
    let verbAt = at + 1 + nouns;
    // Optional prepositional phrase: "deprecated API
    // endpoints in v1 removed", "stale cache entries in
    // redis checked".
    if (['in', 'on', 'at', 'from'].includes(tokens[verbAt]) &&
        tokens[verbAt + 1] &&
        !QUALIFIER_NEGATIONS.has(tokens[verbAt + 1]) &&
        !CLAIM_NOUNS.has(tokens[verbAt + 1])) {
      verbAt += 2;
      if (tokens[verbAt] &&
          !BENIGN_CLAUSE_VERBS.has(tokens[verbAt]) &&
          !['is', 'was', 'are', 'were', 'has', 'have', 'been',
            'being'].includes(tokens[verbAt]) &&
          !QUALIFIER_NEGATIONS.has(tokens[verbAt])) {
        verbAt += 1;
      }
    }
    // Optional copula chain + adverb: "deprecated API was
    // fully removed", "deprecated API endpoints are being
    // removed".
    while (['is', 'was', 'are', 'were', 'has', 'have', 'been',
      'being'].includes(tokens[verbAt])) {
      verbAt += 1;
    }
    if (/^[a-z]+ly$/.test(tokens[verbAt] || '')) verbAt += 1;
    const verb = tokens[verbAt];
    if (!BENIGN_CLAUSE_VERBS.has(verb)) continue;
    if (CLAIM_NOUNS.has(head)) {
      const functionalPath =
        ['denial', 'withdrawal', 'expiry', 'expiration']
          .includes(modifier) &&
        ['path', 'paths'].includes(head);
      const concreteRoutine =
        (modifier === 'old'
          ? OLD_ROUTINE_ARTIFACTS.has(head)
          : CONCRETE_ARTIFACTS.has(head)) &&
        ROUTINE_VERBS.has(verb);
      if (wrapperClaim && !concreteRoutine) return 0;
      if (!functionalPath && !concreteRoutine) continue;
    }
    let length = verbAt - at + 1;
    // "denial paths return forbidden": the result word is
    // part of the benign predicate, not a revocation.
    if (['return', 'returns'].includes(verb) &&
        ['forbidden', 'denied', 'blocked', 'rejected']
          .includes(tokens[verbAt + 1])) {
      length += 1;
    }
    // Routine adjuncts are part of the benign predicate:
    // "rotated weekly", "evicted hourly", "terminated after
    // timeout", "logged for audit". The adjunct object must
    // not itself be a qualifier or claim noun, so "purged
    // after approval revoked" still leaves the revocation.
    const afterVerb = tokens[at + length];
    if (['weekly', 'hourly', 'daily', 'monthly',
        'regularly', 'automatically'].includes(afterVerb)) {
      length += 1;
    } else if (['after', 'for', 'per', 'every']
        .includes(afterVerb) && tokens[at + length + 1] &&
        !QUALIFIER_NEGATIONS.has(tokens[at + length + 1]) &&
        !CLAIM_NOUNS.has(tokens[at + length + 1])) {
      length += 2;
    }
    return length;
  }
  return 0;
}
// Tokens with benign trailing clauses removed, so qualifier
// scans judge the claim, not the trailing fact.
function stripBenignClauses(tokens) {
  const out = [];
  for (let at = 0; at < tokens.length; at += 1) {
    // Functional guard predicate: "the guard denies
    // cross-tenant reads" — guard/control/protection as
    // subject of an active denial verb is the control
    // working, not a revocation (modifier position still
    // revokes: "invalid guard verified"). Drop the pair so
    // qualifier scans judge the claim, not the guard.
    if (['guard', 'guards', 'control', 'controls',
        'protection', 'safeguard', 'safeguards']
        .includes(tokens[at]) &&
        ['denies', 'deny', 'rejects', 'forbids']
        .includes(tokens[at + 1])) {
      at += 1;
      continue;
    }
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

// Negation glyphs, judged by shape family (round 42): the
// cross family (multiplication/cross marks), the ban /
// circle-slash family (no-entry, empty set, circled minus
// and kin), the dash family (hyphen through two/three-em
// dash, minus, set-minus), the not sign, and ANY base
// carrying a combining negation overlay (long/short solidus
// overlay, vertical-line overlay, reverse-solidus overlay,
// enclosing circle-backslash): a precomposed negated math
// sign decomposes to base + overlay under NFD, so preserving
// the overlay through foldConfusables below makes every
// such glyph negate without listing each code point.
// One helper for baseline scopeCovers and security-model
// exclusionScope, so the glyph vocabulary cannot drift.
// Round 43: the combining stroke overlays (U+0334 tilde
// overlay, U+0335/U+0336 short/long stroke overlay --
// the strikethrough spellings -- and U+20D3 short
// vertical line) join the solidus overlays: any base
// carrying one reads struck/negated (x\u0336, =\u0335,
// \u2208\u0336), and a word struck letter by letter
// (c\u0336o\u0336n\u0336firmed) is deleted text, not a
// confirmation. Preserved through foldConfusables below.
const NEGATION_OVERLAYS = new Set([
  '\u0334', '\u0335', '\u0336', '\u0337', '\u0338',
  '\u20d2', '\u20d3', '\u20e5', '\u20e6', '\u20eb',
  '\u20e0',
]);
// Round 43 glyph shape families: cross/saltire marks
// (\u2715-\u2718, \u274c, \u274e, \u2612, \u2613, \u2573,
// \u292b, \u292c, ballot-box X \u{1f5f4}-\u{1f5f7}),
// circled/squared times and minus (\u2297, \u2296,
// \u229d, \u22a0, \u229f, \u2a02, \u2a09, \u2a2f,
// \u2a30, \u2a31), circle/bar and squared-slash ban
// shapes (\u29b0-\u29bc, \u29c4, \u29c5, \u2298,
// \u2205, \u2300), ban/stop signs (\u26d4, \u26d2,
// \u{1f6ab}, \u{1f6ad}, \u{1f6af}, \u{1f6b1},
// \u{1f6b3}, \u{1f6b7}, \u{1f6c7}, \u{1f6d1}),
// erase/delete signs (\u2326, \u2327, \u232b, \u237b,
// \u2421), and the dash/minus family (\u2010-\u2015,
// \u2212, \u2796, \u2e3a, \u2e3b, \ufe58, \ufe63).
// Round 44 saltire/solidus/delete kin, by the same
// shape families: squared/circled saltire and
// circled X (\u26dd, \u2b59, \u2bbe), the delete
// symbol (\u2425, kin of \u2421), and the solidus
// operators (big solidus/reverse-solidus
// \u29f8/\u29f9 completing \u29f5-\u29f9, triple
// solidus \u2afb and double solidus \u2afd) negate
// attached, spaced, or bare like the crosses above.
const NEGATION_GLYPH_RE = new RegExp(
  '[!~^\\u00ac\\u00d7\\u2010\\u2011\\u2012\\u2013\\u2014' +
  '\\u2015\\u2212\\u2216\\u2205\\u2296\\u2297\\u2298\\u229d' +
  '\\u229f\\u22a0\\u2300\\u2326\\u2327\\u232b\\u233d\\u2349' +
  '\\u235c\\u237b\\u2421\\u2572\\u2573\\u2612\\u2613\\u26d2' +
  '\\u26d4\\u2715\\u2716\\u2717\\u2718\\u274c\\u274e\\u2796' +
  '\\u292b\\u292c\\u29b0-\\u29bc\\u29c4\\u29c5\\u29f5-\\u29f9' +
  '\\u26dd\\u2b59\\u2bbe\\u2425\\u2afb\\u2afd' +
  '\\u2a02\\u2a09\\u2a2f\\u2a30\\u2a31\\u2a38\\u2e3a' +
  '\\u2e3b\\ufe58\\ufe63\\u{1f5d9}\\u{1f5f4}-\\u{1f5f7}' +
  '\\u{1f6ab}\\u{1f6ad}\\u{1f6af}\\u{1f6b1}\\u{1f6b3}' +
  '\\u{1f6b7}\\u{1f6c7}\\u{1f6d1}]|' +
  '[\\u0334-\\u0338\\u20d2\\u20d3\\u20e0\\u20e5\\u20e6\\u20eb]',
  'u');
function hasNegationGlyph(cluster) {
  return NEGATION_GLYPH_RE.test(String(cluster || ''));
}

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
  // Round 44 complete Cyrillic lookalikes: \u043f
  // prints as n (u\u043fnknown), \u0438 as i
  // (pend\u0438ng), and the remaining lowercase
  // letters fold to the Latin shape they imitate
  // (\u0431 b, \u0433 r, \u0434 d, \u0436 x,
  // \u0437 e, \u0439 i, \u043b n, \u0444 o,
  // \u0446 u, \u0447 y, \u0448 w, \u0449 w,
  // \u044a b, \u044b b, \u044c b, \u044d e,
  // \u044e o, \u044f r) so no Cyrillic spelling of
  // a qualifier tokenizes as an unknown word.
  '\u0431': 'b', '\u0433': 'r', '\u0434': 'd',
  '\u0436': 'x', '\u0437': 'e', '\u0438': 'i',
  '\u0439': 'i', '\u043b': 'n', '\u043f': 'n',
  '\u0444': 'o', '\u0446': 'u', '\u0447': 'y',
  '\u0448': 'w', '\u0449': 'w', '\u044a': 'b',
  '\u044b': 'b', '\u044c': 'b', '\u044d': 'e',
  '\u044e': 'o', '\u044f': 'r', '\u0450': 'e',
  '\u0452': 'h', '\u0453': 'r', '\u0457': 'i',
  '\u045a': 'h', '\u045b': 'h', '\u045c': 'k',
  '\u045d': 'u', '\u045e': 'y', '\u045f': 'x',
  '\u04a9': 'h', '\u04bb': 'h', '\u04bd': 'h',
  '\u04bf': 'h', '\u04c8': 'h', '\u04ca': 'h',
  '\u04cc': 'h', '\u04ce': 'h', '\u04d5': 'a',
  '\u04e9': 'o', '\u04f9': 'e',
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K',
  '\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P',
  '\u0421': 'C', '\u0422': 'T', '\u0425': 'X', '\u0406': 'I',
  '\u0408': 'J', '\u0405': 'S',
  '\u0411': 'B', '\u0413': 'R', '\u0414': 'D',
  '\u0416': 'X', '\u0417': 'E', '\u0418': 'I',
  '\u0419': 'I', '\u041b': 'N', '\u041f': 'N',
  '\u0424': 'O', '\u0426': 'U', '\u0427': 'Y',
  '\u0428': 'W', '\u0429': 'W', '\u042a': 'B',
  '\u042b': 'B', '\u042c': 'B', '\u042d': 'E',
  '\u042e': 'O', '\u042f': 'R', '\u0400': 'E',
  '\u0402': 'H', '\u0403': 'R', '\u0407': 'I',
  '\u040a': 'H', '\u040b': 'H', '\u040c': 'K',
  '\u040d': 'U', '\u040e': 'Y', '\u040f': 'X',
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
  // IPA/phonetic vowel lookalikes (round 43): schwa and
  // turned-e print as e (p\u0259nding, p\u01ddnding),
  // turned/barred vowels as the vowel they imitate.
  '\u0259': 'e', '\u01dd': 'e', '\u0258': 'e',
  '\u025a': 'e', '\u025c': 'e', '\u025e': 'e',
  '\u0250': 'a', '\u0251': 'a', '\u0252': 'a',
  '\u0254': 'o', '\u0275': 'o', '\u0256': 'd',
  '\u0257': 'd', '\u025f': 'j', '\u0268': 'i',
  '\u026a': 'i', '\u026c': 'l', '\u026d': 'l',
  '\u026f': 'm', '\u0270': 'm', '\u0271': 'm',
  '\u0272': 'n', '\u0273': 'n', '\u0274': 'n',
  '\u0276': 'o', '\u0277': 'o', '\u0279': 'r',
  '\u027a': 'r', '\u027b': 'r', '\u027c': 'r',
  '\u027d': 'r', '\u027e': 'r', '\u027f': 'r',
  '\u0280': 'r', '\u0281': 'r', '\u0282': 's',
  '\u0283': 's', '\u0287': 't', '\u0288': 't',
  '\u0289': 'u', '\u028a': 'u', '\u028b': 'v',
  '\u028c': 'v', '\u028d': 'w', '\u028e': 'y',
  '\u028f': 'y', '\u0290': 'z', '\u0291': 'z',
  '\u0292': 'z', '\u0299': 'b', '\u029a': 'e',
  '\u029c': 'h', '\u029d': 'j', '\u029e': 'k',
  '\u029f': 'l', '\u02a0': 'q', '\u02a1': 'q',
  '\u018f': 'e', '\u0190': 'e', '\u019c': 'm',
  '\u01a6': 'r', '\u01a9': 's', '\u01ae': 't',
  '\u01b1': 'u', '\u01b2': 'v', '\u01b3': 'y',
  '\u01b8': 'z', '\u01bd': 't', '\u01c0': 'l',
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
  // Round 44 complete Cherokee lookalikes: \u13a6
  // prints as G (the pending spelling
  // \u13e2\u13ac\u13c1\u13a0\u13a5\u13c1\u13a6),
  // and the remaining syllabary glyphs that imitate
  // Latin capitals fold likewise, so no Cherokee
  // spelling of a qualifier evaporates.
  '\u13a1': 'R', '\u13a3': 'O', '\u13a4': 'U',
  '\u13a6': 'G', '\u13a7': 'G', '\u13a8': 'G',
  '\u13a9': 'Y', '\u13ab': 'G', '\u13ad': 'H',
  '\u13ae': 'H', '\u13af': 'H', '\u13b0': 'H',
  '\u13b1': 'H', '\u13b2': 'R', '\u13b3': 'W',
  '\u13b4': 'S', '\u13b5': 'S', '\u13b6': 'S',
  '\u13b8': 'M', '\u13b9': 'M', '\u13ba': 'M',
  '\u13bc': 'H', '\u13bd': 'H', '\u13bf': 'O',
  '\u13c2': 'H', '\u13c4': 'W', '\u13c5': 'W',
  '\u13c7': 'Q', '\u13c8': 'Q', '\u13c9': 'Q',
  '\u13ca': 'Q', '\u13cb': 'Q', '\u13cc': 'S',
  '\u13ce': 'S', '\u13cf': 'S', '\u13d0': 'S',
  '\u13d1': 'S', '\u13d3': 'R', '\u13d5': 'W',
  '\u13d6': 'W', '\u13d7': 'W', '\u13d8': 'W',
  '\u13db': 'V', '\u13dc': 'V', '\u13dd': 'V',
  '\u13e0': 'C', '\u13e1': 'C', '\u13e3': 'P',
  '\u13e4': 'P', '\u13e5': 'P', '\u13e6': 'P',
  '\u13e7': 'P', '\u13e8': 'P', '\u13e9': 'Y',
  '\u13ea': 'Y', '\u13eb': 'Y', '\u13ec': 'Y',
  '\u13ee': 'X', '\u13f0': 'Y', '\u13f1': 'Y',
  '\u13f2': 'Y', '\u13f3': 'Y', '\u13f5': 'B',
};
const CONFUSABLE_RE = new RegExp(
  '[\\u0400-\\u04ff' +
  '\\u03b1-\\u03c9\\u0391-\\u03a9\\u0131' +
  '\\u018f-\\u01c0\\u01dd\\u01eb\\u0250-\\u02a1' +
  '\\u1d00-\\u1d22\\ua730\\ua731' +
  '\\u0500\\u0501\\u13a0-\\u13fd\\uab70-\\uabbf' +
  // Enclosed-letter families (round 43), judged by
  // range: parenthesized (\u249c-\u24b5, \u{1f110}-
  // \u{1f129}), circled (\u24b6-\u24e9), squared /
  // negative-circled / negative-squared capitals
  // (\u{1f130}-\u{1f189}), and regional indicators
  // (\u{1f1e6}-\u{1f1ff}) fold to the letter they
  // enclose, like the circled/small-caps spellings
  // already did -- NFKC alone leaves parenthesized
  // letters as (p)(e)(n) fragments and the squared /
  // regional forms untouched, so a pending spelled
  // with them tokenized as unknown words.
  '\\u249c-\\u24e9\\u{1f110}-\\u{1f1ff}]', 'gu');
// Enclosed-letter range fold: the letter is the offset
// within its enclosed alphabet block.
function enclosedLetterFold(char) {
  const cp = char.codePointAt(0);
  const blocks = [
    [0x249C, 0x24B5, 'a'], [0x24B6, 0x24CF, 'A'],
    [0x24D0, 0x24E9, 'a'], [0x1F110, 0x1F129, 'A'],
    [0x1F130, 0x1F149, 'A'], [0x1F150, 0x1F169, 'A'],
    [0x1F170, 0x1F189, 'A'], [0x1F1E6, 0x1F1FF, 'a'],
  ];
  for (const [lo, hi, base] of blocks) {
    if (cp >= lo && cp <= hi) {
      return String.fromCharCode(
        base.charCodeAt(0) + cp - lo);
    }
  }
  return null;
}
function foldConfusables(value) {
  // Zero-width/invisible characters (U+200B joiner, U+180E
  // Mongolian vowel separator, bidi controls, tags) are
  // stripped, never space-broken: "pend\u200bing",
  // "pend\u180eing", "t\u200bbd", and "cred\u180eentials"
  // judge as the words they read as in every consumer
  // (qualifier, confirmation, owner, placeholder, secret
  // name), so an invisible character cannot launder a
  // qualifier or a placeholder owner.
  const stripped = String(value).replace(INVISIBLE_STRIP, '');
  // Map before NFKC too: NFKC decomposes some lookalikes
  // (ǫ -> o + ogonek) before the map could claim them.
  const map = (text) => text.replace(CONFUSABLE_RE,
    (char) => {
      // Cherokee small letters (U+AB70-ABBF) are the
      // lowercase forms of the syllabary capitals
      // (U+13A0-13EF) and fold through the same map.
      const cp = char.codePointAt(0);
      const capital = cp >= 0xAB70 && cp <= 0xABBF
        ? String.fromCodePoint(cp - 0xAB70 + 0x13A0)
        : char;
      return CONFUSABLES[capital] ||
        enclosedLetterFold(char) || char;
    });
  // Combining negation overlays survive accent stripping
  // (round 42): NFD decomposes a precomposed negated sign
  // to base + U+0338, and a hand-spelled base + overlay
  // reads negated too; stripping the overlay left the
  // positive base and the negation evaporated. Other
  // marks (accents) still strip. Private-use stand-ins
  // keep NFC from recomposing base + overlay and hiding
  // the overlay again.
  const overlays = [...NEGATION_OVERLAYS];
  return map(map(stripped).normalize('NFKC'))
    .normalize('NFD')
    .replace(/\p{M}/gu, (mark) => NEGATION_OVERLAYS.has(mark)
      ? String.fromCharCode(0xE010 + overlays.indexOf(mark))
      : '')
    .normalize('NFC')
    .replace(new RegExp('[\\uE010-\\u' +
      (0xE010 + overlays.length - 1).toString(16) + ']', 'g'),
      (standIn) => overlays[standIn.charCodeAt(0) - 0xE010]);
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
const PLACEHOLDER_ANYWHERE = new Set( // r37: fixme too
  ['todo', 'tbd', 'tba', 'tbc', 'xxx', 'xxxx', 'wip', 'fixme']);
// Placeholder stems that also reject with a numeric suffix
// (tbd123, pending2, wip3): the owner rule already knew these;
// evidence/reason text now shares the shape.
const PLACEHOLDER_NUMERIC = /^(?:tbd|tba|tbc|todo|pending|placeholder|unknown|wip|fixme|xxx+|test|sample|demo|mock|example|dummy|fictitious|specimen|blah|asdf|qwerty|fake|stub|foo|bar|baz|foobar|abc|xyz|unspecified|whatever|idk|dunno|someone|anyone|team|admin|root|user|zxcv|letmein|changeme|default|temp|temporary|uninspected|unexamined|unaudited|unassessed|unevaluated|unproven|unattested|unratified|unendorsed|unapproved|unpermitted|unconsented|unauthorized|unauthorised|nobody|noone|anybody|somebody|person|human|filler|wontfix|asap|someday|eventually|benign|harmless|minor|trivial|cosmetic|generic|standard|misc|backlog|queued|planned|scheduled|roadmap|poc|beta|alpha|internal|staging|sandbox|fixture|snapshot|baseline|allowlisted|suppressed|ignored|disabled|unused|historical|archived|obsolete|outdated|stale|expired|overdue|deprecated)\d+$/;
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
  'blank', 'empty', 'awaited', 'sample', 'unvalidated',
  // Round 31 un- attestation forms.
  'unattested', 'unratified', 'unendorsed', 'unauthorized',
  'unauthorised', 'unpermitted', 'unconsented', 'unapproved',
  'fixme', 'insert', 'details', 'lorem', 'blah', 'asdf',
  // Round 39 bare placeholder reasons.
  'demo', 'mock', 'illustrative', 'specimen', 'qwerty',
  'fictitious', 'exemplar', 'asdfasdf', 'test123',
  'sample123',
  // Round 40 bare placeholder reasons: test/fake/stub,
  // filler names (foo/bar/baz/foobar/abc/xyz), and the
  // absence words (nothing/missing/omitted/withheld/
  // confidential) plus something/ipsum name no evidence
  // standing alone. Longer real text naming them in a
  // claim ("missing evidence in audit log") is judged by
  // the phrase/claim rules below, not this exact set.
  'test', 'fake', 'stub', 'foo', 'bar', 'baz', 'foobar',
  'abc', 'xyz', 'nothing', 'something', 'missing',
  'omitted', 'withheld', 'confidential', 'ipsum',
  // Round 41 bare placeholder reasons: absence/default
  // markers (unspecified/null/undefined/whatever/idk/
  // dunno), nobody-in-particular owners (someone/anyone/
  // team/admin/root/user), keyboard/common-password
  // filler (zxcv/letmein/changeme), deferral (temp/
  // temporary/soon), and circular assent (because/stuff/
  // ok/yes/approved/accepted/known/legacy/business)
  // name no evidence standing alone. A sentence that
  // merely contains one ("admin guard rejects ...",
  // "legacy endpoint still enforces ...") is judged by
  // the claim rules below, not this exact set.
  'unspecified', 'null', 'undefined', 'whatever', 'idk',
  'dunno', 'someone', 'anyone', 'team', 'admin', 'root',
  'user', 'zxcv', 'letmein', 'changeme', 'default',
  'temp', 'temporary', 'soon', 'because', 'stuff', 'ok',
  'yes', 'approved', 'accepted', 'known', 'legacy',
  'business',
  // Round 44 bare dismissal verbs: reviewed/tested/
  // verified/validated standing alone name no
  // evidence (a substantive clause beside them, or
  // "reviewed and verified", is judged below).
  'reviewed', 'tested', 'verified', 'validated']);
// Round 42 filler vocabulary, by family: nobody-in-
// particular people, deferral/time, dismissal ("not an
// issue", "by design", "low risk", "ship it"), environment-
// only, dead/legacy state, generic descriptors, reference-
// elsewhere, and process nouns (check/review/audit/spike)
// name no evidence. A reason made ONLY of these words (any
// combination: "minor issue, will fix later", "internal
// test data only", "see ticket, follow up next sprint")
// is placeholder; one substantive token ("admin guard
// rejects cross-tenant requests") breaks the shape and
// the claim rules below judge the sentence.
const PLACEHOLDER_FILLER = new Set([
  'nobody', 'noone', 'anybody', 'somebody', 'everybody',
  'everyone', 'someone', 'anyone', 'person', 'persons',
  'human', 'humans', 'employee', 'employees', 'staff',
  'member', 'members', 'assignee',
  'assignees', 'developer', 'developers', 'admin', 'user',
  'users', 'team', 'root', 'visitor', 'visitors', 'public',
  'individual', 'folks',
  'someday', 'eventually', 'asap', 'shortly', 'soon',
  'later', 'tomorrow', 'underway', 'ongoing', 'backlog',
  'queued', 'scheduled', 'planned', 'roadmap', 'next',
  'sprint', 'follow', 'up', 'followup', 'action', 'actions',
  'item', 'items', 'needs', 'need', 'work', 'will', 'fix',
  'fixes', 'tbf', 'waiting', 'awaiting', 'progress',
  'wontfix', 'wont', 'won', 't', 'as', 'is', 'leave', 'no',
  'not', 'an', 'a', 'issue', 'issues', 'bug', 'bugs', 'by',
  'design', 'intended', 'expected', 'behavior', 'behaviour',
  'behaviors', 'false', 'alarm', 'alarms', 'benign',
  'harmless', 'low', 'risk', 'risks', 'acceptable',
  'accepted', 'tolerated', 'waived', 'exempt', 'exception',
  'exceptions', 'special', 'case', 'cases', 'edge', 'known',
  'limitation', 'limitations', 'tradeoff', 'tradeoffs',
  'workaround', 'workarounds', 'hack', 'hacks', 'quick',
  'good', 'enough', 'fine', 'for', 'now', 'ship', 'it',
  'yolo', 'important', 'priority', 'minor', 'trivial',
  'cosmetic', 'info', 'note', 'notes', 'comment', 'comments',
  'observation', 'observations', 'finding', 'findings',
  'problem', 'problems', 'concern', 'concerns', 'question',
  'questions', 'check', 'checks', 'verify', 'review',
  'reviews', 'audit', 'audits', 'spike', 'poc', 'experiment',
  'experiments', 'pilot', 'beta', 'alpha',
  'internal', 'dev', 'staging', 'test', 'qa', 'sandbox',
  'demo', 'only', 'fake', 'data', 'fixture', 'fixtures',
  'snapshot', 'snapshots', 'baseline', 'baselines', 'mock',
  'sample', 'example', 'dummy',
  'allowlisted', 'suppressed', 'ignored', 'skipped',
  'disabled', 'dead', 'code', 'unused', 'legacy', 'old',
  'historical', 'archived', 'obsolete', 'outdated', 'stale',
  'expired', 'overdue', 'deprecated', 'retired',
  'generic', 'standard', 'standards', 'normal', 'regular',
  'usual', 'typical', 'common', 'general', 'various',
  'misc', 'other', 'etc', 'stuff', 'thing', 'things',
  'reason', 'reasons',
  'discussed', 'agreed', 'per', 'discussion', 'see',
  'ticket', 'tickets', 'above', 'below', 'doc', 'docs',
  'document', 'documents', 'link', 'reference', 'ref',
  'filler', 'text', 'placeholder', 'blah', 'whatever',
  'because', 'ok', 'okay', 'yes', 'approved', 'business',
  'temp', 'temporary', 'default', 'unspecified', 'null',
  'undefined', 'idk', 'dunno', 'zxcv', 'letmein',
  'changeme', 'todo', 'tbd', 'tba', 'tbc', 'wip', 'fixme',
  'pending', 'unknown', 'none', 'xxx', 'xxxx', 'lorem',
  'ipsum', 'asdf', 'qwerty', 'foo', 'bar', 'baz', 'foobar',
  'abc', 'xyz', 'qux', 'stub', 'nothing', 'something',
  'missing', 'omitted', 'withheld', 'confidential',
  'the', 'this', 'that', 'of', 'to', 'in', 'on', 'at', 'or',
  'and', 'be', 'been', 'being', 'are', 'was', 'were', 'do',
  'does', 'done', 'has', 'have', 'had', 'our', 'we', 'you',
  'me', 'my', 'here', 'there', 'all', 'any', 'some', 'more',
  'most', 'very', 'really', 'just', 'also', 'still', 'yet',
  'already', 'currently', 'presently', 'available', 'void',
  'waiting', 'eventually', 'someday',
  // Round 43 filler families: dismissal by assertion
  // (working as intended / as designed / false
  // positive / fp / scanner noise / not exploitable /
  // no, zero, minimal, low or trivial impact / no harm
  // or effect / negligible / theoretical / hypothetical
  // / speculative / conjectural / duplicate /
  // grandfathered / mitigated / control, guard or
  // mitigation exists, in place, deployed or implemented
  // / trust me / obviously safe or secure), reference
  // elsewhere (see jira/github/gitlab/slack/email/
  // thread/chat/wiki/confluence/linear/pr, tracked
  // elsewhere), assent without evidence (verbal/oral/
  // informal/undocumented approval, business/management/
  // leadership/executive decision, permanent/standing/
  // blanket exception), scope/environment dismissal
  // (out of scope, pre-existing/inherited, third party,
  // vendor/external/upstream, unlikely/improbable/low
  // likelihood or probability, unreachable/not reachable,
  // accessible or exposed, not in production/prod/live,
  // non-sensitive/nonsensitive, auth/login/authentication
  // required, behind firewall/vpn/network/perimeter/
  // intranet, vpn/internal only, allowlist/whitelist),
  // severity dismissal (low/minor/trivial/negligible/
  // informational/info severity or rating), and process
  // dismissal (best/standard/common/industry practice
  // or convention, tech/technical debt, hardening,
  // cleanup, refactor/refactoring, hygiene,
  // maintenance). A reason made only of these words, in
  // any combination, names no evidence; one substantive
  // token (gateway rate limiting, compensating control
  // after review, guard rejects cross-tenant requests)
  // breaks the shape and the claim rules judge it.
  'working', 'works', 'intended', 'intentional',
  'deliberate', 'designed', 'positive', 'fp', 'fps',
  'scanner', 'noise', 'alert', 'exploitable',
  'unexploitable', 'exploitability', 'impact', 'harm',
  'effect', 'real', 'zero', 'minimal',
  'negligible', 'theoretical', 'theory',
  'hypothetical', 'hypothetically', 'speculative',
  'speculation', 'conjectural', 'notional', 'imagined',
  'duplicate', 'duplicated', 'dupe', 'redundant',
  'grandfathered', 'grandfathering', 'mitigated',
  'mitigating', 'mitigation', 'mitigates',
  'compensated', 'control', 'controls',
  'exists', 'exist', 'present', 'place',
  'deployed', 'implemented', 'enforced', 'trust',
  'trusted', 'trustworthy', 'obviously', 'safe',
  'safely', 'secure', 'safety', 'jira', 'github',
  'gitlab', 'bitbucket', 'slack', 'email', 'thread',
  'chat', 'wiki', 'confluence', 'notion', 'linear',
  'asana', 'trello', 'zendesk', 'servicenow', 'pr',
  'mr', 'elsewhere', 'verbal',
  'oral', 'spoken', 'informal', 'undocumented',
  'implicit', 'tacit', 'approval',
  'management', 'leadership', 'executive', 'permanent',
  'standing', 'blanket', 'broad', 'out', 'scope',
  'pre', 'existing', 'inherited', 'third', 'party',
  'vendor', 'upstream', 'downstream',
  'unlikely', 'improbable', 'likelihood',
  'probability', 'chance', 'unreachable', 'reachable',
  'accessible', 'exposed', 'production', 'prod',
  'live', 'non', 'sensitive', 'nonsensitive', 'auth',
  'login', 'authentication', 'authorization', 'required',
  'requires', 'behind',
  'firewall', 'vpn', 'network', 'perimeter',
  'intranet', 'restricted', 'allowlist', 'whitelist',
  'whitelisted', 'severity', 'informational', 'rating',
  'best', 'practice', 'industry', 'convention',
  'customary', 'tech', 'technical', 'debt',
  'hardening', 'cleanup', 'refactor', 'refactoring',
  'hygiene', 'maintenance',
  // Round 44 filler families: not-a-vulnerability /
  // scanner-or-tool noise (sast/dependabot/codeql/
  // semgrep and kin) / compensating control /
  // clearly safe / tracked in jira / preexisting /
  // internal use only / approved by security, ciso,
  // board or committee / waiver / exception granted
  // / functioning or operating as intended / per
  // spec / compliant / audit or pentest passed /
  // defense in depth / waf / firewall / rate
  // limiting / monitoring in place / confirmed safe
  // / no security impact / no attack path /
  // business, product, customer or legacy
  // requirement / product decision / beta, preview
  // or experimental feature / feature flagged / off
  // by default / documented behavior / no action
  // needed / invalid or bogus finding dismiss by
  // assertion, reference, assent, or scope exactly
  // like the families above. One substantive token
  // (gateway rate limiting, waf blocks
  // unauthenticated requests, business owner
  // approved compensating control after review)
  // breaks the all-filler shape.
  'vulnerability', 'vulnerabilities', 'error',
  'tool', 'sast', 'dependabot', 'codeql', 'semgrep',
  'trivy', 'snyk', 'checkov', 'bandit', 'sonar',
  'gitleaks', 'trufflehog', 'eslint', 'compensating',
  'clearly', 'preexisting', 'use',
  'security', 'ciso', 'board', 'committee', 'waiver',
  'granted', 'functioning', 'operating', 'spec',
  'compliant', 'compliance', 'pentest', 'passed',
  'defense', 'defence', 'depth', 'waf', 'firewall',
  'rate', 'limiting', 'monitoring', 'confirmed',
  'attack', 'path', 'product', 'customer',
  'requirement', 'preview', 'feature',
  'experimental', 'flagged', 'off', 'documented',
  'needed', 'invalid', 'bogus', 'with',
]);
// Plural siblings derive (duplicates, positives,
// impacts, practices, severities, parties, industries,
// controls, guards, alerts, threads): the filler shape
// is the word family, not one listed number.
for (const word of [...PLACEHOLDER_FILLER]) {
  if (word.length < 3 || word.endsWith('s')) continue;
  PLACEHOLDER_FILLER.add(/[^aeiou]y$/.test(word)
    ? word.slice(0, -1) + 'ies' : word + 's');
}
const PLACEHOLDER_LEADING = new Set([
  'todo', 'tbd', 'tba', 'tbc', 'placeholder', 'undecided',
  'skip', 'skipped', 'deferred', 'unreviewed', 'unchecked',
  'unknown', 'wip', 'later', 'pending', 'awaiting',
  'unverified', 'unconfirmed', 'postponed',
  'unresolved', 'untested', 'uninspected', 'unexamined',
  'unaudited', 'unassessed', 'unevaluated', 'unproven',
  'awaited', 'unvalidated', 'unattested', 'unratified',
  'unendorsed', 'unauthorized', 'unauthorised',
  'unpermitted', 'unconsented', 'unapproved',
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
    ['none', 'provided'], ['none', 'given'], ['reason', 'here'], ['evidence', 'here'],
    ['insert', 'reason'], ['add', 'reason'], ['coming', 'soon'], ['fix', 'me'], // r37
    ['insert', 'details'], ['insert', 'text'], ['insert', 'content'], ['insert', 'here'],
    ['insert', 'description'], ['insert', 'summary'], ['fill', 'this', 'in'], ['open', 'question'],
    ['details', 'here'], ['replace', 'me'], ['fill', 'in'], ['to', 'be', 'added'], ['under', 'construction'], ['stay', 'tuned'], ['more', 'soon'], ['insert', 'name'], ['add', 'details'], // r38 placeholder dispositions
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
  // Sibling templates (round 28): proof/verification/
  // confirmation/approval/decision/review/evidence/
  // justification/signoff/check/validation/testing/
  // inspection/audit with needs/requires/waiting/await and
  // required/needed/missing/incomplete in either order;
  // being/not validated/investigated/processed/completed/
  // done/finished/started; fake/mock/stub/example
  // reason/evidence/justification; insert/add/fill in/
  // enter/provide reason/evidence/justification and
  // "<noun> goes here"; will/shall/yet to/to
  // validate/test/inspect/audit; no validation/testing/
  // signoff/check/audit/inspection; still unchecked/
  // awaiting.
  for (const noun of ['proof', 'verification',
    'confirmation', 'approval', 'decision', 'review',
    'evidence', 'justification', 'signoff', 'check',
    'validation', 'testing', 'inspection', 'audit']) {
    add('needs', noun); add('requires', noun);
    add('need', noun); add('require', noun);
    add('needs', 'a', noun); add('requires', 'a', noun);
    add('waiting', 'for', noun); add('waiting', 'on', noun);
    add('await', noun); add('awaiting', noun);
    add(noun, 'required'); add(noun, 'needed');
    add(noun, 'missing'); add(noun, 'incomplete');
    add('incomplete', noun); add('missing', noun);
    add('no', noun);
  }
  for (const verb of ['validated', 'investigated',
    'processed', 'completed', 'done', 'finished',
    'started']) {
    add('being', verb); add('not', verb);
    add('not', 'yet', verb);
  }
  for (const word of ['fake', 'mock', 'stub', 'example',
    'sample', 'dummy', 'placeholder', 'demo',
    'illustrative', 'specimen', 'fictitious', 'exemplar',
    // Round 40: test/foo/bar/baz/foobar/abc/xyz and the
    // absence words in the same template positions
    // (test reason, foo evidence, withheld justification).
    'test', 'foo', 'bar', 'baz', 'foobar', 'abc', 'xyz',
    'nothing', 'missing', 'omitted', 'withheld',
    'confidential']) {
    add(word, 'reason'); add(word, 'evidence');
    add(word, 'justification'); add(word, 'text');
  }
  for (const noun of ['reason', 'evidence',
    'justification']) {
    add('insert', noun); add('add', noun);
    add('fill', 'in', noun); add('enter', noun);
    add('provide', noun); add(noun, 'goes', 'here');
    add(noun, 'here');
  }
  add('fill', 'in', 'the', 'reason');
  add('fill', 'in', 'the', 'evidence');
  for (const verb of ['validate', 'test', 'inspect',
    'audit']) {
    add('will', verb); add('shall', verb);
    add('yet', 'to', verb); add('to', verb);
    add(verb, 'later');
  }
  for (const word of ['unchecked', 'awaiting',
    'unvalidated']) {
    add('still', word);
  }
  // Round 29 siblings: sign-off spelled as two tokens in
  // every template position (needs sign-off, requires sign
  // off, sign-off required, sign off needed), needs an
  // approval, "<noun> outstanding", yet/to/will/needs to be
  // verified (and checked/confirmed/tested/validated/
  // reviewed), must/should verify, and needs/waiting for
  // feedback/input/response/owner/reply.
  for (const make of [
    (noun) => ['needs', ...noun],
    (noun) => ['requires', ...noun],
    (noun) => ['need', ...noun],
    (noun) => ['waiting', 'for', ...noun],
    (noun) => ['waiting', 'on', ...noun],
    (noun) => ['await', ...noun],
    (noun) => ['awaiting', ...noun],
    (noun) => [...noun, 'required'],
    (noun) => [...noun, 'needed'],
    (noun) => [...noun, 'missing'],
    (noun) => [...noun, 'outstanding'],
    (noun) => ['needs', 'a', ...noun],
    (noun) => ['needs', 'an', ...noun],
  ]) {
    phrases.push(make(['sign', 'off']));
    phrases.push(make(['go', 'ahead']));
    // Round 33: green-light in every template position
    // (needs green-light, green-light required/outstanding).
    phrases.push(make(['green', 'light']));
    // Round 34: thumbs-up in every template position
    // (needs thumbs-up, thumbs-up required/outstanding).
    phrases.push(make(['thumbs', 'up']));
  }
  for (const noun of ['approval', 'proof', 'evidence',
    'verification', 'decision', 'review', 'confirmation',
    'signoff', 'check', 'validation']) {
    add(noun, 'outstanding');
    add('needs', 'an', noun); add('needs', 'a', noun);
  }
  for (const verb of ['verified', 'checked', 'confirmed',
    'tested', 'validated', 'reviewed', 'inspected',
    'audited', 'decided']) {
    add('yet', 'to', 'be', verb);
    add('to', 'be', verb);
    add('will', 'be', verb);
    add('shall', 'be', verb);
    add('needs', 'to', 'be', verb);
    add('must', 'be', verb);
    add('should', 'be', verb);
  }
  for (const verb of ['verify', 'check', 'confirm',
    'review', 'test', 'validate', 'inspect', 'audit',
    'decide']) {
    add('must', verb); add('should', verb);
  }
  for (const noun of ['feedback', 'input', 'response',
    'owner', 'reply']) {
    add('needs', noun); add('requires', noun);
    add('need', noun); add('waiting', 'for', noun);
    add('waiting', 'on', noun); add('awaiting', noun);
    add('await', noun);
  }
  // Round 31 attestation siblings: attestation/
  // ratification/authorization/authorisation/permission/
  // consent/clearance/endorsement with needs/waiting/await
  // and required/needed/missing/outstanding, and the verb
  // forms will/must/to attest/ratify/authorize/authorise/
  // permit/consent/clear/endorse, to-be participles.
  // Round 32 deferral synonyms: sanction/blessing/
  // approbation/warrant/exemption join the attestation
  // nouns, approve joins the verbs, approved the
  // participles, and go-ahead the two-token forms below.
  for (const noun of ['attestation', 'ratification',
    'authorization', 'authorisation', 'permission',
    'consent', 'clearance', 'endorsement', 'sanction',
    'blessing', 'approbation', 'warrant', 'exemption',
    // Round 33 deferral placeholders: waiver/greenlight/
    // nod/assent/concurrence/vetting/dispensation join the
    // attestation nouns (needs waiver, waiver required,
    // greenlight outstanding, concurrence required ...).
    // A granted waiver ("waiver granted by Alice Chen
    // until migration completes") matches no template and
    // stays a real reason.
    'waiver', 'greenlight', 'nod', 'assent', 'concurrence',
    'vetting', 'dispensation',
    // Round 34 deferral placeholders: clemency/assent
    // synonyms (needs indulgence/pardon/amnesty/reprieve/
    // stay/okay/thumbsup) defer exactly like needs waiver.
    'indulgence', 'pardon', 'amnesty', 'reprieve', 'stay',
    'okay', 'thumbsup']) {
    add('needs', noun); add('requires', noun);
    add('need', noun); add('require', noun);
    add('needs', 'a', noun); add('needs', 'an', noun);
    add('requires', 'a', noun); add('requires', 'an', noun);
    add('waiting', 'for', noun); add('waiting', 'on', noun);
    add('await', noun); add('awaiting', noun);
    add(noun, 'required'); add(noun, 'needed');
    add(noun, 'missing'); add(noun, 'incomplete');
    add(noun, 'outstanding'); add(noun, 'awaited');
    add(noun, 'pending'); add('no', noun);
  }
  for (const verb of ['attest', 'ratify', 'authorize',
    'authorise', 'permit', 'consent', 'clear', 'endorse',
    'approve', 'waive', 'vet']) {
    add('will', verb); add('shall', verb);
    add('must', verb); add('should', verb);
    add('yet', 'to', verb); add('to', verb);
    add('needs', 'to', verb); add(verb, 'later');
  }
  for (const verb of ['attested', 'ratified', 'authorized',
    'authorised', 'permitted', 'consented', 'cleared',
    'endorsed', 'approved', 'waived', 'vetted']) {
    add('yet', 'to', 'be', verb);
    add('to', 'be', verb);
    add('will', 'be', verb);
    add('shall', 'be', verb);
    add('needs', 'to', 'be', verb);
    add('must', 'be', verb);
    add('should', 'be', verb);
    add('being', verb);
  }
  // Round 39 placeholder templates, generated like the
  // rest so one spelling cannot leave siblings behind:
  // to be written/completed/filled/...; fill/write/enter/
  // insert/add/provide/replace/change/edit/update + this/
  // me/here/<noun> (fill this, fill me in, write here,
  // enter text, provide details, add text, insert value,
  // replace this, change/edit/update me); <noun> here and
  // your <noun> (text/content/description/summary/name
  // here, your text here); none yet / n/a yet; blah blah.
  for (const participle of ['written', 'completed',
      'filled', 'provided', 'entered', 'inserted',
      'supplied', 'drafted', 'authored', 'documented',
      'described', 'added', 'done', 'finished',
      // Round 40: to be announced (the TBA expansion) and
      // its kin defer exactly like to be written.
      'announced', 'published', 'revealed', 'disclosed',
      'named', 'appointed', 'decided', 'determined']) {
    add('to', 'be', participle);
    add('yet', 'to', 'be', participle);
    add('will', 'be', participle);
    add('needs', 'to', 'be', participle);
  }
  for (const verb of ['fill', 'write', 'enter', 'insert',
      'add', 'provide', 'type', 'put', 'replace', 'change',
      'edit', 'update', 'supply']) {
    add(verb, 'this'); add(verb, 'me'); add(verb, 'here');
    add(verb, 'this', 'in'); add(verb, 'me', 'in');
    add(verb, 'in', 'this'); add(verb, 'in', 'here');
    for (const noun of ['text', 'content', 'description',
        'summary', 'name', 'details', 'value', 'reason',
        'evidence', 'justification']) {
      add(verb, noun); add(verb, 'your', noun);
      // "insert the owner check in src/a.js ..." is a real
      // instruction, not a template: verb+the+noun only for
      // the template nouns, never reason/evidence/owner.
      if (['text', 'content', 'description', 'summary',
          'name', 'details', 'value'].includes(noun)) {
        add(verb, 'the', noun);
      }
    }
  }
  for (const noun of ['text', 'content', 'description',
      'summary', 'name', 'details', 'value', 'reason',
      'evidence', 'justification', 'owner']) {
    add(noun, 'here'); add('your', noun);
    add('your', noun, 'here');
  }
  add('none', 'yet'); add('n', 'a', 'yet'); add('na', 'yet');
  add('nothing', 'yet'); add('blah', 'blah');
  // Round 40: "<verb> something" (do/write/add/verb
  // something) and the lorem tail (dolor sit amet) are
  // template filler, not a reason.
  for (const verb of ['do', 'write', 'add', 'insert',
      'put', 'say', 'fill', 'enter', 'provide', 'type',
      'verb']) {
    add(verb, 'something');
  }
  add('dolor', 'sit', 'amet'); add('ipsum', 'dolor');
  add('lorem', 'ipsum', 'dolor');
  add('asdf', 'asdf'); add('not', 'yet', 'provided');
  add('not', 'yet', 'written');
  // Round 34 article forms, derived from every template
  // above: "needs the waiver / green light / approval /
  // sign-off", "waiting for the approval", "awaiting the
  // waiver" defer exactly like the article-free forms, so
  // a definite article cannot launder a deferral. A
  // granted waiver ("waiver granted by Alice Chen")
  // matches no template and stays a real reason.
  // r44: tracked/decision filler only in dismissal phrases,
  // never bare (a Decision section / Tracked check is real).
  for (const where of ['jira', 'github', 'elsewhere',
      'slack', 'email', 'thread']) {
    add('tracked', 'in', where); add('tracked', where);
  }
  add('tracked', 'elsewhere');
  for (const who of ['product', 'business', 'customer',
      'legacy', 'management', 'executive', 'leadership']) {
    add(who, 'decision');
  }
  const articleForms = [];
  for (const phrase of phrases) {
    if (['needs', 'requires', 'need', 'require', 'await',
        'awaiting'].includes(phrase[0]) &&
        !['a', 'an', 'the'].includes(phrase[1])) {
      articleForms.push([phrase[0], 'the',
        ...phrase.slice(1)]);
    }
    if (phrase[0] === 'waiting' &&
        ['for', 'on'].includes(phrase[1]) &&
        !['a', 'an', 'the'].includes(phrase[2])) {
      articleForms.push(['waiting', phrase[1], 'the',
        ...phrase.slice(2)]);
    }
  }
  phrases.push(...articleForms);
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
// Evidence content vs pure deferral (rounds 28-29): a
// deferral phrase voids text only when the rest of the text
// makes no evidence CLAIM. Counting evidence tokens was
// smugglable ("needs proof trace handler", "verification
// required staging prod", "fake reason handler trace" —
// bare noun lists, duplicates included, are not evidence)
// and rejected short real evidence ("not checked
// ownership", "no check in handler"). The claim rule:
//   * a verb + object pair in the remainder (verified/
//     confirms/blocks/reaches/checked/returns/... within
//     three tokens of a concrete or generic evidence noun,
//     either order) is a claim, at any length;
//   * short text (<= 6 tokens) naming one concrete noun
//     (ownership, signature, tenant isolation, audit log)
//     is a claim — generic nouns (trace/handler/guard/
//     endpoint/staging/prod) alone are not;
//   * an absence assertion (no check, not checked, missing
//     evidence, unresolved ...) located at a generic noun
//     ("no check in handler") states a defect, unlike a
//     deferral (needs proof / awaiting approval / will
//     validate) trailing the same noun.
// Every placeholder phrase occurrence is removed before
// judging, so chained deferrals ("needs proof, not
// verified, not checked") cannot lend each other verbs.
// A pure deferral is placeholder however long ("approval
// awaited by the owner who has not yet responded to any
// messages at all": no verb+object claim). TODO/tbd/wip/xxx
// anywhere stay placeholders at any length: those markers
// never open real evidence.
// Round 30 placeholder laundering: a HARD deferral (needs
// proof / awaiting approval / will check / must verify /
// pending review / fake reason / evidence missing /
// sign-off required / to be verified ...) cannot be
// laundered by stuffing a concrete noun or a verb+noun pair
// after it ("needs proof ownership", "awaiting approval
// guard blocks", "to be verified guard blocks sink" are
// placeholders, however concrete the stuffed tokens). A
// hard deferral is rescued only by a separator-delimited
// full clause in another segment — subject + verb + object,
// at least six tokens ("awaiting review; guard rejects
// cross-tenant requests in staging", "needs review;
// middleware enforces tenant isolation on every route",
// "awaiting signoff, rate limiter throttles login attempts
// per account", unlisted verbs included by morphology) —
// or by a copula defect sentence ("evidence missing from
// logs is the defect"). Round 31: the rescue clause needs
// an evidence noun as subject or object plus a real verb
// (a five-token clause counts: "guard blocks cross tenant
// requests"; stuffed noun/verb lists — "alpha bravo
// charlie deltas echos foxtrots", "banana dances purple
// elephants during midnight", "coffee tastes better with
// oat milk today" — name no evidence and rescue nothing),
// a fake subject (unknown/nobody/fake guard ...) states
// nothing, deferral detection runs over the whole token
// stream (a deferral split by a separator, "needs; proof
// guard rejects ...", cannot rescue itself), and the
// copula form needs a real source and a defect predicate
// ("evidence missing from banana is ownership banana" and
// "... from logs is the ownership" state neither).
// Defect assertions (not checked
// ownership, no check in handler, missing evidence in
// audit log) and purpose phrases (to verify tenant
// isolation) keep the short-evidence claim rule above:
// they state a finding or a scoped check, not work owed.
const EVIDENCE_VERBS = new Set([
  'verified', 'confirms', 'confirmed', 'blocks', 'blocked',
  'blocking', 'reaches', 'reached', 'checked', 'tested',
  'inspected', 'audited', 'validated', 'examined',
  'assessed', 'evaluated', 'proven', 'returns', 'returned',
  'return', 'denies', 'denied', 'allows', 'leaks', 'leaked',
  'exposes', 'exposed', 'observed', 'reproduced', 'runs',
  'handled', 'consented', 'signed', 'fixed', 'pinned',
  'attached', 'traced', 'flows', 'handling',
  'rejects', 'enforces', 'throttles', 'prevents',
  'validates', 'verifies', 'checks', 'traces', 'handles',
  'authenticates', 'authorizes', 'authorises', 'sanitizes',
  'accept', 'accepts', 'accepted', 'complete', 'completes',
  'completed', 'pass', 'passes', 'passed',
]);
const CONCRETE_NOUNS = new Set([
  'ownership', 'signature', 'tenant', 'isolation',
  'authorization', 'authorisation', 'boundary', 'audit',
  'log', 'logs', 'leak', 'owner', 'input', 'inputs',
  'record', 'records', 'query', 'parameter', 'parameters',
  'session', 'token', 'cookie', 'credential', 'credentials',
  'account', 'user', 'role', 'permission', 'permissions',
  'access', 'defect', 'promise', 'caller', 'attacker',
  'response', 'request', 'requests', 'database', 'password',
  'check', 'checks', 'handling', 'path', 'file', 'code',
  'build', 'risk', 'migration', 'middleware', 'limiter',
  'login', 'attempt', 'attempts', 'route', 'routes',
  'artifact', 'screenshot', 'exploitation', 'test', 'tests',
]);
const GENERIC_NOUNS = new Set([
  'trace', 'traces', 'handler', 'guard', 'guards', 'endpoint',
  'staging', 'prod', 'production', 'sink', 'middleware',
  'limiter', 'control', 'controls', 'protection',
]);
// Control subjects (round 34, one set): the nouns that can
// predicate a control action (rejects/blocks/verifies/
// checks/validates/...). A fake adjective before ANY of
// them names no control ("imaginary firewall/validator/
// policy/guard rejects ..."), and a control-action verb
// predicated of a non-control subject ("banana verifies/
// checks/validates ownership ...") states nothing, while
// "middleware rejects ...", "guard rejects ...", and a
// past-tense person attestation ("Alice verified
// ownership ...") are claims. Plurals derive, never list.
const CONTROL_SUBJECTS = new Set([
  'server', 'api', 'app', 'application', 'service',
  'system', 'firewall', 'gateway', 'proxy', 'router',
  'controller', 'validator', 'policy', 'policies',
  'protection', 'authentication', 'authorization',
  'authorisation', 'guard', 'middleware', 'handler',
  'control', 'limiter', 'endpoint', 'check', 'checker',
  'verifier', 'sanitizer', 'filter', 'gate', 'interceptor',
  'authenticator', 'authorizer', 'authoriser', 'waf',
  'idp', 'sso',
]);
for (const noun of [...CONTROL_SUBJECTS]) {
  if (!noun.endsWith('s')) CONTROL_SUBJECTS.add(noun + 's');
}
const PLACEHOLDER_BY_FIRST = new Map();
for (const phrase of PLACEHOLDER_PHRASES) {
  if (!PLACEHOLDER_BY_FIRST.has(phrase[0])) {
    PLACEHOLDER_BY_FIRST.set(phrase[0], []);
  }
  PLACEHOLDER_BY_FIRST.get(phrase[0]).push(phrase);
}
// Absence-assertion phrases state a defect; deferral
// phrases state work not done. Only the former can be
// located at a generic noun and still be evidence.
function isDefectPhrase(phrase) {
  return ['no', 'not', 'missing', 'incomplete',
    'insufficient', 'unresolved', 'unchecked', 'untested',
    'uninspected', 'unexamined', 'unaudited', 'unassessed',
    'unevaluated', 'unproven', 'unvalidated']
    .includes(phrase[0]) ||
    ['missing', 'incomplete', 'insufficient']
      .includes(phrase[phrase.length - 1]);
}
// Process nouns (check/handling/path/file/code/build) can
// complete a verb+object claim but cannot alone launder a
// deferral in short text ("unknown - check" is still a
// placeholder; "not checked ownership" names the thing).
const STRONG_NOUNS = new Set([...CONCRETE_NOUNS].filter(
  (noun) => !['check', 'checks', 'handling', 'path',
    'file', 'code', 'build', 'artifact', 'screenshot']
    .includes(noun)));
function hasEvidenceClaim(remainder, totalTokens, defectOnly,
  absenceMarker = false) {
  const nouns = new Set([...CONCRETE_NOUNS, ...GENERIC_NOUNS]);
  for (let at = 0; at < remainder.length; at += 1) {
    if (!EVIDENCE_VERBS.has(remainder[at])) continue;
    for (let near = Math.max(0, at - 3);
      near <= Math.min(remainder.length - 1, at + 3);
      near += 1) {
      if (near !== at && nouns.has(remainder[near])) {
        return true;
      }
    }
  }
  if (!absenceMarker && totalTokens <= 6 &&
      remainder.some((token) => STRONG_NOUNS.has(token))) {
    return true;
  }
  if (defectOnly &&
      remainder.some((token) => GENERIC_NOUNS.has(token) ||
        CONCRETE_NOUNS.has(token))) {
    return true;
  }
  return false;
}
function isHardDeferral(phrase) {
  const first = phrase[0];
  const last = phrase[phrase.length - 1];
  if (['needs', 'need', 'requires', 'require', 'waiting',
      'await', 'awaiting', 'will', 'shall', 'must', 'should',
      'pending', 'fake', 'mock', 'stub', 'example', 'sample',
      'dummy', 'placeholder', 'insert', 'add', 'fill', 'coming',
      'enter', 'provide', 'being', 'still', 'lorem', 'none', 'replace', 'details', 'stay', 'more',
      'write', 'change', 'edit', 'update', 'type', 'put',
      'supply', 'demo', 'mock', 'illustrative', 'specimen',
      'test', 'foo', 'bar', 'baz', 'foobar', 'abc', 'xyz',
      'do', 'say', 'verb', 'dolor', 'ipsum', 'lorem',
      'fictitious', 'exemplar', 'blah', 'asdf', 'qwerty',
      'your', 'nothing', 'n', 'na',
      'unattested', 'unratified', 'unendorsed',
      'unauthorized', 'unauthorised', 'unpermitted',
      'unconsented', 'unapproved']
      .includes(first)) return true;
  if ((first === 'to' && phrase[1] === 'be') ||
      (first === 'yet' && phrase[1] === 'to')) return true;
  if (['under review', 'under consideration',
      'under investigation', 'in progress', 'in review',
      'on hold', 'held for review', 'under construction'].includes(phrase.join(' '))) {
    return true;
  }
  if (['required', 'needed', 'outstanding', 'awaited',
      'here'].includes(last)) return true;
  // "<noun> missing/incomplete/insufficient" (evidence
  // missing) is a deferral; "missing evidence" is a defect.
  if (['missing', 'incomplete', 'insufficient'].includes(last) &&
      !['missing', 'incomplete', 'insufficient'].includes(first)) {
    return true;
  }
  return false;
}
const CLAUSE_NOUN_S = new Set([
  'requests', 'attempts', 'records', 'logs', 'checks',
  'inputs', 'parameters', 'permissions', 'credentials',
  'sessions', 'tokens', 'cookies', 'accounts', 'users',
  'roles', 'versions', 'endpoints', 'handlers', 'guards',
  'traces', 'files', 'paths', 'codes', 'builds',
  'artifacts', 'screenshots', 'responses', 'boundaries',
  'policies', 'services', 'routes', 'callers', 'attackers',
  'databases', 'passwords', 'owners',
  'things', 'items', 'widgets', 'gadgets', 'gizmos',
  'elephants', 'deltas', 'echos', 'foxtrots', 'stuff',
]);
// A fake subject names no control: "unknown/nobody/fake/
// imaginary/nonexistent guard rejects ..." (and the
// two-token "non existent guard ...") is not a clause
// about a real guard.
const FAKE_SUBJECTS = ['unknown', 'nobody', 'fake',
  'imaginary', 'nonexistent', 'nonexisting', 'fictional',
  'hypothetical', 'invented', 'phantom', 'illusory',
  'unreal',
  // Round 33 fake subjects: pretend/sham/mock/dummy/
  // placeholder/bogus/fabricated/fictitious guards name
  // no control either.
  'pretend', 'sham', 'mock', 'dummy', 'placeholder',
  'bogus', 'fabricated', 'fictitious'];
function hasFakeSubject(tokens) {
  // A determiner does not launder a fake subject ("the/an/
  // our/this/my/some/each/every/no imaginary guard
  // rejects ..."), neither does an intervening adjective
  // or evidence noun ("imaginary strong guard ...",
  // "imaginary ownership guard ...", "strong imaginary
  // guard ..."), and the control noun is ANY control
  // subject ("imaginary firewall/validator/policy
  // rejects ..."), not only guard/check: after an
  // optional determiner, a fake word (incl. two-token
  // made-up / make-believe / non-existent) within the
  // first two tokens, followed within four tokens by a
  // control subject with no verb in between, is a fake
  // subject naming no control.
  let at = 0;
  if (['the', 'an', 'a', 'our', 'this', 'my', 'some',
      'that', 'these', 'those', 'your', 'his', 'her',
      'their', 'its', 'each', 'every', 'no', 'any', 'all',
      'one', 'another'].includes(tokens[at])) at += 1;
  for (let start = at; start <= Math.min(at + 1,
      tokens.length - 1); start += 1) {
    let fakeEnd = -1;
    if (FAKE_SUBJECTS.includes(tokens[start])) {
      fakeEnd = start + 1;
    } else if ((tokens[start] === 'made' &&
          tokens[start + 1] === 'up') ||
        (tokens[start] === 'make' &&
          tokens[start + 1] === 'believe') ||
        (tokens[start] === 'non' &&
          ['existent', 'existing'].includes(tokens[start + 1]))) {
      fakeEnd = start + 2;
    }
    if (fakeEnd === -1) continue;
    for (let near = fakeEnd; near <= Math.min(fakeEnd + 3,
        tokens.length - 1); near += 1) {
      if (CONTROL_SUBJECTS.has(tokens[near]) ||
          GENERIC_NOUNS.has(tokens[near])) return true;
      if (EVIDENCE_VERBS.has(tokens[near])) break;
    }
  }
  return false;
}
function isFullClause(tokens) {
  if (hasFakeSubject(tokens)) return false;
  const evidence = (token) => CONCRETE_NOUNS.has(token) ||
    GENERIC_NOUNS.has(token) || CONTROL_SUBJECTS.has(token);
  // Short legit clauses (round 32): an evidence subject +
  // evidence verb + concrete object at 3-4 tokens ("guard
  // rejects requests", "compensating control blocks
  // exploitation") and the intransitive "tests pass"
  // rescue; a generic object alone ("guard blocks sink")
  // and a bare subject+verb ("guard blocks") do not.
  if (tokens.length < 5) {
    if (tokens.length === 2 &&
        ['test', 'tests', 'checks'].includes(tokens[0]) &&
        ['pass', 'passes', 'passed'].includes(tokens[1])) {
      return true;
    }
    if (tokens.length < 3) return false;
    const shortVerbAt = tokens.findIndex((token) =>
      EVIDENCE_VERBS.has(token));
    return shortVerbAt >= 1 && shortVerbAt <= 2 &&
      tokens.slice(0, shortVerbAt).some(evidence) &&
      tokens.slice(shortVerbAt + 1)
        .some((token) => CONCRETE_NOUNS.has(token));
  }
  if (new Set(tokens).size < 4) return false;
  const stop = new Set(['the', 'a', 'an', 'in', 'on', 'of',
    'to', 'for', 'per', 'every', 'and', 'or', 'with',
    'before', 'after', 'from', 'at', 'by', 'until', 'this',
    'that', 'during', 'better']);
  if (tokens.filter((token) => !stop.has(token)).length < 4) {
    return false;
  }
  const defectLed = ['not', 'no', 'missing', 'unresolved']
    .includes(tokens[0]);
  const verbAt = tokens.findIndex((token) =>
    EVIDENCE_VERBS.has(token) ||
    (/^[a-z]{4,}(?:s|ed)$/.test(token) &&
     !CLAUSE_NOUN_S.has(token) &&
     !CONCRETE_NOUNS.has(token) &&
     !GENERIC_NOUNS.has(token) &&
     !stop.has(token)));
  if (verbAt === -1) return false;
  // Subject (<=3 tokens) + verb + at least two object
  // tokens; a defect-led segment ("not checked ownership
  // before record returned to caller") may put its verb
  // later because the defect phrase is its subject.
  if (!defectLed && verbAt > 3) return false;
  if (tokens.length - verbAt - 1 < 2) return false;
  // The clause must name evidence AND predicate it: an
  // evidence noun as subject or object, plus an evidence
  // subject or an evidence verb. Stuffed nouns with a
  // morphology-only verb ("banana dances ownership ...",
  // "coffee tastes ownership ...", "banana dances purple
  // elephants during midnight") name an evidence noun
  // without stating anything about it and rescue nothing;
  // "we accept this risk ..." (evidence verb + object)
  // and "guard rejects ..." (evidence subject) state a
  // claim.
  const subjectEvidence = tokens.slice(0, verbAt)
    .some(evidence);
  const objectEvidence = tokens.slice(verbAt + 1)
    .some(evidence);
  // A control-action verb (rejects/blocks/enforces/
  // throttles/prevents/denies/verifies/checks/validates/
  // confirms/authenticates/authorizes/...) predicated of
  // a non-control subject states nothing: "banana
  // rejects/verifies/checks/validates ownership requests
  // in staging" and "coffee blocks tenant requests in
  // staging" name no control that could reject, block, or
  // verify anything, however concrete the object. Control
  // subjects are the shared CONTROL_SUBJECTS set
  // (middleware/firewall/validator/policy/guard/server/
  // ...); a past-tense person attestation ("Alice
  // verified ownership ...") and "we accept this risk
  // ..." keep the rule below.
  const controlSubject = subjectEvidence ||
    tokens.slice(0, verbAt)
      .some((token) => CONTROL_SUBJECTS.has(token) ||
        ['we', 'they', 'i'].includes(token));
  if (['rejects', 'blocks', 'enforces', 'throttles',
      'prevents', 'denies', 'forbids', 'allows', 'leaks',
      'exposes', 'returns', 'handles', 'verifies',
      'checks', 'validates', 'confirms', 'authenticates',
      'authorizes', 'authorises', 'sanitizes', 'filters',
      'gates', 'verify', 'check', 'validate']
      .includes(tokens[verbAt]) && !controlSubject) {
    return false;
  }
  return (subjectEvidence || objectEvidence) &&
    (subjectEvidence || EVIDENCE_VERBS.has(tokens[verbAt]));
}
function hasSeparatorClause(value) {
  const segments = foldConfusables(value).toLowerCase()
    .split(/[;,:\n]|\s[-\u2014\u2013]\s/);
  if (segments.length < 2) return false;
  const segTokens = segments.map((segment) =>
    segment.split(/[^a-z0-9]+/).filter(Boolean));
  // Deferral detection over the WHOLE token stream: a hard
  // deferral split by a separator ("needs; proof guard
  // rejects ...", "needs, proof, guard rejects ...") is
  // one deferral wearing a separator, and no segment of it
  // rescues it. A segment overlapping a hard deferral
  // likewise cannot rescue itself by stuffing.
  const whole = segTokens.flat();
  const segStart = [];
  let offset = 0;
  for (const tokens of segTokens) {
    segStart.push(offset);
    offset += tokens.length;
  }
  const segOf = (at) => {
    let seg = 0;
    segStart.forEach((start, index) => {
      if (at >= start) seg = index;
    });
    return seg;
  };
  const hardRanges = [];
  whole.forEach((token, at) => {
    for (const phrase of PLACEHOLDER_BY_FIRST.get(token) || []) {
      if (isHardDeferral(phrase) &&
          phrase.every((word, shift) =>
            whole[at + shift] === word)) {
        hardRanges.push([at, at + phrase.length]);
      }
    }
  });
  if (hardRanges.some(([start, end]) =>
      segOf(start) !== segOf(end - 1))) return false;
  return segTokens.some((tokens, seg) => {
    const start = segStart[seg];
    const carriesHard = hardRanges.some(([from, to]) =>
      from < start + tokens.length && start < to);
    return !carriesHard && isFullClause(tokens);
  });
}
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
      'notapplicable', 'asis'].includes(compact)) {
    return true;
  }
  if (tokens.some((token) => PLACEHOLDER_ANYWHERE.has(token) ||
      PLACEHOLDER_NUMERIC.test(token))) return true;
  // Keyboard mash and repeated filler (asdfasdf, qwerty,
  // blah blah) are placeholder shape, not evidence.
  if (tokens.some((token) =>
      /^(?:asdf|qwerty|qwertz|azerty|zxcv|hjkl|asdfgh)/.test(token) &&
      token.length >= 4)) return true;
  if (tokens.length >= 2 && tokens.every((token) =>
      token === tokens[0] &&
      ['blah', 'asdf', 'test', 'sample', 'demo', 'mock',
        'xxx', 'lorem'].includes(token))) return true;
  // A bare number (12345, 0000) or filler-name list
  // (foo bar, abc xyz) is placeholder shape, not evidence.
  if (tokens.every((token) => /^\d+$/.test(token))) {
    return true;
  }
  if (tokens.every((token) =>
      ['foo', 'bar', 'baz', 'foobar', 'abc', 'xyz', 'qux',
        'lorem', 'ipsum', 'dolor', 'sit', 'amet']
        .includes(token))) return true;
  // Round 41: a reason made ONLY of filler/assent words
  // ("test user", "approved by business", "known legacy",
  // "ok yes", "because stuff", "temp user") is the bare
  // placeholder wearing a second filler word. Any
  // substantive token ("admin guard rejects cross-tenant
  // requests", "business owner approved compensating
  // control after review") breaks the all-filler shape
  // and the claim rules below judge it.
  // Grammar words alone ("a", "no", "as") are not filler
  // evidence: a coverage surface "a" and a verdictReason
  // "no" are terse, not placeholder. An all-filler reason
  // needs at least one substantive filler token beside
  // any grammar ("no action", "not an issue").
  const GRAMMAR = ['a', 'an', 'the', 'as', 'is', 'are',
    'was', 'were', 'be', 'been', 'being', 'by', 'for',
    'of', 'to', 'in', 'on', 'at', 'or', 'and', 'it', 'its',
    'this', 'that', 'no', 'not', 'up', 't', 'per', 'do',
    'does', 'has', 'have', 'had', 'our', 'we', 'you', 'me',
    'my', 'here', 'there', 'all', 'any', 'some', 'more',
    'most', 'very', 'really', 'just', 'also', 'still',
    'yet', 'already', 'currently', 'presently'];
  if (tokens.length >= 2 && tokens.every((token) =>
      PLACEHOLDER_FILLER.has(token)) &&
      tokens.some((token) => !GRAMMAR.includes(token))) {
    return true;
  }
  // Assent by role (round 43): "owner approved" /
  // "security approved" (leadership/management/business
  // approved likewise) names no evidence when that is
  // all the reason is; a substantive clause beside it
  // ("business owner approved compensating control
  // after review") is a claim the rules below judge,
  // and "owner accepted" stays the terse assent it was.
  if (tokens.length <= 4 && tokens.some((token, at) =>
        ['owner', 'security', 'leadership', 'management',
          'business'].includes(token) &&
        tokens[at + 1] === 'approved') &&
      tokens.every((token) =>
        PLACEHOLDER_FILLER.has(token) ||
        GRAMMAR.includes(token) ||
        ['owner', 'security', 'leadership'].includes(token))) {
    return true;
  }
  // "guard exists" / "business decision" (round 43)
  // dismiss by phrase; bare "guard" is a terse real
  // reason/name and bare "decision" a section title, so
  // neither word is filler alone.
  if (tokens.length <= 4 &&
      ((tokens.includes('guard') &&
        tokens.some((token) =>
          ['exists', 'exist', 'present'].includes(token))) ||
       (tokens.includes('business') &&
        tokens.includes('decision')) ||
       (tokens.includes('tracked') &&
        tokens.includes('elsewhere'))) &&
      tokens.every((token) =>
        PLACEHOLDER_FILLER.has(token) ||
        GRAMMAR.includes(token) ||
        ['guard', 'decision', 'tracked'].includes(token))) {
    return true;
  }
  // Dismissal verb with only filler beside it
  // (round 44): "verified safe", "reviewed by
  // security", "tested in staging" name no evidence;
  // two evidence verbs joined by "and" ("reviewed
  // and verified") or a substantive token beside
  // one is a claim the rules below judge.
  const dismissalVerbs = ['reviewed', 'tested',
    'verified', 'validated'];
  if (tokens.length <= 5 &&
      tokens.filter((token) =>
        dismissalVerbs.includes(token)).length === 1 &&
      tokens.every((token) =>
        PLACEHOLDER_FILLER.has(token) ||
        GRAMMAR.includes(token) ||
        dismissalVerbs.includes(token))) {
    return true;
  }
  if (tokens.length === 1) {
    return !GRAMMAR.includes(tokens[0]) &&
      (PLACEHOLDER_EXACT.has(tokens[0]) ||
       PLACEHOLDER_FILLER.has(tokens[0]));
  }
  // Fake subject: unknown/nobody/fake/imaginary/
  // nonexistent + a control noun ("unknown guard
  // rejects cross-tenant requests in
  // staging") names no control that could reject anything;
  // only a separate real clause rescues it.
  if (hasFakeSubject(tokens)) {
    return !hasSeparatorClause(value);
  }
  // Placeholder matches: every phrase occurrence (longest
  // first, non-overlapping), a leading marker, or (short
  // text) a trailing undecided marker. Remainder = tokens
  // minus all matches, judged for an evidence claim.
  const found = [];
  tokens.forEach((token, at) => {
    for (const phrase of PLACEHOLDER_BY_FIRST.get(token) || []) {
      if (phrase.every((word, offset) =>
        tokens[at + offset] === word)) {
        found.push({ at, length: phrase.length, phrase });
      }
    }
  });
  found.sort((a, b) => b.length - a.length || a.at - b.at);
  const matches = [];
  for (const candidate of found) {
    const overlaps = matches.some((match) =>
      candidate.at < match.at + match.length &&
      match.at < candidate.at + candidate.length);
    if (!overlaps) matches.push(candidate);
  }
  if (!matches.length && PLACEHOLDER_LEADING.has(tokens[0])) {
    matches.push({ at: 0, length: 1, phrase: [tokens[0]] });
  }
  if (!matches.length && tokens.length <= 4) {
    const at = tokens.findIndex((token) =>
      ['later', 'unknown', 'pending', 'undecided',
       'unverified', 'unconfirmed', 'postponed',
       'unresolved', 'untested', 'awaited'].includes(token));
    if (at !== -1) {
      matches.push({ at, length: 1, phrase: [tokens[at]] });
    }
  }
  if (!matches.length && options.terseReason &&
      ['unknown', 'none', 'xxx'].includes(tokens[0])) {
    matches.push({ at: 0, length: 1, phrase: [tokens[0]] });
  }
  if (!matches.length) return false;
  const remainder = tokens.filter((token, at) =>
    !matches.some((match) =>
      at >= match.at && at < match.at + match.length));
  const defectOnly = matches.every((match) =>
    isDefectPhrase(match.phrase));
  // Knowledge-absence markers (unknown/pending/undecided/
  // later) are not defect assertions: a bare noun beside
  // one is not evidence, however concrete.
  const absenceMarker = matches.some((match) =>
    match.length === 1 && ['unknown', 'pending',
      'undecided', 'later'].includes(match.phrase[0]));
  if (matches.some((match) => isHardDeferral(match.phrase))) {
    // Copula defect sentence: "evidence missing from logs
    // is the defect" states where the evidence is missing
    // and what that means; a stuffed noun ("evidence
    // missing ownership") states neither.
    const copulaAt = remainder.findIndex((token) =>
      ['is', 'are', 'was', 'were'].includes(token));
    const sourceNouns = new Set(['log', 'logs', 'audit',
      'record', 'records', 'handler', 'guard', 'middleware',
      'database', 'session', 'sessions', 'trace', 'traces',
      'response', 'request', 'requests', 'account', 'user',
      'users', 'file', 'files', 'path', 'code', 'build']);
    const source = copulaAt === -1 ? [] : remainder
      .slice(1, copulaAt)
      .filter((token) => !['the', 'a', 'an'].includes(token));
    const predicate = copulaAt === -1 ? [] : remainder
      .slice(copulaAt + 1)
      .filter((token) => !['the', 'a', 'an'].includes(token));
    const copulaDefect = remainder.length >= 5 &&
      ['from', 'in', 'on', 'at'].includes(remainder[0]) &&
      copulaAt >= 2 && copulaAt <= 4 &&
      source.length >= 1 &&
      source.every((token) => sourceNouns.has(token)) &&
      predicate.length === 1 &&
      ['defect', 'issue', 'problem', 'gap', 'finding',
       'vulnerability', 'leak'].includes(predicate[0]);
    if (copulaDefect) return false;
    return !hasSeparatorClause(value);
  }
  return !hasEvidenceClaim(remainder, tokens.length,
    defectOnly, absenceMarker);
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
const SOURCE_EXT = new RegExp('\\.(?:' + SOURCE_EXTS + ')$', 'i');
function isSecretSegment(segment) {
  // Confusable / zero-width / fullwidth spellings judge as
  // the name they read as (Cyrillic credentials.json, .env
  // with a Cyrillic e, fullwidth, cred\u200bentials): strip
  // invisible characters (never space-break them), fold
  // lookalikes, and trim space / a Windows ADS suffix before
  // matching, so the citation, hash, and corpus definitions
  // cannot be laundered by spelling.
  segment = foldConfusables(String(segment)
    .replace(/[\u0000-\u001f\u007f-\u009f]/gu, ''))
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
  // Percent-encoded spellings judge as the name they decode
  // to (src/%63redentials.json, src/cred%65ntials.json are
  // credentials.json; a SARIF export of either is
  // [redacted-path]). Decode bounded levels of %XX before
  // segmenting, so an encoded separator/dot cannot hide a
  // segment either; a literal % not followed by hex (the
  // 100%.md filename) is left alone. The cap is 8 levels
  // (quadruple-encoded %25252563redentials.json decodes to
  // credentials.json in 4); every pass that changes the
  // string strictly shrinks it (%XX is 3 chars, the decoded
  // char is 1), so the bounded loop is linear in the path.
  // Fold first: a fullwidth percent (\uFF0563redentials)
  // is the percent-encoding it reads as.
  let decoded = foldConfusables(file);
  for (let level = 0; level < 8; level += 1) {
    const next = decoded.replace(/%([0-9a-f]{2})/gi,
      (match, hex) => String.fromCharCode(parseInt(hex, 16)));
    if (next === decoded) break;
    decoded = next;
  }
  const segments = decoded.split(/[/\\]/);
  // Credential-store path pairs whose parts are innocent
  // alone: the GitHub CLI store .config/gh/hosts.yml (and
  // the .yaml spelling, any gh/hosts.* tail), and the Docker
  // client config docker/config.json / .docker/config.json
  // (registry auths live there; a bare config.json elsewhere
  // stays citable).
  // Pair tails do not launder the store: ANY tail after the
  // store filename still names it — repeated backup suffixes
  // (config.json.bak.bak, hosts.yml.old.bak), numeric/editor
  // tails (config.json.1, config.json~.bak, hosts.yml.txt),
  // a trailing dot, or a Windows ADS suffix (config.json:ads).
  // Stripping one known suffix left the rest citable, so the
  // pair matches on the store filename as a prefix:
  // docker/config.json<anything>, gh/hosts.y*ml<anything>.
  // Bare config.json/hosts.yaml elsewhere stay citable, as
  // does docker/readme.md: only the docker/gh pair matches.
  // Round 30 pairs: docker/config.yaml|yml is the same
  // registry-auth store in YAML spelling, and gh/hosts is
  // the GitHub CLI store under any extension or none
  // (gh/hosts.json, bare gh/hosts). An auth/ directory is a
  // module (src/auth/session.ts citable), but auth/ plus a
  // data filename (auth/value.txt, auth/config.json,
  // auth/data.json, auth/creds.txt, auth/store.txt) is a
  // credential store: the data stem on a non-source (or
  // bare-stem-data) extension trips, source files under
  // auth/ stay citable.
  const lower = segments.map((segment) =>
    foldConfusables(segment).trim().toLowerCase());
  for (let at = 0; at + 1 < lower.length; at += 1) {
    if (lower[at] === 'gh' &&
        /^hosts(?:[._-].*)?$/.test(lower[at + 1])) {
      return true;
    }
    if (['docker', '.docker'].includes(lower[at]) &&
        /^config\.(?:json|ya?ml)/.test(lower[at + 1])) {
      return true;
    }
    // src/auth/tokens.css (and app/lib/frontend/
    // components/packages/ui auth/tokens.css) is a
    // design-token stylesheet in a source tree and stays
    // citable; a
    // bare auth/tokens.css (no src/ source-tree parent) is
    // a credential store and stays secret. Only the
    // design-token filename shape is exempt — src/auth/
    // credentials.css and friends still trip below.
    // Round 32: the source-tree parent is any known
    // source root (app/lib/frontend/src/components/
    // packages/ui, round 33 web/client), at any depth
    // (x/src/auth/...); an arbitrary parent
    // (x/auth/tokens.css) stays secret.
    const srcAuthDesignTokens = at > 0 &&
      ['src', 'app', 'lib', 'frontend', 'components',
       'packages', 'ui', 'web', 'client']
        .includes(lower[at - 1]) &&
      /^(?:(?:design|my|brand|colou?r|spacing|theme|ui|style|font|typography|layout|app|base|core|global|semantic|component|palette|auth)[_-])?tokens?\.(?:css|scss|sass|less|stylus|postcss)(?:\.map)?$/
        .test(lower[at + 1]);
    if (lower[at] === 'auth' && !srcAuthDesignTokens &&
        /^(?:value|values|config|data|creds|credentials?|store|secrets?|tokens?|passwords?|auth)(?:[._-].*)?$/
          .test(lower[at + 1]) &&
        !/\.(?:js|mjs|cjs|jsx|ts|tsx|mts|cts|py|rb|go|java|php|rs|cs|kt|swift|c|cpp|h)$/
          .test(lower[at + 1])) {
      return true;
    }
  }
  // A token module inside the source tree (src/token.fish,
  // src/token.ps1, and the long-form document/shell kin
  // src/token.psm1/.htm/.markdown) is code discussing
  // tokens and stays citable; the same bare stem at the
  // repo root (token.fish, token.ps1) is a dump script and
  // is secret-named by the bare-stem rule above. The
  // exception is exactly that shape: no other stem, no
  // other directory, no other extension (src/token.md and
  // src/credentials.markdown stay secret).
  const citableTokenModule = segments.length === 2 &&
    lower[0] === 'src' &&
    /^token\.(?:fish|ps1|psm1|htm|markdown)$/.test(lower[1]);
  return segments.some((segment, at) =>
    !(citableTokenModule && at === 1) &&
    isSecretSegment(segment));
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
        // An empty string literal is a falsy constant, not
        // blank space: emit 0 (same width) so dead-code
        // folding sees if ("") / if ('') / if (``) as dead.
        // A non-empty string literal is a truthy constant:
        // emit 1 so folding sees "x" ? null : function ...
        // as the dead branch it is (the content itself
        // still blanks, so a name inside a string is never
        // a definition). A template opening with an
        // interpolation could still evaluate empty, so it
        // blanks to unknown.
        if (line[at + 1] === char) {
          out += '0 '; at += 2; continue;
        }
        state = char === '`' ? 'template' : char;
        if (char === '`' && line[at + 1] === '$' &&
            line[at + 2] === '{') {
          blank(at, at + 1);
        } else {
          out += '1';
        }
        at += 1; continue;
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
// Constant-expression folding for dead-code headers:
// if (false || false), if (!!false), if (1 === 0),
// if (true === false), if (""), if (NaN),
// switch (false) { case true: ... } are dead however they
// are spelled. Round 31 spellings fold too: if (0n),
// if (0x0) (hex/binary/octal/bigint literals), if (1-1)
// (arithmetic), if (void 0). Only literals (incl.
// NaN/Infinity and the empty-string 0 marker from
// codeOnlyLines), !, void, arithmetic, &&, ||,
// equality/comparison, and parentheses fold; anything
// else is unknown (never dead). A for-loop condition folds
// with its initializer substituted (for (let i = 0; i < 0;
// i++) never runs).
const CONST_UNKNOWN = Symbol('const-unknown');
function constExprValue(expr) {
  // Array/object literals are truthy constants however
  // empty: [] ? null : function ... and ({}) ? null :
  // function ... put the definition in the dead branch
  // exactly like "x" ? null : function ... (round 34).
  const trimmed = String(expr).trim();
  if (/^\[[\s\S]*\]$/.test(trimmed) ||
      /^\(\s*\{[\s\S]*\}\s*\)$/.test(trimmed) ||
      /^\{[\s\S]*\}$/.test(trimmed)) return true;
  const tokens = String(expr).match(
    /===|!==|<=|>=|==|!=|&&|\|\||\*\*|[()!<>+\-*/%&|^~]|[A-Za-z_$][\w$]*|0[xX][0-9a-fA-F_]+n?|0[bB][01_]+n?|0[oO][0-7_]+n?|(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?n?/g);
  if (!tokens || tokens.join('') !==
      String(expr).replace(/\s+/g, '')) return CONST_UNKNOWN;
  let at = 0;
  const parseOr = () => {
    let value = parseAnd();
    while (tokens[at] === '||') {
      at += 1;
      const right = parseAnd();
      value = value === CONST_UNKNOWN || right === CONST_UNKNOWN
        ? CONST_UNKNOWN : (value || right);
    }
    return value;
  };
  const parseAnd = () => {
    let value = parseBitOr();
    while (tokens[at] === '&&') {
      at += 1;
      const right = parseBitOr();
      value = value === CONST_UNKNOWN || right === CONST_UNKNOWN
        ? CONST_UNKNOWN : (value && right);
    }
    return value;
  };
  // Bitwise levels (round 32): if (0|0), if (0&1),
  // if (1^1) fold like the arithmetic spellings.
  const parseBitwise = (next, ops) => () => {
    let value = next();
    while (ops.includes(tokens[at])) {
      const op = tokens[at];
      at += 1;
      const right = next();
      value = typeof value === 'number' &&
        typeof right === 'number'
        ? (op === '|' ? value | right
          : op === '^' ? value ^ right : value & right)
        : CONST_UNKNOWN;
    }
    return value;
  };
  const parseBitAnd = parseBitwise(
    () => parseEquality(), ['&']);
  const parseBitXor = parseBitwise(parseBitAnd, ['^']);
  const parseBitOr = parseBitwise(parseBitXor, ['|']);
  const parseEquality = () => {
    let value = parseAdditive();
    while (['===', '!==', '==', '!=', '<', '>', '<=', '>=']
        .includes(tokens[at])) {
      const op = tokens[at];
      at += 1;
      const right = parseAdditive();
      if (value === CONST_UNKNOWN || right === CONST_UNKNOWN) {
        value = CONST_UNKNOWN;
      } else if (op === '===') value = value === right;
      else if (op === '!==') value = value !== right;
      else if (op === '==') value = value == right; // eslint-disable-line eqeqeq
      else if (op === '!=') value = value != right; // eslint-disable-line eqeqeq
      else if (op === '<') value = value < right;
      else if (op === '>') value = value > right;
      else if (op === '<=') value = value <= right;
      else value = value >= right;
    }
    return value;
  };
  const parseAdditive = () => {
    let value = parseMultiplicative();
    while (tokens[at] === '+' || tokens[at] === '-') {
      const op = tokens[at];
      at += 1;
      const right = parseMultiplicative();
      value = typeof value === 'number' &&
        typeof right === 'number'
        ? (op === '+' ? value + right : value - right)
        : CONST_UNKNOWN;
    }
    return value;
  };
  const parseMultiplicative = () => {
    let value = parseUnary();
    while (['*', '/', '%', '**'].includes(tokens[at])) {
      const op = tokens[at];
      at += 1;
      const right = parseUnary();
      if (typeof value !== 'number' ||
          typeof right !== 'number') {
        value = CONST_UNKNOWN;
      } else if (op === '*') value *= right;
      else if (op === '/') value /= right;
      else if (op === '%') value %= right;
      else value **= right;
    }
    return value;
  };
  const parseUnary = () => {
    if (tokens[at] === 'void') {
      at += 1;
      parseUnary();
      return undefined;
    }
    if (tokens[at] === '!' || tokens[at] === '-' ||
        tokens[at] === '+' || tokens[at] === '~') {
      const op = tokens[at];
      at += 1;
      const value = parseUnary();
      if (value === CONST_UNKNOWN) return CONST_UNKNOWN;
      return op === '!' ? !value
        : typeof value === 'number'
          ? (op === '-' ? -value
            : op === '~' ? ~value : +value)
          : CONST_UNKNOWN;
    }
    return parsePrimary();
  };
  const parsePrimary = () => {
    const token = tokens[at];
    at += 1;
    if (token === '(') {
      const value = parseOr();
      if (tokens[at] !== ')') return CONST_UNKNOWN;
      at += 1;
      return value;
    }
    if (token === 'true') return true;
    if (token === 'false') return false;
    if (token === 'null') return null;
    if (token === 'undefined') return undefined;
    if (token === 'NaN') return NaN;
    if (token === 'Infinity') return Infinity;
    if (/^[\d.]/.test(token || '')) {
      return Number(token.replace(/_/g, '').replace(/n$/, ''));
    }
    return CONST_UNKNOWN;
  };
  const value = parseOr();
  return at === tokens.length ? value : CONST_UNKNOWN;
}
function headerCondition(header, keyword) {
  const match = new RegExp('\\b' + keyword +
    '\\s*\\((.*)\\)\\s*$').exec(header);
  return match ? constExprValue(match[1]) : CONST_UNKNOWN;
}
function forConditionValue(init, condition) {
  const assigned = /^(?:let|var|const)?\s*([A-Za-z_$][\w$]*)\s*=\s*(-?\d+(?:\.\d+)?)$/
    .exec(String(init).trim());
  let cond = String(condition);
  if (assigned) {
    cond = cond.replace(
      new RegExp('\\b' + assigned[1] + '\\b', 'g'),
      assigned[2]);
  }
  return constExprValue(cond);
}
function controlDefinitionAt(code, name, following = '') {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (!/^[A-Za-z_$][\w$]*$/.test(name)) {
    // A non-identifier control name: exact phrase on a code
    // line (comments/strings already blanked) is the claim.
    return new RegExp('(^|[^\\w$])' + escaped + '([^\\w$]|$)')
      .test(code) ? 0 : -1;
  }
  // Alias / declaration forms are mentions, not definitions,
  // and are final (no sibling pattern resurrects them):
  // const NAME = guard.NAME / existingGuard (bare or member
  // RHS), exports.NAME = guard.NAME, this.NAME = guard,
  // Guard.prototype.NAME = guardFn, export const NAME: Guard
  // = guard, declare function NAME(): boolean, and an
  // overload/interface signature NAME(...): Type; with no
  // body. A factory call (const NAME = makeGuard()) and a
  // function/arrow/class RHS remain definitions.
  const aliasRhs = '[A-Za-z_$][\\w$]*(?:\\s*\\.\\s*' +
    '[A-Za-z_$][\\w$]*)*\\s*(?:;|,|}|$|\\|\\||&&|\\?\\?)';
  // Reflect.get(guard, "NAME") / Object.assign(guard.NAME)
  // / makeGuard().NAME fetch an existing guard through a
  // call, exactly like the member alias; a bare factory
  // call (makeGuard()) remains a definition.
  const fetchRhs = '(?:Reflect\\s*\\.\\s*get\\s*\\(|' +
    'Object\\s*\\.\\s*assign\\s*\\(|' +
    '[A-Za-z_$][\\w$.]*\\s*\\([^)]*\\)\\s*\\.\\s*' +
    escaped + '\\b)';
  // Wrapper-arg alias (rounds 32-34): ANY identifier call
  // whose first argument is a member alias wraps/fetches
  // an existing guard exactly like the bare member RHS —
  // xyz/throttle/once/memo/cache/lazy/promisify/partial/
  // protect/secure/withGuard(guard.NAME) and every other
  // spelling, including one nested call deep
  // (xyz(wrap(guard.NAME))). The known wrapper names also
  // reject a bare-identifier argument (wrap(existing)).
  // A factory call remains a definition: xyz(makeGuard())
  // and makeGuard() take no member-alias argument.
  const memberAlias = '[A-Za-z_$][\\w$]*' +
    '(?:\\s*\\.\\s*[A-Za-z_$][\\w$]*)+';
  const anyCall = '[A-Za-z_$][\\w$]*' +
    '(?:\\s*\\.\\s*[A-Za-z_$][\\w$]*)*\\s*\\(\\s*';
  const wrapperRhs = '(?:' +
    // Known wrappers, bare or member argument.
    '(?:[A-Za-z_$][\\w$]*\\s*\\.\\s*)?' +
    '(?:wrap|identity|memoize|memo|bind|compose|pipe|' +
    'curry|debounce|throttle|once|cache|lazy|promisify|' +
    'partial|protect|secure|withGuard|mock|wrapper)' +
    '\\s*\\(\\s*[A-Za-z_$][\\w$]*' +
    '(?:\\s*\\.\\s*[A-Za-z_$][\\w$]*)*\\s*(?:,|\\))' +
    '|' +
    // Any call, member-alias argument (one nesting deep).
    anyCall + '(?:' + memberAlias + '\\s*(?:,|\\))' +
    '|' + anyCall + memberAlias + '\\s*(?:,|\\)))' +
    ')';
  const aliasPatterns = [
    new RegExp('\\b(?:const|let|var)\\s+' + escaped +
      '\\b\\s*(?::[^=;]+)?=\\s*' + aliasRhs),
    new RegExp('[\\w$.]+\\.' + escaped + '\\s*=\\s*' +
      aliasRhs),
    new RegExp('\\bdeclare\\s+(?:async\\s+)?function\\s*\\*?\\s*' +
      escaped + '\\b'),
    new RegExp('\\babstract\\s+(?:async\\s+)?' + escaped +
      '\\s*\\('),
    // .bind/.call/.apply alias: const NAME =
    // guard.NAME.bind(guard) / .call(guard) / .apply(guard)
    // is the same mention as the bare member RHS, dressed
    // as a call so the factory pattern would accept it. A
    // factory call (makeGuard()) remains a definition.
    new RegExp('\\b(?:const|let|var)\\s+' + escaped +
      '\\b\\s*(?::[^=;]+)?=\\s*[A-Za-z_$][\\w$.]*' +
      '\\.(?:bind|call|apply)\\s*\\('),
    new RegExp('[\\w$.]+\\.' + escaped +
      '\\s*=\\s*[A-Za-z_$][\\w$.]*\\.(?:bind|call|apply)\\s*\\('),
    new RegExp('\\b(?:const|let|var)\\s+' + escaped +
      '\\b\\s*(?::[^=;]+)?=\\s*' + fetchRhs),
    new RegExp('[\\w$.]+\\.' + escaped +
      '\\s*=\\s*' + fetchRhs),
    new RegExp('\\b(?:const|let|var)\\s+' + escaped +
      '\\b\\s*(?::[^=;]+)?=\\s*' + wrapperRhs),
    new RegExp('[\\w$.]+\\.' + escaped +
      '\\s*=\\s*' + wrapperRhs),
  ];
  // Dead ternary branch (round 32): const NAME = false ?
  // function NAME() {} : null defines nothing (the live
  // branch is null), and true ? null : function ... is
  // the same. A live definition branch stays a definition.
  const ternary = new RegExp('(?:\\b(?:const|let|var)\\s+' +
    escaped + '\\b\\s*(?::[^=;]+)?|[\\w$.]+\\.' + escaped +
    ')\\s*=\\s*([^?;]+?)\\?\\s*(.+)$').exec(code);
  if (ternary) {
    const condition = constExprValue(ternary[1]);
    if (condition !== CONST_UNKNOWN) {
      const splitAt = ternary[2].lastIndexOf(':');
      if (splitAt !== -1) {
        const thenBranch = ternary[2].slice(0, splitAt);
        const elseBranch = ternary[2].slice(splitAt + 1);
        const deadBranch = condition ? elseBranch : thenBranch;
        const liveBranch = condition ? thenBranch : elseBranch;
        const definitionBranch =
          /^\s*(?:async\s+)?(?:function\b|class\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>|[A-Za-z_$][\w$.]*\s*\()/;
        if (definitionBranch.test(deadBranch) &&
            !definitionBranch.test(liveBranch)) {
          return -1;
        }
      }
    }
  }
  // Multiline openers are judged by what follows: a const
  // opener whose next line is a bare/member alias RHS (or a
  // .bind/.call/.apply alias) is a mention, and a function
  // opener whose
  // signature ends in ";" is an overload declaration, not a
  // definition — the opener line alone proves nothing.
  const constOpener = new RegExp('\\b(?:const|let|var)\\s+' +
    escaped + '\\b\\s*(?::[^=;]+)?=\\s*$').test(code);
  const functionOpener = new RegExp(
    '\\b(?:function|func|fn|def)\\s*\\*?\\s*' + escaped +
    '\\s*(?:<[^>]*>|\\[[^\\]]+\\])?\\s*\\([^)]*$').test(code);
  if (constOpener) {
    const next = following.trim();
    if (!next ||
        new RegExp('^' + aliasRhs).test(next) ||
        new RegExp('^' + fetchRhs).test(next) ||
        new RegExp('^' + wrapperRhs).test(next) ||
        /^[A-Za-z_$][\w$.]*\.(?:bind|call|apply)\s*\(/.test(next)) {
      return -1;
    }
  }
  if (functionOpener) {
    let depth = 1;
    let at = 0;
    while (at < following.length && depth > 0) {
      if (following[at] === '(') depth += 1;
      if (following[at] === ')') depth -= 1;
      at += 1;
    }
    const rest = following.slice(at);
    const brace = rest.indexOf('{');
    const semi = rest.indexOf(';');
    if (depth > 0 || brace === -1 ||
        (semi !== -1 && semi < brace)) {
      return -1;
    }
  }
  if (aliasPatterns.some((pattern) => pattern.test(code))) {
    return -1;
  }
  const fnRhs = '(?:async\\s+)?(?:function\\b|class\\b|' +
    'lambda\\b|<[^>]*>\\s*\\([^)]*\\)\\s*=>' +
    '|\\([^)]*\\)\\s*=>|[A-Za-z_$][\\w$]*\\s*=>)';
  const patterns = [
    // function NAME(...) { / function* NAME(...) { (async
    // generator too) / func NAME(...) bool { (plain Go
    // return type) / fn NAME(...) { (body required: a
    // signature ending ; is a declaration, not a
    // definition), def NAME(...):, Go receiver method,
    // C++ Class::NAME(...) {.
    new RegExp('\\b(?:function|func|fn)\\s*\\*?\\s*' +
      escaped + '\\s*(?:<[^>]*>|\\[[^\\]]+\\])?\\s*\\([^)]*\\)' +
      '\\s*(?:->[^{;]+|:[^{;]+|\\([^)]*\\)|' +
      // Go return types: []string, *Guard, *[]Guard,
      // chan bool, <-chan bool, <-chan<-chan bool,
      // chan<- bool, func(bool) bool, map[string]bool,
      // plain bool.
      'func\\s*\\([^)]*\\)\\s*(?:\\([^)]*\\)|' +
      '[A-Za-z_$][\\w$.[\\]*]*)?|' +
      '\\[\\]\\s*[A-Za-z_$][\\w$.]*|' +
      '\\*\\s*(?:\\[\\]\\s*)?[A-Za-z_$][\\w$.]*|' +
      '(?:<-\\s*)?chan\\s*(?:<-\\s*)?' +
      '(?:chan\\s*(?:<-\\s*)?)?[A-Za-z_$][\\w$.]*|' +
      'chan\\s*<-\\s*[A-Za-z_$][\\w$.]*|' +
      'map\\[[^\\]]+\\]\\s*[A-Za-z_$][\\w$.]*|' +
      '[A-Za-z_$][\\w$.[\\]*]*)?\\s*\\{'),
    new RegExp('\\bdef\\s+' + escaped + '\\s*\\([^)]*\\)' +
      '\\s*(?:->[^:;]+)?:'),
    new RegExp('\\bfunc\\s*\\([^)]*\\)\\s*' + escaped +
      '\\s*\\([^)]*\\)\\s*(?:[^{;]+)?\\{'),
    new RegExp('::' + escaped +
      '\\s*\\([^)]*\\)\\s*(?:const\\s*)?\\{'),
    // const/let/var NAME [: Type] = <definition RHS or call>
    // (bare/member alias RHS rejected above; require/import
    // are mentions).
    new RegExp('\\b(?:const|let|var)\\s+' + escaped +
      '\\b\\s*(?::[^=;]+)?=\\s*(?!require\\s*\\(|import\\b)' +
      '(?:' + fnRhs + '|[A-Za-z_$][\\w$.]*\\s*\\()'),
    // NAME = function/arrow/lambda/class, exports.NAME =
    // function/arrow/class (alias RHS rejected above),
    // NAME: function/arrow (object property definition)
    new RegExp('(?:^|[^\\w$.])' + escaped +
      '\\s*=\\s*' + fnRhs),
    new RegExp('\\b(?:exports|module\\.exports|prototype|this)\\.' +
      escaped + '\\s*=\\s*' + fnRhs),
    new RegExp('(?:^|[{,;])\\s*' + escaped +
      '\\s*:\\s*' + fnRhs),
    // Method shorthand, anchored or same-line inside an
    // object/class brace: async NAME(args) {,
    // const o = { NAME(req) {...} }, class G { NAME(req)
    // {...} }, public boolean NAME(args) { (body required).
    new RegExp('(?:^|[{,;])\\s*(?:(?:public|private|' +
      'protected|static|async|final|override|get|set)' +
      '\\s+|\\*\\s*)*' + escaped +
      '\\s*\\([^)]*\\)\\s*(?::[^{;]+)?\\{'),
    new RegExp('^\\s*(?:[\\w<>\\[\\].]+\\s+){1,4}' + escaped +
      '\\s*\\([^)]*\\)\\s*(?:throws\\s+[^{;]+)?\\{'),
    // class/interface/struct/enum/type NAME, #define NAME(
    new RegExp('\\b(?:class|interface|struct|enum|trait|' +
      'protocol|type)\\s+' + escaped + '\\b'),
    new RegExp('^\\s*#define\\s+' + escaped + '\\s*\\('),
    // Multiline definition openers: params or RHS continue
    // on the next line (function NAME( / const NAME =).
    new RegExp('\\b(?:function|func|fn|def)\\s*\\*?\\s*' +
      escaped + '\\s*(?:<[^>]*>|\\[[^\\]]+\\])?\\s*\\([^)]*$'),
    new RegExp('\\b(?:const|let|var)\\s+' + escaped +
      '\\b\\s*(?::[^=;]+)?=\\s*$'),
    // Private member definition: #NAME(args) { / #NAME = ...
    new RegExp('#' + escaped + '\\s*(?:\\([^)]*\\)\\s*\\{|=)'),
  ];
  for (const pattern of patterns) {
    const match = pattern.exec(code);
    if (!match) continue;
    const nameAt = code.indexOf(name, match.index);
    const before = code.slice(0, nameAt === -1
      ? match.index : nameAt);
    // Dead code on the same line: guarded by a constant-
    // false condition (if/while (false|0|null|undefined|
    // !true), for (;false;), the else of if (true)), or
    // after return/throw/process.exit(...) (a hoisted
    // function declaration after return is the one
    // exception). Dead is final. Cross-line dead blocks
    // and unreachable statements are tracked by
    // controlNameAt's brace scanner.
    const hoistedFn = /\bfunction\s*\*?\s*$/.test(before);
    const deadCondition = [...before.matchAll(
      /\b(?:if|while)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)]
      .some((match) => {
        const value = constExprValue(match[1]);
        return value !== CONST_UNKNOWN && !value;
      });
    const forDead = [...before.matchAll(
      /\bfor\s*\(([^;]*);([^;]*);/g)].some((match) => {
        const value = forConditionValue(match[1], match[2]);
        return value !== CONST_UNKNOWN && !value;
      });
    const switchDead = [...before.matchAll(
      /\bswitch\s*\(([^()]*)\)\s*\{\s*case\s+([^:]+):/g)]
      .some((match) => {
        const value = constExprValue(match[1]);
        const label = constExprValue(match[2]);
        return value !== CONST_UNKNOWN &&
          label !== CONST_UNKNOWN && value !== label;
      });
    if (deadCondition || forDead || switchDead ||
        /\bfalse\s*&&/.test(before) ||
        (/\b(?:return|throw|break|continue)\b[^;]*;/
          .test(before) && !hoistedFn) ||
        (/\bprocess\.exit\s*\([^)]*\)\s*;/.test(before) &&
         !hoistedFn)) {
      return -1;
    }
    return match.index;
  }
  return -1;
}
// Range form: scan from the file start so block-comment /
// HTML-comment / string state at the cited lines is known
// (a citation into a comment's middle is stale for the
// baseline hash and the registry check alike), and track
// dead code across lines with a brace scanner: constant-
// false blocks (if (!true) {, while (false) {, for
// (;false;) {), the else branch of if (true) { ... }, and
// statements after an unconditional return / throw /
// process.exit(...) in the same block (a hoisted function
// declaration is the one exception). A definition inside
// a template interpolation stays rejected (strings are
// blanked whole); cite the definition line instead.
function controlNameAt(lines, start, end, name) {
  if (typeof name !== 'string' || !name.trim()) return false;
  // Lookahead past the cited range: a multiline opener on
  // the cited line is judged by the lines that complete it.
  const code = codeOnlyLines(
    lines.slice(0, Math.min(lines.length, end + 20)));
  // Frame stack; root frame is the module top level.
  const root = { dead: false, unreachable: false,
    ifTrue: false, hasSwitch: false, switchValue: undefined,
    switchMatched: false };
  let stack = [root];
  let segment = '';
  let parenDepth = 0;
  let pendingElseDead = false;
  let pendingDead = false;
  const deadHeader = (header) => {
    const condition = headerCondition(header, '(?:if|while)');
    if (condition !== CONST_UNKNOWN && !condition) {
      return true;
    }
    const forMatch = /\bfor\s*\(([^;]*);([^;]*);[^)]*\)\s*$/
      .exec(header);
    if (forMatch) {
      const value = forConditionValue(forMatch[1], forMatch[2]);
      return value !== CONST_UNKNOWN && !value;
    }
    return false;
  };
  const trueHeader = (header) => {
    const condition = headerCondition(header, 'if');
    return condition !== CONST_UNKNOWN && Boolean(condition);
  };
  // Scan text, updating stack/segment; returns the state
  // snapshot at the end of the text.
  const scan = (text, state) => {
    let { stack: frames, segment: seg, parenDepth: depth,
      pendingElseDead: elseDead,
      pendingDead: deadNext } = state;
    frames = frames.map((frame) => ({ ...frame }));
    for (const char of text) {
      if (char === '(') depth += 1;
      if (char === ')') depth = Math.max(0, depth - 1);
      if (char === '{') {
        const header = seg.trim();
        const parent = frames[frames.length - 1];
        const switchValue = headerCondition(header, 'switch');
        frames.push({
          dead: parent.dead || deadNext ||
            (parent.unreachable &&
             !/^(?:function|class)\b/.test(header)) ||
            deadHeader(header) ||
            (/\belse\b/.test(header) && elseDead),
          unreachable: false,
          ifTrue: trueHeader(header),
          hasSwitch: switchValue !== CONST_UNKNOWN,
          switchValue: switchValue === CONST_UNKNOWN
            ? undefined : switchValue,
          switchMatched: false,
        });
        seg = '';
        elseDead = false;
        deadNext = false;
        continue;
      }
      if (char === '}') {
        const popped = frames.length > 1
          ? frames.pop() : frames[0];
        elseDead = Boolean(popped.ifTrue);
        seg = '';
        deadNext = false;
        continue;
      }
      if (char === ';' && depth === 0) {
        const statement = seg.trim();
        if (/^(?:return|throw|break|continue)\b/
            .test(statement) ||
            /^process\.exit\s*\(/.test(statement)) {
          frames[frames.length - 1].unreachable = true;
        }
        seg = '';
        deadNext = false;
        continue;
      }
      if (char === ':' && depth === 0 &&
          /^(?:case\b.*|default)$/.test(seg.trim())) {
        const frame = frames[frames.length - 1];
        const label = seg.trim();
        if (frame.hasSwitch && label.startsWith('case')) {
          const value = constExprValue(
            label.slice(4).trim());
          if (value === CONST_UNKNOWN) {
            frame.unreachable = false;
          } else if (value === frame.switchValue) {
            frame.unreachable = false;
            frame.switchMatched = true;
          } else {
            frame.unreachable = true;
          }
        } else if (frame.hasSwitch) {
          frame.unreachable = frame.switchMatched;
        } else {
          frame.unreachable = false;
        }
        seg = '';
        continue;
      }
      if (char === '\n' && depth === 0) {
        // No-brace dead statement: "if (false)\nconst NAME
        // = ..." / "if (true) {} else\nconst NAME = ..."
        // The header line ends here; the next statement (or
        // block) is dead. A do-while header is not dead:
        // the body runs once.
        const header = seg.trim();
        if (deadHeader(header) ||
            (elseDead && /^else\b/.test(header))) {
          deadNext = true;
          seg = '';
          continue;
        }
      }
      seg += char;
    }
    return { stack: frames, segment: seg,
      parenDepth: depth, pendingElseDead: elseDead,
      pendingDead: deadNext };
  };
  let state = { stack, segment, parenDepth,
    pendingElseDead, pendingDead };
  for (let at = 0; at < Math.min(code.length, end); at += 1) {
    const line = code[at];
    if (at + 1 >= start && at + 1 <= end) {
      const following = code.slice(at + 1, at + 21).join('\n');
      const matchAt = controlDefinitionAt(line, name.trim(),
        following);
      if (matchAt !== -1) {
        const atMatch = scan(line.slice(0, matchAt), state);
        const frame = atMatch.stack[atMatch.stack.length - 1];
        const hoisted = /^\s*(?:export\s+)?(?:async\s+)?function\b/
          .test(line.slice(matchAt));
        if (!atMatch.pendingDead && !frame.dead &&
            !(frame.unreachable && !hoisted)) {
          return true;
        }
      }
    }
    state = scan(line + '\n', state);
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

// Canonical repository-relative POSIX path only: no schemes,
// drive letters, dot segments, duplicate slashes, or
// control/invisible characters — one spelling per file.
// Space, #, and % are ordinary filename characters
// (src/my file.js, src/C#/Program.cs, docs/100%.md are
// recordable); percent-encoded separators/dots (%2e, %2f,
// %5c, %00) stay rejected so an encoded traversal cannot
// ride through a downstream decoder, as do backslash, :,
// ?, and leading/trailing space or dot tricks in a segment.
// Downstream consumers that split on # or decode % must
// treat the recorded path as a literal filename.
function isRepoRelativePath(value) {
  if (typeof value !== 'string' || !value || value.length > 1024) return false;
  if (CONTROL_OR_BIDI.test(value) || /[\\:?]/.test(value)) {
    return false;
  }
  if (/%(?:2e|2f|5c|00)/i.test(value)) return false;
  if (value.startsWith('/') || value.endsWith('/')) return false;
  return value.split('/').every((part) => part &&
    part !== '.' && part !== '..' &&
    part === part.trim() && !part.endsWith('.'));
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
  // Never echo the raw unknown name: it may itself be
  // secret-shaped (a token pasted as a field name). Report
  // count and position instead.
  const keys = Object.keys(record);
  return keys
    .map((key, at) => allowed.has(key) ? null : at)
    .filter((at) => at !== null)
    .map((at, index, all) => label + ': unknown field ' +
      (index + 1) + ' of ' + all.length + ' at position ' +
      (at + 1) + ' (name redacted; allowed: ' +
      [...allowed].join(', ') + ')');
}

// Credential names that carry their value in a URL path or
// matrix segment (/token/<v>, /auth/<v>, ;state=<v>): ONE
// definition for scanner-leads descriptor redaction and
// supply-chain redactUrl, which drifted apart (PR #19 r2).
// Round 3: pair/segment judgement is by name TOKENS
// (camel/snake/kebab/digit-suffix/plural), not a flat
// alternation, so _token, refresh_token, sessionId,
// jsessionid, csrf, token2 and tokens redact while benign
// version/arch pairs and descriptor names
// (passwordPolicy, tokenType) stay readable.
const CREDENTIAL_URL_SEGMENT =
  'token|secret|password|passwd|api[-_]?key|x-api-key|' +
  'access[-_]?token|auth[-_]?token|refresh[-_]?token|' +
  'id[-_]?token|session|session[-_]?id|jsessionid|' +
  'credential|private[-_]?key|auth|code|state|nonce|key|' +
  'signature|x-amz-signature|x-goog-signature|sig|reset|' +
  'verification|magic|invite|confirmation|csrf|xsrf|otp|' +
  'bearer';
const CREDENTIAL_NAME_TOKENS = new Set([
  'token', 'secret', 'password', 'passwd', 'passphrase',
  'passcode', 'credential', 'auth', 'session', 'cookie',
  'jwt', 'bearer', 'csrf', 'xsrf', 'otp', 'totp', 'mfa',
  'pin', 'cvv', 'key', 'signature', 'sig', 'assertion',
  'psk', 'nonce', 'state', 'code', 'reset', 'verification',
  'magic', 'invite', 'confirmation', 'private', 'dsn',
  'wallet', 'mnemonic', 'salt', 'hmac', 'keystore',
]);
const DESCRIPTOR_NAME_TOKENS = new Set([
  'policy', 'type', 'consent', 'count', 'counts', 'length',
  'expiry', 'expires', 'lifetime', 'rotation', 'version',
  'domain', 'issuer', 'name', 'min', 'max', 'days', 'hours',
  'minutes', 'seconds', 'format', 'strength', 'secure',
  'algorithm', 'ttl', 'required', 'path', 'timeout',
  'method', 'provider', 'size', 'enabled', 'helper',
  'scheme', 'samesite',
]);
const PLURAL_NAME_TOKENS = {
  tokens: 'token', secrets: 'secret', passwords: 'password',
  credentials: 'credential', cookies: 'cookie',
  sessions: 'session', bearers: 'bearer', keys: 'key',
  codes: 'code', states: 'state', nonces: 'nonce',
};
function credentialNameTokens(name) {
  return String(name)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/).filter(Boolean)
    .map((token) => {
      const lower = token.toLowerCase()
        .replace(/([a-z])\d+$/, '$1');
      return PLURAL_NAME_TOKENS[lower] || lower;
    });
}
function isCredentialPairName(name, value) {
  const tokens = credentialNameTokens(name);
  if (!tokens.length) return false;
  const compact = tokens.join('');
  if (['jsessionid', 'phpsessid', 'connectsid', 'apikey',
    'sessionid'].includes(compact)) return true;
  const last = tokens[tokens.length - 1];
  // Descriptor names describe the credential, they do not
  // carry it (passwordPolicy=minimum12chars,
  // tokenType=bearer) — but the exemption holds only for
  // a non-secret-shaped value: secretName/tokenType/
  // tokenName/apiKeyName/authMethod=<secret> is a leak
  // wearing a descriptor name (PR #19 r4 SHOULD 4).
  if (DESCRIPTOR_NAME_TOKENS.has(last)) {
    return value !== undefined &&
      descriptorSecretShaped(value) &&
      tokens.some((token) =>
        CREDENTIAL_NAME_TOKENS.has(token));
  }
  if (tokens.length === 2 && tokens[0] === 'key' &&
      last === 'id') {
    return value !== undefined &&
      descriptorSecretShaped(value);
  }
  if (tokens[0] === 'public' && tokens.includes('key')) {
    return value !== undefined &&
      descriptorSecretShaped(value);
  }
  // Benign URL names (authUrl, loginUrl, callbackUrl) and
  // password-reset URLs name where, not a credential.
  if (['url', 'uri'].includes(last) &&
      (['login', 'service', 'api', 'base', 'site', 'home',
        'upload', 'callback', 'redirect', 'auth', 'logout',
        'register'].includes(tokens[0]) &&
       tokens.length === 2 ||
       tokens[tokens.length - 2] === 'reset')) return false;
  // Benign code nouns (errorCode, statusCode) describe.
  if (last === 'code' && tokens.length >= 2 &&
      tokens.slice(0, -1).some((token) =>
        ['error', 'status', 'source', 'http', 'exit',
          'response', 'zip', 'postal', 'area', 'country',
          'language', 'currency', 'color', 'colour', 'qr',
          'bar', 'product', 'item', 'sku'].includes(token))) {
    return false;
  }
  if (tokens.some((token) =>
      CREDENTIAL_NAME_TOKENS.has(token))) return true;
  // Compact spellings with no token boundary (mytoken,
  // tokenvalue) still carry the credential; a mere
  // substring does not (author, tokenize, secretary).
  if (['token', 'secret', 'password', 'passwd',
    'passphrase', 'passcode', 'credential', 'session',
    'cookie', 'csrf', 'xsrf', 'bearer', 'signature',
    'auth', 'jwt', 'otp'].some((suffix) =>
      compact.length > suffix.length &&
      compact.endsWith(suffix))) return true;
  return /^(?:token|secret|password|auth|session|cookie|csrf|bearer|jwt)(?:value|data|text|string|content|raw|material)$/
    .test(compact);
}
// Terminal route words that are destinations, not values:
// /auth/callback, /reset/password, /state/california,
// /key/rotation stay readable (PR #19 r3 SHOULD 11).
const BENIGN_SEGMENT_VALUES = new Set([
  'callback', 'authorize', 'authorization', 'login',
  'logout', 'register', 'signup', 'signin', 'password',
  'reset', 'verify', 'verification', 'confirm',
  'confirmation', 'rotation', 'california', 'required',
  'enabled', 'disabled', 'active', 'pending', 'true',
  'false', 'none', 'null', 'example', 'bearer', 'basic',
  'authenticated', 'pending_review',
]);
function secretShapedValue(value, specific) {
  const bare = String(value);
  if (!bare || bare === '[redacted]') return false;
  if (BENIGN_SEGMENT_VALUES.has(bare.toLowerCase())) {
    return false;
  }
  if (/^[A-Za-z]/.test(bare) && /\d/.test(bare)) {
    return bare.length >= (specific ? 6 : 8);
  }
  if (/^\d+$/.test(bare)) return bare.length >= 6;
  if (/^[A-Za-z]+$/.test(bare)) return bare.length >= 16;
  return bare.length >= (specific ? 8 : 12) &&
    /[A-Za-z]/.test(bare);
}
// A value that is a credential until proven otherwise,
// judged stricter than secretShapedValue because it
// overrides a descriptor name: descriptor-shaped values
// (bearer, oauth, mysecret, minimum12chars, enabled123,
// a word-separated name, a domain, a number/version, an
// algorithm name) stay readable; a long letter+digit
// blob, a mixed-case blob, or a token-shaped segment
// under secretName/tokenType/authMethod redacts.
function descriptorSecretShaped(value) {
  const bare = String(value)
    .replace(/^[\"'([{<]+/, '').replace(/[\"')\]}>.,;:!?|*~]+$/, '');
  if (!bare || bare === '[redacted]') return false;
  if (BENIGN_SEGMENT_VALUES.has(bare.toLowerCase())) {
    return false;
  }
  if (/^(?:example|enabled|disabled|required|documented|redacted|placeholder|active|pending|authenticated)\d*$/i
      .test(bare)) return false;
  if (/^(?:minimum|maximum|min|max|atleast|atmost)\d+[a-z]+$/i
      .test(bare)) return false;
  if (/^\d+(?:\.\d+)*$/.test(bare)) return false;
  if (/^[a-z]+(?:[-_][a-z]+)+(?:[-_]\d+)?$/i.test(bare) &&
      bare === bare.toLowerCase()) return false;
  if (/^[a-z]+(?:[-_]\d+)+$/.test(bare)) return false;
  if (/^[a-z][a-z0-9-]*\.[a-z]{2,}(?:\.[a-z]{2,})?$/
      .test(bare)) return false;
  if (/^(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521))$/
      .test(bare)) return false;
  if (isSecretShapedUrlSegment(bare)) return true;
  if (/^[A-Za-z]+$/.test(bare)) {
    return bare.length >= 24 && !dictionaryLikeWord(bare);
  }
  if (/[A-Za-z]/.test(bare) && /\d/.test(bare)) {
    if (bare.length >= 12) return true;
    return bare.length >= 10 && /[a-z]/.test(bare) &&
      /[A-Z]/.test(bare);
  }
  return bare.length >= 12 && /[A-Za-z]/.test(bare);
}
// Does the value after a credential segment/pair name
// redact? Strong names (token, otp, x-api-key, csrf...)
// redact short values too (/token/Ab1Cd2, /otp/<10
// letters>); weak common names (auth, code, state, nonce,
// key, reset) need a secret-shaped value, so terminal
// routes stay readable while /reset/123456 redacts. In a
// name=value pair the bar is lower still (PR #19 r4):
// code=12345, reset=12345, token=abc, and otp=123 are
// credential pairs, not routes.
function credentialValueRedacts(name, value, options = {}) {
  if (!isCredentialPairName(name, value)) return false;
  const bare = String(value).replace(/[.,;:!?|*~]+$/, '');
  if (!bare || bare.startsWith('[redacted')) return false;
  if (BENIGN_SEGMENT_VALUES.has(bare.toLowerCase()) ||
      /^(?:example|enabled|disabled|required|documented|redacted|placeholder|active|pending|authenticated)\d*$/i
        .test(bare)) return false;
  const tokens = credentialNameTokens(name);
  const weak = tokens.every((token) =>
    ['auth', 'code', 'state', 'nonce', 'key', 'reset',
      'oauth', 'x', 'value', 'data', 'text', 'string',
      'content', 'raw', 'material'].includes(token));
  if (weak) {
    // An HTTP error name is a code value, not a credential:
    // code: NotFound404 stays readable (PR #19 r4).
    if (/^(?:NotFound|BadRequest|Unauthorized|Forbidden|InternalServerError|ServiceUnavailable|MethodNotAllowed|NotAcceptable|RequestTimeout|Conflict|Gone|UnprocessableEntity|TooManyRequests)\d{3}$/
        .test(bare)) return false;
    if (secretShapedValue(bare, true)) return true;
    return Boolean(options.pair) &&
      (/^\d{4,}$/.test(bare) ||
       (/[A-Za-z]/.test(bare) && /\d/.test(bare) &&
        bare.length >= 5));
  }
  if (options.pair) return bare.length >= 3;
  return bare.length >= 4;
}
// A long letters-only word that reads as language, not a
// random token: lowercase/Capitalized, a vowel ratio in
// the pronounceable band, and no long consonant cluster
// (internationalizationmanagement stays readable while
// abcdefghijklmnopqrstuvwx redacts; PR #19 r4).
function dictionaryLikeWord(value) {
  const bare = String(value);
  if (!/^[a-z]+$/.test(bare) &&
      !/^[A-Z][a-z]+$/.test(bare)) return false;
  const lower = bare.toLowerCase();
  const vowels = (lower.match(/[aeiou]/g) || []).length;
  const ratio = vowels / lower.length;
  if (ratio < 0.25 || ratio > 0.6) return false;
  return !/[^aeiou]{5,}/.test(lower);
}
// A dated file stem: a lowercase word wearing a year or a
// full date (report2024final, invoice20240115,
// backup20240101, report-2024-01-15) is a filename, not
// a token; the digits are the date and nothing else.
function datedFileStem(stem) {
  return /^[a-z]{3,}(?:[-_][a-z]+)*[-_]?(?:(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])|(?:19|20)\d{2}(?:[-_](?:0[1-9]|1[0-2])(?:[-_](?:0[1-9]|[12]\d|3[01]))?)?)(?:[-_]?[a-z]+)*$/
    .test(stem);
}
// A 12-13 char dotted stem that is token-shaped rather
// than a package name: mixed case with digits
// (AbCd1234EfGh), letter/digit alternation
// (a1b2c3d4e5f6), or consonant-heavy letter runs around
// digits (abcd1234efgh). Package names wearing a version
// (myapp1234567, typescript502) stay readable.
function secretDottedStem(stem) {
  if (!/^[A-Za-z0-9_-]{12,13}$/.test(stem)) return false;
  if (!/[A-Za-z]/.test(stem) || !/\d/.test(stem)) return false;
  if (/[a-z]/.test(stem) && /[A-Z]/.test(stem)) return true;
  const transitions = (stem.match(/[A-Za-z](?=\d)|\d(?=[A-Za-z])/g) ||
    []).length;
  if (transitions >= 3) return true;
  const letters = stem.replace(/[^A-Za-z]/g, '');
  return transitions >= 2 && letters.length >= 6 &&
    !dictionaryLikeWord(letters.toLowerCase());
}
// A bare URL path segment that is a token until proven
// otherwise: a long letter+digit segment, the same stem
// wearing a file extension (<secret>.tgz, <secret>.tar.gz,
// <secret>..tgz), a JWT-shaped dotted segment, a long
// letters-only segment, or a base64 segment (+/==).
// Dated files (report2024final.pdf, invoice20240115.pdf,
// backup20240101.tar.gz), a 40-hex commit SHA, a numeric
// id segment, a UUID, and a long dictionary word stay
// readable (PR #19 r4 SHOULD 5); dotted package/version
// segments (express-4.18.2.tgz, v1.2.3, myapp1234567.tgz,
// typescript502.tgz) likewise, while a 12-13 char
// token-shaped dotted stem redacts.
function isSecretShapedUrlSegment(segment) {
  const value = String(segment)
    .replace(/^[\"'([{<]+/, '')
    .replace(/[\"')\]}>.,;:!?|*~]+$/, '');
  if (!value) return false;
  if (BENIGN_SEGMENT_VALUES.has(value.toLowerCase()) ||
      /^[a-z]+2?(?:callback|authorize|login|logout|register|signup|signin)$/i
        .test(value)) return false;
  if (/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/
      .test(value)) return false;
  if (/^[0-9a-fA-F]{40}$/.test(value)) return false;
  if (/^\d+$/.test(value)) return value.length > 19;
  if (datedFileStem(value)) return false;
  const parts = value.split('.');
  if ((parts.length === 3 ||
       (parts.length === 4 && /^[A-Za-z0-9]{1,10}$/.test(parts[3]))) &&
      parts.slice(0, 3).every((part) =>
        /^[A-Za-z0-9_-]{8,}$/.test(part))) return true;
  if (parts.length >= 2) {
    const stem = parts[0];
    const tail = parts.slice(1);
    if (!tail.every((part) =>
        part === '' || /^[A-Za-z0-9]{1,10}$/.test(part))) {
      return false;
    }
    if (datedFileStem(stem) ||
        /^[0-9a-fA-F]{40}$/.test(stem) ||
        /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/
          .test(stem)) return false;
    if (secretDottedStem(stem)) return true;
    return /^[A-Za-z0-9_-]{14,}$/.test(stem) &&
      /[A-Za-z]/.test(stem) && /\d/.test(stem);
  }
  if (/^[A-Za-z]{24,}$/.test(value)) {
    return !dictionaryLikeWord(value);
  }
  if (/^[A-Za-z0-9+/=_-]{12,}$/.test(value) &&
      (/[+/]/.test(value) || /==?$/.test(value)) &&
      /[a-z]/.test(value) && /[A-Z]/.test(value) &&
      /\d/.test(value)) return true;
  return /^[A-Za-z0-9_-]{12,}$/.test(value) &&
    /[A-Za-z]/.test(value) && /\d/.test(value);
}
// One URL-segment redaction pass for supply-chain
// redactUrl and scanner-leads sanitizeText/descriptor
// values (PR #19 r3): credential pairs (name=<v>),
// keyword segments (/token/<v>), bare token-shaped
// segments, trailing punctuation / quotes / parens that
// must not launder a segment, percent-encoded separators
// (token%2F<v>, token%3D<v>, cb%3Btoken%3D<v>), and
// backslash URLs. Round 4: an encoded name letter
// (%74oken=<v>), double-encoded separators
// (token%253D<v>, token%252F<v>), punctuation tails
// (/<v>: /<v>! /<v>| /<v>* /<v>~), and bracket openers
// (/[<v>] /{<v>} /<<v>>) judge the same. Query/fragment/
// matrix/userinfo handling stays with the callers.
function redactUrlSegments(text) {
  // Encoded matrix separator first, so cb%3Btoken%3D<v>
  // (and its double-encoded spelling) judges the token
  // pair it spells.
  let out = String(text).replace(/%3[bB]/g, ';')
    .replace(/%25(3[bB])(?=[A-Za-z_][A-Za-z0-9_-]*%25(?:3[dD]|2[fF]))/g,
      ';');
  out = out.replace(
    /(?<![A-Za-z0-9_%-])((?:%(?!25(?:3[dD]|2[fF])|3[dD]|2[fF]|3[bB])[0-9A-Fa-f]{2}|[A-Za-z0-9_-])+)((?:%25(?:3[dD]|2[fF])|%3[dD]|%2[fF])|=)([^\s/?#&;'\"<>]+)/g,
    (whole, rawName, separator, value) => {
      const encoded = rawName.includes('%') ||
        separator.startsWith('%');
      if (!encoded) return whole;
      const name = rawName.replace(/%([0-9A-Fa-f]{2})/g,
        (match, hex) => {
          const char = String.fromCharCode(
            parseInt(hex, 16));
          return /[A-Za-z0-9_-]/.test(char) ? char : match;
        });
      const pair = separator === '=' || /3[dD]$/.test(separator);
      const trailing = /[.,;:!?|*~]+$/.exec(value);
      const bare = trailing
        ? value.slice(0, -trailing[0].length) : value;
      return credentialValueRedacts(name, bare, { pair })
        ? name + (pair ? '=' : '/') + '[redacted]' +
          (trailing ? trailing[0] : '')
        : whole;
    });
  if (/[a-z][a-z0-9+.-]*:\\\\/i.test(out) ||
      /\\(?:token|secret|password|auth|code|state|nonce|key|otp|csrf|session|reset|bearer)(?:\\|=)/i
        .test(out) ||
      /\/(?:token|secret|password|auth|code|state|nonce|key|otp|csrf|session|reset|bearer)\\/i
        .test(out)) {
    out = out.replace(/\\/g, '/');
  }
  // Base64 split by its own '/': /<part>+/<part>==/
  out = out.replace(
    /\/([A-Za-z0-9+]{8,}\+)\/([A-Za-z0-9+]+==)(?=\/|\?|#|\s|$|[\"'\)\]}>,;])/g,
    '/[redacted]');
  // Credential pair name=<v> (path, matrix, or bare).
  out = out.replace(
    /(?<![A-Za-z0-9_-])([A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z][A-Za-z0-9_-]*)?)=([^\s/?#&;'\"<>\])}]+)/g,
    (whole, name, value) => {
      const trailing = /[.,;:!?|*~]+$/.exec(value);
      const bare = trailing
        ? value.slice(0, -trailing[0].length) : value;
      return credentialValueRedacts(name, bare, { pair: true })
        ? name + '=[redacted]' + (trailing ? trailing[0] : '')
        : whole;
    });
  // Keyword segment /name/<v>: judge adjacent segment
  // pairs by splitting, so a non-credential segment
  // (/x/reset/123456) cannot consume the keyword segment
  // that follows it.
  {
    const parts = out.split('/');
    for (let i = 1; i < parts.length - 1; i += 1) {
      const name = parts[i];
      if (!/^[A-Za-z_][A-Za-z0-9_-]*$/.test(name)) continue;
      const valueMatch =
        /^([A-Za-z0-9._~+=-]+)([\s\S]*)$/.exec(parts[i + 1]);
      if (!valueMatch) continue;
      const trailing = /[.,;:!?|*~]+$/.exec(valueMatch[1]);
      const bare = trailing
        ? valueMatch[1].slice(0, -trailing[0].length)
        : valueMatch[1];
      if (credentialValueRedacts(name, bare)) {
        parts[i + 1] = '[redacted]' +
          (trailing ? trailing[0] : '') + valueMatch[2];
      }
    }
    out = parts.join('/');
  }
  // Bare token-shaped segment, however punctuated:
  // /<v>. /(<v>) /[<v>] /{<v>} /<<v>> /<v>: /<v>! /<v>|
  // /<v>* /<v>~ /<v>, /"<v>" /<v>/ /<v>
  out = out.replace(
    /\/([\"'([{<]?)([A-Za-z0-9][A-Za-z0-9._~+-]*={0,2})([\"')\]}>]?)([.,;:!?|*~]*)(?=\/|\?|#|\s|$|[\"'\)\]}>,;])/g,
    (whole, open, segment, close, tail) => {
      const trailing = /[.,;:!?|*~]+$/.exec(segment);
      const bare = trailing
        ? segment.slice(0, -trailing[0].length) : segment;
      return isSecretShapedUrlSegment(bare)
        ? '/' + open + '[redacted]' +
          (trailing ? trailing[0] : '') + close + tail
        : whole;
    });
  // The same bare segment bracketed without a slash:
  // [<v>] {<v>} <<v>> (<v>) in prose or code.
  out = out.replace(
    /([([{<])([A-Za-z0-9][A-Za-z0-9._~+-]*={0,2})([\])}>])/g,
    (whole, open, segment, close) => {
      const trailing = /[.,;:!?|*~]+$/.exec(segment);
      const bare = trailing
        ? segment.slice(0, -trailing[0].length) : segment;
      return isSecretShapedUrlSegment(bare)
        ? open + '[redacted]' +
          (trailing ? trailing[0] : '') + close
        : whole;
    });
  return out;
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
// A symlinked --root is refused (64) however it is
// spelled: lstat('link/'), lstat('link//') and
// lstat('link/.') all follow the link and report a
// directory, so every existing component is judged as
// spelled, intermediate ones included (/tmp/link/sub
// inspects a tree the caller did not name exactly like
// /tmp/link does; PR #19 r2). A '..' traversing a link
// is refused by the same walk, relative spellings
// included ('../link/sub'; PR #19 r3). ONE definition
// for every checker CLI claiming refusal (round 32: the
// scanner's bare lstat variant drifted and accepted
// link/ and link/. spellings); remedy: pass the real
// directory as --root (on macOS /private/tmp/... or
// "$(realpath .)", not a /tmp/... spelling).
function symlinkedRoot(root) {
  const text = String(root);
  const segments = text.split(/[\\/]+/);
  // Walk the path AS SPELLED, preserving '.' and '..'
  // segments in the prefix handed to lstat: the OS then
  // resolves '..' against the physical tree, so
  // '../link/sub' (relative to cwd), 'link/sub/..', and
  // 'real/../link/sub' judge the link component they
  // traverse, while '../real/sub/..' stays legitimate.
  // Normalizing '..' away lexically (the round-2 walk)
  // judged a different tree than the caller named.
  let prefix = '';
  if (path.isAbsolute(text)) prefix = path.sep;
  else if (/^[A-Za-z]:/.test(text)) {
    prefix = text.slice(0, 2) + path.sep;
    segments.shift();
  }
  for (const segment of segments) {
    if (!segment) continue;
    prefix = prefix && !prefix.endsWith(path.sep)
      ? prefix + path.sep + segment
      : prefix + segment;
    try {
      if (fs.lstatSync(prefix).isSymbolicLink()) return true;
    } catch (_) { /* missing: reported by the caller */ }
  }
  return false;
}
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
          // Never echo the following token: a flag-shaped value
          // may itself be secret-shaped.
          throw new CliUsageError(name + ' requires a value (got ' +
            (next === undefined ? 'nothing' : 'another flag') + ')');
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
      // A duplicate unknown is still a duplicate. Never echo
      // the unknown name: it may itself be secret-shaped.
      if (seen.has(name) && !repeatable.has(name)) {
        throw new CliUsageError('duplicate unknown flag (name redacted)');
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
    // Escaped braces are literal (round 43): \\{a,b\\}
    // names a file with braces in it, it does not expand.
    if (value[i] === '\\' && i + 1 < value.length) {
      i += 1;
      continue;
    }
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
  // A brace group with no top-level comma alternative
  // ({a}, {}, {{a,b}}) is literal text, not an
  // expansion (round 44): only a comma at the group's
  // own level makes it a choice, so {src/a.js} names
  // a brace-spelled path and covers nothing.
  const parseSeq = (start, end) => {
    const seq = [];
    let literalStart = start;
    let i = start;
    const flush = (to) => {
      if (to > literalStart) seq.push(value.slice(literalStart, to));
    };
    while (i < end) {
      if (value[i] === '{' && closeOf.has(i) && closeOf.get(i) < end) {
        const close = closeOf.get(i);
        // No top-level comma: the whole group is one
        // literal, inner braces included.
        let hasComma = false;
        for (let j = i + 1; j < close; j += 1) {
          if (value[j] === '\\' && j + 1 < close) {
            j += 1;
            continue;
          }
          if (value[j] === '{' && closeOf.has(j)) {
            j = closeOf.get(j);
            continue;
          }
          if (value[j] === ',') { hasComma = true; break; }
        }
        if (!hasComma) {
          i = close + 1;
          continue;
        }
        flush(i);
        const alts = [];
        let altStart = i + 1;
        let j = i + 1;
        while (j < close) {
          if (value[j] === '\\' && j + 1 < close) {
            j += 2;
            continue;
          }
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
  let doc;
  try {
    doc = JSON.parse(raw);
  } catch (error) {
    // Node's SyntaxError embeds the input start ("Unexpected
    // token 'V', \"VALUE...\" is not valid JSON"): a secret
    // pasted as JSON would echo into stderr/reports. Keep
    // only the position, never the snippet.
    const position = /position (\d+)/.exec(
      String(error && error.message));
    throw new SyntaxError('invalid JSON' +
      (position ? ' at position ' + position[1] : '') +
      ' (input redacted)');
  }
  const duplicates = findDuplicateJsonKeys(raw);
  if (duplicates.length) {
    // Never echo the raw duplicate name: it may itself be
    // secret-shaped. Count only.
    throw new Error('duplicate JSON key(s): ' +
      new Set(duplicates).size + ' duplicate key(s), names ' +
      'redacted (duplicate keys are a parser differential; ' +
      'refusing to guess)');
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

// PoC artifact ephemeral trees (round 38): tmp/temp/cache,
// vendor/third-party, generated/out/target/bin/obj, venvs,
// and framework build dirs vanish or regenerate like
// node_modules/dist, so an artifact under any of them (any
// path segment, e.g. src/generated/) is not proof.
// .loupe/poc/ is the private home and stays accepted.
// One set for findings validation and baseline create.
const POC_EPHEMERAL_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'build', '.next',
  'coverage', '.turbo', 'tmp', 'temp', '.cache', 'vendor',
  'third_party', 'third-party', 'generated', 'out',
  'target', 'bin', 'obj', '.venv', 'venv', '__pycache__',
  '.nuxt', '.output', 'bower_components', 'pods',
  '.gradle', '.terraform',
  // Round 39 ephemeral trees: tool caches, codegen and
  // build output, framework/deploy output, installed
  // package trees — same vanishing/regenerating shape.
  '.tmp', 'cache', 'output', 'gen', 'codegen',
  '.generated', '__generated__', '.nyc_output', 'htmlcov',
  '.pytest_cache', '.mypy_cache', '.ruff_cache', '.tox',
  '.nox', '_build', '.build', 'deriveddata', '.angular',
  'storybook-static', '.vercel', '.netlify', '.serverless',
  '.aws-sam', 'cdk.out', 'site-packages', '.swiftpm',
  'elm-stuff',
  // Round 40 ephemeral trees: framework build dirs
  // (.svelte-kit/.astro/.nx), test-report output
  // (.coverage/test-results/playwright-report/
  // allure-results), installed-package trees
  // (jspm_packages/web_modules/.pnp/.yarn/.pnpm-store/
  // .eggs/dist-packages/.bundle/.cargo/.m2/.ivy2),
  // language build output (.stack-work/dist-newstyle/
  // buck-out/bazel-out/bazel-bin/classes), and codegen
  // (autogen/.autogen/proto-gen).
  '.svelte-kit', '.astro', '.nx', '.coverage',
  'test-results', 'playwright-report', 'allure-results',
  'jspm_packages', 'web_modules', '.pnp', '.yarn',
  '.pnpm-store', '.eggs', 'dist-packages', '.bundle',
  '.cargo', '.stack-work', 'dist-newstyle', 'buck-out',
  'bazel-out', 'bazel-bin', 'bazel-testlogs', '.m2',
  '.ivy2', 'classes', 'autogen', '.autogen', 'proto-gen',
  // Round 41 ephemeral trees: CI/tool output
  // (artifacts/reports/logs), IDE state (.idea/.vscode),
  // vendored/dependency trees (external/deps/.deps),
  // generated sites (site/_site), and build-configuration
  // output (release/debug) vanish or regenerate like the
  // trees above.
  'artifacts', 'reports', 'logs', '.idea', '.vscode',
  'external', 'deps', '.deps', 'site', '_site',
  'release', 'debug',
  // Round 42 ephemeral trees: backup/archive/snapshot/
  // dump/export/upload/download output, dependency and
  // extern trees, coverage output (jacoco/lcov), Xcode
  // user state, and media/assets/static/public/resources
  // trees. The last group can be legitimate source in
  // some repos; the existing shape rule (any segment)
  // still refuses an artifact under them, because a PoC
  // in a served/static tree is not proof either way --
  // keep PoCs in poc/ or .loupe/poc/.
  'backup', 'backups', 'archive', 'archives', 'snapshot',
  'snapshots', 'dump', 'dumps', 'export', 'exports',
  'upload', 'uploads', 'download', 'downloads',
  'dependencies', 'extern', 'jacoco', 'lcov',
  'xcuserdata', 'media', 'assets', 'static', 'public',
  'resources',
  // Round 43 ephemeral/served trees: web roots
  // (www/wwwroot/htdocs/html/webroot/docroot), caches,
  // scratch, env, packages, and the npm cache tree
  // (.npm) vanish, regenerate, or are served output
  // like the trees above.
  'www', 'wwwroot', 'htdocs', 'html', 'webroot',
  'docroot', 'caches', 'scratch', 'env', 'packages',
  '.npm',
  // Round 44 served/application trees: served/serve/
  // server/web/website/content/templates/views/
  // pages/api/handlers/controllers/middleware/
  // plugins/extensions/themes are application or
  // served output, not a proof home -- keep PoCs in
  // poc/ or .loupe/poc/.
  'served', 'serve', 'server', 'web', 'website',
  'content', 'templates', 'views', 'pages', 'api',
  'handlers', 'controllers', 'middleware', 'plugins',
  'extensions', 'themes',
]);
// Shape rule beside the set, so the next spelling of the
// same tree (.<tool>_cache, <x>-generated, .<x>-output,
// _build/<x>_build) refuses without a list edit. The
// private home (.loupe/poc/) and a plain poc/ tree are
// not ephemeral and stay accepted.
function isPocEphemeralDir(segment) {
  const raw = String(segment).toLowerCase();
  // Numeric-suffix siblings (round 42): tmp2/build2/
  // dist2/artifacts2/.idea2/.vscode2 and the separated
  // spellings (tmp-2, build_2) are the same vanishing
  // tree with a counter, so judge the stem.
  const name = raw.replace(/[-_.]?\d+$/, '');
  if (POC_EPHEMERAL_DIRS.has(raw) ||
      POC_EPHEMERAL_DIRS.has(name)) return true;
  return /(^|[._-])cache([._-]|$)/.test(name) ||
    /(^|[._-])generated([._-]|$)/.test(name) ||
    /(^|[._-])codegen([._-]|$)/.test(name) ||
    /(^|[._-])autogen([._-]|$)/.test(name) ||
    // Round 40 shape siblings: <x>-build / build-<x>
    // (my-build, foo-build), <x>-output / output-<x>
    // (app-output, output-app), and <x>-tmp (foo-tmp)
    // vanish/regenerate like the bare spellings.
    /(^|[._-])build([._-]|$)/.test(name) ||
    /(^|[._-])outputs?([._-]|$)/.test(name) ||
    /(^|[._-])(?:tmp|temp)([._-]|$)/.test(name) ||
    // Round 41 shape siblings: <x>-artifacts/reports/logs,
    // <x>-external/deps/site/release/debug (and the
    // prefixed spellings) are the same vanishing trees.
    /(^|[._-])(?:artifacts?|reports?|logs?|external|deps|site|release|debug)([._-]|$)/
      .test(name) ||
    // Round 42 shape siblings: <x>-backup/archive/
    // snapshot/dump/export/upload/download/dependencies/
    // extern/media/assets/static/public/resources (and
    // the prefixed spellings) are the same trees.
    /(^|[._-])(?:backups?|archives?|snapshots?|dumps?|exports?|uploads?|downloads?|dependencies|extern|jacoco|lcov|xcuserdata|media|assets|static|public|resources)([._-]|$)/
      .test(name) ||
    // Round 43 shape siblings: a hyphen/underscore/dot
    // suffix or prefix on an ephemeral stem is the same
    // tree (dist-prod, prod-dist, out-dir, www-root,
    // html-output, cache-dir, scratch-space, env-files,
    // my-packages, npm-cache).
    /(^|[._-])(?:dist|out|www|wwwroot|htdocs|html|webroot|docroot|caches?|scratch|env|packages|npm)([._-]|$)/
      .test(name) ||
    // Round 44 shape siblings: a separated prefix or
    // suffix on a served/application stem (web-app,
    // app-web, api-server, my-templates, page-views)
    // is the same served tree.
    /(^|[._-])(?:served|serve|server|web|website|content|templates?|views?|pages?|api|handlers?|controllers?|middleware|plugins?|extensions?|themes?)([._-]|$)/
      .test(name);
}
// PoC artifact filename suffixes (round 43): a backup/
// editor copy (.bak, ~, .orig, .swp/.swo, .save,
// .tmp), a minified/bundled/mapped build product
// (.min.js, .bundle.js, .js.map and kin), an archive
// (.zip, .tar.gz/.tgz, .7z, .rar, .jar, .war), or a
// compiled binary (.exe, .dll, .so, .dylib, .class,
// .pyc, .o, .a, .wasm), a package/installer/image
// (.whl/.egg/.gem/.nupkg/.vsix/.crx/.xpi/.apk/.ipa/
// .dmg/.pkg/.msi/.deb/.rpm/.iso/.img, round 44), a
// native module/core/database/document (.pyd/.core/
// .db/.sqlite/.pdf) is not a runnable proof source,
// wherever it sits -- poc/ included. One definition
// for findings validation and baseline create.
const POC_ARTIFACT_SUFFIX =
  /(?:~|\.(?:bak|orig|swp|swo|save|tmp|temp|old|rej|zip|tar|tgz|gz|bz2|xz|7z|rar|jar|war|ear|exe|dll|so|dylib|class|pyc|pyo|o|a|obj|lib|wasm|bin|dat|dump|map|whl|egg|gem|nupkg|vsix|crx|xpi|apk|ipa|dmg|pkg|msi|deb|rpm|iso|img|pyd|core|db|sqlite|pdf)|\.(?:min|bundle|chunk|vendor)\.[a-z0-9]+|\.[a-z0-9]+\.map)$/i;
function isPocEphemeralArtifact(artifact) {
  const base = String(artifact || '').split('/').pop() || '';
  return POC_ARTIFACT_SUFFIX.test(base);
}
// TypeScript declaration files are not runtime source; one
// definition so checkers cannot drift (.d.ts/.d.mts/.d.cts).
const DECL_FILE = /\.d\.(ts|mts|cts)$/i;

// Library only: running it directly is invalid usage (64),
// never a silent exit 0 that reads as a clean check.
if (require.main === module) {
  const usage = 'usage: lib.js is a library (shared checker ' +
    'helpers); it has no CLI';
  const gated = cliGate(process.argv.slice(2), {}, usage);
  process.exitCode = gated.exitCode !== undefined
    ? gated.exitCode : 64;
  if (gated.exitCode === undefined) console.error(usage);
}

module.exports = {
  DECL_FILE,
  SECRET_NAME,
  caseExactRegExp,
  QUALIFIER_NEGATIONS,
  ILLUSTRATIVE_QUALIFIERS,
  REVOKED_QUALIFIERS,
  QUALIFIER_PHRASES,
  SCOPE_STATE_PHRASES,
  FORWARD_NEGATIONS,
  foldConfusables,
  hasNegationGlyph,
  benignClauseLength,
  stripBenignClauses,
  CLAIM_NOUNS,
  INVISIBLE_STRIP,
  PLACEHOLDER_PHRASES,
  PLACEHOLDER_FILLER,
  isPlaceholderText,
  POC_EPHEMERAL_DIRS,
  isPocEphemeralDir,
  isPocEphemeralArtifact,
  isSecretCitationPath,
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
  symlinkedRoot,
  CREDENTIAL_URL_SEGMENT,
  isSecretShapedUrlSegment,
  credentialNameTokens,
  isCredentialPairName,
  credentialValueRedacts,
  redactUrlSegments,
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
