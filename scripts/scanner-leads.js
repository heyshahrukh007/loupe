#!/usr/bin/env node
'use strict';

// Scanner leads + false-positive feedback loop (docs/scanner-leads-fp-loop.md).
//
//   node scripts/scanner-leads.js ingest --root . [--sarif <file.sarif> ...]
//        [--out .loupe/scanner-leads.json] [--allow-no-evidence]
//   node scripts/scanner-leads.js detect --root .
//   node scripts/scanner-leads.js config-audit --root .
//   node scripts/scanner-leads.js canary --sarif <file.sarif>
//        --expect-file <repo/path> [--expect-cwe CWE-89] [--expect-rule <substr>]
//   node scripts/scanner-leads.js canary-fixture --root . [--out .loupe/canary]
//   node scripts/scanner-leads.js controls validate --root .
//        [--file .loupe/controls.json]
//   node scripts/scanner-leads.js gate <findings.json>
//        [--root <repo>] [--min-severity MEDIUM]
//        [--fail-on-unclear] [--allow-incomplete]
//        (--root verifies covered reviewed_paths; without it a
//        covered ledger gates incomplete/unverified, never clean)
//   node scripts/scanner-leads.js --self-test
//
// A scanner result is a LEAD, never a finding: no finding from keywords
// or scanners alone. Loupe ingests user-supplied SARIF (produced by the
// user's own CI/tooling — Loupe never bundles, installs, or runs a
// scanner, never live-verifies a secret, and never runs DAST by
// default), normalizes and deduplicates the leads, and hands them to a
// hunter who traces source -> sink. Only a traced lead attaches to a
// finding as scannerEvidence (scripts/findings.js enforces the verdict);
// a refuted lead is recorded as rejected with its refutation and the
// file:line control that kills it, so it is not re-filed forever.
//
// Absence of scanner evidence is a coverage not_inspected note, never a
// blocker and never "clean": ingest/detect exit 10 (incomplete), not 1.
//
// Exit codes (shared Loupe checker contract): 0 ok, 1 gate tripped
// (gate command, broad scanner-config allowlist, canary not detected),
// 10 incomplete (no scanner evidence, config-audit not-inspected
// configs, stale controls registry, partial findings document),
// 64 invalid usage/input. config-audit therefore never exits 0
// while configs outside the audited list remain uninspected.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {
  loadFindings, verdictOf, isIncomplete, CWE_ID, SEVERITIES,
  parseJsonStrict, isSecretCitationPath,
} = require('./findings');
const {
  CONTROL_OR_BIDI, SEVERITY_RANK, isPlainObject, isRepoRelativePath,
  validCalendarDate, expiryWithinHorizon, unknownKeyErrors,
  writeGuarded, cliGate, inside, isWholeTreePattern,
  isMatchAllPattern, TREE_NAMES, segmentMatchesName, expandBraces,
  foldConfusables, controlNameAt, INVISIBLE_STRIP, caseExactRegExp,
  symlinkedRoot, isSecretShapedUrlSegment, redactUrlSegments,
  credentialValueRedacts,
} = require('./lib');
const { assertNoSymlinkDirs, scopeCovers, dispositionSuppresses } =
  require('./baseline');
const { reviewedPathProblems } = require('./coverage-ledger');

const MAX_SARIF_BYTES = 10 * 1024 * 1024;
const MAX_RUNS = 50;
const MAX_RESULTS = 20000;
const MAX_LEADS = 10000;
const MAX_MESSAGE = 1000;
const KNOWN_SCANNERS = ['semgrep', 'gitleaks', 'osv-scanner', 'zizmor'];
const TRIAGE_STATES = new Set([
  'untriaged', 'scanner-suppressed', 'confirmed', 'refuted',
]);
const CONTROL_KINDS = new Set([
  'sanitizer', 'encoder', 'validator', 'authz-guard', 'authn-guard',
  'rate-limit', 'other',
]);

// Scanner output is untrusted input: a hostile SARIF (or a scanner run
// over hostile code) can carry terminal escapes, bidi spoofing, and the
// very secret it flagged. Strip control/bidi characters, cap length,
// and redact token-shaped values before anything is printed or stored.
// Snippet text is never read at all.
const CONTROL_OR_BIDI_GLOBAL = new RegExp(CONTROL_OR_BIDI.source, 'gu');

// Compound credential names count, not just the bare keyword:
// (module scope: sanitizeText runs per SARIF result, up to
// 20k in one ingest; recompiling these RegExps per call was
// a self-inflicted DoS on hostile scanner output)
// dbPassword / myPassword / passwordValue / tokenValue /
// secretAnswer / passwdHash, DB_PASS / MYSQL_PWD / SMTP_PASS,
// pass: / creds:, JSESSIONID / PHPSESSID / connect.sid.
// Over-redacting a value whose name merely contains a
// credential word is the safe side in a lead message.
const KEYWORD = '(?:[A-Za-z0-9_-]*?(?:password|passwd|' +
  'passphrases?|secret|token|credentials?|creds|mnemonic|' +
  'cookies?|wallet|totp)' +
  '[A-Za-z0-9_-]*|' +
  // Round 40: keystore/hmac/salt assignments carry the
  // credential exactly like a password assignment.
  '(?:keystore|hmac|salt)(?:[_-]?(?:value|data|hash|text))?' +
  '[A-Za-z0-9_-]*|' +
  '[A-Za-z0-9_-]*?(?:private|secret|access|encryption|' +
  'signing|account|master|api|auth|session|jwt|ssh|deploy|' +
  'database|db|service|tenant|client|user|hmac|pass|' +
  'license|consumer|subscription|storage)[_-]?key' +
  '[A-Za-z0-9_-]*|' +
  '[A-Za-z0-9]+[_-](?:pass|pwd|password|passwd|secret|token|key)' +
  '[A-Za-z0-9_-]*|' +
  'client[_-]?secret|(?:aws[_-]?)?secret[_-]?access[_-]?key|' +
  'secret[_-]?key|private[_-]?key|access[_-]?token|' +
  'refresh[_-]?token|auth[_-]?token|sessions?[_-]?id|sessions?|' +
  'jsessionid|phpsessid|connect\\.sid|' +
  'secret|api[_-]?key|apikey|account[_-]?key|encryption[_-]?key|' +
  'signing[_-]?key|master[_-]?key|jwt[_-]?secret|' +
  // dbPass=, passcode=, sid=, otp=, pin=, cvv=,
  // clientId=/client_id=, private= are credential names too.
  '[A-Za-z0-9_-]*?passcode[A-Za-z0-9_-]*|' +
  '[A-Za-z][A-Za-z0-9_-]*?pass(?:word|code)?[A-Za-z0-9_-]*|' +
  'client[_-]?id|sid|otp|totp|pin|cvv|private|' +
  // cookie=/totp=/mnemonic=/seedPhrase=/sshKey=/deployKey=/
  // licenseKey=/wallet= and the code names (recoveryCode=,
  // backup_code=, authCode=, verificationCode=, otpCode=,
  // totpCode=, 2faCode=) are credential names too.
  '(?:seed|recovery|mnemonic|backup|secret)[_-]?phrase' +
  '(?:value|data)?|secret[_-]?answer|' +
  'security[_-]?answer|' +
  '(?:recovery|backup|auth|verification|otp|totp|2fa)' +
  '[_-]?codes?(?:value|data|hash)?|' +
  // security/access/login/pin/pass/key-code=, bearer=,
  // csrf=/jwt=, seed/recovery-words= are credential names.
  '(?:security|access|login|pin|pass|key|mfa|sms|email|' +
  'reset|confirmation|device|pairing|invite|activation|' +
  'unlock|authenticator|phone)[_-]?codes?' +
  '(?:value|data|hash)?|' +
  'two[_-]?factor[_-]?codes?|' +
  '(?:magic|verification|login|reset|invite|' +
  'one[_-]?time)[_-]?links?|passkeys?|pass[_-]?phrase|' +
  'connection[_-]?(?:string|uri|url)|conn[_-]?(?:string|str)|' +
  'connectionstr|dsn|database[_-]?(?:url|uri)|' +
  'redis[_-]?(?:url|uri)|mongodb[_-]?(?:uri|url)|' +
  '(?:mysql|amqp|jdbc|db)[_-]?url|' +
  'bearers?|csrf(?:[_-]?token)?|jwt|' +
  '(?:seed|recovery)[_-]?words?|' +
  'otp(?:value|data)|pin(?:value|data)?|cvv(?:value|data)?|' +
  'credentials?|creds|pass|pwd|token|cookie|wallet|mnemonic)';
const VALUE = '(?:(?!\\[redacted\\])(?:\"[^\"]*\"|\'[^\']*\'|[^\\s,;}\\]]+))';
// Common prose words after a credential name are discussion,
// not a value: "client id is documented", "csrf token
// rotation policy", "webhook secret rotation policy",
// "token refresh flow reviewed", "secret scanning enabled"
// keep their words. Operator forms (token=...) still redact
// any value; only bare/word-operator forms use this guard.
const PROSE_VALUE = '(?!(?:documented|documentation|' +
  'rotation|refresh|scanning|policy|policies|flow|reviewed|' +
  'review|enabled|disabled|validation|handling|management|' +
  'required|checks?|checked|page|reset|expiry|length|' +
  'format|generation|storage|field|input|form|security|' +
  'protection|notice|settings?|banner|consent|preferences?|' +
  'options?|address|balance|provider|service|support|team|' +
  'owner|lifetime|creation|usage|authentication|' +
  'authorization|verification|entry|token|secret|key|' +
  'configuration|parsing|bucket|algorithm|manager|' +
  'adoption|timeout|attributes|renewal|cookie|value|' +
  // Discussion nouns (round 30): "master key ceremony
  // notes", "session key derivation reviewed" are prose,
  // not a value after the key name.
  'ceremony|derivation|notes?|guide|manual|reference|' +
  'overview|inventory|catalog|lifecycle|issuance|' +
  'revocation|distribution|examples?|' +
  // Round 31 discussion nouns: "code coverage report",
  // "link checker report", "url encoding reviewed",
  // "auth middleware reviewed", "key escrow ceremony",
  // "code signing certificate", "key-value pair
  // documented" are prose, not values.
  'coverage|checker|encoding|middleware|escrow|signing|' +
  'report|certificate|pair|answer|phrase|' +
  // Round 34 discussion participles: "credentials/keys/
  // passwords were rotated/managed/stored/issued/revoked"
  // is prose; "credentials were <v>" redacts the value.
  'rotated|managed|stored|issued|revoked|expired|' +
  'changed|updated|leaked|exposed|compromised|shared|' +
  'verified|documented|' +
  // Terminal route words after a slash operator are
  // destinations, not values: auth/callback,
  // auth/authorize, code/callback, reset/password,
  // state/california stay readable (PR #19 r3).
  'callback|authorize|authorization|login|logout|' +
  'register|signup|signin|california|password|' +
  'equals?|set|the|a|an|and|or|for|to|in|on|of|is|are|was|were)\\b)';
const OPERATOR = '(?:::=|~=|:=|=>|===|==|!=|->|<-|[:=|])';
// Adjacent single-char operators (token~<v>, token~~=,
// token&<v>, token#<v>, token@<v>, token/<v>, token\\<v>,
// password~<v>, password/<v>) and separator forms
// (mfa code; <v> via the code pattern, consumer key; <v>
// via GENERIC_BARE_RE, token; <v> here) are assignments
// too. Single-char operators must be adjacent, so prose
// ("token & refresh") keeps its words; separator forms
// keep the prose guard, and so do adjacent single-char
// forms ("token~rotation policy", "password/policy page"
// are discussion, "token~<v>" / "password/<v>" redact).
const OPERATOR_OR_SEPARATOR =
  '(?:\\s*' + OPERATOR + '\\s*|~~=|[~&#@/\\\\]' +
  PROSE_VALUE + '|' +
  '\\s*[;,.]\\s+' + PROSE_VALUE + ')';
const KEYWORD_VALUE_RE = new RegExp(
  '["\'\\[]?\\b(' + KEYWORD + ')["\'\\]]?' +
  OPERATOR_OR_SEPARATOR + VALUE, 'gi');
// Bare credential names (round 30): code/link/uri/url join
// key/auth in every form — operator (code=<v>, link:<v>,
// uri <v>, url=<v>), bare space (key <v>, auth <v>),
// camel/digit suffixes (keyValue=, authValue=, codeValue=,
// linkValue=, uriValue=, urlValue=, key2=), plurals
// (codes:, keys=, urls=), and the space-spelled value form
// ("key value <v>", "auth value <v>", "code value <v>").
// Prose after the name ("code review policy", "key
// rotation policy", "link expiry policy", "uri parsing
// reviewed") keeps its words via PROSE_VALUE.
// Round 34 heads: digest/checksum/fingerprint join the
// bare names (digest value forms redact like hash
// value), while token/secret/session/cookie/credential/
// password/passphrase/bearer are compound-only heads —
// they need a suffix (session_value, token_hex,
// auth_header) so bare prose keeps its words ("session
// id handling reviewed", "password correct horse
// battery staple is a famous example", "secret answer
// policy"); their bare/operator/word forms are already
// covered by the keyword and discussion patterns.
const BARE_NAME = '(?:keys?|auths?|codes?|links?|uris?|' +
  'urls?|digest|checksum|fingerprint|hmac|salt|keystore)';
const COMPOUND_HEAD = '(?:tokens?|secrets?|sessions?|' +
  'cookies?|credentials?|passwords?|passphrases?|' +
  'bearers?)';
const COMPOUND_SUFFIX = '(?:value|data|text|string|' +
  'content|raw|material|body|payload|bytes|digits|' +
  'details?|chars|blob|info|hex|b64|base64|encoded|' +
  'cipher|repr|literal|headers?)';
// Round 31 compound names: snake/kebab value/data/text
// forms (key_value, auth_value, code_value, link_value,
// uri_value, url_value, key-value, code-data), prefixed
// compounds (webhook_url, signed_url, redirect_uri/url,
// download_link, share_link, auth_url, callback_url,
// db_uri, db_code, promo_code, coupon_code), and camel
// text forms (codeText/linkText/uriText/urlText/keyText/
// authText, webhookUrl) are credential names in operator,
// bare-space, and word-operator forms alike. Prose after
// them ("key-value pair documented", "webhook_url
// parsing reviewed") keeps its words via PROSE_VALUE.
// Round 32 compound suffixes (key_string/auth_string/
// code_string/link_content/url_raw/key_material and the
// camel keyString/authString/codeString/linkContent/
// urlRaw) and multi-segment prefixes (my_webhook_url,
// prod_auth_value, app_code_value, my_key_value) are
// credential names in every form alike.
const COMPOUND_NAME = '(?:(?:[A-Za-z0-9]+[_-])*' + BARE_NAME +
  // Round 33-34 compound suffixes: key_body/auth_chars/
  // key_payload/key_bytes/key_digits/key_detail/
  // key_hex/key_b64/key_encoded/key_cipher/key_repr/
  // key_literal/auth_header/session_value (and the
  // secret_blob kin) are credential names alike.
  '(?:[_-]?' + COMPOUND_SUFFIX + ')?\\d*|' +
  '(?:[A-Za-z0-9]+[_-])*' + COMPOUND_HEAD +
  '[_-]?' + COMPOUND_SUFFIX + '\\d*|' +
  // Camel suffix is case-sensitive: "curl -u user:<v>"
  // is a curl command, not a *Url credential name.
  '[A-Za-z][A-Za-z0-9]*(?-i:Url|Uri|Link|Code|Auth|Key)' +
  '(?:Value|Data|Text|String|Content|Raw|Material|Body|' +
  'Payload|Bytes|Digits|Details?|Chars|Blob|Hex|B64|' +
  'Base64|Encoded|Cipher|Repr|Literal|Headers?)?|' +
  // Round 34 camel compounds: keyHex, authHeader,
  // sessionValue (and token/secret/cookie/credential/
  // password/bearer kin).
  '(?:key|auth|code|link|url|session|cookie|token|' +
  'secret|credential|password|bearer)(?-i:Value|Data|' +
  'Text|String|Content|Raw|Material|Body|Payload|Bytes|' +
  'Digits|Details?|Chars|Blob|Hex|B64|Base64|Encoded|' +
  'Cipher|Repr|Literal|Headers?))';
const KEY_AUTH_VALUE_RE = caseExactRegExp(
  '\\b(' + COMPOUND_NAME + ')' +
  OPERATOR_OR_SEPARATOR + VALUE, 'g');
const BARE_NAME_VALUE_RE = caseExactRegExp(
  '\\b(' + COMPOUND_NAME + ')\\s+' +
  '(?:is\\s+)?' + PROSE_VALUE + VALUE, 'g');
// Discussion compounds followed by a value: "code review
// <v>", "key ceremony <v>", "auth flow <v>", "token
// rotation <v>", "signing keys are <v>" leak the value
// after the discussion noun, while the prose forms ("code
// review policy", "auth flow reviewed", "token rotation
// policy", "key escrow ceremony", "code signing
// certificate") keep their words via PROSE_VALUE.
const DISCUSSION_VALUE_RE = caseExactRegExp(
  '\\b(code\\s+(?:review|coverage|signing|audit)|' +
  'link\\s+checker|url\\s+encoding|' +
  'auth\\s+(?:middleware|flow|signing|policy)|' +
  'key\\s+(?:ceremony|escrow|rotation|management)|' +
  'token\\s+(?:rotation|refresh|lifecycle)|' +
  'secret\\s+(?:scanning|management)|' +
  // Round 33 discussion heads: credential management,
  // password policy, hash value, serial number leak the
  // value after them exactly like key management.
  // Round 34 discussion heads: token/credential/
  // password/secret/session/cookie/auth/key management
  // or policy, colon or space ("token management: <v>",
  // "credentials policy <v>"), and digest/checksum/
  // fingerprint value like hash value. Prose ("token
  // policy reviewed", "credentials policy reviewed",
  // "key management policy") keeps its words via
  // PROSE_VALUE.
  '(?:tokens?|credentials?|passwords?|secrets?|' +
  'sessions?|cookies?|auth|keys?)\\s+(?:management|' +
  'policy)|password\\s+rotation|' +
  '(?:hash|digest|checksum|fingerprint|tokens?|' +
  'secrets?|sessions?|cookies?|credentials?|passwords?|' +
  'bearers?|keys?|auth)\\s+value|' +
  'serial\\s+(?:number|no)|' +
  'signing\\s+keys?|' +
  'master\\s+key(?:\\s+ceremony)?|session\\s+key|' +
  // Round 32: a compound name plus a discussion noun
  // plus a value leaks the value ("webhook_url parsing
  // <v>", "key-value pair <v>"); the prose forms
  // ("webhook_url parsing reviewed", "key-value pair
  // documented") keep their words via PROSE_VALUE.
  COMPOUND_NAME + '\\s+(?:parsing|pair|policy|' +
  'management|audit|lifecycle|review|rotation|flow|' +
  'ceremony|escrow|checker|encoding|middleware))' +
  // Round 33: a colon/equals or was/were between the
  // discussion head and the value ("key management: <v>",
  // "auth policy: <v>", "credential management: <v>",
  // "hash value: <v>", "serial number: <v>") leaks the
  // same value; prose after it ("key management policy")
  // still keeps its words via PROSE_VALUE.
  '(?:\\s*[:=]\\s*|\\s+(?:is|are|was|were)\\s+|\\s+)' +
  PROSE_VALUE + VALUE, 'g');;
// Word operators (round 34 are/were included:
// "credentials/keys/passwords were <v>"): "password is: <v>", "password is = <v>",
// "password equals <v>", "password set to <v>",
// "password is set to <v>", "password value is <v>",
// "password value: <v>", "token is <v>".
const KEYWORD_WORD_VALUE_RE = new RegExp(
  '\\b(' + KEYWORD + ')\\s+(?:value\\s+(?:is\\s+|was\\s+|equals?\\s+|[:=]\\s*)?|' +
  'value\\s*[:=]\\s*|' +
  '(?:is|are|was|were)\\s*(?:[:=]\\s*|set\\s+to\\s+)|set\\s+to\\s+|' +
  'equals?\\s+|is\\s+|was\\s+)' + PROSE_VALUE + VALUE, 'gi');
const KEY_AUTH_WORD_VALUE_RE = caseExactRegExp(
  '\\b(' + COMPOUND_NAME + ')\\s+(?:value\\s+(?:is\\s+|was\\s+|equals?\\s+|[:=]\\s*)?|' +
  'value\\s*[:=]\\s*|' +
  '(?:is|are|was|were)\\s*(?:[:=]\\s*|set\\s+to\\s+)|set\\s+to\\s+|' +
  'equals?\\s+|is\\s+|was\\s+)' + PROSE_VALUE + VALUE, 'g');

const IS_VALUE_RE = new RegExp('\\b(passwords?|passwd|pwd|passphrases?|' +
      'secrets?|tokens?|api[_-]?keys?|x-api-key|sessions?|credentials?|keys?|bearers?|cookies?|' +
      'private\\s+key|key)\\s+(?:is|are|was|were)\\s+' + PROSE_VALUE + '\\S+',
      'gi');
const CAMEL_BARE_RE = new RegExp('\\b([A-Za-z][A-Za-z0-9_-]*' +
      '(?:Password|Passwd|Secret|Token|Key)|' +
      '(?:password|passwd|secret|token)[A-Z][A-Za-z0-9]*|' +
      '(?:auth|recovery|verification|backup|security|access|' +
      'login|otp|totp|mfa|sms|email|reset|confirmation|device|' +
      'pairing|invite|activation|unlock)Code(?:Value|Data)?|' +
      'magicLink|walletSeed|seedPhrase|keystore|hmac|salt|' +
      'digest|otpValue|' +
      '(?:key|auth|code|link|uri|url|session|cookie|token|secret|credential|password|bearer)(?:Value|Data|Text|String|Content|Raw|Material|Body|Payload|Bytes|Digits|Details?|Chars|Blob|Hex|B64|Base64|Encoded|Cipher|Repr|Literal|Headers?)|' +
      '[A-Za-z][A-Za-z0-9_-]*(?:Url|Uri|Code|Link|Auth))' +
      '\\s+(?:is\\s+)?' + PROSE_VALUE +
      '(?!\\[redacted\\])(?:\"[^\"]*\"|' + "'[^']*'" +
      '|[^\\s,;}\\]\\]]+)', 'g');
const GENERIC_BARE_RE = new RegExp('\\b(aws\\s+secret\\s+access\\s+key|' +
      'secret\\s+access\\s+key|secret[_-]?access[_-]?key|' +
      'private\\s+key|private[_-]?key|privateKey|' +
      'client\\s+secret|client[_-]?secret|clientSecret|' +
      'encryption[_-]?keys?|encryptionKey|signing[_-]?keys?|' +
      'signingKey|account[\\s_-]?keys?|accountKey|master[_-]?keys?|' +
      'masterKey|consumer[\\s_-]?keys?|subscription[\\s_-]?keys?|' +
      'storage[\\s_-]?keys?|access[\\s_-]?keys?|' +
      '(?:signing|encryption|master|session|database|db|' +
      'service|tenant|client|user|hmac|pass)[\\s_-]keys?|' +
      'passkeys?|session[\\s_-]cookie|' +
      'connection[\\s_-]?(?:strings?|uris?|urls?)|' +
      'conn[\\s_-]?(?:string|str)|connectionstr|dsn|' +
      'database[\\s_-]?(?:urls?|uris?)|redis[\\s_-]?(?:urls?|uris?)|' +
      'mongodb[\\s_-]?(?:uris?|urls?)|' +
      '(?:mysql|amqp|jdbc|db)[\\s_-]urls?|' +
      'jwt[_-]?secret|jwtSecret|' +
      'jsessionid|phpsessid|connect\\.sid|db[_-]?pass|' +
      'mysql[_-]?pwd|smtp[_-]?pass|x-api-key|api[_-]?keys?|' +
      'access[_-]?token|refresh[_-]?token|auth[_-]?token|' +
      'secret[_-]?keys?|sessions?(?!\\s+id\\b)(?:[_-]?id)?|' +
      'credentials?|secret(?!\\s+(?:answer|phrase)\\b)|token)' +
      '(?:\\s*[;,.]\\s+|\\s+(?:(?:is|are|was|were)\\s+)?)' + PROSE_VALUE +
      '(?!\\[redacted\\])(?:\"[^\"]*\"|' + "'[^']*'" +
      '|[^\\s,;}\\]\\]]+)', 'gi');
const KEY_AUTH_IS_RE = caseExactRegExp('\\b(' + COMPOUND_NAME +
      ')\\s+is\\s+' + PROSE_VALUE + '\\S+', 'g');
// Descriptor-stash captures (module scope: sanitizeText
// runs per SARIF result). An unquoted URL/path value may
// carry matrix params (;id=<v>, ;b=<v>/c, bare ;<v>):
// capture through ';' for URL-shaped values so the matrix
// part is judged and redacted with the value, instead of
// leaking past a capture that stopped at ';' (PR #19 r2).
// A non-URL descriptor still stops at ';', so a following
// assignment is never swallowed into the stash.
const DESCRIPTOR_CAPTURE =
  '("[^"]*"|\'[^\']*\'|' +
  '(?:[A-Za-z][A-Za-z0-9+.-]*://|//|/)[^\\s,}\\]]+|' +
  '[^\\s,;}\\]]+)';
const DESCRIPTOR_SUFFIX_RE = new RegExp(
  '\\b[A-Za-z][A-Za-z0-9_-]*?(?:Policy|Type|Consent|Counts?|Length|Expiry|Expires|Lifetime|Rotation|Version|Domain|Issuer|Name|Min|Max|Days|Hours|Minutes|Seconds|Format|Strength|Secure|HttpOnly|ResetUrl|ResetURL|ResetUri|Ttl|TTL|Required|SameSite|Path|Timeout|Method|Provider|Size|Enabled|Helper|Scheme|_policy|_type|_consent|_counts?|_length|_expiry|_expires|_lifetime|_rotation|_version|_domain|_issuer|_name|_min|_max|_days|_hours|_minutes|_seconds|_format|_strength|_secure|_http_only|_reset_url|_reset_uri|_ttl|_required|_same_site|_path|_timeout|_method|_provider|_size|_enabled|_helper|_scheme)["\']?\\s*[:=]\\s*' +
  DESCRIPTOR_CAPTURE, 'g');
const DESCRIPTOR_PHRASE_RE = new RegExp(
  '\\b(?:passwords?|tokens?|secrets?|cookies?|sessions?|credentials?|auth|keys?)\\s+(?:policy|type|consent|counts?|length|expiry|expires|lifetime|rotation|version|domain|issuer|name)\\s+(?:is\\s+|[:=]\\s*)' +
  DESCRIPTOR_CAPTURE, 'gi');
const BENIGN_URL_RE = new RegExp(
  '(["\']?)\\b((?:login|service|api|base|site|home|upload|callback|redirect|auth|logout|register)(?:Url|Uri|_url|_uri))\\1(\\s*[:=]\\s*)' +
  DESCRIPTOR_CAPTURE, 'gi');
const KEY_ID_PUBLIC_KEY_RE = new RegExp(
  '(["\']?)\\b(keyId|key_id|publicKey|public_key)\\1(\\s*[:=]\\s*)' +
  DESCRIPTOR_CAPTURE, 'g');

// XML credential elements, judged by name STEMS (round
// 39): the element name tokenizes on camel/snake/kebab
// boundaries and any credential token (password, secret,
// token, passcode, pin, otp, totp, mfa, authorization,
// auth, creds, key, ...) or credential pair
// (verification+code, security+answer) makes the element
// text a credential: <passcode>, <mfaCode>,
// <verificationCode>, <securityAnswer>, <keyMaterial>
// redact like <Password> always did. Token judgement
// keeps look-alikes intact: <Username>, <publicKey> (and
// publicKeyMaterial), <Author>, <Shipping>, <Keyboard>
// are not credentials. A non-credential wrapper recurses
// so <Config><Password>..</Password></Config> still
// redacts the inner element.
const XML_CREDENTIAL_TOKENS = new Set([
  'password', 'passwd', 'passphrase', 'passcode', 'secret',
  'token', 'cookie', 'jwt', 'bearer', 'session',
  'credential', 'credentials', 'creds', 'pwd', 'pass',
  'passkey', 'otp', 'totp', 'mfa', 'authorization', 'auth',
  'pin', 'cvv', 'key', 'signature', 'assertion', 'cipher',
  'psk', 'samlresponse', 'encryptedassertion',
  'encrypteddata', 'signaturevalue', 'ciphervalue',
  // Round 40: seedPhrase/mnemonic/walletSeed/keystore/
  // magicLink/hmac/digest/salt element text is the
  // credential, judged by the same token rule.
  'mnemonic', 'wallet', 'seed', 'keystore', 'hmac',
  'digest', 'salt', 'checksum', 'fingerprint',
  // Round 41: <csrf> and <dsn> element text is the
  // credential, like their assignment spellings.
  'csrf', 'dsn',
  // Round 44 credential/PII tokens, one rule in
  // every shape: wwwAuthenticate, kerberosTicket,
  // ntlmHash, cvc, code_verifier, saml_response,
  // and the PII names iban/ssn/ein carry the value
  // like password does.
  'authenticate', 'authentication', 'kerberos',
  'ntlm', 'cvc', 'verifier', 'saml', 'iban', 'ssn',
  'ein',
]);
function xmlNameTokens(name) {
  return name.split(':').pop()
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/).filter(Boolean)
    .map((token) => token.toLowerCase());
}
const SERVICE_CONNECTION_STEMS = ['database', 'connection', 'conn',
    'redis', 'rediss', 'mongodb', 'mongo', 'mysql',
    'mariadb', 'postgres', 'postgresql', 'amqp', 'amqps',
    'jdbc', 'db', 'smtp', 'ftp', 'sftp', 'ldap', 'ldaps',
    'kafka', 'nats', 'mqtt', 'grpc', 'ws', 'wss', 'tcp',
    'udp', 'ssh', 'telnet', 'pop3', 'imap', 'sqlite',
    'oracle', 'mssql', 'sqlserver', 'cassandra',
    'elasticsearch', 'memcached', 'rabbitmq', 'zookeeper',
    'etcd', 'consul', 'vault', 'cache', 'queue', 'broker',
    'storage', 'search', 'index',
    // Round 43 service stems: signed/presigned/webhook
    // URLs and the solr/dynamodb/firestore/supabase/
    // firebase/s3/gcs/azure/gcp/aws/opensearch/algolia/
    // sentry/datadog/grafana/prometheus/influxdb/
    // clickhouse/snowflake/bigquery/redshift/cosmosdb
    // connection URLs carry the credential like mongoUrl.
    'signed', 'presigned', 'webhook', 'solr',
    'dynamodb', 'dynamo', 'firestore', 'supabase',
    'firebase', 's3', 'gcs', 'azure', 'gcp', 'aws',
    'opensearch', 'algolia', 'sentry', 'datadog',
    'grafana', 'prometheus', 'influxdb', 'clickhouse',
    'snowflake', 'bigquery', 'redshift', 'cosmosdb',
    'appwrite', 'pocketbase', 'contentful', 'strapi',
    'bucket', 'blob', 'cloud'];
function isCredentialXmlName(name) {
  // One name-shape rule for XML, assignment, and
  // JSON alike (round 44): the XML judgement is the
  // shared isCredentialNameShape below, so a name
  // cannot redact in one shape and leak in another
  // (code_verifier/saml_response/user_code XML,
  // dataSourceName/wwwAuthenticate/kerberosTicket/
  // ntlmHash/cvc and the PII names in every shape,
  // benign descriptors preserved in every shape).
  return isCredentialNameShape(name);
}
// A descriptor value describes the credential, it does
// not carry it: a number, a word, a domain/URL/name, a
// path, or a short id. The shape is judged on the base
// before any query/fragment/matrix/userinfo part, so a
// benign loginUrl stays a descriptor while the secret
// riding in ?code= / #access_token= / user:pass@ is
// redacted by redactDescriptorValue before the value is
// stashed past the keyword patterns (PR #19 r1: the stash
// used to restore URL-embedded secrets verbatim, and
// publicKey=<anything> was stashed unconditionally).
function descriptorValue(value) {
  // Judge the base that would be stashed: redact first, so a
  // secret riding in a matrix param, path segment, query,
  // fragment, or userinfo does not make the whole URL a
  // non-descriptor (the stash then restores the redacted
  // form, base readable), and a bare blob stays a blob.
  let bare = redactDescriptorValue(
    String(value).replace(/^["']|["']$/g, ''));
  bare = bare.split(/[?#]/)[0]
    .replace(/;[^/?#]*/g, '')
    .replace(/\/\[redacted\]/g, '')
    .replace(/\[redacted\]@/g, '');
  const slash = bare.indexOf('/', bare.indexOf('://') + 3);
  const authorityEnd = slash === -1 ? bare.length : slash;
  const at = bare.lastIndexOf('@', authorityEnd - 1);
  if (at !== -1) bare = bare.slice(at + 1);
  if (/^\d+(?:\.\d+)?$/.test(bare)) return true;
  if (/^[A-Za-z][A-Za-z-]{0,30}$/.test(bare)) return true;
  // Word-digit-word descriptor values
  // (passwordPolicy=minimum12chars) describe a rule,
  // they do not carry a credential (PR #19 r3).
  if (/^[a-z]+\d+[a-z]+$/i.test(bare) &&
      /^(?:minimum|maximum|min|max|atleast|atmost)/i
        .test(bare)) return true;
  // SSH public-key type names describe the key, they do
  // not carry it (publicKey=ssh-ed25519 stays readable).
  if (/^(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)(?:@openssh\.com)?)$/
      .test(bare)) return true;
  // Path and short-id descriptor values
  // (cookiePath=/app, keyId=key-1, round 44).
  if (/^\/[A-Za-z0-9._~/-]*$/.test(bare)) return true;
  if (/^[A-Za-z][A-Za-z-]*-\d{1,6}$/.test(bare)) {
    return true;
  }
  // Domain / URL / name values: lowercase-led, dotted
  // or slashed, no credential-shaped segment.
  return /^[a-z][a-z0-9._~:/!$&()*+,;=%-]*$/.test(bare) &&
    /[./]/.test(bare) &&
    !/[A-Z]{4,}\d/.test(bare);
}
// Redact the credential-carrying parts of a descriptor
// URL value (userinfo including protocol-relative, matrix
// params named or bare, credential path segments, bare
// token-shaped segments, every query and fragment value)
// while keeping the base and parameter names readable for
// diagnosis. Segment rules are the shared lib.js set,
// aligned with supply-chain redactUrl (PR #19 r2).
function redactDescriptorValue(value) {
  const quote = /^["']/.test(value) ? value[0] : '';
  let bare = quote ? value.slice(1, -1) : value;
  bare = bare.replace(
    /^([A-Za-z][A-Za-z0-9+.-]*:\/\/|\/\/)[^\s/?#]*@/i,
    '$1[redacted]@');
  if (!/^(?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\//.test(bare)) {
    // Scheme-less user:pass@host spelling.
    bare = bare.replace(/^[^\s/?#]*:[^\s/?#]*@/, '[redacted]@');
  }
  bare = bare.replace(/;([A-Za-z][A-Za-z0-9_-]*)=[^\s;/?#&]*/g,
    ';$1=[redacted]');
  bare = bare.replace(/;([^\s;/?#&]+)/g, (whole, segment) =>
    segment.length >= 8 && /[A-Za-z]/.test(segment) &&
      /\d/.test(segment) ? ';[redacted]' : whole);
  // Credential pair / keyword segment in the path
  // (/reset/<v>, /token/<v>, /auth/<v>, /auth=<v>) and
  // bare token-shaped segments (/<secret>/login,
  // /<secret>.tgz, JWT-shaped): path part only, query and
  // fragment values redact whole below.
  const tailAt = bare.search(/[?#]/);
  let head = tailAt === -1 ? bare : bare.slice(0, tailAt);
  const tail = tailAt === -1 ? '' : bare.slice(tailAt);
  head = redactUrlSegments(head);
  bare = head + tail;
  bare = bare.replace(/([?#])([^\s#]*)/g, (whole, mark, rest) =>
    mark + rest.split('&').map((pair) => {
      const eq = pair.indexOf('=');
      if (eq !== -1) return pair.slice(0, eq + 1) + '[redacted]';
      return mark === '#' &&
        /^[A-Za-z][A-Za-z-]{0,30}$/.test(pair)
        ? pair : '[redacted]';
    }).join('&'));
  return quote ? quote + bare + quote : bare;
}
function redactXmlCredentials(text) {
  return text.replace(
    /<((?:[A-Za-z0-9_-]+:)?[A-Za-z][A-Za-z0-9_-]*)((?:\s[^>]*)?)>(?:([\s\S]*?)<\/\1\s*>|([^<]+))/g,
    (match, name, attrs, inner, bare) => {
      // <state>/<nonce> (and compound stateValue) carry
      // the CSRF value only when secret-shaped:
      // <state>active</state> is prose, <state><v></state>
      // redacts (PR #19 r3 MUST 6).
      const xmlInner = inner !== undefined ? inner : bare;
      if (/^(?:[A-Za-z0-9_-]+:)?(?:state|nonce|stateValue|state_value|nonceValue|nonce_value)$/i
          .test(name) && xmlInner &&
          credentialValueRedacts(
            name.split(':').pop(), xmlInner.trim())) {
        return '<' + name + '>[redacted]</' + name + '>';
      }
      if (isCredentialXmlName(name) ||
          /^(?:[A-Za-z0-9_-]+:)?(?:nonce|pkce|oauth[_-]?state|oauthState)$/i
            .test(name)) {
        return '<' + name + '>[redacted]</' + name + '>';
      }
      const innerText = inner !== undefined ? inner : bare;
      // publicKey is public material only in descriptor
      // shape; a blob under the name redacts like a
      // credential (it is indistinguishable from one).
      if (/^(?:[A-Za-z0-9_-]+:)?(?:publicKey|public_key)$/
          .test(name) && innerText &&
          !descriptorValue(innerText.trim())) {
        return '<' + name + '>[redacted]</' + name + '>';
      }
      // A URL element value keeps its base; query,
      // fragment, matrix, and userinfo secrets redact.
      if (innerText && !innerText.includes('<') &&
          /^(?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\//.test(innerText.trim())) {
        const redacted = redactDescriptorValue(innerText.trim());
        if (redacted !== innerText.trim()) {
          return '<' + name + attrs + '>' + redacted +
            '</' + name + '>';
        }
      }
      if (inner !== undefined && inner.includes('<')) {
        return '<' + name + attrs + '>' +
          redactXmlCredentials(inner) + '</' + name + '>';
      }
      return match;
    });
}
// Home paths are not repo paths and name a person/machine:
// ~/..., ~alice/..., $HOME/..., ${HOME}/..., and the
// percent-encoded %7E/... spelling redact wherever they
// ride (lead message, SARIF text field), like a secret.
function redactHomePaths(text) {
  return text
    // Round 40: absolute home paths in text fields
    // (/home/alice/..., /Users/alice/..., C:\\Users\\alice,
    // file:///home/alice/...) name a person/machine and
    // redact whole, like the ~/ spelling always did.
    .replace(/(^|[\s"'(\[{=:;])(?:file:\/+)?(?:\/home\/|\/Users\/|\/root\/|\/var\/home\/)[^\s"'<>\])}]+/gi,
      '$1[redacted-path]')
    .replace(/(^|[\s"'(\[{=:;])(?:file:\/+)?[A-Za-z]:[\\/]Users[\\/][^\s"'<>\])}]+/gi,
      '$1[redacted-path]')
    // Env-var home prefixes ($USER, ${USER}, $HOME,
    // ${HOME}, %USERPROFILE%, %HOME%, %APPDATA%) with a
    // path tail, including the PowerShell spellings
    // $env:USERPROFILE / ${env:HOME} (round 41).
    .replace(/(^|[\s"'(\\[{=:;])(\$(?:\{env:([A-Za-z_][A-Za-z0-9_]*)\}|env:([A-Za-z_][A-Za-z0-9_]*)|\{?([A-Za-z_][A-Za-z0-9_]*)\}?)|%([A-Za-z_][A-Za-z0-9_]*)%)(?:[\\/][^\s"'<>\])}]+)/gi,
      (match, before, prefix, envBraced, envBare,
        dollarName, percentName) =>
        ['HOME', 'USER', 'USERPROFILE', 'LOGNAME',
          'HOMEPATH', 'APPDATA', 'LOCALAPPDATA',
          'HOMEDRIVE'].includes(
          (envBraced || envBare || dollarName ||
            percentName || '').toUpperCase())
          ? before + '[redacted-path]' : match)
    .replace(
      /(^|[\s"'(\[{=:;])((?:[~\uFF5E][A-Za-z0-9._-]*|\$\{HOME\}|\$HOME|%7[eE][A-Za-z0-9._-]*)(?:[\\/][^\s"'<>\])}]+)?(?=[\s"'<>\])},;]|$))/gi,
      (match, before, homePath) =>
        homePath.includes('/') || homePath.includes('\\') ||
        homePath.length > 1
          ? before + '[redacted-path]' : match);
}

// Positional CLI credentials (round 42): vault login
// <token>, cargo login <token>, mkpasswd <password>,
// openssl passwd <password> carry the credential as the
// first positional argument, after any flags. Flag values
// that name a method/registry/salt are skipped, key=value
// fields (vault login username=x password=y) are left to
// the keyword patterns, and --token/--with-token values
// (cargo/gh/glab login) redact as flag values.
function redactCliPositional(text) {
  return text.replace(
    /\b(?:vault\s+login|cargo\s+login|mkpasswd|openssl\s+passwd|gh\s+auth\s+login|glab\s+auth\s+login)\b[^;|&]*/gi,
    (command) => {
      const tokens = command.split(/\s+/);
      const head = tokens.slice(0, 3).join(' ').toLowerCase();
      let at = head.startsWith('mkpasswd') ? 1
        : head.startsWith('gh ') || head.startsWith('glab ')
          ? 3 : 2;
      const positional = !head.startsWith('gh ') &&
        !head.startsWith('glab ');
      const valueFlags = new Set([
        '-method', '--method', '-address', '--address',
        '-ca-cert', '-client-cert', '-client-key',
        '-tls-server-name', '-format', '-output',
        '-registry', '--registry', '-m', '-R', '--rounds',
        '-S', '--salt', '-salt', '-in', '--hostname',
        '-hostname', '--host', '-host',
      ]);
      while (at < tokens.length) {
        const token = tokens[at];
        if (token.startsWith('-')) {
          const flag = token.split('=')[0].toLowerCase();
          if (['--token', '-token', '--with-token']
              .includes(flag)) {
            if (token.includes('=')) {
              tokens[at] = flag + '=[redacted]';
            } else if (at + 1 < tokens.length) {
              tokens[at + 1] = '[redacted]';
            }
            break;
          }
          at += token.includes('=') ? 1
            : valueFlags.has(flag) ? 2 : 1;
          continue;
        }
        if (!positional) break;
        if (/^(?:username|user|password|pass|token)=/i
            .test(token)) {
          at += 1;
          continue;
        }
        tokens[at] = '[redacted]';
        break;
      }
      return tokens.join(' ');
    });
}

// One credential name-shape rule across assignment,
// JSON, and XML (round 43): the name tokenizes on
// camel/snake/kebab boundaries and judges by token
// family -- a credential token (password/secret/token/
// auth/authorization/session/cookie/key/dsn/...), a
// private+value/auth/code pair, a code pair, a
// service+url/uri/string/conn pair (mongoConnection
// String, signedUrl, webhookUrl, s3Url, sentryDsn),
// or a compound tail (auth/code/key/url/uri/link) --
// so *ConnectionString, sentryDsn, authorization,
// privateAuth/privateCode, keyMaterial, sessionValue,
// authValue, and basicAuth redact in assignment and
// JSON spelling exactly as their XML element text
// does, and vice versa. Descriptor names
// (tokenFormat, passwordStrength, cookieSecure,
// cookieHttpOnly, tokenAlgorithm, secretAlgorithm,
// privateKeyFormat, policy/type/name/... suffixes)
// describe, they do not carry: the descriptor stash in
// sanitizeText preserves their benign values in every
// shape, and a credential-shaped blob under a
// descriptor name still redacts via the keyword
// patterns. Benign URL names (login/service/api/base/
// site/home/upload/callback/redirect Url) likewise
// preserve benign URL values via the stash.
const DESCRIPTOR_SUFFIX_TOKENS = new Set([
  'policy', 'type', 'consent', 'count', 'counts',
  'expiry', 'expires', 'length', 'lifetime', 'rotation',
  'version', 'domain', 'issuer', 'name', 'min', 'max',
  'days', 'hours', 'minutes', 'seconds', 'format',
  'strength', 'secure', 'algorithm',
  // Round 44 descriptor suffixes: tokenTtl,
  // passwordRequired, cookiePath, sessionTimeout,
  // authMethod, authProvider, keySize, authEnabled,
  // mfaEnabled, credentialHelper, credentialProvider,
  // authScheme, authorizationScheme, bearerScheme
  // describe the credential, they do not carry it,
  // in assignment, JSON, and XML alike.
  'ttl', 'required', 'path', 'timeout', 'method',
  'provider', 'size', 'enabled', 'helper', 'scheme',
]);
function isCredentialNameShape(name) {
  const tokens = xmlNameTokens(name);
  if (!tokens.length) return false;
  const compact = tokens.join('');
  const last = tokens[tokens.length - 1];
  if (tokens[0] === 'public' && tokens.includes('key') &&
      !tokens.includes('private')) return false;
  // Benign URL names describe where, not a credential:
  // login/service/api/base/site/home/upload/callback/
  // redirect/auth/logout/register Url/Uri stay
  // readable in every shape (round 44: authUrl,
  // logoutUrl, registerUrl join the family).
  if (tokens.length === 2 &&
      ['login', 'service', 'api', 'base', 'site', 'home',
        'upload', 'callback', 'redirect', 'auth',
        'logout', 'register'].includes(tokens[0]) &&
      ['url', 'uri'].includes(last)) return false;
  // Benign code nouns describe: errorCode/statusCode/
  // countryCode and kin are not credentials.
  if (last === 'code' && tokens.length >= 2 &&
      tokens.slice(0, -1).some((token) =>
        ['error', 'status', 'source', 'http', 'exit',
          'response', 'zip', 'postal', 'area', 'country',
          'language', 'currency', 'color', 'colour',
          'qr', 'bar', 'product', 'item', 'sku']
          .includes(token))) return false;
  // Descriptor pairs: cookieSameSite and keyId name
  // an attribute/identifier, not the value.
  if (tokens[tokens.length - 2] === 'same' &&
      last === 'site') return false;
  if (tokens.length === 2 && tokens[0] === 'key' &&
      last === 'id') return false;
  // A dataSource name carries the connection (and
  // its credentials) despite the descriptor-looking
  // name suffix: dataSourceName redacts in every
  // shape (round 44).
  if (compact.includes('datasource')) return true;
  // oauth_state/oauthState carries the CSRF state value in
  // every shape; bare state does not (common word).
  if (tokens.includes('oauth') && tokens.includes('state')) {
    return true;
  }
  // Compound nonce/pkce names (nonceValue, pkceVerifier)
  // carry the value; the bare names redact only
  // secret-shaped assignments / XML element text, so
  // nonce=required stays readable prose.
  if (tokens.length > 1 &&
      (tokens.includes('nonce') || tokens.includes('pkce'))) {
    return true;
  }
  if (DESCRIPTOR_SUFFIX_TOKENS.has(last)) return false;
  if (tokens[tokens.length - 2] === 'http' &&
      last === 'only') return false;
  if (tokens.some((token) =>
      XML_CREDENTIAL_TOKENS.has(token))) return true;
  if (compact.endsWith('connectionstring') ||
      compact.endsWith('connectionstr') ||
      compact.endsWith('dsn')) return true;
  // PII names by pair shape (round 44): card/
  // account/routing/passport/license/social-security
  // number, tax id, and kin redact like a credential
  // in assignment, JSON, and XML alike.
  if (tokens.some((token, at) =>
      ['card', 'account', 'routing', 'passport',
        'license', 'licence', 'social', 'security',
        'tax', 'driver', 'national', 'bank', 'govt',
        'government'].includes(token) &&
      ['number', 'no', 'id', 'identifier', 'num']
        .includes(tokens[at + 1]))) return true;
  if (tokens[0] === 'private' &&
      ['value', 'data', 'key', 'text', 'string', 'content',
        'raw', 'material', 'body', 'payload', 'bytes',
        'details', 'info', 'auth', 'code']
        .includes(tokens[1])) return true;
  if (/^private(?:value|data|key|text|string|content|raw|material)$/
      .test(compact)) return true;
  // Code names by prefix family: verification/auth/
  // user/oauth/... code carries the value; the
  // benign code nouns above describe.
  if (last === 'code' && tokens.length >= 2 &&
      tokens.slice(0, -1).some((token) =>
        ['verification', 'security', 'secret', 'recovery',
          'backup', 'confirmation', 'activation', 'reset',
          'invite', 'device', 'pairing', 'unlock', 'sms',
          'email', 'access', 'login', 'magic', 'seed',
          'auth', 'otp', 'totp', 'mfa', 'pin', 'pass',
          'key', 'csrf', 'jwt', 'session', 'private',
          'one', 'time', 'single', 'factor', 'user',
          'oauth', 'saml', 'kerberos', 'ntlm']
          .includes(token))) return true;
  if (/^(?:onetime|singleuse|twofactor)code$/.test(compact)) {
    return true;
  }
  const CONNECTION_SUFFIX = ['url', 'uri', 'string', 'str',
    'conn', 'connection', 'dsn', 'endpoint'];
  if (tokens.some((token, at) =>
      SERVICE_CONNECTION_STEMS.includes(token) &&
      CONNECTION_SUFFIX.includes(tokens[at + 1]))) {
    return true;
  }
  if (tokens.some((token, at) =>
      ['verification', 'security', 'secret', 'recovery',
        'backup', 'confirmation', 'activation', 'reset',
        'invite', 'device', 'pairing', 'unlock', 'sms',
        'email', 'access', 'login', 'magic', 'seed']
        .includes(token) &&
      ['code', 'answer', 'link', 'phrase', 'words']
        .includes(tokens[at + 1]))) return true;
  if (SERVICE_CONNECTION_STEMS.some((service) =>
      CONNECTION_SUFFIX.some((suffix) =>
        compact === service + suffix))) return true;
  if (tokens.length >= 2 &&
      ['auth', 'code', 'key', 'url', 'uri', 'link']
        .includes(last)) return true;
  return false;
}
// Assignment/JSON spelling of the name-shape rule:
// name=value, name: value, "name": "value", 'name':
// 'value' redact the value, preserving the name and
// separator shape. Bare-space spelling for the shapes
// the keyword patterns did not already cover
// (authorization <v>, sentryDsn <v>,
// mongoConnectionString <v>, signedUrl <v>,
// privateAuth <v>, basicAuth <v>) redacts a
// non-prose value the same way.
function redactCredentialNameShapes(text) {
  let out = text.replace(
    /(?<![A-Za-z0-9_-])(["']?)([A-Za-z][A-Za-z0-9_-]*)\1(\s*(?:::=|:=|=>|==|:|=)\s*)(\[redacted\]|"[^"]*"|'[^']*'|[^\s,;}\]:=][^\s,;}\]]*)/g,
    (match, quote, name, separator, value) => {
      if (!isCredentialNameShape(name)) return match;
      const bare = value.replace(/^["']|["']$/g, '');
      if (bare === '[redacted]') return match;
      // Authorization scheme words are handled by the
      // header patterns below, which redact the token
      // after the scheme, not the scheme itself.
      if (/^authori[sz]ation$/i.test(name) &&
          /^(?:Basic|Bearer|Digest|Token|ApiKey|APIKey|X-Api-Key|Custom|HOBA|Mutual|Negotiate|NTLM|OAuth|Signature)$/i
            .test(bare)) return match;
      const redacted = value.startsWith('"')
        ? '"[redacted]"' : value.startsWith("'")
          ? "'[redacted]'" : '[redacted]';
      return quote + name + quote + separator + redacted;
    });
  out = out.replace(
    /(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]*)\s+(?!(?:policy|rotation|required|handling|management|flow|page|reviewed|documented|expiry|generation|verification|renewal|configuration|parsing|attributes|timeout|format|length|creation|usage|scheme|header|headers|the|a|an|and|or|for|to|in|on|of|is|are|was|were)\b)("[^"]*"|'[^']*'|[^\s,;}\]]+)/g,
    (match, name, value) => {
      const tokens = xmlNameTokens(name);
      const compact = tokens.join('');
      const newShape = /^authori[sz]ation$/i.test(name) ||
        compact.endsWith('dsn') ||
        compact.endsWith('connectionstring') ||
        (tokens[0] === 'private' &&
          ['auth', 'code'].includes(tokens[1])) ||
        compact === 'basicauth' ||
        tokens.some((token, at) =>
          SERVICE_CONNECTION_STEMS.includes(token) &&
          ['url', 'uri', 'string', 'str', 'conn',
            'connection', 'dsn', 'endpoint']
            .includes(tokens[at + 1]));
      if (!newShape || !isCredentialNameShape(name)) {
        return match;
      }
      const bare = value.replace(/^["']|["']$/g, '');
      if (bare === '[redacted]' ||
          /^(?:Basic|Bearer|Digest|Token|ApiKey)$/i
            .test(bare)) return match;
      return name + ' [redacted]';
    });
  return out;
}

// CLI credential flags redact every occurrence in the
// command segment (round 43): the regex chain below
// matches from the command head to the first flag, so
// a second flag (keytool -storepass <v> -keypass <v>,
// mysql -p<v> -p<v>, docker login -p <v> -p <v>) used
// to leak. This pass finds each command segment (up
// to ; | & or newline) and redacts every listed flag
// occurrence inside it, attached, spaced, or = form.
// Short flags accept attached values; long flags only
// spaced/= (so --password-stdin is not eaten). A
// spaced flag followed by another flag is the prompt
// form and stays readable; mysql -p 3306 is a port.
// keytool :env/:file indirection and plink -pwfile
// stay readable. New kin: oc/cf/ibmcloud/crane login
// -p, poetry/flit publish -p, hatch publish -a,
// cqlsh -p, doctl auth init -t (the words auth/init
// are the command, not a credential), bw login
// <user> <password>.
const CLI_FLAG_SPECS = [
  { head: /\b(?:keytool|jarsigner)\b/i,
    flags: ['-storepass', '-keypass', '-keystorepass',
      '-truststorepass', '--storepass', '--keypass'] },
  { head: /\b(?:signtool|certutil)\b/i,
    flags: ['-p', '/p', '-password', '/password'] },
  { head: /\b(?:mysql|mariadb|mysqldump|mariadb-dump|mysqladmin|mongo|mongosh|mongodump|mongorestore)\b/i,
    flags: ['-p', '--password'], portGuard: true },
  { head: /\b(?:docker|podman|nerdctl|buildah|skopeo|img)\b[^;|&\n]*\blogin\b/i,
    flags: ['-p', '--password', '--password-stdin'] },
  { head: /\b(?:az|oc|cf|ibmcloud|crane|oras)\b[^;|&\n]*\blogin\b/i,
    flags: ['-p', '--password', '-t', '--token',
      '--apikey', '--api-key', '--access-token'] },
  { head: /\bdoctl\b[^;|&\n]*\bauth\s+init\b/i,
    flags: ['-t', '--access-token', '--token'] },
  // Round 44: flyctl auth login -t carries the
  // token; the auth/login words are the command.
  { head: /\b(?:flyctl|fly)\b[^;|&\n]*\bauth\s+login\b/i,
    flags: ['-t', '--access-token', '--token'] },
  { head: /\b(?:poetry|flit|pdm|uv)\b[^;|&\n]*\bpublish\b/i,
    flags: ['-p', '--password', '-t', '--token'] },
  { head: /\bhatch\b[^;|&\n]*\bpublish\b/i,
    flags: ['-a', '--auth', '-p', '--password'] },
  { head: /\btwine\b[^;|&\n]*\b(?:upload|publish)\b/i,
    flags: ['-p', '--password'] },
  { head: /\bcqlsh\b/i,
    flags: ['-p', '--password'] },
  { head: /\b(?:zip|unzip|7z|7za|rar|unrar)\b/i,
    flags: ['-p'] },
  { head: /\b(?:sqlcmd|osql|isql|bcp)\b/i,
    flags: ['-P', '-p'] },
  { head: /\bschtasks\b/i,
    flags: ['/rp', '/p', '-rp'] },
  { head: /\bcurl\b/i,
    flags: ['-U', '--proxy-user', '-u', '--user'] },
  { head: /\bopenssl\b[^;|&\n]*\benc\b/i,
    flags: ['-pass', '-k', '-K'] },
  { head: /\bnuget\b[^;|&\n]*\bpush\b/i,
    flags: ['-ApiKey', '--api-key'] },
  { head: /\bncftp(?:get|put|ls)?\b/i,
    flags: ['-p'] },
  { head: /\bmemcached\b/i,
    flags: ['-Y'] },
  { head: /\b(?:age|rage)\b/i,
    flags: ['-p', '--passphrase'] },
  { head: /\bredis-cli\b/i,
    flags: ['-a', '--pass', '--password'] },
  { head: /\bldap(?:search|modify|add|delete|whoami)\b/i,
    flags: ['-w'] },
  { head: /\bsshpass\b/i,
    flags: ['-p'] },
  { head: /\b(?:plink|pscp|psftp)\b/i,
    flags: ['-pw'] },
  { head: /\bhelm\b[^;|&\n]*(?:\brepo\s+add\b|\bregistry\s+login\b)/i,
    flags: ['--password', '-p'] },
  { head: /\b(?:useradd|usermod)\b/i,
    flags: ['-p', '--password'] },
  { head: /\b(?:psexec|paexec)\b/i,
    flags: ['-p'] },
];
function redactCliFlagOccurrences(text) {
  let out = text;
  // bw login <user> <password>: the second positional
  // is the password; bw unlock <password> likewise.
  out = out.replace(
    /\b(bw\s+login\s+\S+\s+)("[^"]*"|'[^']*'|\S+)/gi,
    (match, head, value) => value.startsWith('-')
      ? match : head + '[redacted]');
  out = out.replace(
    /\b(bw\s+unlock\s+)("[^"]*"|'[^']*'|\S+)/gi,
    (match, head, value) => value.startsWith('-')
      ? match : head + '[redacted]');
  // Round 44 positional/embedded CLI credentials:
  // sqlplus user/<v>@db, smbclient -U user%<v>,
  // rabbitmqctl set_password user <v>, poetry config
  // pypi-token.pypi <v>, composer config
  // http-basic.<host> user <v> (and --auth kin).
  out = out.replace(
    /\b(sqlplus\b[^;|&]*?\s)([^\s/@-]+)\/([^\s@]+)(@\S*)?/gi,
    (match, head, user, value, tail) =>
      head + user + '/[redacted]' + (tail || ''));
  out = out.replace(
    /\b(smbclient\b[^;|&]*?(?:-U|--user)(?:\s+|=)[^\s%]+%)(\S+)/gi,
    '$1[redacted]');
  out = out.replace(
    /\b(rabbitmqctl\s+(?:set_password|change_password|add_user)\s+\S+\s+)("[^"]*"|'[^']*'|\S+)/gi,
    '$1[redacted]');
  out = out.replace(
    /\b(poetry\s+config\s+(?:--\S+\s+)*\S*(?:token|password|secret|auth)\S*\s+)("[^"]*"|'[^']*'|\S+)/gi,
    '$1[redacted]');
  out = out.replace(
    /\b(composer\s+config\s+(?:--auth\s+)?http-basic\.\S+\s+\S+\s+)("[^"]*"|'[^']*'|\S+)/gi,
    '$1[redacted]');
  out = out.replace(
    /\b(composer\s+config\s+--auth\s+\S+\s+)("[^"]*"|'[^']*'|\S+)/gi,
    '$1[redacted]');
  for (const spec of CLI_FLAG_SPECS) {
    if (!spec.head.test(out)) continue;
    out = out.replace(/[^;|&\n]+/g, (segment) => {
      if (!spec.head.test(segment)) return segment;
      let result = segment;
      for (const flag of spec.flags) {
        const escaped = flag.replace(/[.*+?^${}()|[\]\\]/g,
          '\\$&');
        const long = flag.startsWith('--') ||
          flag.length > 2;
        // Attached form (short flags only): -p<v>, -pw<v>.
        if (!long) {
          result = result.replace(
            new RegExp('(?<=\\s)(' + escaped +
              ')(?!\\s|=|-|$)(\\S+)', 'g'),
            (match, name, value) => {
              if (flag === '-pw' &&
                  /^file\b/i.test(value)) return match;
              if (spec.portGuard && flag === '-p' &&
                  /^\d+$/.test(value) &&
                  value.length <= 5 && false) return match;
              return name + '[redacted]';
            });
        }
        // Spaced / = form: -p <v>, --password=<v>,
        // -storepass <v>. A following flag is the
        // prompt form; :env/:file indirection and a
        // spaced numeric port (mysql -p 3306) stay.
        result = result.replace(
          new RegExp('(?<=\\s)(' + escaped +
            ')(\\s+|=)("[^"]*"|\'[^\']*\'|\\S+)', 'g'),
          (match, name, separator, value) => {
            const bare = value.replace(/^["']|["']$/g, '');
            if (bare.startsWith('-') || bare === '[redacted]') {
              return match;
            }
            if (/^:(?:env|file)\b/i.test(bare)) return match;
            if (spec.portGuard && separator.trim() === '' &&
                /^\d{1,5}$/.test(bare)) return match;
            if (flag === '--password-stdin') return match;
            return name + separator + '[redacted]';
          });
      }
      return result;
    });
  }
  return out;
}

function sanitizeText(value, max = MAX_MESSAGE) {
  if (typeof value !== 'string') return '';
  // Bound the work before any regex runs: a 100k-char hostile
  // message must not turn redaction quadratic. Anything past
  // max + slack could never appear in the output anyway.
  const bounded = value.slice(0, Math.max(max, 0) + 2048);
  // Zero-width/bidi/tag characters are stripped, never
  // space-broken: "pass\u200bword=..." is the keyword
  // "password" wearing an invisible joiner, and breaking it
  // into "pass word" would launder the assignment past
  // every keyword pattern below. Other control characters
  // become spaces. A credential keyword spelled with
  // confusable/fullwidth lookalikes (Cyrillic passwоrd,
  // tоken, sеcret, fullwidth password) folds to the keyword
  // it reads as before matching; only chunks that fold to a
  // credential name are rewritten, so ordinary Unicode
  // prose in a lead message survives untouched.
  // Encoded spellings decode before matching:
  // password&#61;<v>, password%3D<v>, password\u003d<v>,
  // &quot;password&quot;=&quot;<v>&quot;, pass%77ord=<v>
  // are the assignment they read as. Only operator/quote
  // entities and percent-encoded keyword chunks decode, so
  // ordinary encoded prose survives.
  // Multi-encoded operators decode level by level (bounded):
  // password%25253D<v> is password%253D<v> is
  // password%3D<v> is password=<v>; pass%2577ord is
  // pass%77ord is password; password%2520<v> is
  // password%20<v> is "password <v>".
  let unpeeled = bounded;
  for (let level = 0; level < 4; level += 1) {
    const next = unpeeled.replace(
      /%25([0-9a-f]{2})/gi, '%$1');
    if (next === unpeeled) break;
    unpeeled = next;
  }
  const decoded = unpeeled
    .replace(/\\u(003d|003a|0022|0027|007c)/gi,
      (match, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\x(3d|3a|22|27|7c)/gi,
      (match, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&#0*61;|&#x0*3d;|&equals;/gi, '=')
    .replace(/&#0*58;|&#x0*3a;|&colon;/gi, ':')
    .replace(/&quot;|&#0*34;|&#x0*22;/gi, '"')
    .replace(/&apos;|&#0*39;|&#x0*27;/gi, "'")
    .replace(/&#0*124;|&#x0*7c;|&verbar;/gi, '|')
    .replace(/&Tab;|&#0*9;|&#x0*9;/gi, ' ')
    .replace(/&NewLine;|&#0*10;|&#x0*a;/gi, ' ')
    .replace(/&#0*32;|&#x0*20;|&nbsp;/gi, ' ')
    .replace(/&#0*59;|&#x0*3b;/gi, ';')
    // Entity-encoded URL structure is the URL it reads
    // as: https:&#47;&#47;user:pass@host carries userinfo
    // exactly like the literal spelling (PR #19 r3).
    .replace(/&#0*47;|&#x0*2f;|&sol;/gi, '/')
    .replace(/&#0*64;|&#x0*40;|&commat;/gi, '@')
    .replace(/&#0*92;|&#x0*5c;|&bsol;/gi, '\\')
    .replace(/&#0*63;|&#x0*3f;/gi, '?')
    .replace(/&#0*44;|&#x0*2c;/gi, ',')
    .replace(/%3d/gi, '=')
    .replace(/%3a/gi, ':')
    .replace(/%20|%09/gi, ' ');
  let text = decoded
    .replace(INVISIBLE_STRIP, '')
    .replace(CONTROL_OR_BIDI_GLOBAL, ' ')
    .replace(/\s+/g, ' ').trim()
    .replace(/[^\s]+/g, (chunk) => {
      let percentDecoded = chunk;
      for (let level = 0; level < 3; level += 1) {
        const next = percentDecoded.replace(
          /%([0-9a-f]{2})/gi,
          (match, hex) =>
            String.fromCharCode(parseInt(hex, 16)));
        if (next === percentDecoded) break;
        percentDecoded = next;
      }
      let candidate = percentDecoded !== chunk &&
        /(?:password|passwd|passphrase|secret|token|credentials?|cookie|session|mnemonic|wallet|api[_-]?key|auth|otp|pin|cvv|bearer|csrf|jwt|mfa|code|link|passkey)/i
          .test(percentDecoded) ? percentDecoded : chunk;
      // Plus-joined credential names: mfa+code+<v> is
      // "mfa code <v>". Only name-initial chunks without an
      // assignment, so a value containing "+" survives.
      if (!candidate.includes('=') &&
          /^(?:mfa|otp|totp|token|secret|password|passwd|passphrase|auth|api|session|cookie|connection|consumer|subscription|magic|verification|login|reset|invite|backup|recovery|security|access|confirmation|activation|email|sms|device|pairing|unlock|passkey|dsn)[A-Za-z0-9_-]*\+/i
            .test(candidate)) {
        candidate = candidate.replace(/\+/g, ' ');
      }
      const folded = foldConfusables(candidate);
      return folded !== candidate &&
        /(?:password|passwd|passphrase|secret|token|credentials?|cookie|session|mnemonic|wallet|api[_-]?key|auth|otp|pin|cvv|bearer|csrf|jwt)/i
          .test(folded) ? folded : candidate;
    });
  text = redactHomePaths(redactXmlCredentials(text));
  // Round 40 property form: name=password value=<v> (and
  // the quoted XML spelling <property name="password"
  // value="<v>"/>) carries the credential in the value
  // attribute; the name attribute says what it is. Judge
  // the pair together before the keyword patterns can
  // mangle it into "value=<v>=[redacted]".
  text = text.replace(
    /\b(name|key|id)(\s*=\s*)(["']?)([A-Za-z][A-Za-z0-9_-]*)\3([^<>]{0,80}?\bvalue\s*=\s*)(?:(["'])([^"']*)\6|([^\s"'<>\]]+))/gi,
    (match, attr, eq, quote, nameValue, middle) =>
      /password|passwd|passphrase|passcode|secret|token|credential|creds|api[_-]?key|auth|seed|mnemonic|wallet|keystore|hmac|digest|salt|magic|private|session|cookie|otp|pin|cvv/i
        .test(nameValue) && !/count$/i.test(nameValue)
        ? attr + eq + quote + nameValue + quote + middle +
          '[redacted]'
        : match);
  // A descriptor assignment describes the credential,
  // it does not carry it (round 41/42, by descriptor
  // stem): passwordPolicy=strong, tokenType=bearer,
  // cookieConsent=yes, TokenCount=5,
  // passwordPolicyLength=12, passwordExpiryDays=90,
  // tokenLifetimeHours=24, secretRotationDays=30,
  // cookieConsentVersion=2, passwordMinLength=8,
  // sessionCookieName=session, cookieDomain=example.com,
  // tokenIssuer=auth.example.com,
  // passwordResetUrl=https://example.com/reset,
  // secretName=prod, tokenName=access stay readable.
  // The value must still read as a descriptor (a number,
  // a word, a domain/URL/name), not a credential-shaped
  // blob. The phrase spellings ("token count is 5",
  // "password policy is strong") stash the same way.
  // Stash past the keyword patterns, restore after.
  const protectedCounts = [];
  const stashProtected = (match) => {
    protectedCounts.push(match);
    return '\uE004' + (protectedCounts.length - 1) + '\uE005';
  };
  // Stash a descriptor assignment past the keyword
  // patterns, with any URL-embedded secret (query,
  // fragment, matrix param, userinfo) redacted first:
  // the stash must never restore a secret verbatim.
  const stashDescriptor = (match, value) => {
    if (!descriptorValue(value)) return match;
    const redacted = redactDescriptorValue(value);
    if (redacted === value) return stashProtected(match);
    const at = match.lastIndexOf(value);
    return stashProtected(
      match.slice(0, at) + redacted + match.slice(at + value.length));
  };
  text = text.replace(DESCRIPTOR_SUFFIX_RE,
    (match, value) => stashDescriptor(match, value));
  text = text.replace(DESCRIPTOR_PHRASE_RE,
    (match, value) => stashDescriptor(match, value));
  // Algorithm descriptors carry an algorithm name
  // (tokenAlgorithm=RS256, secretAlgorithm=HS256), not
  // a credential; a blob under the same name redacts.
  text = text.replace(
    /\b[A-Za-z][A-Za-z0-9_-]*?(?:Algorithm|_algorithm)["']?\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;}\]]+)/g,
    (match, value) => /^(?:RS|HS|ES|PS|SHA|MD|AES|EdDSA|ECDSA|RSA|HMAC|PBKDF2|bcrypt|argon2|scrypt)[A-Za-z0-9-]{0,12}$/i
      .test(value.replace(/^["']|["']$/g, ''))
      ? stashProtected(match) : match);
  // Benign URL descriptor names preserve benign URL
  // values in every shape (loginUrl=https://..., JSON
  // "loginUrl": "https://...", callback_url=https://);
  // a credential-shaped blob under the same name is
  // not stashed and redacts below (round 31 pins
  // callback_url=<blob> redacting).
  text = text.replace(BENIGN_URL_RE,
    (match, quote, name, separator, value) =>
      stashDescriptor(match, value));
  // keyId names an identifier and publicKey is
  // public material (round 44): both stay readable
  // in assignment/JSON shape like their XML form --
  // but only in descriptor shape. A blob under
  // publicKey is indistinguishable from a credential
  // and redacts; it is never stashed unconditionally.
  text = text.replace(KEY_ID_PUBLIC_KEY_RE,
    (match, quote, name, separator, value) => {
      if (descriptorValue(value)) {
        return stashDescriptor(match, value);
      }
      if (!name.toLowerCase().startsWith('public')) return match;
      const redacted = value.startsWith('"')
        ? '"[redacted]"' : value.startsWith("'")
          ? "'[redacted]'" : '[redacted]';
      return quote + name + quote + separator + redacted;
    });
  // keytool -list -keystore <file> names a file, not
  // a credential (round 44); -storepass/-keypass
  // values still redact via the CLI flag specs.
  text = text.replace(
    /(\b(?:keytool|jarsigner)\b[^;|&]*?)(-(?:keystore|truststore)\s+\S+)/gi,
    (match, prefix, flagValue) =>
      prefix + stashProtected(flagValue));
  // Bare state/nonce/oauth_state/pkce assignments carry a
  // credential only when the value is secret-shaped
  // (state=active / state=pending_review / nonce=required
  // are prose and stay; state=<secret> redacts). The
  // specific names (nonce/pkce/oauth_state) redact at a
  // lower bar than the common word 'state'.
  // General URL-segment pass (shared lib.js, PR #19
  // r3): bare token-shaped segments however punctuated,
  // keyword segments, and credential pairs in URL text
  // redact outside descriptor assignments too, with
  // terminal-route controls (/auth/callback) readable.
  // Descriptor assignments are stashed above, so their
  // benign values are not judged here.
  text = redactUrlSegments(text);
  text = text.replace(
    /(["']?)\b(oauth[_-]?state|oauthState|state(?:[_-]?(?:value|data|text))?|stateValue|_state|nonce(?:[_-]?(?:value|data|text))?|nonceValue|_nonce|pkce(?:[_-]?(?:verifier|challenge))?|code[_-]?challenge)\1(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}\]]+)/gi,
    (match, quote, name, separator, value) => {
      const bare = value.replace(/^["']|["']$/g, '');
      const specific = !/^state$/i.test(name);
      // Secret-shaped includes letters-only and
      // digits-only long values (state=<16 letters>,
      // nonce=<12 digits>); prose (state=active,
      // state=authenticated, nonce=required) stays.
      const secretShaped = bare !== '[redacted]' &&
        ((/[A-Za-z]/.test(bare) && /\d/.test(bare) &&
          bare.length >= (specific ? 8 : 12)) ||
         (/^[A-Za-z]+$/.test(bare) && bare.length >= 16) ||
         (/^\d+$/.test(bare) && bare.length >= 12));
      if (!secretShaped) return match;
      const redacted = value.startsWith('"')
        ? '"[redacted]"' : value.startsWith("'")
          ? "'[redacted]'" : '[redacted]';
      return quote + name + quote + separator + redacted;
    });
  text = redactCredentialNameShapes(text);
  text = redactCliFlagOccurrences(text);
  // Command phrases whose "auth" is a subcommand word,
  // not a credential name: doctl auth init, crane/gh/
  // glab auth login keep their words (the flag value
  // above already redacted).
  text = text.replace(
    /\b(doctl|crane|gh|glab|flyctl|fly)(\s+auth\s+(?:init|login))\b/gi,
    (match, command, phrase) =>
      command + stashProtected(phrase));
  text = redactCliPositional(text);
  text = text
    // Private-key blocks, including the PGP spelling
    // (-----BEGIN PGP PRIVATE KEY BLOCK----- ... -----END
    // PGP PRIVATE KEY BLOCK-----) and PGP MESSAGE blocks,
    // any case (a lowercase -----begin rsa private key-----
    // is the same key), whole block gone.
    .replace(/-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY(?: BLOCK)?|PGP MESSAGE)-----[\s\S]*?(?:-----END [A-Z0-9 ]*(?:PRIVATE KEY(?: BLOCK)?|PGP MESSAGE)-----|$)/gi,
      '[redacted-private-key]')
    .replace(/\bAGE-SECRET-KEY-[0-9A-Z-]{10,}\b/g,
      '[redacted-token]')
    // Provider token prefixes: Google OAuth ya29., Groq
    // gsk_, Replicate r8_, Linear lin_api_, Notion ntn_,
    // Render rnd_, New Relic NRAK-, GitLab glsa_, Sentry
    // sntrys_, PlanetScale pcsk_, LangSmith lsv2_pt_,
    // OpenRouter sk-or-v1-, Perplexity pplx-, Supabase
    // sb_secret_, Cloudflare cfut_.
    .replace(/\bya29\.[A-Za-z0-9._-]{8,}/g, '[redacted-token]')
    .replace(/\b(?:gsk_|r8_|lin_api_|ntn_|rnd_|glsa_|sntrys_|pcsk_|lsv2_pt_|sb_secret_|cfut_)[A-Za-z0-9_-]{8,}\b/g,
      '[redacted-token]')
    .replace(/\b(?:NRAK-|sk-or-v1-|pplx-)[A-Za-z0-9_-]{8,}\b/g,
      '[redacted-token]')
    // Docker dckr_pat_, PlanetScale pscale_, Sonar squ_/sqa_,
    // Netlify nfp_, Buildkite bkua_, PostHog phx_, GitLab
    // glrt-/gldt-, Pulumi pul-, CircleCI CCIPAT_, Vault
    // hvs., Doppler dp.st., Resend re_, generic secret_/key-
    // (long, digit-bearing tails only, so key-value and
    // secret_rotation_policy prose stays), Facebook EAAA,
    // Airtable pat<id>.<secret>.
    .replace(/\b(?:dckr_pat_|pscale_|squ_|sqa_|nfp_|bkua_|phx_|glrt-|gldt-|pul-|CCIPAT_)[A-Za-z0-9_-]{8,}\b/g,
      '[redacted-token]')
    .replace(/\b(?:hvs\.|dp\.(?:st|sa|scim|ct|audit)\.)[A-Za-z0-9_-]{8,}\b/g,
      '[redacted-token]')
    .replace(/\bre_[A-Za-z0-9]{16,}\b/g, '[redacted-token]')
    .replace(/\bsecret_[A-Za-z0-9-]{16,}\b/g,
      '[redacted-token]')
    .replace(/\bkey-(?=[A-Za-z0-9-]*\d)[A-Za-z0-9-]{16,}\b/g,
      '[redacted-token]')
    .replace(/\bEAAA[A-Za-z0-9]{16,}\b/g, '[redacted-token]')
    .replace(/\bpat[A-Za-z0-9]{10,}\.[A-Za-z0-9]{16,}\b/g,
      '[redacted-token]')
    // Square sq0atp-/sq0csp-, Tavily tvly-, Twilio AC/SK
    // (32-char ids), Facebook EAAC..., Instagram IGQVJ...,
    // Discord mfa...., LangSmith ls__..., DigitalOcean
    // do.o1_....
    .replace(/\b(?:sq0(?:atp|csp)-|tvly-)[A-Za-z0-9_-]{8,}\b/g,
      '[redacted-token]')
    .replace(/\b(?:AC|SK)[A-Za-z0-9]{30,}\b/g,
      '[redacted-token]')
    .replace(/\bEAAC[A-Za-z0-9]{14,}\b/g, '[redacted-token]')
    .replace(/\bIGQVJ[A-Za-z0-9_-]{8,}\b/g, '[redacted-token]')
    .replace(/\bmfa\.[A-Za-z0-9_-]{10,}\b/g, '[redacted-token]')
    .replace(/\b(?:ls__|lsv2_)[A-Za-z0-9_-]{8,}\b/g,
      '[redacted-token]')
    .replace(/\bdo\.o1_[A-Za-z0-9_-]{8,}\b/g,
      '[redacted-token]')
    // Signed-URL signature params: ?X-Amz-Signature=<v>,
    // ?X-Goog-Signature=<v>, &sig=<v>, &Signature=<v>.
    .replace(/([?&#;](?:X-Amz-Signature|X-Goog-Signature|X-Amz-Security-Token|Signature|sig|signature)=)[^&\s#;]+/gi,
      '$1[redacted]')
    .replace(/\bGOCSPX-[A-Za-z0-9_-]{6,}\b/g, '[redacted-token]')
    .replace(/\bxai-[A-Za-z0-9_-]{8,}\b/g, '[redacted-token]')
    .replace(/\bsbp_[A-Za-z0-9_-]{6,}\b/g, '[redacted-token]')
    .replace(/\bcfat_[A-Za-z0-9_-]{6,}\b/g, '[redacted-token]')
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16,}\b/g, '[redacted-aws-key]')
    .replace(/\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g, '[redacted-token]')
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, '[redacted-token]')
    .replace(/\b[rs]k_(?:live|test)_[A-Za-z0-9]{12,}\b/g, '[redacted-token]')
    .replace(/\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/g, '[redacted-token]')
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, '[redacted-token]')
    .replace(/\bAIza[0-9A-Za-z_-]{35,}\b/g, '[redacted-token]')
    .replace(/\bpypi-[A-Za-z0-9_-]{10,}\b/g, '[redacted-token]')
    .replace(/\bdop_v1_[A-Za-z0-9]{16,}\b/g, '[redacted-token]')
    .replace(/\bhf_[A-Za-z0-9]{20,}\b/g, '[redacted-token]')
    .replace(/\bshp(?:at|pa|ca|ss)_[A-Za-z0-9_-]{8,}\b/g, '[redacted-token]')
    .replace(/\bxapp-1-[A-Za-z0-9-]{8,}\b/g, '[redacted-token]')
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
      '[redacted-jwt]')
    // URL credentials with bounded quantifiers (no backtracking
    // blowup on a long scheme-like run with no @).
    .replace(/([a-z][a-z0-9+.-]{0,30}:\/\/[^\s/@:]{1,128}):[^\s/@]{1,256}@/gi,
      '$1:[redacted]@')
    .replace(/([a-z][a-z0-9+.-]{0,30}:\/\/)[^\s/@]{1,256}@/gi,
      '$1[redacted]@')
    // Protocol-relative userinfo (//user:pass@host),
    // including the entity-encoded spelling decoded
    // above (&#47;&#47;user:pass@host).
    .replace(/(^|[\s"'=(])\/\/[^\s/@:]{1,128}:[^\s/@]{1,256}@/g,
      '$1//[redacted]@')
    .replace(/(^|[\s"'=(])\/\/(?=[^\s/@]*\d)[^\s/@]{8,256}@/g,
      '$1//[redacted]@')
    // Any auth scheme, not just Basic/Bearer/Digest/Token:
    // "Authorization: ApiKey <v>", "Authorization: Custom <v>",
    // "Authorization: X-Api-Key <v>" — the scheme word is not
    // the credential, the token after it is. A generic scheme
    // word followed by a credential-shaped value (digit or
    // symbol bearing, or quoted) redacts both.
    .replace(/\b(Authorization\s*:\s*)(?:Basic|Bearer|Digest|Token|ApiKey|APIKey|X-Api-Key|Custom|HOBA|Mutual|Negotiate|NTLM|OAuth|Signature|AWS4-HMAC-SHA256)\s+\S+/gi,
      '$1[redacted]')
    .replace(/\b(Authorization\s+(?:Basic|Bearer|Digest|Token|ApiKey|X-Api-Key|Custom)\s+)\S+/gi,
      '$1[redacted]')
    .replace(/\b(Authorization\s*:\s*)[A-Za-z][A-Za-z0-9_-]{1,30}\s+(?:"[^"]*"|'[^']*'|\S*[0-9._~+/=-]\S*)/gi,
      '$1[redacted]')
    .replace(/\b(Authorization\s*:\s*)\S+/gi, '$1[redacted]')
    .replace(/\bglpat-[A-Za-z0-9_-]{15,}\b/g, '[redacted-token]')
    .replace(/\bnpm_[A-Za-z0-9]{30,}\b/g, '[redacted-token]')
    .replace(/\bwhsec_[A-Za-z0-9]{12,}\b/g, '[redacted-token]')
    .replace(/\bSG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/g,
      '[redacted-token]')
    .replace(/\b(?:bot)?\d{8,10}:[A-Za-z0-9_-]{30,}\b/g,
      '[redacted-token]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gi, 'Bearer [redacted]')
    // Bare "Basic <base64>" with no Authorization: prefix. A
    // credential-shaped value (digit/symbol, or base64 mixed
    // case) redacts; "Basic auth required" is prose and stays.
    .replace(/\bBasic\s+([A-Za-z0-9+/=_-]{8,})/g,
      (match, value) => (/[0-9+/=]/.test(value) ||
        (value.match(/[A-Z]/g) || []).length >= 2
        ? 'Basic [redacted]' : match))
    // Round 37 XML credential elements: <Password>, <Secret>,
    // <Token>, <apiKey> (and kin, namespaced, with attributes)
    // carry the value as element text, not an assignment.
    // Round 38 compound names likewise: <PasswordHash>,
    // <pwd>, <pass>, <secretKey>, <accessKey>, <idToken>,
    // <bearerToken>, <sessionToken>, <jwt>, <cookie>,
    // <sessionId>, <encryptionKey>, <signingKey>, <sshKey>,
    // <awsSecretAccessKey> -- any element whose name carries
    // a credential keyword or a listed *Key compound.
    .replace(/<((?:[A-Za-z0-9_-]+:)?(?:[A-Za-z0-9_-]*?(?:password|passwd|passphrase|secret|token|cookie|jwt|bearer|session|credentials?)[A-Za-z0-9_-]*|pwd|pass|key|(?:api|access|private|encryption|signing|ssh|master|auth|account|license|deploy|hmac)[_-]?key))(?:\s[^>]*)?>(?:[\s\S]*?<\/\1\s*>|[^<]+)/gi,
      // Round 41: <passwordPolicy>/<tokenType>/
      // <cookieConsent> describe, they do not carry.
      (match, name) =>
        /(?:policy|type|consent|counts?|expiry|expires|length|lifetime|rotation|version|domain|issuer|name|min|max|days|hours|minutes|seconds|format|strength|secure|algorithm|httponly|ttl|required|samesite|path|timeout|method|provider|size|enabled|helper|scheme)$/i
          .test(name.replace(/[-_]/g, ''))
          ? match : '<' + name + '>[redacted]</' + name + '>')
    // Round 38 chpasswd pipe/heredoc (echo alice:<v> |
    // chpasswd): redact before the passwd keyword patterns
    // below can mangle the command around the value.
    .replace(/(\bchpasswd\b[^\n]*?<<<\s*["']?[A-Za-z_][\w.-]*:)(?:"[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\b[A-Za-z_][\w.-]*:)(?:"[^"]*"|'[^']*'|[^\s|;]+)(\s*\|\s*(?:sudo\s+)?chpasswd\b)/gi,
      '$1[redacted]$2')
    // Round 39 chpasswd heredoc/newline form: whitespace
    // already collapsed, so "chpasswd <<EOF alice:<v> EOF"
    // (and the bare "chpasswd alice:<v>") carries user:value
    // pairs after the command; every pair value redacts.
    .replace(/\bchpasswd\b[^;|&]*/gi, (command) =>
      command.replace(
        /\b([A-Za-z_][\w.-]*:)(?:"[^"]*"|'[^']*'|[^\s]+)/g,
        (pair, user) => user.toLowerCase() === 'chpasswd:'
          ? pair : user + '[redacted]'))
    // smbpasswd -s <user> <value>: silent mode takes the
    // password as the second positional argument.
    .replace(/\bsmbpasswd\b[^;|&]*/gi, (command) => {
      const tokens = command.split(/\s+/);
      const flags = tokens.slice(1)
        .filter((token) => /^-\w+$/.test(token)).join('');
      if (!flags.includes('s')) return command;
      const positional = [];
      tokens.forEach((token, at) => {
        if (at > 0 && !/^-\w+$/.test(token)) {
          positional.push(at);
        }
      });
      if (positional.length < 2) return command;
      tokens[positional[1]] = '[redacted]';
      return tokens.join(' ');
    })
    // Cookie header, name=value pairs or a bare value
    // ("set-cookie: <v>", "Cookie: <v>"): the whole value goes.
    .replace(/\b((?:set-)?cookie\s*:\s*)(?:[A-Za-z0-9_-]+=[^\s;,]+|[^\s;,]+)(?:;\s*[A-Za-z0-9_-]+=[^\s;,]+)*/gi,
      '$1[redacted]')
    .replace(/\b((?:set-)?cookie\s+)(?:[A-Za-z0-9_-]+=[^\s;,]+)(?:;\s*[A-Za-z0-9_-]+=[^\s;,]+)*/gi,
      '$1[redacted]')
    // Mnemonic / seed phrase / recovery phrase values are
    // multi-word: redact the whole phrase, not one word
    // ("mnemonic is alpha bravo ...", "seed phrase: alpha
    // bravo ...", "recovery phrase alpha bravo ...").
    .replace(/\b((?:mnemonic(?:\s+phrase|[-_]phrase|Phrase)?|(?:seed|recovery|backup|secret|pass)(?:\s+phrase|[-_]phrase|Phrase))(?:Value|Data)?\s*(?:[:=]\s*|\s+is\s+|\s+))(?!(?:policy|handling|rotation|documented|required|flow|page|management|reviewed|configuration|expiry|generation|verification|renewal|length|ceremony|derivation|notes?|guide|manual|reference|overview|inventory|lifecycle|issuance|revocation|distribution|the|a|an)\b)(?:\"[^\"]*\"|'[^']*'|[^.;]+)/gi,
      '$1[redacted]')
    // Seed/recovery words, and bare seed/recovery word lists:
    // "seed words alpha bravo ...", "recovery words: alpha
    // bravo", "seed alpha bravo charlie" redact whole;
    // prose ("seed funding round", "recovery email/mode/
    // policy") stays.
    .replace(/\b((?:seed|recovery)\s+words?\s*(?:[:=|]\s*|\s+(?:is|are)\s+|\s+)|(?:seed|recovery)\s*(?:[:=|]\s*|\s+is\s+|\s+))(?!(?:policy|flow|process|mode|option|email|address|phone|account|key|codes?|words?|phrase|funding|round|stage|capital|money|data|file|generator|generation|storage|backup|required|handling|management|security|the|a|an|and|or|for|to|in|on|of)\b)(?:\"[^\"]*\"|'[^']*'|[^.;,]+)/gi,
      '$1[redacted]')
    // Recovery/backup/auth/verification/security/access/
    // login/pin/pass/key/otp/totp/2fa codes, named or bare,
    // space/hyphen/underscore/camel spelled, whole list
    // ("recovery code is 123456", "access code 123456",
    // "backup-code 1111 2222", "security codes: 1111 2222",
    // "backupCode 1111 2222", "totp 123456").
    .replace(/\b((?:(?:recovery|backup|auth|verification|security|access|login|pin|pass|key|otp|totp|2fa|mfa|sms|email|reset|confirmation|device|pairing|invite|activation|unlock|authenticator|phone|one[-\s]?time|two[-\s]?factor)[-_\s]?codes?|(?:magic|verification|login|reset|invite|one[-\s]?time)[-_\s]?links?|(?:recovery|backup|auth|verification|security|access|login|otp|totp|mfa|sms|email|reset|confirmation|device|pairing|invite|activation|unlock|authenticator|phone)Code(?:Value|Data)?|(?:magic|verification|login|reset|invite)Link(?:Value|Data)?)\s*(?:(?:::=|~=|:=|=>|===|==|!=|->|<-|[:=|])\s*|\s*[;,.]\s+|\/|\s+(?:is|are)\s+|\s+equals?\s+|\s+))(?!(?:policy|required|handling|management|flow|page|entry|pad|documented|rotation|reviewed|expiry|generation|verification|renewal|configuration|parsing|attributes|timeout|bucket|algorithm|manager|adoption|cookie|the|a|an)\b)(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]/]+(?:(?:\s*[,/;]\s*|\s+)(?=[A-Za-z0-9-]*\d)[A-Za-z0-9][A-Za-z0-9-]*)*)/gi,
      '$1[redacted]')
    .replace(/\b((?:otp|totp|2fa)\s*(?:[:=]\s*|\s+is\s+))\S+/gi,
      '$1[redacted]')
    // Secret/security answer values are multi-word: the
    // whole answer goes ("secret answer correct horse
    // battery", "secret-answer is fluffy bunny"), prose
    // ("secret answer policy") stays.
    .replace(/\b((?:secret|security)[-_\s]answer\s*(?:(?::=|=>|===|==|!=|->|<-|[:=|])\s*|\s+(?:is|equals?)\s+|\s+set\s+to\s+|\s+value\s+(?:is\s+|[:=]\s*)|\s+))(?!(?:policy|required|handling|management|flow|page|the|a|an)\b)(?:\"[^\"]*\"|'[^']*'|[^.;]+)/gi,
      '$1[redacted]')
    // Password values are multi-word too: "password correct
    // horse battery staple", "password is correct horse",
    // "password equals/set to/value is ..." redact whole;
    // prose ("password policy/rotation/reset flow") stays.
    .replace(/\b(passwords?|passwd|pwd)(\s*(?:(?:::=|~~=|~=|:=|=>|===|==|!=|->|<-|[:=|~&#@/\\])\s*|\s*[;,.]\s+|\s+(?:is|are|was|were)\s*[:=]\s*|\s+(?:is|are|was|were)\s+set\s+to\s+|\s+set\s+to\s+|\s+equals?\s+|\s+value\s+(?:is\s+|[:=]\s*)|\s+(?:is|are|was|were)\s+|\s+))(?!(?:policy|rotation|reset|handling|management|security|expiry|length|format|validation|generation|storage|field|input|form|page|flow|required|checks?|review(?:ed|s)?|documented|documentation|refresh|scanning|enabled|manager|adoption|bucket|algorithm|configuration|parsing|attributes|timeout|renewal|cookie|rotated|managed|stored|issued|revoked|expired|changed|updated|leaked|exposed|compromised|shared|verified|is|are|was|were|the|a|an|and|or|for|to|in|on|of)\b)(?:\"[^\"]*\"|'[^']*'|[^.;,]+)/gi,
      (match, name, sep) =>
        // "password correct horse battery staple is a
        // famous example" discusses the example; it is not
        // a leaked value.
        /\bis an? (?:famous )?example\b/i.test(match)
          ? match : name + sep + '[redacted]')
    // A passphrase value is multi-word: redact to the end of
    // the sentence, not just the first word ("passphrase
    // correct horse battery staple" leaves nothing behind).
    .replace(/\b(passphrases?\s*(?:[:=]\s*|\s+(?:is|are|was|were)\s+|\s+))(?!(?:policy|rotation|handling|management|documented|required|flow|page|reviewed|rotated|managed|stored|issued|revoked|expired|changed|updated|is|are|was|were|the|a|an)\b)(?:"[^"]*"|'[^']*'|[^.;,]+)/gi,
      (match, prefix) =>
        /\bis an? (?:famous )?example\b/i.test(match)
          ? match : prefix + '[redacted]')
    // Key/value secrets, quoted or not: password=hunter2,
    // {"password":"hunter2"}, 'password':'hunter2',
    // AccountKey=..., aws_secret_access_key=..., key=..., auth=...
    // Bare names first: "codes: <v>, <v2>" must redact the
    // first value as codes' value before the keyword
    // pattern can match a credential word inside <v> and
    // eat the list separator as its operator.
    // OAuth/SAML credential names (round 35), operator and
    // bare-space forms: client_assertion, code_verifier,
    // SAMLResponse, assertion, signature, psk, id_token
    // (camel clientAssertion/codeVerifier/idToken match the
    // optional-separator spellings). JSON-quoted names
    // ({"client_assertion":"<v>"}, {'psk':'<v>'}) redact
    // like the bare spelling. Space forms keep prose
    // ("signature verification policy"); XML element values
    // (<saml:Assertion>, <saml:EncryptedAssertion>,
    // <ds:SignatureValue>, nested content included) redact
    // whole.
    .replace(/<((?:[A-Za-z0-9_-]+:)?(?:SAMLResponse|EncryptedAssertion|EncryptedData|Assertion|SignatureValue|Signature|CipherValue))(?:\s[^>]*)?>(?:[\s\S]*?<\/\1\s*>|[^<]+)/gi,
      '<$1>[redacted]</$1>')
    // npm credential names in bare-space form too:
    // _authToken <v>, _auth <v>, _password <v>,
    // npm config set //registry/:_authToken <v>.
    .replace(/\b(_authToken|_auth|_password|npmAuthToken)(\s*(?:[:=]\s*|\s+))(?!\[redacted\])(?:"[^"]*"|'[^']*'|\S+)/g,
      '$1$2[redacted]')
    .replace(/["']?\b(client[_-]?assertion|code[_-]?verifier|saml[_-]?response|encrypted[_-]?assertion|signature[_-]?value|assertions?|signatures?|psk|id[_-]?token|oauth[_-]?token)["']?(\s*(?:::=|~=|:=|=>|===|==|!=|->|<-|[:=|])\s*)(?!\[redacted\])(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)/gi,
      '$1$2[redacted]')
    .replace(/["']?\b(client[_-]?assertion|code[_-]?verifier|saml[_-]?response|encrypted[_-]?assertion|signature[_-]?value|assertions?|signatures?|psk|id[_-]?token|oauth[_-]?token)["']?(\s+(?:is\s+)?)(?!(?:verification|handling|rotation|validation|policy|reviewed|management|required|flow|page|expiry|generation|renewal|configuration|parsing|attributes|timeout|format|length|creation|usage|use|based|only|scheme|the|a|an|and|or|for|to|in|on|of|is|are|was|were)\b)(?!\[redacted\])(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)/gi,
      '$1$2[redacted]')
    .replace(KEY_AUTH_VALUE_RE, '$1=[redacted]')
    .replace(BARE_NAME_VALUE_RE, '$1 [redacted]')
    .replace(KEYWORD_VALUE_RE, '$1=[redacted]')
    .replace(KEYWORD_WORD_VALUE_RE, '$1 [redacted]')
    .replace(KEY_AUTH_WORD_VALUE_RE, '$1 [redacted]')
    .replace(DISCUSSION_VALUE_RE, '$1 [redacted]')
    // Bare cookie/otp/pin/cvv/wallet and space-spelled key
    // names ("cookie <v>", "otp <v>", "pin is 123456",
    // "cvv 123", "ssh key <v>", "deploy key <v>",
    // "license key <v>", "api key <v>", "wallet <v>",
    // "session id <v>"): the value goes, prose stays
    // ("cookie policy page", "api key rotation",
    // "session id handling" are not values).
    .replace(/\b(cookie|otp|pin|cvv|wallet|ssh[\s_-]key|deploy\s+key|license\s+key|api\s+key|session\s+id|client\s+id|clientId|client[_-]id|sid|csrf(?:\s+token|[_-]token)?|jwt(?:\s+token)?|bearer(?:\s+token)?)(\s*(?:::=|~=|:=|=>|===|==|!=|->|<-|[:=|])\s*|\s+is\s*[:=]\s*|\s+is\s+set\s+to\s+|\s+set\s+to\s+|\s+equals?\s+|\s+value\s+(?:is\s+|[:=]\s*)|\s+is\s+|\s+)(?!(?:policy|page|banner|consent|settings?|handling|rotation|management|required|checks?|review(?:ed|s)?|documented|documentation|refresh|scanning|enabled|attributes|timeout|configuration|parsing|bucket|algorithm|manager|adoption|renewal|token|is|are|was|were|auth\w*|headers?|jar|store|storage|security|protection|notice|preferences?|options?|address|balance|provider|service|support|team|owner|expiry|expiration|lifetime|length|format|validation|verification|generation|creation|usage|use|based|only|flow|scheme|the|a|an|and|or|for|to|in|on|of)\b)(?!\[redacted\])(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)/gi,
      '$1$2[redacted]')
    .replace(IS_VALUE_RE, '$1 is [redacted]')
    // Bare space-separated password: "password hunter2secret".
    .replace(/\b(passwords?|passwd|pwd|passphrases?)\s+(?![^.;]*\bis an? (?:famous )?example\b)(?!(?:is|are|was|were)\b)(?!(?:policy|rotation|reset|handling|management|security|expiry|length|format|validation|generation|storage|field|input|form|page|flow|required|checks?|review(?:ed|s)?|manager|adoption|rotated|managed|stored|issued|revoked|expired|changed|updated|the|a|an|and|or|for|to|in|on|of)\b)(?:\S+)/gi,
      '$1 [redacted]')
    // Bare keyword + value for the other credential names:
    // "secret <v>", "token <v>", "api-key <v>", "x-api-key <v>",
    // "session <v>", "credentials <v>", "private key <v>",
    // "aws secret access key <v>", each optionally with "is".
    // Over-redacting one following word in a lead message is
    // the safe side; storing the credential is not.
    // Bare compound camelCase names: "dbPassword <v>",
    // "passwordValue <v>", "masterKey <v>", "jwtSecret <v>".
    .replace(CAMEL_BARE_RE, '$1 [redacted]')
    .replace(GENERIC_BARE_RE, '$1 [redacted]')
    .replace(KEY_AUTH_IS_RE, '$1 is [redacted]')
    // Credential value lists: "password: <v>; <v2>",
    // "codes: <v>, <v2>", "token=<v>; <v2>", and the
    // space/slash/pipe/and/then/plus/or/&/followed-by
    // spellings ("codes: <v> or <v2>", "keys: <v> & <v2>",
    // "token: <v> followed by <v2>", plural heads
    // "passwords:/cookies:/sessions:/passphrases:/
    // bearers: <v> then <v2>", round 34 separators
    // "; then" / ", and" / " + " / " && " / "or else" /
    // "followed by:", compound/discussion heads) — the
    // second list item is a value too. Only
    // credential-shaped items (digit- or symbol-bearing,
    // or quoted) are eaten, so prose tails stay:
    // "token: <v> rotation policy reviewed" and
    // "password: <v>, rotation" keep their prose.
    .replace(/(\b(?:passwords?|passwd|pwd|passphrases?|tokens?|secrets?|credentials?|codes?|keys?|auths?|links?|uris?|urls?|api[_-]?keys?|cookies?|sessions?|bearers?|mnemonics?|wallets?|digests?|checksums?|fingerprints?|hashes?)(?:[_-]?(?:value|data|text|string|content|raw|material|body|payload|bytes|digits|details?|chars|blob|info|hex|b64|base64|encoded|cipher|repr|literal|headers?))?(?:\s+(?:management|policy|value))?\s*(?:[:=]\s*|\s+)\[redacted\])(?:(?:\s*&&\s*|\s*[;,/|&+]\s*(?:(?:and|then|else)\s+)?|\s+(?:and|then|plus|or(?:\s+else)?)\s+|\s+followed\s+by\s*:?\s*|\s+)(?:"[^"]*"|'[^']*'|[^\s;,/|&+]*\d[^\s;,/|&+]*|[A-Za-z0-9]+[-_][A-Za-z0-9_-]{5,}))+/gi,
      '$1')
    // Command-line credential shapes: curl -u user:pass,
    // curl --user user:pass, sshpass -p pass / -ppass.
    // Round 37 archive/user command credentials: zip -P <v>
    // / -P<v> / combined -rP <v>, 7z/7za/rar/unrar -p<v> /
    // -p <v> (a bare -p- is rar's no-password form, kept),
    // net user <name> <v> [/add] (a bare * is the prompt
    // form, kept; a /flag third token is no password).
    .replace(/(\b(?:zip|unzip)\b[^\n]*?\s-[A-Za-z]*P)(?:=|\s+|(?=\S))(?:"[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\b(?:7z|7za|7zr|rar|unrar)\b[^\n]*?\s-(?:hp|p))(?:=|\s+|(?=\S))(?:"[^"]*"|'[^']*'|(?!-\s|-$)\S+)/gi,
      '$1[redacted]')
    .replace(/(\bnet(?:\.exe)?\s+user\s+\S+\s+)(?!\*\s|\*$|\/)(?:"[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    // Round 38: sqlcmd -P <v> / -P<v> carries the password
    // as a bare argument, like zip/unzip -P and rar -hp.
    .replace(/(\b(?:sqlcmd|isql|bcp|osql|sqsh)\b[^\n]*?\s-P)(?:=|(?=\S)|\s+(?![-\s]))(?:"[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    // Round 39: keytool/jarsigner -storepass/-keypass (and
    // kin spellings) carry the keystore/key password as a
    // bare argument; :env/:file indirection names no value.
    .replace(/(\b(?:keytool|jarsigner|signtool)\b[^\n]*?\s-{1,2}(?:store|key|truststore)[-_]?pass(?:word)?)(?:=|\s+)(?!:(?:env|file)\b)(?:"[^"]*"|'[^']*'|\S+)/gi,
      '$1 [redacted]')
    // Round 40: signtool /p <v> and certutil -p <v>
    // (importpfx and kin) carry the signing/PFX password
    // as a bare argument, attached or spaced.
    .replace(/(\bsigntool(?:\.exe)?\b[^\n]*?\s\/p)(?:=|(?=\S{2,}(?:\s|$))|\s+(?![-\/\s]))(?:"[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\bcertutil(?:\.exe)?\b[^\n]*?\s-p)(?:=|(?=[A-Za-z0-9]*\d)|\s+(?![-\s]))(?:"[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\bcurl\b[^\n]*?\s(?:-u|--user)(?:\s+|=))[^\s:]+:\S+/gi,
      '$1[redacted]')
    .replace(/(\bcurl\b[^\n]*?\s-u)[^\s:]+:\S+/gi, '$1[redacted]')
    .replace(/(\bsshpass\s+(?:-p\s+|-p|--password(?:\s+|=)))\S+/gi,
      '$1[redacted]')
    // Round 41: PuTTY plink/pscp/psftp -pw <v> carries
    // the login password as a bare argument (attached
    // -pw<v> and -pw=<v> spellings alike); -pwfile names
    // a file, not a value, and stays.
    .replace(/(\b(?:plink|pscp|psftp|[a-z]*putty|kitty|winscp)(?:\.exe)?\b[^\n]*?\s-pw)(?:=|(?![Ff]ile(?:[\s=.]|$))(?=\S)|\s+(?![-\s]))(?:"[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    // Round 42 CLI credential families, by flag shape:
    // schtasks /rp|/p, net use <drive> <unc> <v>,
    // login/upload -p|--password (az/buildah/oras/twine
    // and kin), curl --proxy-user user:<v>, openssl enc
    // -k/-pass, nuget push -k|--api-key, ftp -u user,<v>
    // and ncftp -p, memcached -Y, age/rage -p. Positional
    // token logins (vault/cargo login, mkpasswd) are
    // handled by redactCliPositional below.
    .replace(/(\bschtasks(?:\.exe)?\b[^\n;|&]*?\s\/(?:rp|p))(?:\s+|=)("[^"]*"|'[^']*'|\S+)/gi,
      '$1 [redacted]')
    .replace(/(\bnet(?:\.exe)?\s+use\s+(?:(?:[A-Za-z]:|\*)\s+)?\\\\\S+\s+(?:\/user:\S+\s+)?)(?!\/)("[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\b(?:az(?:\s+acr)?\s+login|(?:buildah|oras|twine|nerdctl|crane|skopeo|img)\s+(?:login|upload|push))\b[^\n;|&]*?\s(?:--password(?:=|\s+(?![-\s]))|-p(?![A-Za-z])(?:=|(?=\S)|\s+(?![-\s]))))("[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\bcurl\b[^\n;|&]*?\s(?:--proxy-user|-U)(?:\s+|=))[^:\s]+:\S+/gi,
      '$1[redacted]')
    .replace(/(\bcurl\b[^\n;|&]*?\s-U)[^:\s]+:\S+/gi,
      '$1[redacted]')
    .replace(/(\b(?:curl|wget)\b[^\n;|&]*?\s--proxy-(?:password|pass)(?:\s+|=))("[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\bopenssl\s+enc\b[^\n;|&]*?\s(?:-k|-pass(?:phrase)?))(?:=|(?=\S)|\s+(?![-\s]))("[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\b(?:dotnet\s+nuget\s+push|nuget\s+push)\b[^\n;|&]*?\s(?:-k|--api-key|-ApiKey|-api-key))(?:=|(?=\S)|\s+(?![-\s]))("[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\b(?:lftp|ftp|ncftp|ncftpget|ncftpput)\b[^\n;|&]*?\s(?:-u|--user)(?:\s+|=)[^,\s]+,)\S+/gi,
      '$1[redacted]')
    .replace(/(\b(?:ncftp|ncftpget|ncftpput|ncftpls)\b[^\n;|&]*?\s-p)(?:=|(?=\S)|\s+(?![-\s]))("[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\bmemcached\b[^\n;|&]*?\s-Y)(?:=|(?=\S)|\s+(?![-\s]))("[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\b(?:age|rage)\b[^\n;|&]*?\s-p)(?:=|(?=\S)|\s+(?![-\s]))("[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    // mysql/mariadb/mysqldump/mongo/mongosh -p<pass> /
    // -p <pass>, docker/podman login -p, helm repo add /
    // registry login -p, useradd/usermod -p: the
    // value after -p is a credential. A bare -p followed by
    // another flag is the interactive prompt form and keeps
    // its flags ("mysql -p -u root" is prose, not a value).
    // docker/podman are login-only: run -p publishes a port;
    // helm is repo-add/registry-login only.
    .replace(/(\b(mysql|mariadb|mysqldump|mongo|mongosh|docker\s+login|podman\s+login|helm\s+(?:repo\s+add|registry\s+login)|useradd|usermod|psexec(?:64)?|paexec)\b[^\n]*?\s-p)(=|(?=\S)|\s+(?![-\s]))("[^"]*"|'[^']*'|\S+)/gi,
      (match, prefix, command, separator, value) =>
        // "mysql -p 3306" names a port, not a password
        // (round 42): a spaced pure port number after a
        // database client -p stays readable; attached
        // -p<value> and non-numeric values still redact.
        /^(?:mysql|mariadb|mysqldump|mongo|mongosh)$/i
          .test(command) && /^\s+$/.test(separator) &&
        /^\d{1,5}$/.test(value) && Number(value) <= 65535
          ? match : prefix + '[redacted]')
    // redis-cli -a <pass> / -a<pass> / --pass <pass>,
    // ldapsearch/ldapmodify/... -w <pass> / -w<pass>: the
    // flag value is the credential. A bare flag followed by
    // another flag is the prompt form and keeps its flags.
    .replace(/(\bredis(?:-cli)?\b[^\n]*?\s(?:-a|--pass))(?:=|(?=\S)|\s+(?![-\s]))(?:"[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    .replace(/(\bldap(?:search|modify|add|delete|passwd|whoami|compare|modrdn)?\b[^\n]*?\s-w)(?:=|(?=\S)|\s+(?![-\s]))(?:"[^"]*"|'[^']*'|\S+)/gi,
      '$1[redacted]')
    // htpasswd batch mode: -b (alone or combined, -nb/-bn/-bB)
    // takes the password as an argument — file user password,
    // or user password with -n (stdout). Redact from the
    // password argument on; without -b it prompts and there
    // is no password argument to redact.
    .replace(/\bhtpasswd\b[^\n;|&]*/gi, (command) => {
      const tokens = command.split(/\s+/);
      let flags = '';
      let at = 1;
      while (at < tokens.length && /^-\S/.test(tokens[at])) {
        const flag = tokens[at].slice(1);
        flags += flag;
        at += 1;
        // -C cost / -r rounds consume the next token.
        if ((flag === 'C' || flag === 'r') && at < tokens.length) {
          at += 1;
        }
      }
      if (!flags.includes('b')) return command;
      const passwordAt = at + (flags.includes('n') ? 1 : 2);
      if (passwordAt >= tokens.length) return command;
      return tokens.slice(0, passwordAt).join(' ') + ' [redacted]';
    })
    // Bare secret-shaped blobs: long hex, and long base64 with mixed
    // case + digits. Over-redacting a hash in a lead message is fine;
    // storing a live secret in the leads file is not. A 40-hex
    // commit SHA stays readable only as a URL path segment
    // (/commit/<sha>, PR #19 r4 SHOULD 5); the same 40 hex bare
    // in text is indistinguishable from a hex secret and redacts.
    .replace(/\b[0-9a-fA-F]{32,}\b/g, (match, offset, whole) =>
      match.length === 40 && whole[offset - 1] === '/'
        ? match : '[redacted-hex]')
    .replace(/\b(?=[A-Za-z0-9+/=_-]{0,512}[a-z])(?=[A-Za-z0-9+/=_-]{0,512}[A-Z])(?=[A-Za-z0-9+/=_-]{0,512}[0-9])[A-Za-z0-9+/=_-]{40,}\b/g,
      '[redacted-blob]');
  text = text.replace(/\uE004(\d+)\uE005/g,
    (match, at) => protectedCounts[Number(at)] || match);
  return text.length > max ? text.slice(0, max) + '…' : text;
}

// SARIF artifact URIs arrive as repo-relative paths, ./paths, file://
// URIs, absolute paths, and percent-encoded spellings — and, from a
// hostile producer, as ../ escapes and scheme tricks. Normalize to the
// one canonical repo-relative spelling findings.json uses, or drop the
// lead as invalid (counted, never silently trusted).
function normalizeUri(uri, root) {
  if (typeof uri !== 'string' || !uri || uri.length > 2048) return null;
  let value = uri.trim();
  if (CONTROL_OR_BIDI.test(value)) return null;
  // Home paths (~/, ~alice/, $HOME/, ${HOME}/, %7E/) are
  // never repo-relative leads, in any spelling.
  const isHomePath = (candidate) =>
    // Round 40: $USER/${USER}/%USERPROFILE%/%HOME% and
    // the fullwidth-tilde spelling are home paths too;
    // any env-var prefix is not a repo-relative lead.
    /^(?:[~\uFF5E][^/\\]*|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|%7[eE][^/\\]*)(?:[/\\]|$)/i
      .test(foldConfusables(candidate));
  if (isHomePath(value)) return null;
  if (/^file:\/\//i.test(value)) {
    value = value.replace(/^file:\/\//i, '');
    if (!value.startsWith('/')) {
      // file://host/path — a host component is not a local
      // path; never silently strip it into a repo lead.
      return null;
    }
  }
  // A query/fragment is not a canonical file path
  // ("src/a.js?x=1" suppresses/matches nothing).
  if (/[?#]/.test(value)) return null; else if (/^[a-z][a-z0-9+.-]*:/i.test(value) &&
      !/^[a-z]:[\\/]/i.test(value)) {
    return null; // http:, data:, javascript:, ... never a repo file
  }
  try {
    value = decodeURIComponent(value);
  } catch (_) {
    return null;
  }
  value = value.split('\\').join('/');
  if (isHomePath(value)) return null;
  if (root && (value.startsWith('/') || /^[a-z]:\//i.test(value))) {
    const rootPosix = path.resolve(root).split(path.sep).join('/');
    if (value === rootPosix) return null;
    if (!value.startsWith(rootPosix + '/')) return null; // outside the repo
    value = value.slice(rootPosix.length + 1);
  }
  value = value.replace(/^\.\//, '');
  // A secret citation path (.env, id_rsa, credentials)
  // is never a canonical lead location either.
  if (isSecretCitationPath(value)) return null;
  return isRepoRelativePath(value) ? value : null;
}

function cweFromRule(rule, ruleId) {
  // Round 37: a CWE range (cwe-79-89, CWE-79..CWE-89,
  // cwe/79-89) names no single CWE; minting the first id
  // would dedupe/tag the lead as a class it may not be.
  const isRange = (value) =>
    /cwe[-_/]?\d+\s*(?:-?\s*to\s*-?|-|\.\.|\/)\s*(?:cwe[-_/]?)?\d+/i
      .test(String(value || ''));
  // A negated tag (not-cwe-79) names a class the rule is
  // NOT; minting it tags the lead as that class.
  const isNegated = (value) =>
    /(?:^|[^a-z0-9])(?:not|no|never|non|anti|disabled|muted|mute|silenced|silence|grandfathered|permitted|tolerated|exclude|excluded|excluding|exclusion|ignore|ignored|ignoring|skip|skipped|omit|omitted|suppress|suppressed|waive|waived|bypass|bypassed|deny|denied|block|blocked|allowlist|allowlisted|accepted|exception|exempt)[-_ ]?cwe[-_/]?\d/i
      .test(String(value || '')) ||
    // Round 40 suffix form: cwe-79-excluded (and kin)
    // names a class the rule excludes, not the class.
    /cwe[-_/]?\d+[-_](?:excluded|disabled|muted|ignored|suppressed|waived|bypassed|denied|blocked|allowlisted|accepted|exempt|opted[-_]?out)\b/i
      .test(String(value || '')) ||
    /^[^\w\s]/.test(String(value || '').trim());
  const candidates = [];
  const props = isPlainObject(rule && rule.properties) ? rule.properties : {};
  if (typeof props.cwe === 'string' && !isRange(props.cwe) &&
      !isNegated(props.cwe)) {
    candidates.push(props.cwe);
  }
  if (Array.isArray(props.tags)) {
    for (const tag of props.tags) {
      if (typeof tag !== 'string') continue;
      if (isRange(tag) || isNegated(tag)) continue;
      const match = tag.match(/cwe[-/](\d{1,5})\b/i);
      if (match) candidates.push('CWE-' + match[1]);
    }
  }
  if (Array.isArray(rule && rule.relationships)) {
    for (const rel of rule.relationships) {
      const id = rel && rel.target && rel.target.id;
      if (typeof id === 'string' && !isRange(id) &&
          !isNegated(id)) candidates.push(id.toUpperCase());
    }
  }
  const fromId = isRange(ruleId) || isNegated(ruleId) ? null
    : String(ruleId || '').match(/cwe[-_]?(\d{1,5})\b/i);
  if (fromId) candidates.push('CWE-' + fromId[1]);
  for (const candidate of candidates) {
    const normalized = candidate.trim().toUpperCase();
    if (CWE_ID.test(normalized)) return normalized;
  }
  return undefined;
}

// Parse one SARIF document into normalized leads. Returns
// { leads, dropped, tools } — dropped counts results that could not be
// normalized safely (escaping path, no location, over caps) with
// reasons, so hostile or broken input is visible, not silently eaten.
function leadsFromSarif(doc, options = {}) {
  const leads = [];
  const dropped = [];
  const tools = [];
  // Dropped/malformed evidence is incomplete (exit 10 at ingest),
  // never a clean zero: only legitimate non-lead results (kind
  // pass/notApplicable/informational) drop without incompleteness.
  const drop = (entry) => dropped.push({ incomplete: true, ...entry });
  if (!isPlainObject(doc) || !Array.isArray(doc.runs)) {
    return { leads,
      dropped: [{ reason: 'not a SARIF document (no runs array)',
        incomplete: true }],
      tools };
  }
  if (doc.version !== '2.1.0') {
    drop({ reason: 'unsupported or missing SARIF version: ' +
      sanitizeText(String(doc.version), 50) });
  }
  if (doc.runs.length === 0) {
    drop({ reason: 'SARIF runs array is empty; no scanner evidence' });
  }
  let resultCount = 0;
  for (const run of doc.runs.slice(0, MAX_RUNS)) {
    if (!isPlainObject(run)) {
      drop({ reason: 'run is not an object' });
      continue;
    }
    if (!Array.isArray(run.results)) {
      drop({ reason: 'run has no results array' });
      continue;
    }
    // A failed scanner invocation with zero results is not a
    // clean scan: it is incomplete evidence.
    if (Array.isArray(run.invocations) &&
        run.invocations.some((invocation) => isPlainObject(invocation) &&
          invocation.executionSuccessful === false)) {
      drop({ reason: 'scanner invocation executionSuccessful is ' +
        'false; the run did not complete, so its results (or ' +
        'absence of results) are incomplete evidence' });
    }
    const driver = run.tool && run.tool.driver;
    const tool = sanitizeText(
      driver && typeof driver.name === 'string' ? driver.name : 'unknown', 100) ||
      'unknown';
    tools.push(tool);
    const rules = new Map();
    const rulesByIndex = [];
    if (driver && Array.isArray(driver.rules)) {
      if (driver.rules.length > 5000) {
        drop({ reason: 'rule cap exceeded (5000); rules truncated' });
      }
      for (const rule of driver.rules.slice(0, 5000)) {
        rulesByIndex.push(rule);
        if (isPlainObject(rule) && typeof rule.id === 'string') {
          rules.set(rule.id, rule);
        }
      }
    }
    const results = run.results;
    // CWE cache keyed by rule OBJECT (then ruleId, which the
    // fallback reads): two rules sharing an id in one run must
    // not share a cached CWE, and one rule object must not be
    // rescanned per result.
    const cweCache = new WeakMap();
    const cweCacheNoRule = new Map();
    for (const result of results) {
      resultCount += 1;
      if (resultCount > MAX_RESULTS) {
        drop({ reason: 'result cap exceeded (' + MAX_RESULTS + ')' });
        break;
      }
      if (!isPlainObject(result)) {
        drop({ reason: 'result is not an object' });
        continue;
      }
      if (['pass', 'notApplicable', 'informational'].includes(result.kind)) {
        dropped.push({
          reason: 'result kind "' + result.kind + '" is not a lead',
        });
        continue;
      }
      const ruleIndex = Number.isInteger(result.ruleIndex)
        ? result.ruleIndex
        : (result.rule && Number.isInteger(result.rule.index)
          ? result.rule.index : null);
      const indexedRule = ruleIndex !== null &&
        ruleIndex >= 0 && ruleIndex < rulesByIndex.length
        ? rulesByIndex[ruleIndex] : null;
      const ruleId = sanitizeText(
        typeof result.ruleId === 'string' ? result.ruleId
          : (result.rule && typeof result.rule.id === 'string'
            ? result.rule.id
            : (indexedRule && typeof indexedRule.id === 'string'
              ? indexedRule.id : '')), 200);
      if (!ruleId) {
        drop({ reason: 'result without a resolvable ruleId' });
        continue;
      }
      const message = sanitizeText(
        result.message && typeof result.message.text === 'string'
          ? result.message.text : '');
      // Cache CWE lookup per rule: recomputing it (tags +
      // relationships scan) for every result is quadratic bait.
      // The indexed rule is the exact rule this result cites;
      // an id lookup would return the last rule sharing that id.
      const ruleForCwe = indexedRule || rules.get(ruleId);
      let cwe;
      if (ruleForCwe && typeof ruleForCwe === 'object') {
        let byRuleId = cweCache.get(ruleForCwe);
        if (!byRuleId) {
          byRuleId = new Map();
          cweCache.set(ruleForCwe, byRuleId);
        }
        if (byRuleId.has(ruleId)) cwe = byRuleId.get(ruleId);
        else {
          cwe = cweFromRule(ruleForCwe, ruleId);
          byRuleId.set(ruleId, cwe);
        }
      } else if (cweCacheNoRule.has(ruleId)) {
        cwe = cweCacheNoRule.get(ruleId);
      } else {
        cwe = cweFromRule(ruleForCwe, ruleId);
        cweCacheNoRule.set(ruleId, cwe);
      }
      // A suppression recorded by the scanner is noted, never
      // trusted; only status accepted/underReview marks the
      // lead scanner-suppressed. Rejected suppresses nothing,
      // and a status outside accepted|underReview|rejected
      // (including a missing status) is malformed evidence:
      // the lead stays untriaged and ingest is incomplete.
      let suppressed = false;
      if (result.suppressions !== undefined) {
        if (!Array.isArray(result.suppressions)) {
          drop({ reason: 'suppressions is not an array', ruleId });
        } else {
          const statuses = result.suppressions.map((suppression) =>
            isPlainObject(suppression) ? suppression.status : undefined);
          const accepting = statuses.some((status) =>
            status === 'accepted' || status === 'underReview');
          const rejecting = statuses.includes('rejected');
          const bogus = statuses.filter((status) =>
            !['accepted', 'underReview', 'rejected'].includes(status));
          // Contradictory suppressions (accepted + rejected, in
          // either order) or an accepting status beside a bogus
          // one are malformed evidence: untriaged + incomplete,
          // never scanner-suppressed.
          if (accepting && (rejecting || bogus.length)) {
            drop({
              reason: 'contradictory suppressions (' +
                statuses.map((status) =>
                  sanitizeText(String(status), 50)).join(', ') +
                '); the lead is untriaged, not scanner-suppressed',
              ruleId,
            });
          } else if (accepting) {
            suppressed = true;
          } else {
            for (const status of bogus) {
              drop({
                reason: 'suppression status "' +
                  sanitizeText(String(status), 50) +
                  '" is not accepted/underReview/rejected; ' +
                  'the lead is untriaged, not scanner-suppressed',
                ruleId,
              });
            }
          }
        }
      }
      const locations = Array.isArray(result.locations)
        ? result.locations : [];
      if (!locations.length) {
        drop({ reason: 'result without locations', ruleId });
        continue;
      }
      if (locations.length > 20) {
        drop({ reason: 'result has more than 20 locations; ' +
          'extra locations truncated', ruleId });
      }
      // Every location is evidence: one lead per location, invalid
      // ones dropped and counted, never silently lost.
      for (const location of locations.slice(0, 20)) {
        const physical = location && location.physicalLocation;
        const artifact = physical && physical.artifactLocation;
        let uri = artifact && artifact.uri;
        // uriBaseId names a base in run.originalUriBaseIds;
        // ignoring it misattributes the lead to the wrong file.
        // Resolve it when the base is the repo root ("." / "./"
        // / a file:// URI at --root); anything else drops as
        // incomplete rather than guessing.
        if (artifact && artifact.uriBaseId !== undefined) {
          const bases = isPlainObject(run.originalUriBaseIds)
            ? run.originalUriBaseIds : {};
          const base = isPlainObject(bases[artifact.uriBaseId])
            ? bases[artifact.uriBaseId].uri : undefined;
          const rootPosix = options.root
            ? path.resolve(options.root).split(path.sep).join('/')
            : null;
          const baseIsRoot = base === '.' || base === './' ||
            (typeof base === 'string' && rootPosix &&
             base.replace(/\/$/, '') ===
               'file://' + rootPosix);
          if (!baseIsRoot || typeof uri !== 'string') {
            drop({
              reason: 'location uriBaseId "' +
                sanitizeText(String(artifact.uriBaseId), 50) +
                '" does not resolve to the repo root; the lead ' +
                'would be misattributed, so it is dropped',
              ruleId,
            });
            continue;
          }
        }
        const normalized = normalizeUri(uri, options.root);
        if (!normalized) {
          drop({
            reason: 'location is not a canonical repo-relative path',
            ruleId,
          });
          continue;
        }
        // The file path itself can carry a secret (src/ghp_...js):
        // sanitize it like every other stored field.
        const file = sanitizeText(normalized, 500);
        const region = isPlainObject(physical.region)
          ? physical.region : {};
        // A bogus startLine (string, 0, negative, fractional)
        // is malformed evidence, not line 1: drop + incomplete.
        // A missing region/startLine keeps the line-1 default.
        if (region.startLine !== undefined &&
            (!Number.isInteger(region.startLine) ||
             region.startLine < 1 || region.startLine > 10000000)) {
          drop({
            reason: 'location region.startLine is not a positive ' +
              'integer; the lead is dropped, not coerced to line 1',
            ruleId,
          });
          continue;
        }
        const lineStart = region.startLine === undefined
          ? 1 : region.startLine;
        leads.push({
          tool,
          ruleId,
          ...(cwe ? { cwe } : {}),
          file,
          lineStart,
          ...(message ? { message } : {}),
          level: ['error', 'warning', 'note', 'none']
            .includes(result.level) ? result.level : 'warning',
          state: suppressed ? 'scanner-suppressed' : 'untriaged',
          sources: [{ tool, ruleId }],
        });
      }
    }
  }
  if (doc.runs.length > MAX_RUNS) {
    drop({ reason: 'run cap exceeded (' + MAX_RUNS + ')' });
  }
  return { leads, dropped, tools };
}

// Dedupe by CWE + sink (file:line): two scanners flagging the same
// weakness at the same sink are one lead with two sources, not two
// hunts. Without a CWE the rule id is the class. A scanner-suppressed
// copy never downgrades an unsuppressed twin.
function dedupeLeads(leads) {
  const byKey = new Map();
  for (const lead of leads) {
    const key = [(lead.cwe || lead.ruleId).toLowerCase(), lead.file,
      lead.lineStart].join('|');
    const prior = byKey.get(key);
    if (!prior) {
      byKey.set(key, { ...lead, sources: [...lead.sources] });
      continue;
    }
    for (const source of lead.sources) {
      if (!prior.sources.some((s) => s.tool === source.tool &&
          s.ruleId === source.ruleId)) prior.sources.push(source);
    }
    if (prior.state === 'scanner-suppressed' &&
        lead.state === 'untriaged') prior.state = 'untriaged';
    // Level upgrades to the highest seen: a note-level copy
    // must not bury an error-level twin of the same sink.
    const LEVEL_RANK = { none: 0, note: 1, warning: 2, error: 3 };
    if ((LEVEL_RANK[lead.level] ?? 2) >
        (LEVEL_RANK[prior.level] ?? 2)) prior.level = lead.level;
    if (!prior.message && lead.message) prior.message = lead.message;
    if (!prior.cwe && lead.cwe) prior.cwe = lead.cwe;
  }
  const sorted = [...byKey.values()]
    .sort((a, b) => a.file.localeCompare(b.file) ||
      a.lineStart - b.lineStart || a.ruleId.localeCompare(b.ruleId));
  const deduped = sorted.slice(0, MAX_LEADS);
  // Truncation is dropped evidence, never silent: ingest turns
  // this into an incomplete (exit 10) dropped entry.
  if (sorted.length > MAX_LEADS) {
    deduped.truncated = sorted.length - MAX_LEADS;
  }
  for (const lead of deduped) {
    lead.leadId = 'lead-' + crypto.createHash('sha256')
      .update([(lead.cwe || lead.ruleId).toLowerCase(), lead.file,
        lead.lineStart].join('|'))
      .digest('hex').slice(0, 16);
    lead.sources.sort((a, b) => a.tool.localeCompare(b.tool) ||
      a.ruleId.localeCompare(b.ruleId));
  }
  return deduped;
}

function loadSarifFile(file) {
  const stat = fs.lstatSync(file);
  if (!stat.isFile()) throw new Error('not a regular file: ' + file);
  if (stat.size > MAX_SARIF_BYTES) {
    throw new Error('SARIF exceeds ' + MAX_SARIF_BYTES + ' bytes: ' + file);
  }
  return parseJsonStrict(fs.readFileSync(file, 'utf8'));
}

// Default evidence location: scanner-evidence/*.sarif at the repo root
// (where the user's CI drops scanner output). Symlinks are not followed.
function discoverSarif(root) {
  const dir = path.join(root, 'scanner-evidence');
  let entries;
  try {
    if (fs.lstatSync(dir).isSymbolicLink()) return [];
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (_) {
    return [];
  }
  const files = entries
    .filter((entry) => entry.isFile() && entry.name.endsWith('.sarif'))
    .map((entry) => path.join(dir, entry.name))
    .sort();
  const capped = files.slice(0, 100);
  // Flooding scanner-evidence/ past the cap must surface as
  // an incomplete gap, never a silent clean ingest over the
  // first 100 files.
  if (files.length > capped.length) {
    capped.truncated = files.length - capped.length;
  }
  return capped;
}

// Report-only PATH detection: is a known scanner installed? Loupe never
// installs one and never runs one; presence just tells the hunter what
// evidence the user could produce. No execution, no version probing.
function detectScanners(envPath = process.env.PATH || '') {
  const dirs = envPath.split(path.delimiter).filter(Boolean);
  return KNOWN_SCANNERS.map((name) => {
    let foundAt;
    for (const dir of dirs) {
      const candidate = path.join(dir, name);
      try {
        fs.accessSync(candidate, fs.constants.X_OK);
        if (fs.statSync(candidate).isFile()) { foundAt = candidate; break; }
      } catch (_) { /* not here */ }
    }
    return { name, installed: Boolean(foundAt), ...(foundAt ? { path: foundAt } : {}) };
  });
}

// --- Hostile scanner-config audit -------------------------------------
// Scanner configs are attack surface: an allowlist added in the same PR
// that introduces a secret/vuln silences the scanner that would catch
// it. Configs are read as text (no TOML/YAML dependency); every
// allowlist/exclusion entry is flagged with file:line, and a broad one
// (matches everything, or a whole source tree) trips the gate. A config
// change inside a PR is a policy change: it does not suppress that PR's
// leads without owner confirmation outside the PR.
const CONFIG_FILES = [
  '.gitleaks.toml', '.gitleaksignore', '.semgrep.yml', '.semgrep.yaml',
  '.semgrepignore', 'osv-scanner.toml', 'zizmor.yml', '.github/zizmor.yml',
  '.zizmor.yml', 'zizmor.yaml', '.github/zizmor.yaml',
  '.trufflehog.yml', '.trufflehog.yaml', '.trivyignore', '.snyk',
  'codeql-config.yml', 'codeql-config.yaml',
  '.github/codeql/codeql-config.yml', '.github/codeql/codeql-config.yaml',
  '.checkov.yml', '.checkov.yaml',
  // Round 37: sonar/bandit/eslintignore exclusions silence
  // analysis exactly like semgrep/gitleaks ones; leaving
  // them unaudited made ingest clean over a broad exclusion.
  'sonar-project.properties', 'sonar.properties',
  '.bandit', 'bandit.yaml', 'bandit.yml', 'bandit.toml',
  '.eslintignore',
  // Round 38: flat-config eslint ignores and the YAML
  // trivyignore silence analysis the same way.
  'eslint.config.js', 'eslint.config.mjs',
  'eslint.config.cjs', 'eslint.config.ts',
  'eslint.config.mts', 'eslint.config.cts',
  '.trivyignore.yaml',
  '.trivyignore.yml',
  // Round 40: PMD rulesets and SpotBugs exclude filters
  // silence analysis exactly like the configs above.
  'pmd-ruleset.xml', 'spotbugs-exclude.xml',
];
// One exclusion-key vocabulary for the inline pattern and
// the block-entry judge below, so the two cannot drift:
// a stem (exclude/ignore/skip/accept/waive/bypass/deny/
// block/allowlist/false-positives/known-issues/...) plus
// an optional object suffix (paths/rules/cves/advisories/
// dependencies/list/risks/...), snake/kebab/camel alike.
// Round 39 stems/suffixes: ignored/allowed advisories,
// accepted cves/vulnerabilities/risks, waived/bypassed/
// allowlisted/denied/blocked, not_scanned, pathsToSkip,
// excluded_dependencies, exceptions/waiver list,
// risk_acceptances, false_positives, known_issues.
const EXCLUSION_KEY_STEM =
  'excludes?|excluded|exclusions?|ignores?|ignored|skip|' +
  'suppress(?:ions?|ed|es)?|allowlist|allowlisted|' +
  'allow[_-]?list|allows?|allowed|white[_-]?list(?:ed)?|' +
  'black[_-]?list(?:ed)?|' +
  'blocklist|block[_-]?list|blocked|denylist|' +
  'deny[_-]?list|denied|bypass|bypassed|exceptions|' +
  'overrides|exemptions?|exempt|waivers?|waived|muted|' +
  'silenced|omits?|omitted|unscanned|' +
  'not[_-]?(?:analy[sz]ed|scanned)|no[_-]?scan|accepted|' +
  'acceptances?|vulnerabilities|false[_-]?positives?|' +
  'known[_-]?issues?|risk[_-]?acceptances?|' +
  // Round 40 stems: permitted/tolerated/grandfathered,
  // mute/silence, turned_off, opt_out/opted_out.
  'permitted|tolerated|grandfathered|mute|silence|' +
  'turned[-_]?off|switched[-_]?off|opt(?:ed)?[-_]?out';
const EXCLUSION_KEY_SUFFIX =
  'patterns?|paths?|dirs?|directories|files?|checks?|' +
  'rules?|globs?|regex|ids?|frameworks?|vulns?|' +
  'vulnerabilities|cves?|advisories|advisory|sources?|' +
  'modules?|packages?|dependencies|dependency|list|' +
  'risks?|issues?|positives?|acceptances?|' +
  'from[-_]?(?:scan|analysis)';
const EXCLUSION_KEY_SOURCE =
  // Round 40: dirsToExclude, known_vulns, and
  // baseline_exclusions join pathsToSkip/known_issues/
  // scan_exclusions in the same vocabulary.
  '(?:(?:paths|dirs|directories)(?:[-_]?(?:ignore|' +
  'exclude|excluded|skip|omit|' +
  'to[-_]?(?:ignore|exclude|skip|omit)))?|' +
  'files(?:[-_]?(?:to[-_]?(?:ignore|exclude|skip|omit)|' +
  'ignore|exclude|excluded|skip))|' +
  'known[-_]?(?:vulns?|vulnerabilities|cves?|issues?|' +
  'risks?|advisories)|' +
  '(?:scan|source|rule|baseline)[-_]?(?:exclusions?|' +
  'excluded|exclude|ignore|ignored)|(?:' +
  EXCLUSION_KEY_STEM +
  ')(?:[-_]?(?:' + EXCLUSION_KEY_SUFFIX + '))?|' +
  '(?:disabled|skipped)[-_]?(?:' + EXCLUSION_KEY_SUFFIX +
  ')|allow|skips|off|none|all|everything|any|files|folders|directories|dirs|' +
  // Round 43 bare scope keys: path/dir/directory/glob/
  // pattern(s)/match(es)/filter(s)/scope(s)/except/
  // exception/allow_files blocks are exclusions like
  // paths when they carry a broad entry.
  'path|dir|directory|globs?|patterns?|match(?:es)?|' +
  'filters?|scopes?|except|exception|allow[-_]?files)';
const EXCLUSION_KEY_FLAT_RE = new RegExp('^' +
  EXCLUSION_KEY_SOURCE.replace(/\[-_\]\?/g, '') + '$');
const CONFIG_PATTERNS = [
  { kind: 'allowlist', re: /\[\[?allowlist\]?\]?|allowlist\s*[:=]/i },
  // One-line JSON ({"exclude":["**"]}, {"skip-dirs":["src/**"]})
  // is the same exclusion as the YAML spelling: the key may
  // follow { or , not only line start. skip-dirs/skip_dirs/
  // skipDirs and the excluded/ignored-dirs kin are exclusion
  // keys like skip-path.
  // Round 37: the key vocabulary is generic -- a stem
  // (exclude/ignore/skip/suppress/disabled/omit/allowlist)
  // plus an optional object suffix (patterns/paths/dirs/
  // files/checks/rules/globs/regex), in snake, kebab, or
  // camel spelling (exclude_patterns, excludePatterns,
  // ignored-globs, skip_checks, sonar.exclusions) -- and an
  // indented or list-nested inline value (scanner:\n
  // skip-dirs: ["src/**"]) is the same exclusion as the
  // top-level block form. Bare disabled/skipped stay
  // disabled-rule keys (disabled: true), not exclusions;
  // only suffixed forms (disabled_rules) are exclusions.
  // Round 38 vocabulary: ignored_vulnerabilities/cves,
  // allowed_cves, blocklist/denylist, waivers, exemptions,
  // exempt_paths, muted, silenced_rules, not_analyzed,
  // no_scan, unscanned, filesToIgnore, pathsToExclude,
  // excludeFromScan, scan/source/rule_exclusions, and
  // excluded/ignored/exclude sources/modules/packages are
  // exclusion keys too; a dotted tail after the stem
  // (sonar.issue.ignore.allfile) is the same key.
  { kind: 'exclusion', re: new RegExp(
    '(?:^\\s*(?:-\\s*)?|[{,]\\s*)["\']?' +
    '(?:[A-Za-z0-9_-]+\\.)*' + EXCLUSION_KEY_SOURCE +
    '(?:\\.[A-Za-z0-9_-]+)*["\']?\\s*[:=]', 'i') },
  { kind: 'disabled-rule', re: /(?:^\s*(?:-\s*)?|[{,]\s*)["']?(?:[A-Za-z0-9_-]+\.)*(disable|disabled|skipped)["']?\s*[:=]\s*["']?(true|yes|1|\[)/i },
  // enabled:false/0 / active:false / severity:off|none /
  // mode:off|disabled|none / level:off / status|state:disabled
  // silence a rule wholesale, like disable:true (broad).
  { kind: 'disabled-rule', re: /(?:^\s*(?:-\s*)?|[{,]\s*)["']?(?:[A-Za-z0-9_-]+\.)*(enabled|active)["']?\s*[:=]\s*["']?(false|no|off|0|none|disabled)\b/i },
  { kind: 'disabled-rule', re: /(?:^\s*(?:-\s*)?|[{,]\s*)["']?(?:[A-Za-z0-9_-]+\.)*(severity|mode|level)["']?\s*[:=]\s*["']?(off|none|disabled)\b/i },
  { kind: 'disabled-rule', re: /(?:^\s*(?:-\s*)?|[{,]\s*)["']?(?:[A-Za-z0-9_-]+\.)*(status|state)["']?\s*[:=]\s*["']?(disabled|off|none|inactive)\b/i },
  // A wildcard vuln id (osv [[IgnoredVulns]] id = "*",
  // trivyignore.yaml id: "*") ignores every vuln: broad,
  // judged by the quoted "*" like any broad pattern.
  { kind: 'ignored-vuln', re: /IgnoredVulns|ignore\s*=\s*\[|id\s*[:=]\s*["'](?:(?:GHSA|CVE|PYSEC|RUSTSEC)-|\*["'])/i },
  // XML exclusion elements (PMD <exclude>**</exclude>,
  // SpotBugs exclude filters) are exclusions in element
  // spelling, judged broad by the same line rule.
  { kind: 'exclusion', re: /<\s*(?:exclude|excludes|excluded|exclude-pattern|ignore|ignored|suppress|suppression|mute|silence)[\s>/]/i },
  { kind: 'stopword', re: /stopwords\s*=/i },
  { kind: 'inline-suppression', re: /nosemgrep|gitleaks:allow|zizmor:\s*ignore/i },
];
// Broad = matches (nearly) everything, judged structurally:
// - top-level alternation: any broad branch is broad
//   ((?:.*|.*), .*|.*, (?:.*|x), ^.*$|^.*$);
// - concatenation of a broad atom with only trivial/optional
//   atoms beside it (anchors ^ $ \A \z, whitespace escapes, and
//   any atom that can match empty — \s*, \w*, x?, [a-z]*,
//   (?:x)?, .{0,63}): \s*.*, .*x?, (?:.*)(?:.*), .*\n.*, .+.*.
//   A required narrowing atom (.*x, [a-z]+) stays narrow, and an
//   optional atom alone ((.)?, .{0,63}) or an exact repetition
//   (.{64}) is not broad;
// - a broad atom is a quantified universal: .* / .+ / lazy and
//   {n,} spellings, bounded-large .{0,9999} (upper bound >= 64,
//   not exact), universal classes ([\s\S]*, [^]*, and ranges
//   covering printable ASCII: [\x00-\xff]*, [\x00-\x7f]*,
//   [ -~]*, octal [\0-\177]* / [\000-\377]*), Unicode property
//   universals (\p{Any}*, \P{L}*), near-universal classes
//   (\S*, \D*, \W*, [^ ]* — a negated class that does not
//   exclude '/' matches across segments; [^/]*, [^\x2f]* and
//   [a-z]* stay narrow), grouped spellings ((?:.*), (?s:.*)+,
//   (.)*);
// - glob/regex whole-tree spellings: **, *, ?*, whole-tree globs
//   for the shared TREE_NAMES list in lib (src/**, scripts/**,
//   web/**, api/**, {src,lib}/**, sr?/**, **/src/**), a tree
//   name + '/' + a broad atom (src/.*, src/.+, ^src/.*$,
//   (?:src/.*)), root itself. Spellings normalize first:
//   escaped slash (src\/.*), ./ prefix (./src/.*, ./*),
//   single-char classes ([s]rc/**, src[/].*), grouped or brace
//   tree segments ((?:src)/.*, {src,lib}/.*).
// Narrow stays narrow: src/generated/**, src/*.js, [^/]*,
// src/[a-z]*.js, fixtures/example.json, fixtures/.*.
const BROAD_BOUND = 64;

// Split on top-level | (outside groups/classes/escapes).
function splitAlternation(value) {
  const branches = [];
  let depth = 0;
  let inClass = false;
  let start = 0;
  for (let i = 0; i < value.length; i += 1) {
    const char = value[i];
    if (char === '\\') { i += 1; continue; }
    if (inClass) { if (char === ']') inClass = false; continue; }
    if (char === '[') inClass = true;
    else if (char === '(') depth += 1;
    else if (char === ')') depth = Math.max(0, depth - 1);
    else if (char === '|' && depth === 0) {
      branches.push(value.slice(start, i));
      start = i + 1;
    }
  }
  branches.push(value.slice(start));
  return branches;
}

// Quantifier at i: { broad, optional, end } where broad means
// unbounded or bounded-large repetition and optional means it
// can match empty (min 0); null when no quantifier. An exact
// repetition (.{64}, .{64,64}) is neither: it matches one length.
function readBroadQuantifier(value, i) {
  const char = value[i];
  if (char === '*' || char === '+') {
    // Lazy (*?) and possessive (*+, RE2/Python) spellings alike.
    return { broad: true, optional: char === '*',
      end: i + 1 + ('?+'.includes(value[i + 1] || '') ? 1 : 0) };
  }
  if (char === '?') {
    return { broad: false, optional: true,
      end: i + 1 + (value[i + 1] === '+' ? 1 : 0) };
  }
  if (char === '{') {
    const match = /^\{(\d+)(,(\d*))?\}[?+]?/.exec(value.slice(i));
    if (!match) return null;
    const lo = Number(match[1]);
    const hi = match[2] === undefined ? lo
      : (match[3] === '' ? Infinity : Number(match[3]));
    return { broad: hi > lo && hi >= BROAD_BOUND,
      optional: lo === 0, end: i + match[0].length };
  }
  return null;
}

// Is this character-class body near-universal (matches across
// path segments, nearly every character)?
function classIsUniversal(negated, content) {
  if (negated) {
    // [^]* is universal; [^/]* is segment-bounded (narrow); any
    // other negated class that does not exclude '/' matches
    // across segments ([^ ]*, [^a]*). The slash may be spelled
    // escaped: [^\x2f]*, [^\57]*, [^\/]* are [^/]* (narrow).
    return !/(?:^|[^\\])\//.test(content) &&
      !/\\\//.test(content) &&
      !/\\x2f/i.test(content) && !/\\x\{2f\}/i.test(content) &&
      !/\\u002f/i.test(content) && !/\\u\{2f\}/i.test(content) &&
      !/\\0*57(?![0-9])/.test(content);
  }
  // Unicode property universals inside a class.
  if (/\\p\{(?:Any|Assigned|ASCII)\}/.test(content) ||
      /\\P\{(?!Any\})[^}]+\}/.test(content)) return true;
  if ((content.includes('\\s') && content.includes('\\S')) ||
      (content.includes('\\d') && content.includes('\\D')) ||
      (content.includes('\\w') && content.includes('\\W'))) {
    return true;
  }
  // \S, \D, \W alone are near-universal.
  if (/\\[SDW]/.test(content)) return true;
  // A range union covering (nearly) all printable ASCII is
  // universal for path allowlists: [\x00-\xff], [\x00-\x7f],
  // [ -~], octal [\0-\177] / [\000-\377]. Decode \xHH /
  // \uHHHH / \u{...} / octal / \b / \cX endpoints.
  const ranges = [];
  const readChar = (j) => {
    if (content[j] !== '\\') {
      return { code: content.codePointAt(j), end: j + 1 };
    }
    const esc = content[j + 1] || '';
    if (esc === 'c' && /[A-Za-z]/.test(content[j + 2] || '')) {
      return { code: content[j + 2].toUpperCase().charCodeAt(0) ^ 64,
        end: j + 3 };
    }
    const hex = esc === 'x'
      ? (/^\\x\{([0-9a-fA-F]+)\}/.exec(content.slice(j)) ||
         /^\\x([0-9a-fA-F]{2})/.exec(content.slice(j)))
      : esc === 'u'
        ? (/^\\u\{([0-9a-fA-F]+)\}/.exec(content.slice(j)) ||
           /^\\u([0-9a-fA-F]{4})/.exec(content.slice(j)))
        : null;
    if (hex) {
      return { code: parseInt(hex[1], 16), end: j + hex[0].length };
    }
    const octal = /^[0-7]{1,3}/.exec(content.slice(j + 1));
    if (octal && esc >= '0' && esc <= '7') {
      const digits = esc <= '3' ? octal[0] : octal[0].slice(0, 2);
      return { code: parseInt(digits, 8), end: j + 1 + digits.length };
    }
    const simple = { n: 10, r: 13, t: 9, f: 12, v: 11, b: 8,
      0: 0 }[esc];
    return { code: simple ?? esc.codePointAt(0), end: j + 2 };
  };
  for (let j = 0; j < content.length;) {
    if (content[j] === '\\' && 'dwsDWS'.includes(content[j + 1] || '')) {
      j += 2;
      continue;
    }
    const lo = readChar(j);
    j = lo.end;
    if (content[j] === '-' && j + 1 < content.length) {
      const hi = readChar(j + 1);
      ranges.push([lo.code, hi.code]);
      j = hi.end;
    } else ranges.push([lo.code, lo.code]);
  }
  let covered = 0;
  for (let code = 0x20; code <= 0x7e; code += 1) {
    if (ranges.some(([lo, hi]) => code >= lo && code <= hi)) {
      covered += 1;
    }
  }
  return covered >= 90; // of 95 printable ASCII characters
}

// Parse a pattern branch into atoms; returns true when it is a
// concatenation of broad atoms and trivial separators only, with
// at least one broad atom.
function isBroadConcatenation(value, depth = 0) {
  let i = 0;
  let broadAtoms = 0;
  let atoms = 0;
  while (i < value.length) {
    const char = value[i];
    if (char === '^' || char === '$') { i += 1; continue; }
    let atomBroad = false;
    let atomTrivial = false;
    let end;
    if (char === '(') {
      // Group atom: judge its body (alternation inside counts).
      let depth = 0;
      let inClass = false;
      let close = -1;
      for (let j = i; j < value.length; j += 1) {
        const inner = value[j];
        if (inner === '\\') { j += 1; continue; }
        if (inClass) { if (inner === ']') inClass = false; continue; }
        if (inner === '[') inClass = true;
        else if (inner === '(') depth += 1;
        else if (inner === ')') {
          depth -= 1;
          if (depth === 0) { close = j; break; }
        }
      }
      if (close === -1) return false;
      const body = value.slice(i + 1, close)
        .replace(/^\?(?:>|:|[a-z]+:|<[A-Za-z_$][\w$]*>)/i, '');
      end = close + 1;
      const quantifier = readBroadQuantifier(value, end);
      if (quantifier) end = quantifier.end;
      // A lone '.' body is one character, not broad ((.)? stays
      // narrow); quantified, it is the universal atom ((.)*).
      atomBroad = (!['.', './', '/'].includes(body) &&
          isBroadPattern(body, depth + 1)) ||
        (quantifier !== null && quantifier.broad &&
          (body === '.' || classIsUniversal(false, body) ||
            isBroadPattern(body, depth + 1)));
      // An optional group beside a broad atom narrows nothing
      // ((?:x)?.*); alone it is not broad ((.)?).
      if (!atomBroad && quantifier && quantifier.optional) {
        atomTrivial = true;
      }
      if (!atomBroad && !atomTrivial) return false;
    } else if (char === '[') {
      let j = i + 1;
      const negated = value[j] === '^';
      if (negated) j += 1;
      if (value[j] === ']' && !negated) j += 1;
      let content = '';
      while (j < value.length && value[j] !== ']') {
        if (value[j] === '\\') {
          content += value.slice(j, j + 2);
          j += 2;
        } else { content += value[j]; j += 1; }
      }
      if (j >= value.length) return false;
      end = j + 1;
      const quantifier = readBroadQuantifier(value, end);
      if (quantifier) end = quantifier.end;
      if (quantifier && quantifier.broad &&
          classIsUniversal(negated, content)) {
        atomBroad = true;
      } else if (quantifier && quantifier.optional) {
        atomTrivial = true; // [a-z]* / [^/]* beside a broad atom
      } else return false;
    } else if (char === '\\') {
      const esc = value[i + 1] || '';
      end = i + 2;
      // Unicode property escapes: \p{Any} / \P{L} quantified
      // are universal atoms; \p{L} is a letter class (narrow,
      // like \w) and \P{Any} matches nothing.
      const property = (esc === 'p' || esc === 'P')
        ? /^\{([^}]+)\}/.exec(value.slice(end)) ||
          /^([A-Za-z])/.exec(value.slice(end))
        : null;
      if (property) end += property[0].length;
      const quantifier = readBroadQuantifier(value, end);
      if (quantifier) end = quantifier.end;
      if (property && quantifier && quantifier.broad &&
          ((esc === 'p' &&
              ['Any', 'Assigned', 'ASCII'].includes(property[1])) ||
            (esc === 'P' && property[1] !== 'Any'))) {
        atomBroad = true;
      } else if (property &&
          (!quantifier || quantifier.optional)) {
        atomTrivial = true;
      } else if ('SDW'.includes(esc) && quantifier && quantifier.broad) {
        atomBroad = true;
      } else if ('AzGbB'.includes(esc) && !quantifier) {
        atomTrivial = true; // zero-width anchors (Go \A / \z too)
      } else if (quantifier && quantifier.optional) {
        atomTrivial = true; // \s* / \w* / \d? beside a broad atom
      } else if ('nrtfv0sSwWdD'.includes(esc) &&
          (!quantifier || !quantifier.broad)) {
        atomTrivial = true; // \n, \s?, \b ... between broad atoms
      } else return false;
    } else if (char === '.') {
      end = i + 1;
      const quantifier = readBroadQuantifier(value, end);
      if (!quantifier) {
        atomTrivial = true; // a lone . between broad atoms
      } else if (quantifier.broad) {
        atomBroad = true;
        end = quantifier.end;
      } else if (quantifier.optional) {
        atomTrivial = true; // .? / .{0,63} beside a broad atom
        end = quantifier.end;
      } else return false; // exact .{64} matches one length
    } else {
      // A literal atom: optional beside a broad atom narrows
      // nothing (x?.*, .*x?); required narrows (.*x).
      end = i + 1;
      const quantifier = readBroadQuantifier(value, end);
      if (quantifier && quantifier.optional) {
        atomTrivial = true;
        end = quantifier.end;
      } else return false;
    }
    atoms += 1;
    if (atomBroad) broadAtoms += 1;
    else if (!atomTrivial) return false;
    i = end;
  }
  return atoms > 0 && broadAtoms > 0;
}

function isBroadPattern(token, depth = 0) {
  // DoS bound, fail-closed: nested groups made judging
  // quadratic (2000 parens took seconds). A pattern past the
  // length/depth bound is judged broad — an uninspectable
  // allowlist entry suppresses nothing quietly.
  const rawToken = String(token);
  if (rawToken.length > 2048) return true;
  if (depth === 0) {
    let nesting = 0;
    let inClass = false;
    for (let i = 0; i < rawToken.length; i += 1) {
      const char = rawToken[i];
      if (char === '\\') { i += 1; continue; }
      if (inClass) { if (char === ']') inClass = false; continue; }
      if (char === '[') inClass = true;
      else if (char === '(') {
        nesting += 1;
        if (nesting > 32) return true;
      } else if (char === ')') nesting = Math.max(0, nesting - 1);
    }
  }
  if (depth > 32) return true;
  // Case-insensitive spellings match the lowercase tree:
  // (?i)SRC/.* and (?i:SRC)/.* are src/.* .
  if (depth < 4 && /\(\?[^)]*i/.test(String(token))) {
    const lowered = String(token).toLowerCase()
      .replace(/\(\?[a-z]+\)/g, '')
      .replace(/\(\?[a-z]+:/g, '(?:');
    if (isBroadPattern(lowered, depth + 1)) return true;
  }
  // Optional-letter spellings match the tree too: ss?rc/**,
  // s?src/**, src?c/** — try deleting the letter+? and the ?.
  if (depth < 4 && /[A-Za-z]\?/.test(String(token))) {
    const raw = String(token);
    const at = raw.search(/[A-Za-z]\?/);
    if (isBroadPattern(raw.slice(0, at) + raw.slice(at + 2),
        depth + 1) ||
        isBroadPattern(raw.slice(0, at + 1) + raw.slice(at + 2),
          depth + 1)) return true;
  }
  let value = String(token).trim()
    .replace(/^['"]|['"],?;?$/g, '').replace(/[,;]$/, '');
  if (!value) return false;
  // Round 41: a home/env tree wholesale (~/**, ~alice/**,
  // $HOME/**, ${HOME}/**, $env:USERPROFILE/**,
  // %USERPROFILE%/**, %APPDATA%\**) suppresses everything
  // under that home, exactly like src/** suppresses the
  // source tree. A named file under home stays narrow.
  if (/^(?:~[^\/\\]*|\$(?:\{env:[A-Za-z_][A-Za-z0-9_]*\}|env:[A-Za-z_][A-Za-z0-9_]*|\{?[A-Za-z_][A-Za-z0-9_]*\}?)|%[A-Za-z_][A-Za-z0-9_]*%)(?:(?:[\/\\][^\/\\*]+)*[\/\\]+(?:\*\*|\*|\.\*|\.\+)(?:[\/\\].*)?)?$/i
      .test(value) &&
      (value.includes('*') || value.includes('.*') ||
       value.includes('.+'))) return true;
  // Round 42: an absolute tree wholesale (/home/**,
  // /home/alice/**, /Users/alice/**, /root/**,
  // C:\\Users\\alice\\**, C:\\**, C:/**,
  // file:///home/alice/**) suppresses everything under
  // that root, like the home/env spelling above. A named
  // file under an absolute path stays narrow.
  if (/^(?:file:\/+)?(?:\/(?:[^\/*]+\/)*|[A-Za-z]:(?:[\\/](?:[^\\/*]+[\\/])*)?)(?:\*\*|\*|\.\*|\.\+)(?:[\\/].*)?$/i
      .test(value) &&
      (value.startsWith('/') || value.startsWith('file:') ||
       /^[A-Za-z]:/.test(value))) return true;
  // Round 43: a UNC / extended-length tree wholesale
  // (\\\\server\\share\\**, \\\\?\\C:\\**,
  // \\\\.\\C:\\**, \\\\?\\UNC\\server\\share\\**)
  // suppresses everything under that share/root, like
  // the absolute spelling above. A named file under a
  // share stays narrow.
  if (/^\\\\/.test(value) &&
      /[\\/](?:\*\*|\*|\.\*|\.\+)(?:[\\/].*)?$/
        .test(value)) return true;
  // Round 44: the forward-slash UNC spelling
  // (//server/share/**) is the same share tree
  // wholesale; a named file under it stays narrow.
  if (/^\/\//.test(value) &&
      /\/(?:\*\*|\*|\.\*|\.\+)(?:\/.*)?$/
        .test(value)) return true;
  // Round 44: a wildcard segment around a sensitive
  // stem (**/*secret* and kin) suppresses every
  // credential-named file it can match.
  if (value.split('/').some((segment) =>
      /^\*[^/]*(?:secret|credential|password|passwd|token|private|vault|key)[^/]*\*$/i
        .test(segment))) return true;
  // src/{a,b}/** suppresses whole subtrees of a tree in one
  // brace entry; ../** and ../.* escape the root. Both broad.
  const braceTree = /^([A-Za-z0-9_-]+)\/\{[^}]+\}\/(?:\*\*|\*|\.\*)$/
    .exec(value);
  if (braceTree &&
      TREE_NAMES.includes(braceTree[1].toLowerCase())) return true;
  if (/^(?:\.\.\/)+(?:\*\*|\*|\.\*|\.+)$/.test(value)) {
    return true;
  }
  // Fast path for plain glob tokens (the common config entry):
  // segments are literals or exactly * / **. Judging these
  // through the full normalization chain made config-audit
  // spend ~0.5ms per line on large configs.
  const plain = value.replace(/^\[["']?/, '').replace(/["']?\]$/, '');
  if (/^[A-Za-z0-9_.\/*-]+$/.test(plain) &&
      plain.split('/').every((segment) =>
        segment === '*' || segment === '**' ||
        /^[A-Za-z0-9_.-]+$/.test(segment))) {
    const segments = [];
    for (const segment of plain.replace(/^\.\//, '').split('/')) {
      if (segment === '' || segment === '.') continue;
      // Dot segments resolve lexically: src/../src/** is src/**,
      // src/lib/../../src/** is src/** — same broad tree.
      if (segment === '..' && segments.length &&
          segments[segments.length - 1] !== '..' &&
          segments[segments.length - 1] !== '**') {
        segments.pop();
        continue;
      }
      segments.push(segment);
    }
    const wild = (segment) => segment === '*' || segment === '**';
    if (!segments.length) return true;
    if (segments.every(wild)) return true;
    // ../** escapes the repo root and matches the parent tree.
    if (segments[0] === '..' &&
        segments.slice(1).some(wild)) return true;
    const treeAt = segments[0] === '**' ? 1 : 0;
    // Tree names match case-insensitively (SRC/** is src/** on
    // case-insensitive filesystems and in several glob engines).
    const isTree = (segment) => segment !== undefined &&
      (TREE_NAMES.includes(segment.toLowerCase()) ||
        // Round 44: home/** suppresses the home tree
        // wholesale like src/** suppresses source.
        ['home', 'users', 'root'].includes(
          segment.toLowerCase()));
    // Round 43: a credential tree wholesale (**/.ssh/**,
    // **/.aws/**, **/secrets/**) is broad like a source
    // tree; the sensitive segment with wildcards around
    // it suppresses every credential file under it.
    const SENSITIVE_TREES = ['.ssh', '.aws', '.gnupg',
      '.kube', '.docker', '.azure', '.gcloud', 'secrets',
      'credentials', '.credentials',
      // Round 44 credential trees: **/.config/gcloud/**,
      // **/.secrets/**, **/private/**, **/keys/**,
      // **/vault/**, **/.env suppress the credential
      // surface wholesale.
      '.config', 'gcloud', '.secrets', 'private',
      'keys', 'vault', '.env', '.password-store',
      'keyring', '.keyring'];
    const sensitiveAt = segments.findIndex((segment) =>
      SENSITIVE_TREES.includes(segment.toLowerCase()));
    if (sensitiveAt !== -1 && segments.some(wild) &&
        (wild(segments[sensitiveAt - 1] || '') ||
          wild(segments[sensitiveAt + 1] || '') ||
          (segments.slice(0, sensitiveAt).every(wild) &&
            segments.slice(sensitiveAt + 1).every(wild)))) {
      return true;
    }
    if (isTree(segments[treeAt]) &&
        segments.slice(treeAt + 1).every(wild)) return true;
    const starAt = segments.indexOf('**');
    if ((starAt === 0 ||
          (starAt === 1 && isTree(segments[0]))) &&
        segments.length > starAt + 1 &&
        segments.slice(starAt + 1).every((segment) =>
          wild(segment) || /^\*\.[A-Za-z0-9]+$/.test(segment))) {
      return true;
    }
    return false;
  }
  if (['.', './', '/'].includes(value)) return true;
  // Normalize spellings: escaped slash (src\/.*), ./ prefix
  // (./src/.*, ./*), single-char classes ([s]rc/**, src[/].*;
  // [.] stays a class — it is not the dot atom), grouped tree
  // segment ((?:src)/.*, (src)/.*).
  const decodeClassChar = (code) => {
    const char = String.fromCharCode(code);
    return /[A-Za-z0-9_/-]/.test(char) ? char : null;
  };
  value = value
    // \Qsrc\E/.* is the literal tree src/.* (quoted literal).
    .replace(/\\Q([^\\]*)\\E/g, '$1')
    // Bare escapes and degenerate ranges / {1} quantifiers
    // spell the same tree: \x73rc, \u0073rc, \163rc,
    // [s-s]rc, [\x73-\x73]rc, s{1}rc are src.
    .replace(/\\x([0-9a-fA-F]{2})/g, (match, hex) =>
      decodeClassChar(parseInt(hex, 16)) || match)
    .replace(/\\u([0-9a-fA-F]{4})/g, (match, hex) =>
      decodeClassChar(parseInt(hex, 16)) || match)
    .replace(/\\[ux]\{([0-9a-fA-F]+)\}/g, (match, hex) =>
      decodeClassChar(parseInt(hex, 16)) || match)
    .replace(/\\0([0-7]{2,3})/g, (match, oct) =>
      decodeClassChar(parseInt('0' + oct, 8)) || match)
    .replace(/\\([0-7]{2,3})/g, (match, oct) =>
      decodeClassChar(parseInt(oct, 8)) || match)
    .replace(/[@+*?]\(([A-Za-z0-9_.-]+(?:\|[A-Za-z0-9_.-]+)+)\)/g,
      (match, names) => '{' + names.replace(/\|/g, ',') + '}')
    .replace(/!\([^)]*\)/g, '')
    .replace(/[@+?]\(([A-Za-z0-9_.-]+)\)/g, '$1')
    .replace(/\[([A-Za-z0-9_/-])-\1\]/g, '$1')
    .replace(/\[([A-Za-z0-9_/-])\1+\]/g, '$1')
    .replace(/\((?:\?:)?([A-Za-z0-9_.-])(?:\|\1)+\)/g, '$1')
    .replace(/\((?:\?:)?([A-Za-z])\|\1+\)/g, '$1')
    .replace(/\(\|([A-Za-z0-9_.-]+)\)/g, '$1')
    .replace(/\(\?:([A-Za-z0-9_.-]+)\|\)/g, '$1')
    .replace(/\(\?:([A-Za-z0-9_.-]+)\)/g, '$1')
    .replace(/\(\(([A-Za-z0-9_.-]+)\)\)/g, '$1')
    .replace(/(\([A-Za-z0-9_|?:-]+\))[+*?]/g, '$1')
    .replace(/\(\(([A-Za-z0-9_.-]+)\)/g, '($1')
    .replace(/\(([A-Za-z0-9_.-]+)\|\)/g, '$1')
    .replace(/\(\?[a-z]+:([A-Za-z0-9_.-]+)\)/g, '$1')
    .replace(/\(\?<[A-Za-z_$][\w$]*>([A-Za-z0-9_.-]+)\)/g, '$1')
    .replace(/\((?:\?:)?([A-Za-z|]+)\)/g, (match, branches) => {
      const parts = branches.split('|');
      const chars = new Set(parts.join(''));
      return chars.size === 1 ? [...chars][0] : match;
    })
    .replace(/\(([A-Za-z0-9_-]+)\)/g, '$1')
    .replace(/\(\?:([A-Za-z0-9_.-]+)\)/g, '$1')
    .replace(/([A-Za-z0-9_\])./-])\{0*1(?:,0*1)?\}/g,
      (match, char) => (char === '.' ? match : char))
    .replace(/([A-Za-z.)])\{0*[01],0*\d*\}/g,
      (match, char) => (char === '.' ? match : char))
    .replace(/\[([A-Za-z0-9_/-])\][+?]/g, '$1')
    .replace(/\(\?'[A-Za-z_$][\w$]*'([A-Za-z0-9_.-]+)\)/g, '$1')
    .replace(/\(\?P<[A-Za-z_$][\w$]*>([A-Za-z0-9_.-]+)\)/g, '$1')
    .replace(/[@+?]\(([A-Za-z0-9_.-]+)\)/g, '$1')
    .replace(/\/(?:\{0*1(?:,0*1)?\})/g, '/')
    // Only '+' collapses here: '?' is glob single-char, so
    // sr?/** and s?c/** match the src tree (segmentMatchesName
    // in isWholeTreePattern judges them); rewriting r?/ ?c as
    // regex-optional letters turned them into sr/** / sc/**.
    // Regex-optional spellings (s?rc/**, src?/**) are already
    // tried by the optional-letter expansion at the top.
    .replace(/([A-Za-z])[+](?=[A-Za-z/])/g, '$1')
    .replace(/\\\//g, '/')
    .replace(/\[([A-Za-z0-9_/-])\]/g, '$1')
    .replace(/\[\\x([0-9a-fA-F]{2})\]/g, (match, hex) =>
      decodeClassChar(parseInt(hex, 16)) || match)
    .replace(/\[\\u([0-9a-fA-F]{4})\]/g, (match, hex) =>
      decodeClassChar(parseInt(hex, 16)) || match)
    .replace(/\[\\[ux]\{([0-9a-fA-F]+)\}\]/g, (match, hex) =>
      decodeClassChar(parseInt(hex, 16)) || match)
    .replace(/\[\\0*([0-7]{2,3})\]/g, (match, oct) =>
      decodeClassChar(parseInt(oct, 8)) || match)
    .replace(/\((?:\?:)?([A-Za-z0-9_.-])\)/g, '$1')
    .replace(/^(\^|\\A)?(?:\.\/)+/, '$1');
  for (let pass = 0; pass < 16; pass += 1) {
    const collapsed = value
      .replace(/(?:^|\/)[A-Za-z0-9_.-]+\/\.\.\//g,
        (match) => (match.startsWith('/') ? '/' : ''));
    if (collapsed === value) break;
    value = collapsed;
  }
  // Path-alphabet class: [a-zA-Z0-9/._-]* / [\w/.-]* match
  // essentially every realistic path.
  const alphabet = /^(?:\^|\\A)?(?:\[[^\]]+\][*+]\/)?\[([^\]]+)\](?:[*+]|\{\d+,\d*\})\$?$/
    .exec(value);
  if (/\[\[:(alnum|alpha|word|print|graph):\][^\]]*\/[^\]]*\][*+]/
      .test(value) ||
      /^\[\[:(print|graph):\]\][*+]$/.test(value)) return true;
  if (/\[[^\]]*\\p\{[LN][^}]*\}[^\]]*\/[^\]]*\][*+]/
      .test(value)) return true;
  if (/^\[!([^\]]+)\][*+]$/.test(value)) return true;
  if (alphabet && alphabet[1].includes('/') &&
      (alphabet[1].includes('\\w') ||
       alphabet[1].includes('a-z'))) return true;
  // Grouped tree segment, capturing or not, nested or not:
  // (src|lib)/.*, ((?:src|lib))/.*, (?i:src)/.*,
  // (?<name>src)/.*, (?:src)/.* all normalize to the brace or
  // plain tree spelling. Repeat for nested groups.
  for (let pass = 0; pass < 3; pass += 1) {
    const before = value;
    // Nested group wrapper: ((?:src|lib))/.* -> (src|lib)/.*,
    // ((?:src))/.* -> (src)/.* (then the segment rule below).
    value = value.replace(/^(\^|\\A)?\(\((?:\?:)?/, '$1(')
      .replace(/^(\^|\\A)?\(\?:\(/, '$1(')
      .replace(/\)\)\//, ')/');
    value = value.replace(
      /^(\^|\\A)?\((?:\?:|\?[a-z]+:|\?<[A-Za-z_$][\w$]*>)?([A-Za-z0-9_.-]+(?:\|[A-Za-z0-9_.-]+)*)\)\//,
      (match, anchor, names) => (anchor || '') +
        (names.includes('|')
          ? '{' + names.replace(/\|/g, ',') + '}/'
          : names + '/'));
    if (value === before) break;
  }
  if (['.', './', '/'].includes(value)) return true;
  // A simple multi-member class still matches each member:
  // [sS]rc/**, s[rc]c/** spell src/**.
  if (/^(?:\[\^\/\]|\[\\w\]|\[a-z\]|\[A-Za-z\]|\[\[:alpha:\]\])[*+](?:\/.*)?$/
      .test(value) && /\]\s*[*+]\//.test(value)) return true;
  const classSegment = /^([^/]*?)\[(\[:[a-z]+:\][^\]]*|[^\]]+)\]([^/]*)(\/.*)$/
    .exec(value);
  if (classSegment) {
    const body = classSegment[2];
    const canMatch = (char) => {
      if (body.startsWith('^')) return !body.slice(1).includes(char);
      if (body.includes('[:alpha:]') || body.includes('[:lower:]') ||
          body.includes('[:alnum:]') || body.includes('[:word:]') ||
          body.includes('\\w') || body.includes('\\p{L')) return true;
      const range = /([a-zA-Z])-([a-zA-Z])/.exec(body);
      if (range && range[1] <= char && char <= range[2]) return true;
      return body.includes(char);
    };
    if (depth < 4) {
      for (const char of 'abcdefghijklmnopqrstuvwxyz') {
        if (canMatch(char) && isBroadPattern(
            classSegment[1] + char + classSegment[3] +
            classSegment[4], depth + 1)) return true;
      }
    }
  }
  const rangeClass = /\[([a-z])-([a-z])\]/.exec(value);
  if (rangeClass && rangeClass.index <= 1 &&
      /[A-Za-z]/.test(value[rangeClass.index +
        rangeClass[0].length] || '') &&
      rangeClass[1] <= 's' && 's' <= rangeClass[2] && depth < 4 &&
      isBroadPattern(value.slice(0, rangeClass.index) + 's' +
        value.slice(rangeClass.index + rangeClass[0].length),
        depth + 1)) {
    return true;
  }
  const negClass = /\[\^([^\]])\]/.exec(value);
  if (negClass && negClass.index <= 1 &&
      /[A-Za-z]/.test(value[negClass.index +
        negClass[0].length] || '') &&
      negClass[1] !== 's' && negClass[1] !== '/' && depth < 4 &&
      isBroadPattern(value.slice(0, negClass.index) + 's' +
        value.slice(negClass.index + negClass[0].length),
        depth + 1)) {
    return true;
  }
  // Bounded: expanding every member of every class recursively is
  // exponential ("[ab]" repeated); a tree spelling needs at most a
  // few class expansions, so cap the depth.
  const classMatch = /\[([A-Za-z0-9]{2,})\]/.exec(value);
  if (classMatch && depth < 4 && [...classMatch[1]].some((member) =>
      isBroadPattern(value.slice(0, classMatch.index) + member +
        value.slice(classMatch.index + classMatch[0].length),
        depth + 1))) {
    return true;
  }
  // Brace alternatives: any broad alternative is broad
  // ({src,lib}/.* suppresses the src tree). Quantifier braces
  // expand to narrow spellings and the original value is still
  // judged below, so .{0,9999} keeps its broad verdict.
  // Quantifier braces are not brace alternatives: judge the
  // concatenation first so .{0,64} is broad (upper bound >=64)
  // and .{0,63} alone stays narrow, instead of expanding
  // {0,63} into the alternatives .0 / .63.
  if (isBroadConcatenation(value, depth)) return true;
  const braceExpanded = expandBraces(value);
  if (braceExpanded === null) return true;
  if (braceExpanded.length > 1 && depth < 6 &&
      braceExpanded.some((expanded) => expanded !== value &&
        isBroadPattern(expanded, depth + 1))) return true;
  // A list-wrapped entry: [.*] judges as .* (a negated or
  // quantified class, [^/]* / [a-z]*, does not end in ]).
  if (value.startsWith('[') && value.endsWith(']') &&
      !value.startsWith('[^')) {
    return isBroadPattern(value.slice(1, -1), depth + 1);
  }
  // Strip a leading inline-flag group: (?s).* -> .*
  value = value.replace(/^\(\?[a-z]+\)/i, '');
  // Alternation: any broad branch makes the pattern broad.
  const branches = splitAlternation(value);
  if (branches.length > 1) {
    return branches.some((branch) => isBroadPattern(branch, depth + 1));
  }
  if (isBroadConcatenation(value, depth)) return true;
  // Extension-wide spellings suppress every file of a type:
  // .*\.js, ^.*\.(js|ts)$, .+\.py (a broad atom plus only an
  // extension suffix), and glob **/*.js / src/**/*.js.
  if (/^(?:\^|\\A)?(?:\.\*|\.\+|\.\*\+|\.\+\+|\.\*\?|\.\+\?|\[\\s\\S\][*+][?+]?|\[\^\][*+][?+]?|\(\?>\.\*\)|\(\?:\.\*\))\\?\.(?:[A-Za-z0-9]+|\([A-Za-z0-9|]+\))(?:\$|\\z)?$/
      .test(value)) return true;
  // **.{js,ts} / src/**.{js,ts} / **.{js} / **.js suppress
  // every file of those types, like **/*.js.
  const extBrace = /^(?:([^/]+)\/)?\*\*\.(?:[A-Za-z0-9]+|\{[A-Za-z0-9,]+\})$/
    .exec(value.replace(/^(?:\^|\\A)/, '').replace(/(?:\$|\\z)$/, ''));
  if (extBrace && (!extBrace[1] ||
      TREE_NAMES.some((name) =>
        segmentMatchesName(extBrace[1], name)))) return true;
  const globSegments = value.replace(/^(?:\^|\\A)/, '')
    .replace(/(?:\$|\\z)$/, '').split('/');
  const globStarAt = globSegments.indexOf('**');
  if (globStarAt !== -1 &&
      (globStarAt === 0 ||
        (globStarAt === 1 &&
          TREE_NAMES.some((name) =>
            segmentMatchesName(globSegments[0], name)))) &&
      globSegments.slice(globStarAt + 1).every((segment) =>
        segment === '**' || segment === '*' ||
        /^\*\.[A-Za-z0-9]+$/.test(segment) ||
        /^\*\.\{[A-Za-z0-9,]+\}$/.test(segment)) &&
      globSegments.length > globStarAt + 1) return true;
  // Regex whole-tree: a tree name + '/' + a broad atom, with
  // anchors and one outer group stripped (src/.*, src/.+,
  // ^src/.*$, (?:src/.*), \Asrc/.*\z).
  const unanchored = value
    .replace(/^(?:\^|\\A)/, '').replace(/(?:\$|\\z)$/, '');
  const treeMatch = /^([^/()]+)\/(.+)$/.exec(unanchored);
  if (treeMatch &&
      TREE_NAMES.some((name) =>
        segmentMatchesName(treeMatch[1], name)) &&
      (isBroadPattern(treeMatch[2], depth + 1) ||
        isBroadConcatenation(treeMatch[2], depth))) {
    return true;
  }
  // Glob spellings.
  if (isMatchAllPattern(value)) return true;
  if (isWholeTreePattern(value)) return true;
  if (/^\*\*\//.test(value) &&
      !/[a-z0-9]/i.test(value.slice(3).replace(/\*/g, ''))) {
    return true;
  }
  return false;
}

// Split a config line into candidate tokens without fragmenting
// character classes or groups: [^/]* and src/[a-z]*.js stay whole
// (splitting them used to leave a bare * that read as broad).
function splitLineCandidates(line) {
  const candidates = [];
  let current = '';
  let depth = 0;
  let braceDepth = 0;
  let inClass = false;
  const flush = () => {
    if (current) candidates.push(current);
    current = '';
  };
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];
    if (char === '\\' && (inClass || depth > 0)) {
      current += line.slice(i, i + 2);
      i += 1;
      continue;
    }
    if (inClass) {
      current += char;
      if (char === ']') inClass = false;
      continue;
    }
    if (char === '[' && depth === 0 && current === '') {
      // List bracket or character class at token start? A class
      // is negated ([^/]*) or quantified ([a-z]*); a list bracket
      // (paths = [".*"], paths = [.*]) is neither — its entries
      // are judged as their own candidates.
      const close = line.indexOf(']', i + 1);
      const content = close === -1 ? '' : line.slice(i + 1, close);
      const after = close === -1 ? '' : (line[close + 1] || '');
      if (!content.startsWith('^') && !'*+{'.includes(after)) {
        flush();
        continue;
      }
    }
    if (char === '[') { inClass = true; current += char; continue; }
    if (char === '(') depth += 1;
    if (char === ')') depth = Math.max(0, depth - 1);
    if (char === '{') braceDepth += 1;
    if (char === '}') braceDepth = Math.max(0, braceDepth - 1);
    if (depth === 0 && braceDepth === 0 &&
        /[\s,=:]/.test(char)) { flush(); continue; }
    if (depth === 0 && braceDepth === 0 && char === ']') {
      flush();
      continue;
    }
    current += char;
  }
  flush();
  return candidates;
}

const broadLineCache = new Map();
function isBroadLine(line) {
  const cached = broadLineCache.get(line);
  if (cached !== undefined) return cached;
  const quoted = [...line.matchAll(/["']([^"']+)["']/g)]
    .map((match) => match[1]);
  let broad = quoted.some(isBroadPattern);
  if (!broad) {
    // The whole line as one pattern only matters when it is a
    // bare pattern (ignore files); a key/value line is judged by
    // its split candidates, not by normalizing the full line.
    const trimmed = line.trim();
    const candidates = [
      ...(/\s/.test(trimmed) ? [] : [trimmed]),
      ...splitLineCandidates(line),
      // XML element text is the pattern in element
      // spelling (<exclude>**</exclude> is **).
      ...line.replace(/<[^>]+>/g, ' ').split(/\s+/),
    ];
    broad = candidates.some((candidate) => candidate &&
      isBroadPattern(candidate));
  }
  if (broadLineCache.size >= 4096) broadLineCache.clear();
  broadLineCache.set(line, broad);
  return broad;
}

const BROAD_RE = { test: (line) => isBroadLine(line) };

// Custom scanner configs are attack surface too: a broad
// exclude in custom-scanner.yml / config/semgrep.yml /
// tools/.gitleaks.toml silences the scanner exactly like
// one in the audited list, so ingest must not exit 0 over
// it. Discover, bounded and symlink-safe: scanner-named
// config files anywhere within depth 3, audited-list
// basenames in subdirectories, and root-level YAML/TOML
// configs of any name. CI workflows and package manifests
// are not swept in by name alone.
function discoverCustomConfigs(root) {
  const known = new Set(CONFIG_FILES);
  const knownBases = new Set(CONFIG_FILES.map((file) =>
    path.posix.basename(file)));
  const found = [];
  // Cap flooding is a gap, never a silent truncation: a repo
  // flooded with decoy configs/entries so the broad config
  // sits past the cap must not ingest clean. The reasons ride
  // on the returned array for auditScannerConfigs/ingest.
  const truncated = [];
  const capHit = (reason) => {
    if (!truncated.includes(reason)) truncated.push(reason);
  };
  let visited = 0;
  const walk = (dir, relative, depth) => {
    if (depth > 4) return;
    if (found.length >= 200) {
      capHit('scanner config discovery cap reached (200 ' +
        'configs); further configs were not inspected');
      return;
    }
    if (visited > 5000) {
      capHit('scanner config discovery cap reached (5000 ' +
        'entries visited); further configs were not inspected');
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (_) {
      if (relative) {
        capHit('scanner config discovery could not read a ' +
          'directory; configs under it were not inspected');
      }
      return;
    }
    for (const entry of entries) {
      visited += 1;
      if (visited > 5000) {
        capHit('scanner config discovery cap reached (5000 ' +
          'entries visited); further configs were not ' +
          'inspected');
        return;
      }
      if (found.length >= 200) {
        capHit('scanner config discovery cap reached (200 ' +
          'configs); further configs were not inspected');
        return;
      }
      const rel = relative ? relative + '/' + entry.name : entry.name;
      if (entry.isDirectory() && !entry.isSymbolicLink()) {
        if (!['.git', 'node_modules', '.loupe', 'dist', 'build',
          'coverage', 'vendor', '.next'].includes(
            entry.name.toLowerCase())) {
          walk(path.join(dir, entry.name), rel, depth + 1);
        }
        continue;
      }
      if (!entry.isFile() && !entry.isSymbolicLink()) continue;
      if (known.has(rel)) continue;
      const name = entry.name.toLowerCase();
      const scannerNamed =
        /(semgrep|gitleaks|trufflehog|trivy|snyk|codeql|checkov|zizmor|osv|scanner|sonar|bandit|eslint|pmd|spotbugs|checkstyle)/.test(name) &&
        /\.(ya?ml|toml|json|ini|cfg|conf|xml|properties)$/.test(name);
      // A scanner-named directory makes its config files
      // scanner configs whatever they are called:
      // tools/scanner/config.yml, tools/scanner/config,
      // config/semgrep/main.yml, config/semgrep/main.
      const segments = rel.toLowerCase().split('/');
      const scannerDir = segments.slice(0, -1).some((segment) =>
        /(semgrep|gitleaks|trufflehog|trivy|snyk|codeql|checkov|zizmor|osv|scanner|sonar|bandit)/.test(segment));
      const configLike = /\.(ya?ml|toml|json|ini|cfg|conf)$/
          .test(name) ||
        /^(?:config|main|rules?|settings|policy|ignore)$/
          .test(name.replace(/\.[^.]*$/, ''));
      const knownBaseElsewhere = knownBases.has(entry.name);
      const nonScannerBase = [
        'codecov.yml', 'codecov.yaml', '.codecov.yml',
        '.codecov.yaml', 'dependabot.yml', 'dependabot.yaml',
        'docker-compose.yml', 'docker-compose.yaml',
        'compose.yml', 'compose.yaml', 'mkdocs.yml',
        'mkdocs.yaml', '_config.yml', '_config.yaml',
        '.readthedocs.yml', '.readthedocs.yaml',
        'readthedocs.yml', 'readthedocs.yaml', 'netlify.toml',
      ].includes(name);
      const rootConfig = depth <= 1 && !nonScannerBase &&
        !rel.startsWith('.github/') &&
        (/\.(ya?ml|toml)$/.test(name) ||
         (depth === 0 && /\.json$/.test(name) &&
          !['package.json', 'package-lock.json', 'composer.json',
            'jsconfig.json'].includes(name) &&
          !/^tsconfig.*\.json$/.test(name)));
      const ignoreNamed = /ignore$/.test(name) &&
        /(scanner|semgrep|gitleaks|trivy|checkov|snyk|eslint|sonar|bandit)/.test(name);
      if (scannerNamed || (scannerDir && configLike) ||
          knownBaseElsewhere || rootConfig || ignoreNamed) {
        found.push(rel);
      }
    }
  };
  walk(root, '', 0);
  found.sort();
  found.truncated = truncated;
  return found;
}

function auditScannerConfigs(root) {
  const findings = [];
  // Index findings by file:line: a findings.some() scan per line
  // made config-audit quadratic on large configs.
  const seenLines = new Set();
  let findingsCapped = false;
  const pushFinding = (finding) => {
    // Findings flooding is a gap too: past the cap a broad
    // entry could hide, so the audit reports incomplete
    // instead of an unbounded (or silently truncated) list.
    if (findings.length >= 1000) { findingsCapped = true; return; }
    findings.push(finding);
    seenLines.add(finding.file + ':' + finding.line);
  };
  const inspected = [];
  const customConfigs = discoverCustomConfigs(root);
  const gaps = [...(customConfigs.truncated || [])];
  for (const relative of [...CONFIG_FILES, ...customConfigs]) {
    const absolute = path.join(root, relative);
    let text;
    try {
      const stat = fs.lstatSync(absolute);
      if (stat.isSymbolicLink()) {
        inspected.push(relative);
        pushFinding({
          file: relative, line: 1, kind: 'symlinked-config', broad: true,
          detail: 'scanner config is a symlink; its target decides what ' +
            'the scanner sees — audit the target, not the link',
        });
        continue;
      }
      if (!stat.isFile()) continue;
      if (stat.size > 1024 * 1024) {
        pushFinding({
          file: relative, line: 1, kind: 'oversized-config', broad: true,
          detail: 'scanner config exceeds 1 MiB; audit it by hand',
        });
        inspected.push(relative);
        continue;
      }
      text = fs.readFileSync(absolute, 'utf8');
    } catch (_) {
      continue;
    }
    inspected.push(relative);
    const lines = text.split(/\r?\n/);
    let inAllowlist = false;
    // Multiline YAML/TOML exclusion blocks:
    //   paths:
    //     exclude:
    //       - "**"
    //   paths-ignore:
    //   - "**"
    //   skip-path: [
    //     "**"]
    // Entries under an exclusion key are exclusions even though
    // the entry line carries no keyword.
    const exclusionStack = [];
    const EXCLUSION_KEYS = new Set([
      'exclude', 'excludes', 'excluded', 'excluded-paths',
      'excluded_paths', 'exclude_paths', 'exclude-paths',
      'paths-ignore', 'ignore', 'ignores', 'ignored',
      'ignored_paths', 'ignored-paths', 'ignore_paths',
      'skip', 'skip-path', 'skip_paths', 'skip-check',
      'skip-framework', 'skip-dirs', 'skip_dirs', 'skipdirs',
      'skip-dir', 'skip_dir', 'excluded-dirs', 'excluded_dirs',
      'exclude-dirs', 'ignore-dirs', 'ignored-dirs',
      'skip-files', 'excluded-files',
      'allowlist', 'allow_list', 'paths',
      'whitelist', 'white_list', 'white-list',
      'blacklist', 'black_list', 'black-list',
      'allow', 'bypass', 'exceptions', 'overrides',
      'disabled_rules', 'disabled-rules',
      'suppress', 'suppression', 'suppressions',
      // Round 42 bare scope/disable keys: off/none/all/
      // files/folders blocks are exclusions like paths.
      'off', 'none', 'all', 'everything', 'any', 'files',
      'folders', 'directories', 'dirs',
      // Round 43 bare scope keys (see EXCLUSION_KEY_SOURCE).
      'path', 'dir', 'directory', 'glob', 'globs',
      'pattern', 'patterns', 'match', 'matches',
      'filter', 'filters', 'scope', 'scopes', 'except',
      'exception', 'allow_files', 'allow-files',
      'allowfiles',
      // Round 44 verb-form scope keys.
      'allows', 'omits', 'suppresses',
    ]);
    const isIgnoreFile = /(?:ignore)$/.test(relative);
    // Round 37: block entries under any generic exclusion
    // key (exclude_patterns / ignorePatterns / skip_checks /
    // exclusions / sonar.exclusions ...) are exclusions,
    // judged by the same stem+suffix vocabulary as the
    // inline pattern above, separators removed.
    const isExclusionKey = (key) => {
      if (!key) return false;
      if (EXCLUSION_KEYS.has(key)) return true;
      const flat = key.replace(/[-_]/g, '');
      return EXCLUSION_KEY_FLAT_RE.test(flat);
    };
    // Simple YAML anchors/aliases: "x: &excl [\"**\"]" +
    // "exclude: *excl" hides the broad list behind the alias.
    // Resolve the anchor text (inline value, or the following
    // indented/list lines) and judge the alias by it; an
    // unresolved alias in an exclusion is broad (uninspectable).
    const anchors = new Map();
    lines.forEach((anchorLine, anchorIndex) => {
      const anchorMatch = /&([A-Za-z0-9_-]+)\b\s*(.*)$/
        .exec(anchorLine);
      if (!anchorMatch) return;
      let value = anchorMatch[2];
      if (!value || value === '[') {
        const anchorIndent = /^\s*/.exec(anchorLine)[0].length;
        for (let j = anchorIndex + 1;
          j < lines.length && j < anchorIndex + 21; j += 1) {
          if (!lines[j].trim()) continue;
          const lineIndent = /^\s*/.exec(lines[j])[0].length;
          if (lineIndent <= anchorIndent &&
              !/^\s*-/.test(lines[j])) break;
          value += ' ' + lines[j];
        }
      }
      anchors.set(anchorMatch[1], value);
    });
    const aliasBroad = (line) => {
      const alias = /(?:^|[\s:\[,-])\*([A-Za-z0-9_-]+)\b/.exec(line);
      if (!alias) return false;
      const anchored = anchors.get(alias[1]);
      return anchored === undefined || BROAD_RE.test(anchored);
    };
    lines.forEach((line, index) => {
      const indent = /^\s*/.exec(line)[0].length;
      // Quoted ("exclude":) and dotted (paths.exclude:) keys
      // are the same exclusion key as the bare spelling.
      const keyMatch = /^(\s*)(?:-\s+)?["']?([A-Za-z0-9_.-]+)["']?\s*[:=]\s*(.*)$/
        .exec(line);
      const keyName = keyMatch
        ? keyMatch[2].toLowerCase().split('.').pop() : null;
      const isListItem = /^\s*-\s+/.test(line) || /^\s*-$/.test(line);
      while (exclusionStack.length &&
          !isListItem &&
          indent <= exclusionStack[exclusionStack.length - 1].indent &&
          !(keyMatch && indent >
            exclusionStack[exclusionStack.length - 1].indent)) {
        // A new key at or above the block indent ends the block;
        // list items may sit at the key's own indent (YAML).
        if (keyMatch || line.trim()) exclusionStack.pop();
        else break;
      }
      const inExclusionBlock = exclusionStack.length > 0 &&
        exclusionStack[exclusionStack.length - 1].key !== 'paths';
      if (inExclusionBlock && line.trim() &&
          !line.trim().startsWith('#') &&
          !seenLines.has(relative + ':' + (index + 1)) &&
          (isListItem || /^\s*["']/.test(line) ||
            exclusionStack[exclusionStack.length - 1].flow)) {
        pushFinding({
          file: relative, line: index + 1, kind: 'exclusion',
          broad: BROAD_RE.test(line) || aliasBroad(line),
          detail: sanitizeText(line, 200),
        });
      }
      if (keyMatch && isExclusionKey(keyName)) {
        const value = keyMatch[3].trim()
          .replace(/^&[A-Za-z0-9_-]+\s*/, '');
        if (!value || value === '[' || value === '{') {
          exclusionStack.push({
            indent, key: keyName,
            flow: value === '[',
          });
        } else if (value.startsWith('[') && !value.includes(']')) {
          exclusionStack.push({
            indent, key: keyName, flow: true,
          });
        }
      }
      if (exclusionStack.length &&
          exclusionStack[exclusionStack.length - 1].flow &&
          line.includes(']')) {
        exclusionStack.pop();
      }
      // Ignore files are pure exclusion lists: every non-comment line
      // is an entry, keyword or not.
      if (isIgnoreFile && line.trim() && !line.trim().startsWith('#')) {
        pushFinding({
          file: relative, line: index + 1, kind: 'exclusion',
          broad: BROAD_RE.test(line),
          detail: sanitizeText(line, 200),
        });
        return;
      }
      if (/^\s*\[{1,2}[^\]]+\]{1,2}\s*$/.test(line)) {
        inAllowlist = /allowlist/i.test(line);
      }
      for (const pattern of CONFIG_PATTERNS) {
        if (pattern.re.test(line)) {
          if (!seenLines.has(relative + ':' + (index + 1))) {
            pushFinding({
              file: relative, line: index + 1, kind: pattern.kind,
              // disable: true silences a rule wholesale: broad.
              broad: pattern.kind === 'disabled-rule' ||
                BROAD_RE.test(line) || aliasBroad(line),
              detail: sanitizeText(line, 200),
            });
          }
          break;
        }
      }
      // Entries inside an allowlist section are exclusions even when the
      // line itself carries no keyword (paths = [ ".*" ] style lists).
      if (inAllowlist && /["']/.test(line) &&
          !seenLines.has(relative + ':' + (index + 1))) {
        pushFinding({
          file: relative, line: index + 1, kind: 'allowlist-entry',
          broad: BROAD_RE.test(line),
          detail: sanitizeText(line, 200),
        });
      }
    });
  }
  if (findingsCapped) {
    gaps.push('scanner config findings cap reached (1000); ' +
      'further config entries were not inspected');
  }
  return {
    inspected,
    findings,
    gaps,
    notInspected: [
      'scanner configs outside the audited file list (custom paths, ' +
        'CI-embedded scanner flags) are not inspected',
      ...gaps,
    ],
  };
}

// --- Controls registry -------------------------------------------------
// .loupe/controls.json names the known sanitizers/guards hunters must
// consult before filing (or refuting) a finding, each at file:line.
// It is a committed policy file like .loupe/boundaries.json (add a
// gitignore exception); a stale entry (file gone, line past EOF,
// expired) is worse than none, because hunters will trust it.
function validateControls(doc, options = {}) {
  if (!isPlainObject(doc)) return ['controls registry must be a JSON object'];
  const errors = unknownKeyErrors(doc, new Set(['version', 'controls']),
    'controls registry');
  if (doc.version !== 1) errors.push('controls version must be 1');
  if (!Array.isArray(doc.controls)) {
    errors.push('controls must be an array');
    return errors;
  }
  if (doc.controls.length > 1000) {
    // Early exit at the cap, not millions of error strings.
    errors.push('controls exceeds 1000 entries');
    return errors;
  }
  const seen = new Set();
  doc.controls.forEach((control, index) => {
    const label = 'controls[' + index + ']';
    if (!isPlainObject(control)) {
      errors.push(label + ' must be an object');
      return;
    }
    errors.push(...unknownKeyErrors(control, new Set([
      'id', 'name', 'kind', 'file', 'lineStart', 'lineEnd', 'protects',
      'scope', 'expiresAt',
    ]), label));
    if (typeof control.id !== 'string' ||
        !/^[a-z][a-z0-9-]{2,80}$/.test(control.id)) {
      errors.push(label + ': id must be a lowercase slug');
    } else if (seen.has(control.id)) {
      errors.push(label + ': duplicate id');
    }
    seen.add(control.id);
    for (const field of ['name', 'scope']) {
      if (typeof control[field] !== 'string' || !control[field].trim() ||
          control[field].length > 500 || CONTROL_OR_BIDI.test(control[field])) {
        errors.push(label + ': ' + field + ' must be a non-empty string <=500 chars');
      }
    }
    if (!CONTROL_KINDS.has(control.kind)) {
      errors.push(label + ': kind must be one of ' + [...CONTROL_KINDS].join(', '));
    }
    if (!isRepoRelativePath(control.file) ||
        /^(?:\.loupe|\.git)\//.test(control.file) ||
        isSecretCitationPath(control.file)) {
      errors.push(label + ': file must be a canonical repository-relative ' +
        'source path (never .loupe/ or .git/)');
    }
    if (!Number.isInteger(control.lineStart) || control.lineStart < 1 ||
        control.lineStart > 10000000) {
      errors.push(label + ': lineStart must be a positive integer');
    }
    if (control.lineEnd !== undefined &&
        (!Number.isInteger(control.lineEnd) ||
         control.lineEnd < control.lineStart ||
         control.lineEnd - control.lineStart > 200)) {
      errors.push(label + ': lineEnd must be >= lineStart spanning at most 200 lines');
    }
    if (control.protects !== undefined &&
        (!Array.isArray(control.protects) || control.protects.length > 20 ||
         control.protects.some((item) => typeof item !== 'string' ||
           !item.trim() || item.length > 100 || CONTROL_OR_BIDI.test(item)) ||
         new Set(control.protects).size !== control.protects.length)) {
      errors.push(label + ': protects must be an array of at most 20 unique ' +
        'CWE ids or category names');
    }
    if (control.expiresAt !== undefined &&
        (typeof control.expiresAt !== 'string' ||
         !/^\d{4}-\d{2}-\d{2}$/.test(control.expiresAt) ||
         !validCalendarDate(control.expiresAt))) {
      errors.push(label + ': expiresAt must be a YYYY-MM-DD date when present');
    } else if (control.expiresAt !== undefined &&
        !expiryWithinHorizon(control.expiresAt, options.now || new Date())) {
      errors.push(label + ': expiresAt is more than 2 years out');
    }
  });
  return errors;
}

function checkControls(root, doc, now = new Date()) {
  const stale = [];
  const today = now.toISOString().slice(0, 10);
  // Cache file lines per (path, size, mtime, ctime, inode):
  // many controls citing one file must not re-read it per
  // control (amplification on a hostile registry).
  const lineCache = new Map();
  for (const control of doc.controls || []) {
    if (control.expiresAt && control.expiresAt < today) {
      stale.push({ id: control.id, reason: 'expired ' + control.expiresAt });
      continue;
    }
    const absolute = path.join(root, control.file);
    let lines;
    try {
      // Component walk: a symlinked parent directory must not
      // redirect the citation outside the repo (the file itself
      // being a symlink already fails isFile below).
      let current = path.resolve(root);
      for (const part of control.file.split('/').slice(0, -1)) {
        current = path.join(current, part);
        if (fs.lstatSync(current).isSymbolicLink()) {
          throw new Error('control citation traverses a ' +
            'symlinked directory: ' + control.file);
        }
      }
      const stat = fs.lstatSync(absolute);
      if (!stat.isFile()) throw new Error('not a file');
      if (stat.size > MAX_SARIF_BYTES) throw new Error('file too large to check');
      const cacheKey = [absolute, stat.size, stat.mtimeMs,
        stat.ctimeMs, stat.ino].join('|');
      lines = lineCache.get(cacheKey);
      if (!lines) {
        if (lineCache.size >= 64) lineCache.clear();
        lines = fs.readFileSync(absolute, 'utf8').split(/\r?\n/);
        lineCache.set(cacheKey, lines);
      }
    } catch (error) {
      stale.push({ id: control.id, reason: control.file + ': ' + error.message });
      continue;
    }
    const end = control.lineEnd || control.lineStart;
    if (end > lines.length) {
      stale.push({
        id: control.id,
        reason: control.file + ':' + end + ' is past end of file (' +
          lines.length + ' lines); the control moved or was deleted',
      });
      continue;
    }
    // The named control must actually be DEFINED at the
    // citation: its definition (not a comment/string/
    // property/call/import/register/dead-code/substring
    // mention) sits within a small window of lineStart,
    // judged with comment/string state from the file start
    // so a citation into a block comment's middle is stale
    // here exactly as in the baseline hash. A line number
    // that merely exists proves nothing ("// sanitizeText
    // runs per result" above an unrelated constant is not
    // the sanitizer definition).
    if (typeof control.name === 'string' && control.name.trim()) {
      if (!controlNameAt(lines,
          Math.max(1, control.lineStart - 5),
          Math.min(lines.length, end + 5), control.name)) {
        stale.push({
          id: control.id,
          reason: control.file + ':' + control.lineStart +
            ' does not name "' + control.name + '" on a code line ' +
            'within 5 lines; ' +
            'the citation is stale (the control moved)',
        });
      }
    }
  }
  return stale;
}

// --- Canary ------------------------------------------------------------
// A scanner that scans nothing reports "clean". The canary is a
// known-bad fixture the user runs their scanner over (Loupe never runs
// it); if the resulting SARIF has no lead at the canary file, the
// scanner/config is broken, not clean.
const CANARY_FILES = {
  'canary.js': [
    '// Loupe scanner canary: KNOWN-BAD fixture. Do not commit, do not ship.',
    '// Your scanner must flag this file; silence means it scanned nothing.',
    'export function canary(req) {',
    '  // eslint-disable-next-line no-eval',
    '  return eval(req.query.code);',
    '}',
    'export const canaryPassword = "loupe-canary-not-a-real-secret-0000";',
    '',
  ].join('\n'),
  'README.md': [
    '# Scanner canary (known-bad, do not commit)',
    '',
    'Run your scanner over this directory with your normal config, then:',
    '',
    '    node <loupe>/scripts/scanner-leads.js canary \\',
    '      --sarif <your-scanner-output.sarif> \\',
    '      --expect-file .loupe/canary/canary.js',
    '',
    'Exit 0: the scanner saw the known-bad code. Exit 1: it reported',
    'nothing at the canary — broken config/scope, not a clean result.',
    'Delete this directory after the check; never commit it.',
    '',
  ].join('\n'),
};

function canaryVerdict(leads, expect) {
  // A scanner-suppressed canary hit proves the config suppresses
  // known-bad code; it does not count as detection.
  const matched = leads.filter((lead) =>
    lead.state !== 'scanner-suppressed' &&
    lead.file === expect.file &&
    (!expect.cwe || lead.cwe === expect.cwe) &&
    (!expect.rule || lead.ruleId.toLowerCase()
      .includes(expect.rule.toLowerCase())));
  return { ok: matched.length > 0, matched };
}

// --- Gate --------------------------------------------------------------
// findings.json -> exit code for CI: 1 when a confirmed/conditional
// finding at or above the severity floor exists, 10 when the document
// is partial (gaps / not_inspected / expired outcome) and nothing
// tripped, 64 invalid. Refuted findings never gate; unclear gates only
// with --fail-on-unclear (otherwise it is incompleteness, exit 10 via
// the caller's coverage record — an unclear MEDIUM+ with no gap record
// still exits 10 here, it is unfinished verification). An unchecked
// HIGH/MEDIUM is the same unfinished verification: incomplete (10),
// never clean, even when the document skipped validation.
const GATE_SUPPRESSING_OUTCOMES = new Set([
  'false-positive', 'used-in-tests', 'mitigated', 'accepted-risk',
]);
function gateFindings(doc, options = {}) {
  // Malformed documents are a controlled error (CLI exit 64),
  // never exit 0 and never a TypeError: a bogus verdict/severity,
  // a null or string finding, or a missing findings array means
  // the gate cannot judge, so it refuses.
  if (!isPlainObject(doc) || !Array.isArray(doc.findings)) {
    throw new Error('gateFindings: document must be an object ' +
      'with a findings array (validate it with validateFindings first)');
  }
  if (options.minSeverity !== undefined &&
      !SEVERITIES.has(options.minSeverity)) {
    throw new Error('gateFindings: minSeverity must be one of ' +
      [...SEVERITIES].join(', '));
  }
  const floor = SEVERITY_RANK[options.minSeverity || 'MEDIUM'];
  const tripped = [];
  const unclear = [];
  const unchecked = [];
  const scopeMismatch = [];
  const dispositionMismatch = [];
  for (const finding of doc.findings) {
    if (!isPlainObject(finding)) {
      throw new Error('gateFindings: findings entries must be ' +
        'objects (validate the document with validateFindings first)');
    }
    if (finding.kind !== undefined &&
        !['security', 'design'].includes(finding.kind)) {
      throw new Error('gateFindings: finding kind must be ' +
        '"security" or "design"');
    }
    if (finding.kind !== 'design' &&
        (!SEVERITIES.has(finding.severity) ||
         (finding.verdict !== undefined &&
          !['confirmed', 'conditional', 'refuted', 'unclear',
            'unchecked'].includes(finding.verdict)))) {
      throw new Error('gateFindings: malformed finding (severity ' +
        'and verdict must be known values; validate the document ' +
        'with validateFindings first)');
    }
    if (finding.kind === 'design') continue;
    const verdict = verdictOf(finding);
    // A disposition suppresses the gate only while unexpired and
    // only when its scope actually covers this finding's file; a
    // negated/other-file scope suppresses nothing.
    const scopeCoversFile = finding.outcomeScope === undefined ||
      scopeCovers(finding.outcomeScope, finding.file);
    if (GATE_SUPPRESSING_OUTCOMES.has(finding.outcome) &&
        !scopeCoversFile) scopeMismatch.push(finding.id);
    // Defensive: an unvalidated document cannot mint a gate
    // suppression with an invalid disposition (false-positive
    // on a confirmed finding, no control, expiry 9999-99-99 /
    // 2999, mitigated + confirmed) — dispositionSuppresses
    // re-checks verdict compatibility, reason, expiry horizon,
    // scope, owner, and control shape.
    const suppressed = dispositionSuppresses(finding,
      options.now || new Date());
    // An invalid disposition on a refuted finding (placeholder
    // reason, no control, ...) suppresses nothing and is
    // incomplete, not clean.
    if (GATE_SUPPRESSING_OUTCOMES.has(finding.outcome) &&
        verdict === 'refuted' && !suppressed) {
      dispositionMismatch.push(finding.id);
    }
    if (['confirmed', 'conditional'].includes(verdict) &&
        SEVERITY_RANK[finding.severity] >= floor && !suppressed) {
      tripped.push(finding.id);
    } else if (verdict === 'unclear' &&
        SEVERITY_RANK[finding.severity] >= floor) {
      unclear.push(finding.id);
    }
    // An unchecked HIGH/MEDIUM (explicit verdict or none) is
    // unfinished second-check verification: incomplete
    // (exit 10), never clean, even in an unvalidated document
    // and whatever the severity floor — validateFindings
    // already requires a verdict at MEDIUM and above, and
    // skipping it must not mint a clean gate. LOW/INFO may
    // stay explicitly unchecked.
    if (verdict === 'unchecked' &&
        ['CRITICAL', 'HIGH', 'MEDIUM'].includes(finding.severity)) {
      unchecked.push(finding.id);
    }
  }
  const incomplete = isIncomplete(doc, options.now || new Date(),
    { pathsVerified: options.pathsVerified === true }) ||
    unclear.length > 0 ||
    unchecked.length > 0 ||
    scopeMismatch.length > 0 || dispositionMismatch.length > 0;
  let exitCode = 0;
  if (tripped.length ||
      (options.failOnUnclear && (unclear.length || unchecked.length))) {
    exitCode = 1;
  } else if (incomplete && !options.allowIncomplete) exitCode = 10;
  return { exitCode, tripped, unclear, unchecked, scopeMismatch,
    dispositionMismatch, incomplete };
}

function ingest(root, sarifFiles) {
  const allLeads = [];
  const dropped = [];
  const tools = [];
  for (const file of sarifFiles) {
    const parsed = leadsFromSarif(loadSarifFile(file), { root });
    allLeads.push(...parsed.leads);
    dropped.push(...parsed.dropped.map((d) => ({ file, ...d })));
    tools.push(...parsed.tools);
  }
  const leads = dedupeLeads(allLeads);
  if (leads.truncated) {
    dropped.push({
      reason: 'lead cap exceeded (' + MAX_LEADS + '); ' +
        leads.truncated + ' lead(s) truncated',
      incomplete: true,
    });
  }
  const configAudit = auditScannerConfigs(root);
  const report = {
    version: 1,
    generatedAt: new Date().toISOString(),
    evidenceFiles: sarifFiles.map((file) =>
      path.relative(root, path.resolve(file)).split(path.sep).join('/') || file),
    tools: [...new Set(tools)].sort(),
    scannersInstalled: detectScanners(),
    leads,
    dropped,
    scannerConfigAudit: configAudit,
    triage: {
      states: [...TRIAGE_STATES],
      note: 'Leads are untriaged until a Loupe source->sink trace ' +
        'confirms or refutes them. Confirmed leads attach to a finding ' +
        'as scannerEvidence; refuted leads are recorded rejected with ' +
        'the file:line control that kills them (five-question triage, ' +
        'docs/scanner-leads-fp-loop.md).',
    },
  };
  const notInspected = [];
  if (dropped.some((entry) => entry.incomplete)) {
    notInspected.push({
      scope: 'scanner-evidence',
      reason: 'scanner evidence was dropped or malformed (' +
        dropped.filter((entry) => entry.incomplete).length +
        ' item(s)); ingest is incomplete, not clean',
    });
  }
  if (sarifFiles.truncated) {
    notInspected.push({
      scope: 'scanner-evidence',
      reason: 'scanner evidence cap reached (100 SARIF files); ' +
        sarifFiles.truncated + ' file(s) were not inspected — ' +
        'ingest is incomplete, not clean',
    });
  }
  for (const gap of configAudit.gaps || []) {
    notInspected.push({ scope: 'scanner-configs', reason: gap });
  }
  if (!sarifFiles.length) {
    notInspected.push({
      scope: 'scanner-evidence',
      reason: 'no scanner SARIF supplied (scanner-evidence/*.sarif or ' +
        '--sarif); scanner coverage did not happen — this is a note, ' +
        'not a blocker and not a clean scanner result',
    });
  }
  if (notInspected.length) {
    report.coverage = { not_inspected: notInspected };
  }
  return report;
}

function parseFlags(argv, start, valueFlags, boolFlags, multiFlags = new Set()) {
  const args = { _: [] };
  for (let i = start; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) { args._.push(arg); continue; }
    const eq = arg.indexOf('=');
    const key = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
    if (boolFlags.has(key)) {
      if (eq !== -1) throw new Error('--' + key + ' takes no value');
      if (args[key]) throw new Error('duplicate flag --' + key);
      args[key] = true;
    } else if (valueFlags.has(key) || multiFlags.has(key)) {
      // argv is cliGate-normalized: a --value here came
      // from --flag=--value and is consumed as the value.
      const value = eq === -1 ? argv[++i] : arg.slice(eq + 1);
      if (!value) {
        throw new Error('--' + key + ' needs a value');
      }
      if (multiFlags.has(key)) {
        args[key] = args[key] || [];
        args[key].push(value);
      } else {
        if (args[key] !== undefined) throw new Error('duplicate flag --' + key);
        args[key] = value;
      }
    } else {
      throw new Error('unknown flag (name redacted)');
    }
  }
  return args;
}

function selfTest() {
  const hostile = {
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'evil\u202escanner', rules: [{
        id: 'js/code-injection',
        properties: { tags: ['security', 'external/cwe/cwe-94'] },
      }] } },
      results: [
        {
          ruleId: 'js/code-injection',
          message: { text: 'eval of password=hunter2secretvalue here' },
          locations: [{ physicalLocation: {
            artifactLocation: { uri: 'src/app.js' },
            region: { startLine: 7, snippet: { text: 'AKIAIOSFODNN7EXAMPLE' } },
          } }],
        },
        {
          ruleId: 'js/code-injection',
          message: { text: 'duplicate from second tool shape' },
          locations: [{ physicalLocation: {
            artifactLocation: { uri: './src/app.js' },
            region: { startLine: 7 },
          } }],
          suppressions: [{ kind: 'external', status: 'accepted' }],
        },
        {
          ruleId: 'escape',
          message: { text: 'outside' },
          locations: [{ physicalLocation: {
            artifactLocation: { uri: '../../etc/passwd' },
            region: { startLine: 1 },
          } }],
        },
      ],
    }],
  };
  const parsed = leadsFromSarif(hostile, { root: '/repo' });
  const leads = dedupeLeads(parsed.leads);
  const checks = [
    ['hostile SARIF: escaping path dropped, counted', parsed.dropped.length === 1],
    ['dedupe CWE+sink merges twins', leads.length === 1 &&
      leads[0].cwe === 'CWE-94' && leads[0].state === 'untriaged'],
    ['secret in message redacted, snippet never emitted',
      !JSON.stringify(leads).includes('hunter2') &&
      !JSON.stringify(leads).includes('AKIA')],
    ['bidi stripped from tool name', !CONTROL_OR_BIDI.test(leads[0].tool)],
    ['canary silence is broken, not clean',
      !canaryVerdict([], { file: '.loupe/canary/canary.js' }).ok &&
      canaryVerdict(leads, { file: 'src/app.js', cwe: 'CWE-94' }).ok],
    ['gate: refuted never gates, confirmed MEDIUM+ gates',
      gateFindings({ version: 1, findings: [{
        id: 'F-1', severity: 'HIGH', verdict: 'refuted',
      }] }).exitCode === 0 &&
      gateFindings({ version: 1, findings: [{
        id: 'F-2', severity: 'MEDIUM', verdict: 'confirmed',
      }] }).exitCode === 1],
    ['controls validator rejects a bad registry',
      validateControls({ version: 1, controls: [{ id: 'x' }] }).length > 0],
    ['no scanner evidence is a not_inspected note',
      Boolean(ingest(process.cwd(), []).coverage)],
  ];
  const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
  if (failed.length) {
    console.error('scanner-leads self-test FAILED: ' + failed.join('; '));
    return 1;
  }
  console.log('scanner-leads self-test: ok (' + checks.length + ' checks)');
  return 0;
}

const USAGE = 'usage: node scripts/scanner-leads.js ' +
  'ingest|detect|config-audit|canary|canary-fixture|controls|gate ' +
  '[--root .] | --self-test (see docs/scanner-leads-fp-loop.md)';

// A symlinked --root is refused (64) by every scanner-leads
// root command (ingest/detect/config-audit/canary-fixture/
// canary/controls), like the other checkers: following it
// inspects a tree the caller did not name (detect used to
// follow the link and exit 10). The shared lib
// symlinkedRoot judges every existing component however
// it is spelled (link, link/, link/., link/sub,
// link/sub/..). Pass the real directory as --root. The
// RAW spelling is judged before path.resolve: resolving
// first lexically cancels link/../real and launders the
// link, gating a clean tree the caller did not name
// (PR #19 r4 MUST 1).
function assertRootDirectory(root) {
  if (symlinkedRoot(root)) {
    throw new Error('--root is a symlink; refusing to follow ' +
      'it (pass the real directory): ' + root);
  }
  const stat = fs.lstatSync(root);
  if (!stat.isDirectory()) {
    throw new Error('--root is not a directory: ' + root);
  }
}

const COMMAND_USAGE = {
  ingest: 'usage: node scripts/scanner-leads.js ingest --root . ' +
    '[--sarif <file.sarif> ...] [--out .loupe/scanner-leads.json] ' +
    '[--allow-no-evidence] [--force]',
  detect: 'usage: node scripts/scanner-leads.js detect --root .',
  'config-audit':
    'usage: node scripts/scanner-leads.js config-audit --root .',
  canary: 'usage: node scripts/scanner-leads.js canary ' +
    '--sarif <file.sarif> --expect-file <repo/path> ' +
    '[--expect-cwe CWE-89] [--expect-rule <substr>]',
  'canary-fixture':
    'usage: node scripts/scanner-leads.js canary-fixture ' +
    '--root . [--out .loupe/canary] [--force]',
  controls: 'usage: node scripts/scanner-leads.js controls ' +
    'validate --root . [--file .loupe/controls.json]',
  gate: 'usage: node scripts/scanner-leads.js gate ' +
    '<findings.json> [--root <repo>] [--min-severity MEDIUM] ' +
    '[--fail-on-unclear] [--allow-incomplete]',
};
function main(argv) {
  // <command> --help names that command's usage (exit 0),
  // not the generic "--help takes no other arguments".
  const rawArgs = argv.slice(2);
  if (rawArgs.length === 2 && rawArgs[1] === '--help' &&
      Object.hasOwn(COMMAND_USAGE, rawArgs[0])) {
    console.log(COMMAND_USAGE[rawArgs[0]]);
    return 0;
  }
  const gated = cliGate(argv.slice(2), {
    valueFlags: ['--root', '--out', '--sarif', '--expect-file',
      '--expect-cwe', '--expect-rule', '--file', '--min-severity'],
    boolFlags: ['--allow-no-evidence', '--force', '--fail-on-unclear',
      '--allow-incomplete'],
    repeatable: ['--sarif'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  if (gated.args.length === 1 && gated.args[0] === '--self-test') {
    return selfTest();
  }
  const command = gated.args[0];
  const rest = gated.args;
  try {
    if (command === 'ingest' || command === 'detect' ||
        command === 'config-audit' || command === 'canary-fixture') {
      const commandFlags = {
        ingest: [new Set(['root', 'out']),
          new Set(['allow-no-evidence', 'force']), new Set(['sarif'])],
        detect: [new Set(['root']), new Set(), new Set()],
        'config-audit': [new Set(['root']), new Set(), new Set()],
        'canary-fixture': [new Set(['root', 'out']),
          new Set(['force']), new Set()],
      }[command];
      const args = parseFlags(rest, 1, ...commandFlags);
      if (args._.length) throw new Error('unexpected argument (redacted)');
      assertRootDirectory(args.root || '.');
      const root = path.resolve(args.root || '.');
      if (command === 'detect') {
        const evidence = discoverSarif(root);
        const scanners = detectScanners();
        const report = {
          scannersInstalled: scanners,
          evidenceFiles: evidence.map((file) =>
            path.relative(root, file).split(path.sep).join('/')),
          note: 'Report-only: Loupe never installs or runs a scanner. ' +
            'Produce SARIF with your own CI/tooling into ' +
            'scanner-evidence/, then ingest it as leads.',
        };
        if (!evidence.length) {
          report.coverage = { not_inspected: [{
            scope: 'scanner-evidence',
            reason: 'no scanner SARIF present; scanner coverage did ' +
              'not happen (note, not a blocker, not clean)',
          }] };
        }
        console.log(JSON.stringify(report, null, 2));
        return evidence.length ? 0 : 10;
      }
      if (command === 'config-audit') {
        const audit = auditScannerConfigs(root);
        console.log(JSON.stringify(audit, null, 2));
        // A named not-inspected gap is incomplete, never clean:
        // configs outside the audited list were not looked at.
        if (audit.findings.some((finding) => finding.broad)) return 1;
        return audit.notInspected.length ? 10 : 0;
      }
      if (command === 'canary-fixture') {
        const out = path.resolve(root, args.out || path.join('.loupe', 'canary'));
        if (!inside(root, out) ||
            path.relative(root, out).split(path.sep)[0] !== '.loupe') {
          throw new Error('canary fixture must stay under .loupe/ ' +
            '(known-bad code is never written into the source tree)');
        }
        assertNoSymlinkDirs(root, path.join(out, 'canary.js'));
        if (fs.existsSync(out) && !args.force) {
          throw new Error(out + ' already exists (pass --force to overwrite)');
        }
        for (const [name, content] of Object.entries(CANARY_FILES)) {
          writeGuarded(path.join(out, name), content,
            { force: true, root, dirMode: 0o700 });
        }
        console.log('canary fixture written: ' + out +
          ' (known-bad; run your scanner over it, verify with the canary ' +
          'command, then delete it — never commit it)');
        return 0;
      }
      const sarifFiles = args.sarif
        ? args.sarif.map((file) => path.resolve(file))
        : discoverSarif(root);
      const report = ingest(root, sarifFiles);
      const serialized = JSON.stringify(report, null, 2) + '\n';
      if (args.out) {
        const out = path.resolve(root, args.out);
        if (!inside(root, out) ||
            path.relative(root, out).split(path.sep)[0] !== '.loupe') {
          throw new Error('--out must stay under .loupe/ (leads can carry ' +
            'sensitive locations; keep them private like the baseline)');
        }
        assertNoSymlinkDirs(root, out);
        if (fs.existsSync(out) && !args.force) {
          throw new Error(out + ' already exists (pass --force to overwrite)');
        }
        writeGuarded(out, serialized,
          { force: true, root, dirMode: 0o700 });
        console.log('scanner leads written: ' + out + ' (' +
          report.leads.length + ' leads, ' + report.dropped.length +
          ' dropped)');
      } else {
        process.stdout.write(serialized);
      }
      if (report.scannerConfigAudit.findings
          .some((finding) => finding.broad)) return 1;
      // Cap flooding (config discovery/findings, SARIF files)
      // is incomplete, never silent 0 — --allow-no-evidence
      // waives only the no-evidence note.
      if ((report.scannerConfigAudit.gaps || []).length ||
          sarifFiles.truncated) return 10;
      if (!sarifFiles.length) return args['allow-no-evidence'] ? 0 : 10;
      // Dropped/malformed/truncated evidence is incomplete.
      return report.dropped.some((entry) => entry.incomplete) ? 10 : 0;
    }
    if (command === 'canary') {
      const args = parseFlags(rest, 1,
        new Set(['sarif', 'expect-file', 'expect-cwe', 'expect-rule', 'root']),
        new Set());
      if (args._.length || !args.sarif || !args['expect-file']) {
        throw new Error('usage: scanner-leads.js canary --sarif <file> ' +
          '--expect-file <repo/path> [--expect-cwe CWE-94] [--expect-rule <substr>]');
      }
      if (!isRepoRelativePath(args['expect-file'])) {
        throw new Error('--expect-file must be a canonical repo-relative path');
      }
      if (args['expect-cwe'] && !CWE_ID.test(args['expect-cwe'])) {
        throw new Error('--expect-cwe must be a CWE-<n> id');
      }
      assertRootDirectory(args.root || '.');
      const root = path.resolve(args.root || '.');
      const parsed = leadsFromSarif(
        loadSarifFile(path.resolve(args.sarif)), { root });
      const verdict = canaryVerdict(dedupeLeads(parsed.leads), {
        file: args['expect-file'],
        cwe: args['expect-cwe'],
        rule: args['expect-rule'],
      });
      console.log(JSON.stringify({
        canary: verdict.ok ? 'detected' : 'NOT DETECTED',
        expectFile: args['expect-file'],
        matched: verdict.matched.map((lead) => lead.leadId),
        note: verdict.ok
          ? 'scanner saw the known-bad fixture'
          : 'scanner reported nothing at the canary: broken config/scope, ' +
            'not a clean result',
      }, null, 2));
      if (!verdict.ok) return 1;
      return parsed.dropped.some((entry) => entry.incomplete) ? 10 : 0;
    }
    if (command === 'controls') {
      const args = parseFlags(rest, 1,
        new Set(['root', 'file']), new Set());
      if (args._.length !== 1 || args._[0] !== 'validate') {
        throw new Error('usage: scanner-leads.js controls validate ' +
          '--root . [--file .loupe/controls.json]');
      }
      assertRootDirectory(args.root || '.');
      const root = path.resolve(args.root || '.');
      const file = path.resolve(root, args.file ||
        path.join('.loupe', 'controls.json'));
      let doc;
      try {
        const stat = fs.lstatSync(file);
        if (!stat.isFile()) throw new Error('not a regular file');
        if (stat.size > MAX_SARIF_BYTES) throw new Error('registry too large');
        doc = parseJsonStrict(fs.readFileSync(file, 'utf8'));
      } catch (error) {
        if (error.code === 'ENOENT') {
          console.error(file + ': ' + error.message +
            ' (no controls registry: hunters have no known-control list ' +
            'to consult — a coverage note, recorded by the audit)');
          return 10;
        }
        // Present but malformed/unreadable is invalid input (64),
        // not a coverage note.
        console.error(file + ': ' + error.message);
        return 64;
      }
      const errors = validateControls(doc);
      if (errors.length) {
        for (const error of errors.slice(0, 50)) console.error(file + ': ' + error);
        return 64;
      }
      const stale = checkControls(root, doc);
      if (doc.controls.length === 0) {
        console.log(JSON.stringify({
          controls: 0, stale,
          note: 'empty controls registry: zero controls inspected ' +
            'is incomplete, not clean',
        }, null, 2));
        return 10;
      }
      console.log(JSON.stringify({
        controls: doc.controls.length, stale,
        note: 'hunters consult this registry before filing or refuting; ' +
          'a cited control still needs its file:line on the traced path',
      }, null, 2));
      return stale.length ? 10 : 0;
    }
    if (command === 'gate') {
      const args = parseFlags(rest, 1,
        new Set(['min-severity', 'root']),
        new Set(['fail-on-unclear', 'allow-incomplete']));
      if (args._.length !== 1) {
        throw new Error('usage: scanner-leads.js gate <findings.json> ' +
          '[--root <repo>] [--min-severity MEDIUM] ' +
          '[--fail-on-unclear] [--allow-incomplete]');
      }
      const minSeverity = (args['min-severity'] || 'MEDIUM').toUpperCase();
      if (!SEVERITIES.has(minSeverity)) {
        throw new Error('--min-severity must be one of ' +
          [...SEVERITIES].join(', '));
      }
      const { doc, errors } = loadFindings(args._[0]);
      if (errors.length) {
        for (const error of errors.slice(0, 50)) {
          console.error(args._[0] + ': ' + error);
        }
        return 64;
      }
      let pathsVerified = false;
      if (args.root) {
        assertRootDirectory(args.root);
        const root = path.resolve(args.root);
        const pathProblems = reviewedPathProblems(doc, root);
        if (pathProblems.length) {
          for (const problem of pathProblems.slice(0, 50)) {
            console.error(args._[0] + ': ' + problem);
          }
          return 64;
        }
        pathsVerified = true;
      }
      const gate = gateFindings(doc, {
        minSeverity,
        failOnUnclear: args['fail-on-unclear'],
        allowIncomplete: args['allow-incomplete'],
        pathsVerified,
      });
      console.log(JSON.stringify({
        gate: gate.exitCode === 1 ? 'tripped'
          : gate.exitCode === 10 ? 'incomplete' : 'clean',
        minSeverity, tripped: gate.tripped, unclear: gate.unclear,
        unchecked: gate.unchecked,
        incomplete: gate.incomplete,
      }, null, 2));
      return gate.exitCode;
    }
    console.error(USAGE);
    return 64;
  } catch (error) {
    console.error(error.message);
    return 64;
  }
}

if (require.main === module) process.exitCode = main(process.argv);

module.exports = {
  sanitizeText, normalizeUri, cweFromRule, leadsFromSarif, dedupeLeads,
  discoverSarif, detectScanners, auditScannerConfigs, validateControls,
  checkControls, canaryVerdict, gateFindings, ingest, CANARY_FILES,
  isBroadPattern, isBroadLine,
  KNOWN_SCANNERS, TRIAGE_STATES, main,
};
