#!/usr/bin/env node
// Loupe PR status comment (review loader). Uses gh CLI.
//
//   node scripts/pr-status.js start <pr> [--round N]
//   node scripts/pr-status.js stage <pr> source|evidence|finding [--round N]
//   node scripts/pr-status.js complete <pr> --findings N [--review-url URL] [--round N]
//   node scripts/pr-status.js fail <pr> [--message "..."] [--round N]

const { spawnSync } = require('child_process');
const { cliGate } = require('./lib');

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

const MARKER = '<!-- loupe:status -->';
const MARK_URL =
  'https://raw.githubusercontent.com/heyshahrukh007/loupe/main/assets/loupe-mark.svg';
const MARK_ANIMATED_URL =
  'https://raw.githubusercontent.com/heyshahrukh007/loupe/main/assets/loupe-mark-animated.svg';
/** Display size in GitHub comments — badge, not hero (~avatar-sm). */
const MARK_PX = 28;

const STAGES = ['source', 'evidence', 'finding'];
const MAX_COUNT = 1000000;
const MAX_MESSAGE_CHARS = 500;
const MAX_REVIEW_URL_CHARS = 2000;

// Operator-supplied --message/--review-url land in a GitHub comment
// body: bound them and strip anything that could forge Loupe's
// status marker or break out of the one-line chrome (newlines,
// HTML comments, control/bidi characters). The marker is how the
// next round finds and PATCHes this comment, so a second marker
// smuggled in a message must never survive into the body.
function sanitizeInline(value, maxChars) {
  return String(value == null ? '' : value)
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<!--|-->/g, ' ')
    .replace(/loupe:status/gi, 'loupe-status')
    .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxChars);
}

// A review URL lands verbatim in a public GitHub comment, so a
// credential riding in it (userinfo, ?token=..., #access_token=)
// would be published. Credential-bearing URLs are invalid usage
// on the CLI path and redacted on the direct-build path.
// Credential names match by component/suffix, not only exactly:
// oauth_token, x-api-key, secret_key, access_key, bearer_token,
// personal_access_token and sessionId are all credentials, as is
// any *_token/*_secret/*_key/session_* name, and any name with
// an auth/session/token component (auth_code, user_auth,
// session_cookie). Cookie names (cookie, cookies, set-cookie)
// are credentials too: a cookie value in a public comment is a
// session credential whatever it is called, as are pin/pin_code,
// pat/access_pat (personal access token), magic_link (a login
// link), ticket and assertion (auth ticket / SAML assertion).
// Bare code, sid and sig also refuse (OAuth code, session id,
// signature): rename a benign parameter rather than publish it.
// One-time / recovery credentials refuse in every spelling:
// totp, mfa_code, recovery_code, backup_code (and their
// camelCase/fused forms), plus fused authkey/sessionkey.
// The fused one-time-code spellings refuse too (authcode,
// totpcode, verificationcode, logincode, resetcode,
// securitycode, accesscode, passcode), as do passphrase,
// seed_phrase, mnemonic, csrf, xsrf, saml_response, 2fa,
// two_factor_code, backup_codes, recovery_codes, user_pass
// and bare pass. A secret-shaped VALUE (JWT, sk-live-...,
// ghp_..., AKIA..., and the other live-key shapes) refuses
// under any name, benign included (?page=<jwt>,
// #page=sk-live-...): the name being innocent does not make
// publishing the value safe.
// Benign look-alikes stay valid: page, author, monkey,
// keyboard, secretary (fused words, not components), and
// recovery_page / backup_status / code_review (a recovery,
// backup or code word beside a non-credential word).
// Query pairs split on ';' as well as '&' (?a=1;token=... is a
// credential pair, not a value of a), for validation and for
// redaction alike; an encoded %3B is a value, not a separator.
// Matrix parameters and path pairs publish the same way:
// /review;token=... (matrix), /token/... (a credential name
// segment followed by its value segment), /token=... and
// /token:... segment pairs, and the same shapes in a
// fragment path (#/token/..., #review;token=...) are
// invalid on the CLI path and redacted on the direct-build
// path. Bare refresh is a credential name too (the refresh
// token shorthand, beside refresh_token). A credential
// nested in a benign value (?redirect=https://x/?token=...,
// ?next=/token/..., ?x=token%3D..., ;token%3D...,
// ?token%3D...), an encoded name (?x=%74oken=...), a
// JSON-shaped pair (?data={"token":"..."}, raw or
// encoded), and an auth-scheme value (?x=Bearer%20...,
// ?x=Bearer+...) are invalid/redacted the same way;
// benign look-alikes
// (page, author, cheap, recovery_page, code_review) and
// benign matrix/path pairs (/review;page=1, /page/1) stay
// valid.
const CREDENTIAL_PARAM =
  /^(access[-_]?token|api[-_]?key|api[-_]?secret|assertion|auth|auth[-_]?token|authorization|awsaccesskeyid|bearer|client[-_]?secret|code|code[-_]?verifier|cookie|cookies|credential|credentials|id[-_]?token|jwt|key|magic[-_]?link|otp|otp[-_]?code|passwd|totp|mfa[-_]?code|recovery[-_]?codes?|backup[-_]?codes?|authkey|sessionkey|password|pat|pin|private|private[-_]?key|private[-_]?token|pwd|refresh[-_]?token|refresh|secret|session|session[-_]?token|set[-_]?cookie|sid|sig|signature|ticket|token|x-amz-credential|x-amz-security-token|x-amz-signature|x-goog-credential|x-goog-signature|authcode|totpcode|verificationcode|logincode|resetcode|securitycode|accesscode|passcode|passphrase|seed[-_]?phrase|mnemonic|csrf|xsrf|saml[-_]?response|2fa|two[-_]?factor(?:[-_]?code)?|user[-_]?pass|pass)$/i;
const CREDENTIAL_COMPONENTS = new Set([
  'token', 'tokens', 'secret', 'secrets', 'password',
  'passwords', 'passwd', 'pwd', 'credential', 'credentials',
  'session', 'bearer', 'jwt', 'otp', 'totp', 'mfa',
  'signature', 'sig',
  'auth', 'authorization', 'cookie', 'cookies', 'pin', 'pat',
  'ticket', 'assertion', 'csrf', 'xsrf', 'mnemonic',
  'passphrase', 'passcode', '2fa',
]);
// Live-key value shapes, whatever the parameter is called.
// Deliberately the well-known prefixed shapes (plus JWT),
// not generic entropy: a benign slug or id must stay valid.
const SECRET_VALUE =
  /(?:\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b|\b(?:sk|rk)[-_](?:live|test)[-_][A-Za-z0-9_-]{8,}\b|\bsk-ant-[A-Za-z0-9_-]{20,}\b|\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bglpat-[A-Za-z0-9_-]{20,}\b|\bnpm_[A-Za-z0-9]{20,}\b|\bpypi-[A-Za-z0-9_-]{20,}\b|\bhf_[A-Za-z0-9]{16,}\b|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b)/;
function isSecretShapedValue(value) {
  let text = String(value == null ? '' : value);
  // Percent-encoding must not launder the shape
  // (?page=%73k-live-...): decode (twice, for double
  // encoding) before matching, keeping the raw spelling
  // in the candidate set as well.
  const candidates = [text];
  for (let round = 0; round < 2; round += 1) {
    try {
      text = decodeURIComponent(text.replace(/\+/g, ' '));
    } catch (_) { break; }
    candidates.push(text);
  }
  return candidates.some((candidate) =>
    SECRET_VALUE.test(candidate));
}
// Decode repeatedly (bounded): a double-encoded name
// (?x=%2574oken=...) is the credential name it decodes
// to, exactly like the single-encoded spelling.
function decodeRepeatedly(value) {
  let decoded = String(value == null ? '' : value);
  for (let round = 0; round < 3; round += 1) {
    try {
      const next = decodeURIComponent(
        decoded.replace(/\+/g, ' '));
      if (next === decoded) break;
      decoded = next;
    } catch (_) { break; }
  }
  return decoded;
}
function isCredentialParamName(key) {
  const decoded = decodeRepeatedly(key);
  if (CREDENTIAL_PARAM.test(decoded)) return true;
  const parts = decoded
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (!parts.length) return false;
  // Benign session compounds name meeting artefacts, not
  // a session credential: session-notes / session-note /
  // session-summary / session-minutes / session-agenda /
  // session-recap / session-transcript stay valid, while
  // session, session_id and session_cookie refuse above
  // and below.
  if (parts.length === 2 && parts[0] === 'session' &&
      ['notes', 'note', 'summary', 'minutes', 'agenda',
        'recap', 'transcript'].includes(parts[1])) {
    return false;
  }
  if (parts.some((part) => CREDENTIAL_COMPONENTS.has(part))) {
    return true;
  }
  // *_key / key_* (secret_key, access_key, x-api-key, apiKey):
  // a lone "key" is already exact-matched above, and fused
  // look-alikes (monkey, keyboard) are one component, not key.
  if (parts.length > 1 && parts.includes('key')) return true;
  // <qualifier>_code(s): verification/reset/security/access/
  // login/auth/totp/mfa/otp/recovery/backup code, and the
  // plural backup_codes / recovery_codes. code_review has
  // no credential qualifier and stays benign, as do
  // recovery_page and backup_status (no code word at all).
  if ((parts.includes('code') || parts.includes('codes')) &&
      parts.some((part) =>
        ['oauth', 'auth', 'access', 'verification', 'otp',
          'totp', 'mfa', 'recovery', 'backup', 'login',
          'reset', 'security', 'pass', 'factor']
          .includes(part))) return true;
  // Consecutive credential pairs where neither word alone
  // is one: magic_link (login link), seed_phrase (wallet
  // seed), saml_response, two_factor, user_pass. A trailing
  // pass component (login_pass, admin_pass) is a password
  // abbreviation; bare pass is exact-matched above.
  const PAIRS = [['magic', 'link'], ['seed', 'phrase'],
    ['saml', 'response'], ['saml', 'assertion'],
    ['two', 'factor'], ['user', 'pass']];
  if (parts.some((part, at) => PAIRS.some(([first, second]) =>
      part === first && parts[at + 1] === second))) return true;
  if (parts.length > 1 && parts[parts.length - 1] === 'pass') {
    return true;
  }
  // Fused suffix spellings with no separator (accesstoken,
  // clientsecret, sessionid, apikey, authcode, totpcode,
  // verificationcode, logincode, resetcode, securitycode,
  // accesscode, passcode, passphrase, seedphrase,
  // samlresponse, twofactorcode, backupcodes,
  // recoverycodes, userpass): suffix, not substring, so
  // secretary/author/monkey stay benign.
  const joined = parts.join('');
  return /(?:token|tokens|secret|secrets|password|passwd|credential|credentials|sessionid|apikey|secretkey|accesskey|privatekey|cookie|cookies|pincode|magiclink|ticket|assertion|totp|mfacode|recoverycodes?|backupcodes?|authkey|sessionkey|authcode|totpcode|verificationcode|logincode|resetcode|securitycode|accesscode|passcode|passphrase|seedphrase|mnemonic|csrf|xsrf|samlresponse|twofactorcode|userpass)$/
    .test(joined) || joined === 'pass' || joined === '2fa';
}
// Raw pair text split on '&' and ';', separators preserved so
// redaction rewrites only the credential values in place.
function paramPairs(text) {
  return String(text || '').split(/([&;])/);
}
// A credential nested inside a benign parameter's value
// publishes exactly like a top-level pair:
// ?redirect=https://x.example/?token=<value>,
// ?next=/token/<value>, ?x=token%3D<value> (encoded
// separator), ?token%3D<value> (the pair itself encoded).
// The scanner matches a credential name at a pair/path
// boundary (start, ? & # ; / =, or their %3F/%26/%3B/%2F
// encodings) followed by a separator (=, :, /, %3D,
// %253D, %3A) and a value. Fused look-alikes never match:
// monkey/keyboard/tokenizer are not credential names.
// Encoding the name itself (?x=%74oken=<value>), wrapping
// the pair as JSON (?data={"token":"<value>"}, raw or
// percent-encoded), or writing it as an auth scheme
// (?x=Bearer%20<value>, ?x=Bearer+<value>) publishes the
// same credential: the name may carry %XX letters (decoded
// before the credential check), a quoted name may take a
// quoted colon separator, and a space/+ separator counts
// exactly like = for a credential name.
const NESTED_CREDENTIAL =
  /(^|[?&#;/={\[,"']|%3F|%26|%3B|%2F|%3D|%7B|%5B|%2C|%22|%27|%20|%09|%0A|%0D|%0C|%0B|\+)((?:[A-Za-z]|%[0-9A-Fa-f]{2})(?:[A-Za-z0-9_-]|%[0-9A-Fa-f]{2})*)((?:(?:%22|"|%27|')?\s*(?:=|%3D|%253D|:|%3A|%20|%09|%0A|%0D|%0C|%0B|%2520|%2509|\+)\s*(?:%22|"|%27|')?)|\/)([^&#;\s]*)/gi;
// Auth-scheme names are credentials in nested position
// (Bearer/Basic/Digest <value>) even though a bare
// ?basic=1 parameter is benign.
const isNestedCredentialName = (found) => {
  const name = found[2];
  if (isCredentialParamName(name)) return true;
  // Scheme syntax only: Basic/Digest <value> (space or +
  // separator), never a ?basic=1 parameter.
  if (!/(?:%20|%09|%0A|%0D|%0C|%0B|%2520|%2509|\+)/i
      .test(found[3])) return false;
  const decoded = decodeRepeatedly(name);
  return /^(?:bearer|basic|digest)$/i.test(decoded);
};
const nestedSegment = (found) => (found[3] === '/'
  ? found[4].split('/')[0] : found[4])
  .split(/%26|%3F|%22|"|%27|'|%7D|}|%5D|\]/i)[0];
function nestedCredentialIn(text) {
  const value = String(text || '');
  NESTED_CREDENTIAL.lastIndex = 0;
  let found;
  while ((found = NESTED_CREDENTIAL.exec(value)) !== null) {
    const segment = nestedSegment(found);
    if (segment && isNestedCredentialName(found)) {
      return true;
    }
    // A benign outer pair (?next=/token/<value>,
    // ?redirect=https://x/?token=<value>) must not
    // swallow the nested pair inside its value: resume
    // scanning just past its name and separator.
    NESTED_CREDENTIAL.lastIndex = found.index +
      found[1].length + found[2].length;
  }
  return false;
}
function redactNestedCredential(text) {
  const value = String(text || '');
  let out = '';
  let pos = 0;
  NESTED_CREDENTIAL.lastIndex = 0;
  let found;
  while ((found = NESTED_CREDENTIAL.exec(value)) !== null) {
    const headEnd = found.index + found[1].length +
      found[2].length + found[3].length;
    const segment = nestedSegment(found);
    if (!segment || !isNestedCredentialName(found)) {
      out += value.slice(pos, headEnd);
      pos = headEnd;
      // Rescan from the separator so it can bound a
      // nested pair (?x=token%3D<value>); pos already
      // past it, so it is not echoed twice.
      NESTED_CREDENTIAL.lastIndex =
        headEnd - found[3].length;
      continue;
    }
    out += value.slice(pos, headEnd) + 'REDACTED';
    // Keep (and rescan) any tail past the redacted
    // segment: /token/<value>/x, token%3D<value>%26page=1.
    pos = headEnd + segment.length;
    NESTED_CREDENTIAL.lastIndex = pos;
  }
  return out + value.slice(pos);
}
function hasCredentialParams(text) {
  return paramPairs(text).some((chunk, at) =>
    at % 2 === 0 && chunk !== '' &&
    (isCredentialParamName(chunk.split(/[=:]/)[0]) ||
      // Nested/encoded credential inside the value (or
      // the chunk itself is an encoded pair).
      nestedCredentialIn(chunk) ||
      // Secret-shaped value under a benign name, or a bare
      // secret-shaped chunk with no name at all.
      isSecretShapedValue(chunk)));
}
function redactParams(text) {
  return paramPairs(text).map((chunk, at) => {
    if (at % 2 === 1 || chunk === '') return chunk;
    const pair = /^([^=:]+)([=:])/.exec(chunk);
    const key = pair ? pair[1] : chunk;
    // A secret-shaped key is itself the credential: redact
    // the whole chunk rather than echoing the key.
    if (isSecretShapedValue(key)) return 'REDACTED';
    if (pair && isCredentialParamName(key)) {
      return key + pair[2] + 'REDACTED';
    }
    // Nested/encoded credential: redact only the nested
    // value, keeping the benign outer pair
    // (?x=token%3DREDACTED, ?next=/token/REDACTED).
    // An encoded pair with no plain separator
    // (?token%3D<value>) lands here too, so the value
    // never survives inside the echoed key.
    if (nestedCredentialIn(chunk)) {
      return redactNestedCredential(chunk);
    }
    if (!isCredentialParamName(key) &&
        !isSecretShapedValue(chunk)) return chunk;
    return key + (pair ? pair[2] : '=') + 'REDACTED';
  }).join('');
}
// Matrix/path credential pairs: a segment may carry
// matrix pairs (review;token=...;page=1), be a pair
// itself (token=..., token:...), or be a credential
// name whose value is the next segment (token/...).
// Redaction rewrites only the credential values;
// validation is "redaction would change it". Benign
// segments and pairs pass through byte-identical.
function redactPathSegment(segment, prevCredentialName) {
  const parts = String(segment).split(';');
  let changed = false;
  const redactPair = (pair) => {
    const match = /^([^=:]+)([=:])/.exec(pair);
    const key = match ? match[1] : pair;
    if (isSecretShapedValue(key)) {
      changed = true;
      return 'REDACTED';
    }
    if (match && (isCredentialParamName(key) ||
        isSecretShapedValue(pair))) {
      changed = true;
      return key + match[2] + 'REDACTED';
    }
    if (!match && isSecretShapedValue(pair)) {
      changed = true;
      return 'REDACTED';
    }
    // Encoded matrix pair: ;token%3D<value> has no plain
    // separator, but decodes to the same credential pair.
    if (nestedCredentialIn(pair)) {
      changed = true;
      return redactNestedCredential(pair);
    }
    return pair;
  };
  let head = parts[0];
  if (prevCredentialName && head) {
    // The value segment of a /token/<value> pair; any
    // matrix pairs riding on it are judged below.
    if (head !== 'REDACTED') changed = true;
    head = 'REDACTED';
  } else if (head) {
    let decoded = head;
    try {
      decoded = decodeURIComponent(head);
    } catch (_) { /* keep the raw spelling */ }
    if (decoded !== head &&
        (decoded.includes('/') || decoded.includes('=')) &&
        redactPathname('/' + decoded) !== '/' + decoded) {
      // Encoded separator laundering (token%2F...,
      // token%3D...): the whole segment is the pair.
      changed = true;
      head = 'REDACTED';
    } else {
      head = redactPair(head);
    }
  }
  const matrix = parts.slice(1).map(redactPair);
  return { text: [head, ...matrix].join(';'), changed,
    headName: parts[0].split(/[=:]/)[0] };
}
function redactPathname(pathname) {
  let prevCredentialName = false;
  return String(pathname || '').split('/').map((segment) => {
    const result = redactPathSegment(
      segment, prevCredentialName);
    // A credential-name segment with no pair value of
    // its own takes the next segment as its value:
    // /token/<value>, /review/token/<value>/x.
    const head = segment.split(';')[0];
    prevCredentialName = Boolean(head) &&
      !/[=:]/.test(head) &&
      isCredentialParamName(head);
    return result.text;
  }).join('/');
}
function pathnameHasCredential(pathname) {
  return isSecretShapedValue(pathname) ||
    redactPathname(pathname) !== String(pathname || '');
}
// Fragment credentials ride in several shapes:
// #access_token=x, #/callback?access_token=x,
// #access_token:x, and a bare JWT fragment.
function fragmentParts(hash) {
  const raw = String(hash || '').replace(/^#/, '');
  const queryAt = raw.indexOf('?');
  return queryAt === -1
    ? { prefix: '', text: raw }
    : { prefix: raw.slice(0, queryAt + 1),
        text: raw.slice(queryAt + 1) };
}
function fragmentHasCredential(hash) {
  const raw = String(hash || '').replace(/^#/, '');
  // Bare secret-shaped fragment (a JWT, sk-live-..., ghp_...,
  // AKIA... with no parameter name), including one riding
  // in a fragment path segment (#/callback/<secret>), as
  // well as the pair-shaped forms.
  const pathPart = raw.split('?')[0];
  return isSecretShapedValue(raw) ||
    hasCredentialParams(fragmentParts(hash).text) ||
    // Fragment path/matrix pairs: #/token/..., #token/...,
    // #review;token=... publish like pathname pairs.
    ((pathPart.includes('/') || pathPart.includes(';')) &&
      pathnameHasCredential(
        pathPart.startsWith('/') ? pathPart : '/' + pathPart));
}
function isValidReviewUrl(value) {
  if (typeof value !== 'string' || !value ||
      value.length > MAX_REVIEW_URL_CHARS ||
      /[\s\u0000-\u001f\u007f<>]/.test(value)) return false;
  try {
    const url = new URL(value);
    if (url.username || url.password) return false;
    // A secret-shaped path segment, a matrix pair
    // (/review;token=...), or a path credential pair
    // (/token/...) publishes exactly like a query value,
    // so it refuses too.
    if (pathnameHasCredential(url.pathname)) return false;
    if (hasCredentialParams(url.search.replace(/^\?/, ''))) {
      return false;
    }
    if (fragmentHasCredential(url.hash)) return false;
    return url.protocol === 'https:' && Boolean(url.hostname);
  } catch (_) {
    return false;
  }
}

// Direct-build path (buildChrome/buildFindingsReviewBody bypass
// CLI validation): strip userinfo and redact credential query/
// fragment values instead of echoing them into the comment.
function redactReviewUrl(value) {
  try {
    const url = new URL(value);
    url.username = '';
    url.password = '';
    url.pathname = redactPathname(url.pathname);
    if (url.search) {
      url.search = '?' +
        redactParams(url.search.replace(/^\?/, ''));
    }
    if (fragmentHasCredential(url.hash)) {
      const raw = url.hash.replace(/^#/, '');
      const queryAt = raw.indexOf('?');
      const pathPart = queryAt === -1 ? raw
        : raw.slice(0, queryAt);
      if (pathPart.includes('/') || pathPart.includes(';')) {
        // Fragment path/matrix pairs redact like pathname
        // pairs, benign segments surviving; a query tail
        // (#/callback?access_token=...) redacts pair-wise.
        const hadSlash = pathPart.startsWith('/');
        const redactedPath = redactPathname(
          hadSlash ? pathPart : '/' + pathPart);
        url.hash = (hadSlash ? redactedPath
            : redactedPath.replace(/^\//, '')) +
          (queryAt === -1 ? ''
            : '?' + redactParams(raw.slice(queryAt + 1)));
      } else {
        const parts = fragmentParts(url.hash);
        // Pair-shaped fragments redact pair by pair (benign
        // pairs survive); a bare secret-shaped fragment has
        // no pair to keep, so the whole fragment redacts.
        url.hash = hasCredentialParams(parts.text)
          ? parts.prefix + redactParams(parts.text)
          : 'REDACTED';
      }
    }
    return url.href;
  } catch (_) {
    return value;
  }
}

// A PR positional is handed to `gh pr view <pr>`: a value like
// -Rvictim/repo is parsed by gh as its --repo flag and redirects
// every later write to another repository. Only a plain PR number
// or a canonical github.com pull URL is accepted; anything
// starting with '-' (or any other shape) is invalid usage (64),
// never passed through.
function isValidPrArg(value) {
  if (typeof value !== 'string' || !value || value.startsWith('-')) {
    return false;
  }
  if (/^[1-9]\d{0,8}$/.test(value)) return true;
  const url = /^https:\/\/github\.com\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/pull\/([1-9]\d{0,8})\/?$/
    .exec(value);
  return Boolean(url) && !url[1].includes('..') && !url[2].includes('..');
}

// The gh view payload decides where the write lands
// (repos/<owner>/<repo>/pulls/<n>/...), so it is validated as
// strictly as the CLI arg: the URL must be an anchored
// https://github.com/<owner>/<repo>/pull/<n> (an unanchored
// match let evilgithub.com/victim/repo/pull/9 pose as GitHub;
// no enterprise host is supported anywhere in this CLI, so any
// other host fails closed), the URL number must equal
// view.number, and both must equal what the operator asked
// for (number, or owner/repo/number for a URL arg). Anything
// else is invalid (64) before any write.
function invalidPrView(message) {
  const error = new Error(message);
  error.exitCode = 64;
  return error;
}
const PR_VIEW_URL = /^https:\/\/github\.com\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/pull\/([1-9]\d{0,8})\/?$/;
function parsePrView(view, requestedPr) {
  if (!view || typeof view !== 'object' || Array.isArray(view) ||
      !Number.isInteger(view.number) || view.number < 1 ||
      view.number > 999999999 || typeof view.url !== 'string') {
    throw invalidPrView('gh pr view returned a malformed payload; ' +
      'refusing to write');
  }
  const match = PR_VIEW_URL.exec(view.url);
  if (!match || match[1].includes('..') || match[2].includes('..')) {
    throw invalidPrView('gh pr view URL is not a canonical ' +
      'github.com pull URL; refusing to write');
  }
  const owner = match[1];
  const repo = match[2];
  const number = Number(match[3]);
  if (number !== view.number) {
    throw invalidPrView('gh pr view number does not match its ' +
      'URL; refusing to write');
  }
  const requested = String(requestedPr);
  if (/^[1-9]\d{0,8}$/.test(requested)) {
    if (Number(requested) !== number) {
      throw invalidPrView('gh pr view resolved a different PR ' +
        'than requested; refusing to write');
    }
  } else {
    const want = PR_VIEW_URL.exec(requested);
    if (!want || Number(want[3]) !== number ||
        want[1].toLowerCase() !== owner.toLowerCase() ||
        want[2].toLowerCase() !== repo.toLowerCase()) {
      throw invalidPrView('gh pr view resolved a different PR ' +
        'than requested; refusing to write');
    }
  }
  return { owner, repo, number, url: view.url };
}

// A review posted without a validated commit_id lands on
// whatever head the PR has when GitHub processes it, not the
// head that was reviewed. Require a full SHA-1 (40 hex) or
// SHA-256 (64 hex) object id before posting.
function validatedHeadRefOid(view) {
  const oid = view && typeof view === 'object' ? view.headRefOid : null;
  if (typeof oid !== 'string' ||
      !(/^[0-9a-fA-F]{40}$/.test(oid) || /^[0-9a-fA-F]{64}$/.test(oid))) {
    throw invalidPrView('gh pr view headRefOid is not a full ' +
      'commit id; refusing to post a review without commit_id');
  }
  return oid.toLowerCase();
}

// Bounded count: a 400-digit --findings/--round must be invalid
// usage, not Infinity in the GitHub body.
function boundedCount(value) {
  if (!/^\d{1,7}$/.test(String(value))) return null;
  const parsed = Number(value);
  return parsed <= MAX_COUNT ? parsed : null;
}

function usage() {
  return [
    'Usage:',
    '  node scripts/pr-status.js start <pr> [--round N]',
    '  node scripts/pr-status.js stage <pr> source|evidence|finding [--round N]',
    '  node scripts/pr-status.js complete <pr> --findings N [--review-url URL] [--round N]',
    '  node scripts/pr-status.js fail <pr> [--message "..."] [--round N]',
    '',
    'Findings review (final):',
    '  node scripts/pr-review.js post <pr> --findings N [--round N] [--comments-file path.json]',
  ].join('\n');
}

// A fail --message lands in a public GitHub comment:
// @mentions would ping people, markdown links/images
// (inline and reference-style), bare/www autolinks and
// raw HTML would render operator-supplied markup. Neutralize
// all of them while keeping the text readable.
function sanitizeMessage(value, maxChars) {
  return sanitizeInline(value, maxChars)
    // Reference definitions first ([ref]: https://...), then
    // reference/image links ([click][ref], ![alt][], [click][]):
    // GitHub resolves them into links just like inline ones.
    .replace(/\[[^\]]+\]\s*:\s*(?:<[^>\s]+>|\S+)(?:\s+["'][^"']*["'])?/g,
      ' ')
    .replace(/!\[([^\]]*)\]\[[^\]]*\]/g, '$1')
    .replace(/\[([^\]]+)\]\[[^\]]*\]/g, '$1')
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/<\s*(https?:\/\/[^>\s]+)\s*>/gi, '$1')
    // Bare URLs and www. hosts autolink on GitHub; break the
    // scheme/host with a zero-width space so the text stays
    // readable but never renders as a link.
    .replace(/\b(https?):\/\//gi, '$1:\u200b//')
    .replace(/\bwww\./gi, 'www\u200b.')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/@(?=[A-Za-z0-9])/g, '@\u200b');
}

function stageLine(active) {
  const order = STAGES;
  const idx = order.indexOf(active);
  return order
    .map((name, i) => {
      const label = '`' + name.toUpperCase() + '`';
      if (idx < 0) return label;
      if (i < idx) return label;
      if (i === idx) return '**' + label + '**';
      return label;
    })
    .join(' → ');
}

function markImg(src) {
  // HTML width is the only reliable size control in GitHub comments.
  return (
    '<img src="' +
    src +
    '" width="' +
    MARK_PX +
    '" height="' +
    MARK_PX +
    '" alt="" />'
  );
}

/**
 * Compact PR chrome (UI): badge-sized mark + title/status on one line,
 * stages on the next, tagline as subtext. No hero heading / giant image.
 */
function buildChrome(opts) {
  const round = opts.round != null ? opts.round : 1;
  const stage = opts.stage || 'source';
  const reviewing = opts.state === 'reviewing' || !opts.state;
  const mark = reviewing ? MARK_ANIMATED_URL : MARK_URL;

  let headline;
  if (opts.state === 'complete') {
    // A non-numeric/absent findings count is unknown, never
    // "no findings": only an explicit integer 0 is clean.
    const parsed = opts.findings != null &&
        String(opts.findings).trim() !== ''
      ? Number(opts.findings) : NaN;
    const valid = Number.isInteger(parsed) && parsed >= 0 &&
      parsed <= MAX_COUNT;
    headline = !valid
      ? '**Loupe** · Complete — findings count unavailable · round ' +
        round
      : parsed === 0
        ? '**Loupe** · Complete — no findings · round ' + round
        : '**Loupe** · Complete — ' + parsed +
          ' issue(s) · round ' + round;
  } else if (opts.state === 'failed') {
    const message = sanitizeMessage(opts.message, MAX_MESSAGE_CHARS);
    headline =
      '**Loupe** · Failed' +
      (message ? ' — ' + message : '') +
      ' · round ' +
      round;
  } else {
    headline = '**Loupe** · Reviewing… · round ' + round;
  }

  const lines = [
    markImg(mark) + ' ' + headline,
    stageLine(
      opts.state === 'complete' || opts.state === 'failed' ? 'finding' : stage,
    ),
  ];
  if (opts.state === 'complete' && opts.reviewUrl) {
    const reviewUrl = sanitizeInline(
      redactReviewUrl(opts.reviewUrl), MAX_REVIEW_URL_CHARS);
    if (reviewUrl) lines.push(reviewUrl);
  }
  lines.push('<sub>Trace the path. Post only real issues.</sub>');
  return lines.join('\n\n');
}

function buildBody(opts) {
  return MARKER + '\n' + buildChrome(opts);
}

/** Final findings review body — same compact chrome (no status marker). */
function buildFindingsReviewBody(opts) {
  return buildChrome({
    state: 'complete',
    findings: opts.findings,
    round: opts.round,
    reviewUrl: opts.reviewUrl,
  });
}

// Shared with pr-review.js: one gh JSON runner (optional stdin
// input for api writes), so error/parse handling cannot drift.
function ghJson(args, input) {
  const result = spawnSync('gh', args, {
    encoding: 'utf8',
    input: input != null ? input : undefined,
  });
  if (result.status !== 0) {
    const err = (result.stderr || result.stdout || 'gh failed').trim();
    throw new Error(err);
  }
  const out = (result.stdout || '').trim();
  return out ? JSON.parse(out) : null;
}

function gh(args, input) {
  const result = spawnSync('gh', args, {
    encoding: 'utf8',
    input: input != null ? input : undefined,
  });
  if (result.status !== 0) {
    const err = (result.stderr || result.stdout || 'gh failed').trim();
    throw new Error(err);
  }
  return (result.stdout || '').trim();
}

function resolveRepoPr(pr) {
  if (!isValidPrArg(String(pr))) {
    throw invalidPrView('invalid PR argument (value redacted)');
  }
  const view = ghJson(['pr', 'view', String(pr), '--json', 'number,url']);
  // No fallback to the current repo when the URL does not
  // parse: that fallback wrote to a repo the view never named.
  return parsePrView(view, pr);
}

// Paginate: the status comment may sit past the first 100
// comments, and missing it posts a duplicate loader every round.
// Bounded at 100 pages; a full final page means the list was not
// fully read, which is an error, never a silent "not found".
function collectCommentPages(fetchPage, maxPages = 100) {
  const all = [];
  for (let page = 1; page <= maxPages; page += 1) {
    const batch = fetchPage(page) || [];
    if (!Array.isArray(batch)) {
      throw new Error('issue comments response is not an array');
    }
    all.push(...batch);
    if (batch.length < 100) return all;
  }
  throw new Error('issue comments exceed ' + maxPages +
    ' pages; status comment not searched completely');
}

function listIssueComments(owner, repo, number) {
  return collectCommentPages((page) => ghJson([
    'api',
    'repos/' + owner + '/' + repo + '/issues/' + number +
      '/comments?per_page=100&page=' + page,
  ]));
}

// The marker alone is forgeable by any commenter: a planted
// marker comment would be PATCHed (overwritten) instead of
// Loupe's own, and Loupe's real loader would duplicate. Require
// the full Loupe signature structure buildBody emits (marker at
// the start, Loupe headline) AND that the comment author is
// the posting identity. Fail closed when the identity is
// unknown (currentGhLogin null — app/installation tokens may
// not resolve /user): no comment is selected for PATCH, so a
// forged marker+signature can never be overwritten or block
// the real loader; upsertStatus creates Loupe's own comment
// instead (a duplicate loader is the lesser failure).
function findStatusComments(comments, expectedAuthor) {
  if (!expectedAuthor || !Array.isArray(comments)) return [];
  return comments.filter((c) =>
    Boolean(c) && typeof c === 'object' &&
    typeof c.body === 'string' &&
    c.body.startsWith(MARKER) &&
    c.body.includes('**Loupe**') &&
    Boolean(c.user) && typeof c.user === 'object' &&
    c.user.login === expectedAuthor);
}
function findStatusComment(comments, expectedAuthor) {
  return findStatusComments(comments, expectedAuthor)[0];
}

function currentGhLogin() {
  try {
    const login = gh(['api', 'user', '--jq', '.login']).trim();
    // Bot identities (github-actions[bot], <app>[bot]) are
    // legitimate posting authors: rejecting the [bot] suffix
    // made every round create a duplicate loader instead of
    // PATCHing Loupe's own.
    return /^[A-Za-z0-9][A-Za-z0-9-]*(\[bot\])?$/.test(login)
      ? login : null;
  } catch (_) {
    // App/installation tokens may not resolve /user; null
    // fails closed in findStatusComment (create own, never
    // PATCH a comment whose author cannot be verified).
    return null;
  }
}

// owner/repo/number and any comment id are interpolated into
// gh api paths: validate every one before interpolation, so a
// malformed view/comment payload (id: '../../x', owner with a
// slash) can never redirect the write to another endpoint.
function validatedApiParts(owner, repo, number) {
  const part = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
  if (typeof owner !== 'string' || !part.test(owner) ||
      owner.includes('..') ||
      typeof repo !== 'string' || !part.test(repo) ||
      repo.includes('..') ||
      !Number.isInteger(number) || number < 1 ||
      number > 999999999) {
    throw invalidPrView('owner/repo/number failed validation; ' +
      'refusing to interpolate them into a gh api path');
  }
  return { owner, repo, number };
}
function validatedCommentId(comment) {
  const id = comment && typeof comment === 'object'
    ? comment.id : null;
  if (!Number.isInteger(id) || id < 1) {
    throw invalidPrView('status comment id is not a positive ' +
      'integer; refusing to interpolate it into a gh api path');
  }
  return id;
}

// BREAKING behavior change (round 32): duplicate-loader
// cleanup after a successful PATCH is best-effort and no
// longer throws. Previously a malformed duplicate id blocked
// the PATCH itself, and a failed DELETE threw after the
// status comment had already been updated — reporting the
// round as failed when the loader was in fact current.
// Callers must now inspect result.cleanup.failed (and the
// CLI's cleanup field / stderr log): a failed entry means a
// duplicate own loader may still be on the PR and needs a
// later round or manual deletion. The PATCH/POST itself
// still throws on failure, and only own-author signature
// comments are ever deleted; foreign marker comments are
// untouched.
function upsertStatus(owner, repo, number, body) {
  validatedApiParts(owner, repo, number);
  const payload = JSON.stringify({ body });
  const own = findStatusComments(
    listIssueComments(owner, repo, number), currentGhLogin());
  const existing = own[0];
  if (existing) {
    validatedCommentId(existing);
    const updated = JSON.parse(
      gh(
        [
          'api',
          '-X',
          'PATCH',
          'repos/' + owner + '/' + repo + '/issues/comments/' + existing.id,
          '--input',
          '-',
        ],
        payload,
      ),
    );
    const cleanup = { deleted: [], failed: [] };
    for (const duplicate of own.slice(1)) {
      let duplicateId = null;
      try {
        duplicateId = validatedCommentId(duplicate);
        gh(['api', '-X', 'DELETE',
          'repos/' + owner + '/' + repo + '/issues/comments/' +
            duplicateId]);
        cleanup.deleted.push(duplicateId);
      } catch (error) {
        const failure = {
          id: duplicateId,
          error: String(error && error.message || error)
            .slice(0, 200),
        };
        cleanup.failed.push(failure);
        console.error('loupe pr-status: duplicate status ' +
          'comment cleanup failed' +
          (duplicateId === null
            ? ' (malformed duplicate id; not deleted)'
            : ' for comment ' + duplicateId) +
          ': ' + failure.error);
      }
    }
    return { id: updated.id, url: updated.html_url,
      created: false, cleanup };
  }
  const created = JSON.parse(
    gh(
      [
        'api',
        '-X',
        'POST',
        'repos/' + owner + '/' + repo + '/issues/' + number + '/comments',
        '--input',
        '-',
      ],
      payload,
    ),
  );
  return {
    id: created.id,
    url: created.html_url,
    created: true,
    cleanup: { deleted: [], failed: [] },
  };
}

function parseArgs(argv) {
  const raw = argv.slice(2);
  if (raw.length === 0) return { help: true };
  if (hasUnknownFlag(raw,
      ['--round', '--findings', '--review-url', '--message'])) {
    return { error: true, exitCode: 64 };
  }
  const gated = cliGate(raw, {
    valueFlags: ['--round', '--findings', '--review-url', '--message'],
  }, usage());
  if (gated.exitCode !== undefined) {
    // cliGate already printed the usage (help or the error plus
    // usage); main must not print it a second time.
    return gated.exitCode === 0
      ? { help: true, usagePrinted: true }
      : { error: true, exitCode: gated.exitCode, usagePrinted: true };
  }
  const args = gated.args;
  const cmd = args[0];
  const pr = args[1];
  const out = { cmd, pr, round: 1, stage: 'source', findings: 0, reviewUrl: '', message: '' };
  if (!['start', 'stage', 'complete', 'fail'].includes(cmd) ||
      !isValidPrArg(pr)) {
    return { error: true, exitCode: 64 };
  }
  // Numeric flags are validated as integers here: --findings abc
  // must be invalid usage (64), never NaN in the GitHub body.
  const nonNegativeInt = boundedCount;
  const seen = new Set();
  for (let i = 2; i < args.length; i++) {
    const a = args[i];
    if (a === '--round' || a === '--findings') {
      if (seen.has(a)) return { error: true, exitCode: 64 };
      seen.add(a);
      const value = nonNegativeInt(args[++i]);
      if (value === null || (a === '--round' && value < 1)) {
        return { error: true, exitCode: 64 };
      }
      if (a === '--findings' && cmd !== 'complete') {
        return { error: true, exitCode: 64 };
      }
      out[a.slice(2)] = value;
    } else if (a === '--review-url') {
      if (cmd !== 'complete' || seen.has(a) ||
          !isValidReviewUrl(args[i + 1])) {
        return { error: true, exitCode: 64 };
      }
      seen.add(a);
      out.reviewUrl = args[++i];
    } else if (a === '--message') {
      if (cmd !== 'fail' || seen.has(a) ||
          typeof args[i + 1] !== 'string' ||
          args[i + 1].length > MAX_MESSAGE_CHARS) {
        return { error: true, exitCode: 64 };
      }
      seen.add(a);
      out.message = args[++i];
    } else if (STAGES.includes(a)) {
      if (cmd !== 'stage' || seen.has('stage')) {
        return { error: true, exitCode: 64 };
      }
      seen.add('stage');
      out.stage = a;
    } else {
      return { error: true, exitCode: 64 };
    }
  }
  if (cmd === 'stage' && !seen.has('stage')) {
    return { error: true, exitCode: 64 };
  }
  // complete without --findings used to post "no findings"
  // by default; the count is required, like pr-review.
  if (cmd === 'complete' && !seen.has('--findings')) {
    return { error: true, exitCode: 64 };
  }
  return out;
}

function main() {
  const opts = parseArgs(process.argv);
  if (opts.help) {
    if (!opts.usagePrinted) console.log(usage());
    process.exit(0);
  }
  if (opts.error) {
    if (!opts.usagePrinted) console.error(usage());
    process.exit(opts.exitCode || 64);
  }
  if (!opts.pr || !['start', 'stage', 'complete', 'fail'].includes(opts.cmd)) {
    console.error(usage());
    process.exit(64);
  }
  if (opts.cmd === 'stage' && !STAGES.includes(opts.stage)) {
    console.error('stage must be source|evidence|finding');
    process.exit(64);
  }

  let state = 'reviewing';
  let stage = opts.stage || 'source';
  if (opts.cmd === 'start') {
    state = 'reviewing';
    stage = 'source';
  } else if (opts.cmd === 'stage') {
    state = 'reviewing';
  } else if (opts.cmd === 'complete') {
    state = 'complete';
    stage = 'finding';
  } else if (opts.cmd === 'fail') {
    state = 'failed';
  }

  const body = buildBody({
    state,
    stage,
    round: opts.round,
    findings: opts.findings,
    reviewUrl: opts.reviewUrl,
    message: opts.message,
  });

  const { owner, repo, number } = resolveRepoPr(opts.pr);
  const result = upsertStatus(owner, repo, number, body);
  console.log(
    JSON.stringify({
      ok: true,
      cmd: opts.cmd,
      pr: number,
      commentUrl: result.url,
      created: result.created,
      cleanup: result.cleanup,
      state,
      stage,
    }),
  );
}

module.exports = {
  MARKER,
  MARK_URL,
  MARK_ANIMATED_URL,
  MARK_PX,
  STAGES,
  buildBody,
  buildFindingsReviewBody,
  buildChrome,
  markImg,
  stageLine,
  findStatusComment,
  findStatusComments,
  validatedApiParts,
  validatedCommentId,
  currentGhLogin,
  upsertStatus,
  collectCommentPages,
  isValidPrArg,
  boundedCount,
  MAX_COUNT,
  MAX_MESSAGE_CHARS,
  MAX_REVIEW_URL_CHARS,
  sanitizeInline,
  sanitizeMessage,
  isValidReviewUrl,
  redactReviewUrl,
  usage,
  parseArgs,
  ghJson,
  parsePrView,
  validatedHeadRefOid,
  resolveRepoPr,
};

if (require.main === module) {
  try {
    main();
  } catch (err) {
    console.error(err.message || err);
    process.exit(err.exitCode || 1);
  }
}
