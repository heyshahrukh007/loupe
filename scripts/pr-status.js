#!/usr/bin/env node
// Loupe PR status comment (review loader). Uses gh CLI.
//
//   node scripts/pr-status.js start <pr> [--round N]
//   node scripts/pr-status.js stage <pr> source|evidence|finding [--round N]
//   node scripts/pr-status.js complete <pr> --findings N [--review-url URL] [--round N]
//   node scripts/pr-status.js fail <pr> [--message "..."] [--round N]

const { spawnSync } = require('child_process');
const { cliGate } = require('./lib');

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
const CREDENTIAL_PARAM =
  /^(access[-_]?token|api[-_]?key|api[-_]?secret|auth|auth[-_]?token|authorization|awsaccesskeyid|bearer|client[-_]?secret|code|code[-_]?verifier|credential|credentials|id[-_]?token|jwt|key|otp|otp[-_]?code|passwd|password|private|private[-_]?key|private[-_]?token|pwd|refresh[-_]?token|secret|session|session[-_]?token|sid|sig|signature|token|x-amz-credential|x-amz-security-token|x-amz-signature|x-goog-credential|x-goog-signature)$/i;
// Fragment credentials ride in several shapes:
// #access_token=x, #/callback?access_token=x,
// #access_token:x, and a bare JWT fragment.
function fragmentParams(hash) {
  const raw = String(hash || '').replace(/^#/, '');
  const queryAt = raw.indexOf('?');
  const text = queryAt === -1 ? raw : raw.slice(queryAt + 1);
  const params = new URLSearchParams(
    text.replace(/;/g, '&').replace(/:/g, '='));
  return params;
}
function fragmentHasCredential(hash) {
  const raw = String(hash || '').replace(/^#/, '');
  if (/^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./.test(raw)) {
    return true;
  }
  return credentialParams(fragmentParams(hash)).length > 0;
}
function credentialParams(params) {
  return [...params.keys()].filter((key) =>
    CREDENTIAL_PARAM.test(key));
}
function isValidReviewUrl(value) {
  if (typeof value !== 'string' || !value ||
      value.length > MAX_REVIEW_URL_CHARS ||
      /[\s\u0000-\u001f\u007f<>]/.test(value)) return false;
  try {
    const url = new URL(value);
    if (url.username || url.password) return false;
    if (credentialParams(url.searchParams).length) return false;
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
    for (const key of credentialParams(url.searchParams)) {
      url.searchParams.set(key, 'REDACTED');
    }
    if (fragmentHasCredential(url.hash)) {
      const fragment = fragmentParams(url.hash);
      for (const key of credentialParams(fragment)) {
        fragment.set(key, 'REDACTED');
      }
      url.hash = credentialParams(fragment).length
        ? fragment.toString() : 'REDACTED';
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
    throw new Error('invalid PR argument: ' + pr);
  }
  const view = ghJson(['pr', 'view', String(pr), '--json', 'number,url']);
  const m = String(view.url || '').match(
    /github\.com\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/pull\/(\d+)/i,
  );
  if (m) {
    return { owner: m[1], repo: m[2], number: Number(m[3]), url: view.url };
  }
  const r = ghJson(['repo', 'view', '--json', 'nameWithOwner']);
  const parts = String(r.nameWithOwner).split('/');
  return {
    owner: parts[0],
    repo: parts[1],
    number: view.number,
    url: view.url,
  };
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
// the start, Loupe headline) and, when the posting identity is
// known, that the comment author is that identity.
function findStatusComment(comments, expectedAuthor) {
  return (comments || []).find((c) => {
    if (typeof c.body !== 'string' ||
        !c.body.startsWith(MARKER) ||
        !c.body.includes('**Loupe**')) return false;
    if (expectedAuthor) {
      return Boolean(c.user) && c.user.login === expectedAuthor;
    }
    return true;
  });
}

function currentGhLogin() {
  try {
    const login = gh(['api', 'user', '--jq', '.login']).trim();
    return /^[A-Za-z0-9][A-Za-z0-9-]*$/.test(login) ? login : null;
  } catch (_) {
    // App/installation tokens may not resolve /user; the
    // signature-structure check still applies on its own.
    return null;
  }
}

function upsertStatus(owner, repo, number, body) {
  const payload = JSON.stringify({ body });
  const existing = findStatusComment(
    listIssueComments(owner, repo, number), currentGhLogin());
  if (existing) {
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
    return { id: updated.id, url: updated.html_url, created: false };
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
  };
}

function parseArgs(argv) {
  const raw = argv.slice(2);
  if (raw.length === 0) return { help: true };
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
};

if (require.main === module) {
  try {
    main();
  } catch (err) {
    console.error(err.message || err);
    process.exit(1);
  }
}
