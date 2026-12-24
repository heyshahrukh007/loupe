#!/usr/bin/env node
// Post Loupe findings as one GitHub PR review (correct newlines, branded body).
//
//   node scripts/pr-review.js post <pr> --findings N [--round N] [--comments-file path.json]
//
// --findings is required: forgetting it used to post a
// no-findings review by default. The comments file is read
// bounded, must be a regular file (never a symlink/FIFO), and
// every entry is shape-validated before any gh call; malformed
// input is exit 64, never a TypeError crash (exit 1).
//
// comments-file JSON: [{ "path": "file.ts", "line": 42, "body": "**Loupe:** ..." }, ...]

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  MARK_URL,
  buildFindingsReviewBody,
  isValidPrArg,
  boundedCount,
} = require('./pr-status');
const { cliGate, parseJsonStrict } = require('./lib');

function usage() {
  return [
    'Usage:',
    '  node scripts/pr-review.js post <pr> --findings N [--round N] [--comments-file path.json]',
    '  --findings is required (0 for a clean round); there is no default.',
  ].join('\n');
}

function ghJson(args, input) {
  const result = spawnSync('gh', args, {
    encoding: 'utf8',
    input: input != null ? input : undefined,
  });
  if (result.status !== 0) {
    throw new Error((result.stderr || result.stdout || 'gh failed').trim());
  }
  const out = (result.stdout || '').trim();
  return out ? JSON.parse(out) : null;
}

function parseArgs(argv) {
  const raw = argv.slice(2);
  if (!raw.length) return { help: true };
  const gated = cliGate(raw, {
    valueFlags: ['--findings', '--round', '--comments-file'],
  }, usage());
  if (gated.exitCode !== undefined) {
    // cliGate already printed the usage (help or the error plus
    // usage); main must not print it a second time.
    return gated.exitCode === 0
      ? { help: true, usagePrinted: true }
      : { error: true, exitCode: gated.exitCode, usagePrinted: true };
  }
  const args = gated.args;
  const out = {
    cmd: args[0],
    pr: args[1],
    findings: null,
    round: 1,
    commentsFile: '',
  };
  const seen = new Set();
  // -Rvictim/repo would be parsed by gh as --repo and redirect
  // the review write; only a PR number or canonical pull URL.
  if (out.cmd !== 'post' || !isValidPrArg(out.pr)) {
    return { error: true, exitCode: 64 };
  }
  for (let i = 2; i < args.length; i++) {
    const a = args[i];
    if (seen.has(a)) return { error: true, exitCode: 64 };
    seen.add(a);
    if (a === '--findings' || a === '--round') {
      const value = boundedCount(args[++i]);
      if (value === null || (a === '--round' && value < 1)) {
        return { error: true, exitCode: 64 };
      }
      out[a.slice(2)] = value;
    } else if (a === '--comments-file') out.commentsFile = args[++i];
    else return { error: true, exitCode: 64 };
  }
  if (out.findings === null) return { error: true, exitCode: 64 };
  return out;
}

const MAX_COMMENTS_BYTES = 1024 * 1024;
const MAX_COMMENTS = 500;
const MAX_COMMENT_BODY = 65536;

function invalidComments(message) {
  const error = new Error(message);
  error.exitCode = 64;
  return error;
}

// Bounded, symlink-refusing read + full shape validation.
// Returns [{path, line, side, body}] ready for the payload.
function loadComments(commentsFile) {
  const file = path.resolve(commentsFile);
  let stat;
  try {
    stat = fs.lstatSync(file);
  } catch (error) {
    throw invalidComments('comments-file unreadable: ' + error.message);
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw invalidComments(
      'comments-file must be a regular file, not a symlink or special file');
  }
  if (stat.size > MAX_COMMENTS_BYTES) {
    throw invalidComments('comments-file exceeds ' +
      MAX_COMMENTS_BYTES + ' bytes');
  }
  let comments;
  try {
    // Duplicate keys are a parser differential; refuse (64).
    comments = parseJsonStrict(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    throw invalidComments('comments-file is not valid JSON: ' +
      error.message);
  }
  if (!Array.isArray(comments)) {
    throw invalidComments('comments-file must be a JSON array');
  }
  if (comments.length > MAX_COMMENTS) {
    throw invalidComments('comments-file has more than ' +
      MAX_COMMENTS + ' comments');
  }
  return comments.map((comment, index) => {
    const where = 'comments-file entry ' + (index + 1);
    if (!comment || typeof comment !== 'object' ||
        Array.isArray(comment)) {
      throw invalidComments(where + ' must be an object ' +
        '{path, line, body, side?}');
    }
    for (const key of Object.keys(comment)) {
      if (!['path', 'line', 'body', 'side'].includes(key)) {
        throw invalidComments(where + ' has unknown field "' + key +
          '" (it would be silently dropped from the review)');
      }
    }
    if (typeof comment.path !== 'string' || !comment.path ||
        comment.path.length > 1000 ||
        comment.path.startsWith('/') ||
        comment.path.split('/').includes('..') ||
        comment.path.includes('\\') ||
        /[\0-\x1f\x7f]/.test(comment.path)) {
      throw invalidComments(where +
        ': path must be a repository-relative path string');
    }
    if (!Number.isInteger(comment.line) || comment.line < 1 ||
        comment.line > 10000000) {
      throw invalidComments(where + ': line must be a positive integer');
    }
    if (typeof comment.body !== 'string' || !comment.body.trim() ||
        comment.body.length > MAX_COMMENT_BODY) {
      throw invalidComments(where + ': body must be a non-empty ' +
        'string of at most ' + MAX_COMMENT_BODY + ' characters');
    }
    const side = comment.side === undefined ? 'RIGHT' : comment.side;
    if (!['LEFT', 'RIGHT'].includes(side)) {
      throw invalidComments(where + ': side must be LEFT or RIGHT');
    }
    return { path: comment.path, line: comment.line, side,
      body: comment.body };
  });
}

// Findings count vs inline comments cross-check: 0 findings
// with comments (or fewer findings than comments) is a
// contradiction that would post "no findings" over real
// inline issues. Findings above the comment count are fine
// (summary-only findings have no inline comment).
function crossCheckFindingsComments(findings, comments) {
  if (!Number.isInteger(findings) || findings < 0 ||
      !Array.isArray(comments)) {
    throw invalidComments('findings count and comments must ' +
      'be a non-negative integer and an array');
  }
  if (comments.length > findings) {
    throw invalidComments('--findings ' + findings +
      ' contradicts ' + comments.length +
      ' inline comment(s); the findings count must cover ' +
      'every inline comment');
  }
  return true;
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
  if (opts.cmd !== 'post' || !opts.pr) {
    console.error(usage());
    process.exit(64);
  }

  // Validate local input before any gh call: a malformed
  // comments file must fail 64 without touching the PR.
  const comments = opts.commentsFile
    ? loadComments(opts.commentsFile) : [];
  crossCheckFindingsComments(opts.findings, comments);

  const view = ghJson([
    'pr',
    'view',
    String(opts.pr),
    '--json',
    'number,url,headRefOid',
  ]);
  const m = String(view.url || '').match(
    /github\.com\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/([A-Za-z0-9][A-Za-z0-9_.-]*)\/pull\/(\d+)/i,
  );
  if (!m) throw new Error('Could not parse owner/repo from PR url');
  const owner = m[1];
  const repo = m[2];
  const number = Number(m[3]);

  const body = buildFindingsReviewBody({
    findings: opts.findings,
    round: opts.round,
  });

  const payload = {
    commit_id: view.headRefOid,
    event: 'COMMENT',
    body,
    comments,
  };

  // Omit empty comments array — GitHub rejects some empty shapes
  if (!payload.comments.length) delete payload.comments;

  const created = ghJson(
    [
      'api',
      '-X',
      'POST',
      'repos/' + owner + '/' + repo + '/pulls/' + number + '/reviews',
      '--input',
      '-',
    ],
    JSON.stringify(payload),
  );

  console.log(
    JSON.stringify({
      ok: true,
      pr: number,
      reviewId: created.id,
      reviewUrl: created.html_url,
      mark: MARK_URL,
      findings: opts.findings,
    }),
  );
}

if (require.main === module) {
  try {
    main();
  } catch (err) {
    console.error(err.message || err);
    process.exit(err.exitCode || 1);
  }
}

module.exports = { parseArgs, loadComments,
  crossCheckFindingsComments, MAX_COMMENTS_BYTES, usage };
