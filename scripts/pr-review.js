#!/usr/bin/env node
// Post Loupe findings as one GitHub PR review (correct newlines, branded body).
//
//   node scripts/pr-review.js post <pr> --findings N [--round N] [--comments-file path.json]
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
    return gated.exitCode === 0 ? { help: true }
      : { error: true, exitCode: gated.exitCode };
  }
  const args = gated.args;
  const out = {
    cmd: args[0],
    pr: args[1],
    findings: 0,
    round: 1,
    commentsFile: '',
  };
  // -Rvictim/repo would be parsed by gh as --repo and redirect
  // the review write; only a PR number or canonical pull URL.
  if (out.cmd !== 'post' || !isValidPrArg(out.pr)) {
    return { error: true, exitCode: 64 };
  }
  for (let i = 2; i < args.length; i++) {
    const a = args[i];
    if (a === '--findings' || a === '--round') {
      const value = boundedCount(args[++i]);
      if (value === null || (a === '--round' && value < 1)) {
        return { error: true, exitCode: 64 };
      }
      out[a.slice(2)] = value;
    } else if (a === '--comments-file') out.commentsFile = args[++i];
    else return { error: true, exitCode: 64 };
  }
  return out;
}

function main() {
  const opts = parseArgs(process.argv);
  if (opts.help) {
    console.log(usage());
    process.exit(0);
  }
  if (opts.error) process.exit(opts.exitCode || 64);
  if (opts.cmd !== 'post' || !opts.pr) {
    console.error(usage());
    process.exit(64);
  }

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

  let comments = [];
  if (opts.commentsFile) {
    const raw = fs.readFileSync(path.resolve(opts.commentsFile), 'utf8');
    try {
      // Duplicate keys are a parser differential; refuse (64).
      comments = parseJsonStrict(raw);
    } catch (error) {
      error.exitCode = 64;
      throw error;
    }
    if (!Array.isArray(comments)) {
      const error = new Error('comments-file must be a JSON array');
      error.exitCode = 64;
      throw error;
    }
  }

  const body = buildFindingsReviewBody({
    findings: opts.findings,
    round: opts.round,
  });

  const payload = {
    commit_id: view.headRefOid,
    event: 'COMMENT',
    body,
    comments: comments.map((c) => ({
      path: c.path,
      line: c.line,
      side: c.side || 'RIGHT',
      body: c.body,
    })),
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

module.exports = { parseArgs };
