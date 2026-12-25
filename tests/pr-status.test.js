const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  MARKER,
  MARK_PX,
  buildBody,
  buildFindingsReviewBody,
  stageLine,
  findStatusComment,
  parseArgs,
} = require('../scripts/pr-status');

describe('pr-status bodies', () => {
  it('uses compact badge-sized mark when reviewing', () => {
    const body = buildBody({ state: 'reviewing', stage: 'source', round: 1 });
    assert.match(body, new RegExp(MARKER));
    assert.match(body, /loupe-mark-animated\.svg/);
    assert.match(body, new RegExp('width="' + MARK_PX + '"'));
    assert.match(body, new RegExp('height="' + MARK_PX + '"'));
    assert.match(body, /\*\*Loupe\*\* · Reviewing/);
    assert.doesNotMatch(body, /^### Loupe/m);
    assert.doesNotMatch(body, /!\[loupe\]/);
    assert.match(body, /Trace the path/);
  });

  it('keeps complete chrome compact with static mark', () => {
    const body = buildBody({ state: 'complete', findings: 0, round: 1 });
    assert.match(body, /loupe-mark\.svg/);
    assert.match(body, /width="28"/);
    assert.match(body, /Complete — no findings/);
    assert.doesNotMatch(body, /loupe-mark-animated/);
  });

  it('final findings review matches compact complete chrome', () => {
    const body = buildFindingsReviewBody({ findings: 1, round: 1 });
    assert.match(body, /width="28"/);
    assert.match(body, /\*\*Loupe\*\* · Complete — 1 issue/);
    assert.match(body, /FINDING/);
    assert.equal(body.includes('\\n'), false);
    assert.doesNotMatch(body, /^### /m);
  });

  it('bolds active stage', () => {
    assert.match(stageLine('evidence'), /\*\*`EVIDENCE`\*\*/);
    assert.equal(stageLine('source').startsWith('**`SOURCE`**'), true);
  });

  it('complete reports finding count and review url inline', () => {
    const zero = buildBody({ state: 'complete', findings: 0, round: 2 });
    assert.match(zero, /no findings/);
    const some = buildBody({
      state: 'complete',
      findings: 3,
      round: 2,
      reviewUrl: 'https://example.com/r',
    });
    assert.match(some, /3 issue\(s\)/);
    assert.match(some, /example\.com\/r/);
  });

  it('fail includes message', () => {
    const body = buildBody({ state: 'failed', message: 'gh auth missing', round: 1 });
    assert.match(body, /Failed/);
    assert.match(body, /gh auth missing/);
  });
});

describe('pr-status helpers', () => {
  it('findStatusComment matches marker for the posting author', () => {
    const comments = [
      { id: 1, body: 'hello', user: { login: 'me' } },
      { id: 2, body: MARKER + '\n<img src="x" width="28" /> **Loupe**',
        user: { login: 'me' } },
    ];
    assert.equal(findStatusComment(comments, 'me').id, 2);
    // Fail closed: unknown posting identity selects nothing
    // for PATCH (a forged marker+signature is never Loupe's).
    assert.equal(findStatusComment(comments, null), undefined);
    assert.equal(findStatusComment(comments), undefined);
  });

  it('parseArgs reads stage and flags', () => {
    const opts = parseArgs([
      'node',
      'pr-status.js',
      'complete',
      '42',
      '--findings',
      '2',
      '--round',
      '3',
      '--review-url',
      'https://x',
    ]);
    assert.equal(opts.cmd, 'complete');
    assert.equal(opts.pr, '42');
    assert.equal(opts.findings, 2);
    assert.equal(opts.round, 3);
    assert.equal(opts.reviewUrl, 'https://x');
  });
});
