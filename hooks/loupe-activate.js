#!/usr/bin/env node
// loupe — SessionStart / sessionStart activation hook

const { getDefaultMode, hasDuplicateKeys } = require('./loupe-config');
const { getLoupeInstructions } = require('./loupe-instructions');
const {
  clearMode,
  cursorRuleNotice,
  cursorRulePath,
  isCursor,
  readMode,
  setMode,
  writeHookOutput,
} = require('./loupe-runtime');

function activate(mode) {
  if (mode === 'off') {
    clearMode();
    process.exit(0);
  }

  if (isCursor) {
    const rule = cursorRulePath();
    if (rule) {
      try { writeHookOutput('SessionStart', mode, cursorRuleNotice(rule)); }
      catch (_) { /* EPIPE */ }
      process.exit(0);
    }
  }

  try { setMode(mode); } catch (_) { /* best-effort */ }

  try {
    writeHookOutput('SessionStart', mode, getLoupeInstructions(mode));
  } catch (_) { /* EPIPE */ }
}

// Bounded stdin: a hook payload is a small JSON object; anything
// past the cap is discarded, never accumulated without bound.
const MAX_STDIN_CHARS = 1024 * 1024;
let input = '';
let truncated = false;
let done = false;

function finish(timedOut) {
  if (done) return;
  done = true;
  if (timedOut && input.length) {
    // Timeout with a partial payload: the incomplete JSON was
    // not processed; say so instead of silently defaulting.
    process.stderr.write('loupe hook: stdin timed out with a ' +
      'partial payload (' + input.length + ' chars); the ' +
      'incomplete payload was truncated and not processed\n');
  }
  if (truncated) {
    // Surface, never silently drop: an oversized payload's
    // source field was not honoured; say so on stderr.
    process.stderr.write('loupe hook: payload exceeded ' +
      MAX_STDIN_CHARS + ' chars and was truncated; the buried ' +
      'source field was not processed, default mode applied\n');
  }
  let source = '';
  // Truncated/timed-out/duplicate-key payloads are not
  // processed: default mode applies, as the warning says.
  if (!truncated && !(timedOut && input.length)) {
    if (hasDuplicateKeys(input.replace(/^\uFEFF/, ''))) {
      process.stderr.write('loupe hook: payload contains ' +
        'duplicate keys; not processed\n');
    } else {
      try {
        source = JSON.parse(input.replace(/^\uFEFF/, '')).source;
      } catch (_) { /* fresh session */ }
    }
  }
  activate(source === 'compact' ? (readMode() || 'off') : getDefaultMode());
}

process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  if (input.length < MAX_STDIN_CHARS) {
    if (chunk.length > MAX_STDIN_CHARS - input.length) {
      truncated = true;
    }
    input += chunk.slice(0, MAX_STDIN_CHARS - input.length);
  } else if (chunk.length) {
    truncated = true;
  }
});
process.stdin.on('end', () => { finish(); process.exit(0); });
process.stdin.on('error', () => { finish(); process.exit(0); });
setTimeout(() => { finish(true); process.exit(0); }, 1000);
