#!/usr/bin/env node
// loupe — SessionStart / sessionStart activation hook

const { getDefaultMode } = require('./loupe-config');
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

let input = '';
let done = false;

function finish() {
  if (done) return;
  done = true;
  let source = '';
  try {
    source = JSON.parse(input.replace(/^\uFEFF/, '')).source;
  } catch (_) { /* fresh session */ }
  activate(source === 'compact' ? (readMode() || 'off') : getDefaultMode());
}

process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => { input += chunk; });
process.stdin.on('end', () => { finish(); process.exit(0); });
process.stdin.on('error', () => { finish(); process.exit(0); });
setTimeout(() => { finish(); process.exit(0); }, 1000);
