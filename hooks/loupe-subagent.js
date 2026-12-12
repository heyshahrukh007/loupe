#!/usr/bin/env node
// loupe — SubagentStart: inject active ruleset into spawned subagents (Claude/Codex)

const { getLoupeInstructions } = require('./loupe-instructions');
const { isCursor, readMode, writeHookOutput } = require('./loupe-runtime');

// Cursor subagentStart cannot inject additional_context — exit quietly.
if (isCursor) process.exit(0);

const mode = readMode();
if (!mode || mode === 'off') process.exit(0);

try {
  writeHookOutput('SubagentStart', mode, getLoupeInstructions(mode));
} catch (_) { /* EPIPE */ }
process.exit(0);
