const fs = require('fs');
const path = require('path');
const os = require('os');
const { createHash } = require('crypto');
const { getClaudeDir, getQoderDir, readModeFlag, writeModeFlag } = require('./loupe-config');

const STATE_FILE = '.loupe-active';

function isVsCodeCopilotRoot(pluginRoot) {
  if (!pluginRoot) return false;
  return pluginRoot.split(/[\\/]+/).includes('agent-plugins') &&
    pluginRoot.toLowerCase().includes('.vscode');
}

const isCopilot = Boolean(process.env.COPILOT_PLUGIN_DATA) ||
  isVsCodeCopilotRoot(process.env.CLAUDE_PLUGIN_ROOT);
const isCodex = !isCopilot && Boolean(process.env.PLUGIN_DATA);
const isQoder = !isCopilot && !isCodex && Boolean(process.env.QODER_SESSION_ID);
const isCodeBuddy = !isCopilot && !isCodex && !isQoder && Boolean(process.env.CODEBUDDY_PLUGIN_ROOT);
const isCursor = !isCopilot && !isCodex && !isQoder && !isCodeBuddy && Boolean(process.env.CURSOR_VERSION);

let stateDir = getClaudeDir();
if (isCodex) stateDir = process.env.PLUGIN_DATA;
if (isCopilot) stateDir = process.env.COPILOT_PLUGIN_DATA || getClaudeDir();
if (isQoder) stateDir = getQoderDir();
if (isCodeBuddy) stateDir = process.env.CODEBUDDY_CONFIG_DIR || path.join(os.homedir(), '.codebuddy');
if (isCursor) stateDir = path.join(os.homedir(), '.cursor');

const statePath = path.join(stateDir, STATE_FILE);

const projectDir = (process.env.CLAUDE_PROJECT_DIR || process.env.CURSOR_PROJECT_DIR || '').trim();
const projectStatePath = projectDir
  ? path.join(stateDir, 'loupe-modes',
    createHash('sha256').update(path.normalize(projectDir)).digest('hex'))
  : null;

function setMode(mode) {
  for (const file of [projectStatePath, statePath]) {
    if (file) writeModeFlag(file, mode);
  }
}

function clearMode() {
  for (const file of [projectStatePath, statePath]) {
    if (file) try { fs.unlinkSync(file); } catch (_) { /* ignore */ }
  }
}

function readMode() {
  return readModeFlag(projectStatePath || statePath);
}

function cursorRulePath() {
  const root = process.env.CURSOR_PROJECT_DIR || process.cwd();
  const rule = path.join(root, '.cursor', 'rules', 'loupe.mdc');
  return fs.existsSync(rule) ? rule : null;
}

function cursorRuleNotice(rule) {
  return 'LOUPE: the always-on Cursor rule ' + rule + ' is active in this workspace and ' +
    'already carries the loupe ruleset, so the loupe hooks injected nothing further. ' +
    'Mode switching (/loupe lite|full|ultra|off, "stop loupe") is unavailable while ' +
    'that rule exists. When the user tries to switch or turn off loupe, tell them to ' +
    'delete that rule so hooks.json can manage the level.';
}

function writeOut(text) {
  fs.writeSync(1, text);
}

function writeHookOutput(event, mode, context = '') {
  if (isCopilot) {
    writeOut(JSON.stringify(
      event === 'SessionStart' && context ? { additionalContext: context } : {}));
    return;
  }
  if (isCodex || isQoder || isCodeBuddy) {
    const output = {};
    if (context) {
      output.hookSpecificOutput = {
        hookEventName: event,
        additionalContext: context,
      };
    }
    writeOut(JSON.stringify(output));
    return;
  }
  if (isCursor) {
    if (!context) return;
    const output = { additional_context: context };
    if (event === 'UserPromptSubmit') output.continue = true;
    writeOut(JSON.stringify(output));
    return;
  }
  if (event === 'SubagentStart') {
    writeOut(JSON.stringify(
      { hookSpecificOutput: { hookEventName: event, additionalContext: context } }));
    return;
  }
  writeOut(context);
}

module.exports = {
  clearMode,
  cursorRuleNotice,
  cursorRulePath,
  isCodeBuddy,
  isCodex,
  isCopilot,
  isCursor,
  isQoder,
  readMode,
  setMode,
  writeHookOutput,
};
