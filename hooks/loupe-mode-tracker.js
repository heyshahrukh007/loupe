#!/usr/bin/env node
// loupe — UserPromptSubmit / beforeSubmitPrompt mode tracker

const { getDefaultMode, isDeactivationCommand, writeDefaultMode, hasDuplicateKeys } = require('./loupe-config');
const { getLoupeInstructions } = require('./loupe-instructions');
const {
  clearMode,
  cursorRuleNotice,
  cursorRulePath,
  isCodex,
  isCursor,
  isQoder,
  readMode,
  setMode,
  writeHookOutput,
} = require('./loupe-runtime');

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
    // command (e.g. /loupe off) was NOT processed; say so on
    // stderr instead of leaving the mode silently unchanged.
    process.stderr.write('loupe hook: payload exceeded ' +
      MAX_STDIN_CHARS + ' chars and was truncated; any command ' +
      'in it (e.g. /loupe off) was not processed\n');
  }
  // Truncated/timed-out payloads are not processed at all:
  // warning "not processed" while a parseable prefix still
  // switched mode was inconsistent. Duplicate keys are a
  // parser differential and are rejected the same way.
  if (truncated || (timedOut && input.length)) return;
  if (hasDuplicateKeys(input.replace(/^\uFEFF/, ''))) {
    process.stderr.write('loupe hook: payload contains ' +
      'duplicate keys; not processed\n');
    return;
  }
  try {
    const data = JSON.parse(input.replace(/^\uFEFF/, ''));
    const prompt = (data.prompt || '').trim().toLowerCase();

    if (isCursor && (/^[/@$]loupe/.test(prompt) || isDeactivationCommand(prompt))) {
      const rule = cursorRulePath();
      if (rule) {
        writeHookOutput('UserPromptSubmit', readMode() || 'off', cursorRuleNotice(rule));
        return;
      }
    }

    let modeSwitched = false;
    let deactivated = false;
    let defaultNotice = '';

    if (/^[/@$]loupe/.test(prompt)) {
      const parts = prompt.split(/\s+/);
      const cmd = parts[0].replace(/^[@$]/, '/');
      const arg = parts[1] || '';
      let mode = null;
      let isReportOnly = false;

      if (cmd === '/loupe' || cmd === '/loupe:loupe') {
        if (arg === 'default') {
          const dmode = parts[2];
          if (dmode === 'off' || dmode === 'lite' || dmode === 'full' || dmode === 'ultra') {
            try {
              writeDefaultMode(dmode);
              defaultNotice = 'LOUPE DEFAULT SET — new sessions start in ' + dmode + '.';
            } catch (error) {
              if (error.code !== 'LOUPE_CONFIG_INVALID') throw error;
              defaultNotice = 'LOUPE DEFAULT NOT SAVED. ' + error.message;
            }
            if (!isQoder) writeHookOutput('UserPromptSubmit', dmode, defaultNotice);
          }
          if (!isQoder) return;
        }
        if (arg === 'lite') mode = 'lite';
        else if (arg === 'full') mode = 'full';
        else if (arg === 'ultra') mode = 'ultra';
        else if (arg === 'off') mode = 'off';
        else if (arg === '') {
          const live = readMode();
          if (live && live !== 'off') {
            isReportOnly = true;
            mode = live;
          } else {
            mode = getDefaultMode() === 'off' ? 'full' : getDefaultMode();
          }
        }
      }

      if (isReportOnly) {
        if (!isQoder) {
          writeHookOutput('UserPromptSubmit', mode, 'LOUPE MODE ACTIVE — level: ' + mode);
        }
      } else if (mode && mode !== 'off') {
        setMode(mode);
        modeSwitched = true;
        if (!isQoder) {
          const header = 'LOUPE MODE CHANGED — level: ' + mode;
          writeHookOutput(
            'UserPromptSubmit',
            mode,
            (isCodex || isCursor) ? header + '\n\n' + getLoupeInstructions(mode) : header,
          );
        }
      } else if (mode === 'off') {
        if (isQoder) setMode('off');
        else clearMode();
        deactivated = true;
        writeHookOutput('UserPromptSubmit', 'off', 'LOUPE MODE OFF');
      }
    }

    if (!modeSwitched && !deactivated && isDeactivationCommand(prompt)) {
      if (isQoder) setMode('off');
      else clearMode();
      deactivated = true;
      writeHookOutput('UserPromptSubmit', 'off', 'LOUPE MODE OFF');
    }

    if (isQoder && !deactivated) {
      let currentMode = readMode();
      if (!currentMode) {
        currentMode = getDefaultMode();
        if (currentMode !== 'off') {
          try { setMode(currentMode); } catch (_) { /* ignore */ }
        }
      }
      if (currentMode && currentMode !== 'off') {
        const header = (defaultNotice ? defaultNotice + '\n\n' : '') + (modeSwitched
          ? 'LOUPE MODE CHANGED — level: ' + currentMode + '\n\n'
          : '');
        writeHookOutput('UserPromptSubmit', currentMode, header + getLoupeInstructions(currentMode));
      } else if (defaultNotice) {
        writeHookOutput('UserPromptSubmit', currentMode, defaultNotice);
      }
    }
  } catch (_) { /* silent fail */ }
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
