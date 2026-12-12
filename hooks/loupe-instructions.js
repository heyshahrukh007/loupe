#!/usr/bin/env node
// Shared Loupe instruction builder for hooks.

const fs = require('fs');
const path = require('path');
const { DEFAULT_MODE, normalizeMode } = require('./loupe-config');

const RULESET_PATH = path.join(__dirname, '..', 'content', 'ruleset.md');

function filterRulesetForMode(body, mode) {
  const effectiveMode = normalizeMode(mode) || DEFAULT_MODE;
  return String(body || '')
    .split(/\r?\n/)
    .filter((line) => {
      const tableLabel = line.match(/^\|\s*\*\*(.+?)\*\*\s*\|/);
      if (tableLabel) {
        const labelMode = normalizeMode(tableLabel[1].trim());
        if (labelMode) return labelMode === effectiveMode;
      }
      return true;
    })
    .join('\n');
}

function getFallbackInstructions(mode) {
  return 'LOUPE MODE ACTIVE — level: ' + mode + '\n\n' +
    'Switch level: `/loupe lite|full|ultra`. Off: "stop loupe" or "normal mode".\n\n' +
    'Evidence-based security review. Trace source → sink. Read-only unless asked to fix. ' +
    'Post only real issues. Load loupe-review / loupe-audit and domain skills as needed.\n';
}

function getLoupeInstructions(mode) {
  const effectiveMode = normalizeMode(mode) || DEFAULT_MODE;
  try {
    const body = fs.readFileSync(RULESET_PATH, 'utf8');
    return 'LOUPE MODE ACTIVE — level: ' + effectiveMode + '\n\n' +
      filterRulesetForMode(body, effectiveMode);
  } catch (_) {
    return getFallbackInstructions(effectiveMode);
  }
}

module.exports = {
  filterRulesetForMode,
  getFallbackInstructions,
  getLoupeInstructions,
};
