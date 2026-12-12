const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { getLoupeInstructions, filterRulesetForMode } = require('../hooks/loupe-instructions');

describe('getLoupeInstructions', () => {
  it('includes active level and evidence rule', () => {
    const text = getLoupeInstructions('full');
    assert.match(text, /LOUPE MODE ACTIVE — level: full/);
    assert.match(text, /source → sink/i);
    assert.match(text, /Ponytail/i);
    assert.match(text, /\|\s*\*\*full\*\*/i);
  });

  it('filters level table to one row', () => {
    const body = [
      '| Level | Behavior |',
      '|-------|----------|',
      '| **lite** | L |',
      '| **full** | F |',
      '| **ultra** | U |',
      '',
      'Keep me',
    ].join('\n');
    const filtered = filterRulesetForMode(body, 'lite');
    assert.match(filtered, /\*\*lite\*\*/);
    assert.doesNotMatch(filtered, /\*\*full\*\*/);
    assert.match(filtered, /Keep me/);
  });
});
