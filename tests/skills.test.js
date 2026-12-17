const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const skillsRoot = path.join(__dirname, '..', 'skills');

describe('skills frontmatter', () => {
  const dirs = fs.readdirSync(skillsRoot).filter((name) =>
    fs.statSync(path.join(skillsRoot, name)).isDirectory());

  it('has expected core skills', () => {
    for (const name of ['loupe', 'loupe-review', 'loupe-audit', 'loupe-help', 'loupe-pr', 'loupe-system-design', 'loupe-design', 'loupe-architecture', 'loupe-flow']) {
      assert.ok(dirs.includes(name), name);
    }
  });

  for (const name of dirs) {
    it(name + ' has name+description frontmatter', () => {
      const raw = fs.readFileSync(path.join(skillsRoot, name, 'SKILL.md'), 'utf8');
      assert.match(raw, /^---\r?\n/);
      assert.match(raw, /\nname:\s*.+/);
      assert.match(raw, /\ndescription:\s*/);
      assert.doesNotMatch(raw, /wealthledger/i);
      assert.doesNotMatch(raw, /e:\\projects\\wealthledger/i);
    });
  }
});
