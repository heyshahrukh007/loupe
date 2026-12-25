'use strict';
// Round 41 group C doc pins: 24-skill install/uninstall
// contract, Node >=22 floor, README/INSTALL relative
// links, and the r41 breaking/Should disclosure
// (including the entry-points recount note). Doc/text
// pins only; behavior pins live with groups A/B.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const skills = () => fs.readdirSync(path.join(ROOT, 'skills'),
  { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => entry.name).sort();

describe('r41c quality/docs', () => {
  it('24 skills: dirs, INSTALL and uninstall hint agree', () => {
    const names = skills();
    assert.equal(names.length, 24);
    assert.ok(names.includes('db-a-plus'));
    assert.equal(names.filter((s) => s.startsWith('review-')).length, 14);
    assert.equal(names.filter((s) => s.startsWith('loupe')).length, 9);
    for (const rel of ['scripts/uninstall.js', 'INSTALL.md']) {
      const match = /npx skills remove ([a-z0-9 -]+)/.exec(read(rel));
      assert.ok(match, rel + ' has a skills remove command');
      assert.deepEqual(match[1].trim().split(/\s+/).sort(), names, rel);
    }
    assert.match(read('INSTALL.md'), /Skills are not auto-removed/);
    assert.match(read('README.md'), /24 skills in total/);
    assert.match(read('README.md'),
      /Uninstall does not auto-remove skills/);
  });

  it('Node >=22 declared in engines, README, INSTALL, CI', () => {
    const pkg = JSON.parse(read('package.json'));
    assert.equal(pkg.engines && pkg.engines.node, '>=22');
    assert.match(read('README.md'), /Node\.js 22 or newer/);
    assert.match(read('INSTALL.md'), /Node\.js 22 or newer/);
    assert.match(read('.github/workflows/ci.yml'),
      /node-version:\s*"22"/);
  });

  it('README and INSTALL relative links resolve', () => {
    for (const rel of ['README.md', 'INSTALL.md']) {
      const text = read(rel);
      let checked = 0;
      for (const match of text.matchAll(
        /\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) {
        const href = match[1];
        if (/^(https?:|mailto:|#)/.test(href)) continue;
        const target = decodeURIComponent(href.split('#')[0]);
        if (!target) continue;
        checked += 1;
        assert.ok(fs.existsSync(path.join(ROOT, target)),
          rel + ' broken link: ' + href);
      }
      if (rel === 'README.md') assert.ok(checked > 0, rel + ' links');
    }
  });

  it('INSTALL plain doc paths resolve', () => {
    const text = read('INSTALL.md');
    const paths = [...text.matchAll(
      /(?:docs|scripts)\/[A-Za-z0-9_./-]+\.md/g)]
      .map((m) => m[0]);
    assert.ok(paths.length > 0);
    for (const target of new Set(paths)) {
      assert.ok(fs.existsSync(path.join(ROOT, target)),
        'INSTALL.md missing path: ' + target);
    }
  });

  it('CHANGELOG carries r41 breaking bullet and Should backlog', () => {
    const changelog = read('CHANGELOG.md');
    assert.match(changelog, /Round-41 verdict tightenings/);
    assert.match(changelog, /src\/todo\.js/);
    assert.match(changelog, /todo items are owner-scoped/);
    assert.match(changelog, /npm workspace\s+links to in-tree members/);
    assert.match(changelog, /getServerSession\(\)/);
    assert.match(changelog, /Node\.js 22 remains the\s+declared floor/);
    assert.match(changelog, /24-skill install\/\s+uninstall contract/);
    assert.match(changelog, /Round-41 Should backlog/);
    assert.match(changelog, /placeholder-noun prose/);
    assert.match(changelog, /auth\.protect\(\)/);
    assert.match(changelog,
      /recounted at 14,651 lines after round-43\s+code landed/);
    assert.match(changelog, /recount again before release/);
  });
});
