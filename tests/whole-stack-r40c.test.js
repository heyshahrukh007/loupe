const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isLoupeHook, isPonytailHook, readConfig } =
  require('../scripts/cursor-hooks');
const { parseTemplateCommand } = require('../scripts/install');

const ROOT = path.join(__dirname, '..');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

describe('r40c quality/docs/install', () => {
  it('uninstall hint and INSTALL list all 24 skills', () => {
    const skills = fs.readdirSync(path.join(ROOT, 'skills'),
      { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name).sort();
    assert.equal(skills.length, 24);
    assert.ok(skills.includes('db-a-plus'));
    assert.equal(skills.filter((s) => s.startsWith('review-')).length, 14);
    assert.equal(skills.filter((s) => s.startsWith('loupe')).length, 9);
    for (const rel of ['scripts/uninstall.js', 'INSTALL.md']) {
      const match = /npx skills remove ([a-z0-9 -]+)/.exec(read(rel));
      assert.ok(match, rel + ' has a skills remove command');
      assert.deepEqual(match[1].trim().split(/\s+/).sort(), skills, rel);
    }
    assert.match(read('INSTALL.md'), /Skills are not auto-removed/);
  });

  it('declares Node >=22 in engines, README and INSTALL (CI: 22)', () => {
    const pkg = JSON.parse(read('package.json'));
    assert.equal(pkg.engines && pkg.engines.node, '>=22');
    assert.match(read('README.md'), /Node\.js 22 or newer/);
    assert.match(read('INSTALL.md'), /Node\.js 22 or newer/);
    assert.match(read('.github/workflows/ci.yml'),
      /node-version:\s*"22"/);
  });

  it('hooks.json JSONC error names the file and the remedy', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r40c-'));
    try {
      const file = path.join(dir, 'hooks.json');
      for (const body of [
        '{\n  // hand-edited\n  "version": 1, "hooks": {}\n}\n',
        '{"version": 1, "hooks": {},}\n',
      ]) {
        fs.writeFileSync(file, body);
        assert.throws(() => readConfig(file), (error) => {
          assert.ok(error.message.includes(file), error.message);
          assert.match(error.message, /JSONC/);
          assert.match(error.message,
            /remove them and fix the JSON/);
          assert.match(error.message, /nothing was changed/);
          return true;
        });
        assert.equal(fs.readFileSync(file, 'utf8'), body);
      }
      fs.writeFileSync(file,
        '{"version": 1, "version": 1, "hooks": {}}');
      assert.throws(() => readConfig(file), (error) => {
        assert.ok(error.message.includes(file), error.message);
        assert.match(error.message, /duplicate JSON key/);
        assert.equal(error.exitCode, 64);
        return true;
      });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('cursor own hooks: node -- and env node spellings own', () => {
    const loupe = '/x/loupe/hooks/loupe-activate.js';
    const pony = '/x/loupe/vendor/ponytail/hooks/ponytail-activate.js';
    for (const command of [
      'node -- "' + loupe + '"',
      'node --no-warnings -- "' + loupe + '"',
      'env node "' + loupe + '"',
      '/usr/bin/env node "' + loupe + '"',
      '/bin/env -- node "' + loupe + '"',
      'env node -- "' + loupe + '"',
      'env node -- ' + loupe + ' ;',
    ]) {
      assert.equal(isLoupeHook({ command }), true, command);
    }
    assert.equal(isPonytailHook(
      { command: 'env node -- "' + pony + '"' }), true);
    for (const command of [
      'env NODE_OPTIONS=--require=evil.js node "' + loupe + '"',
      'env evil node "' + loupe + '"',
      '/tmp/env node "' + loupe + '"',
      'env node --require evil.js "' + loupe + '"',
      'node -- --require evil.js "' + loupe + '"',
      'env node -- "' + loupe + '"; /usr/bin/notify-done',
      'env node "/x/loupe-evil/hooks/loupe-activate.js"',
      'node -- "/x/other/hooks/loupe-activate.js"',
    ]) {
      assert.equal(isLoupeHook({ command }), false, command);
    }
  });

  it('install template refuses env/policy/conditions/permission flags', () => {
    const script = '"$PONYTAIL_DIR/hooks/ponytail-activate.js"';
    assert.deepEqual(parseTemplateCommand('node ' + script),
      ['hooks/ponytail-activate.js']);
    assert.deepEqual(
      parseTemplateCommand('node --no-warnings ' + script),
      ['hooks/ponytail-activate.js']);
    for (const flag of [
      '--env-file=.env', '--env-file .env',
      '--env-file-if-exists=.env',
      '--experimental-policy=policy.json',
      '--experimental-policy policy.json',
      '--conditions=production', '--conditions production',
      '--permission', '--experimental-permission',
      '--allow-fs-read=/etc', '--allow-fs-write=/tmp',
      '--allow-fs-read', '--allow-fs',
    ]) {
      assert.equal(parseTemplateCommand(
        'node ' + flag + ' ' + script), null, flag);
    }
  });

  it('CHANGELOG carries the r40 breaking bullet and Should backlog', () => {
    const changelog = read('CHANGELOG.md');
    assert.match(changelog, /Round-40 install\/docs contract/);
    assert.match(changelog,
      /Node\.js 22 or\s+newer is now the declared floor/);
    assert.match(changelog, /--allow-fs-\*/);
    assert.match(changelog, /Round-40 Should backlog/);
    assert.match(changelog, /performance regression suite/);
    assert.match(changelog, /stack-routing\s+classification caps/);
    assert.match(changelog, /Owner\s+email-only and surname-only/);
    assert.match(changelog, /all 24 skills/);
  });
});
