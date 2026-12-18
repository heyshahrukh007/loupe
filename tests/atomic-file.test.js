const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { withFileLock, writeFileAtomic } = require('../scripts/atomic-file');

function runChild(code, argument) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['-e', code, argument], { stdio: 'ignore' });
    child.once('error', reject);
    child.once('exit', (codeValue, signal) => {
      if (codeValue === 0) resolve();
      else reject(new Error('Child exited with ' + codeValue + ' (' + signal + ')'));
    });
  });
}

describe('atomic file operations', () => {
  it('replaces an existing file and leaves no temporary files behind', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-atomic-'));
    try {
      const file = path.join(dir, 'config.json');
      fs.writeFileSync(file, 'old');
      writeFileAtomic(file, 'new');
      assert.equal(fs.readFileSync(file, 'utf8'), 'new');
      assert.deepEqual(fs.readdirSync(dir), ['config.json']);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('serializes concurrent read-modify-write operations across processes', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-lock-'));
    try {
      const file = path.join(dir, 'counter.txt');
      fs.writeFileSync(file, '0');
      const modulePath = path.resolve(__dirname, '../scripts/atomic-file.js');
      const worker = [
        "const fs = require('node:fs');",
        'const { withFileLock } = require(' + JSON.stringify(modulePath) + ');',
        'const file = process.argv[1];',
        'withFileLock(file, () => {',
        "  const value = Number(fs.readFileSync(file, 'utf8'));",
        '  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 60);',
        "  fs.writeFileSync(file, String(value + 1));",
        '});',
      ].join('\n');

      await Promise.all([runChild(worker, file), runChild(worker, file)]);
      assert.equal(fs.readFileSync(file, 'utf8'), '2');
      assert.equal(fs.existsSync(file + '.lock'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('recovers an abandoned malformed lock after its stale interval', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-stale-lock-'));
    try {
      const file = path.join(dir, 'config.json');
      const lock = file + '.lock';
      fs.writeFileSync(lock, 'not-json');
      const old = new Date(Date.now() - 60000);
      fs.utimesSync(lock, old, old);
      let ran = false;
      withFileLock(file, () => { ran = true; }, { staleAfterMs: 1000 });
      assert.equal(ran, true);
      assert.equal(fs.existsSync(lock), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
