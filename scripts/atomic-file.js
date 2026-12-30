'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

function pause(milliseconds) {
  const signal = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(signal, 0, 0, milliseconds);
}

function processIsAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid < 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error && error.code === 'EPERM';
  }
}

function sameFile(left, right) {
  return left && right && left.dev === right.dev && left.ino === right.ino;
}

function lockIsStale(lockPath, stat, staleAfterMs) {
  let record;
  try {
    record = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  } catch (_) {
    return Date.now() - stat.mtimeMs > staleAfterMs;
  }
  if (Number.isSafeInteger(record.pid) && record.pid > 0) {
    return !processIsAlive(record.pid);
  }
  return Date.now() - stat.mtimeMs > staleAfterMs;
}

/**
 * Run a synchronous read/modify/write operation under an exclusive local lock.
 * The lock is advisory and intended for local configuration files, not NFS.
 */
function withFileLock(targetPath, operation, options = {}) {
  const target = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const lockPath = target + '.lock';
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : 15000;
  const staleAfterMs = Number.isFinite(options.staleAfterMs) ? options.staleAfterMs : 30000;
  const startedAt = Date.now();
  let lockFd;
  let acquiredStat;

  while (lockFd === undefined) {
    try {
      lockFd = fs.openSync(lockPath, 'wx', 0o600);
      fs.writeFileSync(lockFd, JSON.stringify({ pid: process.pid, createdAt: Date.now() }));
      fs.fsyncSync(lockFd);
      acquiredStat = fs.fstatSync(lockFd);
    } catch (error) {
      if (lockFd !== undefined) {
        try { fs.closeSync(lockFd); } catch (_) {}
        lockFd = undefined;
        try { fs.unlinkSync(lockPath); } catch (_) {}
      }
      if (error.code !== 'EEXIST') throw error;

      let observed;
      try {
        observed = fs.lstatSync(lockPath);
      } catch (statError) {
        if (statError.code === 'ENOENT') continue;
        throw statError;
      }
      if (observed.isSymbolicLink()) {
        throw new Error('Refusing to follow a symbolic link used as a configuration lock: ' + lockPath);
      }

      if (lockIsStale(lockPath, observed, staleAfterMs)) {
        try {
          const current = fs.lstatSync(lockPath);
          if (sameFile(observed, current)) fs.unlinkSync(lockPath);
        } catch (unlinkError) {
          if (unlinkError.code !== 'ENOENT') throw unlinkError;
        }
        continue;
      }

      if (Date.now() - startedAt >= timeoutMs) {
        throw new Error('Timed out waiting for configuration lock: ' + lockPath);
      }
      pause(25);
    }
  }

  try {
    return operation();
  } finally {
    try { fs.closeSync(lockFd); } catch (_) {}
    try {
      const current = fs.lstatSync(lockPath);
      if (sameFile(acquiredStat, current)) fs.unlinkSync(lockPath);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
}

/**
 * Replace one file by writing and syncing a sibling temporary file first.
 * Existing file permissions are retained; symlink destinations are rejected.
 */
function writeFileAtomic(targetPath, contents, options = {}) {
  const target = path.resolve(targetPath);
  const directory = path.dirname(target);
  fs.mkdirSync(directory, { recursive: true });

  let mode = options.mode === undefined ? 0o600 : options.mode;
  try {
    const existing = fs.lstatSync(target);
    if (existing.isSymbolicLink()) {
      throw new Error('Refusing to replace a symbolic-link configuration file: ' + target);
    }
    if (!existing.isFile()) {
      throw new Error('Configuration destination is not a regular file: ' + target);
    }
    mode = existing.mode & 0o777;
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }

  const temporary = target + '.' + process.pid + '.' + crypto.randomBytes(8).toString('hex') + '.tmp';
  let fd;
  try {
    fd = fs.openSync(temporary, 'wx', mode);
    fs.writeFileSync(fd, contents, options.encoding || 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temporary, target);

    // Directory fsync makes the rename durable on POSIX. Some platforms do not
    // permit opening or syncing directories, so the file itself remains synced.
    let directoryFd;
    try {
      directoryFd = fs.openSync(directory, fs.constants.O_RDONLY);
      fs.fsyncSync(directoryFd);
    } catch (_) {
      // Best effort on platforms without directory fsync.
    } finally {
      if (directoryFd !== undefined) {
        try { fs.closeSync(directoryFd); } catch (_) {}
      }
    }
  } catch (error) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch (_) {}
    }
    try { fs.unlinkSync(temporary); } catch (_) {}
    throw error;
  }
}

// Library only: running it directly is invalid usage (64),
// never a silent exit 0 that reads as a clean check. Local
// guard: lib.js depends on this leaf, so cliGate cannot be
// imported here without a cycle.
if (require.main === module) {
  const usage = 'usage: atomic-file.js is a library ' +
    '(withFileLock, writeFileAtomic); it has no CLI';
  const args = process.argv.slice(2);
  if (args.length === 1 &&
      (args[0] === '--help' || args[0] === '-h')) {
    console.log(usage);
  } else {
    console.error(usage);
    process.exitCode = 64;
  }
}

module.exports = { withFileLock, writeFileAtomic };
