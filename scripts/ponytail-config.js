#!/usr/bin/env node
// Write Ponytail defaultMode (same paths as upstream ponytail-config).

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

function getPonytailConfigPath() {
  if (process.env.XDG_CONFIG_HOME) {
    return path.join(process.env.XDG_CONFIG_HOME, 'ponytail', 'config.json');
  }
  if (process.platform === 'win32') {
    return path.join(
      process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'),
      'ponytail',
      'config.json',
    );
  }
  return path.join(os.homedir(), '.config', 'ponytail', 'config.json');
}

function setPonytailDefaultMode(mode) {
  const configPath = getPonytailConfigPath();
  fs.mkdirSync(path.dirname(configPath), { recursive: true });
  let config = {};
  try {
    config = JSON.parse(fs.readFileSync(configPath, 'utf8').replace(/^\uFEFF/, ''));
  } catch (e) {
    if (e.code !== 'ENOENT') {
      if (e instanceof SyntaxError) {
        throw new Error('ponytail config.json is invalid JSON; fix or delete it, then re-run install');
      }
      throw e;
    }
  }
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('ponytail config.json must be a JSON object');
  }
  config.defaultMode = mode;
  const temp = configPath + '.' + crypto.randomBytes(8).toString('hex') + '.tmp';
  try {
    fs.writeFileSync(temp, JSON.stringify(config, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(temp, configPath);
  } catch (error) {
    try { fs.unlinkSync(temp); } catch (_) { /* preserve */ }
    throw error;
  }
  return configPath;
}

module.exports = { getPonytailConfigPath, setPonytailDefaultMode };
