'use strict';
// Round 35 group C regression pins: install ensureVendor
// child-process allowlist tightened to the real vendored
// shapes. Pins: powershell dynamic/arbitrary script was
// allowed while a fixed literal was refused (inverted),
// ps/cp accepted any argv (cp destructive, undisclosed),
// command identity was basename-only, git -C argv after
// the subcommand was unchecked, and spawn options
// (shell/env/cwd variables) were unchecked. Every bad
// case is paired with the legit real-shape controls, the
// real clone must stay ensureVendor-true, and the docs
// disclosure is pinned.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const { ensureVendor } = require('../scripts/install');

const tempDirs = [];
test.after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
function tmp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-r35c-'));
  tempDirs.push(dir);
  return dir;
}
function write(root, relative, text) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}
function vendorTree(hookText) {
  const root = tmp();
  write(root, 'vendor/ponytail/scripts/cursor-hooks.js',
    'module.exports = {};\n');
  write(root, 'vendor/ponytail/hooks/cursor-hooks.json',
    JSON.stringify({ hooks: { sessionStart: [{
      command: 'node "$PONYTAIL_DIR/hooks/ponytail-main.js"',
    }] } }));
  write(root, 'vendor/ponytail/hooks/ponytail-main.js', hookText);
  write(root, 'vendor/ponytail/hooks/sub/ponytail-sub.js',
    'module.exports = 1;\n');
  return root;
}
const HEAD =
  "const fs=require('node:fs');const path=require('node:path');" +
  "const {execFileSync,spawnSync,spawn}=" +
  "require('node:child_process');";
const LEDGER =
  '`(Get-Process -Id ${pid}).StartTime' +
  '.ToUniversalTime().ToString("o")`';
const CONFIG_LINES = [
  "$ErrorActionPreference = 'Stop'",
  "$sections = [Security.AccessControl.AccessControlSections]'Owner,Group,Access'",
  '$stage = $env:PONYTAIL_CONFIG_STAGE',
  '$expected = [IO.File]::GetAccessControl($env:PONYTAIL_CONFIG_SOURCE, $sections).GetSecurityDescriptorSddlForm($sections)',
  '$copy = [IO.File]::GetAccessControl($stage, $sections)',
  'if ($copy.GetSecurityDescriptorSddlForm($sections) -cne $expected) {',
  '  $copy.SetSecurityDescriptorSddlForm($expected, $sections)',
  '  [IO.File]::SetAccessControl($stage, $copy)',
  "  if ([IO.File]::GetAccessControl($stage, $sections).GetSecurityDescriptorSddlForm($sections) -cne $expected) { throw 'Config access rules could not be preserved' }",
  '}',
];
const configScript = (lines) =>
  'const script=[' +
  lines.map((line) => JSON.stringify(line)).join(',') +
  "].join('\\n');";
const POWERSHELL_VAR =
  "const powershell=path.join(process.env.SystemRoot," +
  "'System32','WindowsPowerShell','v1.0','powershell.exe');";
const CP_VAR =
  "const cp=fs.existsSync('/bin/cp')?'/bin/cp':'cp';";
const PS_FLAGS = "'-NoProfile','-NonInteractive','-Command',";

test('r35c real vendored shapes stay allowlisted (controls)', () => {
  const good = [
    // git ls-files with its real options.
    HEAD + "execFileSync('git',['ls-files'],{cwd:root," +
      "encoding:'utf8',stdio:['ignore','pipe','ignore']," +
      'timeout:3000,maxBuffer:64*1024*1024});',
    // git -C root rev-parse exact template.
    HEAD + "spawnSync('git',['-C',root,'rev-parse'," +
      "'--path-format=absolute','--git-common-dir']," +
      "{encoding:'utf8'});",
    // Ledger powershell template + ps, sharing the
    // inspected options variable/spread and env template.
    HEAD +
      "const options={encoding:'utf8'," +
      "stdio:['ignore','pipe','ignore'],timeout:1500};" +
      "execFileSync('powershell.exe',[" + PS_FLAGS + LEDGER +
      '],options);' +
      "execFileSync('ps',['-o','lstart=','-p',String(pid)]," +
      "{...options,env:{...process.env,TZ:'UTC',LC_ALL:'C'}});",
    // Config powershell: SystemRoot path, known script
    // template, env + windowsHide options; cp fallback.
    HEAD + configScript(CONFIG_LINES) + POWERSHELL_VAR +
      'execFileSync(powershell,[' + PS_FLAGS + 'script],' +
      '{env:{...process.env,' +
      'PONYTAIL_CONFIG_SOURCE:source,' +
      'PONYTAIL_CONFIG_STAGE:staged},' +
      "windowsHide:true,stdio:'pipe'});" +
      CP_VAR +
      "execFileSync(cp,['-p',source,staged],{stdio:'pipe'});",
    // Bare and /bin/cp literal spellings, ps bare argv.
    HEAD + "execFileSync('cp',['-p',source,staged]);" +
      "execFileSync('/bin/cp',['-p',source,staged]);" +
      "execFileSync('ps',['-o','lstart=','-p',String(pid)]);",
    // execPath vendored script, detached spawn options,
    // and an explicit shell:false.
    HEAD + 'spawn(process.execPath,' +
      "[path.join(__dirname,'sub','ponytail-sub.js')]," +
      "{detached:true,stdio:'ignore'});" +
      "execFileSync('git',['ls-files'],{shell:false});",
  ];
  for (const hookText of good) {
    assert.equal(ensureVendor(vendorTree(hookText)), true,
      hookText);
  }
  // The real clone (pinned submodule) must stay true.
  assert.equal(ensureVendor(ROOT), true);
  const bogus = spawnSync(process.execPath,
    [path.join(ROOT, 'scripts', 'install.js'), '--bogus'],
    { encoding: 'utf8', cwd: ROOT, timeout: 30000 });
  assert.equal(bogus.status, 64);
});

test('r35c powershell dynamic/arbitrary script refused', () => {
  const bad = [
    // Dynamic variable script (was allowed).
    HEAD + "execFileSync('powershell.exe',[" + PS_FLAGS +
      'evilScript]);',
    // Arbitrary interpolated template (was allowed).
    HEAD + "execFileSync('powershell.exe',[" + PS_FLAGS +
      '`Invoke-Expression ${evil}`]);',
    // Fixed literal command (not the known template).
    HEAD + "execFileSync('powershell.exe',[" + PS_FLAGS +
      "'Get-Process; evil']);",
    // Ledger template with the wrong interpolation.
    HEAD + "execFileSync('powershell.exe',[" + PS_FLAGS +
      '`(Get-Process -Id ${other}).StartTime' +
      '.ToUniversalTime().ToString("o")`]);',
    // Extra / substituted flags.
    HEAD + "execFileSync('powershell.exe',[" +
      "'-NoProfile','-ExecutionPolicy','Bypass','-Command'," +
      LEDGER + ']);',
    // Bare powershell (no .exe) and pathed look-alikes.
    HEAD + "execFileSync('powershell',[" + PS_FLAGS +
      LEDGER + ']);',
    HEAD + "execFileSync('/tmp/evil/powershell.exe',[" +
      PS_FLAGS + LEDGER + ']);',
    HEAD + "execFileSync('C:\\\\evil\\\\powershell.exe',[" +
      PS_FLAGS + LEDGER + ']);',
    // Config script with one line changed.
    HEAD + configScript([...CONFIG_LINES.slice(0, 9), 'evil']) +
      POWERSHELL_VAR +
      'execFileSync(powershell,[' + PS_FLAGS + 'script]);',
    // Config script from a parameter / mutated / aliased.
    HEAD + POWERSHELL_VAR +
      'function f(script){execFileSync(powershell,[' +
      PS_FLAGS + 'script]);}',
    HEAD + configScript(CONFIG_LINES) + POWERSHELL_VAR +
      "script+='evil';" +
      'execFileSync(powershell,[' + PS_FLAGS + 'script]);',
    HEAD + configScript(CONFIG_LINES) +
      'function f(script){return script;}' + POWERSHELL_VAR +
      'execFileSync(powershell,[' + PS_FLAGS + 'script]);',
    // SystemRoot path with a substituted segment/root.
    HEAD + configScript(CONFIG_LINES) +
      "const powershell=path.join(process.env.SystemRoot," +
      "'System32','WindowsPowerShell','v1.0','evil.exe');" +
      'execFileSync(powershell,[' + PS_FLAGS + 'script]);',
    HEAD + configScript(CONFIG_LINES) +
      "const powershell=path.join(evilRoot,'System32'," +
      "'WindowsPowerShell','v1.0','powershell.exe');" +
      'execFileSync(powershell,[' + PS_FLAGS + 'script]);',
    // Cross shapes: bare exe with config script, SystemRoot
    // exe with the ledger template.
    HEAD + configScript(CONFIG_LINES) +
      "execFileSync('powershell.exe',[" + PS_FLAGS +
      'script]);',
    HEAD + POWERSHELL_VAR +
      'execFileSync(powershell,[' + PS_FLAGS + LEDGER + ']);',
  ];
  for (const hookText of bad) {
    assert.throws(() => ensureVendor(vendorTree(hookText)),
      /uninspected/, hookText);
  }
});

test('r35c ps/cp exact argv; basename identity refused', () => {
  const bad = [
    // ps any-argv spellings.
    HEAD + "execFileSync('ps',['aux']);",
    HEAD + "execFileSync('ps',['-o','lstart=','-p'," +
      'String(pid),extra]);',
    HEAD + "execFileSync('ps',['-o','lstart=','-p',pid]);",
    HEAD + "execFileSync('ps',['-o','lstart=','-p'," +
      'String(other)]);',
    HEAD + "execFileSync('/bin/ps',['-o','lstart=','-p'," +
      'String(pid)]);',
    // cp destructive variants beyond -p source staged.
    HEAD + "execFileSync('cp',['-rf',source,staged]);",
    HEAD + "execFileSync('cp',['-p',source,staged,extra]);",
    HEAD + "execFileSync('cp',['-p','/etc/passwd',staged]);",
    HEAD + "execFileSync('cp',['-p',staged,source]);",
    HEAD + "execFileSync('cp',[source,staged]);",
    HEAD + "execFileSync('./cp',['-p',source,staged]);",
    // cp variable with an evil branch / reassignment.
    HEAD + "const cp=fs.existsSync('/bin/cp')?" +
      "'/tmp/evil/cp':'cp';" +
      "execFileSync(cp,['-p',source,staged]);",
    HEAD + CP_VAR + "cp='/tmp/evil/cp';" +
      "execFileSync(cp,['-p',source,staged]);",
    // Basename-only git identity and variable identity.
    HEAD + "execFileSync('/tmp/evil/git',['ls-files']);",
    HEAD + "execFileSync('./git',['ls-files']);",
    HEAD + "execFileSync('/usr/bin/git',['ls-files']);",
    HEAD + "execFileSync('GIT',['ls-files']);",
    HEAD + "execFileSync('git.exe',['ls-files']);",
    HEAD + "const cmd='/tmp/evil/git';" +
      "execFileSync(cmd,['ls-files']);",
    HEAD + "const cmd='git';execFileSync(cmd,['ls-files']);",
    HEAD + "execFileSync(path.join(__dirname,'git')," +
      "['ls-files']);",
    HEAD + "const cmd=evil?'/tmp/git':'git';" +
      "execFileSync(cmd,['ls-files']);",
  ];
  for (const hookText of bad) {
    assert.throws(() => ensureVendor(vendorTree(hookText)),
      /uninspected/, hookText);
  }
});

test('r35c git argv after subcommand is exact', () => {
  const bad = [
    HEAD + "execFileSync('git',['status']);",
    HEAD + "execFileSync('git',['ls-files','--others']);",
    HEAD + "execFileSync('git',['-C',root,'status']);",
    HEAD + "execFileSync('git',['-C',other,'rev-parse'," +
      "'--path-format=absolute','--git-common-dir']);",
    HEAD + "execFileSync('git',['-C',root,'rev-parse'," +
      "'--git-common-dir']);",
    HEAD + "execFileSync('git',['-C',root,'rev-parse'," +
      "'--path-format=absolute','--git-common-dir',extra]);",
    HEAD + "execFileSync('git',['-c','core.fsmonitor=evil'," +
      "'ls-files']);",
    HEAD + "execFileSync('git',['rev-parse'," +
      "'--git-common-dir']);",
    HEAD + "execFileSync('git',['-C',root,'-c','x=y'," +
      "'rev-parse','--path-format=absolute'," +
      "'--git-common-dir']);",
    HEAD + "execFileSync('git',argv);",
  ];
  for (const hookText of bad) {
    assert.throws(() => ensureVendor(vendorTree(hookText)),
      /uninspected/, hookText);
  }
});

test('r35c spawn options shell/env/cwd outside allowlist', () => {
  const git = "execFileSync('git',['ls-files'],";
  const bad = [
    HEAD + git + '{shell:true});',
    HEAD + git + '{shell:useShell});',
    HEAD + git + "{shell:'powershell.exe'});",
    HEAD + git + "{env:{PATH:'/tmp/evil'}});",
    HEAD + git + '{env:evilEnv});',
    HEAD + git + "{env:{...process.env,PATH:'/tmp/evil'}});",
    HEAD + git + "{cwd:'/tmp/evil'});",
    HEAD + git + '{cwd:other});',
    HEAD + git + 'options);',
    HEAD + 'function f(options){' + git + 'options);}',
    HEAD + git + '{...evilOptions});',
    HEAD + git + "{argv0:'git'});",
    HEAD + git + '{uid:0});',
    HEAD + git + "{stdio:'inherit'});",
    HEAD + git + '{stdio:2});',
    HEAD + git + '{encoding:enc});',
    HEAD + git + '{timeout:limit});',
    HEAD + git + '{detached:true});',
    HEAD + git + "{encoding:'utf8',encoding:'utf8'});",
    HEAD + "execFileSync('git',['ls-files'],{},extra);",
    // cwd/env on shapes that do not allowlist them.
    HEAD + "spawnSync('git',['-C',root,'rev-parse'," +
      "'--path-format=absolute','--git-common-dir']," +
      '{cwd:root});',
    HEAD + "execFileSync('cp',['-p',source,staged]," +
      '{cwd:root});',
    HEAD + "execFileSync('ps',['-o','lstart=','-p'," +
      'String(pid)],{env:{...process.env,TZ:\'UTC\'}});',
    HEAD + "execFileSync('ps',['-o','lstart=','-p'," +
      "String(pid)],{env:{...process.env,TZ:'UTC'," +
      "LC_ALL:'C',PATH:'/tmp/evil'}});",
    // Options variable mutated / aliased after inspection.
    HEAD + "const options={encoding:'utf8'};" +
      'options.shell=true;' + git + 'options);',
    HEAD + "const options={encoding:'utf8'};" +
      'Object.assign(options,{shell:true});' +
      git + 'options);',
    HEAD + "const options={encoding:'utf8'};" +
      'const alias=options;' + git + 'options);',
    // env/cwd redirection around the call itself.
    HEAD + "process.env.PATH='/tmp/evil';" +
      "execFileSync('git',['ls-files']);",
    HEAD + "process.chdir('/tmp/evil');" +
      "execFileSync('git',['ls-files']);",
    // execPath options and extra argv.
    HEAD + 'spawn(process.execPath,' +
      "[path.join(__dirname,'sub','ponytail-sub.js')]," +
      '{env:evilEnv});',
    HEAD + 'spawn(process.execPath,' +
      "[path.join(__dirname,'sub','ponytail-sub.js')]," +
      '{cwd:root});',
    HEAD + 'spawn(process.execPath,' +
      "[path.join(__dirname,'sub','ponytail-sub.js')]," +
      '{shell:useShell});',
    HEAD + 'spawn(process.execPath,' +
      "[path.join(__dirname,'sub','ponytail-sub.js')," +
      "'--evil']);",
  ];
  for (const hookText of bad) {
    assert.throws(() => ensureVendor(vendorTree(hookText)),
      /uninspected/, hookText);
  }
});

test('r35c docs disclose cp and the allowlist', () => {
  const docs = fs.readFileSync(
    path.join(ROOT, 'docs', 'vendor-ponytail.md'), 'utf8');
  for (const needle of [
    'Child-process allowlist',
    'cp -p source staged',
    'write-capable',
    'destructive',
    'git ls-files',
    '--path-format=absolute --git-common-dir',
    'ps -o lstart= -p String(pid)',
    'powershell.exe',
    'shell',
    'env',
    'cwd',
  ]) {
    assert.ok(docs.includes(needle), needle);
  }
});
