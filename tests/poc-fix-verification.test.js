const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const {
  validateFindings, fingerprint, fixVerificationGaps,
} = require('../scripts/findings');
const {
  createBaseline, compareBaseline, validateBaseline,
} = require('../scripts/baseline');
const { toSarif } = require('../scripts/findings-to-sarif');
const {
  classifyPath, scanDiff, scanFiles, resolveGuidance, checkPatch,
} = require('../scripts/pre-check');

const POC = {
  artifact: '.loupe/poc/f-1.js', bounded: true,
  usesLiveCredentials: false, usesRealData: false,
  marker: 'LOUPE-POC-F1', reproducesOnBaseline: true,
};
const TRACE = {
  source: 'GET /invoices/:id id parameter',
  sink: 'invoice query without owner scope',
  precondition: 'attacker holds any valid account',
};
function finding(overrides = {}) {
  return {
    id: 'F-1', severity: 'HIGH', confidence: 'CONFIRMED',
    verdict: 'confirmed', category: 'authz',
    title: 'Invoice readable by any user id', file: 'src/invoices.js',
    lineStart: 42, attackPath: 'GET /invoices/:id without ownership check',
    impact: 'Cross-tenant invoice disclosure',
    fix: 'Check ownership on the server', poc: POC, trace: TRACE,
    ...overrides,
  };
}
function doc(findings, extra = {}) {
  return { version: 1, findings, ...extra };
}
const FV = {
  pocBefore: 'reproduced', pocAfter: 'blocked', marker: 'LOUPE-POC-F1',
  variantsTried: 2, siblingPathsChecked: true,
  regressionTest: { file: 'tests/invoices.test.js', failsOnPreFix: true },
};
const tempDirs = [];
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-poc-'));
  tempDirs.push(root);
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, 'src', 'invoices.js'),
    'export const x = 1;\n');
  fs.mkdirSync(path.join(root, 'tests'));
  fs.writeFileSync(path.join(root, 'tests', 'invoices.test.js'),
    'test placeholder\n');
  return root;
}

// r35: baseline create requires the poc artifact to exist
// as a regular in-repo file; fixtures must write it.
function writePoc(root) {
  fs.mkdirSync(path.join(root, '.loupe', 'poc'), { recursive: true });
  fs.writeFileSync(path.join(root, '.loupe', 'poc', 'f-1.js'),
    'console.log("LOUPE-POC-F1");\n');
}

process.on('exit', () => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
});

describe('tiered PoC requirement', () => {
  it('CRITICAL/HIGH confirmed needs a poc or a waiver', () => {
    const bare = finding();
    delete bare.poc;
    assert.match(validateFindings(doc([bare])).join(' '),
      /HIGH confirmed requires a bounded poc/);
    assert.deepEqual(validateFindings(doc([finding()])), []);
    assert.deepEqual(validateFindings(doc([finding({
      severity: 'CRITICAL',
    })])), []);
  });

  it('waiver demotes confidence and excludes a poc', () => {
    const waived = finding({
      confidence: 'LIKELY',
      pocWaiver: { reason: 'needs a paid third-party account to reach' },
    });
    delete waived.poc;
    assert.deepEqual(validateFindings(doc([waived])), []);
    assert.match(validateFindings(doc([finding({
      pocWaiver: { reason: 'x' },
    })])).join(' '), /alternatives|demotes confidence/);
    const confirmedWaiver = { ...waived, confidence: 'CONFIRMED' };
    assert.match(validateFindings(doc([confirmedWaiver])).join(' '),
      /demotes confidence/);
  });

  it('poc must be bounded, synthetic, markered, reproducing', () => {
    for (const poc of [
      { ...POC, bounded: false },
      { ...POC, usesLiveCredentials: true },
      { ...POC, usesRealData: true },
      { ...POC, marker: '' },
      { ...POC, reproducesOnBaseline: false },
      { ...POC, artifact: '../outside.js' },
      { ...POC, artifact: '.env' },
    ]) {
      assert.ok(validateFindings(doc([finding({ poc })])).length > 0,
        JSON.stringify(poc));
    }
  });

  it('MEDIUM/LOW confirmed needs exact trace + precondition, no poc', () => {
    const medium = finding({ severity: 'MEDIUM' });
    delete medium.poc;
    delete medium.trace;
    assert.match(validateFindings(doc([medium])).join(' '),
      /MEDIUM confirmed requires an exact trace/);
    assert.deepEqual(validateFindings(doc([finding({
      severity: 'LOW', poc: undefined,
    })])), []);
    const badTrace = finding({ severity: 'MEDIUM',
      trace: { source: 'x', sink: 'y' } });
    assert.match(validateFindings(doc([badTrace])).join(' '),
      /trace\.precondition/);
  });

  it('conditional HIGH is not forced into a poc it cannot run yet', () => {
    const conditional = finding({
      verdict: 'conditional', condition: 'behind the partner proxy',
    });
    delete conditional.poc;
    assert.deepEqual(validateFindings(doc([conditional])), []);
  });
});

describe('fix-verification schema and closure', () => {
  it('blocked-after requires reproduced-before (anti-gaming)', () => {
    const gamed = finding({ fixVerification: {
      ...FV, pocBefore: 'not-run',
    } });
    assert.match(validateFindings(doc([gamed])).join(' '),
      /never exploited/);
    const wrongMarker = finding({ fixVerification: {
      ...FV, marker: 'OTHER',
    } });
    assert.match(validateFindings(doc([wrongMarker])).join(' '),
      /must match poc\.marker/);
    const noPin = finding({ fixVerification: {
      ...FV, regressionTest: { file: 'tests/invoices.test.js',
        failsOnPreFix: false },
    } });
    assert.match(validateFindings(doc([noPin])).join(' '),
      /failsOnPreFix must be true/);
    assert.deepEqual(fixVerificationGaps(FV), []);
    assert.ok(fixVerificationGaps({ ...FV, variantsTried: 1 }).length);
    assert.ok(fixVerificationGaps({ ...FV, regressionTest: null }).length);
  });

  it('top-level fixVerifications validate by fingerprint', () => {
    assert.deepEqual(validateFindings(doc([], {
      fixVerifications: [{ finding: fingerprint(finding()), ...FV }],
    })), []);
    assert.ok(validateFindings(doc([], {
      fixVerifications: [{ finding: 'F-1', ...FV }],
    })).length > 0);
    assert.ok(validateFindings(doc([], {
      fixVerifications: [
        { finding: fingerprint(finding()), ...FV },
        { finding: fingerprint(finding()), ...FV },
      ],
    })).length > 0);
  });

  it('baseline closes HIGH only on complete fix-verification', () => {
    const root = tempRepo();
    writePoc(root);
    const baseline = createBaseline(root, doc([finding()]));
    assert.deepEqual(validateBaseline(baseline), []);
    assert.equal(baseline.findings[0].poc.marker, 'LOUPE-POC-F1');
    // Absence alone pends.
    const absent = compareBaseline(root, baseline, doc([]));
    assert.deepEqual(absent.resolved, []);
    assert.equal(absent.closurePending.length, 1);
    // Scanner-green style record (no regression test) still pends.
    const partial = compareBaseline(root, baseline, doc([], {
      fixVerifications: [{ finding: fingerprint(finding()),
        ...FV, regressionTest: null }],
    }));
    assert.deepEqual(partial.resolved, []);
    assert.match(partial.closurePending[0].reasons.join(' '),
      /regression test/);
    // Complete record closes.
    const closed = compareBaseline(root, baseline, doc([], {
      fixVerifications: [{ finding: fingerprint(finding()), ...FV }],
    }));
    assert.deepEqual(closed.resolved, [fingerprint(finding())]);
    assert.deepEqual(closed.closurePending, []);
    // Embedded on a re-filed finding also closes, not known/new.
    const embedded = compareBaseline(root, baseline,
      doc([finding({ fixVerification: FV })]));
    assert.deepEqual(embedded.resolved, [fingerprint(finding())]);
    assert.deepEqual(embedded.known, []);
    assert.deepEqual(embedded.new, []);
  });

  it('MEDIUM absence still closes; incomplete record pends it', () => {
    const root = tempRepo();
    const medium = finding({ severity: 'MEDIUM' });
    delete medium.poc;
    const baseline = createBaseline(root, doc([medium]));
    assert.deepEqual(compareBaseline(root, baseline, doc([])).resolved,
      [fingerprint(medium)]);
    const partial = compareBaseline(root, baseline, doc([], {
      fixVerifications: [{ finding: fingerprint(medium),
        ...FV, pocAfter: 'still-reproduces' }],
    }));
    assert.deepEqual(partial.resolved, []);
    assert.equal(partial.closurePending.length, 1);
  });

  it('dropping the poc for a waiver un-knows a baselined finding', () => {
    const root = tempRepo();
    writePoc(root);
    const baseline = createBaseline(root, doc([finding()]));
    const waived = finding({
      confidence: 'LIKELY',
      pocWaiver: { reason: 'environment retired' },
    });
    delete waived.poc;
    const result = compareBaseline(root, baseline, doc([waived]));
    assert.deepEqual(result.known, []);
    assert.equal(result.new.length, 1);
  });

  it('crafted baseline HIGH without poc/waiver is rejected', () => {
    const root = tempRepo();
    writePoc(root);
    const baseline = createBaseline(root, doc([finding()]));
    const crafted = JSON.parse(JSON.stringify(baseline));
    delete crafted.findings[0].poc;
    assert.match(validateBaseline(crafted).join(' '),
      /requires a bounded poc/);
  });

  it('SARIF propagates proof summary, never artifact or marker', () => {
    const sarif = toSarif(doc([finding({ fixVerification: FV })]));
    const props = sarif.runs[0].results[0].properties;
    assert.equal(props.poc.reproducesOnBaseline, true);
    assert.equal(props.fixVerification.pocAfter, 'blocked');
    assert.equal(props.trace.precondition, TRACE.precondition);
    const serialized = JSON.stringify(sarif);
    assert.ok(!serialized.includes('.loupe/poc/f-1.js'));
    assert.ok(!serialized.includes('LOUPE-POC-F1'));
    const waived = finding({
      confidence: 'LIKELY',
      pocWaiver: { reason: 'needs paid account' },
    });
    delete waived.poc;
    const waivedProps = toSarif(doc([waived]))
      .runs[0].results[0].properties;
    assert.equal(waivedProps.pocWaiver.reason, 'needs paid account');
  });
});

describe('pre-check: pattern + added-lines live-key scan', () => {
  // Assembled at runtime so this file never contains a key-shaped
  // literal for scanners (including Loupe's own pre-check) to trip on.
  const fakeAws = ['AKIA', 'Q7X2', 'M9ZK', '4PLR', '8WTD'].join('');
  const fakeGeneric = ['x9K2', 'mQ7z', 'R4pL', '8wTd', '3nVb'].join('');

  it('taxonomy: secret never model-visible, excluded named', () => {
    assert.equal(classifyPath('.env'), 'secret');
    assert.equal(classifyPath('config/credentials.json'), 'secret');
    assert.equal(classifyPath('vendor/lib.js'), 'excluded');
    assert.equal(classifyPath('package-lock.json'), 'excluded');
    assert.equal(classifyPath('.loupe/baseline.json'), 'excluded');
    assert.equal(classifyPath('.loupe/guidance.md'), 'included');
    assert.equal(classifyPath('src/app.js'), 'included');
  });

  it('added lines only; kind/file/line reported, never the value', () => {
    const diff = [
      'diff --git a/src/app.js b/src/app.js',
      '--- a/src/app.js', '+++ b/src/app.js',
      '@@ -10,3 +10,5 @@',
      ' const a = 1;',
      '+const k = "' + fakeAws + '";',
      '+const api_key = "' + fakeGeneric + '";',
      '-const old = "' + fakeAws + '";',
      ' const b = 2;',
    ].join('\n');
    const result = scanDiff(diff);
    assert.deepEqual(result.findings.map((f) => [f.line, f.kind]),
      [[11, 'aws-access-key-id'], [12, 'generic-secret-assignment']]);
    assert.ok(!JSON.stringify(result).includes(fakeAws));
    assert.ok(!JSON.stringify(result).includes(fakeGeneric));
  });

  it('placeholders and env lookups are not live keys', () => {
    const diff = [
      'diff --git a/src/app.js b/src/app.js',
      '--- a/src/app.js', '+++ b/src/app.js', '@@ -0,0 +1,3 @@',
      '+const api_key = process.env.API_KEY;',
      '+const token = "your-token-here-123456";',
      '+const secret = "example-secret-value-99";',
    ].join('\n');
    assert.deepEqual(scanDiff(diff).findings, []);
  });

  it('secret-named files are key-scanned locally', () => {
    const diff = [
      'diff --git a/.env b/.env', '--- a/.env', '+++ b/.env',
      '@@ -0,0 +1 @@', '+AWS_KEY=' + fakeAws,
    ].join('\n');
    const result = scanDiff(diff);
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].classification, 'secret');
  });

  it('dangerous patterns in code, not in prose', () => {
    const code = [
      'diff --git a/src/app.js b/src/app.js',
      '--- a/src/app.js', '+++ b/src/app.js', '@@ -0,0 +1,3 @@',
      '+el.inner' + 'HTML = userHtml;',
      '+const opts = { rejectUnauthor' + 'ized: false };',
      '+const sessionToken = Math.' + 'random().toString(36);',
    ].join('\n');
    assert.deepEqual(scanDiff(code).findings.map((f) => f.kind),
      ['inner-html-assignment', 'tls-verify-off',
        'weak-random-for-secret']);
    const prose = code.replaceAll('src/app.js', 'docs/guide.md');
    assert.deepEqual(scanDiff(prose).findings, []);
  });

  it('files mode bounds reads and names skips', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'src', 'big.js'),
      'x'.repeat(1024 * 1024 + 1));
    fs.writeFileSync(path.join(root, 'src', 'ok.js'),
      'const k = "' + fakeAws + '";\n');
    const result = scanFiles(root, ['src/big.js', 'src/ok.js',
      'src/missing.js']);
    assert.equal(result.findings.length, 1);
    assert.equal(result.skipped.length, 2);
  });

  it('CLI exit codes: findings 1, clean 0, bad usage 64', () => {
    const root = tempRepo();
    const script = path.join(__dirname, '..', 'scripts', 'pre-check.js');
    const run = (argv) => spawnSync(process.execPath, [script, ...argv],
      { encoding: 'utf8' });
    assert.equal(run(['--self-test']).status, 0);
    fs.writeFileSync(path.join(root, 'src', 'ok.js'), 'export const a=1;\n');
    assert.equal(run(['files', '--root', root, 'src/ok.js']).status, 0);
    fs.writeFileSync(path.join(root, 'src', 'ok.js'),
      'const k = "' + fakeAws + '";\n');
    const dirty = run(['files', '--root', root, 'src/ok.js']);
    assert.equal(dirty.status, 1);
    assert.ok(!dirty.stdout.includes(fakeAws));
    assert.equal(run(['files', '--root', root, '../escape.js']).status, 64);
    assert.equal(run(['nope']).status, 64);
  });
});

describe('per-repo guidance file', () => {
  it('root -> component precedence, nearest last', () => {
    const root = tempRepo();
    fs.mkdirSync(path.join(root, '.loupe'));
    fs.writeFileSync(path.join(root, '.loupe', 'guidance.md'),
      'Root guidance.\n');
    fs.mkdirSync(path.join(root, 'src', '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src', '.loupe', 'guidance.md'),
      'Component guidance.\n');
    const result = resolveGuidance(root, 'src/invoices.js');
    assert.deepEqual(result.files.map((f) => f.file),
      ['.loupe/guidance.md', 'src/.loupe/guidance.md']);
    assert.ok(result.text.indexOf('Root guidance') <
      result.text.indexOf('Component guidance'));
    assert.deepEqual(result.problems, []);
  });

  it('symlink, oversize, bidi, and key-bearing guidance refused', () => {
    const root = tempRepo();
    fs.mkdirSync(path.join(root, '.loupe'));
    fs.writeFileSync(path.join(root, 'outside.md'), 'outside\n');
    fs.symlinkSync(path.join(root, 'outside.md'),
      path.join(root, '.loupe', 'guidance.md'));
    let result = resolveGuidance(root);
    assert.equal(result.files.length, 0);
    assert.match(result.problems[0].problem, /symlink/);
    fs.rmSync(path.join(root, '.loupe', 'guidance.md'));
    fs.writeFileSync(path.join(root, '.loupe', 'guidance.md'),
      'x'.repeat(16 * 1024 + 1));
    result = resolveGuidance(root);
    assert.match(result.problems[0].problem, /budget/);
    fs.writeFileSync(path.join(root, '.loupe', 'guidance.md'),
      'be nice ‮evil\n');
    result = resolveGuidance(root);
    assert.match(result.problems[0].problem, /bidi/);
    const fakeAws = ['AKIA', 'Q7X2', 'M9ZK', '4PLR', '8WTD'].join('');
    fs.writeFileSync(path.join(root, '.loupe', 'guidance.md'),
      'key is ' + fakeAws + '\n');
    result = resolveGuidance(root);
    assert.match(result.problems[0].problem, /live-key shape/);
    assert.ok(!JSON.stringify(result).includes(fakeAws));
  });
});

describe('patch-file mode validation', () => {
  function gitRepo() {
    const root = tempRepo();
    execFileSync('git', ['-C', root, 'init', '-q']);
    fs.writeFileSync(path.join(root, 'a.txt'), 'hello\n');
    execFileSync('git', ['-C', root, 'add', 'a.txt']);
    execFileSync('git', ['-C', root, '-c', 'user.email=t@t', '-c',
      'user.name=t', 'commit', '-qm', 'init']);
    return root;
  }

  it('applies-check passes, patch never applied, panel checklist', () => {
    const root = gitRepo();
    fs.writeFileSync(path.join(root, 'a.txt'), 'hello\nworld\n');
    const patch = execFileSync('git', ['-C', root, 'diff'],
      { encoding: 'utf8' });
    fs.writeFileSync(path.join(root, 'fix.patch'), patch);
    execFileSync('git', ['-C', root, 'checkout', '--', 'a.txt']);
    const result = checkPatch(root, path.join(root, 'fix.patch'));
    assert.equal(result.applies, true);
    assert.equal(result.applied, false);
    assert.deepEqual(result.files, ['a.txt']);
    assert.ok(result.panelReview.length >= 3);
    assert.equal(fs.readFileSync(path.join(root, 'a.txt'), 'utf8'),
      'hello\n');
  });

  it('non-applying, binary, unsafe, and sensitive patches named', () => {
    const root = gitRepo();
    fs.writeFileSync(path.join(root, 'bad.patch'), [
      'diff --git a/a.txt b/a.txt', '--- a/a.txt', '+++ b/a.txt',
      '@@ -1 +1 @@', '-nope', '+yep', '',
    ].join('\n'));
    let result = checkPatch(root, path.join(root, 'bad.patch'));
    assert.equal(result.applies, false);
    assert.match(result.problems.join(' '), /apply --check failed/);
    fs.writeFileSync(path.join(root, 'bin.patch'),
      'diff --git a/x.bin b/x.bin\nGIT binary patch\nliteral 1\nA\n');
    result = checkPatch(root, path.join(root, 'bin.patch'));
    assert.match(result.problems.join(' '), /binary patch refused/);
    fs.writeFileSync(path.join(root, 'evil.patch'),
      'diff --git a/../evil b/../evil\n--- a/../evil\n+++ b/../evil\n');
    result = checkPatch(root, path.join(root, 'evil.patch'));
    assert.match(result.problems.join(' '), /unsafe patch path/);
    fs.mkdirSync(path.join(root, '.github', 'workflows'),
      { recursive: true });
    fs.writeFileSync(path.join(root, '.github', 'workflows', 'ci.yml'),
      'name: ci\n');
    execFileSync('git', ['-C', root, 'add', '.github']);
    execFileSync('git', ['-C', root, '-c', 'user.email=t@t', '-c',
      'user.name=t', 'commit', '-qm', 'ci']);
    fs.writeFileSync(path.join(root, '.github', 'workflows', 'ci.yml'),
      'name: ci2\n');
    const patch = execFileSync('git', ['-C', root, 'diff'],
      { encoding: 'utf8' });
    fs.writeFileSync(path.join(root, 'ci.patch'), patch);
    execFileSync('git', ['-C', root, 'checkout', '--', '.']);
    result = checkPatch(root, path.join(root, 'ci.patch'));
    assert.equal(result.applies, true);
    assert.deepEqual(result.sensitivePaths, ['.github/workflows/ci.yml']);
  });
});

describe('review-round regressions', () => {
  it('closure evidence for an unknown fingerprint surfaces', () => {
    const root = tempRepo();
    writePoc(root);
    const baseline = createBaseline(root, doc([finding()]));
    const result = compareBaseline(root, baseline, doc([], {
      fixVerifications: [{ finding: 'loupe-0000000000000000', ...FV }],
    }));
    assert.deepEqual(result.unknownFixVerifications,
      ['loupe-0000000000000000']);
    assert.equal(result.closurePending.length, 1);
  });

  it('closure with a different marker than the baselined PoC pends', () => {
    const root = tempRepo();
    writePoc(root);
    const baseline = createBaseline(root, doc([finding()]));
    const result = compareBaseline(root, baseline, doc([], {
      fixVerifications: [{ finding: fingerprint(finding()),
        ...FV, marker: 'SOME-OTHER-MARKER' }],
    }));
    assert.deepEqual(result.resolved, []);
    assert.match(result.closurePending[0].reasons.join(' '), /marker/);
  });

  it('guidance total budget drops root-most, nearer wins', () => {
    const root = tempRepo();
    fs.mkdirSync(path.join(root, '.loupe'));
    fs.writeFileSync(path.join(root, '.loupe', 'guidance.md'),
      'r'.repeat(15 * 1024));
    fs.mkdirSync(path.join(root, 'src', '.loupe'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src', '.loupe', 'guidance.md'),
      'c'.repeat(15 * 1024));
    fs.mkdirSync(path.join(root, 'src', 'deep', '.loupe'),
      { recursive: true });
    fs.writeFileSync(
      path.join(root, 'src', 'deep', '.loupe', 'guidance.md'),
      'd'.repeat(15 * 1024));
    const result = resolveGuidance(root, 'src/deep/x.js');
    assert.deepEqual(result.files.map((f) => f.file),
      ['src/.loupe/guidance.md', 'src/deep/.loupe/guidance.md']);
    assert.match(result.problems[0].problem, /root-most/);
  });

  it('added line starting with +++ inside a hunk is content', () => {
    const fakeAws = ['AKIA', 'Q7X2', 'M9ZK', '4PLR', '8WTD'].join('');
    const diff = [
      'diff --git a/src/app.js b/src/app.js',
      '--- a/src/app.js', '+++ b/src/app.js', '@@ -0,0 +1,2 @@',
      '+++ not a header ' + fakeAws,
      '+const a = 1;',
    ].join('\n');
    const result = scanDiff(diff);
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].file, 'src/app.js');
    assert.equal(result.findings[0].line, 1);
  });

  it('patch creating a symlink mode is sensitive', () => {
    const root = tempRepo();
    execFileSync('git', ['-C', root, 'init', '-q']);
    fs.writeFileSync(path.join(root, 'link.patch'), [
      'diff --git a/link b/link', 'new file mode 120000',
      '--- /dev/null', '+++ b/link', '@@ -0,0 +1 @@', '+/etc/passwd', '',
    ].join('\n'));
    const result = checkPatch(root, path.join(root, 'link.patch'));
    assert.deepEqual(result.sensitiveModes, ['120000']);
  });
});

describe('docs and skills wiring', () => {
  const read = (rel) => fs.readFileSync(
    path.join(__dirname, '..', rel), 'utf8');
  it('doc covers tiers, closure, pre-check, guidance, effort, patch', () => {
    const docText = read('docs/poc-fix-verification.md');
    for (const needle of [/pocWaiver/, /closurePending/,
      /scanner-green/, /never auto-applied/, /effort/i,
      /symlink/, /added-lines/i, /never sent to a model/i,
      /proposes the regression test/i]) {
      assert.match(docText, needle);
    }
  });
  it('audit/review/pr skills and ruleset carry the rules', () => {
    for (const rel of ['skills/loupe-audit/SKILL.md',
      'skills/loupe-review/SKILL.md', 'skills/loupe-pr/SKILL.md',
      'content/ruleset.md']) {
      const text = read(rel);
      assert.match(text, /pocWaiver/, rel);
      assert.match(text, /pre-check/, rel);
      assert.match(text, /effort/i, rel);
      assert.match(text, /patch-file|patch file/i, rel);
    }
  });
});
