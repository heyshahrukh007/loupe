const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const { validateFindings, fingerprint } = require('../scripts/findings');
const { createBaseline, compareBaseline, validateBaseline } = require('../scripts/baseline');
const { toSarif } = require('../scripts/findings-to-sarif');

function finding(overrides = {}) {
  return {
    id: 'F-1',
    severity: 'HIGH',
    confidence: 'CONFIRMED',
    verdict: 'confirmed',
    category: 'authz',
    title: 'Invoice readable by any user id',
    file: 'src/invoices.js',
    lineStart: 42,
    lineEnd: 48,
    attackPath: 'GET /invoices/:id without ownership check',
    impact: 'Cross-tenant invoice disclosure',
    fix: 'Check ownership on the server before returning the invoice',
    ...overrides,
  };
}

function doc(findings) {
  return { version: 1, generatedAt: '2026-12-24T00:00:00.000Z', findings };
}

function symlinkOrSkip(t, target, dest, type) {
  try {
    fs.symlinkSync(target, dest, type);
    return true;
  } catch (error) {
    if (error.code === 'EPERM') {
      t.skip('symlink privilege required');
      return false;
    }
    throw error;
  }
}

const tempDirs = [];
function tempRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'loupe-baseline-'));
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, '.gitignore'), '.loupe/\n');
  execFileSync('git', ['-C', root, 'init', '-q']);
  fs.writeFileSync(path.join(root, 'src', 'invoices.js'), 'export const x = 1;\n');
  fs.writeFileSync(path.join(root, 'src', 'other.js'), 'export const y = 2;\n');
  tempDirs.push(root);
  return root;
}

describe('findings schema', () => {
  it('accepts a valid document', () => {
    assert.deepEqual(validateFindings(doc([finding()])), []);
  });

  it('rejects bad severity, verdict, path, and lines with clear errors', () => {
    const errors = validateFindings(doc([finding({
      severity: 'SEVERE', verdict: 'maybe', file: '../secret.js', lineStart: 0,
    })]));
    assert.equal(errors.length, 4);
    assert.match(errors.join('\n'), /severity must be one of/);
    assert.match(errors.join('\n'), /repository-relative/);
  });

  it('requires condition for conditional and reason for refuted', () => {
    assert.match(
      validateFindings(doc([finding({ verdict: 'conditional' })])).join('\n'),
      /condition must be a non-empty string/);
    assert.match(
      validateFindings(doc([finding({ verdict: 'refuted' })])).join('\n'),
      /verdictReason must be a non-empty string/);
    assert.deepEqual(validateFindings(doc([
      finding({ verdict: 'conditional', condition: 'only if the proxy strips auth' }),
    ])), []);
  });

  it('rejects duplicate ids and wrong version', () => {
    const errors = validateFindings({ version: 2, findings: [finding(), finding()] });
    assert.match(errors.join('\n'), /version must be 1/);
    assert.match(errors.join('\n'), /duplicate id/);
  });

  it('fingerprint is stable across line moves and title casing', () => {
    const a = fingerprint(finding());
    const b = fingerprint(finding({ lineStart: 99, title: 'INVOICE readable by any user-id!' }));
    assert.equal(a, b);
    assert.notEqual(a, fingerprint(finding({ file: 'src/other.js' })));
  });
});

describe('baseline', () => {
  it('creates and compares: known, new, resolved, changed, added, removed', () => {
    const root = tempRepo();
    fs.mkdirSync(path.join(root, 'docs'));
    fs.writeFileSync(path.join(root, 'docs', 'old.js'), 'old\n');
    const baseline = createBaseline(root, doc([finding()]), {
      generatedAt: '2026-12-24T00:00:00.000Z',
    });
    assert.equal(baseline.version, 1);
    assert.equal(baseline.findings[0].status, 'known');
    assert.deepEqual(validateBaseline(baseline), []);

    // Same finding again (moved lines) + one new; one file added, one removed.
    // (invoices.js untouched, so the baselined finding stays known.)
    fs.writeFileSync(path.join(root, 'docs', 'new.js'), 'export const z = 3;\n');
    fs.rmSync(path.join(root, 'docs', 'old.js'));
    const result = compareBaseline(root, baseline, doc([
      finding({ lineStart: 100 }),
      finding({ id: 'F-2', title: 'Stored XSS in profile', category: 'injection', file: 'docs/new.js' }),
    ]));
    assert.deepEqual(result.known, [fingerprint(finding())]);
    assert.equal(result.new.length, 1);
    assert.equal(result.new[0].id, 'F-2');
    assert.deepEqual(result.resolved, []);
    assert.deepEqual(result.changedFiles, []);
    assert.deepEqual(result.addedFiles, ['docs/new.js']);
    assert.deepEqual(result.removedFiles, ['docs/old.js']);

    fs.writeFileSync(path.join(root, 'src', 'invoices.js'), 'export const x = 2;\n');
    assert.deepEqual(compareBaseline(root, baseline, null).changedFiles, ['src/invoices.js']);
    const resolved = compareBaseline(root, baseline, doc([]));
    assert.deepEqual(resolved.resolved, [fingerprint(finding())]);
  });

  it('excludes refuted findings and rejects escaping baseline paths', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([
      finding({ verdict: 'refuted', verdictReason: 'ownership checked in middleware' }),
    ]));
    assert.equal(baseline.findings.length, 0);
    const bad = { version: 1, files: { '../outside.js': 'abc' }, findings: [] };
    assert.match(validateBaseline(bad).join('\n'), /escapes repository/);
  });

  it('CLI create + check round-trip, fail-on-new exit code', () => {
    const root = tempRepo();
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding()])));
    const script = path.join(__dirname, '..', 'scripts', 'baseline.js');
    execFileSync(process.execPath, [script, 'create', '--root', root, '--findings', findingsFile]);
    const baselineFile = path.join(root, '.loupe', 'baseline.json');
    assert.ok(fs.existsSync(baselineFile));

    const out = execFileSync(process.execPath,
      [script, 'check', '--root', root, '--findings', findingsFile], { encoding: 'utf8' });
    const result = JSON.parse(out);
    assert.equal(result.known.length, 1);
    assert.equal(result.new.length, 0);

    fs.writeFileSync(findingsFile, JSON.stringify(doc([
      finding({ id: 'F-9', title: 'New issue', category: 'dos' }),
    ])));
    assert.throws(() => execFileSync(process.execPath,
      [script, 'check', '--root', root, '--findings', findingsFile, '--fail-on-new'],
      { encoding: 'utf8', stdio: 'pipe' }));
  });
});

describe('sarif export', () => {
  it('produces SARIF 2.1.0 with rules, levels, fingerprints; drops refuted', () => {
    const sarif = toSarif(doc([
      finding(),
      finding({ id: 'F-2', severity: 'LOW', verdict: 'refuted', verdictReason: 'not reachable' }),
      finding({ id: 'F-3', severity: 'MEDIUM', verdict: 'conditional',
        condition: 'only behind the legacy proxy', category: 'transport' }),
    ]), '1.1.0');
    assert.equal(sarif.version, '2.1.0');
    const run = sarif.runs[0];
    assert.equal(run.tool.driver.name, 'Loupe');
    assert.equal(run.results.length, 2);
    assert.deepEqual(run.tool.driver.rules.map((rule) => rule.id).sort(),
      ['loupe/authz-29ba2f/high', 'loupe/transport-6694ea/medium']);
    // GitHub reads security-severity from the rule, not the result.
    assert.equal(run.tool.driver.rules[0].properties['security-severity'], '8.0');
    const first = run.results[0];
    assert.equal(first.level, 'error');
    assert.equal(first.partialFingerprints.loupeFindingId, fingerprint(finding()));
    assert.equal(first.locations[0].physicalLocation.artifactLocation.uri, 'src/invoices.js');
    assert.equal(first.locations[0].physicalLocation.region.startLine, 42);
    assert.equal(first.locations[0].physicalLocation.region.endLine, 48);
    assert.equal(run.results[1].level, 'warning');
    assert.equal(run.results[1].properties.condition, 'only behind the legacy proxy');
  });

  it('validator CLI rejects an invalid file', () => {
    const root = tempRepo();
    const bad = path.join(root, 'bad.json');
    fs.writeFileSync(bad, JSON.stringify({ version: 1, findings: [{ id: 'x' }] }));
    assert.throws(() => execFileSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'validate-findings.js'), bad],
      { encoding: 'utf8', stdio: 'pipe' }));
  });
});

after(() => {
  for (const dir of tempDirs) fs.rmSync(dir, { recursive: true, force: true });
});

describe('review-round regressions', () => {
  it('pins the fingerprint format', () => {
    assert.equal(fingerprint(finding()), 'loupe-9322f2436480985b');
  });

  it('rejects whitespace sink, punctuation-only title, duplicate fingerprints', () => {
    assert.match(validateFindings(doc([finding({ sink: '   ' })])).join('\n'), /sink/);
    assert.match(validateFindings(doc([finding({ title: '!!!' })])).join('\n'), /letters or digits/);
    assert.match(validateFindings(doc([finding(), finding({ id: 'F-2', lineStart: 9 })])).join('\n'),
      /duplicate fingerprint/);
    // Non-ASCII titles keep distinct identities.
    assert.notEqual(
      fingerprint(finding({ title: 'चालान किसी भी उपयोगकर्ता को दिखता है' })),
      fingerprint(finding({ title: 'पासवर्ड बिना जांच बदल सकता है' })));
  });

  it('rejects non-canonical paths and schemes', () => {
    for (const file of ['./src/a.js', 'src//a.js', 'https://evil.example/x',
      'file:///etc/passwd', 'src/my file.js', 'C:secret.txt', 'src/%2e%2e/x']) {
      assert.match(validateFindings(doc([finding({ file })])).join('\n'),
        /canonical repository-relative/, file);
    }
  });

  it('verdict required at MEDIUM+, unchecked allowed below', () => {
    const noVerdict = finding(); delete noVerdict.verdict;
    assert.match(validateFindings(doc([noVerdict])).join('\n'), /verdict is required/);
    const low = finding({ severity: 'LOW' }); delete low.verdict;
    assert.deepEqual(validateFindings(doc([low])), []);
  });

  it('escalated or changed-file findings are not known; unclear never baselined', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([
      finding({ severity: 'LOW', verdict: 'conditional', condition: 'behind proxy' }),
      finding({ id: 'F-2', title: 'Maybe issue', verdict: 'unclear', file: 'src/other.js' }),
    ]));
    assert.equal(baseline.findings.length, 1);
    const escalated = compareBaseline(root, baseline, doc([finding({ severity: 'CRITICAL' })]));
    assert.equal(escalated.known.length, 0);
    assert.equal(escalated.new.length, 1);
    fs.writeFileSync(path.join(root, 'src', 'invoices.js'), 'changed\n');
    const touched = compareBaseline(root, baseline, doc([
      finding({ severity: 'LOW', verdict: 'conditional', condition: 'behind proxy' }),
    ]));
    assert.equal(touched.known.length, 0);
    assert.equal(touched.new.length, 1);
  });

  it('crafted baseline records are rejected', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([finding()]));
    const crafted = JSON.parse(JSON.stringify(baseline));
    crafted.findings[0].title = 'Something else entirely';
    assert.match(validateBaseline(crafted).join('\n'), /does not match its fingerprint/);
    const fixed = JSON.parse(JSON.stringify(baseline));
    fixed.findings[0].status = 'fixed';
    assert.match(validateBaseline(fixed).join('\n'), /status must be/);
  });

  it('prototype-named files are tracked', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([]));
    fs.writeFileSync(path.join(root, 'constructor'), 'x');
    fs.writeFileSync(path.join(root, '__proto__'), 'x');
    const result = compareBaseline(root, baseline, null);
    assert.deepEqual(result.addedFiles, ['__proto__', 'constructor']);
    assert.deepEqual(result.carryOver, []);
  });

  it('subset baseline errors on unmatched --files; CLI flags are strict', () => {
    const root = tempRepo();
    assert.throws(() => createBaseline(root, doc([]), { files: ['src/typo.js'] }),
      /matched no file/);
    const script = path.join(__dirname, '..', 'scripts', 'baseline.js');
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding()])));
    for (const argv of [
      ['create', '--root', root, '--findings'],
      ['check', '--root', root, '--findings', findingsFile, '--fail-on-new=true'],
      ['check', '--root', root, '--findings', findingsFile, '--bogus', 'x'],
      ['create', '--root', root, '--findings', findingsFile, '--out', '../escaped.json'],
    ]) {
      assert.throws(() => execFileSync(process.execPath, [script, ...argv],
        { encoding: 'utf8', stdio: 'pipe' }), undefined, argv.join(' '));
    }
    assert.equal(fs.existsSync(path.join(root, '..', 'escaped.json')), false);
  });

  it('symlinked .loupe directory is refused', (t) => {
    const root = tempRepo();
    fs.mkdirSync(path.join(root, 'tracked'));
    if (!symlinkOrSkip(t, path.join(root, 'tracked'), path.join(root, '.loupe'))) return;
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding()])));
    assert.throws(() => execFileSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'baseline.js'),
        'create', '--root', root, '--findings', findingsFile],
      { encoding: 'utf8', stdio: 'pipe' }));
    assert.equal(fs.existsSync(path.join(root, 'tracked', 'baseline.json')), false);
  });

  it('secret files are not hashed; empty findings work end to end', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, '.env'), 'SECRET=1');
    const baseline = createBaseline(root, doc([]));
    assert.equal(baseline.files['.env'], 'secret:present');
    const sarif = toSarif(doc([]), '1.1.0');
    assert.deepEqual(sarif.runs[0].results, []);
    assert.deepEqual(sarif.runs[0].tool.driver.rules, []);
  });
});

describe('round-2 regressions', () => {
  it('crafted baseline with stripped identity fields is rejected', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([finding()]));
    const crafted = JSON.parse(JSON.stringify(baseline));
    delete crafted.findings[0].title;
    delete crafted.findings[0].category;
    crafted.findings[0].severity = 'CRITICAL';
    assert.ok(validateBaseline(crafted).length > 0);
    const proto = JSON.parse(JSON.stringify(baseline));
    proto.findings[0].verdict = 'constructor';
    assert.match(validateBaseline(proto).join('\n'), /bad verdict/);
  });

  it('finding in unhashed file cannot be baselined', () => {
    const root = tempRepo();
    fs.mkdirSync(path.join(root, 'dist'));
    fs.writeFileSync(path.join(root, 'dist', 'bundle.js'), 'x');
    assert.throws(
      () => createBaseline(root, doc([finding({ file: 'dist/bundle.js' })])),
      /not content-hashed/);
    assert.throws(
      () => createBaseline(root, doc([finding({ file: 'src/ghost.js' })])),
      /not content-hashed/);
  });

  it('symlink add/retarget and exec-bit change are detected', (t) => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([]));
    if (!symlinkOrSkip(t, '/etc/passwd', path.join(root, 'src', 'evil.js'))) return;
    assert.deepEqual(compareBaseline(root, baseline, null).addedFiles, ['src/evil.js']);
    if (process.platform !== 'win32') {
      fs.chmodSync(path.join(root, 'src', 'other.js'), 0o755);
      assert.ok(compareBaseline(root, baseline, null).changedFiles.includes('src/other.js'));
    }
  });

  it('confidence escalation and same-directory change un-know a finding', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([finding({ confidence: 'POSSIBLE' })]));
    assert.equal(compareBaseline(root, baseline, doc([finding()])).new.length, 1);
    const baseline2 = createBaseline(root, doc([finding()]));
    fs.writeFileSync(path.join(root, 'src', 'other.js'), 'auth OFF\n');
    assert.equal(compareBaseline(root, baseline2, doc([finding()])).new.length, 1);
  });

  it('unclear re-found is surfaced, not resolved', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([finding()]));
    const result = compareBaseline(root, baseline,
      doc([finding({ verdict: 'unclear' })]));
    assert.deepEqual(result.resolved, []);
    assert.equal(result.unclear.length, 1);
  });

  it('control/bidi characters and oversized sink are rejected', () => {
    assert.match(validateFindings(doc([finding({ title: 'x\u202eevil' })])).join('\n'),
      /control or bidi/);
    assert.match(validateFindings(doc([finding({ sink: 'a'.repeat(1001) })])).join('\n'),
      /sink/);
  });
});

describe('round-3 regressions', () => {
  it('symlinked finding file and secret-case variants cannot be baselined/hashed', (t) => {
    const root = tempRepo();
    if (!symlinkOrSkip(t, path.join(root, 'src', 'other.js'), path.join(root, 'src', 'link.js'))) return;
    assert.throws(() => createBaseline(root, doc([finding({ file: 'src/link.js' })])),
      /not content-hashed/);
    fs.writeFileSync(path.join(root, 'KEY.PEM'), 'x');
    fs.writeFileSync(path.join(root, '.ENV'), 'x');
    const baseline = createBaseline(root, doc([]));
    assert.equal(baseline.files['KEY.PEM'], 'secret:present');
    assert.equal(baseline.files['.ENV'], 'secret:present');
  });

  it('baseline with spaced filenames validates; offset generatedAt is valid', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'src', 'my file.js'), 'x');
    const baseline = createBaseline(root, doc([]));
    assert.deepEqual(validateBaseline(baseline), []);
    assert.deepEqual(validateFindings(
      { version: 1, generatedAt: '2026-12-24T00:30:00+05:30', findings: [] }), []);
    assert.ok(validateFindings(
      { version: 1, generatedAt: '2026-02-30T00:00:00Z', findings: [] }).length > 0);
  });

  it('condition change un-knows; refuted re-found is surfaced', () => {
    const root = tempRepo();
    const conditional = finding({ verdict: 'conditional', condition: 'only if proxy strips auth' });
    const baseline = createBaseline(root, doc([conditional]));
    const changed = compareBaseline(root, baseline, doc([
      finding({ verdict: 'conditional', condition: 'proxy NOW strips auth' }),
    ]));
    assert.equal(changed.new.length, 1);
    const refuted = compareBaseline(root, baseline, doc([
      finding({ verdict: 'refuted', verdictReason: 'middleware checks ownership' }),
    ]));
    assert.equal(refuted.refuted.length, 1);
    assert.deepEqual(refuted.resolved, []);
  });

  it('re-found LOW with omitted verdict stays known, not refuted', () => {
    const root = tempRepo();
    const low = finding({ severity: 'LOW', verdict: 'confirmed' });
    const baseline = createBaseline(root, doc([low]));
    const omitted = finding({ severity: 'LOW' });
    delete omitted.verdict;
    const result = compareBaseline(root, baseline, doc([omitted]));
    assert.deepEqual(result.known, [fingerprint(low)]);
    assert.deepEqual(result.refuted, []);
    assert.deepEqual(result.resolved, []);
  });

  it('combining marks keep fingerprints distinct', () => {
    assert.notEqual(
      fingerprint(finding({ title: 'कि' })),
      fingerprint(finding({ title: 'का' })));
  });
});

describe('round-4 regressions', () => {
  it('NFC and NFD titles fingerprint identically', () => {
    assert.equal(
      fingerprint(finding({ title: 'café leak' })),
      fingerprint(finding({ title: 'cafe\u0301 leak' })));
  });

  it('mode change and wider secret patterns are detected/marked', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, 'prod.tfvars'), 'x');
    fs.mkdirSync(path.join(root, 'secrets'));
    fs.writeFileSync(path.join(root, 'secrets', 'prod.json'), 'x');
    const baseline = createBaseline(root, doc([]));
    assert.equal(baseline.files['prod.tfvars'], 'secret:present');
    assert.equal(baseline.files['secrets/prod.json'], 'secret:present');
    fs.writeFileSync(path.join(root, 'src', 'secrets.ts'), 'export const s = 1;\n');
    fs.writeFileSync(path.join(root, 'src', 'credentials.js'), 'export const c = 1;\n');
    const hashed = createBaseline(root, doc([]));
    assert.match(hashed.files['src/secrets.ts'], /^[0-9a-f]{64}/);
    assert.match(hashed.files['src/credentials.js'], /^[0-9a-f]{64}/);
    fs.writeFileSync(path.join(root, 'src', 'secrets.ts'), 'export const s = 2;\n');
    assert.ok(compareBaseline(root, hashed, null).changedFiles.includes('src/secrets.ts'));
    if (process.platform !== 'win32') {
      fs.chmodSync(path.join(root, 'src', 'other.js'), 0o777);
      assert.ok(compareBaseline(root, baseline, null).changedFiles.includes('src/other.js'));
      fs.chmodSync(path.join(root, 'src', 'other.js'), 0o750);
      const padded = createBaseline(root, doc([]));
      assert.match(padded.files['src/other.js'], /:750$/);
      assert.deepEqual(validateBaseline(padded), []);
    } else {
      for (const hash of Object.values(baseline.files)) {
        if (hash !== 'secret:present' && hash !== 'special:present' && !hash.startsWith('link:')) {
          assert.match(hash, /^[0-9a-f]{64}$/);
        }
      }
    }
  });

  it('content-only baseline records match POSIX hash:mode files', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([]));
    const stripped = JSON.parse(JSON.stringify(baseline));
    for (const [file, hash] of Object.entries(stripped.files)) {
      stripped.files[file] = hash.replace(/:[0-7]{3,4}$/, '');
    }
    assert.deepEqual(validateBaseline(stripped), []);
    assert.deepEqual(compareBaseline(root, stripped, null).changedFiles, []);
    fs.writeFileSync(path.join(root, 'src', 'other.js'), 'changed\n');
    assert.ok(compareBaseline(root, stripped, null).changedFiles.includes('src/other.js'));
  });

  it('sarif refuses unignored target in a nonexistent subdir', () => {
    const root = tempRepo();
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding()])));
    assert.throws(() => execFileSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'findings-to-sarif.js'),
        findingsFile, '--out', path.join(root, 'newsub', 'loupe.sarif')],
      { encoding: 'utf8', stdio: 'pipe' }));
    assert.equal(fs.existsSync(path.join(root, 'newsub', 'loupe.sarif')), false);
  });
});

describe('round-5 regression', () => {
  it('Windows finding paths and --files match hashed POSIX keys', () => {
    const root = tempRepo();
    const cased = finding({ file: 'src/Invoices.js' });
    if (process.platform === 'win32') {
      const baseline = createBaseline(root, doc([cased]));
      assert.equal(baseline.findings[0].file, 'src/invoices.js');
      const subset = createBaseline(root, doc([finding()]), {
        files: ['src\\invoices.js'],
      });
      assert.ok(subset.files['src/invoices.js']);
      const casedFiles = createBaseline(root, doc([finding()]), {
        files: ['src/Invoices.js'],
      });
      assert.ok(casedFiles.files['src/invoices.js']);
    } else {
      assert.throws(() => createBaseline(root, doc([cased])), /not content-hashed/);
    }
  });

  it('custom in-repo baseline path does not self-pollute', () => {
    const root = tempRepo();
    fs.writeFileSync(path.join(root, '.gitignore'), '.loupe/\nbaseline.json\n');
    fs.writeFileSync(path.join(root, 'app.js'), 'x');
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding({ file: 'app.js' })])));
    const script = path.join(__dirname, '..', 'scripts', 'baseline.js');
    execFileSync(process.execPath, [script, 'create', '--root', root,
      '--findings', findingsFile, '--out', 'baseline.json']);
    const out = execFileSync(process.execPath, [script, 'check', '--root', root,
      '--baseline', 'baseline.json', '--findings', findingsFile], { encoding: 'utf8' });
    const result = JSON.parse(out);
    assert.deepEqual(result.addedFiles, []);
    assert.equal(result.known.length, 1);
    assert.equal(result.new.length, 0);
  });

  it('Windows committed baseline and custom out casing stay fail-closed', () => {
    const root = tempRepo();
    const script = path.join(__dirname, '..', 'scripts', 'baseline.js');
    const findingsFile = path.join(root, 'findings.json');
    const extra = finding({ id: 'F-2', title: 'New high finding after baseline', sink: 'newSink' });
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding(), extra])));
    execFileSync('git', ['-C', root, 'config', 'user.email', 't@example.com']);
    execFileSync('git', ['-C', root, 'config', 'user.name', 't']);
    execFileSync('git', ['-C', root, 'add', '.']);
    execFileSync('git', ['-C', root, 'commit', '-q', '-m', 'init']);
    const committedDir = process.platform === 'win32' ? '.Loupe' : '.loupe';
    fs.mkdirSync(path.join(root, committedDir));
    execFileSync(process.execPath, [script, 'create', '--root', root,
      '--findings', findingsFile, '--out', path.join(committedDir, 'baseline.json'),
      '--allow-unignored']);
    execFileSync('git', ['-C', root, 'add', '-f', committedDir + '/baseline.json']);
    execFileSync('git', ['-C', root, 'commit', '-q', '-m', 'commit baseline']);
    assert.throws(() => execFileSync(process.execPath, [script, 'check', '--root', root,
      '--findings', findingsFile, '--fail-on-new'], { encoding: 'utf8', stdio: 'pipe' }),
      /tracked in git/);
    if (process.platform !== 'win32') return;
    fs.writeFileSync(path.join(root, '.gitignore'), '.loupe/\nbaseline.json\n');
    fs.writeFileSync(path.join(root, 'app.js'), 'x');
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding({ file: 'app.js' })])));
    execFileSync(process.execPath, [script, 'create', '--root', root,
      '--findings', findingsFile, '--out', 'baseline.json']);
    execFileSync(process.execPath, [script, 'create', '--root', root,
      '--findings', findingsFile, '--out', 'BASELINE.JSON', '--force']);
    const written = JSON.parse(fs.readFileSync(path.join(root, 'baseline.json'), 'utf8'));
    assert.equal(Object.hasOwn(written.files, 'baseline.json'), false);
    const checked = JSON.parse(execFileSync(process.execPath, [script, 'check', '--root', root,
      '--baseline', 'BASELINE.JSON', '--findings', findingsFile], { encoding: 'utf8' }));
    assert.equal(checked.known.length, 1);
    assert.equal(checked.new.length, 0);
  });
});

describe('round-7 regressions', () => {
  it('new unchecked LOW/INFO findings are reported as new', () => {
    const root = tempRepo();
    const baseline = createBaseline(root, doc([finding()]));
    const low = finding({
      id: 'F-2', severity: 'LOW', confidence: 'LIKELY', verdict: undefined,
      category: 'privacy', title: 'Verbose error', file: 'src/other.js',
    });
    delete low.verdict;
    const result = compareBaseline(root, baseline, doc([finding(), low]));
    assert.equal(result.new.length, 1);
    assert.equal(result.new[0].id, 'F-2');
    assert.equal(result.known.length, 1);
  });

  it('Windows case-variant finding files are duplicates', () => {
    const pair = doc([finding(), finding({ id: 'F-2', file: 'src/Invoices.js' })]);
    if (process.platform === 'win32') {
      assert.match(validateFindings(pair).join('\n'), /duplicate fingerprint/);
      assert.throws(() => createBaseline(tempRepo(), pair), /duplicate fingerprint/);
      assert.equal(toSarif(pair, '1.1.0').runs[0].results.length, 1);
    } else {
      assert.deepEqual(validateFindings(pair), []);
    }
  });

  it('check prints new finding ids from the on-disk path', () => {
    const root = tempRepo();
    const script = path.join(__dirname, '..', 'scripts', 'baseline.js');
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding()])));
    execFileSync(process.execPath, [script, 'create', '--root', root, '--findings', findingsFile]);
    const neu = finding({
      id: 'F-9', file: process.platform === 'win32' ? 'src/Invoices.js' : 'src/invoices.js',
      title: 'Different issue entirely', sink: 'otherSink',
    });
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding(), neu])));
    const out = JSON.parse(execFileSync(process.execPath, [script, 'check', '--root', root,
      '--findings', findingsFile], { encoding: 'utf8' }));
    assert.equal(out.new.length, 1);
    assert.equal(out.new[0].file, 'src/invoices.js');
    assert.equal(out.new[0].id, fingerprint({ ...neu, file: 'src/invoices.js' }));
  });

  it('CRLF and LF file bytes share a baseline hash', () => {
    const root = tempRepo();
    const file = path.join(root, 'src', 'other.js');
    fs.writeFileSync(file, 'line1\nline2\n');
    const baseline = createBaseline(root, doc([]));
    fs.writeFileSync(file, 'line1\r\nline2\r\n');
    assert.deepEqual(compareBaseline(root, baseline, null).changedFiles, []);
  });
});

describe('round-8 regressions', () => {
  it('SARIF uses the on-disk finding path on Windows', () => {
    const root = tempRepo();
    const disk = fs.readdirSync(path.join(root, 'src'))
      .find((name) => name.toLowerCase() === 'invoices.js');
    const spelled = disk === 'invoices.js' ? 'src/Invoices.js' : 'src/invoices.js';
    const sarif = toSarif(doc([finding({ file: spelled })]), '1.1.0', root);
    const result = sarif.runs[0].results[0];
    if (process.platform === 'win32') {
      assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, 'src/' + disk);
      assert.equal(result.partialFingerprints.loupeFindingId,
        fingerprint(finding({ file: 'src/' + disk })));
    } else {
      assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, spelled);
    }
  });

  it('create refuses .git output with different casing on Windows', () => {
    if (process.platform !== 'win32') return;
    const root = tempRepo();
    const findingsFile = path.join(root, 'findings.json');
    fs.writeFileSync(findingsFile, JSON.stringify(doc([finding()])));
    assert.throws(() => execFileSync(process.execPath,
      [path.join(__dirname, '..', 'scripts', 'baseline.js'),
        'create', '--root', root, '--findings', findingsFile,
        '--out', '.Git/baseline.json', '--allow-unignored'],
      { encoding: 'utf8', stdio: 'pipe' }), /inside \.git/);
    assert.equal(fs.existsSync(path.join(root, '.git', 'baseline.json')), false);
  });
});
