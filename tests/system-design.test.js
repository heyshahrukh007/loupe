const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const skillDir = path.join(root, 'skills', 'loupe-system-design');

describe('Loupe System Design', () => {
  it('has valid skill frontmatter and explicit operating contract', () => {
    const skill = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
    assert.match(skill, /^---\r?\n/);
    assert.match(skill, /\nname:\s*loupe-system-design/);
    assert.match(skill, /\ndescription:\s*/);
    for (const term of ['existing', 'proposed', 'compare', 'read-only', 'verified', 'inferred', 'unknown']) {
      assert.match(skill, new RegExp(term, 'i'), term);
    }
  });
  it('includes every linked reference', () => {
    const skill = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
    const refs = [...skill.matchAll(/\]\((references\/[^)]+)\)/g)].map((m) => m[1]);
    assert.ok(refs.length >= 5);
    for (const ref of refs) assert.ok(fs.existsSync(path.join(skillDir, ref)), 'missing ' + ref);
  });
  it('provides design modes and companion commands', () => {
    const command = fs.readFileSync(path.join(root, 'commands', 'loupe-design.md'), 'utf8');
    for (const mode of ['existing', 'proposed', 'compare']) assert.match(command, new RegExp('/loupe-design ' + mode));
    for (const file of ['loupe-architecture.md', 'loupe-flow.md']) assert.ok(fs.existsSync(path.join(root, 'commands', file)));
  });
  it('installs advertised slash names as skills', () => {
    for (const name of ['loupe-design', 'loupe-architecture', 'loupe-flow']) {
      const skill = path.join(root, 'skills', name, 'SKILL.md');
      assert.ok(fs.existsSync(skill), name);
      assert.match(fs.readFileSync(skill, 'utf8'), new RegExp('name:\\s*' + name));
    }
  });
  it('keeps Windows skills-install paths slash-normalized', () => {
    const src = fs.readFileSync(path.join(root, 'scripts', 'install.js'), 'utf8');
    assert.ok(src.includes("root.replace(/\\\\/g, '/')"));
    assert.equal(src.includes("root.replace(/\\\\\\\\/g, '/')"), false);
    assert.equal('E:\\projects\\loupe'.replace(/\\/g, '/'), 'E:/projects/loupe');
    assert.equal('\\\\server\\share\\loupe'.replace(/\\/g, '/'), '//server/share/loupe');
  });
  it('ignores generated design reports', () => {
    const ignore = fs.readFileSync(path.join(root, '.gitignore'), 'utf8');
    // .loupe/ contents stay private except the tracked boundary
    // policy (.loupe/boundaries.json), which is reviewed like code.
    assert.match(ignore, /^\.loupe\/\*$/m);
    assert.match(ignore, /^!\.loupe\/boundaries\.json$/m);
    const skill = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
    assert.match(skill, /already ignores `?\.loupe\/`?/);
    assert.match(skill, /keep the report in chat/i);
  });
  it('lists every Loupe skill in the uninstall hint', () => {
    const src = fs.readFileSync(path.join(root, 'scripts', 'uninstall.js'), 'utf8');
    for (const name of ['loupe', 'loupe-review', 'loupe-audit', 'loupe-help', 'loupe-pr', 'loupe-system-design', 'loupe-design', 'loupe-architecture', 'loupe-flow']) {
      assert.match(src, new RegExp('\\b' + name + '\\b'), name);
    }
  });
  it('does not add runtime dependencies', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
    assert.equal(Object.keys(pkg.dependencies || {}).length, 0);
  });
  it('defaults analysis depth to standard', () => {
    const skill = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
    assert.match(skill, /default \*\*standard\*\*/i);
    assert.match(skill, /\/loupe-design` with no depth → \*\*standard\*\*/);
  });
  it('supports focused, standard, and deep analysis depths', () => {
    const skill = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
    for (const depth of ['focused', 'standard', 'deep']) {
      assert.match(skill, new RegExp('\\*\\*' + depth + '\\*\\*', 'i'), depth);
    }
    const command = fs.readFileSync(path.join(root, 'commands', 'loupe-design.md'), 'utf8');
    for (const depth of ['focused', 'standard', 'deep']) assert.match(command, new RegExp(depth));
  });
  it('keeps analysis depth independent of existing modes', () => {
    const skill = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
    assert.match(skill, /Mode, analysis depth, and report level are independent/);
    assert.match(skill, /existing focused/);
    for (const mode of ['existing', 'proposed', 'compare']) assert.match(skill, new RegExp('\\*\\*' + mode + '\\*\\*'));
    const command = fs.readFileSync(path.join(root, 'commands', 'loupe-design.md'), 'utf8');
    assert.match(command, /Independent of mode/);
  });
  it('selects relevant references instead of loading all of them', () => {
    const skill = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
    assert.match(skill, /Do not load all of them automatically/);
    assert.match(skill, /Load only the references this request needs/);
    assert.match(skill, /scale-reliability\]\(references\/scale-reliability\.md\).*only for scale/s);
    const discovery = fs.readFileSync(path.join(skillDir, 'references', 'discovery-mapping.md'), 'utf8');
    assert.match(discovery, /Load only the references this request needs/);
    const scale = fs.readFileSync(path.join(skillDir, 'references', 'scale-reliability.md'), 'utf8');
    assert.match(scale, /Load this reference only for scale, reliability, or failure questions/);
  });
  it('reuses an evidence inventory, including compare mode', () => {
    const skill = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
    assert.match(skill, /evidence inventory/i);
    assert.match(skill, /Reuse it for mapping, flow tracing, evaluation, compare, and the report/);
    assert.match(skill, /Compare mode reuses inspected implementation evidence/);
    assert.match(skill, /Only in compare mode/);
    assert.match(skill, /Never mark an uninspected item verified/);
    const discovery = fs.readFileSync(path.join(skillDir, 'references', 'discovery-mapping.md'), 'utf8');
    for (const field of ['source path', 'component or service', 'responsibility', 'dependencies', 'data ownership', 'communication method', 'evidence classification', 'inspection status']) {
      assert.match(discovery, new RegExp(field, 'i'), field);
    }
  });
  it('supports adaptive reporting with a standard default', () => {
    const skill = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
    assert.match(skill, /Report\*\* — default \*\*standard\*\*/);
    const report = fs.readFileSync(path.join(skillDir, 'references', 'diagrams-report.md'), 'utf8');
    assert.match(report, /Default report level is \*\*standard\*\*/);
    for (const level of ['Summary', 'Standard', 'Detailed']) assert.match(report, new RegExp('\\*\\*' + level + '\\*\\*'));
    assert.match(report, /Never omit a material risk/);
    assert.match(report, /Inspection limits and important unknowns/);
    assert.match(report, /Do not present uninspected areas as complete/);
  });
  it('keeps existing commands and workflows intact', () => {
    const command = fs.readFileSync(path.join(root, 'commands', 'loupe-design.md'), 'utf8');
    for (const mode of ['existing', 'proposed', 'compare']) assert.match(command, new RegExp('/loupe-design ' + mode));
    for (const file of ['loupe-architecture.md', 'loupe-flow.md']) {
      assert.ok(fs.existsSync(path.join(root, 'commands', file)));
    }
    const skill = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8');
    assert.match(skill, /db-a-plus/);
    assert.match(skill, /docs\/architecture\//);
    assert.match(skill, /read-only/i);
    const examples = fs.readFileSync(path.join(root, 'docs', 'system-design', 'output-examples.md'), 'utf8');
    for (const example of [
      '/loupe-design existing focused summary',
      '/loupe-design existing standard',
      '/loupe-design existing deep detailed',
      '/loupe-design proposed standard',
      '/loupe-design compare deep detailed',
      '/loupe-architecture',
      '/loupe-flow',
    ]) {
      assert.match(examples, new RegExp(example.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
    }
    assert.match(examples, /not verified production architecture/);
  });
});
