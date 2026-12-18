'use strict';

const fs = require('fs');
const path = require('path');

const FINDING_FIELDS = [
  'id', 'category', 'title', 'severity', 'confidence', 'classification',
  'sources', 'observation', 'impact', 'qualityAttribute', 'recommendation',
  'tradeoffs', 'validation', 'status',
];

const FILE_TEXT_CACHE = new WeakMap();

function posix(rel) {
  return rel.split(path.sep).join('/');
}

function walk(root, dir, out) {
  for (const name of fs.readdirSync(dir)) {
    const abs = path.join(dir, name);
    const rel = posix(path.relative(root, abs));
    if (fs.statSync(abs).isDirectory()) walk(root, abs, out);
    else out.push(rel);
  }
}

function listFiles(root) {
  const files = [];
  walk(root, root, files);
  return files.sort();
}

function read(root, rel, reads) {
  if (reads) reads.add(rel);
  return fs.readFileSync(path.join(root, rel), 'utf8');
}

function parseRequest(text) {
  const raw = String(text || '').trim();
  if (!raw) {
    return { command: 'loupe-design', mode: null, depth: 'standard', report: 'standard', target: null, ambiguous: false };
  }
  const tokens = raw.replace(/^\//, '').split(/\s+/).filter(Boolean);
  const command = tokens[0] || 'loupe-design';
  const rest = tokens.slice(1);
  const modes = new Set(['existing', 'proposed', 'greenfield', 'compare']);
  const depths = new Set(['focused', 'standard', 'deep']);
  const reports = new Set(['summary', 'standard', 'detailed']);
  const req = {
    command,
    mode: command === 'loupe-architecture' || command === 'loupe-flow' ? 'existing' : null,
    depth: command === 'loupe-flow' ? 'focused' : 'standard',
    report: 'standard',
    target: null,
    ambiguous: false,
  };
  const leftover = [];
  let depthSet = command === 'loupe-flow';
  for (const token of rest) {
    if (modes.has(token)) req.mode = token;
    else if (depths.has(token)) {
      req.depth = token;
      depthSet = true;
    } else if (reports.has(token)) req.report = token;
    else leftover.push(token);
  }
  if (leftover.length) req.target = leftover.join(' ');
  if (req.target && !depthSet && command === 'loupe-design') req.depth = 'focused';
  if (command === 'loupe-design' && !req.mode) req.ambiguous = true;
  if (command === 'loupe-flow' && !req.target) req.ambiguous = true;
  if (command === 'loupe-design' && req.depth === 'focused' && !req.target) req.ambiguous = true;
  return req;
}

function composeServices(text) {
  const services = [];
  const lines = text.split(/\r?\n/);
  let inServices = false;
  for (const line of lines) {
    if (/^services:\s*$/.test(line)) { inServices = true; continue; }
    if (inServices && /^[^\s]/.test(line)) break;
    const m = inServices && line.match(/^  ([A-Za-z0-9_-]+):\s*$/);
    if (m) services.push(m[1]);
  }
  return services;
}

function k8sDeployments(text) {
  const names = [];
  for (const document of text.split(/^---\s*$/m)) {
    const lines = document.split(/\r?\n/);
    if (!lines.some((line) => /^kind:\s*Deployment\s*$/.test(line))) continue;
    const metadataIndex = lines.findIndex((line) => /^metadata:\s*$/.test(line));
    if (metadataIndex < 0) continue;
    for (let i = metadataIndex + 1; i < lines.length; i += 1) {
      const line = lines[i];
      if (line.trim() && !/^\s/.test(line)) break;
      const match = line.match(/^  name:\s*['"]?([A-Za-z0-9_-]+)/);
      if (match) {
        if (!names.includes(match[1])) names.push(match[1]);
        break;
      }
    }
  }
  return names;
}

function importsOf(text) {
  const found = [];
  const re = /(?:require\(|from\s+)['"](\.[^'"]+)['"]/g;
  let m;
  while ((m = re.exec(text))) found.push(m[1]);
  return found;
}

function httpTargets(text) {
  const found = [];
  const re = /https?:\/\/([A-Za-z0-9_-]+)/g;
  let m;
  while ((m = re.exec(text))) found.push(m[1]);
  return found;
}

function publishes(text) {
  return topicsOf(text, 'publish|produce|emit').length > 0;
}

function subscribes(text) {
  return topicsOf(text, 'subscribe|consume').length > 0;
}

function topicsOf(text, verbs) {
  const found = [];
  const re = new RegExp('(?:' + verbs + ")\\(\\s*['\"]([^'\"]+)['\"]", 'g');
  let m;
  while ((m = re.exec(text))) found.push(m[1]);
  return found;
}

function writesTable(text) {
  const tables = [];
  const re = /(?:INSERT INTO|UPDATE|DELETE FROM)\s+([A-Za-z0-9_]+)/gi;
  let m;
  while ((m = re.exec(text))) tables.push(m[1].toLowerCase());
  return tables;
}

function schemaTables(text) {
  const tables = [];
  const re = /CREATE TABLE\s+([A-Za-z0-9_]+)/gi;
  let m;
  while ((m = re.exec(text))) tables.push(m[1].toLowerCase());
  return tables;
}

function resolveImport(fromFile, spec, files) {
  const base = posix(path.posix.join(path.posix.dirname(fromFile), spec));
  const candidates = [
    base,
    base + '.js',
    base + '.jsx',
    base + '.ts',
    base + '.tsx',
    base + '.mjs',
    base + '.cjs',
    base + '.json',
    base + '/index.js',
    base + '/index.jsx',
    base + '/index.ts',
    base + '/index.tsx',
  ];
  return candidates.find((c) => files.includes(c)) || null;
}

function isInfra(rel) {
  return /(^|\/)(docker-compose\.ya?ml|Dockerfile|k8s\/|deploy\/|terraform\/|\.github\/workflows\/|observability\/)/.test(rel);
}

function isDoc(rel) {
  return /(^|\/)(README\.md|DESIGN\.md|docs\/)/.test(rel);
}

function majorModule(rel) {
  const m = rel.match(/^(?:src|api|billing|worker|services)\/([^/]+)/);
  return m ? m[1].replace(/\.[^.]+$/, '') : null;
}

function topicMatchesQuery(topic, target) {
  if (!target) return false;
  const value = String(topic).toLowerCase();
  const needle = String(target).toLowerCase();
  return value === needle || value.includes(needle);
}

function topicMatches(text, target) {
  return [...topicsOf(text, 'publish|produce|emit'), ...topicsOf(text, 'subscribe|consume')]
    .some((topic) => topicMatchesQuery(topic, target));
}

function topicTokens(...names) {
  const out = new Set();
  for (const name of names) {
    if (!name) continue;
    String(name)
      .split(/[^A-Za-z0-9]+|(?=[A-Z])/)
      .map((part) => part.toLowerCase())
      .filter((part) => part.length >= 4)
      .forEach((part) => out.add(part));
  }
  return [...out];
}

function pathLikelyForTopics(rel, topics, target) {
  const low = rel.toLowerCase();
  const compact = low.replace(/[^a-z0-9]/g, '');
  if (target) {
    const needle = String(target).toLowerCase();
    const compactNeedle = needle.replace(/[^a-z0-9]/g, '');
    if (low.includes(needle) || (compactNeedle && compact.includes(compactNeedle))) return true;
  }
  return topicTokens(...topics, target).some((token) => low.includes(token) || compact.includes(token));
}

function matchesHttpHost(rel, host) {
  const low = rel.toLowerCase();
  const name = String(host).toLowerCase();
  if (low === name || low.startsWith(name + '/')) return true;
  return /^src\/[^/]+\.(js|jsx|mjs|cjs|ts|tsx)$/.test(low) && low.startsWith('src/' + name + '.');
}

function topicIndexOf(inventory) {
  if (!inventory.topicIndex) {
    inventory.topicIndex = { publish: new Map(), subscribe: new Map(), scanned: new Set() };
  }
  return inventory.topicIndex;
}

function rememberTopics(inventory, rel, text) {
  const index = topicIndexOf(inventory);
  if (index.scanned.has(rel)) return;
  index.scanned.add(rel);
  for (const topic of topicsOf(text, 'publish|produce|emit')) {
    const key = topic.toLowerCase();
    if (!index.publish.has(key)) index.publish.set(key, []);
    index.publish.get(key).push(rel);
  }
  for (const topic of topicsOf(text, 'subscribe|consume')) {
    const key = topic.toLowerCase();
    if (!index.subscribe.has(key)) index.subscribe.set(key, []);
    index.subscribe.get(key).push(rel);
  }
}

function hasIndexedTopic(index, direction, topic) {
  return [...index[direction].keys()].some((key) => topicMatchesQuery(key, topic));
}

function filesForTopics(index, topics, direction) {
  const out = [];
  for (const [key, matches] of index[direction]) {
    if (!topics.some((topic) => topicMatchesQuery(key, topic))) continue;
    for (const rel of matches) {
      if (!out.includes(rel)) out.push(rel);
    }
  }
  return out;
}

// Only scan event-capable source paths when path-based discovery cannot establish a hop.
// Complete this bounded direction scan so fan-out includes every matching publisher/consumer.
function indexMissingTopics(root, files, reads, inventory, topics, direction, complete = false) {
  const index = topicIndexOf(inventory);
  const missing = [...topics].filter((topic) => !hasIndexedTopic(index, direction, topic));
  if (!complete && !missing.length) return index;
  for (const rel of files) {
    if (!isEventCandidate(rel) || index.scanned.has(rel)) continue;
    const low = rel.toLowerCase();
    const useful = direction === 'subscribe'
      ? /(^|\/)(workers?|jobs?|consumers?)\//.test(low)
      : /(^|\/)(api|routes|services)\//.test(low);
    if (!useful) continue;
    rememberTopics(inventory, rel, fileText(root, rel, reads, inventory));
    if (!complete && missing.every((topic) => hasIndexedTopic(index, direction, topic))) break;
  }
  return index;
}

function isSourceFile(rel) {
  return /\.(js|jsx|mjs|cjs|ts|tsx)$/.test(rel);
}

function isEventCandidate(rel) {
  return isSourceFile(rel) && /(^|\/)(workers?|jobs?|consumers?|api|routes|services)\//.test(rel);
}

function isProposalFile(rel) {
  return isDoc(rel) || /design|rfc|proposal/i.test(rel) || rel.endsWith('.md');
}

function greenfieldCoreKind(rel) {
  const name = path.posix.basename(rel);
  if (/^(constraints?|non[-_ ]?functional[-_ ]?requirements?)([-_ ].*)?\.md$/i.test(name)) return 'constraints';
  if (/^(product[-_ ]?brief|prd|brief|requirements?|readme|overview)([-_ ].*)?\.md$/i.test(name)) return 'brief';
  return null;
}

function greenfieldCorePriority(rel) {
  const name = path.posix.basename(rel).toLowerCase();
  if (/^product[-_ ]?brief/.test(name)) return 0;
  if (/^prd/.test(name)) return 1;
  if (/^brief/.test(name)) return 2;
  if (/^requirements?/.test(name)) return 3;
  if (/^readme/.test(name)) return 4;
  return 5;
}

const GREENFIELD_FOCUSED_DIRECTORIES = new Set([
  'api', 'apis', 'api-spec', 'api-specs', 'architecture', 'architectures',
  'capabilities', 'capability', 'contracts', 'design', 'designs', 'domain',
  'domains', 'feature', 'features', 'module', 'modules', 'requirements',
  'rfc', 'rfcs', 'services', 'service', 'spec', 'specs', 'specification',
  'specifications',
]);

function greenfieldPathMatchesTarget(rel, target) {
  const targetKey = String(target || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
  if (!targetKey) return false;

  const normalizedPath = posix(rel).toLowerCase();
  const parts = normalizedPath.split('/').map((part) => {
    const extension = path.posix.extname(part);
    const stem = extension ? part.slice(0, -extension.length) : part;
    return stem.replace(/[^a-z0-9]+/g, '');
  });
  const basename = parts[parts.length - 1] || '';
  const namedSuffixes = [
    'design', 'architecture', 'spec', 'specification', 'requirements',
    'rfc', 'adr', 'capability', 'domain', 'contract', 'api', 'overview',
  ];
  const parentParts = parts.slice(0, -1);
  const hasDesignContext = parentParts.some((part) =>
    GREENFIELD_FOCUSED_DIRECTORIES.has(part));
  const isDirectWorkspaceDocument = parentParts.length === 0 ||
    (parentParts.length === 1 && parentParts[0] === 'docs');
  const explicitlyNamed = basename === targetKey ||
    namedSuffixes.some((suffix) => basename === targetKey + suffix);
  if (explicitlyNamed && (hasDesignContext || isDirectWorkspaceDocument)) return true;

  const targetIsPathSegment = parentParts.includes(targetKey);
  return targetIsPathSegment && hasDesignContext;
}
const GREENFIELD_DESIGN_INPUT_EXTENSIONS = /\\.(md|mdx|rst|adoc|ya?ml|json|mmd|puml|drawio)$/i;

function isGreenfieldDesignInputFile(rel) {
  return GREENFIELD_DESIGN_INPUT_EXTENSIONS.test(rel);
}

const GREENFIELD_SUPPORTING_DIRECTORIES = new Set([
  'adr', 'adrs', 'api', 'apis', 'api-spec', 'api-specs', 'architecture',
  'architectures', 'asyncapi', 'capabilities', 'capability', 'contracts',
  'data', 'data-model', 'data-models', 'database', 'databases', 'design',
  'designs', 'domain', 'domains', 'event-design', 'integration-design', 'integrations',
  'infrastructure-design', 'openapi', 'requirement', 'requirements',
  'rfc', 'rfcs', 'schemas', 'spec', 'specs', 'specification',
  'security-design', 'security-architecture', 'specifications', 'threat-model', 'threat-models',
]);

function isGreenfieldSupportingDocument(rel) {
  const normalized = posix(rel).replace(/\\/g, '/');
  if (!/\.(md|mdx|rst|adoc|ya?ml|json|mmd|puml)$/i.test(normalized)) return false;

  const directories = path.posix.dirname(normalized).split('/');
  if (directories.some((segment) => GREENFIELD_SUPPORTING_DIRECTORIES.has(segment.toLowerCase()))) {
    return true;
  }

  const basename = path.posix.basename(normalized);
  return /^(?:architecture|system[-_ ]?architecture|system[-_ ]?design|design|solution[-_ ]?design|technical[-_ ]?(?:design|spec(?:ification)?)|tech[-_ ]?spec(?:ification)?|spec(?:ification)?|requirements?|functional[-_ ]requirements?|non[-_ ]?functional[-_ ]requirements?|constraints?|nfr|adr[-_ ]?\d+|rfc[-_ ]?\d+|openapi|asyncapi|api[-_ ]?(?:spec|contract)|data[-_ ]?model|database[-_ ]?design|schema|erd|threat[-_ ]?model|security[-_ ]?(?:architecture|design)|deployment[-_ ]?design|infrastructure[-_ ]?design|integration[-_ ]?design|event[-_ ]?(?:model|catalog)|context[-_ ]?diagram|sequence[-_ ]?diagram|availability[-_ ]?design|disaster[-_ ]?recovery[-_ ]?design)(?:[-_ .].*)?\.(?:md|mdx|rst|adoc|ya?ml|json|mmd|puml|drawio)$/i.test(basename);
}
function selectGreenfieldCoreFiles(documents) {
  const candidates = documents
    .map((rel) => ({ rel, kind: greenfieldCoreKind(rel) }))
    .filter((item) => item.kind);
  const selected = [];
  for (const kind of ['brief', 'constraints']) {
    const group = candidates.filter((item) => item.kind === kind);
    if (!group.length) continue;
    group.sort((a, b) => {
      // Prefer an explicitly named product brief/PRD over a generic README,
      // even when the explicit source lives deeper in the documentation tree.
      const priority = greenfieldCorePriority(a.rel) - greenfieldCorePriority(b.rel);
      const depth = a.rel.split('/').length - b.rel.split('/').length;
      return priority || depth || a.rel.localeCompare(b.rel);
    });
    // Use one canonical brief and one canonical constraints document. This prevents
    // a large repository from pulling every README/PRD into a focused capability run.
    selected.push(group[0].rel);
  }
  return selected;
}

function targetMatchesText(text, target) {
  const terms = String(target || '').toLowerCase().split(/[^a-z0-9]+/).filter((term) => term.length > 2);
  if (!terms.length) return false;
  const normalized = String(text || '').toLowerCase();
  return terms.every((term) => normalized.includes(term));
}

function selectGreenfieldFiles(files, req, root, reads, inventory) {
  const documents = files.filter(isProposalFile);
  const core = selectGreenfieldCoreFiles(documents);

  // Standard is the product-level pass: use only the canonical brief and
  // constraints. Deep adds explicitly design-oriented supporting artifacts;
  // a Markdown extension alone does not make a file an architecture input.
  if (req.depth === 'standard') return core;
  if (req.depth === 'deep') {
    const supporting = files.filter(isGreenfieldSupportingDocument);
    return [...new Set(core.concat(supporting))];
  }

  const target = String(req.target || '').trim().toLowerCase();
  if (!target) return [];

  const scoped = files.filter((rel) =>
    !greenfieldCoreKind(rel) &&
    isGreenfieldDesignInputFile(rel) &&
    (isProposalFile(rel) || isGreenfieldSupportingDocument(rel)) &&
    greenfieldPathMatchesTarget(rel, target));

  // Content matching is intentionally limited to the canonical product brief.
  // Do not read every design document just to discover whether a target matches.
  const brief = core.find((rel) => greenfieldCoreKind(rel) === 'brief');
  const targetInBrief = brief
    ? targetMatchesText(fileText(root, brief, reads, inventory), target)
    : false;

  if (!scoped.length && !targetInBrief) return [];
  return [...new Set(core.concat(scoped))];
}
function selectFiles(files, req, root, reads, inventory) {
  if (req.mode === 'greenfield') {
    return selectGreenfieldFiles(files, req, root, reads, inventory);
  }
  if (req.mode === 'proposed') {
    return files.filter(isProposalFile);
  }
  if (req.depth === 'focused') {
    const target = (req.target || '').toLowerCase();
    const pathHit = (f) => {
      const low = f.toLowerCase();
      const compactPath = low.replace(/[^a-z0-9]/g, '');
      const compactTarget = target.replace(/[^a-z0-9]/g, '');
      return Boolean(target) && (
        low.includes(target)
        || low.includes(target.replace(/^\//, '').replace(/\s+/g, '-'))
        || (compactTarget && compactPath.includes(compactTarget))
      );
    };
    let seeds = files.filter(pathHit);
    if (!seeds.length && target && root && req.command === 'loupe-flow') {
      // A direct event-name lookup scans the bounded candidate sets completely to retain all fan-out paths.
      indexMissingTopics(root, files, reads, inventory, [target], 'publish', true);
      indexMissingTopics(root, files, reads, inventory, [target], 'subscribe', true);
      seeds = [
        ...filesForTopics(topicIndexOf(inventory), [target], 'publish'),
        ...filesForTopics(topicIndexOf(inventory), [target], 'subscribe'),
      ];
    }
    if (!seeds.length && target && root) {
      seeds = files.filter((f) => {
        if (!isEventCandidate(f) || !pathLikelyForTopics(f, [target], target)) return false;
        return topicMatches(fileText(root, f, reads, inventory), target);
      });
    }
    return [...new Set(seeds)];
  }
  const selected = new Set();
  for (const f of files) {
    if (f === 'package.json' || f === 'README.md' || f.endsWith('/package.json')) selected.add(f);
    if (f === 'src/index.js' || /\/index\.js$/.test(f)) selected.add(f);
    if (/^(src|api|billing|worker)\//.test(f)) selected.add(f);
    if (/routes\/|services\/|workers\/|db\/|schema\.sql|migrations\//.test(f)) selected.add(f);
    if (req.depth !== 'focused' && f === 'docker-compose.yml') selected.add(f);
    if (isDoc(f) && req.depth !== 'focused') selected.add(f);
  }
  if (req.depth === 'deep') {
    for (const f of files) {
      if (isInfra(f) || /observability\/|health|metrics/.test(f)) selected.add(f);
    }
  }
  return [...selected];
}

function expandImports(root, files, selected, reads, inventory) {
  const queue = [...selected];
  const seen = new Set(selected);
  while (queue.length) {
    const rel = queue.shift();
    if (!files.includes(rel)) continue;
    const text = fileText(root, rel, reads, inventory);
    for (const spec of importsOf(text)) {
      const resolved = resolveImport(rel, spec, files);
      if (resolved && !seen.has(resolved)) {
        seen.add(resolved);
        queue.push(resolved);
      }
    }
  }
  return [...seen];
}

function fileText(root, rel, reads, inventory) {
  if (inventoryHas(inventory, rel)) {
    const cached = inventoryText(inventory, rel);
    rememberTopics(inventory, rel, cached);
    return cached;
  }

  let cache = FILE_TEXT_CACHE.get(inventory);
  if (!cache) {
    cache = new Map();
    FILE_TEXT_CACHE.set(inventory, cache);
  }
  if (cache.has(rel)) {
    const cached = cache.get(rel);
    rememberTopics(inventory, rel, cached);
    return cached;
  }

  const text = read(root, rel, reads);
  cache.set(rel, text);
  rememberTopics(inventory, rel, text);
  return text;
}

function expandFocused(root, files, selected, reads, inventory) {
  let seen = expandImports(root, files, selected, reads, inventory);
  let grew = true;
  while (grew) {
    grew = false;
    const publishedTopics = new Set();
    const subscribedTopics = new Set();
    const publishedTopicNames = new Map();
    const subscribedTopicNames = new Map();
    for (const rel of seen) {
      const text = fileText(root, rel, reads, inventory);
      for (const topic of topicsOf(text, 'publish|produce|emit')) {
        publishedTopics.add(topic.toLowerCase());
        publishedTopicNames.set(topic.toLowerCase(), topic);
      }
      for (const topic of topicsOf(text, 'subscribe|consume')) {
        subscribedTopics.add(topic.toLowerCase());
        subscribedTopicNames.set(topic.toLowerCase(), topic);
      }
    }
    const httpHosts = new Set();
    for (const rel of seen) {
      for (const host of httpTargets(fileText(root, rel, reads, inventory))) httpHosts.add(host.toLowerCase());
    }
    // Preserve original casing here so camel-case event names still split into filename tokens.
    const topics = [...publishedTopicNames.values(), ...subscribedTopicNames.values()];
    const extra = [];
    for (const rel of files) {
      if (seen.includes(rel)) continue;
      if ([...httpHosts].some((host) => matchesHttpHost(rel, host))) {
        extra.push(rel);
        continue;
      }
      const low = rel.toLowerCase();
      const eventHop = (publishedTopics.size && /(^|\/)(workers?|jobs?|consumers?)\//.test(low))
        || (subscribedTopics.size && /(^|\/)(api|routes|services)\//.test(low))
        || topics.some((topic) => low.includes(String(topic).toLowerCase()));
      if (!isSourceFile(rel) || !eventHop || !pathLikelyForTopics(rel, topics, null)) continue;
      const text = fileText(root, rel, reads, inventory);
      const sub = topicsOf(text, 'subscribe|consume').map((topic) => topic.toLowerCase());
      const pub = topicsOf(text, 'publish|produce|emit').map((topic) => topic.toLowerCase());
      if (sub.some((topic) => publishedTopics.has(topic)) || pub.some((topic) => subscribedTopics.has(topic))) extra.push(rel);
    }
    const coveredSubs = new Set();
    const coveredPubs = new Set();
    for (const rel of seen.concat(extra)) {
      const text = fileText(root, rel, reads, inventory);
      for (const topic of topicsOf(text, 'subscribe|consume')) coveredSubs.add(topic.toLowerCase());
      for (const topic of topicsOf(text, 'publish|produce|emit')) coveredPubs.add(topic.toLowerCase());
    }
    const missingSubs = [...publishedTopics].filter((topic) => !coveredSubs.has(topic));
    const missingPubs = [...subscribedTopics].filter((topic) => !coveredPubs.has(topic));
    if (missingSubs.length) {
      const index = indexMissingTopics(root, files, reads, inventory, missingSubs, 'subscribe');
      for (const rel of filesForTopics(index, missingSubs, 'subscribe')) {
        if (!seen.includes(rel) && !extra.includes(rel)) extra.push(rel);
      }
    }
    if (missingPubs.length) {
      const index = indexMissingTopics(root, files, reads, inventory, missingPubs, 'publish');
      for (const rel of filesForTopics(index, missingPubs, 'publish')) {
        if (!seen.includes(rel) && !extra.includes(rel)) extra.push(rel);
      }
    }
    if (extra.length) {
      seen = expandImports(root, files, seen.concat(extra), reads, inventory);
      grew = true;
    }
  }
  return seen;
}

function namedFlowSteps(root, files, inspected, req, reads, inventory) {
  const target = (req.target || '').toLowerCase();
  const seeds = inspected.filter((f) => {
    if (!target) return false;
    if (f.toLowerCase().includes(target)) return true;
    return inventoryHas(inventory, f) && topicMatches(inventoryText(inventory, f), target);
  });
  const pathFiles = expandFocused(root, files, seeds, reads, inventory).filter((f) => inspected.includes(f));
  return pathFiles.filter((f) => isSourceFile(f));
}

function flowClassification(steps, inventory) {
  if (!steps.length) return 'unknown';
  const published = new Set();
  const subscribed = [];
  const hosts = [];
  for (const rel of steps) {
    const text = inventoryHas(inventory, rel) ? inventoryText(inventory, rel) : '';
    for (const topic of topicsOf(text, 'publish|produce|emit')) published.add(topic.toLowerCase());
    subscribed.push(...topicsOf(text, 'subscribe|consume').map((topic) => topic.toLowerCase()));
    hosts.push(...httpTargets(text));
  }
  if (subscribed.some((topic) => !published.has(topic))) return 'unknown';
  if (hosts.some((host) => !steps.some((rel) => matchesHttpHost(rel, host)))) return 'unknown';
  return 'verified';
}

function inventoryHas(inventory, rel) {
  return inventory && inventory.byPath && inventory.byPath[rel];
}

function inventoryText(inventory, rel) {
  return inventory.byPath[rel].text;
}

function classifyRelation(kind, inspected) {
  if (!inspected) return 'unknown';
  if (kind === 'import' || kind === 'http' || kind === 'event') return 'verified';
  return 'inferred';
}

function evaluate(root, request, options) {
  const req = typeof request === 'string' ? parseRequest(request) : Object.assign(parseRequest(''), request || {});
  const files = listFiles(root);
  const reads = options && options.reads ? options.reads : new Set();
  const inventory = options && options.inventory ? options.inventory : { byPath: {}, reused: 0, created: 0 };

  if (req.ambiguous) {
    let clarification = 'Ask one concise question about the analysis scope before analyzing.';
    if (req.command === 'loupe-flow' && !req.target) {
      clarification = 'Ask one concise question: Which request, event, or background job should I trace?';
    } else if (req.command === 'loupe-design' && !req.mode) {
      clarification = 'Ask one concise question: Should I analyze an existing design, evaluate a proposed design, create a greenfield design, or compare design intent with implementation?';
    } else if (req.depth === 'focused' && !req.target) {
      clarification = 'Ask one concise question: Which API, component, module, service, or flow should I inspect?';
    }
    return {
      request: req,
      clarification,
      inspectedFiles: [],
      reads: [...reads],
    };
  }

  let selected = selectFiles(files, req, root, reads, inventory);
  if (req.depth === 'focused' && req.target && req.mode === 'greenfield' && selected.length === 0) {
    return {
      request: req,
      clarification: `I couldn't identify "${req.target}" in the supplied product brief or design documents. Which brief section or capability document should I use?`,
      inspectedFiles: [],
      reads: [...reads],
    };
  }
  if (req.depth === 'focused' && req.target && !['proposed', 'greenfield'].includes(req.mode) && selected.length === 0) {
    return {
      request: req,
      clarification: `I couldn't identify "${req.target}" as a file, component, service, or event in this repository. Which repository path or related component should I inspect?`,
      inspectedFiles: [],
      reads: [...reads],
    };
  }
  if (req.depth === 'focused') selected = expandFocused(root, files, selected, reads, inventory);

  const inspected = [];
  for (const rel of selected.sort()) {
    if (inventoryHas(inventory, rel)) {
      inventory.reused += 1;
      inspected.push(rel);
      continue;
    }
    const text = fileText(root, rel, reads, inventory);
    inventory.created += 1;
    inventory.byPath[rel] = {
      path: rel,
      lines: '1-' + text.split(/\r?\n/).length,
      text,
      component: majorModule(rel) || rel,
      responsibility: null,
      dependencies: [],
      dataOwnership: [],
      communication: null,
      classification: 'verified',
      inspectionStatus: 'inspected',
    };
    inspected.push(rel);
  }

  const uninspected = files.filter((f) => !inspected.includes(f));
  const entryPoints = [];
  if (inspected.includes('package.json')) {
    const pkg = JSON.parse(fileText(root, 'package.json', reads, inventory));
    if (pkg.main) entryPoints.push(pkg.main.replace(/^\.\//, ''));
  }
  for (const rel of inspected) {
    if (/\/package\.json$/.test(rel)) {
      const pkg = JSON.parse(fileText(root, rel, reads, inventory));
      if (pkg.main) entryPoints.push(posix(path.posix.join(path.posix.dirname(rel), pkg.main.replace(/^\.\//, ''))));
    }
    if (rel === 'src/index.js' || /\/index\.js$/.test(rel)) entryPoints.push(rel);
  }

  const deployables = [];
  const modules = new Set();
  for (const rel of inspected) {
    const mod = majorModule(rel);
    if (mod) modules.add(mod);
    if (rel === 'docker-compose.yml') {
      for (const name of composeServices(fileText(root, rel, reads, inventory))) {
        const datastore = /^(postgres|mysql|redis|mongo|db|database)$/i.test(name);
        deployables.push({ name, kind: datastore ? 'datastore' : 'service', evidence: rel, classification: 'verified' });
      }
    }
    if (/\.ya?ml$/.test(rel) && inspected.includes(rel)) {
      for (const name of k8sDeployments(fileText(root, rel, reads, inventory))) {
        deployables.push({ name, kind: 'service', evidence: rel, classification: 'verified' });
      }
    }
  }

  const dependencies = [];
  const dataOwnership = [];
  const flows = [];
  for (const rel of inspected) {
    const text = inventory.byPath[rel].text;
    for (const spec of importsOf(text)) {
      const resolved = resolveImport(rel, spec, files);
      dependencies.push({
        from: rel,
        to: resolved || spec,
        kind: 'import',
        classification: classifyRelation('import', Boolean(resolved && inspected.includes(resolved))),
      });
    }
    for (const host of httpTargets(text)) {
      dependencies.push({ from: rel, to: host, kind: 'http', classification: 'verified' });
    }
    if (publishes(text)) dependencies.push({ from: rel, to: 'queue', kind: 'event', classification: 'verified' });
    if (subscribes(text)) dependencies.push({ from: 'queue', to: rel, kind: 'event', classification: 'verified' });
    for (const table of writesTable(text)) {
      dataOwnership.push({ table, owner: rel, classification: 'verified' });
    }
    if (schemaTables(text).length) {
      inventory.byPath[rel].dataOwnership = schemaTables(text);
    }
  }

  if (req.command === 'loupe-flow' || req.target) {
    const flowFiles = namedFlowSteps(root, files, inspected, req, reads, inventory);
    flows.push({
      name: req.target || 'critical-flow',
      steps: flowFiles,
      classification: flowClassification(flowFiles, inventory),
    });
  } else if (req.depth !== 'focused') {
    const steps = inspected.filter((f) => isSourceFile(f));
    flows.push({
      name: 'entrypoint-flow',
      steps,
      classification: steps.length ? 'verified' : 'unknown',
    });
  }

  const docs = inspected.filter(isDoc).map((rel) => ({ path: rel, text: inventory.byPath[rel].text }));
  const unknowns = [];
  const claimsK8s = docs.some((d) => /kubernetes/i.test(d.text));
  const k8sFiles = files.filter((f) => /(^|\/)k8s\//.test(f));
  if (claimsK8s && !k8sFiles.some((f) => inspected.includes(f))) {
    unknowns.push({ topic: 'production-topology', classification: 'unknown', reason: 'docs mention Kubernetes but no inspected deployment evidence' });
  }
  if (!files.some((f) => f === 'docker-compose.yml' || /(^|\/)k8s\//.test(f) || f === 'Dockerfile')) {
    unknowns.push({ topic: 'deployment', classification: 'unknown', reason: 'no deployment files in repository' });
  }
  if (req.depth === 'focused' && uninspected.length) {
    unknowns.push({ topic: 'uninspected-dependencies', classification: 'unknown', reason: uninspected.join(', ') });
  }

  const docConflicts = [];
  if (docs.some((d) => /separately deployed|microservice/i.test(d.text))) {
    const billingImported = dependencies.some((d) => /billing/.test(d.to) && d.kind === 'import');
    const serviceDeployables = deployables.filter((d) => d.kind === 'service');
    const oneApp = new Set(serviceDeployables.map((d) => d.name)).size === 1;
    if (billingImported || oneApp) {
      docConflicts.push({
        claim: 'docs describe separately deployed services',
        observed: 'implementation shows in-process modules or a single deployable',
        classification: 'verified',
      });
    }
  }

  const referencesLoaded = [];
  if (req.mode === 'greenfield') referencesLoaded.push('greenfield-design.md');
  if (req.command === 'loupe-flow' || req.target || req.depth === 'focused') referencesLoaded.push('flows-services.md');
  if (req.command === 'loupe-architecture' || req.depth === 'standard' || req.depth === 'deep') referencesLoaded.push('discovery-mapping.md');
  if (req.depth === 'deep') referencesLoaded.push('scale-reliability.md');
  referencesLoaded.push('evaluation-evidence.md', 'diagrams-report.md');

  const proposedModel = req.mode === 'compare' || req.mode === 'proposed'
    ? buildProposed(root, files, reads, inventory)
    : null;
  const actualModel = ['proposed', 'greenfield'].includes(req.mode) ? null : {
    entryPoints: [...new Set(entryPoints)],
    deployables,
    modules: [...modules],
    dependencies,
    dataOwnership,
  };
  const comparison = req.mode === 'compare' ? reconcile(proposedModel, actualModel) : null;
  const greenfieldModel = req.mode === 'greenfield' ? {
    docs: inspected.filter(isProposalFile),
    classification: 'greenfield-requirement-inputs',
    actualModel: null,
    architectureGenerationRequired: true,
    readinessMustBeAssessed: true,
  } : null;

  const report = buildReport(req, {
    inspected, uninspected, unknowns, actualModel, proposedModel, comparison, flows, docConflicts, greenfieldModel,
    hasSchema: inspected.some((f) => /schema\.sql$/.test(f)),
    hasDeploy: deployables.some((item) => item.kind === 'service'),
  });

  return {
    request: req,
    clarification: null,
    inspectedFiles: inspected,
    uninspectedFiles: uninspected,
    reads: [...reads],
    inventory,
    entryPoints: [...new Set(entryPoints)],
    deployables,
    modules: [...modules],
    dependencies,
    dataOwnership,
    flows,
    unknowns,
    docConflicts,
    referencesLoaded: [...new Set(referencesLoaded)],
    proposedModel,
    actualModel,
    comparison,
    greenfieldModel,
    report,
    recommendations: recommend(deployables, [...modules]),
  };
}

function buildProposed(root, files, reads, inventory) {
  const docs = files.filter((f) => isDoc(f) || /design|rfc|proposal/i.test(f));
  const claims = [];
  for (const rel of docs) {
    const text = fileText(root, rel, reads, inventory);
    if (/outbox/i.test(text)) claims.push({ id: 'outbox', text: 'publish after committed writes via outbox' });
    if (/independently|deploys independently/i.test(text)) claims.push({ id: 'independent-billing', text: 'billing deploys independently' });
    if (/implemented|already live/i.test(text)) claims.push({ id: 'implemented-claim', text: 'proposal text mentions implementation' });
  }
  return { docs, claims, classification: 'proposed-intent' };
}

function reconcile(proposed, actual) {
  if (!proposed || !actual) return [];
  return proposed.claims.map((claim) => {
    if (claim.id === 'independent-billing') {
      const inProcess = (actual.dependencies || []).some((d) => /billing/.test(d.to) && d.kind === 'import');
      return {
        intent: claim.text,
        observed: inProcess ? 'billing imported by API process' : 'no billing import in inspected scope',
        classification: inProcess ? 'implemented differently' : 'not evidenced',
      };
    }
    if (claim.id === 'outbox') {
      const hasOutbox = (actual.modules || []).includes('outbox') || JSON.stringify(actual).includes('outbox');
      return {
        intent: claim.text,
        observed: hasOutbox ? 'outbox found' : 'no outbox in inspected scope',
        classification: hasOutbox ? 'implemented as intended' : 'not evidenced',
      };
    }
    return { intent: claim.text, observed: 'not evaluated as implementation proof', classification: 'not evidenced' };
  });
}

function recommend(deployables, modules) {
  const services = deployables.filter((d) => d.kind === 'service');
  if (services.length <= 1 && modules.length) {
    return ['Keep the modular monolith unless independent deployment or ownership is evidenced.'];
  }
  return ['Preserve current service boundaries unless a concrete coupling or scaling problem is evidenced.'];
}

function buildReport(req, ctx) {
  const sections = [];
  const diagrams = [];
  if (req.mode === 'greenfield') {
    if (req.report === 'summary') {
      sections.push('readiness', 'requirements-coverage', 'recommended-architecture', 'blocking-unknowns', 'next-steps');
    } else if (req.report === 'standard') {
      sections.push('business-context', 'requirements', 'quality-attributes', 'architecture-options', 'recommended-architecture', 'decisions', 'assumptions-and-open-questions', 'validation-plan', 'implementation-roadmap');
    } else {
      sections.push('requirements-traceability', 'architecture-options', 'architecture-decisions', 'component-design', 'data-design', 'api-and-event-contracts', 'security-and-trust-boundaries', 'scalability-and-reliability', 'deployment-and-operations', 'cost-drivers', 'validation-plan', 'implementation-roadmap', 'readiness');
    }
    return {
      level: req.report,
      sections,
      diagrams,
      inspectionLimits: ctx.uninspected,
      unknowns: ctx.unknowns,
      hidesUninspected: false,
      repeatsEvidence: false,
      labelsArchitectureAsProposed: true,
      readinessMustBeAssessed: true,
      productionReadinessClaimed: false,
    };
  }
  if (req.report === 'summary') {
    sections.push('assessment', 'top-concerns', 'unknowns', 'next-steps');
  } else if (req.report === 'standard') {
    sections.push('overview', 'inspection-limits', 'unknowns', 'diagrams', 'findings', 'open-questions');
  } else {
    sections.push('evidence', 'components', 'flows', 'tradeoffs', 'scale-reliability', 'diagrams', 'validation', 'migration');
  }
  if (req.report !== 'summary' && ctx.actualModel) {
    diagrams.push({ type: 'component', evidence: ctx.inspected, inferredMarked: true });
  }
  if (req.report !== 'summary' && ctx.hasSchema) diagrams.push({ type: 'er', evidence: 'schema' });
  if (req.report === 'detailed' && ctx.hasDeploy) diagrams.push({ type: 'deployment', evidence: 'deployment' });
  return {
    level: req.report,
    sections,
    diagrams,
    inspectionLimits: ctx.uninspected,
    unknowns: ctx.unknowns,
    hidesUninspected: false,
    repeatsEvidence: false,
  };
}

function validateFinding(finding, context) {
  const errors = [];
  for (const field of FINDING_FIELDS) {
    if (finding[field] == null || finding[field] === '') errors.push('missing ' + field);
  }
  if (finding.severity && finding.confidence && finding.severity === finding.confidence && finding.severityIsConfidence) {
    errors.push('severity conflated with confidence');
  }
  if (finding.classification === 'verified') {
    for (const src of finding.sources || []) {
      if (!(context.inspectedFiles || []).includes(src.path)) errors.push('verified source was not inspected: ' + src.path);
      if (src.path && !(context.files || []).includes(src.path)) errors.push('fabricated path: ' + src.path);
      if (src.line && context.lineCount && src.line > context.lineCount(src.path)) errors.push('fabricated line: ' + src.path + ':' + src.line);
    }
  }
  if (finding.classification === 'inferred' && !(finding.supportingObservations || []).length) {
    errors.push('inferred finding lacks supporting observations');
  }
  if (finding.classification === 'assumed' && !finding.assumptionDisclosed) {
    errors.push('assumed finding was not disclosed');
  }
  if (finding.absenceClaim && context.inspectionComplete === false) {
    errors.push('missing evidence treated as proof of absence');
  }
  if (finding.bestPracticeOnly) errors.push('best-practice preference reported as a defect');
  return errors;
}

module.exports = {
  evaluate,
  parseRequest,
  validateFinding,
  FINDING_FIELDS,
  listFiles,
};
