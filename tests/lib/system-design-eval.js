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
  let names;
  try { names = fs.readdirSync(dir); } catch { return; }
  for (const name of names) {
    if (name === '.git' || name === 'node_modules') continue;
    const abs = path.join(dir, name);
    const rel = posix(path.relative(root, abs));
    let stat;
    try { stat = fs.lstatSync(abs); } catch { continue; }
    if (stat.isSymbolicLink()) continue;
    if (stat.isDirectory()) walk(root, abs, out);
    else if (stat.isFile()) out.push(rel);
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
    return { command: 'loupe-design', mode: null, depth: 'standard', report: 'standard', target: null, ambiguous: true };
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
  const seenModes = new Set();
  const seenDepths = new Set();
  const seenReports = new Set();
  for (const token of rest) {
    if (modes.has(token)) { seenModes.add(token); req.mode = token; }
    else if (token === 'standard') {
      seenDepths.add(token);
      if (seenReports.size) req.ambiguous = true;
      req.depth = token; req.report = token; depthSet = true;
    } else if (depths.has(token)) {
      seenDepths.add(token);
      req.depth = token;
      depthSet = true;
    } else if (reports.has(token)) { seenReports.add(token); req.report = token; }
    else leftover.push(token);
  }
  if (seenModes.size > 1 || seenDepths.size > 1 || seenReports.size > 1) req.ambiguous = true;
  if (!['loupe-design', 'loupe-architecture', 'loupe-flow'].includes(command)) req.ambiguous = true;
  if ((command === 'loupe-architecture' || command === 'loupe-flow') &&
      seenModes.size && !seenModes.has('existing')) req.ambiguous = true;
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
    if (!isEventCandidate(rel) || isSensitivePath(rel) || index.scanned.has(rel)) continue;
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
  return isDoc(rel) || /design|rfc|proposal/i.test(rel) || /\.(md|mdx|rst|adoc|txt|pdf)$/i.test(rel);
}

function greenfieldCoreKind(rel) {
  const name = path.posix.basename(rel);
  if (/^(constraints?|non[-_ ]?functional[-_ ]?requirements?)([-_ ].*)?\.(md|mdx|rst|adoc|txt|pdf)$/i.test(name)) return 'constraints';
  if (/^(product[-_ ]?brief|prd|brief|requirements?|readme|overview)([-_ ].*)?\.(md|mdx|rst|adoc|txt|pdf)$/i.test(name)) return 'brief';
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
  'specifications', 'data-model', 'data-models', 'security-design',
  'security-architecture', 'threat-model', 'threat-models', 'integration-design',
  'event-design', 'infrastructure-design', 'deployment-design', 'openapi',
  'adr', 'adrs', 'asyncapi', 'schemas', 'database-design',
].map((part) => part.replace(/[^a-z0-9]+/g, '')));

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
  const rawStem = path.posix.basename(normalizedPath).replace(/\.[^.]+$/, '');
  const explicitlyNamed = basename === targetKey ||
    namedSuffixes.some((suffix) =>
      new RegExp('^' + targetKey + '[-_ ]' + suffix + '$').test(rawStem) ||
      new RegExp('^' + targetKey + suffix[0].toUpperCase() + suffix.slice(1) + '$')
        .test(path.posix.basename(rel).replace(/\.[^.]+$/, '')));
  if (explicitlyNamed && (hasDesignContext || isDirectWorkspaceDocument)) return true;

  const targetIsPathSegment = parentParts.includes(targetKey);
  if (targetIsPathSegment && namedSuffixes.includes(basename)) return true;
  return targetIsPathSegment && hasDesignContext;
}
const GREENFIELD_DESIGN_INPUT_EXTENSIONS = /\.(md|mdx|rst|adoc|ya?ml|json|mmd|puml|drawio)$/i;

function isGreenfieldDesignInputFile(rel) {
  return GREENFIELD_DESIGN_INPUT_EXTENSIONS.test(rel);
}

const GREENFIELD_SUPPORTING_DIRECTORIES = new Set([
  'adr', 'adrs', 'api', 'apis', 'api-spec', 'api-specs', 'architecture',
  'architectures', 'asyncapi', 'capabilities', 'capability', 'contracts',
  'data-model', 'data-models', 'database-design', 'design',
  'designs', 'domain', 'domains', 'event-design', 'integration-design',
  'infrastructure-design', 'deployment-design', 'openapi', 'requirement', 'requirements',
  'rfc', 'rfcs', 'schemas', 'spec', 'specs', 'specification',
  'security-design', 'security-architecture', 'specifications', 'threat-model', 'threat-models',
  'features', 'feature', 'modules', 'module', 'services', 'service',
  'proposals', 'proposal',
]);

const GREENFIELD_EXCLUDED_SEGMENTS = new Set([
  'node_modules', 'vendor', '.git', 'fixtures', '__fixtures__', 'test', 'tests',
  '__tests__', 'testdata', 'test-data', 'third_party', 'third-party', 'deps',
  'dependencies', 'examples', 'example', 'samples', 'sample', 'archive',
  'archived', 'e2e', 'secrets', 'secret', 'private', 'credentials',
  'credential', '.aws', '.ssh', '.kube', '.gnupg', '.docker', '.azure', 'coverage', 'dist', 'build', '.next',
  'target', 'src', 'source', 'templates', 'template', 'internal', 'fixture',
  'demo', 'generated', 'backup', 'tmp', 'old', 'out', '.config',
]);

function isExcludedGreenfieldPath(rel) {
  if (isCredentialPath(rel)) return true;
  const normalized = posix(rel).replace(/\\/g, '/');
  const segments = normalized.toLowerCase().split('/');
  if (segments.some((segment) => GREENFIELD_EXCLUDED_SEGMENTS.has(segment) ||
      segment.startsWith('.secret') || segment.startsWith('.hidden') ||
      /^v\d+$/.test(segment))) return true;
  const basename = segments[segments.length - 1] || '';
  const stem = segments.join('/').replace(/\.[^.]+$/, '');
  const tokens = stem.replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1-$2').toLowerCase()
    .split(/[^a-z0-9]+/).filter(Boolean)
    .map((token) => token.replace(/\d+$/, '').replace(/s$/, ''));
  const sensitive = ['token', 'secret', 'credential', 'password', 'private', 'apikey', 'access', 'session', 'cookie', 'vault', 'internal', 'demo', 'fixture', 'example', 'archive', 'generated', 'template', 'backup', 'key'];
  const basenameTokens = basename.replace(/\.[^.]+$/, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase()
    .split(/[^a-z0-9]+/).filter(Boolean);
  const designTopic = basenameTokens.some((token) => ['design', 'architecture', 'service', 'management', 'control', 'cloud', 'store', 'policy', 'rotation', 'network'].includes(token));
  if (tokens.some((token) => sensitive.includes(token) &&
      !designTopic)) return true;
  if (!designTopic && tokens.some((token, index) => token === 'api' && tokens[index + 1] === 'key')) return true;
  return basename === '.env' || basename.startsWith('.env.') ||
    /(^|\/)\.?(service-account|auth|kubeconfig|npmrc|netrc|pgpass|dockercfg|boto)(\.|$)/i.test(normalized) ||
    /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.|$)/i.test(normalized) ||
    segments.some((segment) => segment.startsWith('.hidden') || segment === '.docker' || segment === '.azure') ||
    ['runbook', 'guide', 'user-guide', 'changelog', 'config', 'settings'].includes(tokens[0]) ||
    tokens.includes('runbook') || tokens.includes('changelog') || tokens.includes('guide') || tokens.includes('config');
}

const GREENFIELD_ANCHOR_DIRECTORIES = new Set([
  'docs', 'architecture', 'architectures', 'design', 'designs', 'capabilities',
  'capability', 'domain', 'domains', 'adr', 'adrs', 'rfc', 'rfcs',
  'requirements', 'requirement', 'spec', 'specs', 'specification',
  'specifications', 'api', 'apis', 'api-spec', 'api-specs', 'contracts',
  'schemas', 'data-model', 'data-models', 'database-design', 'openapi',
  'asyncapi', 'security-design', 'security-architecture', 'threat-model',
  'threat-models', 'integration-design', 'event-design',
  'infrastructure-design', 'deployment-design', 'product', 'features',
  'feature', 'modules', 'module', 'services', 'service', 'proposals',
  'proposal',
]);


function credentialTokens(rel) {
  return rel.replace(/\.[^.]+$/, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1-$2').toLowerCase()
    .split(/[^a-z0-9]+/).filter(Boolean)
    .map((token) => token.replace(/\d+$/, '').replace(/(?<!s)s$/, ''));
}
function isCredentialPath(rel) {
  rel = rel.replace(/\.(bak|old|orig|save|swp)$/i, '');
  const segments = rel.split('/');
  const lowerSegments = segments.map((segment) => segment.toLowerCase());
  const basename = segments[segments.length - 1] || '';
  const lowerBase = basename.toLowerCase();
  if (lowerSegments.some((segment) => ['secrets', 'secret', 'private',
        'credentials', 'credential', '.aws', '.ssh', '.gnupg', '.kube',
        '.docker', '.azure', '.git', '.config'].includes(segment) || segment.startsWith('.hidden') ||
        segment.startsWith('.env'))) return true;
  if (/\.(pem|key|p12|pfx|jks|keystore|env|envrc|p8|ppk|kdbx|pkcs12|pkcs8|jceks|bks|gpg|keychain-db|agilekeychain|opvault|keytab|truststore)$/i.test(basename)) return true;
  if (/^\.?(npmrc|netrc|pypirc|pgpass|dockercfg|boto|git-credentials|my\.cnf)$/i.test(basename)) return true;
  if (/^id_(rsa|dsa|ecdsa|ed25519)(\.|$)/i.test(basename)) return true;
  if (/^(kubeconfig|shadow|gshadow|cacerts)(\.|$)/i.test(basename)) return true;
  if (/^wallet\.dat$/i.test(basename)) return true;
  // Credential material named in suffix position (prod.kubeconfig,
  // prod.npmrc, x.netrc, prod.tfstate) is hidden by extension stripping
  // in the token checks below, so match every dot-separated part.
  if (/\.(kubeconfig|npmrc|netrc|pypirc|pgpass|dockercfg|envrc|htpasswd|tfstate|tfvars)(\.|$)/i.test(basename)) return true;
  // docker/kube trees hold credential material (docker/config.json,
  // kube/config) but also legitimate design docs (docker/architecture.md);
  // block the material, not the topic. .docker/.kube are blocked above.
  if (lowerSegments.slice(0, -1).some((segment) => ['docker', 'kube'].includes(segment)) &&
      !/\.(md|mdx|rst|adoc)$/i.test(basename) &&
      (/\.(json|ya?ml|toml|ini|cfg|conf|env)$/i.test(basename) ||
       /^(config|auth|credentials?|creds?|hosts|settings)(\.|$)/i.test(basename))) return true;
  // gh CLI hosts.yml/yaml (hosts.yml, gh-hosts.yml, config/gh/hosts.yml)
  // holds OAuth tokens; hosts.md topic docs stay inspectable.
  if (/hosts\.ya?ml(\.|$)/i.test(basename)) return true;
  const stripExceptions = (value) => value
    .replace(/secretary/g, '').replace(/tokenization/g, '').replace(/passwordless/g, '')
    .replace(/monkey/g, '').replace(/donkey/g, '').replace(/turkey/g, '')
    .replace(/hockey/g, '').replace(/whiskey/g, '').replace(/keyboard/g, '')
    .replace(/keystone/g, '').replace(/keynote/g, '')
    .replace(/compass/g, '').replace(/bypass/g, '').replace(/surpass/g, '')
    .replace(/trespass/g, '').replace(/overpass/g, '').replace(/underpass/g, '');
  const tokens = credentialTokens(rel);
  const basenameTokens = credentialTokens(basename);
  const compactBase = basename.toLowerCase().replace(/\.[^.]+$/, '').replace(/[^a-z]/g, '');
  const designWordsAll = ['design', 'architecture', 'policy', 'management',
    'rotation', 'service', 'cloud', 'control', 'store', 'network'];
  const topicWords = ['rotation', 'management', 'policy', 'service', 'cloud',
    'control', 'store', 'network', 'lifecycle', 'governance'];
  const genericTopic = ['token', 'secret', 'password', 'credential', 'vault',
    'private', 'session', 'access', 'key', 'cred', 'passcode', 'dbpass',
    'adminpass', 'loginpass', 'rootpass', 'masterpass', 'apppass',
    'servicepass', 'userpass'];
  const basenameDesign = /\.(md|mdx|rst|adoc|txt)$/i.test(basename) &&
    designWordsAll.includes(basenameTokens[basenameTokens.length - 1]) &&
    topicWords.includes(basenameTokens[basenameTokens.length - 2]) &&
    ((basenameTokens.length === 3 && genericTopic.includes(basenameTokens[0])) ||
     (basenameTokens.length === 4 && basenameTokens[1] === 'pass' &&
      ['db', 'database', 'user', 'username', 'login', 'account', 'admin']
        .includes(basenameTokens[0])));
  // One-time-code material (otp.json, totp.yaml, backup-code.txt,
  // recovery-code.json, myotp.json) is credential-like; topic/design
  // documents (otp-design.md, otp-rotation-design.md) stay inspectable.
  if (!/\.(md|mdx|rst|adoc|ts|tsx|js|jsx|mjs|cjs|py|rb|go|java|php|cs|rs)$/i.test(basename) &&
      (tokens.includes('otp') || tokens.includes('totp') ||
       /(?:otp|totp)$/.test(compactBase) ||
       /(backup|recovery)codes?/.test(compactBase) ||
       lowerSegments.slice(0, -1).some((segment) =>
         /(?:otp|totp)$/.test(segment.replace(/[^a-z]/g, ''))))) return true;
  const segmentCredential = segments.slice(0, -1).some((segment) => {
    const segmentTokens = credentialTokens(segment.replace(/\./g, '-'));
    return segmentTokens.some((token) => ['token', 'secret', 'password',
      'credential', 'passwd', 'vault', 'apikey', 'keystore', 'kubeconfig',
      'passphrase', 'mnemonic', 'htpasswd', 'key', 'cred', 'passcode'].includes(token)) ||
      /(accesstoken|clientsecret|serviceaccount|privatekey|apikey|jwtsecret|signingkey|masterkey|encryptionkey|sshkey|dbpassword|databasepassword|refreshtoken|masterpassword|awscredential|secret|token|password|credential|passwd|passcode|creds|credfile|(?:admin|login|root|master|app|service|user|database|account|username|db)pass|pass$|cred$)/.test(stripExceptions(segment.toLowerCase().replace(/[^a-z]/g, '')));
  });
  const compactCompounds = ['accesstoken', 'clientsecret', 'serviceaccount',
    'awscredential', 'privatekey', 'dbpassword', 'signingkey', 'masterkey',
    'refreshtoken', 'databasepassword', 'masterpassword', 'jwtsecret', 'apikey'];
  if (compactCompounds.some((compound) => compactBase.includes(compound))) return true;
  if (!basenameDesign && /(secret|token|password|credential|passwd|passphrase|seedphrase|mnemonic|keystore|vault|private|kubeconfig|envrc|npmrc|encryptionkey|sshkey|connectionstring|keyfile|adminsdk|boto|dockercfg|shadow|dotenv|keyring|keychain|keytab|truststore|accesskey|authkey|sessionkey|passkey|keypair|keymaterial|recoveryphrase|backupcodes|dockerconfig|certstore|passcode|creds|credfile|(?:admin|login|root|master|app|service|user|database|account|username|db)pass|pass$|cred$|netrc|tfstate|tfvars)/.test(stripExceptions(compactBase))) return true;
  if (!basenameDesign && /(^|[^a-z])creds?([^a-z]|$)/.test(lowerBase.replace(/\.[^.]+$/, ''))) return true;
  if (!basenameDesign && basenameTokens.includes('pass') &&
      basenameTokens.some((token) => ['db', 'database', 'user', 'username',
        'login', 'account', 'admin'].includes(token))) return true;
  if (basenameDesign && /\d/.test(basename)) return true;
  const segmentSubstring = lowerSegments.slice(0, -1).some((segment) =>
    /(secret|token|password|credential|passwd|passphrase|seedphrase|mnemonic|keystore|vault|private|kubeconfig|envrc|npmrc|netrc|pypirc|pgpass|encryptionkey|sshkey|connectionstring|keyfile|adminsdk|boto|dockercfg|shadow|dotenv|keyring|keychain|keytab|truststore|accesskey|authkey|sessionkey|passkey|keypair|keymaterial|passcode|creds|tfstate|tfvars)/.test(stripExceptions(segment.replace(/[^a-z]/g, ''))));
  if (segmentSubstring || segmentCredential) return true;
  if (lowerSegments.slice(0, -1).some((segment) =>
      /key/.test(stripExceptions(segment.replace(/[^a-z]/g, ''))))) return true;
  if (!basenameDesign && /key/.test(stripExceptions(compactBase))) return true;
  if (!basenameDesign && (basenameTokens.includes('key') ||
      /(^|[^a-z])key([^a-z]|$)/.test(basename.toLowerCase()) ||
      /[a-z]key(s)?(\.|$)/i.test(basename.replace(/\.[^.]+$/, '')) &&
      !/^(monkey|keyboard|keystone|turkey|donkey|hockey|whiskey)/i.test(basename))) return true;
  if (lowerSegments.slice(0, -1).some((segment) => {
      const compactSegment = segment.replace(/[^a-z]/g, '');
      return /(^|[._-])keys?\d*([._-]|$)/.test(segment) ||
        /(keybackup|keysbackup|keyvalue)/.test(compactSegment) ||
        (/[a-z]keys?$/.test(compactSegment) &&
          !['monkey', 'donkey', 'turkey', 'hockey', 'whiskey'].includes(compactSegment)) ||
        /^keys?(dump|data|export|archive|prod|backup|value|material|file|pair|ring|chain|tab)/.test(compactSegment) ||
        /^key\d/.test(compactSegment);
    })) return true;
  if (!basenameDesign && /^keys?(dump|data|export|archive|prod|backup|value|material|file|pair|ring|chain|tab)/.test(compactBase)) return true;
  if (!basenameDesign && /(keybackup|keysbackup|keyvalue)/.test(compactBase)) return true;
  if (basenameDesign && !segmentCredential) return false;
  const has = (token) => tokens.includes(token);
  const compounds = ['accesstoken', 'clientsecret', 'serviceaccount',
    'awscredentials', 'privatekey', 'dbpassword', 'signingkey', 'masterkey',
    'passphrase', 'seedphrase', 'adminsdk', 'htpasswd', 'envrc', 'apikey',
    'refreshtoken', 'databasepassword', 'masterpassword', 'jwtsecret'];
  if (tokens.some((token) => compounds.some((compound) => token.includes(compound)))) return true;
  const compact = basename.toLowerCase().replace(/\.[^.]+$/, '').replace(/[^a-z]/g, '');
  const designWords = ['design', 'architecture', 'policy', 'management', 'rotation', 'service', 'cloud', 'control', 'store'];
  const isDesignDoc = basenameDesign;
  if (!isDesignDoc && !['monkey', 'keyboard', 'tokenization', 'secretary', 'passwordless'].some((word) => compact.startsWith(word)) &&
      /(token|secret|password|credential|passwd|keyfile|connectionstring|adminsdk)$/.test(compact)) return true;
  if (!isDesignDoc && /^(token|secret|password|credential|passwd)/.test(compact) &&
      /(file|key|hash|store|vault)$/.test(compact)) return true;
  if (!isDesignDoc && /(secret|encryption|ssh|access|account|storage|cert|tls|stripe)key$/.test(compact)) return true;
  if (has('htpasswd') || has('envrc') || has('passphrase') || has('mnemonic')) return true;
  if (/^env\./i.test(basename) || /\.env\./i.test(basename)) return true;
  const designTopic = basenameDesign;
  if (/\.(ts|tsx|js|jsx|mjs|cjs|py|rb|go|java|php|cs|rs)$/i.test(basename) &&
      !tokens.some((token) => ['token', 'secret', 'credential', 'password',
        'passwd', 'apikey'].includes(token))) {
    return false;
  }
  if (tokens.some((token) => ['token', 'secret', 'credential', 'password',
        'passwd', 'private', 'vault', 'apikey', 'kubeconfig', 'npmrc', 'netrc',
        'pypirc', 'pgpass', 'dockercfg', 'boto', 'keystore', 'cred',
        'passcode', 'tfstate', 'tfvars'].includes(token))) return true;
  if (has('service') && has('account')) return true;
  if (has('api') && has('key')) return true;
  if (has('auth') && (lowerBase.startsWith('.') || /\.(json|ya?ml|toml|ini|cfg)$/i.test(basename))) return true;
  if ((has('session') || has('cookie') || has('access')) &&
      /\.(json|ya?ml|toml|ini|cfg|txt)$/i.test(basename)) return true;
  if (has('key') && (tokens.length <= 3 || has('signing') || has('encryption') ||
      has('master') || has('ssh') || has('private'))) return true;
  if (has('firebase') && has('adminsdk')) return true;
  return false;
}

function isSensitivePath(rel) {
  if (isCredentialPath(rel)) return true;
  const segments = posix(rel).toLowerCase().split('/');
  if (segments.some((segment) => ['secrets', 'secret', 'private', 'credentials',
      'credential', '.aws', '.ssh', '.gnupg', '.kube', 'fixtures', '__fixtures__',
      '__tests__', 'testdata', 'examples', 'example', 'samples', 'vendor',
      'node_modules', 'internal', 'archive'].includes(segment) ||
      segment.startsWith('.secret'))) return true;
  const stem = segments.join('/').replace(/\.[^.]+$/, '');
  const tokens = stem.replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1-$2').toLowerCase()
    .split(/[^a-z0-9]+/).filter(Boolean).map((t) => t.replace(/\d+$/, '').replace(/s$/, ''));
  return tokens.some((t) => ['token', 'secret', 'credential', 'password', 'private', 'vault', 'apikey'].includes(t)) ||
    tokens.some((t, i) => t === 'api' && tokens[i + 1] === 'key') ||
    /\.(env|pem|key)$/i.test(rel) ||
    path.posix.basename(rel).startsWith('.env');
}

function isAnchoredGreenfieldPath(rel) {
  const segments = posix(rel).split('/');
  if (segments.length === 1) return true;
  return segments.slice(0, -1).some((segment) =>
    GREENFIELD_ANCHOR_DIRECTORIES.has(segment.toLowerCase().replace(/_/g, '-')));
}

function isGreenfieldSupportingDocument(rel) {
  const normalized = posix(rel).replace(/\\/g, '/');
  if (isExcludedGreenfieldPath(normalized)) return false;
  if (!isAnchoredGreenfieldPath(normalized)) return false;
  if (!isGreenfieldDesignInputFile(normalized)) return false;

  const directories = path.posix.dirname(normalized).split('/');
  const lowerDirectories = directories.map((segment) => segment.toLowerCase());
  const extension = path.posix.extname(normalized).toLowerCase();
  const structured = ['.json', '.yaml', '.yml'].includes(extension);
  const basename = path.posix.basename(normalized);
  const structuredName = /^(?:openapi|asyncapi|api[-_ ]?(?:spec|contract)|data[-_ ]?model|schema)(?:[-_ .].*)?\.(?:ya?ml|json)$/i.test(basename);
  const normalizedDirectories = lowerDirectories.map((segment) => segment.replace(/_/g, '-'));
  const structuredContext = normalizedDirectories.some((segment) =>
    ['contracts', 'schemas', 'data-model', 'data-models', 'openapi', 'asyncapi',
      'api-spec', 'api-specs'].includes(segment));
  if (structured && !structuredName && !structuredContext) {
    return false;
  }
  if (normalizedDirectories.some((segment) => GREENFIELD_SUPPORTING_DIRECTORIES.has(segment))) {
    return true;
  }

  const anchored = directories.length === 1 && directories[0] === '.' ||
    (directories.length === 1 && directories[0].toLowerCase() === 'docs');
  if (!anchored) return false;
  return /^(?:architecture|system[-_ ]?architecture|system[-_ ]?design|design|solution[-_ ]?design|technical[-_ ]?(?:design|spec(?:ification)?)|tech[-_ ]?spec(?:ification)?|spec(?:ification)?|requirements?|functional[-_ ]requirements?|non[-_ ]?functional[-_ ]requirements?|constraints?|nfr|adr[-_ ]?\d+|rfc[-_ ]?\d+|openapi|asyncapi|api[-_ ]?(?:spec|contract)|data[-_ ]?model|database[-_ ]?design|schema|erd|threat[-_ ]?model|security[-_ ]?(?:architecture|design)|deployment[-_ ]?design|infrastructure[-_ ]?design|integration[-_ ]?design|event[-_ ]?(?:model|catalog)|context[-_ ]?diagram|sequence[-_ ]?diagram|availability[-_ ]?design|disaster[-_ ]?recovery[-_ ]?design|proposal|proposals)(?:[-_ .].*)?\.(?:md|mdx|rst|adoc|ya?ml|json|mmd|puml|drawio)$/i.test(basename);
}
function selectGreenfieldCoreFiles(documents, root) {
  const candidates = documents
    .filter((rel) => !isExcludedGreenfieldPath(rel) && isAnchoredGreenfieldPath(rel))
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
    const usable = group.find((item) => {
      if (!root) return true;
      try {
        const st = fs.statSync(path.join(root, item.rel));
        if (st.nlink !== 1 || st.size < (kind === 'brief' ? 20 : 10)) return false;
        if (item.rel.toLowerCase().endsWith('.pdf')) return true;
        const fd = fs.openSync(path.join(root, item.rel), 'r');
        const buffer = Buffer.alloc(4096);
        const bytes = fs.readSync(fd, buffer, 0, 4096, 0);
        fs.closeSync(fd);
        const text = buffer.toString('utf8', 0, bytes);
        return text.trim().split(/\s+/).filter(Boolean).length >= (kind === 'brief' ? 3 : 2);
      } catch { return false; }
    });
    if (usable) selected.push(usable.rel);
  }
  return selected;
}

function targetMatchesText(text, target) {
  const terms = String(target || '').toLowerCase().split(/[^a-z0-9]+/).filter((term) => term.length > 2);
  if (!terms.length) return false;
  const tokens = String(text || '').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return terms.every((term) => tokens.some((token) =>
    token === term || token === term + 's' || token === term + 'es' ||
    term === token + 's' || term === token + 'es'));
}

function filterGreenfieldFiles(files, root) {
  if (!root) return files;
  const identityOf = (rel) => {
    try {
      const stat = fs.statSync(path.join(root, rel));
      return stat.dev + ':' + stat.ino;
    } catch { return null; }
  };
  const excludedIdentities = new Set(files
    .filter((rel) => isExcludedGreenfieldPath(rel))
    .map(identityOf).filter(Boolean));
  return files.filter((rel) => {
    if (isExcludedGreenfieldPath(rel)) return true;
    try { if (fs.statSync(path.join(root, rel)).nlink !== 1) return false; } catch { return false; }
    const identity = identityOf(rel);
    return !(identity && excludedIdentities.has(identity));
  });
}

function selectGreenfieldFiles(files, req, root, reads, inventory) {
  files = filterGreenfieldFiles(files, root);
  const documents = files.filter(isProposalFile);
  let core = selectGreenfieldCoreFiles(documents, root);
  if (root) {
    core = core.filter((rel) => {
      try { const st = fs.statSync(path.join(root, rel)); return st.nlink === 1 && (greenfieldCoreKind(rel) === 'brief' ? st.size >= 20 : st.size > 0); } catch { return false; }
    });
  }
  req.multipleBriefs = documents.filter((rel) =>
    !isExcludedGreenfieldPath(rel) && isAnchoredGreenfieldPath(rel) &&
    greenfieldCoreKind(rel) === 'brief' && greenfieldCorePriority(rel) < 4).length;
  req.hasConstraints = core.some((rel) => greenfieldCoreKind(rel) === 'constraints');

  // Standard is the product-level pass: use only the canonical brief and
  // constraints. Deep adds explicitly design-oriented supporting artifacts;
  // a Markdown extension alone does not make a file an architecture input.
  if (req.depth === 'standard') return core;
  if (req.depth === 'deep') {
    const allSupporting = files.filter(isGreenfieldSupportingDocument)
      .filter((rel) => !core.includes(rel)).sort();
    req.truncatedSupporting = Math.max(0, allSupporting.length - 100);
    const supporting = allSupporting.slice(0, 100);
    return [...new Set(core.concat(supporting))];
  }

  const target = String(req.target || '').trim().toLowerCase();
  if (!target) return [];
  if (GREENFIELD_FOCUSED_DIRECTORIES.has(target.replace(/[^a-z0-9]+/g, '')) ||
      ['docs', 'doc', 'design', 'architecture'].includes(target)) return [];

  const scopedAll = files.filter((rel) =>
    !isExcludedGreenfieldPath(rel) &&
    (isAnchoredGreenfieldPath(rel) ||
      posix(rel).toLowerCase().split('/')[0].replace(/[^a-z0-9]+/g, '') === target.replace(/[^a-z0-9]+/g, '')) &&
    !greenfieldCoreKind(rel) &&
    isGreenfieldDesignInputFile(rel) &&
    greenfieldPathMatchesTarget(rel, target));

  // Content matching is intentionally limited to the canonical product brief.
  // Do not read every design document just to discover whether a target matches.
  const brief = core.find((rel) => greenfieldCoreKind(rel) === 'brief');
  const targetInBrief = (brief
    ? targetMatchesText(fileText(root, brief, reads, inventory), target)
    : false) || targetMatchesText(req.conversationBrief || '', target);

  const scoped = scopedAll.sort().slice(0, 100);
  req.truncatedSupporting = Math.max(0, scopedAll.length - 100);
  if (!scoped.length && !targetInBrief) return [];
  return [...new Set(core.concat(scoped))];
}
function selectFiles(files, req, root, reads, inventory) {
  if (req.mode === 'greenfield') {
    return selectGreenfieldFiles(files, req, root, reads, inventory);
  }
  if (req.mode === 'proposed') {
    const usable = filterGreenfieldFiles(files, root);
    const core = selectGreenfieldCoreFiles(usable.filter(isProposalFile), root);
    const supporting = usable.filter((rel) =>
      !core.includes(rel) && isGreenfieldSupportingDocument(rel) &&
      !greenfieldCoreKind(rel)).sort();
    if (req.depth === 'focused' && req.target) {
      const target = req.target.trim().toLowerCase();
      const scoped = supporting.filter((rel) => greenfieldPathMatchesTarget(rel, target));
      req.proposedTargetFound = scoped.length > 0 || core.some((rel) =>
        greenfieldCoreKind(rel) === 'brief' &&
        targetMatchesText(fileText(root, rel, reads, inventory), target));
      return [...new Set(core.concat(scoped.slice(0, 100)))];
    }
    if (req.depth === 'standard') {
      return [...new Set(core.concat(
        supporting.filter((rel) => rel.split('/').length <= 2)))];
    }
    req.truncatedSupporting = Math.max(0, supporting.length - 100);
    return [...new Set(core.concat(supporting.slice(0, 100)))];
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
    let seeds = files.filter((f) => pathHit(f) && !isSensitivePath(f));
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
        if (!isEventCandidate(f) || isSensitivePath(f) || !pathLikelyForTopics(f, [target], target)) return false;
        return topicMatches(fileText(root, f, reads, inventory), target);
      });
    }
    return [...new Set(seeds)];
  }
  const selected = new Set();
  for (const f of files.filter((rel) => !isSensitivePath(rel))) {
    if (f === 'package.json' || f === 'README.md' || f.endsWith('/package.json')) selected.add(f);
    if (f === 'src/index.js' || /\/index\.js$/.test(f)) selected.add(f);
    if (/^(src|api|billing|worker)\//.test(f)) selected.add(f);
    if (/routes\/|services\/|workers\/|db\/|schema\.sql|migrations\//.test(f)) selected.add(f);
    if (req.depth !== 'focused' && f === 'docker-compose.yml') selected.add(f);
    if (isDoc(f) && req.depth !== 'focused') selected.add(f);
  }
  if (req.depth === 'deep') {
    for (const f of files.filter((rel) => !isSensitivePath(rel))) {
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
      if (resolved && !seen.has(resolved) && !isSensitivePath(resolved)) {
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
  let seen = expandImports(root, files, selected.filter((rel) => !isSensitivePath(rel)), reads, inventory);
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
      if (seen.includes(rel) || isSensitivePath(rel)) continue;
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
  const req = typeof request === 'string' ? parseRequest(request)
    : Object.assign(parseRequest(''), { ambiguous: false }, request || {});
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
  const conversationBrief = req.conversationBrief ||
    (options && options.conversationBrief);
  const conversationWords = typeof conversationBrief === 'string'
    ? conversationBrief.trim().split(/\s+/).filter(Boolean) : [];
  const hasConversationBrief = conversationWords.length >= 8 &&
    new Set(conversationWords.map((word) => word.toLowerCase())).size >= 6 &&
    conversationWords.reduce((sum, word) => sum + word.length, 0) / conversationWords.length >= 3;
  if (req.mode === 'greenfield' && !hasConversationBrief &&
      !selectGreenfieldCoreFiles(filterGreenfieldFiles(files, root).filter(isProposalFile), root)
        .some((rel) => greenfieldCoreKind(rel) === 'brief' &&
          (() => { try { const st = fs.statSync(path.join(root, rel)); return st.nlink === 1 && (greenfieldCoreKind(rel) === 'brief' ? st.size >= 20 : st.size > 0); } catch { return false; } })())) {
    return {
      request: req,
      clarification: 'Ask one concise question: What is the product goal or where is the product brief I should design from?',
      inspectedFiles: [],
      reads: [...reads],
    };
  }
  if (req.mode === 'proposed' && selected.length === 0) {
    return { request: req,
      clarification: 'Ask one concise question: Where is the proposed design or product brief I should evaluate?',
      inspectedFiles: [], reads: [...reads] };
  }
  if (req.mode === 'proposed' && req.depth === 'focused' && req.target &&
      req.proposedTargetFound === false) {
    return { request: req,
      clarification: `I couldn't identify "${req.target}" in the proposed design documents. Which proposal section or capability document should I use?`,
      inspectedFiles: [], reads: [...reads] };
  }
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
  if (req.depth === 'focused' && !['greenfield', 'proposed'].includes(req.mode)) selected = expandFocused(root, files, selected, reads, inventory);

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

  if (req.mode !== 'greenfield' && (req.command === 'loupe-flow' || req.target)) {
    const flowFiles = namedFlowSteps(root, files, inspected, req, reads, inventory);
    flows.push({
      name: req.target || 'critical-flow',
      steps: flowFiles,
      classification: flowClassification(flowFiles, inventory),
    });
  } else if (req.depth !== 'focused' && req.mode !== 'greenfield') {
    const steps = inspected.filter((f) => isSourceFile(f));
    flows.push({
      name: 'entrypoint-flow',
      steps,
      classification: steps.length ? 'verified' : 'unknown',
    });
  }

  const docs = inspected.filter(isDoc).map((rel) => ({ path: rel, text: inventory.byPath[rel].text }));
  const unknowns = [];
  const skippedSymlinks = [];
  const scanSymlinks = (dir) => {
    let names;
    try { names = fs.readdirSync(dir); } catch { return; }
    for (const name of names) {
      if (name === '.git' || name === 'node_modules') continue;
      const abs = path.join(dir, name);
      let stat;
      try { stat = fs.lstatSync(abs); } catch { continue; }
      if (stat.isSymbolicLink()) skippedSymlinks.push(posix(path.relative(root, abs)));
      else if (stat.isDirectory()) scanSymlinks(abs);
    }
  };
  scanSymlinks(root);
  if (skippedSymlinks.length) {
    unknowns.push({ topic: 'skipped-symlinks', classification: 'unknown',
      reason: 'symlinked paths were not inspected: ' + skippedSymlinks.sort().join(', ') });
  }
  const claimsK8s = req.mode !== 'greenfield' && docs.some((d) => /kubernetes/i.test(d.text));
  const k8sFiles = files.filter((f) => /(^|\/)k8s\//.test(f));
  if (claimsK8s && !k8sFiles.some((f) => inspected.includes(f))) {
    unknowns.push({ topic: 'production-topology', classification: 'unknown', reason: 'docs mention Kubernetes but no inspected deployment evidence' });
  }
  if (req.mode !== 'greenfield' && !files.some((f) => f === 'docker-compose.yml' || /(^|\/)k8s\//.test(f) || f === 'Dockerfile')) {
    unknowns.push({ topic: 'deployment', classification: 'unknown', reason: 'no deployment files in repository' });
  }
  if (req.mode === 'greenfield' && !req.hasConstraints && !hasConversationBrief) {
    unknowns.push({ topic: 'missing-constraints', classification: 'unknown',
      reason: 'no canonical constraints document was inspected' });
  }
  if (req.mode === 'greenfield' && req.multipleBriefs > 1) {
    unknowns.push({ topic: 'multiple-brief-candidates', classification: 'unknown',
      reason: req.multipleBriefs + ' brief candidates exist; only the canonical brief was inspected' });
  }
  if (req.truncatedSupporting) {
    unknowns.push({ topic: 'truncated-supporting-documents', classification: 'unknown',
      reason: req.truncatedSupporting + ' supporting design documents exceeded the bounded selection cap and were not inspected' });
  }
  if (req.depth === 'focused' && uninspected.length) {
    unknowns.push({ topic: 'uninspected-dependencies', classification: 'unknown', reason: uninspected.join(', ') });
  }

  const docConflicts = [];
  if (req.mode !== 'greenfield' && docs.some((d) => /separately deployed|microservice/i.test(d.text))) {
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
  if (req.mode !== 'greenfield' &&
      (req.command === 'loupe-flow' || req.target || req.depth === 'focused')) referencesLoaded.push('flows-services.md');
  if (req.mode !== 'greenfield' &&
      (req.command === 'loupe-architecture' || req.depth === 'standard' || req.depth === 'deep')) referencesLoaded.push('discovery-mapping.md');
  if (req.depth === 'deep') referencesLoaded.push('scale-reliability.md');
  referencesLoaded.push('evaluation-evidence.md', 'diagrams-report.md');

  const proposedModel = req.mode === 'compare' || req.mode === 'proposed'
    ? buildProposed(root, inspected, reads, inventory)
    : null;
  const actualModel = ['proposed', 'greenfield'].includes(req.mode) ? null : {
    entryPoints: req.mode === 'greenfield' ? [] : [...new Set(entryPoints)],
    deployables: req.mode === 'greenfield' ? [] : deployables,
    modules: req.mode === 'greenfield' ? [] : [...modules],
    dependencies: req.mode === 'greenfield' ? [] : dependencies,
    dataOwnership: req.mode === 'greenfield' ? [] : dataOwnership,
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
    entryPoints: req.mode === 'greenfield' ? [] : [...new Set(entryPoints)],
    deployables: req.mode === 'greenfield' ? [] : deployables,
    modules: req.mode === 'greenfield' ? [] : [...modules],
    dependencies: req.mode === 'greenfield' ? [] : dependencies,
    dataOwnership: req.mode === 'greenfield' ? [] : dataOwnership,
    flows,
    unknowns,
    docConflicts,
    referencesLoaded: [...new Set(referencesLoaded)],
    proposedModel,
    actualModel,
    comparison,
    greenfieldModel,
    report,
    recommendations: req.mode === 'greenfield' ? [] : recommend(deployables, [...modules]),
  };
}

function buildProposed(root, files, reads, inventory) {
  const docs = files.filter((f) => (isDoc(f) || /design|rfc|proposal/i.test(f)) &&
    !isExcludedGreenfieldPath(f) && isAnchoredGreenfieldPath(f));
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
