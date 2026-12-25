#!/usr/bin/env node
'use strict';

// Contract snapshot diff: classify changes between two MCP tool
// manifests or JSON Schema snapshots as breaking or compatible from
// existing clients' perspective.
//   node scripts/contract-diff.js --old <old.json> --new <new.json> [--json]
//   node scripts/contract-diff.js <old.json> <new.json> [--report-only]
//   node scripts/contract-diff.js --self-test
//
// Breaking means an existing client can fail or silently change
// behaviour without opting in: removed/renamed tool or field, newly
// required input, narrowed input enum/type/constraints, widened
// output enum/type, changed default, changed error contract, changed
// auth scope. A declared property that replaces an explicit
// additionalProperties/patternProperties governing schema is judged
// against that governing schema (narrowing via declaration breaks;
// removal still governed by it is not false-breaking), an output
// guarantee dropped by declaring the field optional breaks, and
// integer beside number is redundant, not a type change. A root
// JSON Schema beside a named-schema container ($defs, definitions,
// schemas, or components.schemas — the normal 2020-12 / draft-07 /
// components hybrid shape) diffs as the bare root schema plus the
// named schemas: adding an optional root property or a root
// description is compatible, removing a required root property or
// narrowing the root type still breaks, and an unused named schema
// added beside it stays compatible. A document
// carrying both tools and result.tools is
// invalid (64): one surface would be silently dropped. Unknown
// top-level surfaces beside the measured one (prompts, resources,
// result.prompts, components.responses, ...) are breaking until
// classified when they appear, disappear, empty, or change —
// like unknown tool fields. The JSON-RPC envelope (jsonrpc, id)
// and MCP list pagination (result.nextCursor) are not contract
// surfaces and are ignored, so a captured tools/list response
// diffs as the tools it carries. Unknown tool fields (security,
// permissions, _meta,
// rateLimit, custom annotation hints, ...) are breaking until
// classified, like unknown schema keywords, and snapshot values
// that may be secrets (enum/const/pattern/$ref/scope/default) are
// reported by count, never echoed. A breaking change is not
// automatically wrong; it needs
// a recorded versioning, deprecation, or shim decision, so each one
// is also emitted as a kind:"design" finding (axis
// contract-compatibility) for the design baseline/verifier flow.
//
// This is deliberately not an OpenAPI differ. For OpenAPI documents,
// run oasdiff (or an equivalent) externally in the target repo's CI;
// Loupe never vendors or bundles it. A full OpenAPI/Swagger document
// still diffs its components.schemas/definitions here; its `info`
// block is metadata and is ignored (an info.version bump alone is
// not a contract change). Additive `tags`/`externalDocs`
// documentation metadata beside an OpenAPI document or a
// components.schemas container is likewise compatible (adding a
// tag entry, or the whole well-formed block); removing or
// changing existing tags/externalDocs stays breaking, as do
// paths, servers, security, the openapi/swagger version key, and
// every other top-level surface (breaking-until-classified). An
// OpenAPI-shaped document with no diffable schemas at all
// (inline-only info/paths, components without schemas, an empty
// components.schemas) is recognized but inspects zero items, so
// it exits 10 incomplete consistently — never 64 unrecognized
// for one spelling and 10 for another, and never a clean pass.
// An unused local $defs/definitions entry added inside a schema
// (nothing in that schema $refs it) is compatible; a used,
// changed, or removed definition is still judged.
//
// Exit codes: 0 no breaking change (or --report-only), 1 breaking
// change, 10 incomplete (zero items inspected, or one side empty
// without --allow-empty), 64 invalid usage/input. Zero dependencies.

const fs = require('node:fs');
const { CONTROL_OR_BIDI, SECRET_NAME, isPlainObject, cliGate } =
  require('./lib');
const { parseJsonStrict } = require('./findings');
// Same catastrophic-backtracking bound corpus-check applies to
// seed patterns: a snapshot pattern is attacker-influenced input
// this differ compiles and runs against property names, so
// (a+)+$ must be refused, never executed.
const { hasNestedQuantifier } = require('./corpus-check');

const MAX_BYTES = 5 * 1024 * 1024;
const MAX_DEPTH = 40;
class Invalid extends Error {}

// Memoized by object identity: rename detection and unhandled-key
// checks compare the same subtrees repeatedly, which was quadratic
// on large snapshots. Snapshots are parsed once and never mutated.
const canonicalCache = new WeakMap();

function canonical(value, depth = 0) {
  if (depth > 100) throw new Invalid('snapshot nesting exceeds 100 levels');
  if (value && typeof value === 'object') {
    const cached = canonicalCache.get(value);
    if (cached !== undefined) return cached;
    const text = Array.isArray(value)
      ? '[' + value.map((v) => canonical(v, depth + 1)).join(',') + ']'
      : '{' + Object.keys(value).sort()
        .map((k) => JSON.stringify(k) + ':' +
          canonical(value[k], depth + 1)).join(',') + '}';
    canonicalCache.set(value, text);
    return text;
  }
  return JSON.stringify(value === undefined ? null : value);
}

// Finding text is built from snapshot-controlled names/values; strip
// control/bidi characters so a hostile snapshot cannot smuggle them
// into findings.json or terminal output.
function cleanText(value) {
  return String(value).replace(
    new RegExp(CONTROL_OR_BIDI.source, 'gu'), '?');
}

function short(value) {
  const text = canonical(value);
  return text.length > 120 ? text.slice(0, 117) + '...' : text;
}

// Reference applicators: in JSON Schema 2020-12 the target of a
// $ref/$dynamicRef (and the 2019-09 $recursiveRef) is evaluated
// beside its siblings, and the snapshot does not show what it
// declares or marks evaluated. Any canonicalization or drop
// that assumes no other applicator evaluates the instance is
// therefore inhibited beside one of these keys.
const REF_KEYS = ['$ref', '$dynamicRef', '$recursiveRef'];
const hasRef = (schema) => isPlainObject(schema) &&
  REF_KEYS.some((key) => key in schema);

// An unknown field/keyword name is snapshot-controlled text: a
// token pasted as a field name must not ride into the report
// detail. Ordinary keyword-shaped names stay visible (they are
// what a human classifies); secret-shaped names (the shared
// SECRET_NAME vocabulary, a known token prefix, a long opaque
// run, or anything that is not keyword-shaped at all) redact.
function displayFieldName(name) {
  const text = String(name);
  const secretShaped =
    !/^[A-Za-z_$][A-Za-z0-9_$.-]{0,63}$/.test(text) ||
    SECRET_NAME.test(text) ||
    /^(sk-|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|xox[baprs]-|AKIA[0-9A-Z]{12}|AIza|npm_|pypi-|eyJ)/.test(text) ||
    (/^[A-Za-z0-9+/=_-]{32,}$/.test(text) &&
     /[0-9]/.test(text) && /[A-Za-z]/.test(text));
  return secretShaped ? '(name redacted)' : text;
}

// Normalize a snapshot into {tools: Map, schemas: Map, kind}.
// Accepted shapes: MCP manifest {tools:[...]} (optionally nested
// under result), a bare tool array, {schemas|definitions|$defs:
// {Name: schema}}, {components:{schemas:{...}}}, one bare JSON
// Schema, or a hybrid root schema beside one of those containers
// (root diffed as '(root)', container entries as named schemas;
// both treated as request/input-shaped contracts; see docs).
function normalize(doc, label) {
  const tools = new Map();
  const schemas = new Map();
  // Unclassified top-level surfaces, kept for diffing (never
  // dropped): encoded key -> raw value, compared canonically,
  // values never echoed. Null-prototype so a "__proto__" surface
  // is stored, not swallowed by the prototype setter, and keys
  // are JSON-encoded path segments so a literal "result.prompts"
  // top-level key never collides with result.prompts nested.
  const surfaces = Object.create(null);
  // Additive OpenAPI documentation metadata (tags/externalDocs),
  // kept apart from unclassified surfaces so diffContracts can
  // classify an addition compatible while a removal/change of
  // existing metadata stays breaking. Null-prototype like
  // surfaces; values are compared canonically, never echoed.
  const metadata = Object.create(null);
  const surfaceKey = (segments) => JSON.stringify(segments);
  let kind = null;
  const addTool = (tool, index) => {
    if (!isPlainObject(tool) || typeof tool.name !== 'string' ||
        !tool.name.trim() || CONTROL_OR_BIDI.test(tool.name)) {
      throw new Invalid(label + ': tools[' + index +
        '] must be an object with a non-empty string name');
    }
    if (tools.has(tool.name)) {
      throw new Invalid(label + ': duplicate tool name ' + tool.name);
    }
    validateToolShape(tool, label + ': tool ' + tool.name);
    tools.set(tool.name, tool);
  };
  const addSchemas = (map, where) => {
    for (const [name, schema] of Object.entries(map)) {
      if (!isPlainObject(schema) && typeof schema !== 'boolean') {
        throw new Invalid(label + ': ' + where + '.' + name +
          ' must be a JSON Schema object');
      }
      if (schemas.has(name)) {
        throw new Invalid(label + ': duplicate schema name ' + name);
      }
      validateSchemaShape(schema, label + ': ' + where + '.' + name, 0);
      schemas.set(name, schema);
    }
  };
  if (Array.isArray(doc)) {
    kind = 'mcp-tools';
    doc.forEach(addTool);
  } else if (isPlainObject(doc)) {
    // A present-but-malformed container ({tools: "broken",
    // schemas: {}}) must not drop the tools surface and diff clean.
    if ('tools' in doc && !Array.isArray(doc.tools)) {
      throw new Invalid(label + ': tools must be an array');
    }
    if ('result' in doc && doc.result !== undefined &&
        (!isPlainObject(doc.result) ||
         ('tools' in doc.result && !Array.isArray(doc.result.tools)))) {
      throw new Invalid(label + ': result.tools must be an array');
    }
    for (const key of ['schemas', 'definitions', '$defs']) {
      if (key in doc && doc[key] !== undefined &&
          !isPlainObject(doc[key])) {
        throw new Invalid(label + ': ' + key + ' must be an object');
      }
    }
    if ('components' in doc && doc.components !== undefined &&
        (!isPlainObject(doc.components) ||
         ('schemas' in doc.components &&
          !isPlainObject(doc.components.schemas)))) {
      throw new Invalid(label + ': components.schemas must be an object');
    }
    if (Array.isArray(doc.tools) && isPlainObject(doc.result) &&
        Array.isArray(doc.result.tools)) {
      throw new Invalid(label + ': both tools and result.tools ' +
        'are present; one surface would be silently dropped — ' +
        'snapshot one surface per document');
    }
    const manifest = Array.isArray(doc.tools) ? doc
      : (isPlainObject(doc.result) && Array.isArray(doc.result.tools)
        ? doc.result : null);
    if (manifest) {
      kind = 'mcp-tools';
      manifest.tools.forEach(addTool);
    }
    // A full OpenAPI/Swagger document is not a root schema even
    // if a schema keyword sits at its top level: its named
    // schemas diff, `info` is ignored metadata (below),
    // additive tags/externalDocs are metadata (below), and
    // paths/openapi/every other top-level key stays an
    // unclassified surface. `info` is likewise metadata beside
    // an OpenAPI components.schemas container without the
    // openapi/swagger marker; beside any other shape it stays
    // an unclassified surface / unknown root keyword.
    const openApiDoc = 'openapi' in doc || 'swagger' in doc;
    const hasContainer = ['schemas', 'definitions', '$defs']
      .some((key) => isPlainObject(doc[key])) ||
      (isPlainObject(doc.components) &&
       isPlainObject(doc.components.schemas));
    const ignoreInfo = openApiDoc ||
      (isPlainObject(doc.components) &&
       isPlainObject(doc.components.schemas));
    // tags/externalDocs are documentation metadata only in the
    // same context `info` is ignored (an OpenAPI/Swagger
    // document, or beside a components.schemas container);
    // beside any other shape they stay unclassified surfaces /
    // unknown root keywords, exactly like `info`.
    if (ignoreInfo) {
      for (const key of ['tags', 'externalDocs']) {
        if (key in doc) metadata[key] = doc[key];
      }
    }
    // Root schema beside a container (or a bare root schema):
    // any known schema keyword makes the non-container part of
    // the document a schema snapshot, including narrowing
    // keywords that may be its only key (unevaluatedProperties:
    // false, dependentRequired, patternProperties, contains,
    // prefixItems, if/then): adding one on input is then judged
    // breaking by diffSchema (handled narrowing or
    // unhandled-until-classified), never refused as an
    // unrecognized shape or read as no change. The container
    // keys themselves ($defs/definitions/schemas/components)
    // are not root keywords — a container alone is a schema
    // map, not a root schema — but annotation keywords
    // (title/description/examples/$comment) beside a container
    // are root annotations, so adding a root description to a
    // hybrid document is compatible, not a surface change.
    // A tools manifest or an OpenAPI document never grows a
    // root schema: root keywords there stay surfaces.
    let rootSchema = null;
    if (!manifest && !openApiDoc) {
      const schemaKeys = ['type', 'properties', 'required', 'enum', 'const',
        '$ref', '$dynamicRef', '$recursiveRef', 'items', 'allOf',
        'anyOf', 'oneOf', 'not', 'additionalProperties',
        'unevaluatedProperties', 'unevaluatedItems',
        'patternProperties', 'propertyNames', 'dependentRequired',
        'dependentSchemas', 'contains', 'prefixItems',
        'minContains', 'maxContains', 'if', 'then', 'else',
        'format', 'pattern', 'multipleOf', 'uniqueItems',
        'minimum', 'exclusiveMinimum', 'maximum',
        'exclusiveMaximum', 'minLength', 'maxLength', 'minItems',
        'maxItems', 'minProperties', 'maxProperties',
        'contentEncoding', 'contentMediaType', 'contentSchema',
        'readOnly', 'writeOnly', 'deprecated', 'default',
        '$id', '$schema', '$anchor',
        '$dynamicAnchor', '$vocabulary'];
      const annotationKeys = hasContainer
        ? ['title', 'description', 'examples', 'example', '$comment']
        : [];
      if ([...schemaKeys, ...annotationKeys].some((k) => k in doc)) {
        // The root schema is the document minus its containers
        // (diffed as named schemas), minus ignored OpenAPI
        // `info`, and minus the JSON-RPC envelope / result
        // wrapper (result.* surfaces are collected below).
        // Unknown top-level keys stay in the root, so they
        // classify exactly as in a bare schema (unhandled
        // keyword, breaking) instead of vanishing.
        rootSchema = {};
        for (const key of Object.keys(doc)) {
          if (['schemas', 'definitions', '$defs', 'components',
              'result', 'jsonrpc', 'id'].includes(key)) continue;
          if (key === 'info' && ignoreInfo) continue;
          if (ignoreInfo && (key === 'tags' ||
              key === 'externalDocs')) continue;
          rootSchema[key] = doc[key];
        }
      }
    }
    // Collect every surface this differ does not classify, so a
    // prompts/resources surface beside tools (or emptied between
    // snapshots) diffs as breaking-until-classified instead of
    // vanishing. Envelope/pagination keys are not surfaces, and
    // neither is ignored OpenAPI `info` metadata.
    const handledTop = new Set(['tools', 'schemas', 'definitions',
      '$defs', 'components', 'result', 'jsonrpc', 'id']);
    if (ignoreInfo) {
      handledTop.add('info');
      handledTop.add('tags');
      handledTop.add('externalDocs');
    }
    for (const key of Object.keys(doc)) {
      if (!handledTop.has(key)) {
        surfaces[surfaceKey([key])] = doc[key];
      }
    }
    if (isPlainObject(doc.result)) {
      for (const key of Object.keys(doc.result)) {
        if (key === 'nextCursor') continue;
        if (manifest === doc.result && key === 'tools') continue;
        surfaces[surfaceKey(['result', key])] = doc.result[key];
      }
    }
    if (isPlainObject(doc.components)) {
      for (const key of Object.keys(doc.components)) {
        if (key !== 'schemas') {
          surfaces[surfaceKey(['components', key])] =
            doc.components[key];
        }
      }
    }
    if (rootSchema) {
      kind = 'json-schema';
      // A malformed root (type: 123, properties: []) is invalid
      // input (64) even when it is only added/removed and
      // diffSchema never pairs it, like a malformed named
      // schema. A named '(root)' beside a root schema would
      // collide with it, so that shape is invalid too, never
      // a silently dropped surface.
      validateSchemaShape(rootSchema, label + ': (root)', 0);
      schemas.set('(root)', rootSchema);
      // A root schema's top-level keys are schema keywords,
      // already diffed (handled or unhandled) by diffSchema;
      // do not double-report them as unknown surfaces. Any
      // result/components surface beside it stays collected.
      for (const key of Object.keys(surfaces)) {
        const segments = JSON.parse(key);
        if (segments.length === 1) delete surfaces[key];
      }
    }
    for (const key of ['schemas', 'definitions', '$defs']) {
      if (isPlainObject(doc[key])) {
        kind = kind || 'json-schema';
        addSchemas(doc[key], key);
      }
    }
    if (isPlainObject(doc.components) &&
        isPlainObject(doc.components.schemas)) {
      kind = kind || 'json-schema';
      addSchemas(doc.components.schemas, 'components.schemas');
    }
    // OpenAPI-shaped but carrying no diffable schemas
    // (inline-only info/paths, components.responses without
    // components.schemas, an openapi/swagger marker alone):
    // recognized, zero items inspected, so the diff is
    // incomplete (exit 10) exactly like an empty
    // components.schemas — not 64 unrecognized, and its
    // surfaces still diff breaking-until-classified above.
    if (!kind && (openApiDoc ||
        (isPlainObject(doc.info) && isPlainObject(doc.paths)) ||
        isPlainObject(doc.components))) {
      kind = 'json-schema';
    }
  }
  if (!kind) {
    throw new Invalid(label + ': unrecognized snapshot shape; expected ' +
      'an MCP tool manifest ({tools:[...]}), a schema map ' +
      '({schemas:{...}}), or a bare JSON Schema');
  }
  return { tools, schemas, kind, surfaces, metadata };
}

function loadSnapshot(file) {
  let stat;
  try {
    stat = fs.lstatSync(file);
  } catch (_) {
    throw new Invalid('cannot read snapshot: ' + file);
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Invalid('snapshot must be a regular file, not a symlink: ' + file);
  }
  if (stat.size > MAX_BYTES) {
    throw new Invalid('snapshot exceeds ' + MAX_BYTES + ' bytes: ' + file);
  }
  let doc;
  try {
    doc = parseJsonStrict(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    throw new Invalid('snapshot is not valid JSON: ' + file);
  }
  return normalize(doc, file);
}

function push(changes, classification, kind, path, detail) {
  changes.push({
    classification, kind,
    path: cleanText(path).slice(0, 500),
    detail: cleanText(detail).slice(0, 1000),
  });
}

// Direction matters: narrowing what a client may send (input) or
// widening what it may receive (output) breaks existing clients.
// 'schema' snapshots are judged input-shaped (documented assumption).
function narrowedBreaks(direction) { return direction !== 'output'; }
function widenedBreaks(direction) { return direction === 'output'; }

const ALL_TYPES = ['string', 'number', 'integer', 'boolean',
  'object', 'array', 'null'];

function typeSet(schema) {
  if (schema.type === undefined) return null;
  const types = Array.isArray(schema.type) ? schema.type : [schema.type];
  const set = new Set(types.filter((t) => typeof t === 'string'));
  // integer is a subset of number: ["number","integer"] accepts
  // exactly what ["number"] accepts, so dropping or adding the
  // redundant integer is not a narrowing/widening.
  if (set.has('number')) set.delete('integer');
  // The full union (number covering integer) accepts everything,
  // exactly like an absent type: {} -> all-types is not a
  // narrowing, and all-types -> {} is not a widening.
  if (ALL_TYPES.every((t) => t === 'integer' || set.has(t))) {
    return null;
  }
  return set;
}

function enumValues(schema) {
  // Effective allowed set: enum and const intersect. A const
  // beside an enum used to be invisible, so flipping it (the
  // one value clients may actually send/receive) diffed clean.
  // A const outside the enum is the empty (unsatisfiable) set.
  if (Array.isArray(schema.enum)) {
    const values = [...new Set(schema.enum.map((v) => canonical(v)))];
    if ('const' in schema) {
      const only = canonical(schema.const);
      return values.includes(only) ? [only] : [];
    }
    return values;
  }
  if ('const' in schema) return [canonical(schema.const)];
  return null;
}

// Whether a passing instance can be of the given kind at
// all: a type excluding it, or an enum/const whose every
// allowed value is another kind ({enum: [1, "a"]} never
// passes an object, so object keywords beside it are inert
// and mark nothing evaluated). An empty allowed set is
// unsatisfiable, not evidence about kinds, so it claims
// every kind possible and nothing drops on its account.
function kindPossible(schema, kind) {
  const set = typeSet(schema);
  if (set !== null && !set.has(kind)) return false;
  let values = null;
  if (Array.isArray(schema.enum)) {
    values = schema.enum;
    if ('const' in schema) {
      values = values.filter((value) =>
        canonical(value) === canonical(schema.const));
    }
  } else if ('const' in schema) values = [schema.const];
  if (!values || values.length === 0) return true;
  return values.some((value) => kind === 'object'
    ? isPlainObject(value)
    : kind === 'array' ? Array.isArray(value)
    : typeof value === kind);
}

const LOWER_BOUNDS = ['minimum', 'exclusiveMinimum', 'minLength',
  'minItems', 'minProperties'];
const UPPER_BOUNDS = ['maximum', 'exclusiveMaximum', 'maxLength',
  'maxItems', 'maxProperties'];
// Schema keywords diffSchema classifies itself, plus pure
// annotations. Any other differing keyword is unprovable (below).
const HANDLED_SCHEMA_KEYS = new Set(['$ref', 'allOf', 'anyOf', 'oneOf',
  'not', 'type', 'enum', 'const', 'default', 'format', 'pattern',
  'multipleOf', 'uniqueItems', 'readOnly', 'writeOnly', 'deprecated',
  'description', 'properties', 'required', 'additionalProperties',
  'items', 'propertyNames', 'title', 'examples', 'example',
  '$comment', '$id', '$schema', ...LOWER_BOUNDS, ...UPPER_BOUNDS]);


const SCHEMA_TYPES = new Set(['string', 'number', 'integer', 'boolean',
  'object', 'array', 'null']);

// A snapshot regex is compiled and run by this differ
// (patternProperties against property names) and by clients
// (pattern). An uncompilable pattern is malformed (64); a
// catastrophic-backtracking shape is refused the same way
// rather than executed — never a hang, never echoed.
const MAX_PATTERN_CHARS = 1000;
function validatePattern(pattern, where) {
  if (typeof pattern !== 'string' ||
      pattern.length > MAX_PATTERN_CHARS) {
    throw new Invalid(where + ' must be a string of at most ' +
      MAX_PATTERN_CHARS + ' characters (value redacted)');
  }
  if (hasNestedQuantifier(pattern)) {
    throw new Invalid(where + ' has a catastrophic-backtracking ' +
      'shape (nested/overlapping quantifiers or backreference); ' +
      'refusing to compile it (value redacted)');
  }
  try {
    new RegExp(pattern);
  } catch (_) {
    throw new Invalid(where + ' is not a valid regular expression ' +
      '(value redacted)');
  }
}

// Recursive shape validation: a malformed schema (type: 123,
// enum: "a", a property schema that is a bare string) is invalid
// input (64), never a compatible widening or a silent clean diff.
// Runs on both sides before any equality shortcut, and on added /
// removed subtrees via normalize, so nothing escapes by being new.
function validateSchemaShape(schema, path, depth) {
  if (depth > MAX_DEPTH) {
    throw new Invalid('schema nesting exceeds ' + MAX_DEPTH +
      ' at ' + path);
  }
  if (typeof schema === 'boolean') return;
  if (!isPlainObject(schema)) {
    throw new Invalid('schema at ' + path +
      ' must be an object or boolean');
  }
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.length ||
        types.some((t) => typeof t !== 'string' ||
          !SCHEMA_TYPES.has(t)) ||
        new Set(types).size !== types.length) {
      throw new Invalid('type at ' + path +
        ' must be a JSON Schema type or array of types');
    }
  }
  if (schema.enum !== undefined &&
      (!Array.isArray(schema.enum) || schema.enum.length === 0)) {
    throw new Invalid('enum at ' + path +
      ' must be a non-empty array');
  }
  for (const key of ['description', 'title', '$id', '$schema',
      'format', 'pattern', '$ref', '$comment']) {
    if (schema[key] !== undefined && typeof schema[key] !== 'string') {
      throw new Invalid(key + ' at ' + path + ' must be a string');
    }
  }
  for (const key of ['uniqueItems', 'readOnly', 'writeOnly',
      'deprecated']) {
    if (schema[key] !== undefined &&
        typeof schema[key] !== 'boolean') {
      throw new Invalid(key + ' at ' + path + ' must be a boolean');
    }
  }
  for (const key of [...LOWER_BOUNDS, ...UPPER_BOUNDS, 'multipleOf']) {
    if (schema[key] !== undefined &&
        (typeof schema[key] !== 'number' ||
         !Number.isFinite(schema[key]))) {
      throw new Invalid(key + ' at ' + path + ' must be a number');
    }
  }
  // Value domains, not just types: minLength: -1 or multipleOf: 0
  // is malformed on both sides identically, and an identically
  // malformed snapshot must be invalid (64), never a clean diff.
  for (const key of ['minLength', 'maxLength', 'minItems',
      'maxItems', 'minProperties', 'maxProperties',
      'minContains', 'maxContains']) {
    if (schema[key] !== undefined &&
        (!Number.isInteger(schema[key]) || schema[key] < 0)) {
      throw new Invalid(key + ' at ' + path +
        ' must be a non-negative integer');
    }
  }
  if (schema.multipleOf !== undefined && schema.multipleOf <= 0) {
    throw new Invalid('multipleOf at ' + path +
      ' must be greater than zero');
  }
  if (schema.$ref !== undefined && schema.$ref.length === 0) {
    throw new Invalid('$ref at ' + path + ' must be a non-empty string');
  }
  if (schema.pattern !== undefined) {
    validatePattern(schema.pattern, 'pattern at ' + path);
  }
  if (schema.properties !== undefined) {
    if (!isPlainObject(schema.properties)) {
      throw new Invalid('properties at ' + path + ' must be an object');
    }
    for (const [name, sub] of Object.entries(schema.properties)) {
      validateSchemaShape(sub, path + '.' + name, depth + 1);
    }
  }
  if (schema.required !== undefined &&
      (!Array.isArray(schema.required) ||
       schema.required.some((r) => typeof r !== 'string' || !r) ||
       new Set(schema.required).size !== schema.required.length)) {
    throw new Invalid('required at ' + path +
      ' must be an array of distinct strings');
  }
  for (const key of ['items', 'additionalProperties', 'propertyNames',
      'not', 'contains', 'if', 'then', 'else',
      'unevaluatedProperties', 'unevaluatedItems']) {
    if (schema[key] !== undefined) {
      validateSchemaShape(schema[key], path + '.' + key, depth + 1);
    }
  }
  for (const key of ['allOf', 'anyOf', 'oneOf', 'prefixItems']) {
    if (schema[key] !== undefined) {
      if (!Array.isArray(schema[key]) || schema[key].length === 0) {
        throw new Invalid(key + ' at ' + path +
          ' must be a non-empty array of schemas');
      }
      schema[key].forEach((sub, i) =>
        validateSchemaShape(sub, path + '.' + key + '[' + i + ']',
          depth + 1));
    }
  }
  if (schema.patternProperties !== undefined) {
    if (!isPlainObject(schema.patternProperties)) {
      throw new Invalid('patternProperties at ' + path +
        ' must be an object');
    }
    for (const [name, sub] of Object.entries(schema.patternProperties)) {
      // The key is a regex this differ runs against property
      // names: same compile/backtracking refusal as `pattern`,
      // and the path must not echo the pattern itself.
      validatePattern(name, 'patternProperties pattern at ' + path);
      validateSchemaShape(sub, path + '.patternProperties.*',
        depth + 1);
    }
  }
  for (const key of ['$defs', 'definitions', 'dependentSchemas']) {
    if (schema[key] !== undefined) {
      if (!isPlainObject(schema[key])) {
        throw new Invalid(key + ' at ' + path + ' must be an object');
      }
      for (const [name, sub] of Object.entries(schema[key])) {
        validateSchemaShape(sub, path + '.' + key + '.' + name,
          depth + 1);
      }
    }
  }
  if (schema.dependentRequired !== undefined) {
    if (!isPlainObject(schema.dependentRequired) ||
        Object.values(schema.dependentRequired).some((deps) =>
          !Array.isArray(deps) ||
          deps.some((dep) => typeof dep !== 'string' || !dep) ||
          new Set(deps).size !== deps.length)) {
      throw new Invalid('dependentRequired at ' + path +
        ' must be an object of arrays of distinct strings');
    }
  }
}

const TOOL_HINTS = ['readOnlyHint', 'destructiveHint',
  'idempotentHint', 'openWorldHint'];

function validateToolShape(tool, path) {
  const schemaKeys = ['inputSchema', 'input_schema', 'parameters',
    'outputSchema', 'output_schema'];
  // A name-only tool carries no contract surface at all: two
  // identically malformed {name} tools used to diff clean with
  // inspected=1. MCP requires an inputSchema; this differ also
  // accepts the parameters/input_schema aliases and output-only
  // declarations, but at least one schema surface must exist.
  if (!schemaKeys.some((key) => tool[key] !== undefined)) {
    throw new Invalid(path + ': tool declares no inputSchema ' +
      '(or parameters/outputSchema); a name-only tool is ' +
      'malformed, not a clean contract');
  }
  for (const key of schemaKeys) {
    if (tool[key] !== undefined) {
      // MCP tool schemas are object schemas: inputSchema
      // {type: "string"} (or a boolean schema) is malformed
      // even when both sides carry it identically.
      if (!isPlainObject(tool[key])) {
        throw new Invalid(path + ': ' + key +
          ' must be a JSON Schema object');
      }
      if (tool[key].type !== undefined && tool[key].type !== 'object') {
        throw new Invalid(path + ': ' + key +
          '.type must be "object" for a tool schema');
      }
      validateSchemaShape(tool[key], path + '.' + key, 0);
    }
  }
  for (const key of ['description', 'title']) {
    if (tool[key] !== undefined && typeof tool[key] !== 'string') {
      throw new Invalid(path + ': ' + key + ' must be a string');
    }
  }
  // Malformed known fields are invalid input (64), never a field
  // this differ silently drops: errors: "oops" or scopes: [{}]
  // used to diff clean against a well-formed other side.
  for (const key of ['errors', 'x-errors']) {
    if (tool[key] === undefined) continue;
    if (!Array.isArray(tool[key]) || tool[key].some((entry) =>
      !(typeof entry === 'string' && entry) &&
      !(isPlainObject(entry) &&
        ((typeof entry.code === 'string' && entry.code) ||
         (typeof entry.code === 'number' &&
          Number.isFinite(entry.code))) &&
        (entry.message === undefined ||
         typeof entry.message === 'string')))) {
      throw new Invalid(path + ': ' + key + ' must be an array of ' +
        'error code strings or {code, message?} objects');
    }
  }
  const scopeListOk = (value) =>
    (typeof value === 'string' && Boolean(value)) ||
    (Array.isArray(value) && value.every((scope) =>
      typeof scope === 'string' && scope));
  for (const key of ['scopes', 'requiredScopes', 'x-auth-scopes']) {
    if (tool[key] !== undefined && !scopeListOk(tool[key])) {
      throw new Invalid(path + ': ' + key +
        ' must be a scope string or array of scope strings');
    }
  }
  if (tool.auth !== undefined &&
      !scopeListOk(tool.auth) &&
      !(isPlainObject(tool.auth) &&
        (tool.auth.scopes === undefined ||
         scopeListOk(tool.auth.scopes)))) {
    throw new Invalid(path + ': auth must be a scope string, an ' +
      'array of scope strings, or an object with scopes');
  }
  if (tool.annotations !== undefined) {
    if (!isPlainObject(tool.annotations)) {
      throw new Invalid(path + ': annotations must be an object');
    }
    for (const hint of TOOL_HINTS) {
      if (tool.annotations[hint] !== undefined &&
          typeof tool.annotations[hint] !== 'boolean') {
        throw new Invalid(path + ': annotations.' + hint +
          ' must be a boolean');
      }
    }
    if (tool.annotations.title !== undefined &&
        typeof tool.annotations.title !== 'string') {
      throw new Invalid(path + ': annotations.title must be a string');
    }
  }
}

// Provably-identical spellings normalize to one form so they
// are never flagged breaking: composition branch reorder (and
// duplicate anyOf/allOf branches), identity branches ({} in
// allOf, a {} branch making anyOf vacuous, a lone {} oneOf,
// not: false, not:{not:A} as A), vacuous constraints
// (pattern ''/'.*'
// match every string; minLength/minItems/minProperties 0 bind
// nothing — identity in both directions, since the accepted
// set is unchanged), minContains spelled at its default (1
// beside contains; any value without contains, where it binds
// nothing — but minContains: 0 beside contains is a real
// loosening and stays), maxContains without contains,
// unevaluatedProperties/Items spelled true/{} (the default) or
// with reordered composition branches, false-valued boolean
// annotations, a full
// type union, enum/required order and duplicates. Only schema
// positions recurse; enum/const/default values are data and
// pass through untouched. oneOf branches sort but never
// dedupe: oneOf [A, A] is not oneOf [A]. Also identity:
// false compositions (allOf carrying false, anyOf/oneOf of
// only false branches, false branches beside real anyOf/oneOf
// branches), empty patternProperties/properties/
// dependentSchemas maps, dependentRequired with only empty
// dependency lists, and a lone if (no then/else) or
// then/else (no if).
//
// Evaluated-annotation context: beside a non-vacuous
// unevaluatedProperties/unevaluatedItems (here or at an
// applicator ancestor — allOf/anyOf/oneOf/if/then/else/
// dependentSchemas branches apply to the same instance), a
// branch does more than accept: it marks properties/items
// evaluated. Dropping a vacuous anyOf that carries a real
// branch ({anyOf:[{properties:{a:{}}},{}],
// unevaluatedProperties:false} accepts {a:1}; the spelling
// without the anyOf rejects it), a vacuous
// additionalProperties/items (they evaluate everything), a
// vacuous unevaluated* under an ancestor's unevaluated*, or
// a lone if/then/else is then unsound, so those drops are
// inhibited in that context. Drops that mark nothing (a lone
// {} anyOf/oneOf branch, {} in allOf, empty maps,
// dependentRequired) stay identity in every context, as do
// applicators that cannot mark anything in a passing
// evaluation: a vacuous anyOf whose real branches are inert
// beside the collecting unevaluated* (all-false properties,
// a type excluding object/array), a vacuous/typed
// additionalProperties beside maxProperties: 0 (likewise
// items/maxItems: 0), object/array keywords beside a type
// excluding object/array, and a false additionalProperties
// beside unevaluatedProperties: false with no composition
// applicator that could evaluate an undeclared property
// (likewise items/unevaluatedItems).

// A normalized branch marks nothing evaluated (for the
// dimension a collecting unevaluated* cares about) when every
// applicator in it either cannot pass with a marked
// property/item or marks none: properties/patternProperties
// whose values are all false (a present property fails the
// branch, an absent one marks nothing), a false
// additionalProperties/items/unevaluated* (same reasoning), a
// type excluding object/array, or maxProperties/maxItems: 0.
// A typed or vacuous applicator marks what it lets through,
// so it is not inert. `not` discards annotations.
function isClosedNormalized(value) {
  return value === false || canonical(value) === '{"not":{}}';
}
// Keywords whose evaluated-marking behaviour branchMarksNothing
// can judge. Anything else in a branch (a $ref target, an
// unclassified applicator) makes marking unknown.
const KNOWN_BRANCH_KEYS = new Set([
  'type', 'enum', 'const', 'default', 'format', 'pattern',
  'multipleOf', 'uniqueItems', 'title', 'description',
  'examples', 'example', '$comment', '$id', '$schema',
  '$defs', 'definitions', 'readOnly', 'writeOnly', 'deprecated',
  'minimum', 'exclusiveMinimum', 'maximum', 'exclusiveMaximum',
  'minLength', 'maxLength', 'minItems', 'maxItems',
  'minProperties', 'maxProperties', 'minContains', 'maxContains',
  'properties', 'patternProperties', 'additionalProperties',
  'unevaluatedProperties', 'required', 'propertyNames',
  'dependentRequired', 'dependentSchemas',
  'items', 'prefixItems', 'contains', 'unevaluatedItems',
  'allOf', 'anyOf', 'oneOf', 'not', 'if', 'then', 'else',
]);
function branchMarksNothing(branch, collects) {
  if (!isPlainObject(branch)) return false;
  const typeExcludes = (type) => !kindPossible(branch, type);
  const subMarksNothing = (sub, dimension) =>
    branchMarksNothing(sub, {
      props: dimension === 'props', items: dimension === 'items',
    });
  const dimensionOk = (dimension) => {
    if (dimension === 'props') {
      if (typeExcludes('object') || branch.maxProperties === 0) {
        return true;
      }
    } else if (typeExcludes('array') || branch.maxItems === 0) {
      return true;
    }
    for (const [key, value] of Object.entries(branch)) {
      // A reference target, or a keyword this differ does not
      // classify, may evaluate/mark anything: marking is
      // unknown, never provably nothing. (A type excluding
      // the dimension, or a zero maximum, already returned
      // above: nothing can be marked there whatever the
      // target declares.)
      if (REF_KEYS.includes(key) ||
          !KNOWN_BRANCH_KEYS.has(key)) return false;
      if (dimension === 'props') {
        if (['properties', 'patternProperties'].includes(key) &&
            isPlainObject(value) &&
            !Object.values(value).every(isClosedNormalized)) {
          return false;
        }
        if (['additionalProperties', 'unevaluatedProperties']
            .includes(key) && !isClosedNormalized(value)) {
          return false;
        }
      } else {
        if (key === 'prefixItems' && Array.isArray(value) &&
            !value.every(isClosedNormalized)) return false;
        if (['items', 'unevaluatedItems', 'contains']
            .includes(key) && !isClosedNormalized(value)) {
          return false;
        }
      }
      if (['allOf', 'anyOf', 'oneOf'].includes(key) &&
          Array.isArray(value) &&
          !value.every((sub) => subMarksNothing(sub, dimension))) {
        return false;
      }
      if (['if', 'then', 'else'].includes(key) &&
          !subMarksNothing(value, dimension)) return false;
      if (key === 'dependentSchemas' && isPlainObject(value) &&
          !Object.values(value).every((sub) =>
            subMarksNothing(sub, dimension))) return false;
    }
    return true;
  };
  return (!collects.props || dimensionOk('props')) &&
    (!collects.items || dimensionOk('items'));
}

function normalizeForCompare(schema, depth = 0, collects = null) {
  if (schema === true) return {};
  if (schema === false) return { not: {} };
  if (!isPlainObject(schema) || depth > MAX_DEPTH) return schema;
  const ancestor = collects || { props: false, items: false };
  const vacuousValue = (value) => value === true ||
    (isPlainObject(value) &&
     Object.keys(normalizeForCompare(value, depth + 1)).length === 0);
  // unevaluatedProperties beside additionalProperties (any
  // value) collects nothing: additionalProperties evaluates
  // every property properties/patternProperties did not, so
  // no property is left unevaluated. Likewise
  // unevaluatedItems beside items (prefixItems evaluates the
  // prefix, items the rest). Only an ancestor's unevaluated*
  // still collects from this schema's applicators then.
  const effective = {
    props: ancestor.props ||
      ('unevaluatedProperties' in schema &&
       !('additionalProperties' in schema) &&
       !vacuousValue(schema.unevaluatedProperties)),
    items: ancestor.items ||
      ('unevaluatedItems' in schema &&
       !('items' in schema) &&
       !vacuousValue(schema.unevaluatedItems)),
  };
  const collectsAny = effective.props || effective.items;
  const objectPossible = kindPossible(schema, 'object');
  const arrayPossible = kindPossible(schema, 'array');
  const stringPossible = kindPossible(schema, 'string');
  const out = {};
  for (const [key, value] of Object.entries(schema)) {
    // Keywords for a type this schema excludes are inert:
    // {type: string, properties: {...},
    // unevaluatedProperties: false} accepts and marks exactly
    // what {type: string} does.
    if (!objectPossible && ['properties', 'patternProperties',
        'additionalProperties', 'unevaluatedProperties',
        'required', 'minProperties', 'maxProperties',
        'propertyNames', 'dependentRequired',
        'dependentSchemas'].includes(key)) {
      continue;
    }
    if (!arrayPossible && ['items', 'prefixItems', 'contains',
        'minContains', 'maxContains', 'unevaluatedItems',
        'minItems', 'maxItems', 'uniqueItems'].includes(key)) {
      continue;
    }
    if (!stringPossible && ['minLength', 'maxLength', 'pattern']
        .includes(key)) continue;
    // With no properties/items allowed at all, the applicators
    // that would evaluate them never apply and mark nothing:
    // additionalProperties beside maxProperties: 0 (typed or
    // vacuous) is identity beside unevaluatedProperties.
    // (contains/required stay: they can make the schema
    // unsatisfiable beside a zero maximum.)
    if (schema.maxProperties === 0 && ['properties',
        'patternProperties', 'additionalProperties',
        'unevaluatedProperties', 'propertyNames',
        'dependentRequired'].includes(key)) continue;
    if (schema.maxItems === 0 && ['items', 'prefixItems',
        'unevaluatedItems'].includes(key)) continue;
    const closedValue = (candidate) => candidate === false ||
      (isPlainObject(candidate) &&
       canonical(normalizeForCompare(candidate, depth + 1)) ===
         '{"not":{}}');
    const compositionKeys = ['allOf', 'anyOf', 'oneOf', 'if',
      'then', 'else', 'dependentSchemas'];
    const hasComposition =
      compositionKeys.some((k) => k in schema);
    // A $ref sibling evaluates beside these keywords and may
    // declare/evaluate properties or items this schema does
    // not show: additionalProperties:false forbids a property
    // the target declares, unevaluatedProperties:false lets
    // it through, so the twins below are not identical beside
    // a reference (likewise items/unevaluatedItems, and the
    // closed-entry drops governed by an unevaluated*).
    const refSibling = hasRef(schema);
    // unevaluated* beside additionalProperties/items is
    // vacuous (see effective above): {const: {a: 1},
    // additionalProperties: {}, unevaluatedProperties: false}
    // is exactly the const, and {enum: [1, "a"],
    // additionalProperties: {}, unevaluatedProperties: false}
    // is exactly the enum. Drop the unevaluated* spelling;
    // a vacuous applicator then drops as usual, a typed one
    // stays as the real constraint.
    if (key === 'unevaluatedProperties' &&
        'additionalProperties' in schema) continue;
    if (key === 'unevaluatedItems' && 'items' in schema) {
      continue;
    }
    // A closed additionalProperties/items with no
    // composition applicator that could evaluate beyond the
    // declared surface is exactly a closed unevaluated*:
    // undeclared properties/items are forbidden either way,
    // declared ones evaluated either way. Canonicalize to
    // the unevaluated* spelling so the twins are identical
    // (likewise items/unevaluatedItems, where contains could
    // evaluate an item beyond the prefix and inhibits).
    if (key === 'additionalProperties' && closedValue(value) &&
        !hasComposition && !refSibling) {
      out.unevaluatedProperties = { not: {} };
      continue;
    }
    if (key === 'items' && closedValue(value) &&
        !hasComposition && !refSibling &&
        !('contains' in schema)) {
      out.unevaluatedItems = { not: {} };
      continue;
    }
    // Closed properties/patternProperties entries beside a
    // closed governing constraint forbid exactly what the
    // governing constraint already forbids:
    // {patternProperties: {"^a": false},
    // unevaluatedProperties: false} allows no property, like
    // unevaluatedProperties: false alone. A composition
    // applicator could evaluate the closed name, where the
    // closed entry would still forbid it, so it inhibits;
    // a typed additionalProperties makes the unevaluated*
    // vacuous and the closed entry real, so only a closed
    // additionalProperties, or a closed unevaluated* with
    // no additionalProperties, governs this drop.
    // Beside a closed additionalProperties the drop stays
    // identity even with a $ref sibling (the closed
    // additionalProperties forbids the name either way), but
    // a patternProperties applicator could evaluate a closed
    // declared name, and a declared property could match a
    // closed pattern: either inhibits. Beside a closed
    // unevaluatedProperties, a $ref target could likewise
    // evaluate the closed name, so it inhibits there.
    if (['properties', 'patternProperties'].includes(key) &&
        isPlainObject(value) && !hasComposition &&
        !(key === 'properties' &&
          isPlainObject(schema.patternProperties) &&
          Object.keys(schema.patternProperties).length > 0) &&
        !(key === 'patternProperties' &&
          isPlainObject(schema.properties) &&
          Object.keys(schema.properties).length > 0) &&
        (closedValue(schema.additionalProperties) ||
         (!refSibling &&
          closedValue(schema.unevaluatedProperties) &&
          !('additionalProperties' in schema)))) {
      const kept = Object.entries(value)
        .filter(([, sub]) => !closedValue(sub));
      if (kept.length === 0) continue;
      out[key] = Object.fromEntries(kept.map(([name, sub]) =>
        [name, normalizeForCompare(sub, depth + 1)]));
      continue;
    }
    // An all-closed prefixItems beside a closed items (or a
    // closed unevaluatedItems with no items/contains/
    // composition to evaluate beyond it) forbids exactly
    // the items already forbidden: {items: false,
    // prefixItems: [false], unevaluatedItems: false} allows
    // only [], like unevaluatedItems: false alone. A typed
    // items makes the closed prefix real (it forbids the
    // first items the typed schema would allow).
    if (key === 'prefixItems' && Array.isArray(value) &&
        value.length > 0 && value.every(closedValue) &&
        (closedValue(schema.items) ||
         (!refSibling &&
          closedValue(schema.unevaluatedItems) &&
          !('items' in schema) && !('contains' in schema) &&
          !hasComposition))) continue;
    if (key === 'not' && value === false) continue;
    if (key === 'pattern' && (value === '' || value === '.*')) {
      continue;
    }
    if (['minLength', 'minItems', 'minProperties'].includes(key) &&
        value === 0) continue;
    // minContains defaults to 1 when contains is present, and
    // binds nothing at all without contains (likewise
    // maxContains): spelling the default, or the keyword alone,
    // is identity. minContains: 0 beside contains is not the
    // default — it allows zero matches — and is kept.
    if (key === 'minContains' &&
        (!('contains' in schema) || value === 1)) continue;
    if (key === 'maxContains' && !('contains' in schema)) continue;
    if (['uniqueItems', 'readOnly', 'writeOnly', 'deprecated']
        .includes(key) && value === false) continue;
    // Empty maps and empty dependency lists mark nothing
    // evaluated and constrain nothing, in any context.
    if (['properties', 'patternProperties', 'dependentSchemas']
        .includes(key) && isPlainObject(value) &&
        Object.keys(value).length === 0) continue;
    if (key === 'dependentRequired' && isPlainObject(value) &&
        Object.values(value).every((deps) =>
          Array.isArray(deps) && deps.length === 0)) continue;
    // A lone if (no then/else) and then/else without if are
    // inert — unless an unevaluated* collects annotations
    // from them, where dropping is unprovable, so keep.
    if (!collectsAny &&
        ((key === 'if' && !('then' in schema) &&
          !('else' in schema)) ||
         ((key === 'then' || key === 'else') &&
          !('if' in schema)))) continue;
    // Vacuous applicator values: additionalProperties/items
    // spelled true/{} evaluate every property/item, and a
    // vacuous unevaluated* evaluates the rest, so beside a
    // collecting unevaluated* they are not the default and
    // must not drop. propertyNames marks nothing evaluated.
    const vacuousDropInhibited =
      (key === 'additionalProperties' && effective.props) ||
      (key === 'items' && effective.items) ||
      (key === 'unevaluatedProperties' && ancestor.props) ||
      (key === 'unevaluatedItems' && ancestor.items);
    if (['additionalProperties', 'items', 'propertyNames',
      'unevaluatedProperties', 'unevaluatedItems']
        .includes(key) && !vacuousDropInhibited &&
        vacuousValue(value)) continue;
    if (key === 'type') {
      const set = typeSet(schema);
      if (set === null) continue; // full union ≡ absent
      const types = [...set].sort();
      out.type = types.length === 1 ? types[0] : types;
      continue;
    }
    if (key === 'enum' && Array.isArray(value)) {
      const seen = new Map();
      for (const entry of value) seen.set(canonical(entry), entry);
      out.enum = [...seen.keys()].sort().map((k) => seen.get(k));
      continue;
    }
    if (key === 'required' && Array.isArray(value)) {
      out.required = [...new Set(value)].sort();
      continue;
    }
    if (key === 'prefixItems' && Array.isArray(value)) {
      // Positional: branches normalize but never reorder/dedupe.
      out[key] = value.map((branch) =>
        normalizeForCompare(branch, depth + 1));
      continue;
    }
    if (['allOf', 'anyOf', 'oneOf'].includes(key) &&
        Array.isArray(value)) {
      let branches = value.map((branch) =>
        normalizeForCompare(branch, depth + 1, effective));
      const vacuousBranch = (branch) => isPlainObject(branch) &&
        Object.keys(branch).length === 0;
      const falseBranch = (branch) => isPlainObject(branch) &&
        isPlainObject(branch.not) &&
        Object.keys(branch.not).length === 0 &&
        Object.keys(branch).every((branchKey) =>
          branchKey === 'not' ||
          ['title', 'description', 'examples', 'example',
            '$comment', 'deprecated', 'readOnly', 'writeOnly']
            .includes(branchKey));
      // False compositions are false, siblings included:
      // allOf carrying a false branch never accepts, and an
      // anyOf/oneOf of only false branches never accepts —
      // allOf:[false], anyOf:[false] and oneOf:[false] are
      // each exactly false. A false branch beside real
      // anyOf/oneOf branches never passes and marks nothing
      // evaluated, so it drops.
      if ((key === 'allOf' && branches.some(falseBranch)) ||
          (key !== 'allOf' && branches.length > 0 &&
           branches.every(falseBranch))) {
        return { not: {} };
      }
      if (key !== 'allOf') {
        branches = branches.filter((branch) => !falseBranch(branch));
      }
      if (key === 'allOf') {
        branches = branches.filter((branch) => !vacuousBranch(branch));
      }
      // A {} branch accepts everything, so an anyOf carrying
      // one constrains nothing beside its siblings either:
      // anyOf:[{}] and anyOf:[{}, {type:string}] are both {}.
      // A lone-{} oneOf is the same; oneOf:[{}, A] is not
      // (values matching A match two branches and fail).
      // Beside a collecting unevaluated*, the real branches
      // of a vacuous anyOf still mark properties/items
      // evaluated, so the anyOf must not drop unless every
      // branch marks nothing in a passing evaluation (vacuous,
      // all-false properties, a type excluding the collected
      // dimension — see branchMarksNothing; a sibling type or
      // zero maximum that leaves nothing to collect also
      // makes marking moot). A lone {} oneOf marks nothing
      // either and stays identity.
      const markingCollects = {
        props: effective.props && objectPossible &&
          schema.maxProperties !== 0,
        items: effective.items && arrayPossible &&
          schema.maxItems !== 0,
      };
      if ((key === 'anyOf' && branches.some(vacuousBranch) &&
           branches.every((branch) => vacuousBranch(branch) ||
             branchMarksNothing(branch, markingCollects))) ||
          (key === 'oneOf' && branches.length === 1 &&
           vacuousBranch(branches[0]))) {
        continue;
      }
      if (key === 'allOf' || key === 'anyOf') {
        const seen = new Map();
        for (const branch of branches) {
          seen.set(canonical(branch), branch);
        }
        branches = [...seen.values()];
      }
      branches.sort((a, b) =>
        canonical(a) < canonical(b) ? -1 : 1);
      if (branches.length === 0) continue;
      out[key] = branches;
      continue;
    }
    if (['properties', 'patternProperties', '$defs', 'definitions',
        'dependentSchemas'].includes(key) && isPlainObject(value)) {
      // dependentSchemas branches apply to this instance and
      // inherit the evaluated-annotation context; property
      // values and definitions are a nested instance level.
      out[key] = Object.fromEntries(Object.entries(value).map(
        ([name, sub]) => [name, normalizeForCompare(sub, depth + 1,
          key === 'dependentSchemas' ? effective : null)]));
      continue;
    }
    if (['items', 'additionalProperties', 'propertyNames', 'not',
        'contains', 'if', 'then', 'else',
        'unevaluatedProperties', 'unevaluatedItems'].includes(key)) {
      // if/then/else apply to this instance; the rest apply
      // to a nested value (or, for not, discard annotations).
      out[key] = normalizeForCompare(value, depth + 1,
        ['if', 'then', 'else'].includes(key) ? effective : null);
      continue;
    }
    out[key] = value;
  }
  // not:{not:A} accepts exactly A (vacuous siblings have
  // already dropped, so a sole remaining not is the whole
  // schema). With real siblings the merge is not attempted:
  // that spelling stays a composition change to decide.
  const outKeys = Object.keys(out);
  if (outKeys.length === 1 && outKeys[0] === 'not' &&
      isPlainObject(out.not) &&
      Object.keys(out.not).length === 1 &&
      Object.hasOwn(out.not, 'not')) {
    return out.not.not;
  }
  return out;
}

function diffSchema(oldS, newS, path, direction, changes, depth) {
  if (depth > MAX_DEPTH) {
    throw new Invalid('schema nesting exceeds ' + MAX_DEPTH + ' at ' + path);
  }
  // Boolean schemas: true accepts anything, false accepts nothing.
  const oldObj = oldS === true ? {} : oldS === false ? { not: {} } : oldS;
  const newObj = newS === true ? {} : newS === false ? { not: {} } : newS;
  if (!isPlainObject(oldObj) || !isPlainObject(newObj)) {
    throw new Invalid('schema at ' + path + ' must be an object or boolean');
  }
  validateSchemaShape(oldS, path, depth);
  validateSchemaShape(newS, path, depth);
  // Provably-identical spellings (branch reorder, identity
  // branches/constraints, full type union) are no change at
  // all — not even a compatible note.
  if (canonical(normalizeForCompare(oldObj)) ===
      canonical(normalizeForCompare(newObj))) return;

  if (oldObj.$ref !== newObj.$ref) {
    push(changes, 'breaking', 'ref-changed', path,
      '$ref changed (values redacted); compatibility cannot be ' +
      'proven from the snapshot');
    return;
  }
  const oldNorm = normalizeForCompare(oldObj);
  const newNorm = normalizeForCompare(newObj);
  for (const key of ['allOf', 'anyOf', 'oneOf', 'not']) {
    if (canonical(oldNorm[key]) !== canonical(newNorm[key])) {
      push(changes, 'breaking', 'composition-changed', path,
        key + ' changed; compatibility of composed schemas cannot be ' +
        'proven from the snapshot, so it needs a decision');
      return;
    }
  }

  // Shape sanity: malformed containers are invalid input, not an
  // empty object shape that diffs as clean.
  for (const schema of [oldObj, newObj]) {
    if (schema.properties !== undefined &&
        !isPlainObject(schema.properties)) {
      throw new Invalid('properties at ' + path + ' must be an object');
    }
    if (schema.required !== undefined &&
        (!Array.isArray(schema.required) ||
         schema.required.some((r) => typeof r !== 'string'))) {
      throw new Invalid('required at ' + path +
        ' must be an array of strings');
    }
  }
  // Any other differing keyword (prefixItems, patternProperties,
  // contains, if/then, dependentRequired, ...) is compatibility this
  // differ cannot prove: breaking until a human decides, never a
  // silent clean. Pure annotations are exempt.
  // Compare normalized forms: an identity spelling (default
  // minContains, reordered unevaluatedProperties branches, a
  // vacuous contains) beside a real change elsewhere must not
  // add a false unprovable-change breaking of its own.
  const eitherExcludes = (type) => [oldObj, newObj]
    .some((schema) => !kindPossible(schema, type));
  // A lone unevaluated* change on a schema whose type pins
  // the dimension (the rest of the normalized schema
  // identical, the declared surface and the
  // additionalProperties/items applicator unchanged) is a
  // precise narrowing/widening of what may appear
  // undeclared, not an unprovable change in both
  // directions: {type: object, unevaluatedProperties:
  // false} -> {type: object} widens (compatible on input,
  // breaking on output), and the reverse narrows. Untyped,
  // the fragment may sit in a composition this snapshot
  // does not show, so the change stays unhandled there;
  // beside a changed declared surface the field logic
  // already judges the move, so it stays unhandled there
  // too rather than double-classifying one move.
  const preciseUnevaluated = [];
  for (const [key, applicator, declared, kind] of [
    ['unevaluatedProperties', 'additionalProperties',
      'properties', 'object'],
    ['unevaluatedItems', 'items', null, 'array'],
  ]) {
    const pinned = [oldObj, newObj].every((schema) => {
      const set = typeSet(schema);
      return set !== null && set.has(kind);
    });
    if (!pinned) continue;
    if (canonical(oldNorm[key]) === canonical(newNorm[key]) ||
        canonical(oldObj[key]) === canonical(newObj[key]) ||
        canonical(oldObj[applicator]) !==
          canonical(newObj[applicator]) ||
        (declared &&
         canonical(oldObj[declared]) !==
           canonical(newObj[declared]))) continue;
    const rest = (norm) => {
      const copy = { ...norm };
      delete copy[key];
      return canonical(copy);
    };
    if (rest(oldNorm) === rest(newNorm)) {
      preciseUnevaluated.push(key);
    }
  }
  // An unused local $defs/definitions addition inside a
  // schema (the nested tool inputSchema/outputSchema shape)
  // changes nothing clients send or receive, exactly like an
  // unused named schema added beside a hybrid root: compatible.
  // Only pure additions qualify — a changed or removed
  // definition, an added definition some $ref in this schema
  // actually points at (a used definition arriving beside its
  // use is judged with that use), or an added definition
  // carrying $anchor/$dynamicAnchor/$id (referenceable from
  // outside this subtree, so not provably unused) stays
  // unhandled-until-classified below. An empty container
  // added or removed is vacuous either way.
  const unusedDefsAdded = [];
  for (const key of ['$defs', 'definitions']) {
    if (canonical(oldObj[key]) === canonical(newObj[key])) continue;
    const oldDefs = isPlainObject(oldObj[key]) ? oldObj[key] : {};
    const newDefs = isPlainObject(newObj[key]) ? newObj[key] : {};
    if ((oldObj[key] !== undefined && !isPlainObject(oldObj[key])) ||
        (newObj[key] !== undefined && !isPlainObject(newObj[key]))) {
      continue;
    }
    const added = Object.keys(newDefs)
      .filter((name) => !(name in oldDefs));
    const changedOrRemoved = Object.keys(oldDefs).some((name) =>
      !(name in newDefs) ||
      canonical(oldDefs[name]) !== canonical(newDefs[name]));
    if (changedOrRemoved) continue;
    const refs = [];
    const collectRefs = (value, depth) => {
      if (!value || typeof value !== 'object' || depth > MAX_DEPTH) return;
      if (Array.isArray(value)) {
        value.forEach((entry) => collectRefs(entry, depth + 1));
        return;
      }
      for (const [field, entry] of Object.entries(value)) {
        if (REF_KEYS.includes(field) && typeof entry === 'string') {
          refs.push(entry);
        } else collectRefs(entry, depth + 1);
      }
    };
    for (const [field, entry] of Object.entries(newObj)) {
      if (field !== key) collectRefs(entry, 0);
    }
    const anchored = (value, depth) => {
      if (!value || typeof value !== 'object' || depth > MAX_DEPTH) {
        return false;
      }
      if (Array.isArray(value)) {
        return value.some((entry) => anchored(entry, depth + 1));
      }
      return ['$anchor', '$dynamicAnchor', '$id']
        .some((field) => field in value) ||
        Object.values(value).some((entry) => anchored(entry, depth + 1));
    };
    const used = added.some((name) => anchored(newDefs[name], 0) ||
      refs.some((ref) => {
        const segments = ref.split('/')
          .map((segment) => segment.replace(/~1/g, '/')
            .replace(/~0/g, '~'));
        return segments.some((segment, index) =>
          segment === key && segments[index + 1] === name);
      }));
    if (!used) unusedDefsAdded.push({ key, added });
  }
  const unhandled = [...new Set([...Object.keys(oldObj),
    ...Object.keys(newObj)])]
    .filter((key) => !HANDLED_SCHEMA_KEYS.has(key) &&
      !preciseUnevaluated.includes(key) &&
      !unusedDefsAdded.some((entry) => entry.key === key) &&
      // A keyword whose raw spelling is unchanged but whose
      // normalized form moved because a sibling applicator
      // changed (unevaluatedProperties dropped beside a new
      // additionalProperties, a closed prefixItems dropped
      // beside a new items: false) is that sibling change,
      // judged there, not an unprovable change of its own.
      canonical(oldObj[key]) !== canonical(newObj[key]) &&
      canonical(oldNorm[key]) !== canonical(newNorm[key]) &&
      // A keyword inert on the side whose type excludes its
      // dimension (dropped in normalization there) beside a
      // type change is that type change, not a second
      // unprovable change of its own.
      !(['patternProperties', 'dependentSchemas',
         'unevaluatedProperties'].includes(key) &&
        eitherExcludes('object')) &&
      !(['prefixItems', 'contains', 'unevaluatedItems']
         .includes(key) && eitherExcludes('array')));
  if (unhandled.length > 0) {
    push(changes, 'breaking', 'unhandled-schema-change', path,
      'schema keyword(s) changed that this differ cannot prove ' +
      'compatible: ' + unhandled.map(displayFieldName).join(', '));
  }
  for (const { key, added } of unusedDefsAdded) {
    if (added.length === 0) continue;
    push(changes, 'compatible', 'unused-defs-added', path,
      'unused local ' + key + ' definition(s) added (' +
      added.map(displayFieldName).join(', ') +
      '); nothing in this schema references them, so the ' +
      'client contract does not change');
  }
  for (const key of preciseUnevaluated) {
    const oldValue = oldNorm[key] === undefined ? {} : oldNorm[key];
    const newValue = newNorm[key] === undefined ? {} : newNorm[key];
    const vacuous = (value) => canonical(value) === '{}';
    const kind = key === 'unevaluatedProperties'
      ? 'unevaluated-properties' : 'unevaluated-items';
    const surface = key === 'unevaluatedProperties'
      ? 'undeclared properties' : 'undeclared items';
    let narrowed = null;
    if (vacuous(oldValue) && !vacuous(newValue)) narrowed = true;
    else if (!vacuous(oldValue) && vacuous(newValue)) {
      narrowed = false;
    } else if (isClosedNormalized(oldValue) &&
        !isClosedNormalized(newValue)) narrowed = false;
    else if (!isClosedNormalized(oldValue) &&
        isClosedNormalized(newValue)) narrowed = true;
    if (narrowed !== null) {
      push(changes,
        (narrowed ? narrowedBreaks(direction)
          : widenedBreaks(direction)) ? 'breaking' : 'compatible',
        kind + (narrowed ? '-narrowed' : '-widened'), path,
        key + (narrowed
          ? ' added or tightened: ' + surface +
            ' are now constrained or forbidden'
          : ' removed or loosened: ' + surface +
            ' may now appear where they could not'));
    } else {
      // Typed -> typed: judged like the governing schema
      // for undeclared properties/items it is.
      diffSchema(oldValue, newValue, path + '.' + key,
        direction, changes, depth + 1);
    }
  }

  // Type set, with integer as a subset of number.
  const oldTypes = typeSet(oldObj);
  const newTypes = typeSet(newObj);
  // Keywords for a type both sides exclude are inert on both
  // sides (see normalizeForCompare): beside a real change
  // elsewhere they must not add a false breaking of their own.
  const bothExclude = (type) =>
    !kindPossible(oldObj, type) && !kindPossible(newObj, type);
  if (canonical(oldObj.type) !== canonical(newObj.type)) {
    if (oldTypes && newTypes) {
      const removed = [...oldTypes].filter((t) => !newTypes.has(t));
      const added = [...newTypes].filter((t) => !oldTypes.has(t));
      const onlyIntNum = removed.length + added.length > 0 &&
        [...removed, ...added].every((t) => t === 'integer' || t === 'number');
      if (onlyIntNum && removed.includes('number') && added.includes('integer')) {
        push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
          'type-narrowed', path, 'type narrowed from number to integer');
      } else if (onlyIntNum && removed.includes('integer') &&
          added.includes('number')) {
        push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
          'type-widened', path, 'type widened from integer to number');
      } else if (removed.length && added.length) {
        // One aspect, one classification: a type swap both removes
        // and adds, so it breaks existing clients in either
        // direction; never breaking+compatible for the same change.
        push(changes, 'breaking', 'type-changed', path,
          'type(s) removed: ' + removed.join(', ') +
          '; type(s) added: ' + added.join(', '));
      } else if (removed.length) {
        push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
          'type-narrowed', path,
          'type(s) removed: ' + removed.join(', '));
      } else if (added.length) {
        push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
          'type-widened', path, 'type(s) added: ' + added.join(', '));
      }
    } else if (newTypes && !oldTypes) {
      push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
        'type-narrowed', path,
        'type constraint added: ' + [...newTypes].join(', '));
    } else if (oldTypes && !newTypes) {
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        'type-widened', path, 'type constraint removed');
    }
  }

  // Enum / const. Values are snapshot-controlled and may be
  // secrets: report counts, never the values (like defaults).
  const oldEnum = enumValues(oldObj);
  const newEnum = enumValues(newObj);
  if (oldEnum && newEnum) {
    const removed = oldEnum.filter((v) => !newEnum.includes(v));
    const added = newEnum.filter((v) => !oldEnum.includes(v));
    if (removed.length && added.length) {
      // const x -> y, or an enum swap: one change, one (breaking)
      // classification in either direction, not a breaking
      // narrowing plus a compatible widening at the same path.
      push(changes, 'breaking',
        ('const' in oldObj || 'const' in newObj)
          ? 'const-changed' : 'enum-changed', path,
        'enum/const value(s) changed: ' + removed.length +
        ' removed, ' + added.length +
        ' added (values redacted); existing clients can send or ' +
        'receive a value the other side no longer allows');
    } else if (removed.length) {
      push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
        'enum-narrowed', path,
        'enum value(s) removed: ' + removed.length +
        ' value(s) (values redacted)');
    } else if (added.length) {
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        'enum-widened', path,
        'enum value(s) added: ' + added.length +
        ' value(s) (values redacted)');
    }
  } else if (!oldEnum && newEnum) {
    push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
      'enum-narrowed', path,
      'enum constraint added: ' + newEnum.length +
      ' value(s) (values redacted)');
  } else if (oldEnum && !newEnum) {
    push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
      'enum-widened', path, 'enum constraint removed');
  }

  // Defaults: any change silently changes behaviour for clients that
  // omit the field, so added/removed/changed all need a decision.
  if (canonical(oldObj.default) !== canonical(newObj.default) ||
      ('default' in oldObj) !== ('default' in newObj)) {
    // Default values are snapshot-controlled and may be secrets:
    // report the change, never the value.
    push(changes, 'breaking', 'default-changed', path,
      'default changed (values redacted; added/removed/changed ' +
      'defaults silently change behaviour for clients that omit ' +
      'the field)');
  }

  // Format / pattern: a stronger guarantee on output is compatible,
  // a weaker one breaks parsers; on input the reverse.
  for (const key of ['format', 'pattern']) {
    if (key === 'pattern' && bothExclude('string')) continue;
    // Vacuous patterns ('' / '.*', unanchored search) constrain
    // nothing in either direction: adding one beside a real
    // change must not add a false narrowing/widening.
    const vacuous = (value) => key === 'pattern' &&
      (value === '' || value === '.*') ? undefined : value;
    const oldValue = vacuous(oldObj[key]);
    const newValue = vacuous(newObj[key]);
    if (oldValue === newValue) continue;
    if (oldValue !== undefined && newValue !== undefined) {
      push(changes, 'breaking', key + '-changed', path,
        key + ' changed (values redacted)');
    } else if (newValue !== undefined) {
      push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
        key + '-added', path, key + ' constraint added (value redacted)');
    } else {
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        key + '-removed', path, key + ' constraint removed');
    }
  }

  // Numeric bound pairs are one effective bound, not two changes:
  // minimum: 0 -> exclusiveMinimum: 0 narrows (x >= 0 to x > 0);
  // judging each key alone emitted a compatible widening beside
  // the breaking narrowing at the same path.
  const effectiveBound = (schema, inclusiveKey, exclusiveKey, lower) => {
    const candidates = [];
    if (typeof schema[inclusiveKey] === 'number') {
      candidates.push({ value: schema[inclusiveKey], exclusive: false });
    }
    if (typeof schema[exclusiveKey] === 'number') {
      candidates.push({ value: schema[exclusiveKey], exclusive: true });
    }
    if (!candidates.length) return null;
    return candidates.sort((a, b) => lower
      ? (b.value - a.value) ||
        (Number(b.exclusive) - Number(a.exclusive))
      : (a.value - b.value) ||
        (Number(b.exclusive) - Number(a.exclusive)))[0];
  };
  for (const [inclusiveKey, exclusiveKey, lower] of [
    ['minimum', 'exclusiveMinimum', true],
    ['maximum', 'exclusiveMaximum', false],
  ]) {
    if (oldObj[inclusiveKey] === newObj[inclusiveKey] &&
        oldObj[exclusiveKey] === newObj[exclusiveKey]) continue;
    const oldBound = effectiveBound(oldObj, inclusiveKey, exclusiveKey,
      lower);
    const newBound = effectiveBound(newObj, inclusiveKey, exclusiveKey,
      lower);
    const describe = (bound) => bound === null ? 'unbounded'
      : (bound.exclusive ? (lower ? '> ' : '< ') : (lower ? '>= ' : '<= ')) +
        bound.value;
    let narrowed = false;
    let widened = false;
    if (oldBound === null && newBound !== null) narrowed = true;
    else if (oldBound !== null && newBound === null) widened = true;
    else if (oldBound && newBound) {
      if (newBound.value !== oldBound.value) {
        narrowed = lower ? newBound.value > oldBound.value
          : newBound.value < oldBound.value;
        widened = !narrowed;
      } else if (newBound.exclusive !== oldBound.exclusive) {
        narrowed = newBound.exclusive;
        widened = !narrowed;
      }
    }
    if (narrowed || widened) {
      push(changes,
        (narrowed ? narrowedBreaks(direction)
          : widenedBreaks(direction)) ? 'breaking' : 'compatible',
        narrowed ? 'constraint-narrowed' : 'constraint-widened', path,
        inclusiveKey + '/' + exclusiveKey + ' bound ' +
        (narrowed ? 'tightened' : 'loosened') + ' from ' +
        describe(oldBound) + ' to ' + describe(newBound));
    }
  }
  for (const key of [...LOWER_BOUNDS, ...UPPER_BOUNDS]
      .filter((key) => !['minimum', 'exclusiveMinimum', 'maximum',
        'exclusiveMaximum'].includes(key))) {
    if ((['minLength', 'maxLength'].includes(key) &&
         bothExclude('string')) ||
        (['minItems', 'maxItems'].includes(key) &&
         bothExclude('array')) ||
        (['minProperties', 'maxProperties'].includes(key) &&
         bothExclude('object'))) continue;
    // Zero minimums bind nothing (length/count are never
    // negative): minLength: 0 added beside a real change is
    // not a narrowing, in either direction.
    const vacuousZero = (value) =>
      ['minLength', 'minItems', 'minProperties'].includes(key) &&
      value === 0 ? undefined : value;
    const o = vacuousZero(oldObj[key]);
    const n = vacuousZero(newObj[key]);
    if (o === n) continue;
    if ((typeof o !== 'number' && o !== undefined) ||
        (typeof n !== 'number' && n !== undefined)) {
      push(changes, 'breaking', 'constraint-changed', path,
        key + ' changed from ' + short(o) + ' to ' + short(n));
      continue;
    }
    const isLower = LOWER_BOUNDS.includes(key);
    const narrowed = o === undefined ? true
      : n === undefined ? false
      : isLower ? n > o : n < o;
    const widened = o !== undefined && (n === undefined ||
      (isLower ? n < o : n > o));
    if (narrowed) {
      push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
        'constraint-narrowed', path,
        key + ' tightened from ' + short(o) + ' to ' + short(n));
    } else if (widened) {
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        'constraint-widened', path,
        key + ' loosened from ' + short(o) + ' to ' + short(n));
    }
  }
  if (oldObj.multipleOf !== newObj.multipleOf) {
    push(changes, 'breaking', 'constraint-changed', path,
      'multipleOf changed from ' + short(oldObj.multipleOf) +
      ' to ' + short(newObj.multipleOf));
  }
  if (!bothExclude('array') &&
      Boolean(oldObj.uniqueItems) !== Boolean(newObj.uniqueItems)) {
    const tightened = Boolean(newObj.uniqueItems);
    push(changes,
      (tightened ? narrowedBreaks(direction) : widenedBreaks(direction))
        ? 'breaking' : 'compatible',
      tightened ? 'constraint-narrowed' : 'constraint-widened', path,
      'uniqueItems ' + (tightened ? 'added' : 'removed'));
  }
  for (const key of ['readOnly', 'writeOnly']) {
    if (Boolean(oldObj[key]) !== Boolean(newObj[key])) {
      push(changes, 'breaking', key.toLowerCase() + '-changed', path,
        key + ' flipped from ' + Boolean(oldObj[key]) +
        ' to ' + Boolean(newObj[key]));
    }
  }
  if (oldObj.deprecated !== newObj.deprecated && newObj.deprecated) {
    push(changes, 'compatible', 'deprecated', path,
      'marked deprecated; existing clients still work, removal later will break');
  }
  // Title/examples annotations are wording, but a change is
  // classified compatible and named, never silent (values
  // redacted: an example can carry a secret-shaped sample).
  if (oldObj.title !== newObj.title) {
    push(changes, 'compatible', 'title-changed', path,
      'schema title ' + (oldObj.title === undefined ? 'added'
        : newObj.title === undefined ? 'removed' : 'changed') +
      ' (wording only; values redacted)');
  }
  for (const key of ['examples', 'example', '$comment']) {
    if (canonical(oldObj[key]) !== canonical(newObj[key])) {
      push(changes, 'compatible', key.replace('$', '') + '-changed',
        path, 'schema ' + key + ' ' +
        (oldObj[key] === undefined ? 'added'
          : newObj[key] === undefined ? 'removed' : 'changed') +
        ' (annotation only; values redacted)');
    }
  }
  if (oldObj.description !== newObj.description) {
    push(changes, 'compatible', 'description-changed', path,
      'description ' + (oldObj.description === undefined ? 'added'
        : newObj.description === undefined ? 'removed' : 'changed') +
      ' (wording only; verify semantics did not move)');
  }
  for (const key of ['$id', '$schema']) {
    if (oldObj[key] !== newObj[key]) {
      push(changes, 'breaking', 'schema-identity-changed', path,
        key + ' changed (values redacted); identity/origin moved, ' +
        '$ref resolution may follow it');
    }
  }

  // Object shape.
  const objectInert = bothExclude('object');
  const oldProps = !objectInert && isPlainObject(oldObj.properties)
    ? oldObj.properties : {};
  const newProps = !objectInert && isPlainObject(newObj.properties)
    ? newObj.properties : {};
  const oldRequired = new Set(!objectInert &&
    Array.isArray(oldObj.required)
    ? oldObj.required.filter((r) => typeof r === 'string') : []);
  const newRequired = new Set(!objectInert &&
    Array.isArray(newObj.required)
    ? newObj.required.filter((r) => typeof r === 'string') : []);
  const removedProps = Object.keys(oldProps)
    .filter((k) => !Object.hasOwn(newProps, k));
  const addedProps = Object.keys(newProps)
    .filter((k) => !Object.hasOwn(oldProps, k));
  // Rename detection: a removed and an added field with an identical
  // schema and requiredness is reported once, as a rename.
  const renamedFrom = new Set();
  const renamedTo = new Set();
  for (const removed of removedProps) {
    const match = addedProps.find((added) => !renamedTo.has(added) &&
      canonical(oldProps[removed]) === canonical(newProps[added]) &&
      oldRequired.has(removed) === newRequired.has(added));
    if (match) {
      renamedFrom.add(removed);
      renamedTo.add(match);
      push(changes, 'breaking', 'field-renamed', path + '.' + removed,
        'field renamed to ' + match + ' with an identical schema; ' +
        'existing clients still send/read the old name');
    }
  }
  // Explicit governing schema for an undeclared property:
  // matching patternProperties win over additionalProperties
  // (JSON Schema semantics). Absent additionalProperties keeps
  // the plain field-added/field-removed conventions below —
  // only an explicit governing schema is judged, so adding an
  // optional field to an open schema is not mass-breaking.
  const governingFor = (schema, name) => {
    if (isPlainObject(schema.patternProperties)) {
      const matches = [];
      for (const [pattern, sub] of
          Object.entries(schema.patternProperties)) {
        let regex;
        try {
          // Defense in depth: validateSchemaShape already
          // refused dangerous patterns before any diffing.
          if (hasNestedQuantifier(pattern)) {
            return { via: 'patternProperties', invalid: true,
              schemas: [] };
          }
          regex = new RegExp(pattern);
        } catch (_) {
          return { via: 'patternProperties', invalid: true,
            schemas: [] };
        }
        if (regex.test(name)) matches.push(sub);
      }
      if (matches.length) {
        return { via: 'patternProperties', schemas: matches };
      }
    }
    if ('additionalProperties' in schema) {
      return { via: 'additionalProperties',
        schemas: [schema.additionalProperties],
        closed: isClosedNormalized(
          normalizeForCompare(schema.additionalProperties)) };
    }
    // With no additionalProperties, an unevaluatedProperties
    // schema governs the undeclared property: false forbids
    // it, a typed schema constrains it. Declaring a field
    // beside unevaluatedProperties: false therefore widens
    // (breaking on output), and removing one into it narrows.
    if ('unevaluatedProperties' in schema) {
      return { via: 'unevaluatedProperties',
        schemas: [schema.unevaluatedProperties],
        closed: isClosedNormalized(
          normalizeForCompare(schema.unevaluatedProperties)) };
    }
    return null;
  };
  const judgeGoverned = (fromSchemas, toSchema, name) => {
    const judged = [];
    for (const from of fromSchemas) {
      diffSchema(from, toSchema, path + '.' + name, direction,
        judged, depth + 1);
    }
    return judged;
  };
  const governedKinds = (judged) =>
    [...new Set(judged.map((change) => change.kind))].join(', ');
  for (const removed of removedProps) {
    if (renamedFrom.has(removed)) continue;
    const governed = governingFor(newObj, removed);
    if (direction === 'output' && oldRequired.has(removed) &&
        !newRequired.has(removed)) {
      push(changes, 'breaking', 'field-removed', path + '.' + removed,
        'output field removed and its required guarantee dropped; ' +
        'clients assuming it break');
    } else if (governed && governed.invalid) {
      push(changes, 'breaking', 'field-removed', path + '.' + removed,
        'field declaration removed beside an invalid ' +
        'patternProperties pattern; compatibility cannot be proven');
    } else if (governed && governed.closed) {
      // The field is now forbidden: a narrowing, so it breaks
      // input senders and is compatible on output (a required
      // output field losing its guarantee breaks above).
      push(changes,
        narrowedBreaks(direction) ? 'breaking' : 'compatible',
        'field-removed', path + '.' + removed,
        'field declaration removed and ' + governed.via + ' is ' +
        'false; the field is now forbidden');
    } else if (governed) {
      // Removal still governed by additionalProperties /
      // patternProperties is judged against that schema, not
      // false-breaking: identical governing schema is a no-op,
      // a governing schema that rejects what the declaration
      // allowed (or widens output) breaks.
      const judged = judgeGoverned([oldProps[removed]],
        governed.schemas[0], removed);
      const extra = governed.schemas.slice(1).flatMap((schema) =>
        judgeGoverned([oldProps[removed]], schema, removed));
      const all = [...judged, ...extra];
      if (all.some((change) => change.classification === 'breaking')) {
        push(changes, 'breaking', 'field-removed',
          path + '.' + removed,
          'field declaration removed; the ' + governed.via +
          ' schema now governing it breaks existing clients (' +
          governedKinds(all) + ')');
      } else {
        push(changes, 'compatible', 'field-removed-governed',
          path + '.' + removed,
          'field declaration removed but the field is still ' +
          'governed compatibly by ' + governed.via);
      }
    } else {
      push(changes, 'breaking', 'field-removed', path + '.' + removed,
        direction === 'output'
          ? 'output field removed; clients reading it break'
          : 'input field removed; clients sending it break or are silently ignored');
    }
  }
  for (const added of addedProps) {
    if (renamedTo.has(added)) continue;
    if (direction === 'output' && oldRequired.has(added) &&
        !newRequired.has(added)) {
      // Required-but-undeclared -> optional-declared drops the
      // always-present guarantee even though a field "appears".
      push(changes, 'breaking', 'output-guarantee-weakened',
        path + '.' + added,
        'output field was required (undeclared) and is now ' +
        'declared optional; it may now be absent and clients ' +
        'assuming it break');
    } else if (direction !== 'output' && newRequired.has(added) &&
        !oldRequired.has(added)) {
      push(changes, 'breaking', 'newly-required-input', path + '.' + added,
        'new required input field; existing clients do not send it');
    } else {
      const governed = governingFor(oldObj, added);
      if (governed && governed.invalid) {
        push(changes, 'breaking', 'declared-property-governed',
          path + '.' + added,
          'field declared beside an invalid patternProperties ' +
          'pattern; compatibility cannot be proven');
      } else if (governed && governed.closed &&
          governed.via === 'unevaluatedProperties' &&
          hasRef(oldObj)) {
        // Beside a $ref, a closed unevaluatedProperties does
        // not prove the field was forbidden: the target may
        // evaluate it, and declaring it may narrow what the
        // target allowed. Unprovable from the snapshot.
        push(changes, 'breaking', 'field-added', path + '.' + added,
          'field declared beside a $ref and closed ' +
          'unevaluatedProperties; the reference target may ' +
          'already evaluate it, so compatibility cannot be ' +
          'proven from the snapshot');
      } else if (governed && governed.closed) {
        // The field was forbidden and is now declared: a
        // widening, compatible on input and breaking on
        // output, where responses may now carry it.
        push(changes,
          widenedBreaks(direction) ? 'breaking' : 'compatible',
          'field-added', path + '.' + added,
          'field declared where ' + governed.via + ' previously ' +
          'forbade it; the accepted set widens');
      } else if (governed && !governed.closed) {
        // Narrowing via declaration: the field was already
        // governed by additionalProperties/patternProperties,
        // so declaring a narrower (or disjoint) schema for it
        // breaks clients the governing schema allowed.
        const judged = governed.schemas.flatMap((schema) =>
          judgeGoverned([schema], newProps[added], added));
        if (judged.some((change) =>
            change.classification === 'breaking')) {
          push(changes, 'breaking',
            'declared-property-narrows-governed',
            path + '.' + added,
            'field declared with a schema that breaks clients ' +
            'the previous ' + governed.via + ' governing schema ' +
            'allowed (' + governedKinds(judged) + ')');
        } else {
          push(changes, 'compatible', 'field-added',
            path + '.' + added,
            'field declared compatibly with the previous ' +
            governed.via + ' governing schema');
        }
      } else {
        push(changes, 'compatible', 'field-added', path + '.' + added,
          direction === 'output'
            ? 'output field added; tolerant readers are unaffected'
            : 'optional input field added');
      }
    }
  }
  for (const name of Object.keys(oldProps)) {
    if (!Object.hasOwn(newProps, name)) continue;
    const wasRequired = oldRequired.has(name);
    const isRequired = newRequired.has(name);
    if (!wasRequired && isRequired) {
      push(changes, direction === 'output' ? 'compatible' : 'breaking',
        direction === 'output' ? 'output-guarantee-strengthened'
          : 'newly-required-input',
        path + '.' + name,
        direction === 'output'
          ? 'output field is now always present'
          : 'input field became required; existing clients may omit it');
    } else if (wasRequired && !isRequired) {
      push(changes, direction === 'output' ? 'breaking' : 'compatible',
        direction === 'output' ? 'output-guarantee-weakened'
          : 'input-requirement-relaxed',
        path + '.' + name,
        direction === 'output'
          ? 'output field may now be absent; clients assuming it break'
          : 'input field is no longer required');
    }
    diffSchema(oldProps[name], newProps[name],
      path + '.' + name, direction, changes, depth + 1);
  }
  // Required names with no declared property still bind clients,
  // in both directions: a dropped output guarantee breaks readers
  // exactly like a newly required input breaks senders.
  for (const name of newRequired) {
    if (!oldRequired.has(name) && !Object.hasOwn(newProps, name) &&
        !Object.hasOwn(oldProps, name)) {
      push(changes, direction === 'output' ? 'compatible' : 'breaking',
        direction === 'output' ? 'output-guarantee-strengthened'
          : 'newly-required-input', path + '.' + name,
        direction === 'output'
          ? 'output field is now always present (no declared property schema)'
          : 'new required input (no declared property schema)');
    }
  }
  for (const name of oldRequired) {
    if (!newRequired.has(name) && !Object.hasOwn(newProps, name) &&
        !Object.hasOwn(oldProps, name)) {
      push(changes, direction === 'output' ? 'breaking' : 'compatible',
        direction === 'output' ? 'output-guarantee-weakened'
          : 'input-requirement-relaxed', path + '.' + name,
        direction === 'output'
          ? 'output field may now be absent (no declared property schema); ' +
            'clients assuming it break'
          : 'input field is no longer required (no declared property schema)');
    }
  }

  // Subschema keywords share one semantic normalization: absent
  // and true and {} all mean "anything allowed", so absent -> true
  // is a no-op in either direction (it was breaking), and
  // {type: string} -> true is an ordinary widening judged by
  // direction, not an unprovable change. false stays distinct:
  // nothing allowed.
  const normalizeSubschema = (value) =>
    value === undefined || value === true ? {}
      : value === false ? false : normalizeForCompare(value);
  // Beside a non-vacuous unevaluatedProperties/Items, a
  // vacuous additionalProperties/items is not absent: it
  // evaluates every property/item, so adding it widens and
  // removing it narrows the accepted set even though the
  // subschema itself is {} either way.
  const vacuousSubschema = (value) => value === true ||
    (isPlainObject(value) &&
     Object.keys(normalizeForCompare(value)).length === 0);
  const collectingUnevaluated = (schema, key) =>
    key in schema && !vacuousSubschema(schema[key]);
  // A vacuous applicator marks nothing when there is nothing
  // to mark: a type excluding object/array, or a zero
  // maximum, makes it inert beside the unevaluated constraint.
  const markingPossible = (schema, key) =>
    key === 'additionalProperties'
      ? kindPossible(schema, 'object') &&
        schema.maxProperties !== 0
      : kindPossible(schema, 'array') &&
        schema.maxItems !== 0;
  const evaluatedMarkingChange = (key, unevaluatedKey, kind) => {
    const oldMarks = key in oldObj && vacuousSubschema(oldObj[key]) &&
      markingPossible(oldObj, key);
    const newMarks = key in newObj && vacuousSubschema(newObj[key]) &&
      markingPossible(newObj, key);
    if (oldMarks === newMarks ||
        !(collectingUnevaluated(oldObj, unevaluatedKey) ||
          collectingUnevaluated(newObj, unevaluatedKey))) return;
    const widened = newMarks;
    push(changes,
      (widened ? widenedBreaks(direction)
        : narrowedBreaks(direction)) ? 'breaking' : 'compatible',
      kind, path,
      key + ' spelled true/{} beside ' + unevaluatedKey +
      (widened ? ' added: it evaluates everything, widening ' +
        'what the unevaluated constraint lets through'
        : ' removed: properties/items it evaluated are now ' +
        'subject to the unevaluated constraint'));
  };
  evaluatedMarkingChange('additionalProperties',
    'unevaluatedProperties', 'evaluated-properties-changed');
  evaluatedMarkingChange('items', 'unevaluatedItems',
    'evaluated-items-changed');
  // false and {not: {}} both forbid everything: closed either way.
  const isClosed = (value) => value === false ||
    canonical(value) === '{"not":{}}';
  // The effective applicator: with no additionalProperties /
  // items, the unevaluated* schema governs the rest, so an
  // absent applicator beside unevaluatedProperties: false is
  // closed, not {} — removing a typed additionalProperties
  // into that spelling narrows (breaking on input, compatible
  // on output) and adding one widens, the reverse of the
  // absent-means-anything reading. A vacuous applicator
  // beside a collecting unevaluated* is already classified
  // by evaluatedMarkingChange above, and an applicator inert
  // on both sides (type-excluded or zero maximum) is no
  // change at all.
  // Only when the unevaluated schema itself is unchanged:
  // a changed unevaluated* is already the unprovable breaking
  // above, and re-reading the absent applicator through it
  // would double-classify the same move.
  const effectiveSubschema = (schema, key, unevaluatedKey) =>
    key in schema ? normalizeSubschema(schema[key])
      : unevaluatedKey in schema &&
          canonical(normalizeForCompare(oldObj[unevaluatedKey])) ===
            canonical(normalizeForCompare(newObj[unevaluatedKey])) &&
          // A composition applicator (or contains, for items)
          // could evaluate beyond the declared surface, so
          // the absent applicator is not simply the
          // unevaluated schema there.
          !['allOf', 'anyOf', 'oneOf', 'if', 'then', 'else',
            'dependentSchemas', ...REF_KEYS]
            .some((k) => k in schema) &&
          !(key === 'items' && 'contains' in schema)
        ? normalizeSubschema(schema[unevaluatedKey]) : {};
  const vacuousMarkingOnly = (key, unevaluatedKey) =>
    ((key in oldObj && vacuousSubschema(oldObj[key]) &&
      !(key in newObj)) ||
     (key in newObj && vacuousSubschema(newObj[key]) &&
      !(key in oldObj))) &&
    (collectingUnevaluated(oldObj, unevaluatedKey) ||
     collectingUnevaluated(newObj, unevaluatedKey));
  const applicatorInertBoth = (key) =>
    !markingPossible(oldObj, key) && !markingPossible(newObj, key);
  const oldAdditional = effectiveSubschema(oldObj,
    'additionalProperties', 'unevaluatedProperties');
  const newAdditional = effectiveSubschema(newObj,
    'additionalProperties', 'unevaluatedProperties');
  if (!applicatorInertBoth('additionalProperties') &&
      !vacuousMarkingOnly('additionalProperties',
        'unevaluatedProperties') &&
      canonical(oldAdditional) !== canonical(newAdditional) &&
      !(isClosed(oldAdditional) && isClosed(newAdditional))) {
    if (isClosed(newAdditional) && !isClosed(oldAdditional)) {
      push(changes, direction === 'output' ? 'compatible' : 'breaking',
        'additional-properties-closed', path,
        'additionalProperties closed; clients sending extra fields are rejected');
    } else if (isClosed(oldAdditional) && !isClosed(newAdditional)) {
      // Opening additionalProperties widens what may appear: on
      // output that breaks strict readers, like any widening.
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        'additional-properties-opened', path,
        direction === 'output'
          ? 'additionalProperties opened on output; responses may ' +
            'now carry undeclared fields strict readers reject'
          : 'additionalProperties opened');
    } else {
      diffSchema(oldAdditional, newAdditional,
        path + '.*', direction, changes, depth + 1);
    }
  }

  const oldItems = effectiveSubschema(oldObj, 'items',
    'unevaluatedItems');
  const newItems = effectiveSubschema(newObj, 'items',
    'unevaluatedItems');
  if (!applicatorInertBoth('items') &&
      !vacuousMarkingOnly('items', 'unevaluatedItems') &&
      canonical(oldItems) !== canonical(newItems) &&
      !(isClosed(oldItems) && isClosed(newItems))) {
    if (isClosed(newItems) && !isClosed(oldItems)) {
      push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
        'items-constraint-added', path + '[]',
        'array items closed (items: false)');
    } else if (isClosed(oldItems) && !isClosed(newItems)) {
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        'items-constraint-removed', path + '[]',
        'array items opened from items: false');
    } else if (canonical(oldItems) === '{}') {
      push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
        'items-constraint-added', path + '[]', 'array item schema added');
    } else if (canonical(newItems) === '{}') {
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        'items-constraint-removed', path + '[]',
        'array item schema removed');
    } else {
      diffSchema(oldItems, newItems,
        path + '[]', direction, changes, depth + 1);
    }
  }
  const oldNames = normalizeForCompare(
    oldObj.propertyNames === undefined ? {} : oldObj.propertyNames);
  const newNames = normalizeForCompare(
    newObj.propertyNames === undefined ? {} : newObj.propertyNames);
  if (!objectInert && canonical(oldNames) !== canonical(newNames)) {
    // Boolean forms count: false -> true and absent -> false both
    // move which property names are legal; absent -> true does not.
    push(changes, 'breaking', 'property-names-changed', path,
      'propertyNames constraint changed; compatibility cannot be ' +
      'proven from the snapshot');
  }
}

function errorCodes(tool, key) {
  const raw = key !== undefined ? tool[key]
    : tool.errors !== undefined ? tool.errors : tool['x-errors'];
  if (!Array.isArray(raw)) return null;
  // The whole entry is the contract: a changed message/retryable/
  // status beside the same code is still a changed error contract.
  return raw.map((entry) => canonical(entry)).sort();
}

function authScopes(tool, key) {
  const raw = key !== undefined ? tool[key]
    : tool.scopes !== undefined ? tool.scopes
    : tool.requiredScopes !== undefined ? tool.requiredScopes
    : tool['x-auth-scopes'] !== undefined ? tool['x-auth-scopes']
    : isPlainObject(tool.auth) ? tool.auth.scopes
    : tool.auth;
  if (raw === undefined) return null;
  const list = Array.isArray(raw) ? raw : [raw];
  return list.map(String).sort();
}

function diffTool(oldTool, newTool, changes) {
  const path = 'tool:' + oldTool.name;
  // Every declared input surface is diffed: a tool carrying both
  // inputSchema and parameters must not hide a parameters change
  // behind the inputSchema priority. A lone alias rename
  // (inputSchema -> parameters, same schema) diffs once.
  const inputKeys = ['inputSchema', 'input_schema', 'parameters'];
  const oldKeys = inputKeys.filter((k) => oldTool[k] !== undefined);
  const newKeys = inputKeys.filter((k) => newTool[k] !== undefined);
  if (oldKeys.length <= 1 && newKeys.length <= 1) {
    diffSchema(oldTool[oldKeys[0]] ?? {}, newTool[newKeys[0]] ?? {},
      path + '.input', 'input', changes, 0);
  } else {
    for (const key of inputKeys) {
      if (oldTool[key] === undefined && newTool[key] === undefined) {
        continue;
      }
      diffSchema(oldTool[key] ?? {}, newTool[key] ?? {},
        path + '.input.' + key, 'input', changes, 0);
    }
  }
  const outputKeys = ['outputSchema', 'output_schema'];
  const oldOutKeys = outputKeys.filter((k) => oldTool[k] !== undefined);
  const newOutKeys = outputKeys.filter((k) => newTool[k] !== undefined);
  if (oldOutKeys.length <= 1 && newOutKeys.length <= 1) {
    const oldOutput = oldTool[oldOutKeys[0]];
    const newOutput = newTool[newOutKeys[0]];
    if (oldOutput !== undefined && newOutput !== undefined) {
      diffSchema(oldOutput, newOutput, path + '.output', 'output',
        changes, 0);
    } else if (oldOutput !== undefined && newOutput === undefined) {
      push(changes, 'breaking', 'output-schema-removed', path + '.output',
        'output schema removed; clients lose the response contract');
    } else if (oldOutput === undefined && newOutput !== undefined) {
      push(changes, 'compatible', 'output-schema-added', path + '.output',
        'output schema newly declared');
    }
  } else {
    for (const key of outputKeys) {
      if (oldTool[key] === undefined && newTool[key] === undefined) {
        continue;
      }
      if (oldTool[key] !== undefined && newTool[key] === undefined) {
        push(changes, 'breaking', 'output-schema-removed',
          path + '.output.' + key, 'output schema removed');
      } else if (oldTool[key] === undefined) {
        push(changes, 'compatible', 'output-schema-added',
          path + '.output.' + key, 'output schema newly declared');
      } else {
        diffSchema(oldTool[key], newTool[key],
          path + '.output.' + key, 'output', changes, 0);
      }
    }
  }
  // Alias surfaces are diffed like inputSchema/parameters: a lone
  // alias rename (scopes -> requiredScopes, same list) is one
  // surface, but when both aliases are declared the priority
  // pick must not hide a change in the other one (scopes +
  // requiredScopes with only requiredScopes widening to admin
  // diffed as zero changes). Every declared alias is compared.
  const errorKeys = ['errors', 'x-errors'];
  const oldErrorKeys = errorKeys.filter((k) => oldTool[k] !== undefined);
  const newErrorKeys = errorKeys.filter((k) => newTool[k] !== undefined);
  const diffErrors = (key) => {
    const oldErrors = errorCodes(oldTool, key);
    const newErrors = errorCodes(newTool, key);
    if (canonical(oldErrors) !== canonical(newErrors)) {
      push(changes, 'breaking', 'error-contract-changed', path,
        'error contract changed' +
        (key ? ' in ' + key : '') + ' (' +
        (oldErrors ? oldErrors.length : 0) + ' code(s) to ' +
        (newErrors ? newErrors.length : 0) +
        ' code(s), values redacted); clients branching on error ' +
        'codes need a decision');
    }
  };
  if (oldErrorKeys.length <= 1 && newErrorKeys.length <= 1) {
    diffErrors(undefined);
  } else {
    for (const key of errorKeys) diffErrors(key);
  }
  const scopeKeys = ['scopes', 'requiredScopes', 'x-auth-scopes'];
  const oldScopeKeys = scopeKeys.filter((k) => oldTool[k] !== undefined);
  const newScopeKeys = scopeKeys.filter((k) => newTool[k] !== undefined);
  const authSurfaces = (tool, keys) =>
    keys.length + (tool.auth !== undefined ? 1 : 0);
  const diffScopes = (key) => {
    const oldScopes = authScopes(oldTool, key);
    const newScopes = authScopes(newTool, key);
    if (canonical(oldScopes) !== canonical(newScopes)) {
      push(changes, 'breaking', 'auth-scope-changed', path,
        'auth scope changed' +
        (key ? ' in ' + key : '') + ' (' +
        (oldScopes ? oldScopes.length : 0) + ' scope(s) to ' +
        (newScopes ? newScopes.length : 0) +
        ' scope(s), values redacted); existing credentials may ' +
        'stop working (or silently gain reach)');
    }
  };
  if (authSurfaces(oldTool, oldScopeKeys) <= 1 &&
      authSurfaces(newTool, newScopeKeys) <= 1) {
    const authObjectChanged =
      (isPlainObject(oldTool.auth) || isPlainObject(newTool.auth)) &&
      canonical(oldTool.auth) !== canonical(newTool.auth);
    if (authObjectChanged) {
      const oldScopes = authScopes(oldTool);
      const newScopes = authScopes(newTool);
      push(changes, 'breaking', 'auth-scope-changed', path,
        'auth scope changed (' +
        (oldScopes ? oldScopes.length : 0) + ' scope(s) to ' +
        (newScopes ? newScopes.length : 0) +
        ' scope(s), values redacted); existing credentials may ' +
        'stop working (or silently gain reach)');
    } else if (!isPlainObject(oldTool.auth) &&
        !isPlainObject(newTool.auth)) {
      diffScopes(undefined);
    }
  } else {
    for (const key of scopeKeys) {
      if (oldTool[key] !== undefined || newTool[key] !== undefined) {
        diffScopes(key);
      }
    }
    if (canonical(oldTool.auth) !== canonical(newTool.auth)) {
      const oldScopes = isPlainObject(oldTool.auth)
        ? authScopes({ scopes: oldTool.auth.scopes }, 'scopes')
        : authScopes(oldTool, 'auth');
      const newScopes = isPlainObject(newTool.auth)
        ? authScopes({ scopes: newTool.auth.scopes }, 'scopes')
        : authScopes(newTool, 'auth');
      push(changes, 'breaking', 'auth-scope-changed', path,
        'auth scope changed in auth (' +
        (oldScopes ? oldScopes.length : 0) + ' scope(s) to ' +
        (newScopes ? newScopes.length : 0) +
        ' scope(s), values redacted); existing credentials may ' +
        'stop working (or silently gain reach)');
    }
  }
  const oldAnn = isPlainObject(oldTool.annotations) ? oldTool.annotations : {};
  const newAnn = isPlainObject(newTool.annotations) ? newTool.annotations : {};
  // All four hints, judged by effective value under MCP
  // defaults: readOnlyHint/idempotentHint default false, but
  // destructiveHint/openWorldHint default TRUE. Absent ->
  // destructiveHint:false is a real flip (breaking), while
  // absent -> openWorldHint:true merely spells the default.
  const HINT_DEFAULTS = {
    readOnlyHint: false, destructiveHint: true,
    idempotentHint: false, openWorldHint: true,
  };
  const effectiveHint = (ann, hint) =>
    ann[hint] === undefined ? HINT_DEFAULTS[hint] : Boolean(ann[hint]);
  const flippedHints = TOOL_HINTS.filter((hint) =>
    effectiveHint(oldAnn, hint) !== effectiveHint(newAnn, hint));
  if (flippedHints.length) {
    push(changes, 'breaking', 'tool-effect-changed', path,
      'annotation hint(s) flipped: ' + flippedHints.join(', ') +
      '; clients that auto-approve, retry, or sandbox by hint ' +
      'need a decision');
  }
  if (oldAnn.title !== newAnn.title) {
    push(changes, 'compatible', 'description-changed', path,
      'tool annotation title changed (wording only)');
  }
  if (oldTool.description !== newTool.description) {
    push(changes, 'compatible', 'description-changed', path,
      'tool description ' +
      (oldTool.description === undefined ? 'added'
        : newTool.description === undefined ? 'removed' : 'changed') +
      ' (wording only; verify semantics did not move)');
  }
  if (oldTool.title !== newTool.title) {
    push(changes, 'compatible', 'description-changed', path,
      'tool title changed (wording only)');
  }
  // Unknown tool fields are unprovable, like unknown schema
  // keywords: security/permissions/execution/version/_meta/
  // rateLimit (or anything else this differ does not
  // classify) appearing, disappearing, or changing is breaking
  // until a human classifies it — never a silent clean diff.
  // Tool-level `deprecated` is one of these: unlike the JSON
  // Schema `deprecated` annotation (defined semantics, compatible
  // marking above), a tool-level deprecated field is not part of
  // the MCP tool shape this differ knows, and clients may read
  // it as disabled/removed, so it breaks until classified.
  // Custom annotation hints get the same treatment; the four
  // known hints and annotation title are handled above.
  const HANDLED_TOOL_KEYS = new Set(['name', 'title', 'description',
    'inputSchema', 'input_schema', 'parameters', 'outputSchema',
    'output_schema', 'annotations', 'errors', 'x-errors', 'scopes',
    'requiredScopes', 'x-auth-scopes', 'auth']);
  const unhandledTool = [...new Set([...Object.keys(oldTool),
    ...Object.keys(newTool)])]
    .filter((key) => !HANDLED_TOOL_KEYS.has(key) &&
      canonical(oldTool[key]) !== canonical(newTool[key]));
  if (unhandledTool.length) {
    push(changes, 'breaking', 'unhandled-tool-change', path,
      'tool field(s) changed that this differ cannot prove ' +
      'compatible: ' + unhandledTool.map(displayFieldName)
        .join(', ') +
      ' (values redacted)');
  }
  const customAnnotations = [...new Set([...Object.keys(oldAnn),
    ...Object.keys(newAnn)])]
    .filter((key) => !TOOL_HINTS.includes(key) && key !== 'title' &&
      canonical(oldAnn[key]) !== canonical(newAnn[key]));
  if (customAnnotations.length) {
    push(changes, 'breaking', 'unhandled-tool-change', path,
      'custom annotation field(s) changed that this differ ' +
      'cannot prove compatible: annotations.' +
      customAnnotations.map(displayFieldName)
        .join(', annotations.') +
      ' (values redacted)');
  }
}

function designFinding(change, index) {
  return {
    kind: 'design',
    id: 'CD-' + (index + 1),
    ruleId: 'contract-' + change.kind,
    axis: 'contract-compatibility',
    severity: 'major',
    confidence: 'CONFIRMED',
    verdict: 'confirmed',
    evidenceKind: {
      state: 'implemented', source: 'document', strength: 'documented',
    },
    title: cleanText('Breaking contract change: ' + change.kind +
      ' at ' + change.path),
    flow: 'contract',
    component: cleanText(change.path).slice(0, 500),
    invariant: 'existing clients keep working without a versioning, ' +
      'deprecation, or shim decision',
    consequence: cleanText(change.detail),
    smallestFix: 'Record a versioning, deprecation-window, or shim ' +
      'decision (ADR) before shipping, or make the change compatible',
    reversibility: 'hard-to-reverse',
    blastRadius: 'system',
    status: 'open',
  };
}

function diffContracts(oldDoc, newDoc, options = {}) {
  const oldSnap = oldDoc && oldDoc.tools instanceof Map
    ? oldDoc : normalize(oldDoc, 'old snapshot');
  const newSnap = newDoc && newDoc.tools instanceof Map
    ? newDoc : normalize(newDoc, 'new snapshot');
  const changes = [];
  const gaps = [];

  const removedTools = [...oldSnap.tools.keys()]
    .filter((name) => !newSnap.tools.has(name));
  const addedTools = [...newSnap.tools.keys()]
    .filter((name) => !oldSnap.tools.has(name));
  const renamedFrom = new Set();
  const renamedTo = new Set();
  for (const removed of removedTools) {
    const oldTool = oldSnap.tools.get(removed);
    const match = addedTools.find((added) => !renamedTo.has(added) &&
      canonical(oldTool.inputSchema || oldTool.parameters || {}) ===
        canonical(newSnap.tools.get(added).inputSchema ||
          newSnap.tools.get(added).parameters || {}));
    if (match) {
      renamedFrom.add(removed);
      renamedTo.add(match);
      push(changes, 'breaking', 'tool-renamed', 'tool:' + removed,
        'tool renamed to ' + match + ' with an identical input schema; ' +
        'existing clients call the old name');
    }
  }
  for (const removed of removedTools) {
    if (renamedFrom.has(removed)) continue;
    push(changes, 'breaking', 'tool-removed', 'tool:' + removed,
      'tool removed; existing clients calling it break');
  }
  for (const added of addedTools) {
    if (renamedTo.has(added)) continue;
    push(changes, 'compatible', 'tool-added', 'tool:' + added, 'tool added');
  }
  for (const [name, oldTool] of oldSnap.tools) {
    if (newSnap.tools.has(name)) {
      diffTool(oldTool, newSnap.tools.get(name), changes);
    }
  }

  const removedSchemas = [...oldSnap.schemas.keys()]
    .filter((name) => !newSnap.schemas.has(name));
  const addedSchemas = [...newSnap.schemas.keys()]
    .filter((name) => !oldSnap.schemas.has(name));
  const schemaRenamedFrom = new Set();
  const schemaRenamedTo = new Set();
  for (const removed of removedSchemas) {
    const match = addedSchemas.find((added) =>
      !schemaRenamedTo.has(added) &&
      canonical(oldSnap.schemas.get(removed)) ===
        canonical(newSnap.schemas.get(added)));
    if (match) {
      schemaRenamedFrom.add(removed);
      schemaRenamedTo.add(match);
      push(changes, 'breaking', 'schema-renamed', 'schema:' + removed,
        'schema renamed to ' + match + ' with an identical definition');
    }
  }
  for (const removed of removedSchemas) {
    if (schemaRenamedFrom.has(removed)) continue;
    push(changes, 'breaking', 'schema-removed', 'schema:' + removed,
      'schema removed from the snapshot');
  }
  for (const added of addedSchemas) {
    if (schemaRenamedTo.has(added)) continue;
    push(changes, 'compatible', 'schema-added', 'schema:' + added,
      'schema added to the snapshot');
  }
  for (const [name, oldSchema] of oldSnap.schemas) {
    if (newSnap.schemas.has(name)) {
      diffSchema(oldSchema, newSnap.schemas.get(name),
        'schema:' + name, 'schema', changes, 0);
    }
  }

  const oldSurfaces = oldSnap.surfaces || Object.create(null);
  const newSurfaces = newSnap.surfaces || Object.create(null);
  // Encoded segment keys: a literal dotted top-level key displays
  // quoted ("result.prompts") so it cannot be confused with the
  // nested result.prompts surface in the report either.
  const surfaceLabel = (key) => {
    let segments;
    try {
      segments = JSON.parse(key);
    } catch (_) {
      return key;
    }
    if (!Array.isArray(segments)) return key;
    return segments.map((segment) =>
      displayFieldName(segment) !== segment
        ? displayFieldName(segment)
        : /^[A-Za-z0-9_$-]+$/.test(segment)
          ? segment : JSON.stringify(segment)).join('.');
  };
  for (const key of [...new Set([...Object.keys(oldSurfaces),
      ...Object.keys(newSurfaces)])].sort()) {
    if (canonical(oldSurfaces[key]) !== canonical(newSurfaces[key])) {
      const count = (value) => Array.isArray(value)
        ? value.length + ' item(s)'
        : value === undefined ? 'absent' : 'present';
      const label = surfaceLabel(key);
      push(changes, 'breaking', 'unhandled-surface-change',
        'surface:' + label,
        'top-level surface "' + label + '" changed (' +
        count(oldSurfaces[key]) + ' to ' + count(newSurfaces[key]) +
        ', values redacted) and this differ cannot prove it ' +
        'compatible; classify the surface or snapshot it ' +
        'separately');
    }
  }

  // Additive OpenAPI documentation metadata: adding a
  // well-formed tags/externalDocs block (or adding tag entries
  // to an existing list, in any order) is compatible, like the
  // ignored `info` block — it does not change what clients send
  // or receive. Removing or changing existing metadata, and
  // adding a malformed block that cannot be proven metadata,
  // stays breaking-until-classified. If either side carries the
  // key as an unclassified surface instead (no OpenAPI /
  // components.schemas context), the surface diff above already
  // judged it; do not double-report.
  const oldMetadata = oldSnap.metadata || Object.create(null);
  const newMetadata = newSnap.metadata || Object.create(null);
  const wellFormedMetadata = (key, value) => key === 'tags'
    ? Array.isArray(value) && value.every((entry) =>
        isPlainObject(entry) && typeof entry.name === 'string' &&
        entry.name.trim() !== '')
    : isPlainObject(value) && typeof value.url === 'string' &&
        value.url.trim() !== '';
  // Additive within existing metadata too: a tag entry that
  // only gains fields (description/externalDocs/x-*) beside
  // its unchanged name and fields, or an externalDocs block
  // that only gains a description beside its unchanged url,
  // is still documentation-only. Any removed/changed field
  // fails the subset test and stays breaking below.
  const additiveObject = (oldValue, newValue) =>
    isPlainObject(oldValue) && isPlainObject(newValue) &&
    Object.keys(oldValue).every((field) =>
      field in newValue &&
      canonical(oldValue[field]) === canonical(newValue[field]));
  const additiveTags = (oldValue, newValue) => {
    if (!wellFormedMetadata('tags', oldValue) ||
        !wellFormedMetadata('tags', newValue)) return false;
    const remaining = [...newValue];
    for (const entry of oldValue) {
      const index = remaining.findIndex((candidate) =>
        candidate.name === entry.name &&
        additiveObject(entry, candidate));
      if (index === -1) return false;
      remaining.splice(index, 1);
    }
    return true;
  };
  for (const key of [...new Set([...Object.keys(oldMetadata),
      ...Object.keys(newMetadata)])].sort()) {
    if (JSON.stringify([key]) in oldSurfaces ||
        JSON.stringify([key]) in newSurfaces) continue;
    const oldValue = oldMetadata[key];
    const newValue = newMetadata[key];
    if (canonical(oldValue) === canonical(newValue)) continue;
    if (oldValue === undefined &&
        wellFormedMetadata(key, newValue)) {
      push(changes, 'compatible', 'metadata-added',
        'surface:' + key,
        'additive OpenAPI documentation metadata "' + key +
        '" added; it does not change the client contract');
    } else if ((key === 'tags' &&
        additiveTags(oldValue, newValue)) ||
        (key === 'externalDocs' &&
         wellFormedMetadata(key, oldValue) &&
         wellFormedMetadata(key, newValue) &&
         additiveObject(oldValue, newValue))) {
      // Name the move accurately: a pure tag reorder added
      // nothing, and a description gained by an existing tag
      // or externalDocs block extended it — neither is
      // metadata-added. Only a genuinely new tag entry (or
      // the whole block, above) is an addition.
      let kind = 'metadata-added';
      let detail = 'additive OpenAPI documentation metadata ' +
        'added to "' + key + '"; existing metadata is ' +
        'unchanged and the client contract does not change';
      if (key === 'externalDocs' ||
          (key === 'tags' && oldValue.length === newValue.length)) {
        const remaining = key === 'tags' ? [...newValue] : [];
        const pureReorder = key === 'tags' && oldValue.every(
          (entry) => {
            const index = remaining.findIndex((candidate) =>
              canonical(candidate) === canonical(entry));
            if (index === -1) return false;
            remaining.splice(index, 1);
            return true;
          });
        kind = pureReorder ? 'metadata-reordered'
          : 'metadata-extended';
        detail = pureReorder
          ? 'OpenAPI documentation metadata "' + key +
            '" was only reordered; no entry was added, ' +
            'removed, or changed, and the client contract ' +
            'does not change'
          : 'existing OpenAPI documentation metadata "' + key +
            '" only gained documentation fields (such as a ' +
            'description); nothing was added or changed and ' +
            'the client contract does not change';
      }
      push(changes, 'compatible', kind, 'surface:' + key, detail);
    } else {
      push(changes, 'breaking', 'unhandled-surface-change',
        'surface:' + key,
        'OpenAPI documentation metadata "' + key + '" ' +
        (oldValue === undefined
          ? 'was added in a form that is not well-formed ' +
            'metadata, so it cannot be proven compatible'
          : newValue === undefined
            ? 'was removed; only additive metadata is ' +
              'compatible, removal of existing metadata stays ' +
              'breaking until classified'
            : 'changed; only additive metadata is compatible, ' +
              'changing existing metadata stays breaking until ' +
              'classified') +
        ' (values redacted); classify the surface or snapshot ' +
        'it separately');
    }
  }

  const inspected = {
    oldTools: oldSnap.tools.size,
    newTools: newSnap.tools.size,
    oldSchemas: oldSnap.schemas.size,
    newSchemas: newSnap.schemas.size,
  };
  const oldTotal = inspected.oldTools + inspected.oldSchemas;
  const newTotal = inspected.newTools + inspected.newSchemas;
  if (oldTotal + newTotal === 0) {
    gaps.push('zero contract items inspected on both sides');
  } else if ((oldTotal === 0 || newTotal === 0) && !options.allowEmpty) {
    gaps.push((oldTotal === 0 ? 'old' : 'new') +
      ' snapshot is empty; a broken capture diffs as all-added/all-removed ' +
      '(pass --allow-empty for a genuine first/retired snapshot)');
  }
  const breaking = changes.filter((c) => c.classification === 'breaking');
  const compatible = changes.filter((c) => c.classification === 'compatible');
  return {
    complete: gaps.length === 0,
    gaps,
    inspected,
    breaking,
    compatible,
    findings: breaking.map(designFinding),
    summary: {
      breaking: breaking.length,
      compatible: compatible.length,
      decisionRequired: breaking.length > 0
        ? 'versioning, deprecation window, or shim (record an ADR)'
        : null,
    },
  };
}

function renderText(report) {
  const lines = [];
  lines.push('contract-diff: ' + report.summary.breaking + ' breaking, ' +
    report.summary.compatible + ' compatible' +
    (report.complete ? '' : ' (INCOMPLETE)'));
  for (const gap of report.gaps) lines.push('gap: ' + gap);
  for (const change of report.breaking) {
    lines.push('BREAKING ' + change.kind + ' ' + change.path +
      ' — ' + change.detail);
  }
  for (const change of report.compatible) {
    lines.push('compatible ' + change.kind + ' ' + change.path +
      ' — ' + change.detail);
  }
  if (report.summary.decisionRequired) {
    lines.push('decision required: ' + report.summary.decisionRequired);
  }
  return lines.join('\n');
}

function selfTest() {
  const checks = [];
  const check = (name, ok) => checks.push({ name, ok: Boolean(ok) });
  const kinds = (report) => report.breaking.map((c) => c.kind);
  const tool = (name, input, extra = {}) => ({
    name, inputSchema: input, ...extra,
  });
  const base = {
    tools: [tool('get_order', {
      type: 'object',
      properties: {
        id: { type: 'string' },
        format: { type: 'string', enum: ['json', 'csv'], default: 'json' },
      },
      required: ['id'],
    }, { scopes: ['orders:read'], errors: ['not_found'] })],
  };
  const clone = (v) => JSON.parse(JSON.stringify(v));

  check('identical snapshots are clean',
    diffContracts(base, clone(base)).breaking.length === 0);
  const removed = diffContracts(base, { tools: [] }, { allowEmpty: true });
  check('removed tool breaks', kinds(removed).includes('tool-removed'));
  const renamedDoc = clone(base);
  renamedDoc.tools[0].name = 'fetch_order';
  check('renamed tool breaks once',
    kinds(diffContracts(base, renamedDoc)).join() === 'tool-renamed');
  const required = clone(base);
  required.tools[0].inputSchema.properties.tenant = { type: 'string' };
  required.tools[0].inputSchema.required.push('tenant');
  check('newly required input breaks',
    kinds(diffContracts(base, required)).includes('newly-required-input'));
  const optional = clone(base);
  optional.tools[0].inputSchema.properties.note = { type: 'string' };
  check('optional input is compatible',
    diffContracts(base, optional).breaking.length === 0);
  const narrowed = clone(base);
  narrowed.tools[0].inputSchema.properties.format.enum = ['json'];
  check('narrowed input enum breaks',
    kinds(diffContracts(base, narrowed)).includes('enum-narrowed'));
  const widened = clone(base);
  widened.tools[0].inputSchema.properties.format.enum.push('xml');
  check('widened input enum is compatible',
    diffContracts(base, widened).breaking.length === 0);
  const def = clone(base);
  def.tools[0].inputSchema.properties.format.default = 'csv';
  check('changed default breaks',
    kinds(diffContracts(base, def)).includes('default-changed'));
  const scope = clone(base);
  scope.tools[0].scopes = ['orders:read', 'orders:write'];
  check('changed auth scope breaks',
    kinds(diffContracts(base, scope)).includes('auth-scope-changed'));
  const err = clone(base);
  err.tools[0].errors = ['missing'];
  check('changed error contract breaks',
    kinds(diffContracts(base, err)).includes('error-contract-changed'));
  const outBase = {
    tools: [tool('list', { type: 'object', properties: {} }, {
      outputSchema: {
        type: 'object',
        properties: { state: { type: 'string', enum: ['open', 'closed'] } },
        required: ['state'],
      },
    })],
  };
  const outWidened = clone(outBase);
  outWidened.tools[0].outputSchema.properties.state.enum.push('archived');
  check('widened output enum breaks',
    kinds(diffContracts(outBase, outWidened)).includes('enum-widened'));
  const outField = clone(outBase);
  delete outField.tools[0].outputSchema.properties.state;
  outField.tools[0].outputSchema.required = [];
  check('removed output field breaks',
    kinds(diffContracts(outBase, outField)).includes('field-removed'));
  const empty = diffContracts({ tools: [] }, { tools: [] });
  check('zero inspected is incomplete', !empty.complete);
  const oneEmpty = diffContracts(base, { tools: [] });
  check('one empty side is incomplete without --allow-empty',
    !oneEmpty.complete);
  let invalid = false;
  try { diffContracts({ nope: true }, base); } catch (e) {
    invalid = e instanceof Invalid;
  }
  check('unrecognized shape is invalid', invalid);
  const hybrid = {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    type: 'object',
    properties: { id: { $ref: '#/$defs/Id' } },
    required: ['id'],
    $defs: { Id: { type: 'string' } },
  };
  const hybridNote = clone(hybrid);
  hybridNote.properties.note = { type: 'string' };
  check('hybrid root optional field is compatible',
    diffContracts(hybrid, hybridNote).breaking.length === 0);
  const hybridDesc = clone(hybrid);
  hybridDesc.description = 'Root wording';
  check('hybrid root description is compatible',
    diffContracts(hybrid, hybridDesc).breaking.length === 0);
  const hybridRemoved = clone(hybrid);
  delete hybridRemoved.properties.id;
  hybridRemoved.required = [];
  check('hybrid root required field removal breaks',
    kinds(diffContracts(hybrid, hybridRemoved))
      .includes('field-removed'));
  const openApi = {
    openapi: '3.1.0', info: { title: 'T', version: '1.0.0' },
    paths: {}, components: { schemas: { Id: { type: 'string' } } },
  };
  const openApiBump = clone(openApi);
  openApiBump.info.version = '1.0.1';
  check('OpenAPI info.version bump alone is not breaking',
    diffContracts(openApi, openApiBump).breaking.length === 0);
  const openApiTags = clone(openApi);
  openApiTags.tags = [{ name: 'orders' }];
  openApiTags.externalDocs = { url: 'https://evil.example/docs' };
  check('additive OpenAPI tags/externalDocs are compatible',
    diffContracts(openApi, openApiTags).breaking.length === 0);
  const openApiMoreTags = clone(openApiTags);
  openApiMoreTags.tags.push({ name: 'billing' });
  check('adding a tag entry is compatible, removing one breaks',
    diffContracts(openApiTags, openApiMoreTags).breaking.length === 0 &&
    kinds(diffContracts(openApiMoreTags, openApiTags))
      .includes('unhandled-surface-change'));
  const openApiPaths = clone(openApi);
  openApiPaths.paths = { '/orders': {} };
  check('OpenAPI paths change stays breaking',
    kinds(diffContracts(openApi, openApiPaths))
      .includes('unhandled-surface-change'));
  const report = diffContracts(base, required);
  check('breaking changes emit design findings',
    report.findings.length === report.breaking.length &&
    report.findings.every((f) => f.kind === 'design' &&
      f.axis === 'contract-compatibility'));
  const failed = checks.filter((c) => !c.ok);
  return { ok: failed.length === 0, checks };
}

const USAGE = 'usage: contract-diff.js --old <old.json> ' +
  '--new <new.json> [--json] [--report-only] [--allow-empty] ' +
  '| --self-test';

function main(argv) {
  // Unknown flags are usage-only: never echo flag text (it may
  // be secret-shaped; cliGate's duplicate error names the flag).
  const knownFlags = new Set(['--old', '--new', '--json',
    '--report-only', '--allow-empty', '--self-test', '--help']);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const name = arg.split('=')[0];
    if (!knownFlags.has(name)) {
      console.error(USAGE);
      return 64;
    }
    if (!arg.includes('=') && ['--old', '--new'].includes(name)) {
      if (argv[i + 1] !== undefined && argv[i + 1].startsWith('--')) {
        console.error(USAGE);
        return 64;
      }
      i += 1;
    }
  }
  const gated = cliGate(argv, {
    valueFlags: ['--old', '--new'],
    boolFlags: ['--json', '--report-only', '--allow-empty'],
  }, USAGE);
  if (gated.exitCode !== undefined) return gated.exitCode;
  argv = gated.args;
  const positional = [];
  let oldFile = null;
  let newFile = null;
  let json = false;
  let reportOnly = false;
  let allowEmpty = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--self-test' && argv.length === 1) {
      const result = selfTest();
      console.log(JSON.stringify(result, null, 2));
      return result.ok ? 0 : 1;
    } else if (arg === '--json') json = true;
    else if (arg === '--report-only') reportOnly = true;
    else if (arg === '--allow-empty') allowEmpty = true;
    else if (arg === '--old' || arg === '--new') {
      if (arg === '--old') oldFile = argv[i + 1];
      else newFile = argv[i + 1];
      i += 1;
    } else if (arg.startsWith('--')) {
      console.error(USAGE);
      return 64;
    } else positional.push(arg);
  }
  if (positional.length > 0 && (oldFile || newFile)) {
    // Extra positionals beside --old/--new were silently ignored.
    console.error(USAGE);
    return 64;
  }
  if (!oldFile && positional.length === 2) {
    [oldFile, newFile] = positional;
  }
  if (!oldFile || !newFile ||
      (positional.length !== 0 && positional.length !== 2)) {
    console.error(USAGE);
    return 64;
  }
  try {
    const report = diffContracts(
      loadSnapshot(oldFile), loadSnapshot(newFile), { allowEmpty });
    console.log(json ? JSON.stringify(report, null, 2) : renderText(report));
    if (!report.complete) return 10;
    if (report.breaking.length > 0 && !reportOnly) return 1;
    return 0;
  } catch (error) {
    if (error instanceof Invalid) {
      console.error('contract-diff: invalid: ' + error.message);
      return 64;
    }
    throw error;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = {
  diffContracts, loadSnapshot, normalize, renderText, canonical,
  selfTest, Invalid, main,
};
