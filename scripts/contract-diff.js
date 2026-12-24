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
// auth scope. A breaking change is not automatically wrong; it needs
// a recorded versioning, deprecation, or shim decision, so each one
// is also emitted as a kind:"design" finding (axis
// contract-compatibility) for the design baseline/verifier flow.
//
// This is deliberately not an OpenAPI differ. For OpenAPI documents,
// run oasdiff (or an equivalent) externally in the target repo's CI;
// Loupe never vendors or bundles it.
//
// Exit codes: 0 no breaking change (or --report-only), 1 breaking
// change, 10 incomplete (zero items inspected, or one side empty
// without --allow-empty), 64 invalid usage/input. Zero dependencies.

const fs = require('node:fs');
const { CONTROL_OR_BIDI, isPlainObject, cliGate } = require('./lib');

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

function summarizeList(values) {
  const shown = values.slice(0, 10).join(', ');
  const suffix = values.length > 10
    ? ', … (' + values.length + ' total)' : '';
  const text = shown + suffix;
  return text.length > 500 ? text.slice(0, 497) + '...' : text;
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

// Normalize a snapshot into {tools: Map, schemas: Map, kind}.
// Accepted shapes: MCP manifest {tools:[...]} (optionally nested
// under result), a bare tool array, {schemas|definitions|$defs:
// {Name: schema}}, {components:{schemas:{...}}}, or one bare JSON
// Schema (treated as a request/input-shaped contract; see docs).
function normalize(doc, label) {
  const tools = new Map();
  const schemas = new Map();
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
      schemas.set(name, schema);
    }
  };
  if (Array.isArray(doc)) {
    kind = 'mcp-tools';
    doc.forEach(addTool);
  } else if (isPlainObject(doc)) {
    const manifest = Array.isArray(doc.tools) ? doc
      : (isPlainObject(doc.result) && Array.isArray(doc.result.tools)
        ? doc.result : null);
    if (manifest) {
      kind = 'mcp-tools';
      manifest.tools.forEach(addTool);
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
    if (!kind) {
      const schemaKeys = ['type', 'properties', 'required', 'enum', 'const',
        '$ref', 'items', 'allOf', 'anyOf', 'oneOf', 'additionalProperties'];
      if (schemaKeys.some((k) => k in doc)) {
        kind = 'json-schema';
        schemas.set('(root)', doc);
      }
    }
  }
  if (!kind) {
    throw new Invalid(label + ': unrecognized snapshot shape; expected ' +
      'an MCP tool manifest ({tools:[...]}), a schema map ' +
      '({schemas:{...}}), or a bare JSON Schema');
  }
  return { tools, schemas, kind };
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
    doc = JSON.parse(fs.readFileSync(file, 'utf8'));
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

function typeSet(schema) {
  if (schema.type === undefined) return null;
  const types = Array.isArray(schema.type) ? schema.type : [schema.type];
  return new Set(types.filter((t) => typeof t === 'string'));
}

function enumValues(schema) {
  if (Array.isArray(schema.enum)) return schema.enum.map(canonical);
  if ('const' in schema) return [canonical(schema.const)];
  return null;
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
  if (canonical(oldObj) === canonical(newObj)) return;

  if (oldObj.$ref !== newObj.$ref) {
    push(changes, 'breaking', 'ref-changed', path,
      '$ref changed from ' + short(oldObj.$ref) + ' to ' +
      short(newObj.$ref) + '; compatibility cannot be proven from the snapshot');
    return;
  }
  for (const key of ['allOf', 'anyOf', 'oneOf', 'not']) {
    if (canonical(oldObj[key]) !== canonical(newObj[key])) {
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
  const unhandled = [...new Set([...Object.keys(oldObj),
    ...Object.keys(newObj)])]
    .filter((key) => !HANDLED_SCHEMA_KEYS.has(key) &&
      canonical(oldObj[key]) !== canonical(newObj[key]));
  if (unhandled.length > 0) {
    push(changes, 'breaking', 'unhandled-schema-change', path,
      'schema keyword(s) changed that this differ cannot prove ' +
      'compatible: ' + unhandled.join(', '));
  }

  // Type set, with integer as a subset of number.
  const oldTypes = typeSet(oldObj);
  const newTypes = typeSet(newObj);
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
      } else {
        if (removed.length) {
          push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
            'type-narrowed', path,
            'type(s) removed: ' + removed.join(', '));
        }
        if (added.length) {
          push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
            'type-widened', path, 'type(s) added: ' + added.join(', '));
        }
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

  // Enum / const.
  const oldEnum = enumValues(oldObj);
  const newEnum = enumValues(newObj);
  if (oldEnum && newEnum) {
    const removed = oldEnum.filter((v) => !newEnum.includes(v));
    const added = newEnum.filter((v) => !oldEnum.includes(v));
    if (removed.length) {
      push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
        'enum-narrowed', path,
        'enum value(s) removed: ' + summarizeList(removed));
    }
    if (added.length) {
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        'enum-widened', path,
        'enum value(s) added: ' + summarizeList(added));
    }
  } else if (!oldEnum && newEnum) {
    push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
      'enum-narrowed', path,
      'enum constraint added: ' + summarizeList(newEnum));
  } else if (oldEnum && !newEnum) {
    push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
      'enum-widened', path, 'enum constraint removed');
  }

  // Defaults: any change silently changes behaviour for clients that
  // omit the field, so added/removed/changed all need a decision.
  if (canonical(oldObj.default) !== canonical(newObj.default) ||
      ('default' in oldObj) !== ('default' in newObj)) {
    push(changes, 'breaking', 'default-changed', path,
      'default changed from ' +
      ('default' in oldObj ? short(oldObj.default) : '(none)') + ' to ' +
      ('default' in newObj ? short(newObj.default) : '(none)'));
  }

  // Format / pattern: a stronger guarantee on output is compatible,
  // a weaker one breaks parsers; on input the reverse.
  for (const key of ['format', 'pattern']) {
    if (oldObj[key] === newObj[key]) continue;
    if (oldObj[key] !== undefined && newObj[key] !== undefined) {
      push(changes, 'breaking', key + '-changed', path,
        key + ' changed from ' + short(oldObj[key]) + ' to ' + short(newObj[key]));
    } else if (newObj[key] !== undefined) {
      push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
        key + '-added', path, key + ' constraint added: ' + short(newObj[key]));
    } else {
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        key + '-removed', path, key + ' constraint removed');
    }
  }

  for (const key of [...LOWER_BOUNDS, ...UPPER_BOUNDS]) {
    const o = oldObj[key];
    const n = newObj[key];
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
  if (Boolean(oldObj.uniqueItems) !== Boolean(newObj.uniqueItems)) {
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
  if (typeof oldObj.description === 'string' &&
      typeof newObj.description === 'string' &&
      oldObj.description !== newObj.description) {
    push(changes, 'compatible', 'description-changed', path,
      'description changed (wording only; verify semantics did not move)');
  }

  // Object shape.
  const oldProps = isPlainObject(oldObj.properties) ? oldObj.properties : {};
  const newProps = isPlainObject(newObj.properties) ? newObj.properties : {};
  const oldRequired = new Set(Array.isArray(oldObj.required)
    ? oldObj.required.filter((r) => typeof r === 'string') : []);
  const newRequired = new Set(Array.isArray(newObj.required)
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
  for (const removed of removedProps) {
    if (renamedFrom.has(removed)) continue;
    push(changes, 'breaking', 'field-removed', path + '.' + removed,
      direction === 'output'
        ? 'output field removed; clients reading it break'
        : 'input field removed; clients sending it break or are silently ignored');
  }
  for (const added of addedProps) {
    if (renamedTo.has(added)) continue;
    if (direction !== 'output' && newRequired.has(added)) {
      push(changes, 'breaking', 'newly-required-input', path + '.' + added,
        'new required input field; existing clients do not send it');
    } else {
      push(changes, 'compatible', 'field-added', path + '.' + added,
        direction === 'output'
          ? 'output field added; tolerant readers are unaffected'
          : 'optional input field added');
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
  // Required names with no declared property still bind clients.
  for (const name of newRequired) {
    if (!oldRequired.has(name) && !Object.hasOwn(newProps, name) &&
        !Object.hasOwn(oldProps, name) && direction !== 'output') {
      push(changes, 'breaking', 'newly-required-input', path + '.' + name,
        'new required input (no declared property schema)');
    }
  }

  const oldAdditional = oldObj.additionalProperties;
  const newAdditional = newObj.additionalProperties;
  if (canonical(oldAdditional) !== canonical(newAdditional)) {
    if (newAdditional === false && oldAdditional !== false) {
      push(changes, direction === 'output' ? 'compatible' : 'breaking',
        'additional-properties-closed', path,
        'additionalProperties closed; clients sending extra fields are rejected');
    } else if (oldAdditional === false && newAdditional !== false) {
      // Opening additionalProperties widens what may appear: on
      // output that breaks strict readers, like any widening.
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        'additional-properties-opened', path,
        direction === 'output'
          ? 'additionalProperties opened on output; responses may ' +
            'now carry undeclared fields strict readers reject'
          : 'additionalProperties opened');
    } else if (isPlainObject(oldAdditional) && isPlainObject(newAdditional)) {
      diffSchema(oldAdditional, newAdditional,
        path + '.*', direction, changes, depth + 1);
    } else {
      push(changes, 'breaking', 'additional-properties-changed', path,
        'additionalProperties changed from ' + short(oldAdditional) +
        ' to ' + short(newAdditional));
    }
  }

  if (oldObj.items !== undefined || newObj.items !== undefined) {
    if (oldObj.items === undefined) {
      push(changes, narrowedBreaks(direction) ? 'breaking' : 'compatible',
        'items-constraint-added', path + '[]', 'array item schema added');
    } else if (newObj.items === undefined) {
      push(changes, widenedBreaks(direction) ? 'breaking' : 'compatible',
        'items-constraint-removed', path + '[]', 'array item schema removed');
    } else {
      diffSchema(oldObj.items, newObj.items,
        path + '[]', direction, changes, depth + 1);
    }
  }
  if (isPlainObject(oldObj.propertyNames) ||
      isPlainObject(newObj.propertyNames)) {
    if (canonical(oldObj.propertyNames) !== canonical(newObj.propertyNames)) {
      push(changes, 'breaking', 'property-names-changed', path,
        'propertyNames constraint changed; compatibility cannot be ' +
        'proven from the snapshot');
    }
  }
}

function errorCodes(tool) {
  const raw = tool.errors !== undefined ? tool.errors : tool['x-errors'];
  if (!Array.isArray(raw)) return null;
  return raw.map((entry) => isPlainObject(entry)
    ? String(entry.code !== undefined ? entry.code : canonical(entry))
    : String(entry)).sort();
}

function authScopes(tool) {
  const raw = tool.scopes !== undefined ? tool.scopes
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
  const oldInput = oldTool.inputSchema ?? oldTool.input_schema ??
    oldTool.parameters ?? {};
  const newInput = newTool.inputSchema ?? newTool.input_schema ??
    newTool.parameters ?? {};
  diffSchema(oldInput, newInput, path + '.input', 'input', changes, 0);
  const oldOutput = oldTool.outputSchema ?? oldTool.output_schema;
  const newOutput = newTool.outputSchema ?? newTool.output_schema;
  if (oldOutput !== undefined && newOutput !== undefined) {
    diffSchema(oldOutput, newOutput, path + '.output', 'output', changes, 0);
  } else if (oldOutput !== undefined && newOutput === undefined) {
    push(changes, 'breaking', 'output-schema-removed', path + '.output',
      'output schema removed; clients lose the response contract');
  } else if (oldOutput === undefined && newOutput !== undefined) {
    push(changes, 'compatible', 'output-schema-added', path + '.output',
      'output schema newly declared');
  }
  const oldErrors = errorCodes(oldTool);
  const newErrors = errorCodes(newTool);
  if (canonical(oldErrors) !== canonical(newErrors)) {
    push(changes, 'breaking', 'error-contract-changed', path,
      'error contract changed from ' + short(oldErrors) + ' to ' +
      short(newErrors) + '; clients branching on error codes need a decision');
  }
  const oldScopes = authScopes(oldTool);
  const newScopes = authScopes(newTool);
  const authObjectChanged =
    (isPlainObject(oldTool.auth) || isPlainObject(newTool.auth)) &&
    canonical(oldTool.auth) !== canonical(newTool.auth);
  if (authObjectChanged ||
      (!isPlainObject(oldTool.auth) && !isPlainObject(newTool.auth) &&
       canonical(oldScopes) !== canonical(newScopes))) {
    push(changes, 'breaking', 'auth-scope-changed', path,
      'auth scope changed from ' + short(oldScopes) + ' to ' +
      short(newScopes) + '; existing credentials may stop working ' +
      '(or silently gain reach)');
  }
  const oldAnn = isPlainObject(oldTool.annotations) ? oldTool.annotations : {};
  const newAnn = isPlainObject(newTool.annotations) ? newTool.annotations : {};
  if (Boolean(oldAnn.readOnlyHint) !== Boolean(newAnn.readOnlyHint) ||
      Boolean(oldAnn.destructiveHint) !== Boolean(newAnn.destructiveHint)) {
    push(changes, 'breaking', 'tool-effect-changed', path,
      'readOnly/destructive annotation flipped; clients that auto-approve ' +
      'safe tools need a decision');
  }
  if (typeof oldTool.description === 'string' &&
      typeof newTool.description === 'string' &&
      oldTool.description !== newTool.description) {
    push(changes, 'compatible', 'description-changed', path,
      'tool description changed (wording only; verify semantics did not move)');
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
  if (!oldFile && positional.length === 2) {
    [oldFile, newFile] = positional;
  }
  if (!oldFile || !newFile || positional.length > 2) {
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
