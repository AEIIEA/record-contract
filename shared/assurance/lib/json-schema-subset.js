'use strict';
// A deliberately small JSON Schema evaluator (assurance/PORTABLE_BUNDLE_V0_1.md
// §6.1 check 7). The two schemas a bundle carries are ours and tiny; applying
// them with no network and no dependency means evaluating exactly the
// keywords they use and refusing any other, so that a full JSON Schema
// 2020-12 validator run by an outsider on the same schema gives the same
// answer. A schema that uses a keyword outside this set is an error here,
// never a silent pass; shared/assurance/test/schemas.test.js holds the
// carried schemas to the set.
//
// Keywords evaluated: type, required, properties, additionalProperties
// (boolean), enum, const, pattern, minLength, maxLength, items, minItems,
// allOf, if / then / else. Annotations ignored: $schema, $id, $comment,
// title, description, examples. minItems since stop 4 (a reading links to at
// least one receipt; the design session, 14 Nov): no schema published before
// it uses it, so none reads otherwise.

const { deepEqual } = require('./compare');

const EVALUATED = Object.freeze([
  'type', 'required', 'properties', 'additionalProperties', 'enum', 'const',
  'pattern', 'minLength', 'maxLength', 'items', 'minItems', 'allOf', 'if', 'then', 'else',
]);
const ANNOTATIONS = Object.freeze(['$schema', '$id', '$comment', 'title', 'description', 'examples']);
const SUPPORTED_KEYWORDS = Object.freeze([...EVALUATED, ...ANNOTATIONS]);

function typeOf(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (typeof v === 'number') return Number.isInteger(v) ? 'integer' : 'number';
  return typeof v;
}

function matchesType(v, t) {
  const actual = typeOf(v);
  if (t === 'number') return actual === 'number' || actual === 'integer';
  return actual === t;
}

// Every keyword a schema (and its subschemas) uses, for the keyword test.
function keywordsUsed(schema, out = new Set()) {
  if (schema === true || schema === false) return out;
  for (const k of Object.keys(schema)) {
    out.add(k);
    const v = schema[k];
    if (k === 'properties') for (const p of Object.keys(v)) keywordsUsed(v[p], out);
    else if (k === 'items' || k === 'if' || k === 'then' || k === 'else' || k === 'additionalProperties') {
      if (typeof v === 'object') keywordsUsed(v, out);
    } else if (k === 'allOf') for (const s of v) keywordsUsed(s, out);
  }
  return out;
}

function evaluate(schema, value, path, errors) {
  if (schema === true) return;
  if (schema === false) { errors.push({ path, keyword: 'false', message: 'no value is allowed here' }); return; }
  for (const k of Object.keys(schema)) {
    if (!SUPPORTED_KEYWORDS.includes(k)) throw new Error(`unsupported JSON Schema keyword "${k}" at ${path}`);
  }
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => matchesType(value, t))) {
      errors.push({ path, keyword: 'type', message: `expected ${types.join(' or ')}, got ${typeOf(value)}` });
      return; // the other keywords assume the type
    }
  }
  if (schema.const !== undefined && !deepEqual(value, schema.const)) {
    errors.push({ path, keyword: 'const', message: `expected ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}` });
  }
  if (schema.enum !== undefined && !schema.enum.some((e) => deepEqual(e, value))) {
    errors.push({ path, keyword: 'enum', message: `${JSON.stringify(value)} is not one of ${JSON.stringify(schema.enum)}` });
  }
  if (typeof value === 'string') {
    if (schema.minLength !== undefined && [...value].length < schema.minLength) {
      errors.push({ path, keyword: 'minLength', message: `shorter than ${schema.minLength}` });
    }
    if (schema.maxLength !== undefined && [...value].length > schema.maxLength) {
      errors.push({ path, keyword: 'maxLength', message: `longer than ${schema.maxLength}` });
    }
    if (schema.pattern !== undefined && !new RegExp(schema.pattern, 'u').test(value)) {
      errors.push({ path, keyword: 'pattern', message: `${JSON.stringify(value)} does not match ${schema.pattern}` });
    }
  }
  if (typeOf(value) === 'object') {
    for (const r of schema.required || []) {
      if (!(r in value)) errors.push({ path: `${path}.${r}`, keyword: 'required', message: 'is required and absent' });
    }
    if (schema.properties) {
      for (const p of Object.keys(schema.properties)) {
        if (p in value) evaluate(schema.properties[p], value[p], `${path}.${p}`, errors);
      }
    }
    if (schema.additionalProperties === false) {
      for (const p of Object.keys(value)) {
        if (!schema.properties || !(p in schema.properties)) {
          errors.push({ path: `${path}.${p}`, keyword: 'additionalProperties', message: 'is not allowed here' });
        }
      }
    } else if (typeof schema.additionalProperties === 'object') {
      for (const p of Object.keys(value)) {
        if (!schema.properties || !(p in schema.properties)) evaluate(schema.additionalProperties, value[p], `${path}.${p}`, errors);
      }
    }
  }
  if (Array.isArray(value) && schema.minItems !== undefined && value.length < schema.minItems) {
    errors.push({ path, keyword: 'minItems', message: `fewer than ${schema.minItems} item${schema.minItems === 1 ? '' : 's'}` });
  }
  if (Array.isArray(value) && schema.items !== undefined) {
    value.forEach((item, i) => evaluate(schema.items, item, `${path}[${i}]`, errors));
  }
  if (schema.allOf) for (const s of schema.allOf) evaluate(s, value, path, errors);
  if (schema.if !== undefined) {
    const trial = [];
    evaluate(schema.if, value, path, trial);
    if (trial.length === 0) { if (schema.then !== undefined) evaluate(schema.then, value, path, errors); }
    else if (schema.else !== undefined) evaluate(schema.else, value, path, errors);
  }
}

// validate(schema, value) -> { ok, errors: [{ path, keyword, message }] }.
// Paths start at "$".
function validate(schema, value) {
  const errors = [];
  evaluate(schema, value, '$', errors);
  return { ok: errors.length === 0, errors };
}

module.exports = { validate, keywordsUsed, SUPPORTED_KEYWORDS, EVALUATED, typeOf };
