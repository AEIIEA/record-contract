'use strict';
// The small JSON Schema evaluator: each keyword it claims, and its refusal
// of any other (PORTABLE_BUNDLE_V0_1.md §6.1 check 7).
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { validate, keywordsUsed, SUPPORTED_KEYWORDS } = require('../lib/json-schema-subset');

const first = (schema, value) => validate(schema, value).errors[0];

describe('the JSON Schema subset evaluator', () => {
  it('type, including integer against number', () => {
    assert.equal(validate({ type: 'string' }, 'a').ok, true);
    assert.equal(first({ type: 'string' }, 1).keyword, 'type');
    assert.equal(validate({ type: 'integer' }, 1).ok, true);
    assert.equal(validate({ type: 'integer' }, 1.5).ok, false);
    assert.equal(validate({ type: 'number' }, 1).ok, true, 'an integer is a number');
    assert.equal(validate({ type: ['string', 'null'] }, null).ok, true);
    assert.equal(validate({ type: 'object' }, []).ok, false, 'an array is not an object');
    assert.equal(validate({ type: 'array' }, {}).ok, false);
  });
  it('required and properties, with paths', () => {
    const s = { type: 'object', required: ['a'], properties: { a: { type: 'string' }, b: { type: 'integer' } } };
    assert.equal(validate(s, { a: 'x' }).ok, true);
    assert.deepEqual(first(s, {}), { path: '$.a', keyword: 'required', message: 'is required and absent' });
    assert.equal(first(s, { a: 'x', b: 'y' }).path, '$.b');
    assert.equal(validate(s, { a: 'x', extra: 1 }).ok, true, 'additional properties are allowed unless forbidden');
  });
  it('additionalProperties false names the stray key', () => {
    const s = { type: 'object', properties: { a: {} }, additionalProperties: false };
    assert.equal(validate(s, { a: 1 }).ok, true);
    assert.deepEqual(first(s, { a: 1, z: 2 }), { path: '$.z', keyword: 'additionalProperties', message: 'is not allowed here' });
  });
  it('enum and const, by structural equality', () => {
    assert.equal(validate({ enum: ['x', 'y'] }, 'y').ok, true);
    assert.equal(first({ enum: ['x', 'y'] }, 'z').keyword, 'enum');
    assert.equal(validate({ const: { a: [1] } }, { a: [1] }).ok, true);
    assert.equal(first({ const: 'synthetic' }, 'organic').message, 'expected "synthetic", got "organic"');
  });
  it('pattern, minLength and maxLength on strings only', () => {
    assert.equal(validate({ pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$' }, '1.3.0').ok, true);
    assert.equal(first({ pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$' }, '1.3').keyword, 'pattern');
    assert.equal(first({ minLength: 1 }, '').keyword, 'minLength');
    assert.equal(first({ maxLength: 2 }, 'abc').keyword, 'maxLength');
    assert.equal(validate({ minLength: 1 }, 5).ok, true, 'string keywords ignore non-strings');
  });
  it('minItems on arrays only (stop 4: a reading links to at least one receipt)', () => {
    assert.equal(validate({ type: 'array', minItems: 1 }, ['a']).ok, true);
    assert.deepEqual(first({ type: 'array', minItems: 1 }, []), { path: '$', keyword: 'minItems', message: 'fewer than 1 item' });
    assert.equal(first({ minItems: 2 }, [1]).message, 'fewer than 2 items');
    assert.equal(validate({ minItems: 1 }, 'not an array').ok, true, 'array keywords ignore non-arrays');
  });
  it('items applies the schema to every element with an index in the path', () => {
    const s = { type: 'array', items: { type: 'string' } };
    assert.equal(validate(s, ['a', 'b']).ok, true);
    assert.equal(first(s, ['a', 2]).path, '$[1]');
  });
  it('allOf and if/then/else', () => {
    const s = {
      type: 'object',
      allOf: [
        { if: { properties: { source: { const: 'symposium' } }, required: ['source'] }, then: { properties: { origin: { const: 'synthetic' } } } },
      ],
    };
    assert.equal(validate(s, { source: 'symposium', origin: 'synthetic' }).ok, true);
    assert.equal(validate(s, { source: 'crawler', origin: 'organic' }).ok, true, 'an unknown source is not constrained');
    const err = first(s, { source: 'symposium', origin: 'organic' });
    assert.equal(err.path, '$.origin');
    assert.equal(err.keyword, 'const');
    const withElse = { if: { const: 1 }, then: { type: 'integer' }, else: { type: 'string' } };
    assert.equal(validate(withElse, 1).ok, true);
    assert.equal(validate(withElse, 'x').ok, true);
    assert.equal(validate(withElse, 2).ok, false);
  });
  it('a schema that is true accepts anything and one that is false accepts nothing', () => {
    assert.equal(validate(true, { any: 'thing' }).ok, true);
    assert.equal(validate(false, 1).ok, false);
  });
  // Every keyword the evaluator lists is one it enforces (the design session, 14 Nov): each listed rule
  // is shown failing a value that breaks it, and passing once that keyword alone is taken out, so a
  // keyword added to the list without its code fails here. With the refusal below, and schemas.test.js
  // holding every published schema to the list, a schema can never state a rule the checker skips.
  it('every keyword it lists is one it enforces: each fails a value that breaks it, and the same schema without it passes; annotations alone are ignored', () => {
    const ANNOTATIONS = ['$schema', '$id', '$comment', 'title', 'description', 'examples'];
    const CASES = {
      type: [{ type: 'string' }, 1, 'type'],
      required: [{ required: ['a'] }, {}, 'required'],
      properties: [{ properties: { a: { type: 'string' } } }, { a: 1 }, 'type'],
      additionalProperties: [{ properties: {}, additionalProperties: false }, { z: 1 }, 'additionalProperties'],
      enum: [{ enum: ['x'] }, 'y', 'enum'],
      const: [{ const: 'x' }, 'y', 'const'],
      pattern: [{ pattern: '^a$' }, 'b', 'pattern'],
      minLength: [{ minLength: 2 }, 'a', 'minLength'],
      maxLength: [{ maxLength: 1 }, 'ab', 'maxLength'],
      items: [{ items: { type: 'string' } }, [1], 'type'],
      minItems: [{ minItems: 1 }, [], 'minItems'],
      allOf: [{ allOf: [{ type: 'string' }] }, 1, 'type'],
      if: [{ if: { const: 1 }, then: { const: 2 } }, 1, 'const'],
      then: [{ if: { const: 1 }, then: { const: 2 } }, 1, 'const'],
      else: [{ if: { const: 1 }, else: { const: 2 } }, 3, 'const'],
    };
    const evaluated = SUPPORTED_KEYWORDS.filter((k) => !ANNOTATIONS.includes(k));
    assert.deepEqual([...evaluated].sort(), Object.keys(CASES).sort(), 'every keyword the evaluator lists has its case here, and nothing else');
    for (const [k, [schema, bad, code]] of Object.entries(CASES)) {
      assert.equal(first(schema, bad) && first(schema, bad).keyword, code, `${k}: a value that breaks it fails`);
      const { [k]: _, ...without } = schema;
      assert.equal(validate(without, bad).ok, true, `${k}: taken out, the same value passes`);
    }
    for (const k of ANNOTATIONS) assert.equal(validate({ [k]: 'anything' }, 42).ok, true, `${k}: an annotation, never a rule`);
  });
  it('refuses a keyword outside the set, so an unsupported rule is never a silent pass', () => {
    assert.throws(() => validate({ oneOf: [{ type: 'string' }] }, 'a'), /unsupported JSON Schema keyword "oneOf"/);
    assert.throws(() => validate({ type: 'object', properties: { a: { format: 'date-time' } } }, { a: 'x' }), /"format"/);
    assert.ok(SUPPORTED_KEYWORDS.includes('if') && SUPPORTED_KEYWORDS.includes('title'));
  });
  it('keywordsUsed walks properties, items, allOf and the conditionals', () => {
    const s = { title: 't', type: 'object', properties: { a: { items: { pattern: 'x' } } }, allOf: [{ if: { const: 1 }, then: { minLength: 1 } }] };
    assert.deepEqual([...keywordsUsed(s)].sort(), ['allOf', 'const', 'if', 'items', 'minLength', 'pattern', 'properties', 'then', 'title', 'type']);
  });
});
