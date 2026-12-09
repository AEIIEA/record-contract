'use strict';
// The JSON files of a bundle, read as the contract reads them, strictly (the core sitting, step 2):
// - where the contract means an object, a value that parses and is not one (an array, null, a
//   number, a string, true) is refused as not an object, so each file's own check names it, never
//   an accident of the code further on (the spec's G30: an array passed as an object, and null
//   ended a check in check_threw);
// - bytes that are not UTF-8 are refused, never decoded with U+FFFD in their place, and so is an
//   object that names a member twice, never read as its last value (G10, decided strict on
//   28 Oct, as F-29 did for framework records: two readers in two languages agree on what a file
//   says only if neither has to guess).
// No file, no clock; the same in Node and in a page.

const NOT_OBJECT = 'is not a JSON object';
const NOT_UTF8 = 'is not valid UTF-8';

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

// The text of these bytes, or a refusal when they are not UTF-8. A byte-order mark is kept as the
// character it is, so JSON refuses it as before (conformance-v0.1's n52).
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
function decodeUtf8(bytes) {
  try { return UTF8.decode(bytes); } catch { throw new Error(NOT_UTF8); }
}

// The first member name written twice in one object of this JSON text, or null. The text has
// already parsed, so the scan follows only strings and brackets; names are compared as JSON reads
// them, escapes undone.
function repeatedMember(text) {
  const stack = [];
  let name = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      const top = stack[stack.length - 1];
      if (name && top) {
        const n = JSON.parse(text.slice(i, j + 1));
        if (top.has(n)) return n;
        top.add(n);
      }
      name = false;
      i = j;
    } else if (c === '{') { stack.push(new Set()); name = true; }
    else if (c === '[') stack.push(null);
    else if (c === '}' || c === ']') { stack.pop(); name = false; }
    else if (c === ',') name = stack[stack.length - 1] instanceof Set;
  }
  return null;
}

// The object in these bytes (or this text, already decoded); throws when they are not UTF-8, do
// not parse, parse to anything else, or name a member twice.
function parseObject(bytes) {
  const text = typeof bytes === 'string' ? bytes : decodeUtf8(bytes);
  const value = JSON.parse(text);
  if (!isPlainObject(value)) throw new Error(NOT_OBJECT);
  const twice = repeatedMember(text);
  if (twice !== null) throw new Error(`names the member ${JSON.stringify(twice)} twice in one object`);
  return value;
}

// A refusal as a sentence's end: this module's own words as they are, a parser's after "does not
// parse".
function said(error) {
  return /^(is |names )/.test(error) ? error : `does not parse: ${error}`;
}

// The same, as { value, error }: error 'absent' when there are no bytes, NOT_OBJECT when they parse
// to something else, the parser's message when they do not parse.
function readObject(bytes) {
  if (bytes === undefined || bytes === null) return { value: null, error: 'absent' };
  try { return { value: parseObject(bytes), error: null }; } catch (e) { return { value: null, error: e.message }; }
}

module.exports = { NOT_OBJECT, NOT_UTF8, isPlainObject, decodeUtf8, repeatedMember, parseObject, readObject, said };
