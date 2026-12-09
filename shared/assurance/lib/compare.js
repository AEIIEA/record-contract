'use strict';
// Structural comparison for the verifier: equality that ignores key order,
// and the first leaf at which two values differ, named by its path, so a
// failure reads "dialogue.models.gemini.requestProfile.reasoning.value
// differs" and not "the models differ".

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

// A value's own member, never one every object inherits ("constructor",
// "toString", "__proto__"): a record naming such a key is read as not having
// it (the spec's G31, the core sitting, step 2).
function own(obj, key) {
  return obj !== null && obj !== undefined && Object.prototype.hasOwnProperty.call(obj, key);
}

function deepEqual(a, b) {
  return firstDiff(a, b) === null;
}

// Returns null when equal, else { path, a, b } for the first differing
// leaf, walking object keys in sorted order so the answer is deterministic.
// `path` is dotted, with array indices in brackets; the root is ''.
function firstDiff(a, b, path = '') {
  if (a === b) return null;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return { path: `${path}.length`.replace(/^\./, ''), a: a.length, b: b.length };
    for (let i = 0; i < a.length; i++) {
      const d = firstDiff(a[i], b[i], `${path}[${i}]`);
      if (d) return d;
    }
    return null;
  }
  if (isObject(a) && isObject(b)) {
    const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
    for (const k of keys) {
      const sub = path ? `${path}.${k}` : k;
      if (!own(a, k)) return { path: sub, a: undefined, b: b[k] };
      if (!own(b, k)) return { path: sub, a: a[k], b: undefined };
      const d = firstDiff(a[k], b[k], sub);
      if (d) return d;
    }
    return null;
  }
  // Two numbers that are both NaN count as equal; nothing else does.
  if (typeof a === 'number' && typeof b === 'number' && Number.isNaN(a) && Number.isNaN(b)) return null;
  return { path, a, b };
}

// Read a dotted path ("a.b[0].c") from an object, its own members only;
// undefined when absent.
function getPath(obj, path) {
  if (!path) return obj;
  const parts = path.replace(/\[(\d+)\]/g, '.$1').split('.').filter((p) => p !== '');
  let cur = obj;
  for (const p of parts) {
    if (!own(cur, p)) return undefined;
    cur = cur[p];
  }
  return cur;
}

// A value as a failure message shows it: JSON, with undefined spelled out.
function show(v) {
  return v === undefined ? 'absent' : JSON.stringify(v);
}

// Every place two values differ, at the leaves, in path order: [{ path, a, b }], empty when equal.
function allDiffs(a, b, path = '') {
  if (a === b) return [];
  if (Array.isArray(a) && Array.isArray(b) && a.length === b.length) return a.flatMap((x, i) => allDiffs(x, b[i], `${path}[${i}]`));
  if (isObject(a) && isObject(b)) {
    return [...new Set([...Object.keys(a), ...Object.keys(b)])].sort().flatMap((k) => {
      const sub = path ? `${path}.${k}` : k;
      if (!own(a, k)) return [{ path: sub, a: undefined, b: b[k] }];
      if (!own(b, k)) return [{ path: sub, a: a[k], b: undefined }];
      return allDiffs(a[k], b[k], sub);
    });
  }
  return firstDiff(a, b, path) ? [{ path: path.replace(/^\./, ''), a, b }] : [];
}

module.exports = { deepEqual, firstDiff, allDiffs, getPath, show, isObject, own };
