'use strict';
// A tar reader with no dependency and no Node, the counterpart of tar.js,
// for the verifier's browser copy (roadmap Phase 1B): the dropped bundle,
// gunzipped by the page, becomes the Map<posix path, bytes> verifyFiles
// takes. Reads what tar.js writes (POSIX ustar, regular files, the ustar
// prefix for a long name) and what a visitor's own `tar` writes around a
// bundle: directory entries (skipped), GNU long names ('L') and pax
// headers ('x', 'g') naming a path. Anything else is refused, never
// guessed. A dropped file is untrusted input (the outside reader,
// 2026-10-13, V-02): the reader stops at LIMITS.entries entries or
// LIMITS.bytes of file data, whichever comes first, with the reason, so a
// crafted archive cannot exhaust the visitor's browser through it. Runs on
// Uint8Array alone, so the same source serves Node and the browser.
//
//   untar(bytes, { maxEntries, maxBytes })   -> Map<path, Uint8Array>; throws on a malformed or oversized archive
//   stripRoot(files)                         -> the same Map with the one top-level folder removed, when every path shares one
//   readArchive(bytes, options)              -> stripRoot(untar(bytes, options))

const BLOCK = 512;
// A bundle is a handful of files well under a megabyte; these are ceilings,
// not expectations.
const LIMITS = Object.freeze({ entries: 512, bytes: 64 * 1024 * 1024 });
const decoder = new TextDecoder('utf-8');
// Names that are not UTF-8, kept beside the Map by their bytes (stop 5b's outside read). The same key
// and rules as lib/names.js, which the verifier reads; written out here because this file needs nothing
// of Node and requires nothing (test/untar.test.js holds the two to one key).
const NAMES_NOT_UTF8 = Symbol.for('aeiiea.namesNotUtf8');
const fatal = new TextDecoder('utf-8', { fatal: true });
const nameText = (b) => { try { return fatal.decode(b); } catch { return null; } };
const shown = (b) => { let t = ''; for (const x of b) t += x >= 0x20 && x < 0x7f && x !== 0x5c ? String.fromCharCode(x) : `\\x${x.toString(16).padStart(2, '0').toUpperCase()}`; return t; };
const withNamesNotUtf8 = (files, names) => { if (names && names.length) Object.defineProperty(files, NAMES_NOT_UTF8, { value: names.map((n) => Uint8Array.from(n)), enumerable: false, configurable: true }); return files; };
const namesNotUtf8 = (files) => (files && Array.isArray(files[NAMES_NOT_UTF8]) ? files[NAMES_NOT_UTF8] : []);
const mb = (n) => `${Math.round(n / 1048576)} MB`;

// A header field's bytes, up to its first NUL.
function rawField(bytes, off, len) {
  let end = off;
  while (end < off + len && bytes[end] !== 0) end++;
  return bytes.subarray(off, end);
}
function field(bytes, off, len) { return decoder.decode(rawField(bytes, off, len)); }
const SLASH = Uint8Array.of(0x2f);
const join = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let i = 0; for (const p of parts) { out.set(p, i); i += p.length; } return out; };
function octal(bytes, off, len) {
  const s = field(bytes, off, len).trim();
  if (s === '') return 0;
  if (!/^[0-7]+$/.test(s)) throw new Error(`a tar header field is not octal: ${JSON.stringify(s)}`);
  return parseInt(s, 8);
}
function isZeroBlock(bytes, off) {
  for (let i = off; i < off + BLOCK; i++) if (bytes[i] !== 0) return false;
  return true;
}
function checksumOk(bytes, off) {
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 32 : bytes[off + i];
  let stated;
  try { stated = octal(bytes, off + 148, 8); } catch { return false; }   // not even an octal field: not a header
  return sum === stated;
}
// pax: "<len> <key>=<value>\n" records; only `path` matters here, its value's bytes as they are.
function paxPath(bytes) {
  let i = 0; let out = null;
  while (i < bytes.length) {
    let j = i;
    while (j < bytes.length && bytes[j] !== 32) j++;
    const len = parseInt(decoder.decode(bytes.subarray(i, j)), 10);
    if (!Number.isFinite(len) || len <= 0) throw new Error('a pax header record has no length');
    const rec = bytes.subarray(j + 1, i + len - 1);
    const eq = rec.indexOf(0x3d);
    if (eq > 0 && decoder.decode(rec.subarray(0, eq)) === 'path') out = rec.subarray(eq + 1);
    i += len;
  }
  return out;
}

function untar(bytes, { maxEntries = LIMITS.entries, maxBytes = LIMITS.bytes } = {}) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('untar: bytes must be a Uint8Array');
  // A name is read as its bytes and decoded strictly once whole: one that is not UTF-8 is kept beside the
  // Map by its bytes (lib/names.js), never decoded with U+FFFD in place of a byte (stop 5b's outside read).
  const files = new Map();
  const odd = []; const oddSeen = new Set();
  let off = 0;
  let entries = 0;
  let total = 0;
  let nextName = null;      // from a GNU 'L' entry or a pax 'x' header, for the next entry only
  let globalName = null;    // from a pax 'g' header
  while (off + BLOCK <= bytes.length) {
    if (isZeroBlock(bytes, off)) {
      // The end: two zero blocks, or one followed by nothing.
      if (off + 2 * BLOCK <= bytes.length && !isZeroBlock(bytes, off + BLOCK)) throw new Error('a zero block inside the archive');
      return withNamesNotUtf8(files, odd);
    }
    if (!checksumOk(bytes, off)) throw new Error(`not a tar header at byte ${off}: the checksum does not match`);
    entries += 1;
    if (entries > maxEntries) throw new Error(`the archive has more than ${maxEntries} entries; a bundle has a handful`);
    const magic = field(bytes, off + 257, 6);
    const size = octal(bytes, off + 124, 12);
    total += size;
    if (total > maxBytes) throw new Error(`the archive's files exceed ${mb(maxBytes)}; a bundle is well under a megabyte`);
    const type = bytes[off + 156] === 0 ? '0' : String.fromCharCode(bytes[off + 156]);
    const dataOff = off + BLOCK;
    const dataEnd = dataOff + size;
    if (dataEnd > bytes.length) throw new Error(`the archive ends inside an entry (${size} bytes declared at byte ${off})`);
    const data = bytes.subarray(dataOff, dataEnd);
    let nameBytes = rawField(bytes, off, 100);
    const prefix = magic === 'ustar' ? rawField(bytes, off + 345, 155) : new Uint8Array(0);
    if (prefix.length) nameBytes = join(prefix, SLASH, nameBytes);
    if (nextName !== null) { nameBytes = nextName; nextName = null; } else if (globalName !== null) nameBytes = globalName;
    const name = shown(nameBytes);
    if (type === 'L') nextName = rawField(data, 0, data.length);
    else if (type === 'x') nextName = paxPath(data);
    else if (type === 'g') globalName = paxPath(data);
    else if (type === '0' || type === '7') {
      if (nameBytes[nameBytes.length - 1] === 0x2f) throw new Error(`a regular file named as a folder: ${name}`);
      const text = nameText(nameBytes);
      if (text === null) {
        if (oddSeen.has(name)) throw new Error(`the archive names ${name} twice`);
        oddSeen.add(name); odd.push(nameBytes);
      } else {
        if (files.has(text)) throw new Error(`the archive names ${text} twice`);
        files.set(text, data);
      }
    } else if (type !== '5') throw new Error(`an entry of a kind this reader does not take (type ${JSON.stringify(type)}): ${name}`);
    off = dataEnd + ((BLOCK - (size % BLOCK)) % BLOCK);
    if (off > bytes.length) throw new Error(`the archive ends inside an entry's padding (after ${name})`);
  }
  if (off !== bytes.length) throw new Error('the archive ends inside a header');
  return withNamesNotUtf8(files, odd);
}

// A bundle travels as one folder (tar.js's `root`); the verifier wants the
// paths inside it. When every path shares one first segment, drop it;
// otherwise return the map as it is.
function stripRoot(files) {
  const paths = [...files.keys()];
  if (paths.length === 0) return files;
  const first = paths[0].split('/')[0];
  if (!first || !paths.every((p) => p.startsWith(`${first}/`))) return files;
  // A name that is not UTF-8 is stripped of the same root only when it starts with it, byte for byte.
  const root = new TextEncoder().encode(`${first}/`);
  const odd = namesNotUtf8(files);
  const under = (n) => n.length > root.length && root.every((b, k) => n[k] === b);
  if (!odd.every(under)) return files;
  const out = new Map();
  for (const [p, b] of files) out.set(p.slice(first.length + 1), b);
  return withNamesNotUtf8(out, odd.map((n) => n.subarray(root.length)));
}

function readArchive(bytes, options) { return stripRoot(untar(bytes, options)); }

module.exports = { untar, stripRoot, readArchive, BLOCK, LIMITS };
