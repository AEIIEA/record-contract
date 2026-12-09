'use strict';
// A bundle's files are held as a Map from each file's path, as text, to its bytes. A file whose name is
// not UTF-8 has no such path: its name is never decoded with U+FFFD in place of a byte that is not
// UTF-8, since the replacement could then equal a path the checksum list does name. Such files are kept
// beside the Map, under its own key, with their names' bytes, so check 1 can say each one is not named
// in checksums.sha256, whose bytes are UTF-8 (G32): checksums_mismatch (stop 5b's outside read; the
// design session, 22 Nov, design branch 20d6db83). The same in Node and in a page.

const NAMES_NOT_UTF8 = Symbol.for('aeiiea.namesNotUtf8');
const fatal = new TextDecoder('utf-8', { fatal: true });

// The name's text, or null when its bytes are not UTF-8.
function nameText(bytes) {
  try { return fatal.decode(bytes); } catch { return null; }
}

// The name as words can show it: each byte that is not printable ASCII written as \xHH.
function shown(bytes) {
  let s = '';
  for (const b of bytes) s += b >= 0x20 && b < 0x7f && b !== 0x5c ? String.fromCharCode(b) : `\\x${b.toString(16).padStart(2, '0').toUpperCase()}`;
  return s;
}

// files, with the names given kept beside it (bytes each); files itself is returned.
function withNamesNotUtf8(files, names) {
  if (names && names.length) Object.defineProperty(files, NAMES_NOT_UTF8, { value: names.map((n) => Uint8Array.from(n)), enumerable: false, configurable: true });
  return files;
}
const namesNotUtf8 = (files) => (files && Array.isArray(files[NAMES_NOT_UTF8]) ? files[NAMES_NOT_UTF8] : []);

module.exports = { NAMES_NOT_UTF8, nameText, shown, withNamesNotUtf8, namesNotUtf8 };
