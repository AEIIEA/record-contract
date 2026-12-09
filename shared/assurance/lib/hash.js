'use strict';
// Hashing and the checksum manifest (assurance/PORTABLE_BUNDLE_V0_1.md §2, §6.1
// check 1). The one algorithm is SHA-256; the one manifest format is
// sha256sum's own ("<hex><two spaces><path>"), so `sha256sum -c
// checksums.sha256` runs on a bundle as it is, with no software of ours.
const crypto = require('node:crypto');

const CHECKSUMS_FILE = 'checksums.sha256';

function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

// The archive's own form of a commitment: "sha256:" + 64 lowercase hex.
function sha256Prefixed(bytes) {
  return `sha256:${sha256Hex(bytes)}`;
}

// Build checksums.sha256 over a map of path -> bytes: every file except
// the manifest itself, one line each, sorted by path (code-unit order, so
// the output is the same on every machine). A path with a line break, a
// control character or a backslash is refused: sha256sum would write it in
// its escaped form, which no reader of the list reads (the spec's G24, the
// core sitting, step 2).
function buildChecksums(files) {
  for (const p of files.keys()) {
    if (/[\x00-\x1f\x7f\\]/.test(p)) throw new Error(`a path in a checksum list cannot hold a line break, a control character or a backslash: ${JSON.stringify(p)}`);
  }
  const lines = [...files.keys()]
    .filter((p) => p !== CHECKSUMS_FILE)
    .sort()
    .map((p) => `${sha256Hex(files.get(p))}  ${p}`);
  return Buffer.from(lines.join('\n') + '\n', 'utf8');
}

// Parse a checksums file as the writer writes it (§6.2): one line per file,
// sorted by path in code-unit order, no path twice, every line ended by LF,
// so two verifiers cannot disagree on a list one of them would refuse (the
// spec's G26, the core sitting, step 2). Accepts sha256sum's text (" ") and
// binary ("*") markers. Throws on anything else.
function parseChecksums(text) {
  const s = String(text);
  if (s === '') throw new Error('the checksum list is empty');
  if (!s.endsWith('\n')) throw new Error('the checksum list does not end with a line break');
  const entries = [];
  for (const raw of s.slice(0, -1).split('\n')) {
    const m = /^([0-9a-f]{64}) [ *](.+)$/.exec(raw);
    if (!m) throw new Error(`malformed checksum line: ${JSON.stringify(raw)}`);
    const prev = entries.length ? entries[entries.length - 1].path : null;
    if (prev !== null && !(prev < m[2])) throw new Error(prev === m[2] ? `\`${m[2]}\` is named twice` : `the lines are not sorted by path: \`${m[2]}\` after \`${prev}\``);
    entries.push({ hex: m[1], path: m[2] });
  }
  return entries;
}

module.exports = { CHECKSUMS_FILE, sha256Hex, sha256Prefixed, buildChecksums, parseChecksums };
