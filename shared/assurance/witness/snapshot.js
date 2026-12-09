'use strict';
// The witness index: an inventory snapshot of the archive's manifests
// (assurance/PLAN-2026-10-14-witness-step-2.md §4a; Stage 1). Pure: takes
// the manifests as given (path, object-version identity, bytes), never
// reads the archive, never touches the network. One line per manifest,
// "<path> <versionId as base64url> sha256:<hex of that version's bytes>",
// sorted by path in code-unit order, newline-terminated, nothing else; the
// snapshot's own SHA-256 is the commitment a witness sees. Deterministic:
// the same inputs give the same bytes on every machine.
//
// A version identity is an opaque label the archive gave (an S3 version
// id: any UTF-8 up to 1,024 bytes, "/" and "+" included, or the literal
// "null" for an object from before versioning); it is carried exactly, in
// a canonical reversible encoding (base64url of its UTF-8 bytes, no
// padding, so no space, newline or ambiguity can enter a line), decoded
// back on parsing, and never ordered (the reader's S1-03).
//
// A read that did not complete refuses to become a snapshot: an entry
// with no bytes, or a manifest whose bytes do not end with the newline
// the adapter writes after every line (a truncated read or object); a
// snapshot is a commitment only to complete manifests (the reader's
// S1-02). A path listed twice refuses; an empty inventory refuses.
const { sha256Hex } = require('../lib/hash');

const MANIFEST_PATH = /^manifest\/[a-z0-9_-]+\/\d{4}-\d{2}-\d{2}\.jsonl$/;
const VERSION_ID_MAX_BYTES = 1024;
const B64URL = /^[A-Za-z0-9_-]+$/;
const LINE = /^(manifest\/[a-z0-9_-]+\/\d{4}-\d{2}-\d{2}\.jsonl) ([A-Za-z0-9_-]+) sha256:([0-9a-f]{64})$/;

class SnapshotError extends Error {
  constructor(code, message) { super(message); this.name = 'SnapshotError'; this.code = code; }
}

const byPath = (a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0);

// The canonical encoding of a version identity: base64url over its exact
// UTF-8 bytes, no padding. Reversible; a round trip is the identity.
function encodeVersionId(id) {
  if (typeof id !== 'string' || id.length === 0) throw new SnapshotError('version_malformed', 'the object-version identity is missing or empty');
  const bytes = Buffer.from(id, 'utf8');
  if (bytes.length > VERSION_ID_MAX_BYTES) throw new SnapshotError('version_malformed', `the object-version identity is longer than ${VERSION_ID_MAX_BYTES} bytes`);
  if (bytes.toString('utf8') !== id) throw new SnapshotError('version_malformed', 'the object-version identity is not valid UTF-8');
  return bytes.toString('base64url');
}

function decodeVersionId(encoded) {
  if (typeof encoded !== 'string' || !B64URL.test(encoded) || encoded.length % 4 === 1) throw new SnapshotError('version_malformed', 'the encoded object-version identity is not base64url');
  const bytes = Buffer.from(encoded, 'base64url');
  if (bytes.toString('base64url') !== encoded) throw new SnapshotError('version_malformed', 'the encoded object-version identity is not canonical');
  if (bytes.length === 0 || bytes.length > VERSION_ID_MAX_BYTES) throw new SnapshotError('version_malformed', 'the object-version identity is empty or too long');
  const id = bytes.toString('utf8');
  // The exact round trip: the decoded string re-encodes to the very bytes (not merely as many), so an invalid sequence, which decodes to a replacement character, is refused (the reader's recheck).
  if (!Buffer.from(id, 'utf8').equals(bytes)) throw new SnapshotError('version_malformed', 'the object-version identity is not valid UTF-8');
  return id;
}

function isComplete(bytes) { return bytes.length === 0 || bytes[bytes.length - 1] === 0x0a; }

// buildSnapshot([{ path, versionId, bytes }]) -> { text, digest, lines: [{ path, versionId, sha256 }], manifests }
function buildSnapshot(entries) {
  if (!Array.isArray(entries)) throw new SnapshotError('entries_not_array', 'the entries must be an array');
  if (entries.length === 0) throw new SnapshotError('empty', 'an inventory of no manifests is not a snapshot');
  const seen = new Set();
  const lines = [];
  entries.forEach((e, i) => {
    if (!e || typeof e !== 'object') throw new SnapshotError('entry_malformed', `entry ${i} is not an object`);
    const { path, versionId, bytes } = e;
    if (typeof path !== 'string' || !MANIFEST_PATH.test(path)) throw new SnapshotError('path_malformed', `entry ${i}: the path is not manifest/<type>/<YYYY-MM-DD>.jsonl`);
    let encoded;
    try { encoded = encodeVersionId(versionId); } catch (err) { throw new SnapshotError('version_malformed', `${path}: ${err.message}`); }
    if (!Buffer.isBuffer(bytes)) throw new SnapshotError('read_incomplete', `${path}: no bytes were read (an interrupted or missing read); a snapshot is not built from an incomplete read`);
    if (!isComplete(bytes)) throw new SnapshotError('manifest_incomplete', `${path}: the manifest does not end with a newline (a truncated read or object); a snapshot is not built from an incomplete manifest`);
    if (seen.has(path)) throw new SnapshotError('path_duplicate', `${path}: listed twice`);
    seen.add(path);
    lines.push({ path, versionId, encoded, sha256: sha256Hex(bytes) });
  });
  lines.sort(byPath);
  const text = lines.map((l) => `${l.path} ${l.encoded} sha256:${l.sha256}\n`).join('');
  return finish(text, lines);
}

function finish(text, lines) {
  return { text, digest: `sha256:${sha256Hex(Buffer.from(text, 'utf8'))}`, lines: lines.map(({ path, versionId, sha256 }) => ({ path, versionId, sha256 })), manifests: lines.length };
}

// parseSnapshot(text | Buffer) -> the same shape as buildSnapshot; strict:
// every line in the one form, the identity canonical base64url, sorted
// strictly by path, no path twice, no blank line, newline-terminated.
function parseSnapshot(input) {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : input;
  if (typeof text !== 'string') throw new SnapshotError('text_not_string', 'a snapshot is text');
  if (text.length === 0) throw new SnapshotError('empty', 'an empty file is not a snapshot');
  if (!text.endsWith('\n')) throw new SnapshotError('unterminated', 'a snapshot ends with a newline');
  const raw = text.slice(0, -1).split('\n');
  const lines = [];
  let prev = null;
  raw.forEach((r, i) => {
    const m = LINE.exec(r);
    if (!m) throw new SnapshotError('line_malformed', `line ${i + 1} is not "<path> <versionId> sha256:<hex>"`);
    const path = m[1];
    if (prev !== null && !(prev < path)) throw new SnapshotError(prev === path ? 'path_duplicate' : 'unsorted', `line ${i + 1}: ${prev === path ? 'the path is listed twice' : 'the lines are not sorted by path'}`);
    prev = path;
    let versionId;
    try { versionId = decodeVersionId(m[2]); } catch (err) { throw new SnapshotError('version_malformed', `line ${i + 1}: ${err.message}`); }
    lines.push({ path, versionId, encoded: m[2], sha256: m[3] });
  });
  return finish(text, lines);
}

// The lines of a manifest's bytes, as bytes: split on the newline byte,
// never decoded, so two different byte sequences are never the same line
// (the reader's recheck: an invalid UTF-8 sequence decodes to the
// replacement character, which would let different bytes compare equal).
// Complete when the bytes end with a newline (the adapter writes one after
// every line); an incomplete manifest is a truncated read and is said so.
function manifestLineBytes(bytes) {
  if (!Buffer.isBuffer(bytes)) throw new SnapshotError('bytes_not_buffer', 'a manifest is bytes');
  if (bytes.length === 0) return { lines: [], complete: true };
  const complete = bytes[bytes.length - 1] === 0x0a;
  const lines = [];
  let start = 0;
  for (let i = 0; i < bytes.length; i++) if (bytes[i] === 0x0a) { lines.push(bytes.subarray(start, i)); start = i + 1; }
  if (!complete) lines.push(bytes.subarray(start));
  return { lines, complete };
}

// The same lines as text, for counting and display only; never for comparison.
function manifestLines(bytes) {
  const { lines, complete } = manifestLineBytes(bytes);
  return { lines: lines.map((b) => b.toString('utf8')), complete };
}

// listsManifest(snapshot, path, bytes) -> whether the snapshot lists this
// path with exactly these bytes (the witnessed version), and which identity.
function listsManifest(snapshot, path, bytes) {
  const line = snapshot.lines.find((l) => l.path === path);
  if (!line) return { listed: false, reason: 'the snapshot lists no manifest at this path' };
  if (!Buffer.isBuffer(bytes)) throw new SnapshotError('bytes_not_buffer', 'a manifest is bytes');
  if (sha256Hex(bytes) !== line.sha256) return { listed: false, reason: 'the snapshot lists a different version of this manifest (the bytes differ)', versionId: line.versionId };
  return { listed: true, versionId: line.versionId };
}

// manifestHasLine(bytes, line) -> whether the index line (bytes, or a
// string taken as its UTF-8 bytes; without its newline) is a complete
// line of the manifest, byte for byte: the bytes are compared, never a
// decoding of them.
function manifestHasLine(bytes, line) {
  const needle = Buffer.isBuffer(line) ? line : typeof line === 'string' ? Buffer.from(line, 'utf8') : null;
  if (!needle || needle.includes(0x0a)) throw new SnapshotError('line_malformed', 'an index line is one line, as bytes or text, without a newline');
  const { lines, complete } = manifestLineBytes(bytes);
  if (!complete) return { present: false, reason: 'the manifest does not end with a newline (an incomplete read); membership is not read from it' };
  return { present: lines.some((b) => b.equals(needle)) };
}

module.exports = { buildSnapshot, parseSnapshot, manifestLines, manifestLineBytes, listsManifest, manifestHasLine, encodeVersionId, decodeVersionId, SnapshotError, MANIFEST_PATH, VERSION_ID_MAX_BYTES };
