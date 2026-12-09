#!/usr/bin/env node
'use strict';
// Print-only preview of a witness submission (plan §6, Stage 1; the
// reader's authorization of 2026-10-14): builds the inventory snapshot from
// local manifest files named in an index, prints the snapshot's bytes (what
// the digest is computed over), the digest, and the scope, and sends
// nothing. This command has no network capability: it requires no network
// module, reads no environment variable, touches no storage but the files
// named, and a test holds all three.
//
//   node shared/assurance/bin/witness-preview.js --index <index.json>
//
// index.json: [{ "path": "manifest/<type>/<YYYY-MM-DD>.jsonl", "versionId": "<the object-version identity>", "file": "<local file holding that version's bytes>" }]
// Relative files resolve against the index's own directory.
const fs = require('node:fs');
const path = require('node:path');
const { buildSnapshot, manifestLines } = require('../witness/snapshot');

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--index') { if (i + 1 >= argv.length) throw new Error('--index needs a value'); out.index = argv[++i]; continue; }
    throw new Error(`unknown argument: ${a}`);
  }
  if (!out.index) throw new Error('usage: witness-preview.js --index <index.json>');
  return out;
}

function main(argv) {
  const { index } = parseArgs(argv);
  const indexPath = path.resolve(index);
  const base = path.dirname(indexPath);
  let list;
  try { list = JSON.parse(fs.readFileSync(indexPath, 'utf8')); } catch (e) { throw new Error(`the index could not be read as JSON: ${e.message}`); }
  if (!Array.isArray(list)) throw new Error('the index is an array of { path, versionId, file }');
  const entries = list.map((it, i) => {
    if (!it || typeof it !== 'object' || typeof it.file !== 'string') throw new Error(`index entry ${i}: no file named`);
    const file = path.resolve(base, it.file);
    let bytes;
    try { bytes = fs.readFileSync(file); } catch (e) { throw new Error(`${it.path || `entry ${i}`}: the file could not be read (${e.code || e.message}); nothing is previewed from an incomplete read`); }
    return { path: it.path, versionId: it.versionId, bytes };
  });
  // The builder refuses an incomplete manifest (no trailing newline) as it
  // refuses a missing one, so no digest is ever printed over material the
  // code knows to be incomplete (the reader's S1-02); the error names it.
  const snap = buildSnapshot(entries);
  let lineCount = 0; let byteCount = 0;
  for (const e of entries) { lineCount += manifestLines(e.bytes).lines.length; byteCount += e.bytes.length; }
  const dates = snap.lines.map((l) => l.path.slice(-16, -6)).sort();
  const out = [];
  out.push('witness preview: nothing is submitted by this command; it has no network capability');
  out.push(`manifests: ${snap.manifests} (${dates[0]} to ${dates[dates.length - 1]}); index lines: ${lineCount}; manifest bytes: ${byteCount}`);
  out.push('snapshot bytes (the digest below is computed over exactly these):');
  out.push('----8<----');
  out.push(snap.text.replace(/\n$/, ''));
  out.push('---->8----');
  out.push(`snapshot digest: ${snap.digest}`);
  out.push('what a submission would carry: the 32 bytes of that digest as the message imprint, and nothing else; no manifest, no line, no name leaves the boundary');
  return out.join('\n') + '\n';
}

if (require.main === module) {
  try {
    process.stdout.write(main(process.argv.slice(2)));
  } catch (e) {
    process.stderr.write(`witness-preview: ${e.message}\n`);
    process.exit(2);
  }
}

module.exports = { main, parseArgs };
