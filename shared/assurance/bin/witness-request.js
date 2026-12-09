#!/usr/bin/env node
'use strict';
// Build an RFC 3161 timestamp request for a snapshot, print it, send
// nothing (Stage 2A; witness/PROCEDURE.md §2). The request is built with
// OpenSSL's timestamp command, a maintained tool, over the snapshot's
// digest and nothing else; a nonce is included (it binds a response to
// this request); the authority's certificate is requested in the token.
//
// Every request is its own immutable file, named by the SHA-256 of its
// bytes (the reader's 2A-02): two runs for the same snapshot make two
// requests with two nonces and two names, and a file that exists is never
// written again, so a request that was submitted keeps the exact bytes a
// response must be checked against; a response is linked to its request
// by that name. The only process this command starts is openssl; it has no
// network module and reads no environment variable; a test holds both.
//
//   node shared/assurance/bin/witness-request.js --snapshot <snapshot.txt> --out <dir>
//
// Writes <dir>/req-<request digest>.tsq and prints the snapshot digest,
// the request digest, the request's fields as openssl reads them back,
// and the one command a person would run at Stage 2B, with the authority
// left blank.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { parseSnapshot } = require('../witness/snapshot');
const { sha256Hex } = require('../lib/hash');

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === '--snapshot') out.snapshot = next();
    else if (a === '--out') out.out = next();
    else throw new Error(`unknown argument: ${a}`);
  }
  if (!out.snapshot || !out.out) throw new Error('usage: witness-request.js --snapshot <snapshot.txt> --out <dir>');
  return out;
}

function openssl(args) {
  return execFileSync('openssl', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

// buildRequest(argv) -> { text, tsq, digest }: the request built and placed, and what main prints;
// the closing command (symposium/scripts/witness-close.js) takes the file it names.
function buildRequest(argv) {
  const { snapshot, out } = parseArgs(argv);
  const snap = parseSnapshot(fs.readFileSync(path.resolve(snapshot)));   // strict: a malformed snapshot refuses here
  const hex = snap.digest.slice('sha256:'.length);
  const outDir = path.resolve(out);
  fs.mkdirSync(outDir, { recursive: true });
  // Built in a private temporary file, then named by its own digest and
  // placed, never over an existing file.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-request-'));
  const scratch = path.join(tmp, 'request.tsq');
  let tsq; let reqDigest;
  try {
    openssl(['ts', '-query', '-digest', hex, '-sha256', '-cert', '-out', scratch]);
    const bytes = fs.readFileSync(scratch);
    reqDigest = sha256Hex(bytes);
    tsq = path.join(outDir, `req-${reqDigest}.tsq`);
    if (fs.existsSync(tsq)) throw new Error(`${tsq} exists; a request file is never written twice`);
    fs.writeFileSync(tsq, bytes, { flag: 'wx' });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  const text = openssl(['ts', '-query', '-in', tsq, '-text']).replace(/^Using configuration from .*\n/m, '');
  const lines = [];
  lines.push('witness request: built, not sent; this command has no network capability');
  lines.push(`snapshot: ${snapshot} (${snap.manifests} manifests)`);
  lines.push(`snapshot digest: ${snap.digest}`);
  lines.push(`request digest: sha256:${reqDigest}`);
  lines.push(`request written: ${tsq} (${fs.statSync(tsq).size} bytes; the snapshot digest, a nonce, and a request for the authority's certificate; nothing else; never overwritten)`);
  lines.push('request as openssl reads it back:');
  lines.push(text.trim());
  lines.push('what would leave the boundary at Stage 2B, by hand, on the owner\'s word, and not before (PROCEDURE.md §3 has the whole step):');
  // --fail-with-body, not --fail: on an HTTP error --fail drops the body,
  // and a failed attempt's response is kept for examination, never as a
  // receipt (the reader's 2A-R02).
  lines.push(`  curl --fail-with-body --max-time 30 -sS -H 'Content-Type: application/timestamp-query' --data-binary @${path.basename(tsq)} -D response.headers -o response.bin -w '%{http_code}\\n' <authority URL, not chosen here>`);
  return { text: lines.join('\n') + '\n', tsq, digest: reqDigest };
}

function main(argv) { return buildRequest(argv).text; }

if (require.main === module) {
  try {
    process.stdout.write(main(process.argv.slice(2)));
  } catch (e) {
    process.stderr.write(`witness-request: ${e.message}\n`);
    process.exit(2);
  }
}

module.exports = { main, buildRequest, parseArgs };
