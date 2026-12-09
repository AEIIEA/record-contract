#!/usr/bin/env node
'use strict';
// Stage 2B: one submission of one preserved request to one named
// authority, by hand, on the owner's word (witness/PROCEDURE.md §3). This
// is the one command in the layer that leaves the boundary, and it does
// so exactly once per run, with curl, with the hygiene the procedure
// requires: a bounded time, HTTP success required with the body kept on
// failure (--fail-with-body), the status and the content type checked,
// the token's own status read with the reference tool before anything is
// kept as a proof, the response named by the SHA-256 of its bytes and
// never overwritten, a failed attempt preserved whole under
// proofs/failed/<date>-<request digest>/ and never as a proof, a retry a
// new request. Optionally it first captures the authority's published
// trust material (the root and the intermediate chain, from addresses
// given on the command line, recorded with their digests) and then shows
// the reference tool's result under the captured root. That result is the
// tool's, not establishment: establishment is a separate decision under
// the reviewed policy (bin/witness-establish.js, witness/establish.js),
// made after the root's fingerprint is pinned and the token's policy
// identifier is approved by a reviewed decision.
//
//   node shared/assurance/bin/witness-submit.js \
//     --request <proofs>/req-<digest>.tsq --authority <id> --url <authority url> --out <proofs> \
//     [--snapshot <snapshot.txt>] [--trust <dir> --root-url <url> [--chain-url <url>]]
//
// Reads no environment variable; starts curl (the submission and the
// captures) and openssl (inspection) and nothing else; prints no
// credential and nothing of any manifest. Exit 0: a proof preserved.
// Exit 3: a failed attempt, preserved. Exit 2: usage, or a refusal before
// anything was sent.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const ref = require('../witness/reference');
const { parseSnapshot } = require('../witness/snapshot');
const { sha256Hex } = require('../lib/hash');

const ID = /^[a-z0-9-]+$/;
const today = () => new Date().toISOString().slice(0, 10);

function parseArgs(argv) {
  const out = {};
  const keys = { '--request': 'request', '--authority': 'authority', '--url': 'url', '--out': 'out', '--snapshot': 'snapshot', '--trust': 'trust', '--root-url': 'rootUrl', '--chain-url': 'chainUrl' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!(a in keys)) throw new Error(`unknown argument: ${a}`);
    if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
    out[keys[a]] = argv[++i];
  }
  for (const k of ['request', 'authority', 'url', 'out']) if (!out[k]) throw new Error('usage: witness-submit.js --request <req-*.tsq> --authority <id> --url <authority url> --out <proofs dir> [--snapshot <snapshot.txt>] [--trust <dir> --root-url <url> [--chain-url <url>]]');
  if (!ID.test(out.authority)) throw new Error('the authority identifier is lowercase letters, digits and hyphens');
  if (!/^https?:\/\//.test(out.url)) throw new Error('the authority address is an http or https URL');
  if (out.rootUrl && !out.trust) throw new Error('--root-url needs --trust <dir>');
  if (out.chainUrl && !out.rootUrl) throw new Error('--chain-url needs --root-url');
  return out;
}

// curl is the one process that leaves the boundary; every call goes
// through here, with the bounded time and the body kept on failure.
function curl(args) {
  const r = spawnSync('curl', ['--fail-with-body', '--max-time', '30', '-sS', ...args], { encoding: 'utf8' });
  if (r.error) throw r.error;
  return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '' };
}

const headerOf = (text, name) => { const m = new RegExp(`^${name}:\\s*(.*)$`, 'mi').exec(text); return m ? m[1].trim() : null; };

// Write a file that must not exist yet; the bytes of an existing file are
// compared and an identical file is left as it is.
function writeNew(file, bytes) {
  if (fs.existsSync(file)) {
    if (fs.readFileSync(file).equals(bytes)) return 'already present, identical';
    throw new Error(`${file} exists with different bytes; a preserved file is never written twice`);
  }
  fs.writeFileSync(file, bytes, { flag: 'wx' });
  return 'written';
}

// Capture one published certificate: downloaded as the authority serves
// it, its bytes digested as served, written as PEM (converted from DER if
// that is what was served), never over a different file.
function capture(url, file, lines) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-capture-'));
  try {
    const raw = path.join(tmp, 'raw');
    const r = curl(['-o', raw, '-w', '%{http_code}', url]);
    if (r.status !== 0 || r.stdout.trim() !== '200') { lines.push(`capture ${url}: FAILED (curl exit ${r.status}, http ${r.stdout.trim() || 'none'})${r.stderr ? ': ' + r.stderr.trim() : ''}`); return null; }
    const bytes = fs.readFileSync(raw);
    let pem = bytes;
    if (!/^-----BEGIN /.test(bytes.toString('latin1'))) {
      const c = spawnSync('openssl', ['x509', '-inform', 'DER', '-in', raw, '-outform', 'PEM'], { encoding: 'latin1' });
      if (c.status !== 0) { lines.push(`capture ${url}: not PEM and not a DER certificate (${(c.stderr || '').trim()})`); return null; }
      pem = Buffer.from(c.stdout, 'latin1');
    }
    const how = writeNew(file, pem);
    lines.push(`capture ${url}: http 200; ${bytes.length} bytes as served, sha256:${sha256Hex(bytes)}; ${file} ${how}`);
    return file;
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}

function main(argv) {
  const a = parseArgs(argv);
  const lines = [];
  const say = (s) => lines.push(s);
  say(`witness submit: one request, one authority (${a.authority}), one submission, on the owner's word; nothing else leaves this machine`);

  // The request, as preserved: its name is its digest, its imprint is the snapshot's digest.
  const reqBytes = fs.readFileSync(a.request);
  const reqDigest = sha256Hex(reqBytes);
  if (path.basename(a.request) !== `req-${reqDigest}.tsq`) throw new Error(`the request file is not named by its own digest (expected req-${reqDigest}.tsq); it is not a preserved request`);
  const q = ref.inspectRequest(a.request);
  if (!q.ok) throw new Error(`the request could not be read: ${q.error}`);
  say(`request: ${a.request}; digest sha256:${reqDigest}; imprint ${q.imprint}; nonce ${q.nonce}; certificate requested: ${q.certRequested}`);
  if (a.snapshot) {
    const snap = parseSnapshot(fs.readFileSync(a.snapshot));
    if (snap.digest !== `sha256:${q.imprint}`) throw new Error(`the snapshot's digest (${snap.digest}) is not the request's imprint (${q.imprint}); refused before anything was sent`);
    say(`snapshot: ${a.snapshot}; digest ${snap.digest} (${snap.manifests} manifests), equal to the request's imprint`);
  }

  // The authority's published trust material, captured first and apart from any token.
  let root = null; let chain = null;
  if (a.rootUrl) {
    fs.mkdirSync(a.trust, { recursive: true });
    root = capture(a.rootUrl, path.join(a.trust, `root-${today()}.pem`), lines);
    if (root) {
      const fp = ref.rootFingerprint(root);
      say(fp.ok ? `root fingerprint: ${fp.fingerprint} (to be pinned in the policy by a reviewed decision, never by this run)` : `root: ${fp.error}`);
      if (!fp.ok) root = null;
    }
    if (a.chainUrl) chain = capture(a.chainUrl, path.join(a.trust, `chain-${today()}.pem`), lines);
    const note = path.join(a.trust, `CAPTURE-${today()}.txt`);
    const captured = lines.filter((l) => l.startsWith('capture ')).join('\n') + '\n';
    try { writeNew(note, Buffer.from(captured)); } catch (e) { fs.appendFileSync(note, captured); }
  }

  // The submission: exactly once.
  fs.mkdirSync(a.out, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-submit-'));
  const headers = path.join(tmp, 'response.headers');
  const body = path.join(tmp, 'response.bin');
  const r = curl(['-H', 'Content-Type: application/timestamp-query', '--data-binary', `@${a.request}`, '-D', headers, '-o', body, '-w', '%{http_code}', a.url]);
  const httpCode = r.stdout.trim();
  const headerText = fs.existsSync(headers) ? fs.readFileSync(headers, 'utf8') : '';
  const bodyBytes = fs.existsSync(body) ? fs.readFileSync(body) : Buffer.alloc(0);
  const contentType = headerOf(headerText, 'content-type');
  say(`submitted to ${a.url}: curl exit ${r.status}; http ${httpCode || 'none'}; content-type ${contentType || 'none'}; ${bodyBytes.length} bytes${r.stderr ? '; ' + r.stderr.trim() : ''}`);

  const fail = (reason) => {
    const base = path.join(a.out, 'failed');
    fs.mkdirSync(base, { recursive: true });
    let dir = path.join(base, `${today()}-${reqDigest}`); let n = 1;
    while (fs.existsSync(dir)) dir = path.join(base, `${today()}-${reqDigest}-${++n}`);
    fs.mkdirSync(dir);
    if (headerText) fs.writeFileSync(path.join(dir, 'response.headers'), headerText);
    if (bodyBytes.length) fs.writeFileSync(path.join(dir, 'response.bin'), bodyBytes);
    fs.writeFileSync(path.join(dir, 'attempt.txt'), `failed attempt, not a proof\nauthority: ${a.authority}\nurl: ${a.url}\nrequest: sha256:${reqDigest}\ncurl exit: ${r.status}\nhttp: ${httpCode || 'none'}\ncontent-type: ${contentType || 'none'}\nreason: ${reason}\n`);
    say(`FAILED ATTEMPT: ${reason}; preserved under ${dir}; not a proof; a retry is a new request`);
    fs.rmSync(tmp, { recursive: true, force: true });
    return { ok: false, lines, exit: 3, failed: dir };
  };
  if (r.status !== 0 || httpCode !== '200') return fail(`HTTP success required; got ${httpCode || 'no status'} (curl exit ${r.status})`);
  if (!contentType || !/^application\/timestamp-reply\b/i.test(contentType)) return fail(`the response is not application/timestamp-reply (${contentType || 'no content type'})`);
  if (!bodyBytes.length) return fail('an empty body');
  const t = ref.inspectToken(body);
  if (!t.ok) return fail(`the reference tool could not read the response as a token: ${t.error}`);
  if (t.status !== 'Granted.') return fail(`the token's status is "${t.status}", not "Granted."; read in full before any acceptance`);
  if (t.imprint !== q.imprint) return fail(`the token's imprint (${t.imprint}) is not the request's (${q.imprint})`);
  if (t.nonce !== q.nonce) return fail(`the token's nonce (${t.nonce}) is not the request's (${q.nonce})`);

  // A proof: named by its digest, never overwritten, its sidecar naming its request.
  const respDigest = sha256Hex(bodyBytes);
  const tsr = path.join(a.out, `${respDigest}.tsr`);
  const sidecar = { kind: 'rfc3161', authority: a.authority, snapshot: `sha256:${q.imprint}`, formatVersion: 1, request: reqDigest, obtainedAt: new Date().toISOString() };
  const how = writeNew(tsr, bodyBytes);
  const json = path.join(a.out, `${respDigest}.json`);
  if (how === 'written') fs.writeFileSync(json, JSON.stringify(sidecar, null, 2) + '\n', { flag: 'wx' });
  fs.rmSync(tmp, { recursive: true, force: true });
  say(`proof preserved: ${tsr} (${how}); sidecar ${json}`);
  say(`token: ${t.status} policy ${t.policy} (observed, not approved); time ${t.time}; accuracy ${t.accuracy || 'none stated'}; serial ${t.serial}; TSA ${t.tsa || 'not named'}`);

  // The reference tool's result under the captured root: the tool's, not establishment.
  if (a.snapshot && root) {
    const c = ref.verifyChain({ snapshot: a.snapshot, tsq: a.request, tsr, caFile: root, untrusted: chain || undefined });
    say(`reference chain under the captured root (the tool's result, not establishment): ${c.ok ? 'every step holds' : 'FAILS'}`);
    for (const s of c.steps) say(`  ${s.ok ? 'ok ' : 'NOT'} ${s.step}: ${s.detail}`);
    say('establishment is a separate decision under the reviewed policy: pin the root by its fingerprint, approve the observed identifier by a reviewed decision, then run bin/witness-establish.js');
  } else if (a.snapshot) say('reference chain not run here: no root captured; run bin/witness-establish.js once the trust material and the policy are in place');
  return { ok: true, lines, exit: 0, tsr, token: t };
}

if (require.main === module) {
  let r;
  try { r = main(process.argv.slice(2)); }
  catch (e) { process.stderr.write(`witness-submit: ${e.message}\n`); process.exit(2); }
  process.stdout.write(r.lines.join('\n') + '\n');
  process.exit(r.exit);
}

module.exports = { main, parseArgs };
