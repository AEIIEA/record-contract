'use strict';
// The reference verification of an RFC 3161 token, through OpenSSL's
// timestamp command (witness/PROCEDURE.md §4, §5): a maintained tool, not
// cryptography of ours. Stage 2A: exercised against a throwaway local
// authority in the tests; Stage 2B: run over a real token; Stage 3:
// native verification in Node is measured against this. Every call is
// offline: the token, the request, the trust anchor and the digest are
// local files or values; the only process started is openssl.
//
// What a passing verification establishes, and only this: the token binds
// the digest (and, with the request file, the nonce), was signed by a
// certificate that chains to the trust anchor given, and carries the time
// shown. The trust anchor is the caller's: verify() takes whatever root it
// is handed, which is right for a generic tool, so the pinned policy is
// checked apart, by rootFingerprint() against the policy's anchors and the
// token's policy identifier against the policy's approved list
// (receipts.checkPolicy; the reader's 2A-04). verifyChain() re-establishes
// the whole chain from preserved files alone: the snapshot's bytes, its
// recomputed digest, the request's imprint and nonce, the token's imprint,
// the signature and the path (the reader's 2A-03).
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { parseSnapshot } = require('./snapshot');

function openssl(args, input) {
  const r = spawnSync('openssl', args, { encoding: 'utf8', input });
  if (r.error) throw r.error;
  return { status: r.status, stdout: (r.stdout || '').replace(/^Using configuration from .*\n/m, ''), stderr: (r.stderr || '').replace(/^Using configuration from .*\n/m, '') };
}
// The same, with binary output (a DER token), for the step that reads
// the certificates the token carries.
function opensslBytes(args, input) {
  const r = spawnSync('openssl', args, { input });
  if (r.error) throw r.error;
  return { status: r.status, stdout: r.stdout || Buffer.alloc(0), stderr: (r.stderr || Buffer.alloc(0)).toString('utf8') };
}

function available() {
  try { return /^OpenSSL/.test(execFileSync('openssl', ['version'], { encoding: 'utf8' })); } catch { return false; }
}

// The imprint is printed as a hex dump, two rows of sixteen bytes, each
// "    0000 - 14 8f ... 58   ...ascii"; take each row's hex column.
function imprintOf(text) {
  const i = text.indexOf('Message data:');
  if (i < 0) return null;
  const rows = text.slice(i).split('\n').slice(1).filter((l) => /^\s*[0-9a-f]{4} - /.test(l));
  const hex = rows.map((l) => l.replace(/^\s*[0-9a-f]{4} - /, '').split(/\s{3,}/)[0].replace(/[\s-]/g, '')).join('').toLowerCase();
  return hex || null;
}
const fieldOf = (text, name) => { const m = new RegExp(`^${name}: (.*)$`, 'm').exec(text); return m ? m[1].trim() : null; };

// Read the request's fields as openssl prints them (no trust involved).
function inspectRequest(tsqPath) {
  const r = openssl(['ts', '-query', '-in', tsqPath, '-text']);
  if (r.status !== 0) return { ok: false, error: r.stderr.trim() || 'openssl could not read the request' };
  return { ok: true, hash: fieldOf(r.stdout, 'Hash Algorithm'), imprint: imprintOf(r.stdout), nonce: fieldOf(r.stdout, 'Nonce'), certRequested: fieldOf(r.stdout, 'Certificate required') === 'yes', text: r.stdout };
}

// Read the token's fields as openssl prints them (no trust involved).
// The reply's status is its own, read from the status block, where the
// tool prints the status code's word first. Every field of the token (the
// policy, the imprint, the serial, the time, the nonce, the authority's
// name) is read from the signed token alone, extracted with -token_out and
// printed with -token_in (the outside agent's V1, 2026-10-15): a reply's
// status text is outside the authority's signature, and the tool prints it,
// line breaks and all, before the token, so a field read from the whole
// reply could be a line someone wrote into that text while the signature
// still verified. A reply with no token (a refusal) reads its status and
// no token fields.
const TOKEN_FIELDS = { policy: null, hash: null, imprint: null, serial: null, time: null, accuracy: null, nonce: null, tsa: null };
function inspectToken(tsrPath) {
  const r = openssl(['ts', '-reply', '-in', tsrPath, '-text']);
  if (r.status !== 0) return { ok: false, error: r.stderr.trim() || 'openssl could not read the token' };
  const statusBlock = r.stdout.split(/^TST info:$/m)[0];
  const status = fieldOf(statusBlock, 'Status');
  const tok = opensslBytes(['ts', '-reply', '-in', tsrPath, '-token_out']);
  if (tok.status !== 0 || !tok.stdout.length) return { ok: true, status, ...TOKEN_FIELDS, text: r.stdout, tokenText: null };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-tok-'));
  try {
    const tokenPath = path.join(dir, 'token.der');
    fs.writeFileSync(tokenPath, tok.stdout);
    const s = openssl(['ts', '-reply', '-in', tokenPath, '-token_in', '-text']);
    const at = s.stdout.search(/^TST info:$/m);
    if (s.status !== 0 || at < 0) return { ok: false, error: s.stderr.trim() || 'openssl could not read the signed token' };
    const tst = s.stdout.slice(at);
    return { ok: true, status, policy: fieldOf(tst, 'Policy OID'), hash: fieldOf(tst, 'Hash Algorithm'), imprint: imprintOf(tst), serial: fieldOf(tst, 'Serial number'), time: fieldOf(tst, 'Time stamp'), accuracy: fieldOf(tst, 'Accuracy'), nonce: fieldOf(tst, 'Nonce'), tsa: fieldOf(tst, 'TSA'), text: r.stdout, tokenText: tst };
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

// The trust file given as -CAfile is trusted whole by the tool: every
// certificate in it is an anchor (the reader's 2A-R01). A fingerprint of
// its first certificate would then say nothing about a second one that a
// token actually chained to. So a trust file is accepted only when it
// holds exactly one PEM certificate block and no other PEM block (no
// second certificate, no CRL, no key); intermediates are given apart, as
// untrusted. The invariant is exactly that: text outside PEM blocks is
// not refused, since the tool loads nothing from it (the reader's final
// recheck of 2A). trustFile() reads that; rootFingerprint(), verify() and
// verifyChain() refuse before the tool runs when it does not hold.
const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----/g;
function trustFile(pemPath) {
  let text;
  try { text = fs.readFileSync(pemPath, 'latin1'); } catch (e) { return { ok: false, certificates: 0, others: 0, error: `the trust file could not be read: ${e.message}` }; }
  let certificates = 0; let others = 0;
  for (const m of text.matchAll(PEM_BLOCK)) { if (m[1] === 'CERTIFICATE' || m[1] === 'TRUSTED CERTIFICATE') certificates++; else others++; }
  if (certificates === 1 && others === 0) return { ok: true, certificates, others, error: null };
  return { ok: false, certificates, others, error: `trust_file_not_single: the trust file holds ${certificates} certificate(s) and ${others} other PEM block(s); exactly one approved root and no other PEM block is required, with intermediates given apart as untrusted` };
}

// The SHA-256 fingerprint of the one certificate in a trust file, as
// "sha256:<hex>", the form a policy pins (receipts.js); refused when the
// file holds more than one certificate or another PEM block, since the
// fingerprint of one would not name what the tool trusts.
function rootFingerprint(pemPath) {
  const t = trustFile(pemPath);
  if (!t.ok) return { ok: false, error: t.error };
  const r = openssl(['x509', '-in', pemPath, '-noout', '-fingerprint', '-sha256']);
  if (r.status !== 0) return { ok: false, error: r.stderr.trim() || 'openssl could not read the certificate' };
  const m = /Fingerprint=([0-9A-F:]+)/i.exec(r.stdout);
  if (!m) return { ok: false, error: 'no fingerprint in the output' };
  return { ok: true, fingerprint: `sha256:${m[1].replace(/:/g, '').toLowerCase()}` };
}

// The algorithms, named (Stage 3 step 2; HOW_WE_BUILD §2 rule 12): the
// fields of one certificate as the tool prints them, with no judgment
// here; the policy judges (receipts.checkPolicy) and names what it
// refuses. A certificate is self-signed when its subject is its issuer;
// such a certificate is a root, whose own signature the path does not
// verify, so it is reported and left out of the path's algorithms.
// How the tool prints a certificate's name, pinned (11 Nov): OpenSSL's default changed after 3.0
// (3.0 prints "CN = X", 3.5 on "CN=X", and leaves a comma in a value unquoted), and GitHub's runner
// moved with it. Every name this file reads, the certificate's and the verified path's, is printed in
// the one form, "oneline", which prints alike in 3.0.13, 3.6.5 and 4.1.0; nothing is compared looser.
const NAMEOPT = Object.freeze(['-nameopt', 'oneline']);
function inspectCertificatePem(pem) {
  const r = openssl(['x509', '-noout', '-text', ...NAMEOPT, '-fingerprint', '-sha256'], pem);
  if (r.status !== 0) return { ok: false, error: r.stderr.trim() || 'openssl could not read the certificate' };
  const t = r.stdout;
  const field = (name) => { const m = new RegExp(`^\\s*${name}: (.*)$`, 'm').exec(t); return m ? m[1].trim() : null; };
  const bits = (() => { const m = /Public-Key: \((\d+) bit\)/.exec(t); return m ? Number(m[1]) : null; })();
  const fpm = /Fingerprint=([0-9A-F:]+)/i.exec(t);
  const subject = field('Subject'); const issuer = field('Issuer');
  return {
    ok: true,
    subject, issuer, selfSigned: !!subject && subject === issuer,
    signatureAlgorithm: field('Signature Algorithm'),
    publicKeyAlgorithm: field('Public Key Algorithm'),
    bits,
    fingerprint: fpm ? `sha256:${fpm[1].replace(/:/g, '').toLowerCase()}` : null,
  };
}
const PEM_CERT = /-----BEGIN (?:TRUSTED )?CERTIFICATE-----[\s\S]*?-----END (?:TRUSTED )?CERTIFICATE-----/g;
function inspectCertificates(pemText) {
  const out = [];
  for (const m of String(pemText).matchAll(PEM_CERT)) {
    const c = inspectCertificatePem(m[0]);
    if (!c.ok) return { ok: false, error: c.error, certificates: out };
    out.push(c);
  }
  return { ok: true, error: null, certificates: out };
}
// The certificates a token carries (the signer's, and any it chains
// through), read from the token itself.
function tokenCertificates(tsrPath) {
  const tok = opensslBytes(['ts', '-reply', '-in', tsrPath, '-token_out']);
  if (tok.status !== 0) return { ok: false, error: tok.stderr.trim() || 'openssl could not extract the token', certificates: [] };
  const certs = openssl(['pkcs7', '-inform', 'DER', '-print_certs'], tok.stdout);
  if (certs.status !== 0) return { ok: false, error: certs.stderr.trim() || 'openssl could not read the token\'s certificates', certificates: [] };
  return inspectCertificates(certs.stdout);
}
// The token's own signing algorithms (the reader's P3-S2-01, 2026-10-15):
// an RFC 3161 token is a CMS SignedData whose one SignerInfo names the
// digest the signer hashed with and the signature algorithm it signed
// with, apart from the message imprint and apart from any certificate's
// signature. Read as the tool prints them. A CMS signature identifier may
// be the bare key algorithm (`rsaEncryption`: RSA PKCS #1 v1.5 with the
// stated digest) or a combined name (`ecdsa-with-SHA256`); the effective
// signature name judged by the policy composes the first case into the
// table's form (`sha256WithRSAEncryption`) and takes the second as is.
function cmsSignerInfo(tokenDer) {
  const r = openssl(['cms', '-inform', 'DER', '-cmsout', '-print'], tokenDer);
  if (r.status !== 0) return { ok: false, error: r.stderr.trim() || 'openssl could not print the token\'s CMS structure' };
  const i = r.stdout.indexOf('signerInfos:');
  if (i < 0) return { ok: false, error: 'the token carries no signerInfos' };
  const block = r.stdout.slice(i);
  const signers = (block.match(/^\s+d\.issuerAndSerialNumber: |^\s+d\.subjectKeyIdentifier: /gm) || []).length;
  if (signers !== 1) return { ok: false, error: `the token carries ${signers} signer(s); exactly one is expected` };
  const after = (label) => { const m = new RegExp(`^\\s*${label}:\\s*\\n\\s*algorithm: (\\S+)`, 'm').exec(block); return m ? m[1] : null; };
  const digest = after('digestAlgorithm'); const signature = after('signatureAlgorithm');
  if (!digest || !signature) return { ok: false, error: 'the token\'s signing digest or signature algorithm could not be read' };
  const effective = signature === 'rsaEncryption' ? `${digest}WithRSAEncryption` : signature;
  return { ok: true, digest, signature, effective };
}

// The signer and the path, as the tool verified them (the reader's
// P3-S2-02): the signer's certificate is the one the tool used to verify
// the token's signature (`cms -verify -signer`; a token whose signature
// does not verify names no signer), and the path is the one the tool's
// verifier builds from that signer to the anchor, printed by
// `verify -show_chain` under the time-stamping purpose, with the token's
// certificates and the untrusted file as the only candidates. Each depth
// is bound to one certificate by its subject; a subject that two
// different certificates share at a depth is refused as ambiguous rather
// than guessed. The anchor is the trust file's certificate, which the
// tool reports as the last, trusted depth; its own signature is not
// verified and is left out; its key is in. Temporary files for the tool
// only, removed after.
// The explicit verification time (Stage 3 step 3, the reader's S3-R02):
// `at` is an ISO date-time or a Date, given by the caller and never read
// from a clock here, passed to the tool as -attime on the timestamp
// verification and on the path verification alike, so both receive one
// recorded instant; absent, the tool uses its own clock, as before.
function attimeOf(at) {
  if (at === undefined || at === null) return null;
  const ms = at instanceof Date ? at.getTime() : typeof at === 'string' ? Date.parse(at) : NaN;
  if (!Number.isFinite(ms)) throw new TypeError('the verification time is an ISO date-time or a Date');
  return String(Math.floor(ms / 1000));
}

function verifiedPath({ tokenDer, caFile, untrusted, anchor, at }) {
  const attime = attimeOf(at);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-ref-'));
  try {
    const tokenPath = path.join(dir, 'token.der'); const signerPath = path.join(dir, 'signer.pem'); const poolPath = path.join(dir, 'pool.pem'); const contentPath = path.join(dir, 'content.bin');
    fs.writeFileSync(tokenPath, tokenDer);
    const s = openssl(['cms', '-verify', '-inform', 'DER', '-in', tokenPath, '-noverify', '-signer', signerPath, '-out', contentPath]);
    if (s.status !== 0 || !fs.existsSync(signerPath)) return { ok: false, error: `the token's signature does not verify, so no signer is named: ${s.stderr.trim() || 'CMS verification failed'}` };
    const signerRead = inspectCertificates(fs.readFileSync(signerPath, 'latin1'));
    if (!signerRead.ok || signerRead.certificates.length !== 1) return { ok: false, error: 'the signer the tool named could not be read as one certificate' };
    const signer = signerRead.certificates[0];
    const certs = openssl(['pkcs7', '-inform', 'DER', '-print_certs'], tokenDer);
    if (certs.status !== 0) return { ok: false, error: certs.stderr.trim() || 'openssl could not read the token\'s certificates' };
    let poolText = certs.stdout;
    if (untrusted) { try { poolText += '\n' + fs.readFileSync(untrusted, 'latin1'); } catch (e) { return { ok: false, error: `the untrusted file: ${e.message}` }; } }
    const poolRead = inspectCertificates(poolText);
    if (!poolRead.ok) return { ok: false, error: `the candidate certificates: ${poolRead.error}` };
    const pool = []; const seen = new Set();
    for (const c of [signer, ...poolRead.certificates]) if (c.fingerprint && !seen.has(c.fingerprint)) { seen.add(c.fingerprint); pool.push(c); }
    fs.writeFileSync(poolPath, poolText);
    const v = openssl(['verify', '-show_chain', ...NAMEOPT, '-purpose', 'timestampsign', ...(attime ? ['-attime', attime] : []), '-CAfile', caFile, '-untrusted', poolPath, signerPath]);
    if (v.status !== 0 || !/: OK$/m.test(v.stdout)) return { ok: false, error: `the tool did not verify a path from the signer to the anchor: ${(v.stderr.trim() || v.stdout.trim()).split('\n').pop()}` };
    const depths = [];
    for (const m of v.stdout.matchAll(/^depth=(\d+): (.*?)( \(untrusted\))?$/gm)) depths.push({ depth: Number(m[1]), subject: m[2], untrusted: !!m[3] });
    if (!depths.length) return { ok: false, error: 'the tool printed no chain' };
    const last = depths[depths.length - 1];
    if (last.untrusted || !anchor || last.subject !== anchor.subject) return { ok: false, error: `the path the tool verified does not end at the anchor (${last.subject})` };
    const pathCerts = [];
    for (const d of depths.slice(0, -1)) {
      if (d.depth === 0) { if (signer.subject !== d.subject) return { ok: false, error: 'the first depth is not the signer' }; pathCerts.push(signer); continue; }
      const matches = pool.filter((c) => c.subject === d.subject && c.fingerprint !== anchor.fingerprint);
      if (matches.length !== 1) return { ok: false, error: `depth ${d.depth} (${d.subject}) matches ${matches.length} candidate certificate(s); the path is ${matches.length ? 'ambiguous' : 'not among the candidates'} and is refused` };
      pathCerts.push(matches[0]);
    }
    const onPath = new Set(pathCerts.map((c) => c.fingerprint));
    return { ok: true, error: null, signer, path: pathCerts, leftOut: pool.filter((c) => !onPath.has(c.fingerprint) && c.fingerprint !== anchor.fingerprint), chain: depths.map((d) => d.subject) };
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

// The algorithms the chain meets, read from the evidence and from the
// tool, never inferred: the imprint's digest (the request's and the
// token's must agree); the token's own signing digest and signature
// (cmsSignerInfo); and, along the path the tool verified
// (verifiedPath), each certificate's signature algorithm and public key
// with its size, the anchor's key in and its own signature out. ok is
// false when any part could not be read, the signature does not verify,
// or the path is not the tool's or is ambiguous: an algorithm that
// cannot be named is not accepted.
function chainAlgorithms({ tsr, untrusted, caFile, requestHash, tokenHash, at }) {
  const problems = [];
  if (!requestHash || !tokenHash) problems.push('the imprint algorithm could not be read');
  else if (requestHash !== tokenHash) problems.push(`the request's imprint algorithm (${requestHash}) and the token's (${tokenHash}) differ`);
  let anchor = null;
  try {
    const a = inspectCertificates(fs.readFileSync(caFile, 'latin1'));
    if (!a.ok || a.certificates.length !== 1) problems.push('the anchor could not be read from the trust file'); else anchor = a.certificates[0];
  } catch (e) { problems.push(`the trust file: ${e.message}`); }
  const tok = opensslBytes(['ts', '-reply', '-in', tsr, '-token_out']);
  let signing = null; let verified = null;
  if (tok.status !== 0) problems.push(tok.stderr.trim() || 'openssl could not extract the token');
  else {
    const si = cmsSignerInfo(tok.stdout);
    if (!si.ok) problems.push(`the token's signer: ${si.error}`); else signing = { digest: si.digest, signature: si.signature, effective: si.effective };
    if (anchor) { verified = verifiedPath({ tokenDer: tok.stdout, caFile, untrusted, anchor, at }); if (!verified.ok) problems.push(verified.error); }
  }
  const pathCerts = verified && verified.ok ? verified.path : [];
  for (const c of pathCerts) { if (!c.signatureAlgorithm) problems.push(`no signature algorithm read for ${c.subject}`); if (!c.publicKeyAlgorithm) problems.push(`no public key algorithm read for ${c.subject}`); }
  if (anchor && !anchor.publicKeyAlgorithm) problems.push('no public key algorithm read for the anchor');
  const signatures = [...new Set(pathCerts.map((c) => c.signatureAlgorithm).filter(Boolean))].sort();
  const keyed = [...pathCerts, ...(anchor ? [anchor] : [])].map((c) => ({ algorithm: c.publicKeyAlgorithm, bits: c.bits })).filter((k) => k.algorithm);
  const publicKeys = keyed.filter((k, i, arr) => arr.findIndex((x) => x.algorithm === k.algorithm && x.bits === k.bits) === i);
  const describe = (c, where) => ({ subject: c.subject, where, selfSigned: c.selfSigned, signatureAlgorithm: c.signatureAlgorithm, publicKeyAlgorithm: c.publicKeyAlgorithm, bits: c.bits, fingerprint: c.fingerprint });
  return {
    ok: problems.length === 0,
    problems,
    imprint: requestHash && tokenHash && requestHash === tokenHash ? tokenHash : null,
    signing,
    signatures,
    publicKeys,
    path: verified && verified.ok ? verified.chain : null,
    certificates: [...pathCerts.map((c) => describe(c, 'path')), ...(anchor ? [describe(anchor, 'anchor')] : []), ...(verified && verified.ok ? verified.leftOut.map((c) => describe(c, 'left out')) : [])],
  };
}
const describeAlgorithms = (a) => `imprint ${a.imprint || 'unread'}; the token signed with ${a.signing ? `${a.signing.digest} and ${a.signing.signature}${a.signing.effective !== a.signing.signature ? ` (${a.signing.effective})` : ''}` : 'unread'}; certificate signatures ${a.signatures.length ? a.signatures.join(', ') : 'unread'}; keys ${a.publicKeys.length ? a.publicKeys.map((k) => `${k.algorithm} ${k.bits || '?'} bit`).join(', ') : 'unread'} (${a.certificates.filter((c) => c.where === 'path').length} on the path the tool verified, ${a.certificates.filter((c) => c.where === 'left out').length} read and left out)`;

// verify({ tsr, tsq?, digest?, caFile, untrusted? }) -> { ok, reason, command }
// The contract: one of tsq (binds the nonce too) or digest (the 64 hex
// characters) is required; when both are given, the request's imprint
// must equal the digest, and the request file is what the tool checks
// against; a mismatch is a refusal, never a silent choice.
function verify({ tsr, tsq, digest, caFile, untrusted, at }) {
  if (!tsr || !caFile) throw new TypeError('verify needs the token file and the trust anchor file');
  if (!tsq && !digest) throw new TypeError('verify needs the request file or the digest');
  if (digest && !/^[0-9a-f]{64}$/.test(digest)) throw new TypeError('the digest is 64 lowercase hex characters');
  const attime = attimeOf(at);
  for (const f of [tsr, caFile, tsq, untrusted].filter(Boolean)) if (!fs.existsSync(f)) return { ok: false, reason: `missing file: ${f}`, command: null };
  const trust = trustFile(caFile);
  if (!trust.ok) return { ok: false, reason: trust.error, command: null };
  if (tsq && digest) {
    const q = inspectRequest(tsq);
    if (!q.ok) return { ok: false, reason: `the request could not be read: ${q.error}`, command: null };
    if (q.imprint !== digest) return { ok: false, reason: `the request's imprint (${q.imprint}) is not the digest given (${digest})`, command: null };
  }
  const args = ['ts', '-verify', '-in', tsr, '-CAfile', caFile];
  if (tsq) args.push('-queryfile', tsq); else args.push('-digest', digest);
  if (untrusted) args.push('-untrusted', untrusted);
  if (attime) args.push('-attime', attime);
  const r = openssl(args);
  const okLine = /^Verification: OK$/m.test(r.stdout);
  if (r.status === 0 && okLine) return { ok: true, reason: 'Verification: OK', command: ['openssl', ...args] };
  const why = (r.stderr.match(/time stamp routines:[^:]+:([^:\n]+)/) || r.stderr.match(/routines:[^:]+:([^:\n]+)/) || [null, r.stderr.trim() || 'Verification: FAILED'])[1];
  return { ok: false, reason: why.trim(), command: ['openssl', ...args] };
}

// verifyChain({ snapshot, tsq, tsr, caFile, untrusted? }) -> { ok, digest, steps: [{ step, ok, detail }], token }
// From preserved files alone (the reader's 2A-03): the snapshot parses
// strictly and its digest is recomputed from its bytes; the request's
// imprint is that digest; the token's status is granted and its imprint
// is that digest and its nonce is the request's; the token verifies
// against the request (nonce) and the trust anchor (signature, path).
// Every step runs and is reported; ok is true only when all are.
function verifyChain({ snapshot, tsq, tsr, caFile, untrusted, at }) {
  const steps = [];
  const add = (step, ok, detail) => { steps.push({ step, ok, detail }); return ok; };
  const attime = attimeOf(at);
  const atIso = attime ? new Date(Number(attime) * 1000).toISOString() : null;
  let digest = null;
  try {
    const bytes = fs.readFileSync(snapshot);
    const snap = parseSnapshot(bytes);
    digest = snap.digest.slice('sha256:'.length);
    add('the snapshot parses strictly and its digest is recomputed from its bytes', true, `sha256:${digest}, ${snap.manifests} manifests`);
  } catch (e) {
    add('the snapshot parses strictly and its digest is recomputed from its bytes', false, e.message);
    return { ok: false, digest: null, steps, token: null };
  }
  const q = fs.existsSync(tsq) ? inspectRequest(tsq) : { ok: false, error: 'missing file' };
  add('the request reads back', q.ok, q.ok ? `nonce ${q.nonce}, certificate requested: ${q.certRequested}` : q.error);
  if (q.ok) add("the request's imprint is the snapshot's digest", q.imprint === digest, q.imprint || 'no imprint');
  const t = fs.existsSync(tsr) ? inspectToken(tsr) : { ok: false, error: 'missing file' };
  add('the token reads back', t.ok, t.ok ? `${t.status} policy ${t.policy} at ${t.time}` : t.error);
  if (t.ok) {
    add('the token is granted', t.status === 'Granted.', t.status);
    add("the token's imprint is the snapshot's digest", t.imprint === digest, t.imprint || 'no imprint');
    if (q.ok) add("the token's nonce is the request's", t.nonce === q.nonce, `${t.nonce} / ${q.nonce}`);
  }
  const trust = trustFile(caFile);
  const root = trust.ok ? rootFingerprint(caFile) : { ok: false, error: trust.error };
  add('the trust file holds exactly one certificate, the anchor, and no other PEM block', root.ok, root.ok ? root.fingerprint : root.error);
  // The algorithms, named from the evidence itself (Stage 3 step 2): read
  // here, judged by the policy. A chain whose algorithms cannot be read
  // does not hold.
  let algorithms = null;
  if (t.ok) {
    algorithms = chainAlgorithms({ tsr, untrusted, caFile, requestHash: q.ok ? q.hash : null, tokenHash: t.hash, at });
    add('the algorithms are read and named: the imprint\'s digest, the token\'s own signing digest and signature, and along the path the tool verified each certificate\'s signature and each public key with its size', algorithms.ok, algorithms.ok ? describeAlgorithms(algorithms) : algorithms.problems.join('; '));
  }
  if (q.ok && t.ok && root.ok) {
    const v = verify({ tsr, tsq, digest, caFile, untrusted, at });
    add(`the token verifies against the request and the trust anchor given (signature, path, nonce, imprint)${atIso ? `, at the recorded time ${atIso}` : ''}`, v.ok, v.reason);
  }
  return { ok: steps.every((s) => s.ok), digest: digest ? `sha256:${digest}` : null, steps, root: root.ok ? root.fingerprint : null, token: t.ok ? { policy: t.policy, time: t.time, tsa: t.tsa, serial: t.serial } : null, algorithms, at: atIso };
}

module.exports = { available, inspectRequest, inspectToken, trustFile, rootFingerprint, verify, verifyChain, inspectCertificates, tokenCertificates, cmsSignerInfo, verifiedPath, chainAlgorithms };
