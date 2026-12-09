#!/usr/bin/env node
'use strict';
// The lab's own checker, behind the package's interface (INTERFACE.md): one case file in, one JSON answer
// out. It is NOT in the package; an outside checker writes its own. It is here so that the lab's checker is
// run by the same runner over the same cases, from an unpacked package, which shows the package stands
// alone. Every input path is read from the folder it runs in (the package's), never from this repository's
// fixtures. Each kind is answered as shared/assurance/test/conformance-vectors.test.js reads the lab's
// checker for it.
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');

const LAYER = path.resolve(__dirname, '..', '..', 'shared');
const { verifyBundle } = require(path.join(LAYER, 'assurance', 'verify'));
const { parseMap } = require(path.join(LAYER, 'assurance', 'resolve'));
const { coverage } = require(path.join(LAYER, 'assurance', 'witness', 'coverage'));
const { coverageInputs } = require(path.join(LAYER, 'assurance', 'witness', 'coverage-files'));
const reference = require(path.join(LAYER, 'assurance', 'witness', 'reference'));
const { establish, establishDigest } = require(path.join(LAYER, 'assurance', 'witness', 'establish'));
const { artifactFilename, artifactKey, manifestPath } = require(path.join(LAYER, 'storage', 'layout'));

const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const NO_MAP = Object.freeze({ map: null, error: 'absent' });

function untar(file) {
  const tar = zlib.gunzipSync(fs.readFileSync(file)); const out = new Map();
  for (let o = 0; o + 512 <= tar.length;) {
    const h = tar.subarray(o, o + 512);
    if (h.every((b) => b === 0)) break;
    const field = (s, n) => h.subarray(s, s + n).toString('latin1').replace(/\0.*$/s, '');
    const name = (field(345, 155) ? `${field(345, 155)}/` : '') + field(0, 100);
    const size = parseInt(field(124, 12).trim() || '0', 8); const type = field(156, 1);
    if (type === '0' || type === '') out.set(name, tar.subarray(o + 512, o + 512 + size));
    o += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}
const nameOf = (s) => String(s).replace(/(\w+) = ("([^"]*)"|[^,]*)/g, (_, k, v, q) => `${k}=${q !== undefined ? q : v}`);
const timeOf = (s) => { const d = new Date(String(s).replace(/ GMT$/, ' UTC')); return Number.isNaN(d.getTime()) ? null : d.toISOString().replace(/\.000Z$/, 'Z'); };
const checksOf = (r) => ({ verdict: r.verdict, checks: (r.checks || []).map((c) => ({ id: c.id, status: c.status, code: c.code })) });

function witness(i, at) {
  if (!reference.available()) return { notRun: 'no OpenSSL here' };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'adapter-witness-'));
  try {
    const pkg = untar(i.package);
    const file = (inside) => { if (!inside) return null; const name = inside.replace(/ \(inside the package\)$/, ''); const out = path.join(tmp, path.basename(name)); fs.writeFileSync(out, pkg.get(name)); return out; };
    let caFile;
    if (/^two\.pem/.test(i.root)) {
      const dir = [...pkg.keys()].find((k) => k.endsWith('/trust/digicert/root-2026-10-14.pem')).replace(/root-2026-10-14\.pem$/, '');
      caFile = path.join(tmp, 'two.pem'); fs.writeFileSync(caFile, Buffer.concat([pkg.get(`${dir}root-2026-10-14.pem`), pkg.get(`${dir}chain-2026-10-14.pem`)]));
    } else caFile = file(i.root);
    const untrusted = file(i.chain); const policy = JSON.parse(fs.readFileSync(i.policy, 'utf8'));
    const out = {};
    let r = null;
    if (!i.request && i.digest) out.outcome = establishDigest({ digest: i.digest, tsr: i.token, caFile, untrusted: untrusted || undefined, policy, at }).outcome;
    else { r = establish({ snapshot: i.inventory, tsq: i.request, tsr: i.token, caFile, untrusted: untrusted || undefined, policy, at }); out.outcome = r.outcome; }
    const anchor = reference.rootFingerprint(caFile);
    out.rootFingerprintPinned = Boolean(anchor.ok && policy.trustAnchors.some((t) => t.fingerprint === anchor.fingerprint));
    const t = reference.trustFile(caFile);
    out.refusedBeforeTheTool = Boolean(t.certificates === 2 && !t.ok && r && !r.chain.steps.some((x) => x.ok && /verifies against the request and the trust anchor/.test(x.step)));
    if (out.outcome !== 'established') return out;
    const req = reference.inspectRequest(i.request); const tok = reference.inspectToken(i.token); const alg = r.chain.algorithms;
    Object.assign(out, {
      inventoryDigest: `sha256:${sha256(fs.readFileSync(i.inventory))}`,
      requestImprint: req.imprint, tokenImprint: tok.imprint, imprintAlgorithm: tok.hash, nonce: tok.nonce, status: tok.status, policyOid: tok.policy, time: timeOf(tok.time),
      trustFileCertificates: t.certificates, rootFingerprint: r.root,
      algorithms: { imprint: alg.imprint, signerDigest: alg.signing.digest, tokenSignature: alg.signing.effective, path: { signatures: alg.signatures.join(', '), keys: alg.publicKeys.map((k) => `${k.algorithm}, ${k.bits} bits`).join('; ') } },
      signer: nameOf(alg.path[0]), path: alg.path.map(nameOf), tokenCertificates: reference.tokenCertificates(i.token).certificates.length,
    });
    if (i.dayFile) {
      const rel = path.relative(path.dirname(i.inventory), i.dayFile).split(path.sep).join('/');
      const line = fs.readFileSync(i.inventory, 'utf8').split('\n').find((l) => l.startsWith(`${rel} `));
      const [p, version, digest] = String(line).split(' ');
      out.listed = { path: p, versionId: Buffer.from(version || '', 'base64url').toString('utf8'), sha256: String(digest).replace(/^sha256:/, ''), dayFileSha256: sha256(fs.readFileSync(i.dayFile)) };
    }
    return out;
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}

function answer(c) {
  const i = c.inputs;
  if (c.kind === 'bundle') return checksOf(verifyBundle(i.bundle, { pinned: i.map ? parseMap(fs.readFileSync(i.map)) : NO_MAP }));
  if (c.kind === 'refusal') return checksOf(verifyBundle(i.target, { pinned: NO_MAP }));
  if (c.kind === 'coverage') {
    const r = coverage(coverageInputs(i));
    return { outcome: r.outcome, code: r.code, steps: r.steps.map((s) => ({ code: s.code, status: s.status })), path: r.facts ? r.facts.path : r.path };
  }
  if (c.kind === 'witness') return witness(i, i.attime);
  if (c.kind === 'filename') {
    try {
      const filename = artifactFilename(i.topic, i.sessionId, i.saveTime, i.artifactType);
      return { filename, key: artifactKey(i.artifactType, i.schemaVersion, i.runType, filename), dayFile: manifestPath(i.artifactType, i.saveTime.slice(0, 10)) };
    } catch { return { refused: true }; }
  }
  return { notRun: `a kind this adapter does not know: ${c.kind}` };
}

if (require.main === module) process.stdout.write(`${JSON.stringify(answer(JSON.parse(fs.readFileSync(process.argv[2], 'utf8'))))}\n`);

module.exports = { answer };
