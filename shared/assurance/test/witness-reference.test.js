'use strict';
// Stage 2A of the witness, after the reader's cold read (2A-02 to 2A-04):
// the reference verification procedure (witness/PROCEDURE.md) exercised
// end to end against a throwaway local timestamp authority made fresh for
// the test (its key never leaves the temporary directory, is never trusted
// by anything of ours and is deleted after): a request built with
// bin/witness-request.js and sent nowhere, named by its own digest and
// never rewritten (a second run makes a second file); a token produced
// locally; the whole chain re-established from the preserved files alone
// (verifyChain); the argument contract of verify; the policy check apart
// from the tool (the root's fingerprint against pinned anchors, the
// token's identifier against the approved list); the trust file held to
// exactly one certificate, with the two-root reproduction of the reader's
// recheck (2A-R01); the one acceptance rule, established only when the
// chain and the policy both hold; and the refusals of the falsification
// matrix with the reference tool's own reasons. Skipped, and said so,
// where openssl is absent. Nothing here contacts anything.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { buildSnapshot } = require('../witness/snapshot');
const ref = require('../witness/reference');
const { establish } = require('../witness/establish');
const { validateProof, buildReceiptSet, evaluate, checkPolicy } = require('../witness/receipts');
const { sha256Hex } = require('../lib/hash');

const REQUEST = path.join(__dirname, '..', 'bin', 'witness-request.js');
const skip = ref.available() ? false : 'openssl is not available here; the reference procedure is exercised where it is';
// What the throwaway authority's chain uses (P-256 keys, ECDSA with SHA-256), as a policy lists it.
const EC_ALGS = { digest: ['sha256'], signature: ['ecdsa-with-SHA256'], publicKey: ['id-ecPublicKey'] };

function sh(args, cwd) { return execFileSync('openssl', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); }
const requestFiles = (dir) => fs.readdirSync(dir).filter((f) => /^req-[0-9a-f]{64}\.tsq$/.test(f)).sort();

describe('the reference verification procedure, against a throwaway local authority', { skip }, () => {
  let dir; let proofs; let snapshotFile; let digest; let tsq; let tsr; let ca; let other; let firstOut; let tsrWeakSigner;
  before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-ref-'));
    proofs = path.join(dir, 'proofs');
    // The snapshot under test, from synthetic manifests, and its request, built and sent nowhere.
    const snap = buildSnapshot([{ path: 'manifest/symposium_session/2026-10-01.jsonl', versionId: 'null', bytes: Buffer.from('{"key":"a"}\n') }]);
    snapshotFile = path.join(dir, 'snapshot.txt');
    fs.writeFileSync(snapshotFile, snap.text);
    digest = snap.digest.slice('sha256:'.length);
    firstOut = execFileSync(process.execPath, [REQUEST, '--snapshot', snapshotFile, '--out', proofs], { encoding: 'utf8' });
    tsq = path.join(proofs, requestFiles(proofs)[0]);
    // The throwaway authority: a root, a signing certificate with the time-stamping purpose, a config; never trusted by anything of ours.
    sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=Throwaway Witness Test CA (never trusted)'], dir);
    fs.writeFileSync(path.join(dir, 'tsa.cnf'), '[req]\ndistinguished_name=dn\n[dn]\n[ext]\nextendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n');
    sh(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'tsa.key', '-out', 'tsa.csr', '-subj', '/CN=Throwaway Witness Test TSA (never trusted)', '-config', 'tsa.cnf'], dir);
    sh(['x509', '-req', '-in', 'tsa.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'tsa.pem', '-days', '2', '-extfile', 'tsa.cnf', '-extensions', 'ext'], dir);
    fs.writeFileSync(path.join(dir, 'ts.cnf'), '[tsa]\ndefault_tsa=t\n[t]\ndir=.\nserial=serial.txt\ncrypto_device=builtin\nsigner_cert=tsa.pem\ncerts=ca.pem\nsigner_key=tsa.key\nsigner_digest=sha256\ndefault_policy=1.3.6.1.4.1.99999.1\ndigests=sha256,sha1\naccuracy=secs:1\nordering=no\ntsa_name=yes\ness_cert_id_chain=no\ness_cert_id_alg=sha256\n');
    fs.writeFileSync(path.join(dir, 'serial.txt'), '01\n');
    tsr = path.join(proofs, 'response.tsr');
    const r = spawnSync('openssl', ['ts', '-reply', '-config', 'ts.cnf', '-queryfile', tsq, '-out', tsr], { cwd: dir, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    // The reader's adversarial authority (P3-S2-01): the same key and certificate, signing the token with SHA-1, over the SHA-256 request.
    fs.writeFileSync(path.join(dir, 'ts-sha1.cnf'), fs.readFileSync(path.join(dir, 'ts.cnf'), 'utf8').replace('signer_digest=sha256', 'signer_digest=sha1'));
    tsrWeakSigner = path.join(dir, 'sha1-signed.tsr');
    const w = spawnSync('openssl', ['ts', '-reply', '-config', 'ts-sha1.cnf', '-queryfile', tsq, '-out', tsrWeakSigner], { cwd: dir, encoding: 'utf8' });
    assert.equal(w.status, 0, w.stderr);
    ca = path.join(dir, 'ca.pem');
    sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'other.key', '-out', 'other.pem', '-days', '2', '-subj', '/CN=Some Other Root'], dir);
    other = path.join(dir, 'other.pem');
  });
  after(() => { fs.rmSync(dir, { recursive: true, force: true }); });

  it('the request command names the request by its own digest, prints the digests and the fields, and sends nothing', () => {
    assert.match(firstOut, /^witness request: built, not sent; this command has no network capability\n/);
    assert.ok(firstOut.includes(`snapshot digest: sha256:${digest}`));
    const reqDigest = sha256Hex(fs.readFileSync(tsq));
    assert.ok(firstOut.includes(`request digest: sha256:${reqDigest}`));
    assert.equal(path.basename(tsq), `req-${reqDigest}.tsq`);
    assert.match(firstOut, /Nonce: 0x[0-9A-F]+/);
    assert.match(firstOut, /Certificate required: yes/);
    assert.match(firstOut, /<authority URL, not chosen here>/);
    // --fail-with-body, so a failed attempt's body is kept for examination (the reader's 2A-R02); bare --fail would drop it.
    assert.match(firstOut, /curl --fail-with-body --max-time 30 -sS .* -D response\.headers -o response\.bin -w '%\{http_code\}\\n'/);
    assert.doesNotMatch(firstOut, /--fail /);
  });
  it('a second run for the same snapshot makes a second request with its own nonce and name, and the first file is untouched (the reader\'s 2A-02)', () => {
    const before = fs.readFileSync(tsq);
    execFileSync(process.execPath, [REQUEST, '--snapshot', snapshotFile, '--out', proofs], { encoding: 'utf8' });
    const files = requestFiles(proofs);
    assert.equal(files.length, 2);
    assert.ok(fs.readFileSync(tsq).equals(before), 'the first request keeps its exact bytes');
    const second = path.join(proofs, files.find((f) => f !== path.basename(tsq)));
    assert.notEqual(ref.inspectRequest(second).nonce, ref.inspectRequest(tsq).nonce);
    assert.equal(ref.inspectRequest(second).imprint, digest, 'the same snapshot, a different request');
    fs.unlinkSync(second);
  });
  it('the token reads back with the snapshot digest as its imprint, a policy, a time and the nonce', () => {
    const t = ref.inspectToken(tsr);
    assert.ok(t.ok, t.error);
    assert.equal(t.status, 'Granted.');
    assert.equal(t.imprint, digest);
    assert.equal(t.policy, '1.3.6.1.4.1.99999.1');
    assert.match(t.time, /2026 GMT$/);
    assert.match(t.nonce, /^0x[0-9A-F]+$/);
    assert.match(t.tsa, /Throwaway Witness Test TSA/);
  });
  it('verifies by request file (binding the nonce) and by digest; given both, it requires them to agree (the reader\'s 2A-03)', () => {
    assert.equal(ref.verify({ tsr, tsq, caFile: ca }).ok, true);
    assert.equal(ref.verify({ tsr, digest, caFile: ca }).ok, true);
    assert.equal(ref.verify({ tsr, tsq, digest, caFile: ca }).ok, true);
    const disagree = ref.verify({ tsr, tsq, digest: sha256Hex(Buffer.from('x')), caFile: ca });
    assert.equal(disagree.ok, false);
    assert.match(disagree.reason, /the request's imprint .* is not the digest given/);
    assert.equal(disagree.command, null, 'refused before the tool ran');
  });
  it('re-establishes the whole chain from the preserved files alone, and fails on a swapped snapshot at the imprint step (the reader\'s 2A-03)', () => {
    const chain = ref.verifyChain({ snapshot: snapshotFile, tsq, tsr, caFile: ca });
    assert.equal(chain.ok, true, JSON.stringify(chain.steps));
    assert.equal(chain.digest, `sha256:${digest}`);
    assert.deepEqual(chain.steps.map((s) => s.ok), [true, true, true, true, true, true, true, true, true, true]);
    assert.match(chain.steps[8].step, /^the algorithms are read and named/); assert.match(chain.steps[8].detail, /^imprint sha256; the token signed with sha256 and ecdsa-with-SHA256; certificate signatures ecdsa-with-SHA256; keys id-ecPublicKey 256 bit \(1 on the path the tool verified, 0 read and left out\)$/);
    assert.deepEqual(chain.algorithms.path, ['CN = Throwaway Witness Test TSA (never trusted)', 'CN = Throwaway Witness Test CA (never trusted)'], 'the path as the tool printed it, the signer then the anchor');
    assert.equal(chain.token.policy, '1.3.6.1.4.1.99999.1');
    assert.equal(chain.root, ref.rootFingerprint(ca).fingerprint);
    const otherSnap = buildSnapshot([{ path: 'manifest/symposium_session/2026-10-02.jsonl', versionId: 'null', bytes: Buffer.from('{"key":"b"}\n') }]);
    const swapped = path.join(dir, 'other-snapshot.txt'); fs.writeFileSync(swapped, otherSnap.text);
    const bad = ref.verifyChain({ snapshot: swapped, tsq, tsr, caFile: ca });
    assert.equal(bad.ok, false);
    const imprintStep = bad.steps.find((s) => /request's imprint is the snapshot's digest/.test(s.step));
    assert.equal(imprintStep.ok, false);
    assert.equal(bad.steps.find((s) => /token's imprint is the snapshot's digest/.test(s.step)).ok, false);
    const malformed = ref.verifyChain({ snapshot: path.join(dir, 'ts.cnf'), tsq, tsr, caFile: ca });
    assert.equal(malformed.ok, false); assert.equal(malformed.steps[0].ok, false);
  });
  it('the policy is checked apart from the tool: the root\'s fingerprint against pinned anchors, the token\'s identifier against the approved list (the reader\'s 2A-04)', () => {
    const fp = ref.rootFingerprint(ca);
    assert.ok(fp.ok); assert.match(fp.fingerprint, /^sha256:[0-9a-f]{64}$/);
    const der = execFileSync('openssl', ['x509', '-in', ca, '-outform', 'DER'], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
    assert.equal(fp.fingerprint, `sha256:${sha256Hex(der)}`, 'the fingerprint is the SHA-256 of the certificate\'s DER bytes');
    const tokenPolicy = ref.inspectToken(tsr).policy;
    const algorithms = ref.verifyChain({ snapshot: snapshotFile, tsq, tsr, caFile: ca }).algorithms;
    assert.ok(algorithms && algorithms.ok, algorithms && algorithms.problems.join('; '));
    const policy = { formatVersion: 1, authority: 'throwaway-local', kind: 'rfc3161', trustAnchors: [{ fingerprint: fp.fingerprint, subject: 'CN=Throwaway Witness Test CA (never trusted)' }], acceptedPolicies: [], acceptedAlgorithms: EC_ALGS };
    const unapproved = checkPolicy({ policy, rootFingerprint: fp.fingerprint, tokenPolicy, algorithms });
    assert.equal(unapproved.ok, false); assert.ok(unapproved.errors.some((e) => /policy_identifier_not_yet_approved/.test(e)), 'a token never approves its own identifier');
    const approved = checkPolicy({ policy: { ...policy, acceptedPolicies: [tokenPolicy] }, rootFingerprint: fp.fingerprint, tokenPolicy, algorithms });
    assert.deepEqual(approved, { ok: true, errors: [] });
    const otherFp = ref.rootFingerprint(other).fingerprint;
    const notPinned = checkPolicy({ policy: { ...policy, acceptedPolicies: [tokenPolicy] }, rootFingerprint: otherFp, tokenPolicy, algorithms });
    assert.ok(notPinned.errors.some((e) => /root_not_pinned/.test(e)));
    const wrongOid = checkPolicy({ policy: { ...policy, acceptedPolicies: ['1.2.3'] }, rootFingerprint: fp.fingerprint, tokenPolicy, algorithms });
    assert.ok(wrongOid.errors.some((e) => /policy_identifier_not_approved/.test(e)));
    // The algorithms, read from the evidence and judged by the policy (Stage 3 step 2).
    assert.deepEqual({ imprint: algorithms.imprint, signing: algorithms.signing, signatures: algorithms.signatures, keys: algorithms.publicKeys }, { imprint: 'sha256', signing: { digest: 'sha256', signature: 'ecdsa-with-SHA256', effective: 'ecdsa-with-SHA256' }, signatures: ['ecdsa-with-SHA256'], keys: [{ algorithm: 'id-ecPublicKey', bits: 256 }] });
    assert.deepEqual(algorithms.certificates.map((c) => c.where), ['path', 'anchor'], 'the signer on the path, the root as the anchor');
    const rsaOnly = checkPolicy({ policy: { ...policy, acceptedPolicies: [tokenPolicy], acceptedAlgorithms: { digest: ['sha256'], signature: ['sha256WithRSAEncryption'], publicKey: ['rsaEncryption'] } }, rootFingerprint: fp.fingerprint, tokenPolicy, algorithms });
    assert.ok(rsaOnly.errors.some((e) => /algorithm_not_accepted: signature ecdsa-with-SHA256/.test(e)) && rsaOnly.errors.some((e) => /algorithm_not_accepted: publicKey id-ecPublicKey/.test(e)), rsaOnly.errors.join('; '));
  });
  it('a trust file with more than one certificate is refused before the tool runs: the tool trusts every certificate in it, while a fingerprint names only the first (the reader\'s 2A-R01)', () => {
    // The reproduction. The token was signed under `ca`; `other` is the root a policy approves.
    // The tool alone accepts the token under a file holding other then ca, and the fingerprint of that file's first certificate is other's.
    const combined = path.join(dir, 'approved-then-stranger.pem');
    fs.writeFileSync(combined, fs.readFileSync(other, 'utf8') + fs.readFileSync(ca, 'utf8'));
    const raw = spawnSync('openssl', ['ts', '-verify', '-in', tsr, '-queryfile', tsq, '-CAfile', combined], { encoding: 'utf8' });
    assert.match(raw.stdout, /Verification: OK/, 'the hazard: the tool accepts the token through the second root');
    assert.equal(sh(['x509', '-in', combined, '-noout', '-fingerprint', '-sha256']).trim(), sh(['x509', '-in', other, '-noout', '-fingerprint', '-sha256']).trim(), 'and a fingerprint of the file names the first, approved root');
    // The wrapper refuses the file everywhere, before the tool runs.
    const t = ref.trustFile(combined);
    assert.deepEqual([t.ok, t.certificates, t.others], [false, 2, 0]);
    const fp = ref.rootFingerprint(combined);
    assert.equal(fp.ok, false); assert.match(fp.error, /trust_file_not_single: the trust file holds 2 certificate\(s\)/);
    const v = ref.verify({ tsr, tsq, caFile: combined });
    assert.equal(v.ok, false); assert.match(v.reason, /trust_file_not_single/); assert.equal(v.command, null, 'refused before the tool ran');
    const chain = ref.verifyChain({ snapshot: snapshotFile, tsq, tsr, caFile: combined });
    assert.equal(chain.ok, false);
    assert.equal(chain.steps.find((s) => /trust file holds exactly one certificate/.test(s.step)).ok, false);
    assert.ok(!chain.steps.some((s) => /verifies against the request/.test(s.step)), 'the verification step did not run');
    assert.equal(chain.root, null);
    // A trust file carrying anything beside the one certificate is refused too (here a key; a CRL likewise).
    const withKey = path.join(dir, 'root-and-key.pem');
    fs.writeFileSync(withKey, fs.readFileSync(ca, 'utf8') + fs.readFileSync(path.join(dir, 'ca.key'), 'utf8'));
    const k = ref.trustFile(withKey);
    assert.deepEqual([k.ok, k.certificates, k.others], [false, 1, 1]);
    assert.equal(ref.verify({ tsr, tsq, caFile: withKey }).command, null);
    assert.equal(ref.trustFile(path.join(dir, 'ts.cnf')).certificates, 0, 'a file with no certificate');
    // One certificate alone passes the file rule, and the tool then decides on the path: the signer's root verifies, the approved but unrelated root does not.
    assert.deepEqual(ref.trustFile(ca), { ok: true, certificates: 1, others: 0, error: null });
    assert.equal(ref.verify({ tsr, tsq, caFile: ca }).ok, true);
    assert.match(ref.verify({ tsr, tsq, caFile: other }).reason, /certificate verify error/);
  });
  it('a timestamp is established only when the chain verifies and the pinned policy approves the root and the identifier; either failing alone, or a check that cannot be completed, is not established (the reader\'s 2A-R01)', () => {
    const fp = ref.rootFingerprint(ca).fingerprint;
    const tokenPolicy = ref.inspectToken(tsr).policy;
    const policy = { formatVersion: 1, authority: 'throwaway-local', kind: 'rfc3161', trustAnchors: [{ fingerprint: fp, subject: 'CN=Throwaway Witness Test CA (never trusted)' }], acceptedPolicies: [tokenPolicy], acceptedAlgorithms: EC_ALGS };
    const good = establish({ snapshot: snapshotFile, tsq, tsr, caFile: ca, policy });
    assert.equal(good.established, true, good.reasons.join('; ')); assert.equal(good.outcome, 'established'); assert.deepEqual(good.reasons, []);
    assert.equal(good.root, fp); assert.equal(good.chain.ok, true); assert.deepEqual(good.policy, { ok: true, errors: [] });
    // The cryptography fails while the policy would pass: not established.
    const bad = path.join(dir, 'bad2.tsr');
    const bytes = Buffer.from(fs.readFileSync(tsr)); bytes[bytes.length - 5] ^= 1; fs.writeFileSync(bad, bytes);
    const tampered = establish({ snapshot: snapshotFile, tsq, tsr: bad, caFile: ca, policy });
    assert.equal(tampered.established, false); assert.equal(tampered.outcome, 'not_established');
    assert.ok(tampered.reasons.some((r) => /^chain: .*signature failure/.test(r)), tampered.reasons.join('; '));
    // Since the reader's P3-S2-02 the policy half cannot pass over a broken signature either: the tool names no signer, so no algorithm is read, and the policy says so.
    assert.equal(tampered.policy.ok, false); assert.ok(tampered.policy.errors.some((e) => /^algorithms_not_given/.test(e)), tampered.policy.errors.join('; '));
    assert.ok(tampered.chain.algorithms && !tampered.chain.algorithms.ok && tampered.chain.algorithms.problems.some((p) => /no signer is named/.test(p)));
    const otherSnap = buildSnapshot([{ path: 'manifest/symposium_session/2026-10-02.jsonl', versionId: 'null', bytes: Buffer.from('{"key":"b"}\n') }]);
    const swapped = path.join(dir, 'other-snapshot-2.txt'); fs.writeFileSync(swapped, otherSnap.text);
    const wrongSnapshot = establish({ snapshot: swapped, tsq, tsr, caFile: ca, policy });
    assert.equal(wrongSnapshot.established, false); assert.ok(wrongSnapshot.reasons.some((r) => /^chain: the request's imprint/.test(r)));
    // The cryptography passes while the policy fails: not established.
    const unapproved = establish({ snapshot: snapshotFile, tsq, tsr, caFile: ca, policy: { ...policy, acceptedPolicies: [] } });
    assert.equal(unapproved.established, false); assert.equal(unapproved.chain.ok, true, 'the chain half passed on its own, and that was not enough');
    assert.ok(unapproved.reasons.some((r) => /^policy: policy_identifier_not_yet_approved/.test(r)));
    const otherFp = ref.rootFingerprint(other).fingerprint;
    const unpinned = establish({ snapshot: snapshotFile, tsq, tsr, caFile: ca, policy: { ...policy, trustAnchors: [{ fingerprint: otherFp }] } });
    assert.equal(unpinned.established, false); assert.ok(unpinned.reasons.some((r) => /^policy: root_not_pinned/.test(r)));
    // The approved root alone, which did not sign: the chain fails on the path; not established.
    const approvedOnly = establish({ snapshot: snapshotFile, tsq, tsr, caFile: other, policy: { ...policy, trustAnchors: [{ fingerprint: otherFp }] } });
    assert.equal(approvedOnly.established, false); assert.ok(approvedOnly.reasons.some((r) => /certificate verify error/.test(r)));
    // The two-root file under the approved policy: refused at the trust file, never established.
    const combined = path.join(dir, 'approved-then-stranger-2.pem');
    fs.writeFileSync(combined, fs.readFileSync(other, 'utf8') + fs.readFileSync(ca, 'utf8'));
    const bypass = establish({ snapshot: snapshotFile, tsq, tsr, caFile: combined, policy: { ...policy, trustAnchors: [{ fingerprint: otherFp }] } });
    assert.equal(bypass.established, false); assert.ok(bypass.reasons.some((r) => /trust_file_not_single/.test(r)));
    // A check that cannot be completed is not established, and says so.
    const missing = establish({ snapshot: snapshotFile, tsq, tsr: path.join(dir, 'none.tsr'), caFile: ca, policy });
    assert.equal(missing.established, false); assert.ok(missing.reasons.some((r) => /^chain: the token reads back: missing file/.test(r)));
    const noPolicy = establish({ snapshot: snapshotFile, tsq, tsr, caFile: ca });
    assert.equal(noPolicy.established, false); assert.ok(noPolicy.reasons.some((r) => /^policy: /.test(r)));
    const notGiven = establish({ snapshot: snapshotFile, tsq, tsr, policy });
    assert.equal(notGiven.outcome, 'not_checked'); assert.equal(notGiven.established, false);
  });
  it('refuses a wrong digest, a wrong trust anchor, a tampered token, and another request\'s nonce, each with the reference tool\'s own reason', () => {
    const wrong = ref.verify({ tsr, digest: sha256Hex(Buffer.from('x')), caFile: ca });
    assert.equal(wrong.ok, false); assert.match(wrong.reason, /message imprint mismatch/);
    const anchor = ref.verify({ tsr, digest, caFile: other });
    assert.equal(anchor.ok, false); assert.match(anchor.reason, /certificate verify error/);
    const bad = path.join(dir, 'bad.tsr');
    const bytes = Buffer.from(fs.readFileSync(tsr)); bytes[bytes.length - 5] ^= 1; fs.writeFileSync(bad, bytes);
    const tampered = ref.verify({ tsr: bad, digest, caFile: ca });
    assert.equal(tampered.ok, false); assert.match(tampered.reason, /signature failure/);
    const tsq2 = path.join(dir, 'other.tsq');
    sh(['ts', '-query', '-digest', digest, '-sha256', '-cert', '-out', tsq2], dir);
    const replay = ref.verify({ tsr, tsq: tsq2, caFile: ca });
    assert.equal(replay.ok, false); assert.match(replay.reason, /nonce mismatch/);
    const missing = ref.verify({ tsr: path.join(dir, 'none.tsr'), digest, caFile: ca });
    assert.equal(missing.ok, false); assert.match(missing.reason, /missing file/);
  });
  it('an algorithm the table refuses is refused by name, whatever the tool says (Stage 3 step 2): a SHA-1 request and its token, valid to the tool, are never established; an unknown name is refused as unknown', () => {
    const crypto = require('node:crypto');
    const sha1 = crypto.createHash('sha1').update(fs.readFileSync(snapshotFile)).digest('hex');
    const tsq1 = path.join(dir, 'sha1.tsq'); const tsr1 = path.join(dir, 'sha1.tsr');
    sh(['ts', '-query', '-digest', sha1, '-sha1', '-cert', '-out', tsq1], dir);
    const r = spawnSync('openssl', ['ts', '-reply', '-config', 'ts.cnf', '-queryfile', tsq1, '-out', tsr1], { cwd: dir, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(ref.verify({ tsr: tsr1, tsq: tsq1, caFile: ca }).ok, true, 'the tool itself verifies a SHA-1 token under this root');
    const q = ref.inspectRequest(tsq1); const t = ref.inspectToken(tsr1);
    assert.equal(q.hash, 'sha1'); assert.equal(t.hash, 'sha1');
    const algorithms = ref.chainAlgorithms({ tsr: tsr1, caFile: ca, requestHash: q.hash, tokenHash: t.hash });
    assert.equal(algorithms.ok, true); assert.equal(algorithms.imprint, 'sha1');
    const fp = ref.rootFingerprint(ca).fingerprint;
    const policy = { formatVersion: 1, authority: 'throwaway-local', kind: 'rfc3161', trustAnchors: [{ fingerprint: fp }], acceptedPolicies: [t.policy], acceptedAlgorithms: EC_ALGS };
    const judged = checkPolicy({ policy, rootFingerprint: fp, tokenPolicy: t.policy, algorithms });
    assert.equal(judged.ok, false); assert.ok(judged.errors.some((e) => /^algorithm_refused: digest sha1 is refused .*met as the message imprint/.test(e)), judged.errors.join('; '));
    // Even a policy that tried to list sha1 is refused at validation: a policy cannot accept what the table refuses.
    const tried = checkPolicy({ policy: { ...policy, acceptedAlgorithms: { ...EC_ALGS, digest: ['sha1'] } }, rootFingerprint: fp, tokenPolicy: t.policy, algorithms });
    assert.ok(tried.errors.some((e) => /^policy_algorithm_refused: digest sha1/.test(e)), tried.errors.join('; '));
    // The decision over the SHA-1 files: not established, the algorithm named among the reasons.
    const decided = establish({ snapshot: snapshotFile, tsq: tsq1, tsr: tsr1, caFile: ca, policy });
    assert.equal(decided.established, false);
    assert.ok(decided.reasons.some((e) => /^policy: algorithm_refused: digest sha1/.test(e)), decided.reasons.join('; '));
    // A name the table does not know is refused as unknown, never passed through.
    const unknown = checkPolicy({ policy, rootFingerprint: fp, tokenPolicy: t.policy, algorithms: { ...algorithms, imprint: 'blake3' } });
    assert.ok(unknown.errors.some((e) => /^algorithm_unknown: digest blake3/.test(e)));
  });
  it('the reader\'s adversarial token (P3-S2-01): a SHA-256 imprint, an ECDSA/SHA-256 signer certificate, and the token itself signed with SHA-1; the tool verifies it; the reading names the token\'s own signing digest and signature and the policy refuses both, never substituting the certificate\'s algorithm', () => {
    assert.equal(ref.verify({ tsr: tsrWeakSigner, tsq, caFile: ca }).ok, true, 'OpenSSL verifies a token signed with SHA-1 under this root');
    const t = ref.inspectToken(tsrWeakSigner);
    assert.equal(t.hash, 'sha256', 'the imprint is SHA-256: nothing in the imprint gives the weak signer away');
    const chain = ref.verifyChain({ snapshot: snapshotFile, tsq, tsr: tsrWeakSigner, caFile: ca });
    assert.equal(chain.ok, true, 'the chain holds to the tool; the policy is where the refusal belongs');
    assert.deepEqual(chain.algorithms.signing, { digest: 'sha1', signature: 'ecdsa-with-SHA1', effective: 'ecdsa-with-SHA1' }, 'read from the token\'s own SignerInfo');
    assert.deepEqual(chain.algorithms.signatures, ['ecdsa-with-SHA256'], 'the certificate\'s signature, apart, is SHA-256');
    const fp = ref.rootFingerprint(ca).fingerprint;
    const policy = { formatVersion: 1, authority: 'throwaway-local', kind: 'rfc3161', trustAnchors: [{ fingerprint: fp }], acceptedPolicies: [t.policy], acceptedAlgorithms: EC_ALGS };
    const judged = checkPolicy({ policy, rootFingerprint: fp, tokenPolicy: t.policy, algorithms: chain.algorithms });
    assert.equal(judged.ok, false);
    assert.ok(judged.errors.some((e) => /^algorithm_refused: digest sha1 .*met as the token's signing digest$/.test(e)), judged.errors.join('; '));
    assert.ok(judged.errors.some((e) => /^algorithm_refused: signature ecdsa-with-SHA1 .*met as the token's signature \(ecdsa-with-SHA1\)$/.test(e)), judged.errors.join('; '));
    const decided = establish({ snapshot: snapshotFile, tsq, tsr: tsrWeakSigner, caFile: ca, policy });
    assert.equal(decided.established, false); assert.equal(decided.chain.ok, true);
    assert.ok(decided.reasons.some((e) => /^policy: algorithm_refused: digest sha1 .*the token's signing digest/.test(e)) && decided.reasons.some((e) => /^policy: algorithm_refused: signature ecdsa-with-SHA1/.test(e)), decided.reasons.join('; '));
    // The properly signed token of the same authority, under the same policy, is established: the refusal is the signer's digest, not the authority.
    assert.equal(establish({ snapshot: snapshotFile, tsq, tsr, caFile: ca, policy }).established, true);
  });
  it('the path is the tool\'s, not inferred (P3-S2-02): the signer is the certificate the tool verified the signature with, the path the chain the tool printed to the anchor; a tampered token names no signer; a root the tool cannot reach gives no path', () => {
    const chain = ref.verifyChain({ snapshot: snapshotFile, tsq, tsr, caFile: ca });
    const signerFp = ref.inspectCertificates(fs.readFileSync(path.join(dir, 'tsa.pem'), 'latin1')).certificates[0].fingerprint;
    assert.equal(chain.algorithms.certificates[0].where, 'path'); assert.equal(chain.algorithms.certificates[0].fingerprint, signerFp, 'the signer the tool named is the authority\'s signing certificate');
    assert.equal(chain.algorithms.certificates[1].where, 'anchor'); assert.equal(chain.algorithms.certificates[1].fingerprint, ref.rootFingerprint(ca).fingerprint);
    const bad = path.join(dir, 'bad3.tsr');
    const bytes = Buffer.from(fs.readFileSync(tsr)); bytes[bytes.length - 5] ^= 1; fs.writeFileSync(bad, bytes);
    const tampered = ref.verifyChain({ snapshot: snapshotFile, tsq, tsr: bad, caFile: ca });
    assert.equal(tampered.algorithms.ok, false); assert.ok(tampered.algorithms.problems.some((p) => /the token's signature does not verify, so no signer is named/.test(p)), tampered.algorithms.problems.join('; '));
    const unreachable = ref.verifyChain({ snapshot: snapshotFile, tsq, tsr, caFile: other });
    assert.equal(unreachable.algorithms.ok, false); assert.ok(unreachable.algorithms.problems.some((p) => /the tool did not verify a path from the signer to the anchor/.test(p)), unreachable.algorithms.problems.join('; '));
    const policy = { formatVersion: 1, authority: 'throwaway-local', kind: 'rfc3161', trustAnchors: [{ fingerprint: ref.rootFingerprint(other).fingerprint }], acceptedPolicies: [ref.inspectToken(tsr).policy], acceptedAlgorithms: EC_ALGS };
    const decided = establish({ snapshot: snapshotFile, tsq, tsr, caFile: other, policy });
    assert.equal(decided.established, false); assert.ok(decided.reasons.some((e) => /^policy: algorithms_not_given/.test(e)), 'with no verified path there are no algorithms, and nothing is established');
  });
  it('the preserved proof names its request, takes the receipt shapes, and the throwaway authority is "unknown authority" to the receipt reader, never a pass', () => {
    const bytes = fs.readFileSync(tsr);
    const reqDigest = sha256Hex(fs.readFileSync(tsq));
    const p = validateProof({ digest: sha256Hex(bytes), bytes, request: fs.readFileSync(tsq), sidecar: { kind: 'rfc3161', authority: 'throwaway-local', snapshot: `sha256:${digest}`, formatVersion: 1, request: reqDigest, obtainedAt: '2026-10-14T00:00:00Z' } });
    assert.ok(p.ok, p.errors.join('; '));
    assert.equal(p.proof.hasRequest, true);
    assert.equal(p.proof.request, reqDigest);
    const wrongReq = validateProof({ digest: sha256Hex(bytes), bytes, request: Buffer.from('not the request'), sidecar: { kind: 'rfc3161', authority: 'throwaway-local', snapshot: `sha256:${digest}`, formatVersion: 1, request: reqDigest } });
    assert.ok(wrongReq.errors.some((e) => /request_mismatch/.test(e)));
    const set = buildReceiptSet(`sha256:${digest}`, [p.proof]);
    const r = evaluate(set, new Map([[p.proof.digest, p.proof]]), new Map());
    assert.equal(r.proofs[0].status, 'unknown-authority');
    assert.equal(r.established, false);
  });
  it('the request command and the reference wrapper start only openssl, have no network module and read no environment variable', () => {
    const src = fs.readFileSync(REQUEST, 'utf8');
    assert.doesNotMatch(src, /require\(['"](node:)?(http|https|net|dns|tls|dgram)['"]\)/);
    assert.doesNotMatch(src, /@aws-sdk|fetch\(|XMLHttpRequest|WebSocket|process\.env/);
    const spawned = [...src.matchAll(/execFileSync\('([^']+)'/g)].map((m) => m[1]);
    assert.deepEqual([...new Set(spawned)], ['openssl']);
    const refSrc = fs.readFileSync(path.join(__dirname, '..', 'witness', 'reference.js'), 'utf8');
    assert.doesNotMatch(refSrc, /require\(['"](node:)?(http|https|net|dns|tls|dgram)['"]\)|process\.env|fetch\(/);
    assert.deepEqual([...new Set([...refSrc.matchAll(/(?:execFileSync|spawnSync)\('([^']+)'/g)].map((m) => m[1]))], ['openssl']);
    const estSrc = fs.readFileSync(path.join(__dirname, '..', 'witness', 'establish.js'), 'utf8');
    assert.doesNotMatch(estSrc, /require\(['"](node:)?(http|https|net|dns|tls|dgram|child_process)['"]\)|process\.env|fetch\(/, 'the decision starts nothing itself');
  });
});
