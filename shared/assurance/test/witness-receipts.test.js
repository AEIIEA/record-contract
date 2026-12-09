'use strict';
// Stage 1 of the witness (plan §4c; the reader's W2-02): proofs are
// immutable, content-addressed files with a strict sidecar; a receipt set
// is a generated view that is detected when edited; a policy is the
// verifier's own and never taken from a receipt; a proof for an authority
// with no policy is "unknown authority"; nothing is verified at Stage 1
// and every result says so; two readings of time are kept apart.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { validateProof, buildReceiptSet, validateReceiptSet, validatePolicy, evaluate, timeModel, KINDS } = require('../witness/receipts');
const { sha256Hex } = require('../lib/hash');

const SNAP = `sha256:${'a'.repeat(64)}`;
const OTHER = `sha256:${'b'.repeat(64)}`;
const token = (s) => Buffer.from(`not-a-real-token:${s}`);
const proofOf = (s, authority = 'digicert', snapshot = SNAP, extra = {}) => {
  const bytes = token(s);
  return { digest: sha256Hex(bytes), bytes, sidecar: { kind: 'rfc3161', authority, snapshot, formatVersion: 1, ...extra } };
};
const okProof = (s, authority, snapshot) => { const r = validateProof(proofOf(s, authority, snapshot)); assert.ok(r.ok, r.errors.join('; ')); return r.proof; };
const ALGS = { digest: ['sha256'], signature: ['sha256WithRSAEncryption'], publicKey: ['rsaEncryption'] };
const policy = (authority) => ({ formatVersion: 1, authority, kind: 'rfc3161', trustAnchors: [{ fingerprint: `sha256:${'c'.repeat(64)}`, subject: 'CN=Example Timestamping Root' }], acceptedPolicies: ['1.2.3.4.5'], acceptedAlgorithms: { digest: [...ALGS.digest], signature: [...ALGS.signature], publicKey: [...ALGS.publicKey] } });
// What a chain reports (reference.verifyChain().algorithms) when it met the policy's algorithms: the imprint, the token's own signing digest and signature, the path's certificate signatures and keys.
const MET = { imprint: 'sha256', signing: { digest: 'sha256', signature: 'rsaEncryption', effective: 'sha256WithRSAEncryption' }, signatures: ['sha256WithRSAEncryption'], publicKeys: [{ algorithm: 'rsaEncryption', bits: 4096 }] };

describe('a proof file', () => {
  it('is valid when its name is the SHA-256 of its bytes and its sidecar holds the shape; nothing is verified', () => {
    const r = validateProof(proofOf('x', 'digicert', SNAP, { obtainedAt: '2026-10-14T12:00:00Z' }));
    assert.ok(r.ok, r.errors.join('; '));
    assert.deepEqual(r.proof, { digest: sha256Hex(token('x')), kind: 'rfc3161', authority: 'digicert', snapshot: SNAP, formatVersion: 1, request: null, hasRequest: false, verified: false });
    const withReq = validateProof({ ...proofOf('x'), request: Buffer.from('tsq') });
    assert.equal(withReq.proof.hasRequest, true);
  });
  it('the immutable reference: bytes that are not what the name commits to are refused', () => {
    const p = proofOf('x'); p.bytes = token('y');
    const r = validateProof(p);
    assert.equal(r.ok, false); assert.ok(r.errors.some((e) => /proof_digest_mismatch/.test(e)));
    assert.ok(validateProof({ ...proofOf('x'), digest: 'ABC' }).errors.some((e) => /proof_digest_malformed/.test(e)));
    assert.ok(validateProof({ ...proofOf('x'), bytes: Buffer.alloc(0) }).errors.some((e) => /proof_bytes_empty/.test(e)));
    assert.ok(validateProof({ ...proofOf('x'), request: 'tsq' }).errors.some((e) => /request_not_bytes/.test(e)));
  });
  it('an unsupported kind, a bad format version, a malformed authority or snapshot, an unknown field, a bad date', () => {
    const errs = (extra) => validateProof(proofOf('x', 'digicert', SNAP, extra)).errors.join(' ');
    assert.match(errs({ kind: 'opentimestamps' }), /kind_unsupported/);
    assert.match(errs({ formatVersion: 2 }), /format_version_unsupported/);
    assert.match(errs({ authority: 'Not Ok' }), /authority_malformed/);
    assert.match(errs({ snapshot: 'sha1:abc' }), /snapshot_malformed/);
    assert.match(errs({ attestedAt: '2020-01-01T00:00:00Z' }), /sidecar_unknown_field: attestedAt/);
    assert.match(errs({ obtainedAt: 'yesterday' }), /obtained_at_malformed/);
    assert.match(validateProof({ ...proofOf('x'), sidecar: [] }).errors.join(' '), /sidecar_malformed/);
    assert.deepEqual(KINDS, ['rfc3161']);
  });
});

describe('a receipt set', () => {
  it('is generated from the proofs of one snapshot, sorted and unique; a proof for another snapshot or a duplicate refuses', () => {
    const a = okProof('a'); const b = okProof('b', 'sigstore');
    const set = buildReceiptSet(SNAP, [b, a]);
    assert.deepEqual(set, { snapshot: SNAP, proofs: [a.digest, b.digest].sort() });
    assert.throws(() => buildReceiptSet(SNAP, [a, okProof('c', 'digicert', OTHER)]), /proof_for_other_snapshot/);
    assert.throws(() => buildReceiptSet(SNAP, [a, a]), /proof_duplicate/);
    assert.throws(() => buildReceiptSet('nope', [a]), TypeError);
  });
  it('validates against the proofs it names, and detects a set that was edited rather than regenerated', () => {
    const a = okProof('a'); const b = okProof('b', 'sigstore');
    const proofs = new Map([[a.digest, a], [b.digest, b]]);
    assert.deepEqual(validateReceiptSet(buildReceiptSet(SNAP, [a, b]), proofs), { ok: true, errors: [] });
    const edited = { snapshot: SNAP, proofs: [b.digest, a.digest].sort().reverse() };
    assert.ok(validateReceiptSet(edited, proofs).errors.some((e) => /receipt_set_edited/.test(e)));
    const missing = { snapshot: SNAP, proofs: [a.digest, 'f'.repeat(64)] };
    assert.ok(validateReceiptSet(missing, proofs).errors.some((e) => /receipt_set_reference_missing/.test(e)));
    const other = okProof('o', 'digicert', OTHER); proofs.set(other.digest, other);
    assert.ok(validateReceiptSet({ snapshot: SNAP, proofs: [a.digest, other.digest] }, proofs).errors.some((e) => /receipt_set_reference_other_snapshot/.test(e)));
    assert.ok(validateReceiptSet({ snapshot: SNAP, proofs: [a.digest], extra: 1 }, proofs).errors.some((e) => /receipt_set_unknown_field/.test(e)));
    assert.equal(validateReceiptSet(null, proofs).ok, false);
  });
  // The reader's S1-04: malformed input returns a result, never throws.
  it('a set naming the same proof twice is refused in the result, not thrown', () => {
    const a = okProof('a');
    const proofs = new Map([[a.digest, a]]);
    let r;
    assert.doesNotThrow(() => { r = validateReceiptSet({ snapshot: SNAP, proofs: [a.digest, a.digest] }, proofs); });
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => /receipt_set_reference_duplicate/.test(e)), r.errors.join('; '));
    for (const bad of [{ snapshot: SNAP, proofs: [a.digest, 42] }, { snapshot: SNAP, proofs: 'x' }, { snapshot: 7, proofs: [] }, [], 'nope']) {
      let out; assert.doesNotThrow(() => { out = validateReceiptSet(bad, proofs); }); assert.equal(out.ok, false);
    }
  });
  // The reader's S1-05: the set establishes its own canonical structure and the consistency of the proofs it names, not completeness.
  it('a set that omits a proof held elsewhere passes: completeness is not what the set establishes', () => {
    const a = okProof('a', 'digicert'); const b = okProof('b', 'sigstore');
    const proofs = new Map([[a.digest, a], [b.digest, b]]);
    const onlyA = buildReceiptSet(SNAP, [a]);
    assert.deepEqual(validateReceiptSet(onlyA, proofs), { ok: true, errors: [] }, 'the omission of b is not detectable from the set alone');
    const both = buildReceiptSet(SNAP, [a, b]);
    assert.notDeepEqual(onlyA, both, 'the two sets differ; which is complete, only an independently preserved history of the set could say');
  });
});

describe('a policy, the verifier\'s own', () => {
  it('holds the shape: an authority, a supported kind, pinned trust anchors by fingerprint, accepted policy identifiers', () => {
    const r = validatePolicy(policy('digicert'));
    assert.ok(r.ok, r.errors.join('; '));
    assert.deepEqual(r.policy, { formatVersion: 1, authority: 'digicert', kind: 'rfc3161', trustAnchors: [{ fingerprint: `sha256:${'c'.repeat(64)}`, subject: 'CN=Example Timestamping Root' }], acceptedPolicies: ['1.2.3.4.5'], acceptedAlgorithms: ALGS, decisions: [] });
  });
  it('refuses a policy with no anchor, a malformed fingerprint, a bad identifier, an unsupported kind, an unknown field', () => {
    const errs = (mut) => { const p = policy('digicert'); mut(p); return validatePolicy(p).errors.join(' '); };
    assert.match(errs((p) => { p.trustAnchors = []; }), /policy_trust_anchors_missing/);
    assert.match(errs((p) => { p.trustAnchors[0].fingerprint = 'abc'; }), /fingerprint_malformed/);
    assert.match(errs((p) => { p.trustAnchors[0].pem = '-----BEGIN'; }), /trust_anchor_unknown_field/);
    assert.match(errs((p) => { p.acceptedPolicies = ['x.y']; }), /accepted_policy_malformed/);
    assert.match(errs((p) => { p.kind = 'rekor'; }), /policy_kind_unsupported/);
    assert.match(errs((p) => { p.chainFromBundle = true; }), /policy_unknown_field/);
  });
  it('the explicit versions and names (Stage 3 step 2): a policy without a format version, or with one this reader does not know, is refused; so is an algorithm the table does not know, one listed in the wrong role, one the table refuses, a role left empty, and a malformed dated decision', () => {
    const { ALGORITHMS, ALGORITHM_ROLES, POLICY_FORMAT_VERSION } = require('../witness/receipts');
    const errs = (mut) => { const p = policy('digicert'); mut(p); return validatePolicy(p).errors.join(' '); };
    assert.equal(POLICY_FORMAT_VERSION, 1);
    assert.match(errs((p) => { delete p.formatVersion; }), /policy_format_version_missing/);
    assert.match(errs((p) => { p.formatVersion = 2; }), /policy_format_version_unknown: 2 .*a later policy is never read as an earlier one/);
    assert.match(errs((p) => { p.formatVersion = '1'; }), /policy_format_version_unknown/);
    assert.match(errs((p) => { delete p.acceptedAlgorithms; }), /policy_accepted_algorithms_missing/);
    assert.match(errs((p) => { p.acceptedAlgorithms.digest = []; }), /policy_accepted_algorithms_missing: digest/);
    assert.match(errs((p) => { p.acceptedAlgorithms.digest = ['sha3-256']; }), /policy_algorithm_unknown: digest sha3-256/);
    assert.match(errs((p) => { p.acceptedAlgorithms.digest = ['sha1']; }), /policy_algorithm_refused: digest sha1/);
    assert.match(errs((p) => { p.acceptedAlgorithms.signature = ['sha256']; }), /policy_algorithm_wrong_role: sha256 is a digest algorithm, listed as signature/);
    assert.match(errs((p) => { p.acceptedAlgorithms.mac = ['hmac']; }), /policy_algorithm_role_unknown: mac/);
    assert.match(errs((p) => { p.decisions = 'yes'; }), /policy_decisions_not_array/);
    assert.match(errs((p) => { p.decisions = [{ date: 'yesterday', decision: 'x', subject: 'y', basis: 'z' }]; }), /policy_decision_date_malformed/);
    assert.match(errs((p) => { p.decisions = [{ date: '2026-10-15', decision: 'x', subject: 'y' }]; }), /policy_decision_basis_missing/);
    assert.match(errs((p) => { p.decisions = [{ date: '2026-10-15', decision: 'x', subject: 'y', basis: 'z', who: 'me' }]; }), /policy_decision_unknown_field/);
    const dated = policy('digicert'); dated.decisions = [{ date: '2026-10-15', decision: 'algorithms accepted', subject: 'sha256', basis: 'the table' }];
    assert.deepEqual(validatePolicy(dated).policy.decisions, dated.decisions);
    // The table itself: every row has a role the policy can name, a status, a date and a basis; refused rows exist for what must never pass.
    assert.deepEqual(ALGORITHM_ROLES, ['digest', 'signature', 'publicKey']);
    assert.equal(ALGORITHMS['ecdsa-with-SHA1'].status, 'refused', 'the reader\'s adversarial signature of 2026-10-15');
    for (const [name, row] of Object.entries(ALGORITHMS)) {
      assert.ok(ALGORITHM_ROLES.includes(row.role), name);
      assert.ok(['accepted', 'deprecated', 'refused'].includes(row.status), name);
      assert.match(row.since, /^\d{4}-\d{2}-\d{2}$/, name); assert.ok(row.basis.length > 10, name);
      if (row.role === 'publicKey') assert.ok(row.minimumBits >= 256, name);
    }
    assert.equal(ALGORITHMS.sha1.status, 'refused'); assert.equal(ALGORITHMS.md5.status, 'refused'); assert.equal(ALGORITHMS.sha1WithRSAEncryption.status, 'refused');
    assert.equal(ALGORITHMS.sha256.status, 'accepted'); assert.equal(ALGORITHMS.sha256WithRSAEncryption.status, 'accepted'); assert.equal(ALGORITHMS.rsaEncryption.minimumBits, 2048);
  });
});

describe('evaluate: what Stage 1 can say', () => {
  it('a proof whose authority has a pinned policy is "policy-present", one without is "unknown authority"; nothing is verified, no time is established', () => {
    const a = okProof('a', 'digicert'); const b = okProof('b', 'self-made');
    const proofs = new Map([[a.digest, a], [b.digest, b]]);
    const policies = new Map([['digicert', validatePolicy(policy('digicert')).policy]]);
    const r = evaluate(buildReceiptSet(SNAP, [a, b]), proofs, policies);
    assert.equal(r.ok, true);
    assert.equal(r.established, false);
    assert.deepEqual(r.proofs.map((p) => [p.authority, p.status, p.verified]), [[a.digest < b.digest ? 'digicert' : 'self-made', a.digest < b.digest ? 'policy-present' : 'unknown-authority', false], [a.digest < b.digest ? 'self-made' : 'digicert', a.digest < b.digest ? 'unknown-authority' : 'policy-present', false]]);
    assert.match(r.sentence, /no proof is verified at Stage 1/);
    for (const p of r.proofs) assert.match(p.note, /not verified at Stage 1/);
  });
  it('the policies come from the verifier, never from the receipt set: a set carrying its own policy is refused as malformed', () => {
    const a = okProof('a');
    const r = evaluate({ snapshot: SNAP, proofs: [a.digest], policies: { digicert: policy('digicert') } }, new Map([[a.digest, a]]), new Map());
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => /receipt_set_unknown_field: policies/.test(e)));
    assert.equal(r.established, false);
  });
});

describe('the policy check, apart from any tool (the reader\'s 2A-04)', () => {
  it('passes only when the root is a pinned anchor and the identifier is approved; an empty approved list establishes nothing', () => {
    const { checkPolicy } = require('../witness/receipts');
    const fp = `sha256:${'c'.repeat(64)}`;
    const base = policy('digicert');
    const algorithms = MET;
    assert.deepEqual(checkPolicy({ policy: base, rootFingerprint: fp, tokenPolicy: '1.2.3.4.5', algorithms }), { ok: true, errors: [] });
    assert.ok(checkPolicy({ policy: base, rootFingerprint: `sha256:${'d'.repeat(64)}`, tokenPolicy: '1.2.3.4.5', algorithms }).errors.some((e) => /root_not_pinned/.test(e)));
    assert.ok(checkPolicy({ policy: base, rootFingerprint: fp, tokenPolicy: '9.9', algorithms }).errors.some((e) => /policy_identifier_not_approved/.test(e)));
    assert.ok(checkPolicy({ policy: { ...base, acceptedPolicies: [] }, rootFingerprint: fp, tokenPolicy: '1.2.3.4.5', algorithms }).errors.some((e) => /policy_identifier_not_yet_approved/.test(e)));
    assert.ok(checkPolicy({ policy: base, rootFingerprint: 'abc', tokenPolicy: '1.2.3.4.5', algorithms }).errors.some((e) => /root_fingerprint_malformed/.test(e)));
    assert.ok(checkPolicy({ policy: base, rootFingerprint: fp, tokenPolicy: 'x', algorithms }).errors.some((e) => /token_policy_malformed/.test(e)));
    assert.equal(checkPolicy({ policy: { nope: 1 }, rootFingerprint: fp, tokenPolicy: '1.2.3.4.5', algorithms }).ok, false);
  });
  it('the algorithms the chain met are judged by name and role (Stage 3 step 2): none given, not accepted by the policy, unknown to the table, refused by the table, deprecated by the table, the wrong role, a key too short; each refusal named', () => {
    const { checkPolicy, ALGORITHMS } = require('../witness/receipts');
    const fp = `sha256:${'c'.repeat(64)}`;
    const base = policy('digicert');
    const errs = (algorithms, extra = {}) => checkPolicy({ policy: base, rootFingerprint: fp, tokenPolicy: '1.2.3.4.5', algorithms, ...extra }).errors.join(' | ');
    assert.match(errs(undefined), /algorithms_not_given: the chain did not report the algorithms it met/);
    assert.match(errs({ ...MET, imprint: null }), /algorithm_not_read: the digest algorithm could not be read from the evidence, met as the message imprint/);
    assert.match(errs({ ...MET, signatures: [] }), /algorithm_not_read: no signature algorithm was read/);
    assert.match(errs({ ...MET, publicKeys: [] }), /algorithm_not_read: no public key algorithm was read/);
    assert.match(errs({ ...MET, imprint: 'sha384' }), /algorithm_not_accepted: digest sha384 is not accepted by the policy for digicert, met as the message imprint/, 'known and accepted by the table, but not by this policy');
    assert.match(errs({ ...MET, imprint: 'sha3-256' }), /algorithm_unknown: digest sha3-256 is not in the verifier's algorithm table; an unknown algorithm is refused by name/);
    assert.match(errs({ ...MET, imprint: 'sha1' }), /algorithm_refused: digest sha1 is refused \(collisions/);
    // The token's own signing digest and signature (the reader's P3-S2-01): read apart from the imprint and the certificates, judged by name, never substituted.
    assert.match(errs({ ...MET, signing: null }), /algorithm_not_read: the token's own signing digest and signature could not be read/);
    const weak = errs({ ...MET, signing: { digest: 'sha1', signature: 'ecdsa-with-SHA1', effective: 'ecdsa-with-SHA1' } });
    assert.match(weak, /algorithm_refused: digest sha1 is refused \(collisions[^|]*met as the token's signing digest/);
    assert.match(weak, /algorithm_refused: signature ecdsa-with-SHA1 is refused \(SHA-1 signatures[^|]*met as the token's signature \(ecdsa-with-SHA1\)/);
    assert.match(errs({ ...MET, signing: { digest: 'sha1', signature: 'rsaEncryption', effective: 'sha1WithRSAEncryption' } }), /algorithm_refused: signature sha1WithRSAEncryption[^|]*met as the token's signature \(rsaEncryption with sha1\)/, 'a bare RSA identifier is judged with the digest it signed');
    assert.match(errs({ ...MET, signing: { digest: 'sha256', signature: 'ecdsa-with-SHA256', effective: 'ecdsa-with-SHA256' } }), /algorithm_not_accepted: signature ecdsa-with-SHA256[^|]*met as the token's signature/, 'a token signed with an algorithm the policy does not list, under an accepted chain, is still refused');
    assert.match(errs({ ...MET, signatures: ['sha1WithRSAEncryption'] }), /algorithm_refused: signature sha1WithRSAEncryption/);
    assert.match(errs({ ...MET, signatures: ['ecdsa-with-SHA256'] }), /algorithm_not_accepted: signature ecdsa-with-SHA256 is not accepted by the policy for digicert/);
    assert.match(errs({ ...MET, signatures: ['rsaEncryption'] }), /algorithm_wrong_role: rsaEncryption is a publicKey algorithm, met as a signature/);
    assert.match(errs({ ...MET, publicKeys: [{ algorithm: 'rsaEncryption', bits: 1024 }] }), /key_too_short: rsaEncryption 1024 bits, below the minimum of 2048/);
    assert.match(errs({ ...MET, publicKeys: [{ algorithm: 'rsaEncryption' }] }), /key_too_short: rsaEncryption unknown bits/);
    assert.match(errs({ ...MET, publicKeys: [{ algorithm: 'id-ecPublicKey', bits: 256 }] }), /algorithm_not_accepted: publicKey id-ecPublicKey/);
    // A deprecated standing, as a future table would carry it: never an unqualified pass, however the policy lists the name.
    const later = { ...ALGORITHMS, sha256WithRSAEncryption: { ...ALGORITHMS.sha256WithRSAEncryption, status: 'deprecated', since: '2031-01-01', basis: 'a future decision' } };
    assert.match(errs(MET, { table: later }), /algorithm_deprecated: signature sha256WithRSAEncryption is deprecated since 2031-01-01 .*never yields an unqualified pass/);
    // The accepted case, with two signatures on the path and the anchor's key beside the signer's.
    assert.deepEqual(checkPolicy({ policy: base, rootFingerprint: fp, tokenPolicy: '1.2.3.4.5', algorithms: { ...MET, publicKeys: [{ algorithm: 'rsaEncryption', bits: 4096 }, { algorithm: 'rsaEncryption', bits: 2048 }] } }), { ok: true, errors: [] });
  });
});

describe('the sidecar\'s link to its request (the reader\'s 2A-02)', () => {
  it('names the request by its digest; preserved request bytes must be those', () => {
    const req = Buffer.from('a request');
    const good = validateProof({ ...proofOf('x', 'digicert', SNAP, { request: sha256Hex(req) }), request: req });
    assert.ok(good.ok, good.errors.join('; ')); assert.equal(good.proof.request, sha256Hex(req));
    const bad = validateProof({ ...proofOf('x', 'digicert', SNAP, { request: sha256Hex(req) }), request: Buffer.from('another') });
    assert.ok(bad.errors.some((e) => /request_mismatch/.test(e)));
    assert.ok(validateProof(proofOf('x', 'digicert', SNAP, { request: 'short' })).errors.some((e) => /request_digest_malformed/.test(e)));
    const none = validateProof(proofOf('x'));
    assert.equal(none.proof.request, null);
  });
});

describe('the time model', () => {
  it('keeps the earliest verified time apart from the corroborated bound every authority supports', () => {
    const r = timeModel([{ authority: 'digicert', time: '2026-10-14T10:00:00Z' }, { authority: 'sigstore', time: '2026-10-14T12:00:00Z' }]);
    assert.deepEqual(r, { earliest: { time: '2026-10-14T10:00:00Z', authority: 'digicert' }, corroborated: { time: '2026-10-14T12:00:00Z', authorities: ['digicert', 'sigstore'] } });
    const one = timeModel([{ authority: 'digicert', time: '2026-10-14T10:00:00Z' }]);
    assert.deepEqual(one, { earliest: { time: '2026-10-14T10:00:00Z', authority: 'digicert' }, corroborated: { time: '2026-10-14T10:00:00Z', authorities: ['digicert'] } });
    assert.equal(timeModel([]), null);
    assert.throws(() => timeModel([{ authority: 'digicert', time: 'noon' }]), TypeError);
  });
});
