'use strict';
// Proofs, receipt sets and policies (plan §4c; the reader's W2-02). Stage
// 1: the shapes and their validation, with no cryptographic verification,
// which is Stage 3's and is said so in every result here. A native proof
// is an immutable file named by the SHA-256 of its bytes, with a sidecar
// naming its kind, its authority and the snapshot it is over (and, from
// Stage 2, the request that produced it, preserved beside it). A receipt
// set is a generated view listing a snapshot's proofs by digest, rebuilt
// whenever a proof is added and never hand-edited; a set that is not the
// canonical regeneration of the proofs it names is reported as edited.
// That is all the set establishes (the reader's S1-05): the canonical
// structure and the consistency of the proofs it references, not that
// every proof ever issued for the snapshot is present; a set that omits a
// proof held elsewhere passes, and showing an omission needs an
// independently preserved history of the set, which is not Stage 1's. A
// malformed set returns a result and never throws (S1-04). A policy is the verifier's own
// pinned statement of the trust anchors and the accepted policy
// identifiers for one authority, supplied separately from anything a
// bundle carries; a proof for an authority with no policy is "unknown
// authority", never a pass, however self-consistent it looks. Two readings
// of time are kept apart: the earliest one authority verified, and the
// bound every named authority supports.
const { sha256Hex } = require('../lib/hash');

const KINDS = Object.freeze(['rfc3161']);
const ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const OID = /^\d+(\.\d+)+$/;
const SIDECAR_FIELDS = Object.freeze(['kind', 'authority', 'snapshot', 'formatVersion', 'obtainedAt', 'request']);
// The policy's own format version (Stage 3, step 2; HOW_WE_BUILD §2 rule
// 12): a policy without a version, or with one this reader does not know,
// is refused, so a later policy can never be read as an earlier one.
const POLICY_FORMAT_VERSION = 1;
const POLICY_FIELDS = Object.freeze(['formatVersion', 'authority', 'kind', 'trustAnchors', 'acceptedPolicies', 'acceptedAlgorithms', 'decisions', 'notes']);
// The roles: digest (the message imprint, and the digest the token's
// signer hashed with: the reader's P3-S2-01), signature (the token's own
// signature, and each certificate's on the verified path), publicKey
// (each key on the path, the anchor's included).
const ALGORITHM_ROLES = Object.freeze(['digest', 'signature', 'publicKey']);
const DECISION_FIELDS = Object.freeze(['date', 'decision', 'subject', 'basis']);
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

// The algorithm-status table (the agility assessment of 2026-10-14, §6;
// the reader's review of 2026-10-15): every algorithm name the reading
// can meet, as OpenSSL prints it, with its role, its standing and the
// basis of the standing. A name not in this table is unknown and refused
// by name; a name marked refused is refused however a policy lists it; a
// name marked deprecated never yields an unqualified pass. A policy lists
// the subset it accepts; the standing here is the lab's, dated, and
// changes only by a reviewed decision that adds a row or changes a
// status, never by a token's appearance. Key sizes below the minimum are
// refused as too short.
const ALGORITHMS = Object.freeze({
  'sha256': Object.freeze({ role: 'digest', status: 'accepted', since: '2026-10-14', basis: 'SHA-256 (FIPS 180-4); the digest the snapshots, the requests and the tokens use, and the one the DigiCert signer hashes with' }),
  'sha384': Object.freeze({ role: 'digest', status: 'accepted', since: '2026-10-15', basis: 'SHA-384 (FIPS 180-4)' }),
  'sha512': Object.freeze({ role: 'digest', status: 'accepted', since: '2026-10-15', basis: 'SHA-512 (FIPS 180-4)' }),
  'sha1': Object.freeze({ role: 'digest', status: 'refused', since: '2026-10-15', basis: 'collisions demonstrated (2017); disallowed for digital signatures by NIST SP 800-131A' }),
  'md5': Object.freeze({ role: 'digest', status: 'refused', since: '2026-10-15', basis: 'collisions practical since 2004' }),
  'sha256WithRSAEncryption': Object.freeze({ role: 'signature', status: 'accepted', since: '2026-10-14', basis: 'RSA (PKCS #1 v1.5) with SHA-256; the DigiCert token\'s own signature and the signatures of its chain' }),
  'sha384WithRSAEncryption': Object.freeze({ role: 'signature', status: 'accepted', since: '2026-10-15', basis: 'RSA (PKCS #1 v1.5) with SHA-384' }),
  'sha512WithRSAEncryption': Object.freeze({ role: 'signature', status: 'accepted', since: '2026-10-15', basis: 'RSA (PKCS #1 v1.5) with SHA-512' }),
  'ecdsa-with-SHA256': Object.freeze({ role: 'signature', status: 'accepted', since: '2026-10-15', basis: 'ECDSA with SHA-256 (FIPS 186-5); the throwaway authorities of the tests' }),
  'ecdsa-with-SHA384': Object.freeze({ role: 'signature', status: 'accepted', since: '2026-10-15', basis: 'ECDSA with SHA-384 (FIPS 186-5)' }),
  'ecdsa-with-SHA512': Object.freeze({ role: 'signature', status: 'accepted', since: '2026-10-15', basis: 'ECDSA with SHA-512 (FIPS 186-5)' }),
  'sha1WithRSAEncryption': Object.freeze({ role: 'signature', status: 'refused', since: '2026-10-15', basis: 'SHA-1 signatures disallowed by NIST SP 800-131A' }),
  'ecdsa-with-SHA1': Object.freeze({ role: 'signature', status: 'refused', since: '2026-10-15', basis: 'SHA-1 signatures disallowed by NIST SP 800-131A; the reader\'s adversarial token of 2026-10-15' }),
  'md5WithRSAEncryption': Object.freeze({ role: 'signature', status: 'refused', since: '2026-10-15', basis: 'MD5 signatures forgeable' }),
  'rsaEncryption': Object.freeze({ role: 'publicKey', status: 'accepted', since: '2026-10-14', minimumBits: 2048, basis: 'RSA keys of 2048 bits or more (NIST SP 800-57); the DigiCert chain uses 4096' }),
  'id-ecPublicKey': Object.freeze({ role: 'publicKey', status: 'accepted', since: '2026-10-15', minimumBits: 256, basis: 'elliptic-curve keys of 256 bits or more (FIPS 186-5); the throwaway authorities of the tests use P-256' }),
});

const isIso = (s) => typeof s === 'string' && !Number.isNaN(Date.parse(s));

// validateProof({ digest, bytes, sidecar, request? }) -> { ok, errors, proof? }
function validateProof({ digest, bytes, sidecar, request } = {}) {
  const errors = [];
  if (typeof digest !== 'string' || !HEX64.test(digest)) errors.push('proof_digest_malformed: a proof is named by 64 lowercase hex characters');
  if (!Buffer.isBuffer(bytes)) errors.push('proof_bytes_missing: a proof is bytes');
  else if (bytes.length === 0) errors.push('proof_bytes_empty');
  else if (typeof digest === 'string' && HEX64.test(digest) && sha256Hex(bytes) !== digest) errors.push('proof_digest_mismatch: the bytes are not the ones the name commits to (the immutable reference is broken)');
  if (request !== undefined && !Buffer.isBuffer(request)) errors.push('request_not_bytes: a preserved request is bytes');
  if (!sidecar || typeof sidecar !== 'object' || Array.isArray(sidecar)) errors.push('sidecar_malformed: the sidecar is an object');
  else {
    for (const k of Object.keys(sidecar)) if (!SIDECAR_FIELDS.includes(k)) errors.push(`sidecar_unknown_field: ${k}`);
    if (!KINDS.includes(sidecar.kind)) errors.push(`kind_unsupported: ${String(sidecar.kind)}`);
    if (typeof sidecar.authority !== 'string' || !ID.test(sidecar.authority)) errors.push('authority_malformed: an authority identifier is lowercase letters, digits and hyphens');
    if (typeof sidecar.snapshot !== 'string' || !DIGEST.test(sidecar.snapshot)) errors.push('snapshot_malformed: the snapshot is "sha256:" and 64 hex characters');
    if (sidecar.formatVersion !== 1) errors.push(`format_version_unsupported: ${String(sidecar.formatVersion)}`);
    if (sidecar.obtainedAt !== undefined && !isIso(sidecar.obtainedAt)) errors.push('obtained_at_malformed: informational, but a date-time when present');
    // The link to the exact request that produced this response (the reader's 2A-02): the request file's own digest.
    if (sidecar.request !== undefined && (typeof sidecar.request !== 'string' || !HEX64.test(sidecar.request))) errors.push('request_digest_malformed: the request is named by the SHA-256 of its bytes');
    if (Buffer.isBuffer(request) && typeof sidecar.request === 'string' && HEX64.test(sidecar.request) && sha256Hex(request) !== sidecar.request) errors.push('request_mismatch: the preserved request is not the one the sidecar names');
  }
  if (errors.length) return { ok: false, errors };
  return { ok: true, errors, proof: { digest, kind: sidecar.kind, authority: sidecar.authority, snapshot: sidecar.snapshot, formatVersion: 1, request: sidecar.request || null, hasRequest: Buffer.isBuffer(request), verified: false } };
}

// The standing of one algorithm name in one role, under a policy: the
// table's row must exist and be for that role, its status must be
// accepted, and the policy must list the name for that role. Every
// refusal is named with the name, the role and where it was met.
function algorithmStanding(name, role, accepted, table, authority, where) {
  const met = where ? `, met as ${where}` : '';
  if (typeof name !== 'string' || !name) return `algorithm_not_read: the ${role} algorithm could not be read from the evidence${met}`;
  const row = table[name];
  if (!row) return `algorithm_unknown: ${role} ${name} is not in the verifier's algorithm table; an unknown algorithm is refused by name${met}`;
  if (row.role !== role) return `algorithm_wrong_role: ${name} is a ${row.role} algorithm, met as a ${role}${met}`;
  if (row.status === 'refused') return `algorithm_refused: ${role} ${name} is refused (${row.basis})${met}`;
  if (row.status === 'deprecated') return `algorithm_deprecated: ${role} ${name} is deprecated since ${row.since} (${row.basis}); a deprecated algorithm never yields an unqualified pass${met}`;
  if (!Array.isArray(accepted) || !accepted.includes(name)) return `algorithm_not_accepted: ${role} ${name} is not accepted by the policy for ${authority}${met}`;
  return null;
}

// checkPolicy({ policy, rootFingerprint, tokenPolicy, algorithms, table? }) -> { ok, errors }
// The verifier's own trust, applied apart from the reference tool (the
// reader's 2A-04): the root the token was verified against must be one
// of the policy's pinned anchors; the token's policy identifier must be
// one the policy approves; and, from Stage 3 step 2, every algorithm the
// chain reports (the imprint's digest, each signature in the path, each
// public key with its size) must be one the policy accepts for that role
// and one the table holds as accepted. A policy that approves no
// identifier yet establishes nothing: the first token's identifier is
// observed, then approved by a reviewed decision, never by its
// appearance in a token. `algorithms` is required: a chain that did not
// report them is not established.
function checkPolicy({ policy, rootFingerprint, tokenPolicy, algorithms, table = ALGORITHMS }) {
  const errors = [];
  const v = validatePolicy(policy, table);
  if (!v.ok) return { ok: false, errors: v.errors };
  if (typeof rootFingerprint !== 'string' || !DIGEST.test(rootFingerprint)) errors.push('root_fingerprint_malformed');
  else if (!v.policy.trustAnchors.some((a) => a.fingerprint === rootFingerprint)) errors.push(`root_not_pinned: the root ${rootFingerprint} is not an anchor of the policy for ${v.policy.authority}`);
  if (typeof tokenPolicy !== 'string' || !OID.test(tokenPolicy)) errors.push('token_policy_malformed');
  else if (v.policy.acceptedPolicies.length === 0) errors.push(`policy_identifier_not_yet_approved: the token carries ${tokenPolicy}; the policy for ${v.policy.authority} approves none yet; approve it by a reviewed decision, never by its appearance in a token`);
  else if (!v.policy.acceptedPolicies.includes(tokenPolicy)) errors.push(`policy_identifier_not_approved: the token carries ${tokenPolicy}, which the policy for ${v.policy.authority} does not approve`);
  if (!algorithms || typeof algorithms !== 'object') errors.push('algorithms_not_given: the chain did not report the algorithms it met; nothing is established without them');
  else {
    const acc = v.policy.acceptedAlgorithms;
    const judge = (name, role, where) => { const e = algorithmStanding(name, role, acc[role], table, v.policy.authority, where); if (e) errors.push(e); return !e; };
    judge(algorithms.imprint, 'digest', 'the message imprint');
    // The token's own signing digest and signature (the reader's P3-S2-01):
    // never substituted by a certificate's, never left unread.
    const sg = algorithms.signing;
    if (!sg || typeof sg !== 'object') errors.push('algorithm_not_read: the token\'s own signing digest and signature could not be read');
    else {
      judge(sg.digest, 'digest', 'the token\'s signing digest');
      judge(sg.effective || sg.signature, 'signature', `the token's signature (${sg.signature}${sg.effective && sg.effective !== sg.signature ? ` with ${sg.digest}` : ''})`);
    }
    const sigs = Array.isArray(algorithms.signatures) ? algorithms.signatures : [];
    if (!sigs.length) errors.push('algorithm_not_read: no signature algorithm was read from the path');
    for (const s of sigs) judge(s, 'signature', 'a certificate signature on the verified path');
    const keys = Array.isArray(algorithms.publicKeys) ? algorithms.publicKeys : [];
    if (!keys.length) errors.push('algorithm_not_read: no public key algorithm was read from the path');
    for (const k of keys) {
      const name = k && k.algorithm;
      if (!judge(name, 'publicKey', 'a key on the verified path')) continue;
      const min = table[name].minimumBits;
      if (typeof min === 'number' && !(typeof k.bits === 'number' && k.bits >= min)) errors.push(`key_too_short: ${name} ${typeof k.bits === 'number' ? k.bits : 'unknown'} bits, below the minimum of ${min}`);
    }
  }
  return { ok: errors.length === 0, errors };
}

// buildReceiptSet(snapshotDigest, proofs) -> { snapshot, proofs: [digest...] } (sorted, unique)
function buildReceiptSet(snapshotDigest, proofs) {
  if (typeof snapshotDigest !== 'string' || !DIGEST.test(snapshotDigest)) throw new TypeError('the snapshot digest is "sha256:" and 64 hex characters');
  const digests = new Set();
  for (const p of proofs) {
    if (!p || typeof p.digest !== 'string' || !HEX64.test(p.digest)) throw new TypeError('each proof carries its digest');
    if (p.snapshot !== snapshotDigest) throw new Error(`proof_for_other_snapshot: ${p.digest} is over ${p.snapshot}, not ${snapshotDigest}`);
    if (digests.has(p.digest)) throw new Error(`proof_duplicate: ${p.digest}`);
    digests.add(p.digest);
  }
  return { snapshot: snapshotDigest, proofs: [...digests].sort() };
}

// validateReceiptSet(set, proofsByDigest) -> { ok, errors }: the shape; every
// referenced proof present and over this snapshot; the set equal to its
// regeneration from those proofs (otherwise it was edited by hand).
function validateReceiptSet(set, proofsByDigest) {
  const errors = [];
  if (!set || typeof set !== 'object' || Array.isArray(set)) return { ok: false, errors: ['receipt_set_malformed: an object'] };
  for (const k of Object.keys(set)) if (!['snapshot', 'proofs'].includes(k)) errors.push(`receipt_set_unknown_field: ${k}`);
  if (typeof set.snapshot !== 'string' || !DIGEST.test(set.snapshot)) errors.push('receipt_set_snapshot_malformed');
  if (!Array.isArray(set.proofs)) errors.push('receipt_set_proofs_not_array');
  if (errors.length) return { ok: false, errors };
  const present = [];
  const seen = new Set();
  for (const d of set.proofs) {
    if (typeof d !== 'string' || !HEX64.test(d)) { errors.push(`receipt_set_reference_malformed: ${String(d)}`); continue; }
    if (seen.has(d)) { errors.push(`receipt_set_reference_duplicate: ${d}`); continue; }   // refused here, so regeneration below cannot throw (the reader's S1-04)
    seen.add(d);
    const p = proofsByDigest instanceof Map ? proofsByDigest.get(d) : proofsByDigest && proofsByDigest[d];
    if (!p) { errors.push(`receipt_set_reference_missing: ${d}`); continue; }
    if (p.snapshot !== set.snapshot) { errors.push(`receipt_set_reference_other_snapshot: ${d} is over ${p.snapshot}`); continue; }
    present.push(p);
  }
  if (errors.length) return { ok: false, errors };
  let regenerated;
  try { regenerated = buildReceiptSet(set.snapshot, present); } catch (err) { return { ok: false, errors: [`receipt_set_not_regenerable: ${err.message}`] }; }
  if (JSON.stringify(regenerated) !== JSON.stringify({ snapshot: set.snapshot, proofs: set.proofs })) errors.push('receipt_set_edited: the set is not the canonical regeneration of the proofs it names (a receipt set is generated, never edited); this says nothing about proofs the set does not name');
  return { ok: errors.length === 0, errors };
}

// validatePolicy(policy, table?) -> { ok, errors, policy? }: the verifier's
// own pinned trust for one authority; never read from a bundle. From
// Stage 3 step 2 it carries its format version, the algorithms it
// accepts by role (each a name the table knows) and its dated decisions.
function validatePolicy(policy, table = ALGORITHMS) {
  const errors = [];
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) return { ok: false, errors: ['policy_malformed: an object'] };
  for (const k of Object.keys(policy)) if (!POLICY_FIELDS.includes(k)) errors.push(`policy_unknown_field: ${k}`);
  if (policy.formatVersion === undefined) errors.push(`policy_format_version_missing: a policy names its format version (this reader knows ${POLICY_FORMAT_VERSION})`);
  else if (policy.formatVersion !== POLICY_FORMAT_VERSION) errors.push(`policy_format_version_unknown: ${JSON.stringify(policy.formatVersion)} (this reader knows ${POLICY_FORMAT_VERSION}); a later policy is never read as an earlier one`);
  if (typeof policy.authority !== 'string' || !ID.test(policy.authority)) errors.push('policy_authority_malformed');
  if (!KINDS.includes(policy.kind)) errors.push(`policy_kind_unsupported: ${String(policy.kind)}`);
  if (!Array.isArray(policy.trustAnchors) || policy.trustAnchors.length === 0) errors.push('policy_trust_anchors_missing: at least one anchor, pinned here, never taken from a receipt');
  else policy.trustAnchors.forEach((a, i) => {
    if (!a || typeof a !== 'object') { errors.push(`policy_trust_anchor_malformed: ${i}`); return; }
    if (typeof a.fingerprint !== 'string' || !DIGEST.test(a.fingerprint)) errors.push(`policy_trust_anchor_fingerprint_malformed: ${i} (the SHA-256 of the anchor certificate's DER bytes, as "sha256:<hex>")`);
    if (a.subject !== undefined && typeof a.subject !== 'string') errors.push(`policy_trust_anchor_subject_malformed: ${i}`);
    for (const k of Object.keys(a)) if (!['fingerprint', 'subject'].includes(k)) errors.push(`policy_trust_anchor_unknown_field: ${i}.${k}`);
  });
  if (!Array.isArray(policy.acceptedPolicies)) errors.push('policy_accepted_policies_not_array: the timestamp policy identifiers approved by a reviewed decision (object identifiers); empty means none approved yet, and establishes nothing');
  else policy.acceptedPolicies.forEach((o) => { if (typeof o !== 'string' || !OID.test(o)) errors.push(`policy_accepted_policy_malformed: ${String(o)}`); });
  const acc = policy.acceptedAlgorithms;
  if (!acc || typeof acc !== 'object' || Array.isArray(acc)) errors.push('policy_accepted_algorithms_missing: the algorithms the policy accepts, by role (digest, signature, publicKey), each a name the verifier\'s table knows');
  else {
    for (const k of Object.keys(acc)) if (!ALGORITHM_ROLES.includes(k)) errors.push(`policy_algorithm_role_unknown: ${k}`);
    for (const role of ALGORITHM_ROLES) {
      if (!Array.isArray(acc[role]) || acc[role].length === 0) { errors.push(`policy_accepted_algorithms_missing: ${role}`); continue; }
      for (const name of acc[role]) {
        if (typeof name !== 'string' || !table[name]) errors.push(`policy_algorithm_unknown: ${role} ${String(name)} is not in the verifier's algorithm table`);
        else if (table[name].role !== role) errors.push(`policy_algorithm_wrong_role: ${name} is a ${table[name].role} algorithm, listed as ${role}`);
        else if (table[name].status === 'refused') errors.push(`policy_algorithm_refused: ${role} ${name} is refused by the verifier's table (${table[name].basis}); a policy cannot accept it`);
      }
    }
  }
  if (policy.decisions !== undefined) {
    if (!Array.isArray(policy.decisions)) errors.push('policy_decisions_not_array');
    else policy.decisions.forEach((d, i) => {
      if (!d || typeof d !== 'object' || Array.isArray(d)) { errors.push(`policy_decision_malformed: ${i}`); return; }
      for (const k of Object.keys(d)) if (!DECISION_FIELDS.includes(k)) errors.push(`policy_decision_unknown_field: ${i}.${k}`);
      if (typeof d.date !== 'string' || !ISO_DATE.test(d.date) || Number.isNaN(Date.parse(d.date))) errors.push(`policy_decision_date_malformed: ${i} (a dated entry, YYYY-MM-DD)`);
      for (const k of ['decision', 'subject', 'basis']) if (typeof d[k] !== 'string' || !d[k]) errors.push(`policy_decision_${k}_missing: ${i}`);
    });
  }
  if (policy.notes !== undefined && typeof policy.notes !== 'string') errors.push('policy_notes_malformed');
  if (errors.length) return { ok: false, errors };
  return {
    ok: true,
    errors,
    policy: {
      formatVersion: policy.formatVersion,
      authority: policy.authority,
      kind: policy.kind,
      trustAnchors: policy.trustAnchors.map((a) => ({ fingerprint: a.fingerprint, subject: a.subject })),
      acceptedPolicies: [...policy.acceptedPolicies],
      acceptedAlgorithms: Object.fromEntries(ALGORITHM_ROLES.map((r) => [r, [...acc[r]]])),
      decisions: Array.isArray(policy.decisions) ? policy.decisions.map((d) => ({ date: d.date, decision: d.decision, subject: d.subject, basis: d.basis })) : [],
    },
  };
}

// evaluate(set, proofsByDigest, policiesByAuthority) -> what Stage 1 can say
// of a receipt set: for each proof, whether a pinned policy exists for its
// authority and its kind is supported; nothing is verified here, and the
// result says so. Policies are a separate argument on purpose: they are the
// verifier's, never the bundle's.
function evaluate(set, proofsByDigest, policiesByAuthority) {
  const setCheck = validateReceiptSet(set, proofsByDigest);
  if (!setCheck.ok) return { snapshot: set && set.snapshot, ok: false, errors: setCheck.errors, proofs: [], established: false, sentence: 'the receipt set does not hold its shape; nothing is read from it' };
  const get = (m, k) => (m instanceof Map ? m.get(k) : m && m[k]);
  const proofs = set.proofs.map((d) => {
    const p = get(proofsByDigest, d);
    const policy = get(policiesByAuthority, p.authority);
    let status;
    if (!KINDS.includes(p.kind)) status = 'unsupported-kind';
    else if (!policy) status = 'unknown-authority';
    else if (policy.kind !== p.kind) status = 'policy-kind-mismatch';
    else status = 'policy-present';
    return { digest: d, authority: p.authority, kind: p.kind, status, verified: false, note: 'not verified at Stage 1; verification under the pinned policy is Stage 3' };
  });
  return { snapshot: set.snapshot, ok: true, errors: [], proofs, established: false, sentence: 'the shapes hold; no proof is verified at Stage 1, so no time is established' };
}

// timeModel([{ authority, time }]) -> { earliest: { time, authority }, corroborated: { time, authorities } } | null
// The earliest verified time is one authority's bound under that
// authority's trust; the corroborated time is the latest of the verified
// times, the bound every named authority supports. Never merged.
function timeModel(verified) {
  if (!Array.isArray(verified)) throw new TypeError('verified times are an array');
  if (verified.length === 0) return null;
  const parsed = verified.map((v) => {
    if (!v || typeof v.authority !== 'string' || !ID.test(v.authority) || !isIso(v.time)) throw new TypeError('each verified time names its authority and a date-time');
    return { authority: v.authority, time: v.time, ms: Date.parse(v.time) };
  });
  const earliest = parsed.reduce((a, b) => (b.ms < a.ms ? b : a));
  const latest = parsed.reduce((a, b) => (b.ms > a.ms ? b : a));
  return {
    earliest: { time: earliest.time, authority: earliest.authority },
    corroborated: { time: latest.time, authorities: [...new Set(parsed.map((p) => p.authority))].sort() },
  };
}

module.exports = { validateProof, buildReceiptSet, validateReceiptSet, validatePolicy, checkPolicy, evaluate, timeModel, KINDS, ALGORITHMS, ALGORITHM_ROLES, POLICY_FORMAT_VERSION };
