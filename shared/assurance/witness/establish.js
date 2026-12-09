'use strict';
// The one acceptance rule for an independent timestamp (the reader's
// recheck of Stage 2A, 2A-R01):
//
//   established = a valid snapshot-to-token chain (reference.verifyChain),
//                 its algorithms read and named
//               + the trust anchor pinned in the authority's policy
//               + the token's policy identifier approved in that policy
//               + every algorithm the chain met accepted by that policy
//                 and by the verifier's own table (receipts.checkPolicy;
//                 Stage 3 step 2, HOW_WE_BUILD §2 rule 12)
//
// Neither half is enough alone: the reference tool verifies under whatever
// root it is handed, and the policy check knows nothing of the bytes. If
// any check fails, or cannot be completed (the tool absent, a file
// missing, an exception), the timestamp is not established, and the
// result says which part failed. This is the decision Stage 2B's write-up
// and Stage 3's "independent timestamp" reading rest on; nothing else in
// the layer may call a timestamp established.
const reference = require('./reference');
const { checkPolicy } = require('./receipts');

// establish({ snapshot, tsq, tsr, caFile, untrusted?, policy, at? })
//   -> { established, outcome: 'established' | 'not_established' | 'not_checked', reasons, chain, root, policy, at }
// `at` (Stage 3 step 3, the reader's S3-R02): the explicit verification
// time, an ISO date-time or a Date, handed to the reference tool for the
// timestamp and the path alike and recorded in the result; absent, the
// tool's own clock decides, as before, and the result says so with null.
function establish({ snapshot, tsq, tsr, caFile, untrusted, policy, at }) {
  const reasons = [];
  const result = (outcome, extra) => ({ established: outcome === 'established', outcome, reasons, chain: null, root: null, policy: null, at: null, ...extra });
  for (const [name, v] of Object.entries({ snapshot, tsq, tsr, caFile })) if (typeof v !== 'string' || !v) { reasons.push(`not checked: ${name} was not given`); return result('not_checked'); }
  if (!reference.available()) { reasons.push('not checked: the reference tool (openssl) is not available here'); return result('not_checked'); }
  let chain;
  try {
    chain = reference.verifyChain({ snapshot, tsq, tsr, caFile, untrusted, at });
  } catch (e) {
    reasons.push(`not checked: the chain could not be verified: ${e.message}`);
    return result('not_checked');
  }
  for (const s of chain.steps) if (!s.ok) reasons.push(`chain: ${s.step}: ${s.detail}`);
  const verified = chain.steps.some((s) => s.ok && /verifies against the request and the trust anchor/.test(s.step));
  if (chain.ok && !verified) reasons.push('chain: the final verification did not run');
  // The policy decision is made even when the chain failed, so the
  // write-up names every part that stands in the way.
  let pol = { ok: false, errors: ['policy_not_checked: the token or the root could not be read'] };
  if (chain.root && chain.token && chain.token.policy) pol = checkPolicy({ policy, rootFingerprint: chain.root, tokenPolicy: chain.token.policy, algorithms: chain.algorithms && chain.algorithms.ok ? chain.algorithms : null });
  else if (policy === undefined || policy === null) pol = { ok: false, errors: ['policy_missing: no pinned policy was given'] };
  for (const e of pol.errors) reasons.push(`policy: ${e}`);
  const established = chain.ok && verified && pol.ok;
  return result(established ? 'established' : 'not_established', { chain, root: chain.root, policy: pol, at: chain.at || null });
}

// establishDigest({ digest, tsr, caFile, untrusted?, policy, at? })
//   -> { established: false, outcome: 'not_established' | 'not_checked', reasons, steps, root, policy, at }
// A token checked against a digest given in place of a request (the spec's §7.5; stop 5b's outside read,
// the design session, 22 Nov, design branch 20d6db83). Everything that needs no request is checked as
// establish() checks it: the token reads back and is granted, its imprint is the digest, the trust file
// holds the one anchor, the algorithms are read along the path the tool verifies, the token verifies
// against the digest and the anchor, and the policy accepts the anchor, the token's policy and the
// algorithms. What needs the request cannot be: its binding to the request, the nonce. So the outcome is
// never established: not_established where a step that can run fails, not_checked where none does.
function establishDigest({ digest, tsr, caFile, untrusted, policy, at }) {
  const reasons = [];
  const steps = [];
  const add = (step, ok, detail) => { steps.push({ step, ok, detail }); if (!ok) reasons.push(`${step}: ${detail}`); return ok; };
  const result = (outcome, extra) => ({ established: false, outcome, reasons, steps, root: null, policy: null, at: null, ...extra });
  for (const [name, v] of Object.entries({ digest, tsr, caFile })) if (typeof v !== 'string' || !v) { reasons.push(`not checked: ${name} was not given`); return result('not_checked'); }
  if (!reference.available()) { reasons.push('not checked: the reference tool (openssl) is not available here'); return result('not_checked'); }
  if (!add('the digest is 64 lowercase hex characters, a SHA-256', /^[0-9a-f]{64}$/.test(digest), digest)) return result('not_established');
  let t; let root; let algorithms = null; let v = null;
  try {
    t = inspectOr(tsr);
    add('the token reads back', t.ok, t.ok ? `${t.status} policy ${t.policy} at ${t.time}` : t.error);
    if (t.ok) {
      add('the token is granted', t.status === 'Granted.', t.status);
      add("the token's imprint is the digest given", t.imprint === digest, t.imprint || 'no imprint');
    }
    const trust = reference.trustFile(caFile);
    root = trust.ok ? reference.rootFingerprint(caFile) : { ok: false, error: trust.error };
    add('the trust file holds exactly one certificate, the anchor, and no other PEM block', root.ok, root.ok ? root.fingerprint : root.error);
    if (t.ok) {
      algorithms = reference.chainAlgorithms({ tsr, untrusted, caFile, requestHash: 'sha256', tokenHash: t.hash, at });
      add('the algorithms are read and named along the path the tool verified', algorithms.ok, algorithms.ok ? 'read' : algorithms.problems.join('; '));
    }
    if (t.ok && root.ok) {
      v = reference.verify({ tsr, digest, caFile, untrusted, at });
      add('the token verifies against the digest and the trust anchor given (signature, path, imprint)', v.ok, v.reason);
    }
  } catch (e) {
    reasons.push(`not checked: the token could not be checked: ${e.message}`);
    return result('not_checked');
  }
  let pol = { ok: false, errors: ['policy_not_checked: the token or the root could not be read'] };
  if (root && root.ok && t && t.ok && t.policy) pol = checkPolicy({ policy, rootFingerprint: root.fingerprint, tokenPolicy: t.policy, algorithms: algorithms && algorithms.ok ? algorithms : null });
  else if (policy === undefined || policy === null) pol = { ok: false, errors: ['policy_missing: no pinned policy was given'] };
  for (const e of pol.errors) reasons.push(`policy: ${e}`);
  const extra = { root: root && root.ok ? root.fingerprint : null, policy: pol, at: at ? new Date(at).toISOString() : null };
  if (!steps.every((s) => s.ok) || !pol.ok) return result('not_established', extra);
  reasons.push('not checked: no request was given, so the token\'s binding to a request (its nonce) cannot be checked');
  return result('not_checked', extra);
}
const inspectOr = (tsr) => { try { return reference.inspectToken(tsr); } catch (e) { return { ok: false, error: e.message }; } };

module.exports = { establish, establishDigest };
