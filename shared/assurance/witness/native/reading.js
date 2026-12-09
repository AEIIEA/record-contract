'use strict';
// The native reading, composed (the specification's draft 3, §1): step 1,
// the snapshot, by witness/snapshot.js; steps 2 to 9 by the module's one
// function (the structures, the bindings, the signature, the signer, the
// path at the explicit time); step 10, the policy, by receipts.checkPolicy
// as it stands. The result has establish()'s shape, with the steps as
// named codes. Pure: this file takes the module's function and bytes and
// returns a result; it reads no file, no clock, no network, and uses no
// Node-only API, so it is the same in Node and in a page. Loading the
// module is load-node.js's (Node) or the page's (step 4).
const { parseSnapshot } = require('../snapshot');
const { checkPolicy } = require('../receipts');

// The steps in order, by the code of their pass; a refusal may carry its
// own code (the aliases), and a step the reading never reached is
// recorded as not checked, never as a pass.
const STEP_CODES = Object.freeze([
  'snapshot_parsed',
  'verification_time', 'snapshot_digest',
  'request_read', 'request_version', 'request_imprint_algorithm', 'request_algorithm_parameters',
  'response_read', 'response_status_granted',
  'token_structure', 'token_signer_identifier', 'token_digest_algorithm', 'token_signature_algorithm', 'token_algorithm_parameters', 'token_digest_algorithms_set',
  'attributes_present', 'attribute_duplicate', 'attributes_order', 'content_type', 'message_digest_present', 'ess_attribute',
  'tstinfo_read', 'tstinfo_version', 'tstinfo_imprint_algorithm', 'tstinfo_gentime_canonical', 'tstinfo_critical_extension',
  'binding_imprint_algorithm', 'binding_imprint_snapshot', 'binding_nonce', 'binding_message_digest',
  'signer_carried', 'signer_identity', 'signature_verified',
  'module_parse', 'module_agrees',
  'signer_purpose', 'signer_key_usage',
  'trust_file', 'path_validated', 'path_anchor', 'path_ambiguous', 'path_profile', 'algorithms_named', 'revocation_not_checked',
  'policy',
]);
const ALIASES = Object.freeze({
  status_granted_with_mods_refused: 'response_status_granted',
  status_not_granted: 'response_status_granted',
  ess_attribute_missing: 'ess_attribute',
  signer_not_carried: 'signer_carried',
  signer_identity_mismatch: 'signer_identity',
});

const HEX64 = /^[0-9a-f]{64}$/;

// nativeRead({ read, snapshot, request, response, trustPem, untrustedPem?, policy, at })
//   -> { established, outcome, reasons, steps, root, policy, at, token, signer, path, algorithms, revocation }
// `read` is the module's function (aeieaNativeRead), returning the
// reading's JSON as a string or an object; `snapshot`, `request` and
// `response` are bytes; `trustPem` and `untrustedPem` are PEM text; `policy`
// the authority's pinned policy; `at` the explicit verification time.
function nativeRead({ read, snapshot, request, response, trustPem, untrustedPem, policy, at }) {
  const steps = [];
  const reasons = [];
  const result = (outcome, extra) => ({ established: outcome === 'established', outcome, reasons, steps, root: null, policy: null, at: null, token: null, signer: null, path: null, algorithms: null, revocation: null, ...extra });
  const bytes = (v) => v instanceof Uint8Array;
  if (typeof read !== 'function') { reasons.push('not checked: the native module\'s function was not given'); return result('not_checked'); }
  for (const [name, ok] of [['snapshot', bytes(snapshot)], ['request', bytes(request)], ['response', bytes(response)], ['trustPem', typeof trustPem === 'string' && trustPem.length > 0], ['at', typeof at === 'string' && at.length > 0]]) {
    if (!ok) { reasons.push(`not checked: ${name} was not given as expected`); return result('not_checked'); }
  }
  if (untrustedPem !== undefined && untrustedPem !== null && typeof untrustedPem !== 'string') { reasons.push('not checked: untrustedPem is PEM text when given'); return result('not_checked'); }

  // 1. The snapshot.
  let digest = null;
  try {
    const snap = parseSnapshot(snapshot);
    digest = snap.digest.slice('sha256:'.length);
    steps.push({ code: 'snapshot_parsed', status: 'ok', detail: `sha256:${digest}, ${snap.manifests} manifests` });
  } catch (e) {
    steps.push({ code: 'snapshot_parsed', status: 'refused', detail: e.message });
  }

  // 2 to 9. The module, over the bytes as given and the snapshot's digest.
  let r = null;
  if (digest && HEX64.test(digest)) {
    let raw;
    try { raw = read(request, response, trustPem, untrustedPem || '', digest, at); } catch (e) { steps.push({ code: 'module_result', status: 'refused', detail: `the module threw: ${e && e.message ? e.message : String(e)}` }); }
    if (raw !== undefined) {
      try { r = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch (e) { steps.push({ code: 'module_result', status: 'refused', detail: 'the module\'s result is not JSON' }); }
    }
    if (r && (!Array.isArray(r.steps) || typeof r.ok !== 'boolean')) { steps.push({ code: 'module_result', status: 'refused', detail: 'the module\'s result has no steps' }); r = null; }
    if (r) for (const s of r.steps) steps.push({ code: String(s.code), status: String(s.status), detail: String(s.detail) });
  }

  // 10. The policy, judged even when the chain failed where the root and
  // the identifier could be read, so the result names every part in the way.
  let pol = { ok: false, errors: ['policy_not_checked: the token or the root could not be read'] };
  if (r && r.root && r.token && r.token.policy) pol = checkPolicy({ policy, rootFingerprint: r.root, tokenPolicy: r.token.policy, algorithms: r.algorithms || null });
  else if (policy === undefined || policy === null) pol = { ok: false, errors: ['policy_missing: no pinned policy was given'] };
  steps.push({ code: 'policy', status: pol.ok ? 'ok' : 'refused', detail: pol.ok ? 'the root is pinned, the identifier approved and every algorithm met accepted' : pol.errors.join('; ') });

  // The steps never reached, recorded as not checked; then the reasons.
  const present = new Map(steps.map((s) => [ALIASES[s.code] || s.code, s]));
  const ordered = [];
  for (const code of STEP_CODES) {
    if (present.has(code)) ordered.push(present.get(code));
    else ordered.push({ code, status: 'not_checked', detail: 'not checked: an earlier step refused' });
  }
  for (const s of steps) if (!STEP_CODES.includes(ALIASES[s.code] || s.code)) ordered.push(s);
  steps.length = 0;
  steps.push(...ordered);
  for (const s of steps) if (s.status === 'refused') reasons.push(`${s.code === 'policy' ? 'policy' : 'chain'}: ${s.code}: ${s.detail}`);
  const unreached = steps.filter((s) => s.status === 'not_checked').length;
  if (unreached) reasons.push(`not checked: ${unreached} step(s) after the first refusal`);

  const timeRefused = steps.find((s) => s.code === 'verification_time' && s.status === 'refused');
  const chainOK = !!(r && r.ok) && steps[0].status === 'ok';
  const established = chainOK && pol.ok;
  const outcome = established ? 'established' : timeRefused ? 'not_checked' : 'not_established';
  return result(outcome, { root: r ? r.root || null : null, policy: pol, at: r ? r.at || null : null, token: r ? r.token || null : null, signer: r ? r.signer || null : null, path: r ? r.path || null : null, algorithms: r ? r.algorithms || null : null, revocation: r ? r.revocation || null : null });
}

module.exports = { nativeRead, STEP_CODES, ALIASES };
