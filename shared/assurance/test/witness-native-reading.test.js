'use strict';
// The native reading (witness/native/reading.js over the committed module,
// loaded by witness/native/load-node.js; the specification's draft 3, §1):
// over the preserved DigiCert evidence at the recorded 2026 time, every
// step passes by name and the timestamp is established under the pinned
// policy; at 2040 the path is refused at that same recorded time, the
// steps after it are not checked, never passed, and the decision is not
// established; the bindings refuse a swapped snapshot at the imprint; a
// malformed time is not checked, never read as now; a policy that pins
// another root or approves no identifier refuses at the policy with the
// chain intact; malformed bytes give a result, never a throw. The module
// loaded is the committed bytes, in a bare context with only what a page
// offers. reading.js uses no Node API; load-node.js only fs, path and vm.
const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadNativeModule } = require('../witness/native/load-node');
const { nativeRead, STEP_CODES } = require('../witness/native/reading');

const W = path.join(__dirname, '..', '..', '..', 'assurance', 'witness');
const NOW = '2026-10-15T00:00:00Z';
const LATER = '2040-01-01T00:00:00Z';
const list = (dir, re) => fs.readdirSync(dir).filter((f) => re.test(f)).sort();
const proofs = list(path.join(W, 'proofs'), /^[0-9a-f]{64}\.tsr$/);
const trustPem = fs.readFileSync(path.join(W, 'trust', 'digicert', 'root-2026-10-14.pem'), 'utf8');
const untrustedPem = fs.readFileSync(path.join(W, 'trust', 'digicert', 'chain-2026-10-14.pem'), 'utf8');
const policy = JSON.parse(fs.readFileSync(path.join(W, 'policy', 'digicert.json'), 'utf8'));
const inputsOf = (f) => {
  const sidecar = JSON.parse(fs.readFileSync(path.join(W, 'proofs', f.replace(/\.tsr$/, '.json')), 'utf8'));
  return { snapshot: fs.readFileSync(path.join(W, 'snapshots', sidecar.snapshot.slice('sha256:'.length) + '.txt')), request: fs.readFileSync(path.join(W, 'proofs', `req-${sidecar.request}.tsq`)), response: fs.readFileSync(path.join(W, 'proofs', f)), trustPem, untrustedPem, policy, snapshotDigest: sidecar.snapshot };
};
const statusOf = (r, code) => (r.steps.find((s) => s.code === code) || {}).status;

describe('the native reading over the preserved DigiCert evidence, through the committed module', () => {
  let read;
  before(async () => { ({ read } = await loadNativeModule()); });

  it('holds at least one preserved proof to read', () => { assert.ok(proofs.length >= 1); });

  it('at the recorded 2026 time: every step passes by name, in the specification\'s order, and the timestamp is established under the pinned policy, the time recorded', () => {
    for (const f of proofs) {
      const i = inputsOf(f);
      const r = nativeRead({ read, ...i, at: NOW });
      assert.equal(r.outcome, 'established', r.reasons.join('; '));
      assert.equal(r.established, true);
      assert.deepEqual(r.steps.map((s) => s.code), [...STEP_CODES], 'the steps are the specification\'s, in order');
      for (const s of r.steps) assert.equal(s.status, 'ok', `${s.code}: ${s.detail}`);
      assert.equal(r.at, new Date(NOW).toISOString().replace('.000Z', 'Z'));
      assert.equal(r.root, policy.trustAnchors[0].fingerprint, 'the anchor the path ended at is the policy\'s pinned root');
      assert.equal(r.token.policy, policy.acceptedPolicies[0]);
      assert.equal(r.token.imprint, i.snapshotDigest.slice('sha256:'.length));
      assert.match(r.token.genTimeRaw, /^[0-9]{14}Z$/);
      assert.deepEqual(r.algorithms.signing, { digest: 'sha256', signature: 'rsaEncryption', effective: 'sha256WithRSAEncryption' });
      assert.deepEqual(r.algorithms.signatures, ['sha256WithRSAEncryption']);
      assert.deepEqual(r.algorithms.publicKeys, [{ algorithm: 'rsaEncryption', bits: 4096 }]);
      assert.equal(r.path.result, 'ok');
      assert.equal(r.path.subjects.length, 3, 'the signer, the intermediate, the anchor');
      assert.deepEqual(r.signer.keyUsage, ['digitalSignature']);
      assert.equal(r.signer.purposeCritical, true);
      assert.match(r.revocation, /^revocation not checked/);
      assert.equal(r.policy.ok, true);
    }
  });

  it('at 2040: the path is refused at that recorded time by the library, every step after it is not checked, never passed, the bindings before it still hold, and the decision is not established with the cause named', () => {
    for (const f of proofs) {
      const r = nativeRead({ read, ...inputsOf(f), at: LATER });
      assert.equal(r.outcome, 'not_established');
      assert.equal(r.at, LATER);
      assert.equal(statusOf(r, 'path_validated'), 'refused');
      assert.match(r.steps.find((s) => s.code === 'path_validated').detail, /2040-01-01T00:00:00Z.*expired/);
      assert.equal(r.path.result, 'refused');
      assert.equal(r.path.errorType, 'x509.CertificateInvalidError');
      for (const code of ['path_anchor', 'path_profile', 'algorithms_named', 'revocation_not_checked']) assert.equal(statusOf(r, code), 'not_checked', code);
      for (const code of ['binding_imprint_snapshot', 'binding_nonce', 'binding_message_digest', 'signature_verified', 'signer_identity', 'signer_purpose', 'signer_key_usage', 'trust_file']) assert.equal(statusOf(r, code), 'ok', code);
      assert.equal(statusOf(r, 'policy'), 'refused', 'no algorithms were named, so the policy judges nothing');
      assert.ok(r.reasons.some((x) => /^chain: path_validated: /.test(x)), r.reasons.join('; '));
      assert.ok(r.reasons.some((x) => /^not checked: \d+ step\(s\) after the first refusal$/.test(x)));
    }
  });

  it('a swapped snapshot is refused at the imprint binding, with the request\'s and the token\'s imprints and the snapshot\'s digest all named', () => {
    const [a, b] = [inputsOf(proofs[0]), inputsOf(proofs[proofs.length - 1])];
    const other = a.snapshotDigest === b.snapshotDigest ? Buffer.from(fs.readFileSync(path.join(W, 'snapshots', list(path.join(W, 'snapshots'), /\.txt$/)[0]))) : b.snapshot;
    const r = nativeRead({ read, ...a, snapshot: other, at: NOW });
    if (Buffer.compare(other, a.snapshot) === 0) return;
    assert.equal(r.outcome, 'not_established');
    assert.equal(statusOf(r, 'binding_imprint_snapshot'), 'refused');
    assert.match(r.steps.find((s) => s.code === 'binding_imprint_snapshot').detail, /the imprint is not the snapshot's digest \(token [0-9a-f]{64}, request [0-9a-f]{64}, snapshot [0-9a-f]{64}\)/);
    assert.equal(statusOf(r, 'signature_verified'), 'not_checked');
  });

  it('a malformed verification time is not checked, never read as now; a missing input is not checked and named', () => {
    const i = inputsOf(proofs[0]);
    const r = nativeRead({ read, ...i, at: 'yesterday' });
    assert.equal(r.outcome, 'not_checked');
    assert.equal(statusOf(r, 'verification_time'), 'refused');
    assert.equal(statusOf(r, 'snapshot_parsed'), 'ok');
    const missing = nativeRead({ read, ...i, at: undefined });
    assert.equal(missing.outcome, 'not_checked');
    assert.ok(missing.reasons.some((x) => /not checked: at was not given/.test(x)));
    const noFn = nativeRead({ ...i, at: NOW });
    assert.equal(noFn.outcome, 'not_checked');
  });

  it('the policy is the verifier\'s own, judged apart from the chain: another pinned root, or no approved identifier, refuses at the policy with the chain intact', () => {
    const i = inputsOf(proofs[0]);
    const otherRoot = { ...policy, trustAnchors: [{ ...policy.trustAnchors[0], fingerprint: 'sha256:' + '0'.repeat(64) }] };
    const r1 = nativeRead({ read, ...i, policy: otherRoot, at: NOW });
    assert.equal(r1.outcome, 'not_established');
    for (const s of r1.steps.filter((s) => s.code !== 'policy')) assert.equal(s.status, 'ok', s.code);
    assert.ok(r1.policy.errors.some((e) => /^root_not_pinned/.test(e)), r1.policy.errors.join('; '));
    const none = { ...policy, acceptedPolicies: [] };
    const r2 = nativeRead({ read, ...i, policy: none, at: NOW });
    assert.equal(r2.outcome, 'not_established');
    assert.ok(r2.policy.errors.some((e) => /^policy_identifier_not_yet_approved/.test(e)));
    const r3 = nativeRead({ read, ...i, policy: null, at: NOW });
    assert.equal(r3.outcome, 'not_established');
    assert.ok(r3.policy.errors.some((e) => /policy_invalid|policy_missing|policy_not_object|formatVersion|policy/.test(e)));
  });

  it('malformed bytes give a result, never a throw: garbage for everything is refused at the first step that reads it', () => {
    const r = nativeRead({ read, snapshot: Buffer.from('not a snapshot'), request: new Uint8Array([0x30, 0x03, 0x02, 0x01]), response: new Uint8Array([0xff]), trustPem: 'nothing', policy, at: NOW });
    assert.equal(r.outcome, 'not_established');
    assert.equal(statusOf(r, 'snapshot_parsed'), 'refused');
    const i = inputsOf(proofs[0]);
    const r2 = nativeRead({ read, ...i, request: new Uint8Array([0x30, 0x03, 0x02, 0x01]), at: NOW });
    assert.equal(statusOf(r2, 'request_read'), 'refused');
    const r3 = nativeRead({ read, ...i, response: Buffer.concat([i.response, Buffer.from([0])]), at: NOW });
    assert.equal(statusOf(r3, 'response_read'), 'refused', 'a trailing byte is refused');
    assert.match(r3.steps.find((s) => s.code === 'response_read').detail, /trailing byte/);
    const flipped = Buffer.from(i.response); flipped[flipped.length - 1] ^= 0xff;
    const r4 = nativeRead({ read, ...i, response: flipped, at: NOW });
    assert.equal(r4.outcome, 'not_established');
    assert.ok(r4.steps.some((s) => s.status === 'refused' && s.code !== 'policy'), 'a flipped byte in the token refuses at a named step');
  });

  it('reading.js reads no file, no clock and no network and uses no Node-only API; load-node.js uses fs, path and vm and nothing else', () => {
    const reading = fs.readFileSync(path.join(__dirname, '..', 'witness', 'native', 'reading.js'), 'utf8');
    for (const forbidden of ["require('node:fs')", "require('fs')", 'child_process', "require('node:os')", 'process.env', 'Date.now', 'new Date(', 'fetch(', 'http']) assert.ok(!reading.includes(forbidden), `reading.js has no ${forbidden}`);
    assert.deepEqual([...reading.matchAll(/require\('([^']+)'\)/g)].map((m) => m[1]), ['../snapshot', '../receipts']);
    const loader = fs.readFileSync(path.join(__dirname, '..', 'witness', 'native', 'load-node.js'), 'utf8');
    assert.deepEqual([...loader.matchAll(/require\('([^']+)'\)/g)].map((m) => m[1]).sort(), ['node:crypto', 'node:fs', 'node:path', 'node:vm']);
    assert.ok(!/process\.env|child_process|net\b|http/.test(loader));
  });
});

// The Node loader refuses bytes that aren't the committed ones (the design session, 8 Dec, for the public
// repository): it worked the module's hash out and never compared it. Now the module and its runtime
// script are each compared with HASHES.json before anything runs, as the page's loader does
// (load-browser.js). A copy with one byte changed is refused, not run; the committed files load.
describe('the Node loader runs only the committed module and runtime script', () => {
  const os = require('node:os');
  const { WASM, RUNTIME, HASHES } = require('../witness/native/load-node');
  const copyWithByteChanged = (file, at) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aeiiea-native-'));
    const bytes = Buffer.from(fs.readFileSync(file)); bytes[at] ^= 1;
    const out = path.join(dir, path.basename(file)); fs.writeFileSync(out, bytes);
    return out;
  };
  it('the committed files load, reporting the committed module\'s hash', async () => {
    const pinnedModule = JSON.parse(fs.readFileSync(HASHES, 'utf8')).module.sha256;
    const loaded = await loadNativeModule();
    assert.equal(loaded.sha256, pinnedModule);
    assert.equal(typeof loaded.read, 'function');
  });
  it('a module with one byte changed is refused before it runs', async () => {
    const size = fs.statSync(WASM).size;
    for (const at of [Math.floor(size / 2), size - 1]) {
      await assert.rejects(loadNativeModule({ wasmPath: copyWithByteChanged(WASM, at) }), /^Error: the checker's bytes do not hash to the committed value; not run$/);
    }
  });
  it('a runtime script with one byte changed is refused before it runs', async () => {
    await assert.rejects(loadNativeModule({ runtimePath: copyWithByteChanged(RUNTIME, 100) }), /^Error: the runtime script's bytes do not hash to the committed value; not run$/);
  });
});
