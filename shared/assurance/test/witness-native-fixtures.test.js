'use strict';
// The negative fixtures (test/fixtures/witness-native; the specification's
// draft 3, §2 and §5): a throwaway authority and thirty-odd tokens, each
// wrong in exactly one named way, made once by the Go fixture generator
// and committed with a manifest of their hashes. The native reading, over
// the committed module, refuses each by the name fixtures.json expects and
// at no earlier step, establishes the controls, and refuses the two
// policy-only cases at the policy with the chain intact; another root is
// refused at the path and the policy, two roots at the trust file. The
// tool's own answer to each is the equivalence harness's column A, not
// this test's. The fixtures are immutable: every file hashes to the
// manifest, and the manifest names every file.
const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { loadNativeModule } = require('../witness/native/load-node');
const { nativeRead, ALIASES } = require('../witness/native/reading');

const FX = path.join(__dirname, 'fixtures', 'witness-native');
const AT = '2026-10-15T00:00:00Z';
const read = (f) => fs.readFileSync(path.join(FX, f));
const fixtures = JSON.parse(read('fixtures.json').toString('utf8'));
const manifest = JSON.parse(read('manifest.json').toString('utf8'));
const snapshot = read('snapshot.txt');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const fingerprintOfPem = (pem) => {
  const m = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(pem.toString('utf8'));
  return 'sha256:' + sha256(Buffer.from(m[1].replace(/\s+/g, ''), 'base64'));
};
// The fixture authority's policy, the verifier's own: the case's root pinned,
// the throwaway identifier approved, the algorithms the authority uses.
const policyFor = (rootFile) => ({
  formatVersion: 1, authority: 'fixture', kind: 'rfc3161',
  trustAnchors: [{ fingerprint: fingerprintOfPem(read(rootFile)), subject: 'the fixture root' }],
  acceptedPolicies: ['1.3.6.1.4.1.99999.1'],
  acceptedAlgorithms: { digest: ['sha256'], signature: ['ecdsa-with-SHA256', 'sha256WithRSAEncryption'], publicKey: ['id-ecPublicKey', 'rsaEncryption'] },
  decisions: [{ date: '2026-10-15', decision: 'the throwaway fixture authority approved for the tests alone', subject: 'the fixture authority', basis: 'test tooling; never trusted by anything of ours' }],
});
const POLICY_REASON = { 'sha1-signing-digest': /algorithm_refused: digest sha1/, 'rsa-1024-signer': /key_too_short: rsaEncryption 1024 bits, below the minimum of 2048/ };
const firstNotOk = (r) => r.steps.find((s) => s.status !== 'ok');

describe('the negative fixtures for the native reading', () => {
  let readFn;
  before(async () => { ({ read: readFn } = await loadNativeModule()); });
  const run = (f, overrides = {}) => nativeRead({ read: readFn, snapshot, request: read(f.request), response: read(f.response), trustPem: read(f.root).toString('utf8'), untrustedPem: f.chain ? read(f.chain).toString('utf8') : null, policy: policyFor(f.root), at: AT, ...overrides });

  it('the fixtures are immutable: every file hashes to the manifest and the manifest names every file; the snapshot\'s digest is the one the tokens were made over', () => {
    const files = fs.readdirSync(FX).filter((f) => f !== 'manifest.json' && f !== 'README.md').sort();
    assert.deepEqual(files, Object.keys(manifest.files).sort());
    for (const f of files) assert.equal(sha256(read(f)), manifest.files[f], `${f} is the committed one`);
    assert.equal(sha256(snapshot), manifest.snapshotDigest);
    assert.ok(fixtures.length >= 30);
    for (const f of fixtures) for (const k of ['response', 'request', 'root']) assert.ok(manifest.files[f[k]], `${f.name}: ${f[k]} is in the manifest`);
  });

  it('the controls are established at the recorded time under the fixture policy, every step passing by name', () => {
    const controls = fixtures.filter((f) => f.expect === 'established');
    assert.ok(controls.length >= 4);
    for (const f of controls) {
      const r = run(f);
      assert.equal(r.outcome, 'established', `${f.name}: ${r.reasons.join('; ')}`);
      for (const s of r.steps) assert.equal(s.status, 'ok', `${f.name}: ${s.code}: ${s.detail}`);
      assert.equal(r.at, AT);
    }
  });

  for (const f of fixtures.filter((x) => x.expect !== 'established' && x.expect !== 'policy')) {
    it(`${f.name}: refused by name at ${f.expect}, no step before it refusing (${f.note.slice(0, 80)}…)`, () => {
      const r = run(f);
      assert.equal(r.established, false);
      assert.notEqual(r.outcome, 'established');
      const first = firstNotOk(r);
      assert.ok(first, `${f.name}: something must refuse`);
      assert.equal(first.status, 'refused', `${f.name}: the first non-passing step is a refusal, not a gap`);
      assert.equal(ALIASES[first.code] || first.code, ALIASES[f.expect] || f.expect, `${f.name}: refused at ${first.code} (${first.detail})`);
      assert.ok(r.reasons.some((x) => x.includes(first.code)), 'the refusal is in the reasons');
    });
  }

  it('the two policy-only cases: every chain step passes and the policy refuses by name (the SHA-1 signing digest; the 1024-bit RSA key)', () => {
    for (const f of fixtures.filter((x) => x.expect === 'policy')) {
      const r = run(f);
      assert.equal(r.outcome, 'not_established', f.name);
      for (const s of r.steps.filter((s) => s.code !== 'policy')) assert.equal(s.status, 'ok', `${f.name}: ${s.code}: ${s.detail}`);
      assert.equal(r.steps.find((s) => s.code === 'policy').status, 'refused');
      assert.ok(r.policy.errors.some((e) => POLICY_REASON[f.name].test(e)), `${f.name}: ${r.policy.errors.join('; ')}`);
    }
  });

  it('the trust is the verifier\'s: another root is refused at the path (the library finds no path to it) and at the policy (not pinned); a trust file with two certificates is refused before the path, as the reference wrapper refuses it', () => {
    const proper = fixtures.find((f) => f.name === 'proper');
    const other = run(proper, { trustPem: read('other-root.pem').toString('utf8') });
    assert.equal(other.outcome, 'not_established');
    assert.equal(firstNotOk(other).code, 'path_validated');
    assert.match(firstNotOk(other).detail, /unknown authority/);
    const two = run(proper, { trustPem: read('two-roots.pem').toString('utf8') });
    assert.equal(two.outcome, 'not_established');
    assert.equal(firstNotOk(two).code, 'trust_file');
    assert.match(firstNotOk(two).detail, /holds 2 certificate\(s\)/);
  });

  it('another snapshot against a proper token is refused at the imprint binding, naming all three digests', () => {
    const proper = fixtures.find((f) => f.name === 'proper');
    const W = path.join(__dirname, '..', '..', '..', 'assurance', 'witness', 'snapshots');
    // 14 Oct's inventory, named as the equivalence harness names it, never the first file name in order.
    const { OTHER_SNAPSHOT } = require('../witness/equivalence');
    const r = run(proper, { snapshot: fs.readFileSync(path.join(W, `${OTHER_SNAPSHOT}.txt`)) });
    assert.equal(r.outcome, 'not_established');
    const first = firstNotOk(r);
    assert.equal(first.code, 'binding_imprint_snapshot');
    assert.match(first.detail, /\(token [0-9a-f]{64}, request [0-9a-f]{64}, snapshot [0-9a-f]{64}\)/);
  });
});
