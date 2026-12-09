'use strict';
// The coverage fixture (test/fixtures/witness-coverage; Stage 3 step 4):
// a synthetic witness over a synthetic inventory listing a synthetic day's
// index file that holds the real proving-ground record's line. Immutable:
// every file hashes to its manifest. Through the committed module the
// token is established under a policy pinning the fixture root, and the
// record-to-witness chain over the record, its line, the inventory and
// the witnessed file ends in "covered", every step by name: the synthetic
// positive case, since the archive's own witnessed file cannot be read
// from here. And the fixture's inventory is not the preserved DigiCert
// one: nothing here says anything about the archive.
const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const F = require('./_fixture');
const { loadNativeModule } = require('../witness/native/load-node');
const { nativeRead } = require('../witness/native/reading');
const { coverage, STEP_CODES } = require('../witness/coverage');
const { parseSnapshot } = require('../witness/snapshot');

const FX = path.join(__dirname, 'fixtures', 'witness-coverage');
const read = (f) => fs.readFileSync(path.join(FX, f));
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const manifest = JSON.parse(read('manifest.json').toString('utf8'));
const fingerprintOfPem = (pem) => 'sha256:' + sha256(Buffer.from(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(pem.toString('utf8'))[1].replace(/\s+/g, ''), 'base64'));
const policy = {
  formatVersion: 1, authority: 'fixture', kind: 'rfc3161',
  trustAnchors: [{ fingerprint: fingerprintOfPem(read('root.pem')), subject: 'the fixture root' }],
  acceptedPolicies: ['1.3.6.1.4.1.99999.1'],
  acceptedAlgorithms: { digest: ['sha256'], signature: ['ecdsa-with-SHA256'], publicKey: ['id-ecPublicKey'] },
};
const AT = '2026-10-15T12:00:00Z';

describe('the coverage fixture', () => {
  let read_;
  before(async () => { ({ read: read_ } = await loadNativeModule()); });

  it('is immutable: every file hashes to the manifest, the manifest names every file, the inventory is the one the token was made over, and the witnessed file is listed at the named version', () => {
    const files = fs.readdirSync(FX).filter((f) => f !== 'manifest.json' && f !== 'README.md').sort();
    assert.deepEqual(files, Object.keys(manifest.files).sort());
    for (const f of files) assert.equal(sha256(read(f)), manifest.files[f], f);
    assert.equal(sha256(read('snapshot.txt')), manifest.snapshotDigest);
    const snap = parseSnapshot(read('snapshot.txt'));
    const entry = snap.lines.find((l) => l.path === manifest.witnessed.path);
    assert.ok(entry, 'the witnessed path is listed');
    assert.equal(entry.versionId, manifest.witnessed.versionId);
    assert.equal(entry.sha256, manifest.witnessed.sha256);
    assert.equal(sha256(read(manifest.witnessed.file)), manifest.witnessed.sha256);
    assert.notEqual(manifest.snapshotDigest, sha256(fs.readFileSync(path.join(__dirname, 'fixtures', 'witness-native', 'snapshot.txt'))), 'its own inventory, not the negative fixtures\'');
    for (const f of ['root.pem', 'chain.pem']) assert.doesNotMatch(read(f).toString('utf8'), /PRIVATE KEY/);
  });

  it('the token is established through the committed module under a policy pinning the fixture root, every step by name', () => {
    const r = nativeRead({ read: read_, snapshot: read('snapshot.txt'), request: read('req.tsq'), response: read('proper.tsr'), trustPem: read('root.pem').toString('utf8'), untrustedPem: read('chain.pem').toString('utf8'), policy, at: AT });
    assert.equal(r.outcome, 'established', r.reasons.join('; '));
    for (const s of r.steps) assert.equal(s.status, 'ok', `${s.code}: ${s.detail}`);
    assert.equal(r.at, AT);
    assert.ok(r.token && typeof r.token.genTime === 'string');
  });

  it('the chain over the real proving-ground record and its line, the fixture inventory and the witnessed file ends covered, every step by name; without the file, not checked; at another version, refused', () => {
    const record = fs.readFileSync(F.fixturePath(F.RECORD_FILE));
    const line = fs.readFileSync(F.fixturePath(F.INDEX_FILE));
    const covered = coverage({ record, line, inventory: read('snapshot.txt'), manifest: read(manifest.witnessed.file), manifestVersion: manifest.witnessed.versionId });
    assert.equal(covered.outcome, 'covered', JSON.stringify(covered.steps));
    assert.deepEqual(covered.steps.map((s) => s.code), [...STEP_CODES]);
    for (const s of covered.steps) assert.equal(s.status, 'ok', `${s.code}: ${s.detail}`);
    assert.equal(covered.path, manifest.witnessed.path);
    assert.equal(covered.versionId, manifest.witnessed.versionId);
    assert.equal(covered.digests.record, F.RECORD_SHA256);
    assert.equal(covered.digests.inventory, 'sha256:' + manifest.snapshotDigest);
    const unchecked = coverage({ record, line, inventory: read('snapshot.txt'), unavailable: 'not fetched' });
    assert.equal(unchecked.outcome, 'not_checked');
    assert.equal(unchecked.versionId, manifest.witnessed.versionId);
    const other = coverage({ record, line, inventory: read('snapshot.txt'), manifest: read(manifest.witnessed.file), manifestVersion: 'v-current' });
    assert.equal(other.code, 'manifest_version_mismatch');
  });
});
