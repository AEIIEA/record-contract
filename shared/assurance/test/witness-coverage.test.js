'use strict';
// The record-to-witness chain (witness/coverage.js; the step 4
// specification's §3): the archive path derived from the index line by
// the storage contract, held equal to the layout's own function; a record
// covered when, and only when, its bytes are the line's, the line's day is
// listed in the witnessed inventory, the file given is the witnessed
// version by version and by digest, and the line is in it byte for byte;
// the four outcomes short of coverage told apart by name, nothing inferred
// about when a record was made; the preserved inventory of 2026-10-14
// lists every reference record's day, and without the witnessed file the
// honest answer here is "not checked", never "not covered" and never the
// current file in its place; garbage gives a result, never a throw.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { coverage, archivePath, STEP_CODES } = require('../witness/coverage');
const { buildSnapshot, parseSnapshot } = require('../witness/snapshot');
const { manifestPath } = require('../../storage/layout');
const F = require('./_fixture');

const W = path.join(__dirname, '..', '..', '..', 'assurance', 'witness');
const ARCHIVE_INVENTORY = fs.readdirSync(path.join(W, 'snapshots')).filter((f) => /^[0-9a-f]{64}\.txt$/.test(f)).map((f) => fs.readFileSync(path.join(W, 'snapshots', f))).find((b) => /manifest\/symposium_session\//.test(b.toString('utf8')));
const record = fs.readFileSync(F.fixturePath(F.RECORD_FILE));
const line = fs.readFileSync(F.fixturePath(F.INDEX_FILE));
const otherLine = Buffer.from(JSON.stringify({ timestamp: '2026-10-11T09:00:00.000Z', artifactType: 'symposium_session', runType: 'runtime', sessionId: 'sym_other', schemaVersion: '1.3.0', source: 'symposium', origin: 'synthetic', key: 'symposium_session/1.3.0/runtime/other.json', sha256: 'sha256:' + 'a'.repeat(64) }) + '\n');
const thirdLine = Buffer.from(JSON.stringify({ timestamp: '2026-10-11T18:00:00.000Z', artifactType: 'symposium_session', runType: 'runtime', sessionId: 'sym_third', schemaVersion: '1.3.0', source: 'symposium', origin: 'synthetic', key: 'symposium_session/1.3.0/runtime/third.json', sha256: 'sha256:' + 'b'.repeat(64) }) + '\n');
const PATH = 'manifest/symposium_session/2026-10-11.jsonl';
const statusOf = (r, code) => (r.steps.find((s) => s.code === code) || {}).status;

// A synthetic witnessed inventory over a synthetic day's index file that
// holds the real proving-ground line among others.
function witnessed(manifestBytes, versionId = 'v-witnessed') {
  const snap = buildSnapshot([{ path: PATH, versionId, bytes: manifestBytes }, { path: 'manifest/symposium_session/2026-10-10.jsonl', versionId: 'v-other', bytes: Buffer.from('{}\n') }]);
  return { inventory: Buffer.from(snap.text, 'utf8'), versionId, digest: snap.digest };
}

describe('the record-to-witness chain', () => {
  it('names the archive\'s index file exactly as the storage contract does', () => {
    for (const [t, d] of [['symposium_session', '2026-10-11'], ['racial_equity_matrix', '2027-01-02'], ['x', '2000-12-31']]) assert.equal(archivePath(t, d), manifestPath(t, d));
    assert.deepEqual(STEP_CODES.length, 9);
  });

  it('covers the proving-ground record through a witnessed file that holds its line, every step passing by name', () => {
    const manifest = Buffer.concat([otherLine, line, thirdLine]);
    const w = witnessed(manifest);
    const r = coverage({ record, line, inventory: w.inventory, manifest, manifestVersion: w.versionId });
    assert.equal(r.outcome, 'covered', JSON.stringify(r.steps));
    assert.equal(r.code, 'covered');
    assert.deepEqual(r.steps.map((s) => s.code), [...STEP_CODES]);
    for (const s of r.steps) assert.equal(s.status, 'ok', `${s.code}: ${s.detail}`);
    assert.equal(r.path, PATH);
    assert.equal(r.versionId, 'v-witnessed');
    assert.equal(r.digests.record, F.RECORD_SHA256);
    assert.equal(r.digests.inventory, w.digest);
    assert.equal(r.digests.manifest, r.digests.listed);
    assert.equal(r.line.artifactType, 'symposium_session');
    assert.equal(r.line.date, '2026-10-11');
    const asText = coverage({ record, line: line.toString('utf8').replace(/\n$/, ''), inventory: w.inventory.toString('utf8'), manifest, manifestVersion: w.versionId });
    assert.equal(asText.outcome, 'covered', 'the line as text without its newline, the inventory as text');
  });

  it('not covered by this witness, two ways, with nothing inferred: the line\'s day not listed; the day listed but the line absent from the witnessed file', () => {
    const manifest = Buffer.concat([otherLine, thirdLine]);
    const w = witnessed(manifest);
    const absent = coverage({ record, line, inventory: w.inventory, manifest, manifestVersion: w.versionId });
    assert.equal(absent.outcome, 'not_covered');
    assert.equal(absent.code, 'line_absent');
    assert.equal(statusOf(absent, 'manifest_digest'), 'ok', 'the file is the witnessed one');
    assert.equal(statusOf(absent, 'line_present'), 'not_covered');
    assert.ok(!/later|after|created/.test(JSON.stringify(absent.steps)), 'nothing about when the record was made');
    const elsewhere = buildSnapshot([{ path: 'manifest/symposium_session/2026-10-10.jsonl', versionId: 'v', bytes: Buffer.from('{}\n') }]);
    const notListed = coverage({ record, line, inventory: Buffer.from(elsewhere.text) });
    assert.equal(notListed.outcome, 'not_covered');
    assert.equal(notListed.code, 'path_not_listed');
    assert.equal(statusOf(notListed, 'path_listed'), 'not_covered');
    assert.equal(statusOf(notListed, 'manifest_available'), 'not_checked');
  });

  it('not checked, by name, when the witnessed file is not given; never the current file in its place', () => {
    const manifest = Buffer.concat([otherLine, line]);
    const w = witnessed(manifest);
    const r = coverage({ record, line, inventory: w.inventory, unavailable: 'versioned reads are not available here' });
    assert.equal(r.outcome, 'not_checked');
    assert.equal(r.code, 'manifest_unavailable');
    assert.match(r.steps.find((s) => s.code === 'manifest_available').detail, /versioned reads are not available here/);
    assert.equal(statusOf(r, 'path_listed'), 'ok');
    assert.equal(r.versionId, 'v-witnessed', 'the version the page would have to fetch is named');
    const current = coverage({ record, line, inventory: w.inventory, manifest: Buffer.concat([otherLine, line, thirdLine]), manifestVersion: 'v-current' });
    assert.equal(current.outcome, 'refused');
    assert.equal(current.code, 'manifest_version_mismatch', 'a file at another version is refused, not read');
  });

  it('refused, by name: the record\'s bytes not the line\'s; the witnessed file not hashing to the inventory\'s digest; an incomplete file; a malformed line; a malformed inventory', () => {
    const manifest = Buffer.concat([otherLine, line]);
    const w = witnessed(manifest);
    const altered = Buffer.from(record); altered[altered.length - 2] ^= 1;
    assert.equal(coverage({ record: altered, line, inventory: w.inventory, manifest, manifestVersion: w.versionId }).code, 'record_digest_mismatch');
    const tampered = Buffer.from(manifest); tampered[3] ^= 1;
    assert.equal(coverage({ record, line, inventory: w.inventory, manifest: tampered, manifestVersion: w.versionId }).code, 'manifest_digest_mismatch');
    const incompleteSnap = buildSnapshot([{ path: PATH, versionId: 'v', bytes: manifest }]);
    const truncated = manifest.subarray(0, manifest.length - 1);
    const inc = coverage({ record, line, inventory: Buffer.from(incompleteSnap.text), manifest: truncated, manifestVersion: 'v' });
    assert.equal(inc.code, 'manifest_digest_mismatch', 'a truncated file is not the witnessed bytes');
    assert.equal(coverage({ record, line: Buffer.from('not json'), inventory: w.inventory }).code, 'line_malformed');
    assert.equal(coverage({ record, line: Buffer.from(JSON.stringify({ timestamp: 'yesterday', artifactType: 'symposium_session', sha256: F.RECORD_SHA256, key: 'k' })), inventory: w.inventory }).code, 'line_malformed');
    assert.equal(coverage({ record, line: Buffer.from(JSON.stringify({ timestamp: '2026-10-11T00:00:00Z', artifactType: 'Bad Type', sha256: F.RECORD_SHA256, key: 'k' })), inventory: w.inventory }).code, 'line_malformed');
    assert.equal(coverage({ record, line, inventory: Buffer.from('not an inventory') }).code, 'inventory_malformed');
    for (const bad of [{}, { record: 1, line: 2 }, { record, line, inventory: 42 }]) { const r = coverage(bad); assert.equal(r.outcome, 'refused'); assert.ok(r.steps.length === STEP_CODES.length); }
  });

  it('over the preserved inventory of 2026-10-14: every reference record\'s day is listed, with a version; without the witnessed file the answer here is not checked, which is the honest state of a session that cannot read the archive', () => {
    assert.ok(ARCHIVE_INVENTORY, 'the archive inventory is preserved');
    const snap = parseSnapshot(ARCHIVE_INVENTORY);
    assert.equal(snap.manifests, 84);
    const lines = [[F.fixturePath(F.INDEX_FILE), record], ...[F.OCT5, F.OCT10, F.OCT11, F.JUL15].map((h) => [path.join(F.HISTORICAL, h.line), fs.readFileSync(path.join(F.HISTORICAL, h.record))])];
    for (const [lineFile, recordBytes] of lines) {
      const r = coverage({ record: recordBytes, line: fs.readFileSync(lineFile), inventory: ARCHIVE_INVENTORY, unavailable: 'this session cannot read the archive' });
      assert.equal(r.outcome, 'not_checked', `${path.basename(lineFile)}: ${r.code}`);
      assert.equal(statusOf(r, 'record_digest'), 'ok', path.basename(lineFile));
      assert.equal(statusOf(r, 'path_listed'), 'ok', `${path.basename(lineFile)}: ${r.path} is listed`);
      assert.ok(typeof r.versionId === 'string' && r.versionId.length > 0, 'the witnessed version is named');
      assert.equal(r.code, 'manifest_unavailable');
    }
  });
});
