'use strict';
// The exporter (shared/assurance/export.js) over a fake read-only source
// built from the proving-ground fixture: it finds the record's line
// verbatim, carries the bytes unchanged, takes the custody facts from the
// reads, asks the profile's provider for its material, builds and verifies,
// and refuses what would not verify here. It reads nothing by itself.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const F = require('./_fixture');
const { exportBundle, locateIndexLine, indexPathOf, dateFromFilename, utcDateShift } = require('../export');
const { manifestPath } = require(path.join(F.ROOT, 'shared', 'storage', 'layout.js'));

const KEY = `symposium_session/1.3.0/runtime/${F.RECORD_FILE}`;
const LINE = fs.readFileSync(F.fixturePath(F.INDEX_FILE), 'utf8').replace(/\n$/, '');
const DECOY = JSON.stringify({ ...JSON.parse(LINE), sessionId: 'sym_decoy', key: 'symposium_session/1.3.0/runtime/symposium-decoy-0000000000000000-2026-10-11T000000000Z.json' });

// A fake source: indexes by date, records by key, with the custody facts a
// read would return; it counts what was asked for.
function fakeSource({ indexes, records, locator } = {}) {
  const calls = [];
  return {
    calls,
    locator,
    async readIndex(artifactType, date) {
      calls.push(['readIndex', artifactType, date]);
      const idx = indexes[`${artifactType}/${date}`];
      if (!idx) { const e = new Error('no index'); e.code = 'NOT_FOUND'; throw e; }
      return idx;
    },
    async readRecord(key) {
      calls.push(['readRecord', key]);
      const r = records[key];
      if (!r) { const e = new Error('no record'); e.code = 'NOT_FOUND'; throw e; }
      return r;
    },
  };
}
// A storage locator, put together from pieces so that no file holds one a secret scanner matches (the
// design session, 8 Dec, for the public repository).
const LOCATOR = ['s3', '://', 'a-bucket-name/'].join('');
const fixtureSource = (overrides = {}) => fakeSource({
  indexes: { 'symposium_session/2026-10-11': { text: `${DECOY}\n${LINE}\n`, versionId: 'idx-v2', lastModified: '2026-10-11T15:18:28.000Z' } },
  records: { [KEY]: { bytes: fs.readFileSync(F.fixturePath(F.RECORD_FILE)), versionId: 'SBjM6gw38t5iyjrwmCkGVw1rW0VZJyWR', lastModified: '2026-10-11T15:13:07.000Z' } },
  locator: LOCATOR,
  ...overrides,
});
const snapshotProvider = (bytes = fs.readFileSync(F.fixturePath(F.SNAPSHOT_FILE))) => ({
  'instrument/snapshot.json': async () => ({ bytes, note: 'the snapshot the test carries' }),
});
const baseOptions = (extra = {}) => ({
  source: fixtureSource(), materials: snapshotProvider(), key: KEY, generatedAt: F.GENERATED_AT, fetchedAt: '2026-10-11T18:39:00.000Z',
  repository: 'https://github.com/DeMEdPit/personal-lab', fetchedBy: 'the test', pinned: F.pinned(), ...extra,
});

describe('the exporter over a read-only source', () => {
  it('builds a bundle that verifies, carrying the record, the line and the snapshot exactly as read', async () => {
    const { built, verification, custody } = await exportBundle(baseOptions());
    assert.equal(verification.verdict, 'pass');
    assert.equal(built.folderName, path.basename(F.BUNDLE_V02_DIR));
    const golden = F.readTree(F.BUNDLE_V02_DIR);
    const same = F.asCommitted(built.files, golden);
    for (const rel of [`record/${F.RECORD_FILE}`, 'index/2026-10-11.line.jsonl', 'instrument/snapshot.json', 'bundle.json', 'VERIFY.md', 'schemas/envelope.schema.json', 'schemas/index-line.schema.json']) {
      assert.ok(same.get(rel).equals(golden.get(rel)), `${rel} equals the committed bundle`);
    }
    assert.equal(custody.record.versionId, 'SBjM6gw38t5iyjrwmCkGVw1rW0VZJyWR');
    assert.equal(custody.index.versionRead, 'idx-v2');
    assert.equal(custody.index.path, 'manifest/symposium_session/2026-10-11.jsonl');
    assert.deepEqual(custody.index.datesTried, ['2026-10-11']);
    assert.equal(custody.locator, LOCATOR, 'the custody object the exporter returns names the locator');
    const written = JSON.parse(built.files.get('provenance/custody.json').toString('utf8'));
    assert.equal(written.locator, null, 'the bundle never carries it unless asked');
    assert.ok(!built.files.get('provenance/custody.json').includes('a-bucket-name'));
    assert.deepEqual(written.notes, ['the snapshot the test carries']);
    assert.equal(written.fetchedBy, 'the test');
  });
  it('asks the source only for the index and the record, nothing else', async () => {
    const source = fixtureSource();
    await exportBundle(baseOptions({ source }));
    assert.deepEqual(source.calls, [['readIndex', 'symposium_session', '2026-10-11'], ['readRecord', KEY]]);
  });
  it('finds the line on the next or the previous UTC day when the persist time crossed midnight', async () => {
    const next = fixtureSource({ indexes: { 'symposium_session/2026-10-12': { text: `${LINE}\n`, versionId: 'v', lastModified: null } } });
    const r1 = await exportBundle(baseOptions({ source: next }));
    assert.deepEqual(r1.custody.index.datesTried, ['2026-10-11', '2026-10-12']);
    assert.equal(r1.custody.index.path, 'manifest/symposium_session/2026-10-12.jsonl');
    assert.equal(r1.verification.verdict, 'pass');
    // Found in another day's file than its own date's: the custody file says so; the bundle carries
    // the line under its own date's name, as ever (the owner, 30 Oct).
    assert.ok(r1.custody.notes.includes('the index line is dated 2026-10-11 and was found in the day file of 2026-10-12, manifest/symposium_session/2026-10-12.jsonl; it is carried under its own date\'s name'), r1.custody.notes.join(' | '));
    assert.ok(r1.built.files.has('index/2026-10-11.line.jsonl'));
    const prev = fixtureSource({ indexes: { 'symposium_session/2026-10-10': { text: `${LINE}\n`, versionId: 'v', lastModified: null } } });
    const r2 = await exportBundle(baseOptions({ source: prev }));
    assert.deepEqual(r2.custody.index.datesTried, ['2026-10-11', '2026-10-12', '2026-10-10']);
    assert.ok(r2.custody.notes.some((n) => /^the index line is dated 2026-10-11 and was found in the day file of 2026-10-10, /.test(n)));
  });
  // A row that isn't an object, before the record's own (stop 5a's second fix round, K; Codex 10): passed
  // over, never thrown on, so the row after it is still found.
  it('passes over a row that isn\'t an object (a JSON null, a number, a list, a string) and finds the line after it', async () => {
    const damaged = fixtureSource({ indexes: { 'symposium_session/2026-10-11': { text: `null\n42\n[1]\n"text"\n${DECOY}\n${LINE}\n`, versionId: 'v', lastModified: null } } });
    const r = await exportBundle(baseOptions({ source: damaged }));
    assert.equal(r.verification.verdict, 'pass');
    assert.equal(r.custody.index.path, 'manifest/symposium_session/2026-10-11.jsonl');
  });
  it('reports NOT_FOUND naming the days tried when no index carries the line', async () => {
    const empty = fixtureSource({ indexes: { 'symposium_session/2026-10-11': { text: `${DECOY}\n`, versionId: 'v', lastModified: null } } });
    await assert.rejects(exportBundle(baseOptions({ source: empty })), (e) => e.code === 'NOT_FOUND' && /dates tried: 2026-10-11, 2026-10-12, 2026-10-10/.test(e.message));
  });
  it('refuses when the profile\'s material has no provider, or the provider has nothing', async () => {
    await assert.rejects(exportBundle(baseOptions({ materials: {} })), (e) => e.code === 'MATERIAL_UNAVAILABLE' && /requires `instrument\/snapshot\.json` and this exporter has no provider/.test(e.message));
    const none = { 'instrument/snapshot.json': async () => ({ bytes: null, reason: 'this deployment carries no instrument snapshot' }) };
    await assert.rejects(exportBundle(baseOptions({ materials: none })), (e) => e.code === 'MATERIAL_UNAVAILABLE' && /not available here: this deployment carries no instrument snapshot/.test(e.message));
  });
  it('refuses a bundle that would not verify here, naming the failing checks; hands it over only when asked', async () => {
    const snap = JSON.parse(fs.readFileSync(F.fixturePath(F.SNAPSHOT_FILE), 'utf8'));
    snap.fingerprints.auditor.promptHashes.system = `sha256:${'0'.repeat(64)}`;
    const materials = snapshotProvider(Buffer.from(JSON.stringify(snap, null, 2) + '\n'));
    await assert.rejects(exportBundle(baseOptions({ materials })), (e) => e.code === 'NOT_VERIFIED'
      && /would not verify here \(fail\): source: the carried instrument snapshot is [0-9a-f]{8}; commit 37b9952a had f26bbaf4/.test(e.message)
      && e.verification.verdict === 'fail' && e.built.files.has('bundle.json'));
    const r = await exportBundle(baseOptions({ materials, requireExportable: false }));
    assert.equal(r.verification.verdict, 'fail');
  });
  it('hands out a partial bundle, labelled, when the provider carries nothing by design (§12.5)', async () => {
    const H = F.historicalInputs(F.OCT5);
    const line = H.indexLineBytes.toString('utf8').replace(/\n$/, '');
    const key = JSON.parse(line).key;
    const source = fakeSource({
      indexes: { 'symposium_session/2026-10-05': { text: `${line}\n`, versionId: 'v5', lastModified: null } },
      records: { [key]: { bytes: H.recordBytes, versionId: 'ENmIO80WUyoJcXQvqJULrzDf6uGYCv3z', lastModified: '2026-10-05T08:27:53.000Z' } },
    });
    const omit = { 'instrument/snapshot.json': async () => ({ bytes: null, omit: true, note: 'no snapshot: the history shows none at dae276f9' }) };
    const { built, verification } = await exportBundle(baseOptions({ source, key, materials: omit }));
    assert.equal(verification.verdict, 'partial');
    assert.ok(!built.files.has('instrument/snapshot.json'));
    assert.deepEqual(JSON.parse(built.files.get('provenance/custody.json').toString('utf8')).notes, ['no snapshot: the history shows none at dae276f9']);
    assert.deepEqual([built.bundleJson.verification.verdict, built.bundleJson.verification.codes], ['partial', ['historical_snapshot_not_committed']]);
  });
  it('refuses an unresolved bundle: one whose commit the map does not cover', async () => {
    await assert.rejects(exportBundle(baseOptions({ pinned: { map: null, error: 'absent' } })), (e) => e.code === 'NOT_VERIFIED' && /\(unresolved\): source: this verifier carries no commit-to-snapshot map/.test(e.message));
  });
  it('refuses a key outside the layout contract and a source that is not a reader', async () => {
    await assert.rejects(exportBundle(baseOptions({ key: '../etc/passwd' })), /not a storage key of the layout contract/);
    await assert.rejects(exportBundle(baseOptions({ key: 'symposium_session/1.3.0/runtime/x.json/../y.json' })), /not a storage key/);
    await assert.rejects(exportBundle(baseOptions({ source: {} })), TypeError);
  });
  it('the index path it records is the layout contract\'s, and the filename date is read as the layout writes it', () => {
    assert.equal(indexPathOf('symposium_session', '2026-10-11'), manifestPath('symposium_session', '2026-10-11'));
    assert.equal(dateFromFilename(F.RECORD_FILE), '2026-10-11');
    assert.equal(dateFromFilename('odd.json'), null);
    assert.equal(utcDateShift('2026-12-31', 1), '2027-01-01');
    assert.equal(utcDateShift('2026-03-01', -1), '2026-02-28');
  });
  it('reads nothing by itself: no file, storage or process access in the module', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'export.js'), 'utf8');
    assert.doesNotMatch(src, /require\((['"])(node:)?(fs|http|https|net|dns|child_process|os)\1\)/);
    assert.ok(!src.includes('process.env'));
  });
});

// Stop 5a, unit 3 (Codex 7): a filename's time is not its line's. From 1.4.0 a debate's name carries its
// own sealed time and its line is filed when it is saved, possibly days later: the line is taken from the
// day the caller read it from (indexDate) first, then the three guesses, then every day the source lists.
describe('the line\'s day, carried or listed (stop 5a, unit 3)', () => {
  const later = (date, extra = {}) => fixtureSource({ indexes: { [`symposium_session/${date}`]: { text: `${LINE}\n`, versionId: 'v-late', lastModified: null } }, ...extra });
  it('a line filed four days after its filename\'s day: the guesses alone miss it, as before', async () => {
    await assert.rejects(exportBundle(baseOptions({ source: later('2026-10-15') })), (e) => e.code === 'NOT_FOUND' && /dates tried: 2026-10-11, 2026-10-12, 2026-10-10\)$/.test(e.message));
  });
  it('the day carried is read first and alone, and the bundle verifies, its custody naming the day file', async () => {
    const source = later('2026-10-15');
    const r = await exportBundle(baseOptions({ source, indexDate: '2026-10-15' }));
    assert.equal(r.verification.verdict, 'pass');
    assert.deepEqual(r.custody.index.datesTried, ['2026-10-15']);
    assert.equal(r.custody.index.path, 'manifest/symposium_session/2026-10-15.jsonl');
    assert.deepEqual(source.calls, [['readIndex', 'symposium_session', '2026-10-15'], ['readRecord', KEY]]);
    assert.ok(r.custody.notes.includes('the index line is dated 2026-10-11 and was found in the day file of 2026-10-15, manifest/symposium_session/2026-10-15.jsonl; it is carried under its own date\'s name'), r.custody.notes.join(' | '));
  });
  it('no day carried: the source\'s listing, newest first, after the three guesses; days it lists that are not days are passed over', async () => {
    const source = later('2026-10-15');
    source.listIndexDates = async () => ['2026-10-11', '2026-10-15', '2026-10-20', '../x', 'not-a-day'];
    const r = await exportBundle(baseOptions({ source }));
    assert.equal(r.verification.verdict, 'pass');
    assert.deepEqual(r.custody.index.datesTried, ['2026-10-11', '2026-10-12', '2026-10-10', '2026-10-20', '2026-10-15']);
  });
  it('a day carried that holds no line falls back to the guesses, then the listing', async () => {
    const source = fixtureSource();
    const r = await exportBundle(baseOptions({ source, indexDate: '2026-10-09' }));
    assert.deepEqual(r.custody.index.datesTried, ['2026-10-09', '2026-10-11']);
    const far = later('2026-10-15'); far.listIndexDates = async () => ['2026-10-15'];
    const r2 = await exportBundle(baseOptions({ source: far, indexDate: '2026-10-09' }));
    assert.deepEqual(r2.custody.index.datesTried, ['2026-10-09', '2026-10-11', '2026-10-12', '2026-10-10', '2026-10-15']);
  });
  it('at midnight: a name sealed at 23:59:59.999 and its line filed after midnight is found by the day carried in one read', async () => {
    const key = 'symposium_session/1.4.0/runtime/symposium-is-it-so-0123456789abcdef-2026-11-17T235959999Z.json';
    const line = JSON.stringify({ timestamp: '2026-11-18T00:00:00.001Z', key });
    const source = fakeSource({ indexes: { 'symposium_session/2026-11-18': { text: `${line}\n`, versionId: null, lastModified: null } }, records: {} });
    const found = await locateIndexLine(source, { artifactType: 'symposium_session', key, hintDate: dateFromFilename(path.posix.basename(key)), indexDate: '2026-11-18' });
    assert.deepEqual([found.rawLine, found.datesTried], [line, ['2026-11-18']]);
    const guessed = await locateIndexLine(source, { artifactType: 'symposium_session', key, hintDate: dateFromFilename(path.posix.basename(key)) });
    assert.deepEqual(guessed.datesTried, ['2026-11-17', '2026-11-18'], 'without it, the day after is the second guess');
  });
  it('a day carried must be a day; the not-found message names six days tried and counts the rest', async () => {
    for (const bad of ['2026-10-1', 'x', 20261011, '../2026-10-11']) await assert.rejects(exportBundle(baseOptions({ indexDate: bad })), TypeError, String(bad));
    const source = fixtureSource({ indexes: {} });
    source.listIndexDates = async () => ['2026-09-01', '2026-09-02', '2026-09-03', '2026-09-04', '2026-09-05'];
    await assert.rejects(exportBundle(baseOptions({ source })), (e) => e.code === 'NOT_FOUND' && /dates tried: 2026-10-11, 2026-10-12, 2026-10-10, 2026-09-05, 2026-09-04, 2026-09-03 and 2 more\)$/.test(e.message));
  });
});

describe('locateIndexLine', () => {
  it('returns the raw line verbatim with the index\'s custody facts', async () => {
    const found = await locateIndexLine(fixtureSource(), { artifactType: 'symposium_session', key: KEY, hintDate: '2026-10-11' });
    assert.equal(found.rawLine, LINE);
    assert.equal(found.line.sessionId, F.RECORD_ID);
    assert.equal(found.versionId, 'idx-v2');
  });
  it('skips a malformed line and still finds the record\'s', async () => {
    const source = fixtureSource({ indexes: { 'symposium_session/2026-10-11': { text: `not json\n${LINE}\n`, versionId: null, lastModified: null } } });
    const found = await locateIndexLine(source, { artifactType: 'symposium_session', key: KEY, hintDate: '2026-10-11' });
    assert.equal(found.rawLine, LINE);
  });
  it('lets an error that is not NOT_FOUND through', async () => {
    const source = { async readIndex() { throw new Error('access denied'); } };
    await assert.rejects(locateIndexLine(source, { artifactType: 'symposium_session', key: KEY, hintDate: '2026-10-11' }), /access denied/);
  });
});
