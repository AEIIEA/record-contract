'use strict';
// The outside reader's cold read of the code for historical instruments
// (reviewed head 3d8649c4, 2026-10-12): three findings, each confirmed and
// repaired; these are their regression tests, one per case the reader asked
// for. F-01: a malformed or absent commit must fail, never pass for a
// disclosed gap; a record naming no commit must not carry a snapshot.
// F-02: a result says which commit-to-snapshot map it used, and a map the
// caller supplied is named as such. F-03: where the verifier's map does not
// cover the commit, nothing in bundle.json is left unchecked except what only
// the map can decide, and the final verdict never rises above unresolved.
// From 0.7.0 (G27 removed; stop 5b; the spec's §6.4, check 6, step 5) that
// is the four members resting on the resolution, left out on both sides and
// not read; until 0.6.0 it was one fact, taken from bundle.json's own claim.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const F = require('./_fixture');
const { buildBundle, writeBundle } = require('../bundle');
const { verifyFiles } = require('../verify');
const { parseMap, loadPinnedMap } = require('../resolve');
const { parseIndexLine } = require('../kernel');
const { sha256Hex, sha256Prefixed, buildChecksums, CHECKSUMS_FILE } = require('../lib/hash');

const BIN = path.join(__dirname, '..', 'bin', 'aeiiea-verify.js');
const NO_MAP = Object.freeze({ map: null, error: 'absent' });
const byId = (r, id) => r.checks.find((c) => c.id === id);
const sc = (r, id) => [byId(r, id).status, byId(r, id).code];
const verify = (files, pinned = F.pinned()) => verifyFiles(files, { pinned });

// A historical record with its bytes edited (the seal recomputed, the key
// unchanged): a synthetic copy, never an edit of evidence.
function edited(which, edit, overrides = {}) {
  const base = F.historicalInputs(which, overrides);
  const record = JSON.parse(base.recordBytes.toString('utf8'));
  edit(record);
  const recordBytes = Buffer.from(JSON.stringify(record, null, 2));
  const line = parseIndexLine(base.indexLineBytes);
  line.sha256 = sha256Prefixed(recordBytes);
  return { ...base, recordBytes, indexLineBytes: Buffer.from(JSON.stringify(line) + '\n') };
}
// A bundle's files with some changed and the checksums regenerated.
function alter(files, changes) {
  const out = new Map(files);
  for (const [rel, bytes] of Object.entries(changes)) {
    if (bytes === null) out.delete(rel); else out.set(rel, bytes);
  }
  out.delete(CHECKSUMS_FILE);
  out.set(CHECKSUMS_FILE, buildChecksums(out));
  return out;
}
function withBundleJson(files, edit) {
  const b = JSON.parse(files.get('bundle.json').toString('utf8'));
  edit(b);
  return alter(files, { 'bundle.json': Buffer.from(JSON.stringify(b, null, 2) + '\n') });
}

describe('F-01: the record\'s commit, as it stands', () => {
  const withCommit = (value, overrides) => buildBundle(edited(F.OCT5, (r) => {
    if (value === undefined) delete r.instrumentVersion.codeCommit; else r.instrumentVersion.codeCommit = value;
  }, overrides));
  it('null, the disclosed gap: partial, attribution to code not established; the references check passes', () => {
    const r = verify(withCommit(null).files);
    assert.equal(r.verdict, 'partial');
    assert.deepEqual(sc(r, 'source'), ['not_checked', 'producer_commit_unknown']);
    assert.equal(byId(r, 'references').status, 'pass');
  });
  const malformed = [
    ['absent', undefined, /carries no `instrumentVersion\.codeCommit`/],
    ['a number', 123, /is 123, neither 40 lowercase hexadecimal characters nor null/],
    ['an object', { sha: 'x' }, /is \{"sha":"x"\}, neither/],
    ['a short string', 'dae276f9', /is "dae276f9", neither/],
    ['uppercase', F.OCT5.commit.toUpperCase(), /neither 40 lowercase hexadecimal characters nor null/],
  ];
  for (const [name, value, words] of malformed) {
    it(`${name}: fail, at the references check on the record's own value and at source; never partial`, () => {
      const built = withCommit(value);
      const r = verify(built.files);
      assert.equal(r.verdict, 'fail');
      assert.equal(byId(r, 'references').code, 'commit_malformed');
      if (typeof value !== 'string') assert.match(byId(r, 'references').reason, words);
      assert.deepEqual(sc(r, 'source'), ['fail', 'commit_malformed']);
      assert.deepEqual(sc(r, 'instrument'), ['not_checked', 'commit_malformed']);
      assert.deepEqual([built.bundleJson.verification.verdict, built.bundleJson.verification.codes], ['fail', ['commit_malformed']], 'the generator labels it so too');
    });
  }
  it('a valid commit resolves as before: 2026-10-05 partial, the history proving no snapshot', () => {
    const r = verify(buildBundle(F.historicalInputs(F.OCT5)).files);
    assert.equal(r.verdict, 'partial');
    assert.deepEqual(sc(r, 'source'), ['pass', 'historical_snapshot_not_committed']);
  });
  it('no instrumentVersion block at all: fail', () => {
    const r = verify(buildBundle(edited(F.OCT5, (rec) => { delete rec.instrumentVersion; })).files);
    assert.equal(r.verdict, 'fail');
    assert.equal(byId(r, 'references').code, 'commit_malformed');
  });
  it('null with a snapshot carried: fail, snapshot_not_expected; the extra material does not keep a partial', () => {
    const built = withCommit(null, { snapshotBytes: F.stored(F.F26) });
    const r = verify(built.files);
    assert.equal(r.verdict, 'fail');
    assert.deepEqual(sc(r, 'source'), ['fail', 'snapshot_not_expected']);
    assert.match(byId(r, 'source').reason, /^the record names no code commit, so no instrument snapshot can be tied to it, and the bundle carries one/);
  });
  it('null with a malformed snapshot carried, checksums regenerated: fail, the same', () => {
    const files = alter(withCommit(null).files, { 'instrument/snapshot.json': Buffer.from('{not json') });
    const r = verify(files);
    assert.equal(r.verdict, 'fail');
    assert.deepEqual(sc(r, 'source'), ['fail', 'snapshot_not_expected']);
  });
});

describe('F-02: which map a result was resolved with', () => {
  const pg = buildBundle(F.inputs());
  it('with no map given: the verifier\'s own, named pinned-release (absent on a working branch, loaded in a deploy tree)', () => {
    const r = verifyFiles(pg.files);
    assert.equal(r.map.origin, 'pinned-release');
    const own = loadPinnedMap();
    assert.equal(r.map.status, own.map ? 'loaded' : 'absent');
    assert.equal(r.map.digest, own.map ? own.digest : null);
    assert.ok(!r.notEstablished.some((s) => /supplied by the caller/.test(s)));
  });
  it('with a map given: explicit-override, its SHA-256 and heads, said beside the source result and among what is not established', () => {
    const r = verify(pg.files);
    assert.deepEqual(r.map, {
      origin: 'explicit-override', status: 'loaded', digest: sha256Hex(fs.readFileSync(F.EXCERPT_FILE)),
      heads: ['37b9952a39870ad6a68b3719e8d102a752dcf713'], commits: 3,
    });
    assert.match(byId(r, 'source').reason, /resolved with a commit-to-snapshot map supplied by the caller \(sha256:0654a567\), not this verifier's own$/);
    assert.ok(r.notEstablished.some((s) => s.startsWith('that the commit-to-snapshot map used is the repository\'s own history: it was supplied by the caller (sha256:0654a567')));
  });
  it('a fabricated map can make an altered snapshot look committed, and the result says the map was the caller\'s; the verifier\'s own map, or Git\'s, fails it', () => {
    const snap = JSON.parse(F.stored(F.F26).toString('utf8'));
    snap.fingerprints.auditor.promptHashes.system = `sha256:${'0'.repeat(64)}`;
    const forged = Buffer.from(JSON.stringify(snap, null, 2) + '\n');
    const fabricated = JSON.parse(fs.readFileSync(F.EXCERPT_FILE, 'utf8'));
    fabricated.commits['37b9952a39870ad6a68b3719e8d102a752dcf713'] = sha256Hex(forged);
    const fabricatedMap = parseMap(Buffer.from(JSON.stringify(fabricated)));
    const files = alter(pg.files, { 'instrument/snapshot.json': forged });
    const underFabricated = verifyFiles(files, { pinned: fabricatedMap });
    assert.deepEqual(sc(underFabricated, 'source'), ['pass', 'ok']);
    assert.equal(underFabricated.map.origin, 'explicit-override');
    assert.equal(underFabricated.map.digest, fabricatedMap.digest);
    assert.ok(underFabricated.notEstablished.some((s) => /supplied by the caller/.test(s)));
    // The map decides the source check only (the reader's recheck of
    // ba4bebda): here the final verdict is still fail, since the instrument
    // comparison catches the altered prompt.
    assert.equal(underFabricated.verdict, 'fail');
    assert.deepEqual(sc(underFabricated, 'instrument'), ['fail', 'instrument_mismatch']);
    const underHistory = verify(files);
    assert.deepEqual(sc(underHistory, 'source'), ['fail', 'snapshot_mismatch']);
    // The command says the same, in its JSON.
    const dir = path.join(F.tmpDir(), 'forged');
    F.writeTree(dir, files);
    const mapFile = path.join(F.tmpDir(), 'fabricated.json');
    fs.writeFileSync(mapFile, JSON.stringify(fabricated));
    const cli = JSON.parse(spawnSync(process.execPath, [BIN, '--map', mapFile, dir], { encoding: 'utf8' }).stdout);
    assert.equal(cli.map.origin, 'explicit-override');
    assert.equal(cli.map.digest, sha256Hex(fs.readFileSync(mapFile)));
  });
  it('a forged snapshot that differs only where the record makes no claim: swapped in alone it fails (bundle.json records the committed digest); in a bundle rebuilt under a fabricated map it passes overall, the result naming the caller\'s map, and the history fails it', () => {
    const snap = JSON.parse(F.stored(F.F26).toString('utf8'));
    snap.fingerprints.dialogue.models.deepseek.modelId = 'deepseek-something-else';
    const forged = Buffer.from(JSON.stringify(snap, null, 2) + '\n');
    const fabricated = JSON.parse(fs.readFileSync(F.EXCERPT_FILE, 'utf8'));
    fabricated.commits['37b9952a39870ad6a68b3719e8d102a752dcf713'] = sha256Hex(forged);
    const fabricatedMap = parseMap(Buffer.from(JSON.stringify(fabricated)));
    const swapped = verifyFiles(alter(pg.files, { 'instrument/snapshot.json': forged }), { pinned: fabricatedMap });
    assert.equal(swapped.verdict, 'fail');
    assert.match(byId(swapped, 'projection-consistency').reason, /^bundle\.json says `provenance\.instrument\.snapshot` is "f26bbaf4/);
    const rebuilt = buildBundle(F.inputs({ snapshotBytes: forged, pinned: fabricatedMap }));
    const r = verifyFiles(rebuilt.files, { pinned: fabricatedMap });
    assert.equal(r.verdict, 'pass', 'the comparison is of fields the record speaks to; this one it does not');
    assert.equal(r.map.origin, 'explicit-override');
    assert.ok(r.notEstablished.some((s) => /supplied by the caller/.test(s)));
    assert.equal(verify(rebuilt.files).verdict, 'fail');
    assert.deepEqual(sc(verify(rebuilt.files), 'source'), ['fail', 'snapshot_mismatch']);
  });
  it('a caller that gives no map explicitly is named so: explicit-override, absent', () => {
    const r = verifyFiles(pg.files, { pinned: NO_MAP });
    assert.deepEqual([r.map.origin, r.map.status, r.map.digest], ['explicit-override', 'absent', null]);
    assert.equal(r.verdict, 'unresolved');
  });
});

describe('F-03: a commit outside the verifier\'s map leaves the members resting on the resolution unread, and only those', () => {
  const pg = buildBundle(F.inputs());
  const oct5 = buildBundle(F.historicalInputs(F.OCT5));
  const unresolvedWith = (files) => verify(files, NO_MAP);
  const FOUR = 'assurance\\.instrumentMatch, provenance\\.instrument, verification\\.verdict, verification\\.codes';
  it('an unaltered bundle: unresolved; check 6 is not checked, resolution_not_covered, and names the four members and the commit', () => {
    const r = unresolvedWith(pg.files);
    assert.equal(r.verdict, 'unresolved');
    assert.deepEqual(sc(r, 'projection-consistency'), ['not_checked', 'resolution_not_covered']);
    assert.match(byId(r, 'projection-consistency').reason, new RegExp(`not recomputed, and not read: ${FOUR}, which rest on resolving commit 37b9952a, which this checker's map does not cover`));
    const r5 = unresolvedWith(oct5.files);
    assert.deepEqual(sc(r5, 'projection-consistency'), ['not_checked', 'resolution_not_covered']);
    assert.match(byId(r5, 'projection-consistency').reason, /resolving commit dae276f9/);
  });
  // Each edit is inside the four. Until 0.6.0, check 6 compared them under bundle.json's own claim of the
  // commit's snapshot and failed each; from 0.7.0 they are not read without the map, so none is a
  // failure of check 6 there and none is a pass: the verdict stays unresolved, or another check's fail.
  // With the map, each fails check 6, as before.
  const altered = [
    ['a verdict outside the vocabulary', pg, (b) => { b.verification.verdict = 'banana'; }],
    ['a verdict that contradicts the claimed resolution', oct5, (b) => { b.verification.verdict = 'pass'; }],
    ['codes that are not codes', pg, (b) => { b.verification.codes = [1, 2]; }],
    ['a partial with its code removed', oct5, (b) => { b.verification.codes = []; }],
    ['a resolution outside the states', pg, (b) => { b.provenance.instrument.resolution = 'made-up'; }],
    ['present claimed with no snapshot digest', pg, (b) => { b.provenance.instrument.snapshot = 'absent'; }],
    ['present claimed with another valid digest', pg, (b) => { b.provenance.instrument.snapshot = F.C386; }],
    ['a digest that is not one', pg, (b) => { b.provenance.instrument.snapshot = 'sha256:xyz'; }],
    ['the instrument flag claimed where the claim cannot carry it', oct5, (b) => { b.assurance.instrumentMatch = true; }],
  ];
  for (const [name, built, edit] of altered) {
    it(`${name}, checksums regenerated: without the map, not read, and never a pass; with it, check 6 fails`, () => {
      const files = withBundleJson(built.files, edit);
      const r = unresolvedWith(files);
      assert.deepEqual(sc(r, 'projection-consistency'), ['not_checked', 'resolution_not_covered']);
      assert.ok(['unresolved', 'fail'].includes(r.verdict), r.verdict);
      assert.equal(r.verdict, r.checks.some((c) => c.status === 'fail') ? 'fail' : 'unresolved');
      assert.deepEqual(r.checks.filter((c) => c.status === 'fail').map((c) => c.id).filter((id) => id === 'projection-consistency'), []);
      const withMap = verify(files);
      assert.deepEqual(sc(withMap, 'projection-consistency'), ['fail', 'projection_mismatch']);
      assert.equal(withMap.verdict, 'fail');
    });
  }
  it('a member outside the four, edited (the profile\'s version): fails check 6 without the map too', () => {
    const r = unresolvedWith(withBundleJson(pg.files, (b) => { b.verification.profileVersion = '0.1.0'; }));
    assert.deepEqual(sc(r, 'projection-consistency'), ['fail', 'projection_mismatch']);
    assert.match(byId(r, 'projection-consistency').reason, new RegExp(`^bundle\\.json says \`verification\\.profileVersion\` is "0\\.1\\.0"; the carried files say "0\\.2\\.0" \\(compared without the members resting on the resolution, which this checker's map cannot make for commit 37b9952a: ${FOUR}\\)$`));
    assert.equal(r.verdict, 'fail');
  });
  it('bundle.json stating not-covered itself: step 5 does not apply, and every member is compared', () => {
    const r = unresolvedWith(withBundleJson(pg.files, (b) => { b.provenance.instrument.resolution = 'not-covered'; }));
    assert.deepEqual(sc(r, 'projection-consistency'), ['fail', 'projection_mismatch']);
    assert.doesNotMatch(byId(r, 'projection-consistency').reason, /compared without the members/);
  });
  it('a false claim made consistent (the snapshot stripped, relabelled absent-proven and partial): unresolved without the map, never pass or partial; fail with it', () => {
    const files = withBundleJson(alter(pg.files, { 'instrument/snapshot.json': null }), (b) => {
      b.provenance.instrument = { resolution: 'absent-proven', snapshot: 'absent', file: null, note: null };
      b.assurance.instrumentMatch = false;
      b.verification.verdict = 'partial';
      b.verification.codes = ['historical_snapshot_not_committed'];
    });
    const without = unresolvedWith(files);
    assert.equal(without.verdict, 'unresolved', 'the claim cannot be checked here, and the verdict says so');
    assert.deepEqual(sc(without, 'projection-consistency'), ['not_checked', 'resolution_not_covered']);
    const withMap = verify(files);
    assert.equal(withMap.verdict, 'fail');
    assert.deepEqual(sc(withMap, 'source'), ['fail', 'snapshot_missing_required']);
  });
});

describe('the outcomes the reader asked to keep', () => {
  it('2026-10-05 partial; 2026-10-10 pass with its own snapshot; the proving ground pass; a wrong snapshot fail; an uncovered commit unresolved; the v0.1 bundle pass', () => {
    assert.equal(verify(buildBundle(F.historicalInputs(F.OCT5)).files).verdict, 'partial');
    assert.equal(verify(buildBundle(F.historicalInputs(F.OCT10, { snapshotBytes: F.stored(F.C386) })).files).verdict, 'pass');
    assert.equal(verify(buildBundle(F.inputs()).files).verdict, 'pass');
    assert.equal(verify(buildBundle(F.historicalInputs(F.OCT10, { snapshotBytes: F.stored(F.F26) })).files).verdict, 'fail');
    assert.equal(verify(buildBundle(F.inputs()).files, NO_MAP).verdict, 'unresolved');
    assert.equal(verifyFiles(F.readTree(F.BUNDLE_DIR), { pinned: F.pinned() }).verdict, 'pass');
  });
  it('the nine core checks are unchanged in number and order', () => {
    const r = verify(buildBundle(F.inputs()).files);
    assert.deepEqual(r.checks.slice(0, 9).map((c) => c.id), ['bundle-integrity', 'record-bytes', 'commitment', 'identity', 'key', 'projection-consistency', 'schema', 'references', 'claims']);
  });
});
