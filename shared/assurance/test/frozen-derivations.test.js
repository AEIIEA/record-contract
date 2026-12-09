'use strict';
// Check 6 judges a bundle against its own format (F-28 step 1b; stop 3 of the core sitting), on the
// design session's four conditions of 11 Nov:
// 1. the list of frozen derivations is closed: each pinned by its bytes' hash here, added only when a
//    profile is released, never edited;
// 2. a difference is excused only where a frozen derivation the checker holds reproduces bundle.json
//    exactly, never because bundle.json names a version;
// 3. anything else fails, n26 (a format 0.2 bundle claiming 0.1.0) included;
// 4. the verdict always comes from today's checks: a bundle claiming an older profile can't change
//    its own verdict.
// The cases a later profile could derive differently run on today's genuine 0.2 bundles, under the
// debate profile bumped to 0.3.0 in a scratch copy of the checker, never in the real registry: one
// case per member (the label, the flag, the commit, the instrument entry, the verdict and codes), one a
// difference no frozen derivation reproduces, and the real 0.1 bundles still passing.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const F = require('./_fixture');
const { verifyBundle, verifyFiles, readTree, verdictOf } = require('../verify');
const { parseMap } = require('../resolve');
const { buildChecksums, CHECKSUMS_FILE } = require('../lib/hash');
const profile = require('../profiles/symposium-session-assurance');

const LAYER = path.resolve(__dirname, '..');
const ROOT = path.resolve(LAYER, '..', '..');
const FROZEN_DIR = path.join(LAYER, 'profiles', 'frozen');
const EXCERPT = fs.readFileSync(F.EXCERPT_FILE);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
// No map, made here (as historical.test.js and the conformance vectors make it): never the checker's
// own, which a working branch lacks and GitHub's rehearsal regenerates over every fixture's commit.
const NO_MAP = Object.freeze({ map: null, error: 'absent' });
const check6 = (r) => r.checks.find((c) => c.id === 'projection-consistency');
const HISTORICAL = path.join(ROOT, 'assurance', 'fixtures', 'historical', 'bundle-v0.2');
const V02 = [F.BUNDLE_V02_DIR, ...fs.readdirSync(HISTORICAL).map((d) => path.join(HISTORICAL, d))];
const N26 = path.join(ROOT, 'assurance', 'fixtures', 'conformance-v0.1', 'bundles', 'n26-projection-profile-version-lowered');

// Every frozen derivation the checker holds, pinned by its file's bytes: an entry is added here when a
// profile is released, and never edited.
const FROZEN_PINS = Object.freeze({
  'symposium-session-assurance-0.1.0.js': '50ea1d8db7dabfa097b364c2a87610b1466b9abf84582ab7b7f975043656b644',
  'symposium-session-assurance-0.2.0.js': '472cd0eb7f24ee1bfdfb64cd66f2d2a1b602bfd67b4dc934472b7860fd9616cd',
});

describe('the frozen derivations: a closed list', () => {
  it('every file in profiles/frozen/ is pinned here by its bytes, and the profile lists exactly them', () => {
    assert.deepEqual(fs.readdirSync(FROZEN_DIR).sort(), Object.keys(FROZEN_PINS).sort());
    for (const [f, pin] of Object.entries(FROZEN_PINS)) assert.equal(sha(fs.readFileSync(path.join(FROZEN_DIR, f))), pin, `${f}: a frozen derivation is never edited`);
    assert.deepEqual(profile.frozen.map((x) => `${x.name}-${x.version}.js`).sort(), Object.keys(FROZEN_PINS).sort());
  });
  it('each names its profile, version, kind, format and release, once each; today\'s release is among them', () => {
    const seen = new Set();
    for (const x of profile.frozen) {
      assert.ok(Object.isFrozen(x), x.version);
      assert.equal(x.name, profile.name); assert.equal(x.appliesTo, profile.appliesTo);
      assert.match(x.version, /^\d+\.\d+\.\d+$/); assert.match(x.bundleVersion, /^\d+\.\d+$/); assert.match(x.released, /^\d{4}-\d{2}-\d{2}$/);
      assert.ok(!seen.has(`${x.bundleVersion} ${x.version}`), 'once each'); seen.add(`${x.bundleVersion} ${x.version}`);
    }
    assert.ok(profile.frozen.some((x) => x.version === profile.version && x.bundleVersion === '0.2'), 'the running release is frozen too, so the next one can hold its bundles to it');
  });
  it('the 0.2.0 derivation reproduces bundle.json for every genuine 0.2 bundle, as the running 0.2.0 does: nothing excused, nothing said', () => {
    for (const dir of V02) {
      const r = verifyBundle(dir, { pinned: parseMap(EXCERPT) });
      assert.equal(check6(r).status, 'pass', dir);
      assert.deepEqual(r.history.differences, [], dir);
    }
  });
  it('a format 0.2 bundle claiming 0.1.0 (n26) fails: the checker holds no 0.1.0 derivation for format 0.2', () => {
    const r = verifyBundle(N26, { pinned: parseMap(EXCERPT) });
    assert.deepEqual([check6(r).status, check6(r).code], ['fail', 'projection_mismatch']);
    assert.deepEqual(r.history.differences, []);
  });
});

// A scratch copy of the checker, its debate profile and the kind's row at 0.3.0, with one change.
function scratchAt030(root, name, change = (s) => s) {
  const dir = path.join(root, name, 'shared', 'assurance');
  fs.cpSync(LAYER, dir, { recursive: true, filter: (src) => path.relative(LAYER, src).split(path.sep)[0] !== 'test' });
  fs.cpSync(path.join(ROOT, 'shared', 'storage'), path.join(root, name, 'shared', 'storage'), { recursive: true });
  const p = path.join(dir, 'profiles', 'symposium-session-assurance.js');
  const src = fs.readFileSync(p, 'utf8');
  assert.equal(src.split("const VERSION = '0.2.0';").length, 2);
  const changed = change(src.replace("const VERSION = '0.2.0';", "const VERSION = '0.3.0';"));
  assert.notEqual(changed, null);
  fs.writeFileSync(p, changed);
  const k = path.join(dir, 'kinds.js');
  const ksrc = fs.readFileSync(k, 'utf8');
  const row = "profile: Object.freeze({ name: 'symposium-session-assurance', version: '0.2.0' }),";
  assert.equal(ksrc.split(row).length, 2);
  fs.writeFileSync(k, ksrc.replace(row, row.replace('0.2.0', '0.3.0')));
  const verify = require(path.join(dir, 'verify.js'));
  const resolve = require(path.join(dir, 'resolve.js'));
  return (bundleDir, files, pinned = resolve.parseMap(EXCERPT)) => (files ? verify.verifyFiles(files, { name: 'x', pinned }) : verify.verifyBundle(bundleDir, { pinned }));
}
const one = (src, from, to) => { assert.equal(src.split(from).length, 2, `the scratch edit's anchor, once: ${from.slice(0, 60)}`); return src.replace(from, to); };

describe('a later profile (0.3.0, in a scratch copy): today\'s genuine 0.2 bundles, judged against their own format', () => {
  let root; const at = {};
  const today = Object.fromEntries(V02.map((d) => [d, verifyBundle(d, { pinned: parseMap(EXCERPT) })]));
  before(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'aeiiea-f28-'));
    at.label = scratchAt030(root, 'label');
    at.flag = scratchAt030(root, 'flag', (s) => one(s, "      return Boolean(resolution && resolution.state === 'present' && snapshot && snapshot.fingerprints && record && record.instrumentVersion);", '      return false;'));
    at.commit = scratchAt030(root, 'commit', (s) => one(s, "  locateCommit(record) {\n    const c = record && record.instrumentVersion ? record.instrumentVersion.codeCommit : undefined;\n    return typeof c === 'string' ? c : null;\n  },", '  locateCommit() { return null; },'));
    at.instrument = scratchAt030(root, 'instrument', (s) => one(s, "      note: snapshot && typeof snapshot.note === 'string' ? snapshot.note : null,\n    };", "      note: snapshot && typeof snapshot.note === 'string' ? snapshot.note : null,\n      edition: 3,\n    };"));
    at.verdict = scratchAt030(root, 'verdict', (s) => one(s, '    return [o.source, ...(o.material ? [o.material] : [])];', "    return [o.source, ...(o.material ? [o.material] : []), { status: 'not_checked', code: 'core_only' }];"));
    at.stricter = scratchAt030(root, 'stricter', (s) => one(s, 'function runCheck({ record, line }) {', "function runCheck({ record, line }) {\n  if (record) return fail('run_kind_mismatch', 'a stricter 0.3.0, in a scratch copy');"));
  });
  after(() => { if (root) fs.rmSync(root, { recursive: true, force: true }); });

  const held = (r) => assert.match(check6(r).reason, /^every value in bundle\.json equals the derivation of symposium-session-assurance 0\.2\.0, the profile and format the bundle states, released 2026-10-12 and held frozen by this checker; \d+ member\(s\) 0\.3\.0 derives otherwise, said in the result's history; the verdict is today's checks'/);
  const members = (r) => r.history.differences.map((x) => x.member);
  const caseFor = (key, expectMembers, note) => it(`${note}: check 6 passes by the 0.2.0 derivation, each member it moves said in the history; the verdict is today's checks'`, () => {
    for (const dir of V02) {
      const r = at[key](dir);
      assert.equal(check6(r).status, 'pass', dir); held(r);
      assert.deepEqual(members(r), expectMembers(dir), dir);
      for (const x of r.history.differences) {
        assert.deepEqual([x.reproduces.profile, x.reproduces.version, x.today.version], ['symposium-session-assurance', '0.2.0', '0.3.0']);
        assert.match(x.sentence, /^bundle\.json equals the derivation of symposium-session-assurance 0\.2\.0, which derives `.+` .+; 0\.3\.0 derives .+\.$/);
        // What is established is only that bundle.json equals that derivation (the outside read of stop
        // 3, review 3): never that the record was made under it, by key or by sentence.
        assert.equal(x.madeUnder, undefined);
        assert.doesNotMatch(JSON.stringify(x) + check6(r).reason, /made under/i);
      }
      assert.equal(r.verdict, verdictOf(r.checks), 'the verdict is the checks\'');
      assert.deepEqual(r.history.ran, { name: 'symposium-session-assurance', version: '0.3.0' });
    }
  });
  const label = ['verification.profileVersion'];
  caseFor('label', () => label, 'the label alone');
  caseFor('flag', (dir) => (today[dir].assurance.declared.instrumentMatch ? ['assurance.instrumentMatch', ...label] : label), 'the flag it carries');
  caseFor('commit', (dir) => (JSON.parse(fs.readFileSync(path.join(dir, 'bundle.json'), 'utf8')).provenance.code.commit !== null ? ['provenance.code.commit', ...label] : label), 'where it finds the commit');
  caseFor('instrument', () => ['provenance.instrument.edition', ...label], 'its instrument entry');
  caseFor('verdict', (dir) => ['verification.codes', ...label, ...(JSON.parse(fs.readFileSync(path.join(dir, 'bundle.json'), 'utf8')).verification.verdict === 'pass' ? ['verification.verdict'] : [])], 'the verdict and codes it expects');

  it('excusing check 6 moves no verdict: the label, flag and instrument cases give today\'s verdicts', () => {
    for (const key of ['label', 'flag', 'instrument']) for (const dir of V02) assert.equal(at[key](dir).verdict, today[dir].verdict, `${key}: ${dir}`);
  });
  it('where 0.3.0\'s own checks decide otherwise, they decide: finding no commit, its references check fails each bundle naming one, check 6 excused all the same', () => {
    for (const dir of V02) {
      const r = at.commit(dir);
      const named = JSON.parse(fs.readFileSync(path.join(dir, 'bundle.json'), 'utf8')).provenance.code.commit !== null;
      assert.equal(check6(r).status, 'pass', dir);
      assert.equal(r.checks.find((c) => c.id === 'references').status, named ? 'fail' : today[dir].checks.find((c) => c.id === 'references').status, dir);
      assert.equal(r.verdict, named ? 'fail' : today[dir].verdict, dir);
    }
  });
  it('a bundle claiming an older profile can\'t change its own verdict: a stricter 0.3.0 fails the run check, and the bundle, made under 0.2.0 and saying "pass", fails', () => {
    for (const dir of V02) {
      const stated = JSON.parse(fs.readFileSync(path.join(dir, 'bundle.json'), 'utf8')).verification.verdict;
      const r = at.stricter(dir);
      assert.equal(check6(r).status, 'pass', dir); held(r);
      assert.equal(r.checks.find((c) => c.id === 'run').status, 'fail');
      assert.equal(r.verdict, 'fail', `${dir}: today's checks, though the bundle says ${stated}`);
    }
  });
  it('a member no frozen derivation reproduces fails, though the bundle names a version the checker holds', () => {
    const files = readTree(F.BUNDLE_V02_DIR);
    const b = JSON.parse(files.get('bundle.json').toString('utf8'));
    b.provenance.instrument.note = 'a note neither 0.2.0 nor 0.3.0 would write';
    files.set('bundle.json', Buffer.from(JSON.stringify(b, null, 2) + '\n'));
    files.set(CHECKSUMS_FILE, buildChecksums(new Map([...files].filter(([k]) => k !== CHECKSUMS_FILE))));
    for (const r of [at.label(null, files), verifyFiles(files, { name: 'x', pinned: parseMap(EXCERPT) })]) {
      assert.deepEqual([check6(r).status, check6(r).code], ['fail', 'projection_mismatch']);
      assert.deepEqual(r.history.differences, []);
      assert.equal(r.verdict, 'fail');
    }
  });
  // With no map, from 0.7.0 (G27 removed; stop 5b): the spec's §6.4, check 6, step 5 compares without the
  // four members resting on the resolution, and step 7 applies over the members step 5 compares (the
  // spec's ad5299b7; the design session, 22 Nov, answering the builder's question of 21 Nov). Today,
  // with the running profile 0.2.0, that moves nothing: the frozen 0.2.0 derivation is the running one.
  // Under a later profile it does: the frozen 0.2.0 derivation reproduces the compared members, so the
  // label alone, which 0.3.0 derives otherwise, leaves check 6 not_checked, resolution_not_covered, the
  // label said in the history, where before it failed a right older bundle.
  const heldNoMap = (r) => assert.match(check6(r).reason, /^every member of bundle\.json that does not rest on the resolution equals the derivation of symposium-session-assurance 0\.2\.0, the profile and format the bundle states, released 2026-10-12 and held frozen by this checker; \d+ member\(s\) 0\.3\.0 derives otherwise, said in the result's history; not recomputed, and not read: assurance\.instrumentMatch, provenance\.instrument, verification\.verdict, verification\.codes, which rest on resolving commit [0-9a-f]{8}, which this checker's map does not cover \(see source\); nothing of them is taken from bundle\.json$/);
  const namesCommit = (dir) => JSON.parse(fs.readFileSync(path.join(dir, 'bundle.json'), 'utf8')).provenance.code.commit !== null;
  it('with no map, where the map does not cover the commit (§6.4, check 6, step 5): the held derivation is tried over the members step 5 compares; reproducing them, check 6 is not_checked, resolution_not_covered, the label said in the history; no claim of bundle.json\'s is taken', () => {
    const seen = { step5: 0, noCommit: 0 };
    for (const dir of V02) {
      const now = verifyBundle(dir, { pinned: NO_MAP });
      const r = at.label(dir, null, NO_MAP);
      for (const x of [now, r]) assert.deepEqual(x.history.claims, [], `${dir}: no claim of bundle.json's is taken from 0.7.0`);
      if (!namesCommit(dir)) {
        // A record naming no commit needs no map (as p12): step 5 does not apply, and the held
        // derivation is tried as with the map.
        assert.equal(check6(now).status, 'pass', dir);
        assert.equal(check6(r).status, 'pass', dir); held(r);
        assert.deepEqual(members(r), label, dir);
        seen.noCommit += 1;
        continue;
      }
      assert.deepEqual([check6(now).status, check6(now).code], ['not_checked', 'resolution_not_covered'], dir);
      assert.deepEqual(now.history.differences, [], `${dir}: under the running 0.2.0 nothing is excused, nothing said`);
      assert.equal(now.verdict, 'unresolved', dir);
      assert.deepEqual([check6(r).status, check6(r).code], ['not_checked', 'resolution_not_covered'], dir); heldNoMap(r);
      assert.deepEqual(members(r), label, dir);
      for (const x of r.history.differences) {
        assert.deepEqual([x.reproduces.profile, x.reproduces.version, x.reproduces.value, x.today.version, x.today.value], ['symposium-session-assurance', '0.2.0', '0.2.0', '0.3.0', '0.3.0']);
        assert.match(x.sentence, /^bundle\.json equals the derivation of symposium-session-assurance 0\.2\.0, which derives `verification\.profileVersion` "0\.2\.0"; 0\.3\.0 derives "0\.3\.0"\.$/);
        assert.doesNotMatch(JSON.stringify(x) + check6(r).reason, /made under/i);
      }
      assert.equal(r.verdict, 'unresolved', `${dir}: today's checks, as without the change`);
      assert.equal(r.verdict, verdictOf(r.checks));
      seen.step5 += 1;
    }
    assert.ok(seen.step5 > 0 && seen.noCommit > 0, JSON.stringify(seen));
  });
  it('with no map, only the members step 5 compares are said: a later profile deriving one of the four otherwise (the flag, the instrument entry, the verdict and codes) is said nowhere, since none of them is read', () => {
    let n = 0;
    for (const key of ['flag', 'instrument', 'verdict']) for (const dir of V02.filter(namesCommit)) {
      const r = at[key](dir, null, NO_MAP);
      assert.deepEqual([check6(r).status, check6(r).code], ['not_checked', 'resolution_not_covered'], `${key}: ${dir}`); heldNoMap(r);
      assert.deepEqual(members(r), label, `${key}: ${dir}`);
      n++;
    }
    assert.ok(n >= 3, String(n));
  });
  it('with no map, a compared member no held derivation reproduces fails check 6, projection_mismatch, under 0.3.0 as under 0.2.0 (s56\'s bundle: record.source edited), nothing said in the history', () => {
    const s56 = path.join(ROOT, 'assurance', 'fixtures', 'conformance-sitting', 'bundles', 's56-g27-compared-member-edited');
    for (const r of [at.label(s56, null, NO_MAP), verifyBundle(s56, { pinned: NO_MAP })]) {
      assert.deepEqual([check6(r).status, check6(r).code], ['fail', 'projection_mismatch']);
      assert.match(check6(r).reason, /\(compared without the members resting on the resolution, /);
      assert.deepEqual(r.history.differences, []);
      assert.equal(r.verdict, 'fail');
    }
  });
  it('step 7 is format 0.2\'s alone (§6.4, check 6, step 7): a format 0.3 bundle (s49\'s, the one s57 checks without the map) is held to no frozen derivation, so under 0.3.0 its label fails check 6, with the map and without it; under 0.2.0 it passes with the map and is not_checked without it', () => {
    const s49 = path.join(ROOT, 'assurance', 'fixtures', 'conformance-sitting', 'bundles', 's49-g4-debate-1-4-0-a-link-carried');
    assert.equal(JSON.parse(fs.readFileSync(path.join(s49, 'bundle.json'), 'utf8')).bundleVersion, '0.3');
    for (const r of [at.label(s49), at.label(s49, null, NO_MAP)]) {
      assert.deepEqual([check6(r).status, check6(r).code], ['fail', 'projection_mismatch']);
      assert.match(check6(r).reason, /^bundle\.json says `verification\.profileVersion` is "0\.2\.0"; the carried files say "0\.3\.0"/);
      assert.deepEqual(r.history.differences, []);
    }
    assert.equal(check6(verifyBundle(s49, { pinned: parseMap(EXCERPT) })).status, 'pass');
    assert.deepEqual([check6(verifyBundle(s49, { pinned: NO_MAP })).status, check6(verifyBundle(s49, { pinned: NO_MAP })).code], ['not_checked', 'resolution_not_covered']);
  });
  it('n26, a format 0.2 bundle claiming 0.1.0, still fails under 0.3.0', () => {
    const r = at.label(N26);
    assert.deepEqual([check6(r).status, check6(r).code], ['fail', 'projection_mismatch']);
  });
  it('the real 0.1 bundle still passes check 6 under 0.3.0, by the frozen 0.1.0 derivation its format reads', () => {
    const r = at.label(F.BUNDLE_DIR);
    assert.equal(check6(r).status, 'pass');
    assert.deepEqual(r.history.stated.profileVersion, '0.1.0');
    assert.equal(r.verdict, verifyBundle(F.BUNDLE_DIR, { pinned: parseMap(EXCERPT) }).verdict);
  });
});

// The frozen 0.2.0 derivation held to the running 0.2.0 over every state the record's instrument can
// resolve to (stop 4, unit 1; the outside read of stop 3, review 5): the frozen copy is only worth
// keeping if it derives exactly what the running profile does, in every state, while both are 0.2.0,
// so that the day the running profile moves, the frozen one still says what 0.2.0 derived. Each genuine
// 0.2 bundle, its own files and the resolution the profile prepares from them under the pinned
// excerpt, then put in each of the resolver's states in turn, with its snapshot and without.
describe('the frozen 0.2.0 derivation, held to the running 0.2.0 over every resolution state (stop 4)', () => {
  const { deriveKernel, parseIndexLine } = require('../kernel');
  const { STATES } = require('../resolve');
  const frozen020 = profile.frozen.find((p) => p.version === '0.2.0');
  it('while the running profile is 0.2.0, the two derive the same bundle.json for every genuine 0.2 bundle, in each of the resolver\'s nine states, with and without the snapshot, and with no resolution at all', () => {
    assert.equal(profile.version, '0.2.0', 'this case holds only while the running profile is 0.2.0: when it moves, the frozen copy stays and this case is read again');
    assert.ok(frozen20OK(frozen020));
    assert.equal(STATES.length, 9, 'the resolver\'s states, as it lists them');
    let n = 0;
    for (const dir of V02) {
      const files = readTree(dir);
      const recordPath = [...files.keys()].find((k) => k.startsWith('record/'));
      const linePath = [...files.keys()].find((k) => k.startsWith('index/'));
      const record = JSON.parse(files.get(recordPath).toString('utf8'));
      const prepared = profile.prepare({ files, record, pinned: parseMap(EXCERPT) });
      const base = { bundleVersion: '0.2', recordBytes: files.get(recordPath), recordFilename: path.posix.basename(recordPath), line: parseIndexLine(files.get(linePath)), custody: JSON.parse(files.get('provenance/custody.json').toString('utf8')) };
      const resolutions = [null, ...STATES.map((state) => ({ ...prepared.resolution, state }))];
      for (const resolution of resolutions) for (const snapshot of [prepared.snapshot, null]) {
        const inputs = { ...base, snapshot, resolution };
        const at = `${path.basename(dir)}, ${resolution ? resolution.state : 'no resolution'}, ${snapshot ? 'its snapshot' : 'no snapshot'}`;
        assert.deepEqual(deriveKernel({ ...inputs, profile: frozen020 }), deriveKernel({ ...inputs, profile }), at);
        n++;
      }
    }
    assert.equal(n, V02.length * (STATES.length + 1) * 2, 'every bundle, state and snapshot tried');
  });
});
function frozen20OK(p) { return !!p && p.name === 'symposium-session-assurance' && p.bundleVersion === '0.2'; }
