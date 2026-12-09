'use strict';
// Stage 1 of the witness (plan §4d; the reader's W2-01): continuity is
// checked over the preserved bytes of manifest versions, never over
// version identities; a valid append keeps every earlier line unchanged
// and in order; a removed, altered or reordered line, a missing manifest,
// the same identity with different bytes, or bytes not preserved, is a
// break or unverifiable, named with the first differing line; the result
// speaks only of the two snapshots compared.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { buildSnapshot } = require('../witness/snapshot');
const { checkContinuity, compareVersions } = require('../witness/continuity');

const line = (key, sha) => JSON.stringify({ key, sha256: `sha256:${sha.repeat(64)}` });
const A = line('a', '1'); const B = line('b', '2'); const C = line('c', '3'); const Bx = line('b', 'f');
const buf = (...lines) => Buffer.from(lines.map((l) => l + '\n').join(''));
const P1 = 'manifest/symposium_session/2026-10-01.jsonl';
const P2 = 'manifest/symposium_session/2026-10-02.jsonl';

// A small preserved store of versions, as the fixtures would hold them.
const versions = {
  v1: buf(A, B), v2: buf(A, B, C), v2same: buf(A, B),
  removed: buf(A, C), altered: buf(A, Bx, C), reordered: buf(B, A, C), truncated: Buffer.from(buf(A, B, C).toString().slice(0, -1)),
  d2: buf(line('d', '4')),
};
const resolve = (path, versionId) => versions[versionId] || null;
const snap = (list) => buildSnapshot(list.map(([path, versionId]) => ({ path, versionId, bytes: versions[versionId] })));

describe('compareVersions', () => {
  it('an append keeps the earlier bytes as a prefix and adds complete lines', () => {
    assert.deepEqual(compareVersions(versions.v1, versions.v2), { result: 'appended', appended: 1 });
    assert.deepEqual(compareVersions(versions.v1, versions.v2same), { result: 'same' });
  });
  it('a removed, altered or reordered earlier line is a break at the first differing line', () => {
    assert.deepEqual(compareVersions(versions.v1, versions.removed), { result: 'break', reason: 'line 2 of the earlier version is altered or removed in the later', line: 2 });
    assert.deepEqual(compareVersions(versions.v1, versions.altered), { result: 'break', reason: 'line 2 of the earlier version is altered or removed in the later', line: 2 });
    assert.deepEqual(compareVersions(versions.v1, versions.reordered), { result: 'break', reason: 'line 1 of the earlier version is out of order in the later (found at line 2)', line: 1 });
    assert.deepEqual(compareVersions(versions.v2, versions.v1), { result: 'break', reason: 'line 3 of the earlier version is missing from the later', line: 3 });
  });
  it('lines are compared as bytes: a version whose line differs only by an invalid byte sequence is a break, never the same', () => {
    const invalid = Buffer.concat([Buffer.from('{"key":"'), Buffer.from([0xff]), Buffer.from('"}\n')]);
    const replaced = Buffer.from(invalid.toString('utf8'), 'utf8');
    assert.equal(compareVersions(invalid, replaced).result, 'break');
    assert.match(compareVersions(invalid, replaced).reason, /line 1 of the earlier version is altered or removed/);
    assert.deepEqual(compareVersions(invalid, Buffer.concat([invalid, buf(C)])), { result: 'appended', appended: 1 });
  });
  it('an incomplete version on either side is a break, never an append', () => {
    assert.equal(compareVersions(versions.v1, versions.truncated).result, 'break');
    assert.match(compareVersions(versions.v1, versions.truncated).reason, /later version does not end with a newline/);
    assert.match(compareVersions(versions.truncated, versions.v2).reason, /earlier version does not end with a newline/);
  });
});

describe('checkContinuity between two snapshots', () => {
  it('holds across a valid append and a new manifest, and says only that', () => {
    const r = checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v2'], [P2, 'd2']]), resolve);
    assert.equal(r.holds, true);
    assert.deepEqual(r.manifests, [{ path: P1, result: 'appended', appended: 1 }, { path: P2, result: 'new' }]);
    assert.equal(r.sentence, 'continuity holds between these two snapshots');
    assert.doesNotMatch(r.sentence, /never|rewritten|complete/);
  });
  it('the same bytes under the same identity, or under a new identity, is the trivial case', () => {
    const a = checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v1']]), resolve);
    assert.deepEqual(a.manifests, [{ path: P1, result: 'same', note: 'the same version' }]);
    const b = checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v2same']]), resolve);
    assert.deepEqual(b.manifests, [{ path: P1, result: 'same', note: 'the same bytes under a new version identity' }]);
    assert.ok(a.holds && b.holds);
  });
  it('a removed, altered or reordered line breaks continuity, named with the manifest and the line', () => {
    for (const [v, lineNo, re] of [['removed', 2, /altered or removed/], ['altered', 2, /altered or removed/], ['reordered', 1, /out of order/]]) {
      const r = checkContinuity(snap([[P1, 'v1']]), snap([[P1, v]]), resolve);
      assert.equal(r.holds, false, v);
      assert.equal(r.manifests[0].result, 'break');
      assert.equal(r.manifests[0].firstDifferingLine, lineNo);
      assert.match(r.manifests[0].reason, re);
      assert.match(r.sentence, new RegExp(`broken between these two snapshots at ${P1.replace(/[./]/g, '\\$&')}`));
    }
  });
  it('a manifest absent later, or the same identity naming different bytes, is a break', () => {
    const gone = checkContinuity(snap([[P1, 'v1'], [P2, 'd2']]), snap([[P1, 'v1']]), resolve);
    assert.equal(gone.holds, false);
    assert.deepEqual(gone.manifests[1], { path: P2, result: 'break', reason: 'a manifest listed in the earlier snapshot is absent from the later' });
    // The same identity with different bytes cannot come from one versioned object; it is reported, not trusted.
    const earlier = snap([[P1, 'v1']]); const later = snap([[P1, 'v2']]); later.lines[0].versionId = 'v1';
    const same = checkContinuity(earlier, later, resolve);
    assert.equal(same.holds, false);
    assert.match(same.manifests[0].reason, /same version identity names different bytes/);
  });
  it('bytes not preserved, or preserved bytes that are not the committed ones, make the pair unverifiable, not held', () => {
    const r = checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v2']]), () => null);
    assert.equal(r.holds, false);
    assert.equal(r.manifests[0].result, 'unverifiable');
    assert.match(r.sentence, /not verifiable between these two snapshots/);
    const wrong = checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v2']]), (p, v) => (v === 'v2' ? versions.altered : versions[v]));
    assert.equal(wrong.manifests[0].result, 'unverifiable');
    assert.match(wrong.manifests[0].reason, /not the ones the snapshot commits to/);
  });
  it('never reads the archive: the bytes come only from the function given', () => {
    assert.throws(() => checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v2']])), TypeError);
    let asked = [];
    checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v2']]), (p, v) => { asked.push(`${p}@${v}`); return versions[v]; });
    assert.deepEqual(asked, [`${P1}@v1`, `${P1}@v2`]);
  });
  // The reader's S1-01: the unchanged case is held only on preserved, digest-matching bytes, never on the digests alone.
  it('the unchanged case needs the preserved bytes too: missing bytes make it unverifiable, not held', () => {
    const same = checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v1']]), () => null);
    assert.equal(same.holds, false);
    assert.deepEqual(same.manifests[0], { path: P1, result: 'unverifiable', reason: 'the bytes of a named version are not preserved, so the two versions cannot be compared' });
    const newId = checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v2same']]), (p, v) => (v === 'v2same' ? null : versions[v]));
    assert.equal(newId.holds, false);
    assert.equal(newId.manifests[0].result, 'unverifiable');
  });
  it('the unchanged case with wrong preserved bytes is unverifiable; with the right bytes it is held, fetching each named version once', () => {
    const wrong = checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v1']]), () => versions.altered);
    assert.equal(wrong.holds, false);
    assert.match(wrong.manifests[0].reason, /not the ones the snapshot commits to/);
    const asked = [];
    const ok = checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v1']]), (p, v) => { asked.push(v); return versions[v]; });
    assert.ok(ok.holds);
    assert.deepEqual(ok.manifests, [{ path: P1, result: 'same', note: 'the same version' }]);
    assert.deepEqual(asked, ['v1']);
    const asked2 = [];
    const ok2 = checkContinuity(snap([[P1, 'v1']]), snap([[P1, 'v2same']]), (p, v) => { asked2.push(v); return versions[v]; });
    assert.ok(ok2.holds);
    assert.deepEqual(asked2, ['v1', 'v2same']);
  });
});
