'use strict';
// Stage 1 of the witness (PLAN-2026-10-14-witness-step-2.md §4a, §6; the
// reader's authorized deliverables, and the repairs after the cold read of
// 38f4b675: S1-02, an incomplete manifest refused; S1-03, any S3 version
// identity carried exactly in a canonical reversible encoding): the
// inventory snapshot builder is pure and deterministic, sorts by path,
// refuses duplicates, malformed paths and identities, an incomplete read,
// an incomplete manifest and an empty inventory; the parser is strict;
// membership is read from exact bytes.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { buildSnapshot, parseSnapshot, manifestLines, listsManifest, manifestHasLine, encodeVersionId, decodeVersionId, SnapshotError, VERSION_ID_MAX_BYTES } = require('../witness/snapshot');
const { sha256Hex } = require('../lib/hash');

const line = (key, sha) => JSON.stringify({ key, sha256: `sha256:${sha.repeat(64)}`, writtenAt: '2026-10-01T00:00:00Z' });
const day1v1 = Buffer.from(line('a', '1') + '\n' + line('b', '2') + '\n');
const day1v2 = Buffer.from(day1v1.toString() + line('c', '3') + '\n');
const day2v1 = Buffer.from(line('d', '4') + '\n');
// Identities in the forms S3 gives: opaque, with "/" and "+", and the literal "null" of an object from before versioning.
const V1 = 'Abc.123_-/+xyz==';
const V2 = 'null';
const entries = () => [
  { path: 'manifest/symposium_session/2026-10-02.jsonl', versionId: V2, bytes: day2v1 },
  { path: 'manifest/symposium_session/2026-10-01.jsonl', versionId: V1, bytes: day1v1 },
];

describe('the version identity, carried exactly', () => {
  it('round-trips any identity S3 gives: "/" and "+", padding characters, the literal "null", unicode, and 1,024 bytes', () => {
    for (const id of [V1, V2, 'a', '3/L4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY+MTRCxf3vjVBH40Nr8X8gdRQBpUMLUo', 'ünïcödé/±', 'x'.repeat(VERSION_ID_MAX_BYTES)]) {
      const enc = encodeVersionId(id);
      assert.match(enc, /^[A-Za-z0-9_-]+$/, 'base64url, no padding');
      assert.equal(decodeVersionId(enc), id);
    }
  });
  it('refuses an empty identity, one over 1,024 bytes, and a non-string; never orders identities', () => {
    for (const bad of ['', 'x'.repeat(VERSION_ID_MAX_BYTES + 1), 42, null, undefined]) assert.throws(() => encodeVersionId(bad), (e) => e.code === 'version_malformed', String(bad).slice(0, 10));
    assert.throws(() => decodeVersionId('abc='), (e) => e.code === 'version_malformed', 'padding is not canonical');
    assert.throws(() => decodeVersionId('ab*c'), (e) => e.code === 'version_malformed');
    assert.throws(() => decodeVersionId('a'), (e) => e.code === 'version_malformed', 'an impossible length');
    assert.throws(() => decodeVersionId(''), (e) => e.code === 'version_malformed');
  });
});

describe('the snapshot builder', () => {
  it('is deterministic and sorts by path whatever the input order; the line carries the encoded identity, the parsed line the original', () => {
    const a = buildSnapshot(entries());
    const b = buildSnapshot(entries().reverse());
    assert.equal(a.text, b.text);
    assert.equal(a.digest, b.digest);
    assert.equal(a.text, `manifest/symposium_session/2026-10-01.jsonl ${encodeVersionId(V1)} sha256:${sha256Hex(day1v1)}\nmanifest/symposium_session/2026-10-02.jsonl ${encodeVersionId(V2)} sha256:${sha256Hex(day2v1)}\n`);
    for (const l of a.text.trim().split('\n')) assert.match(l.split(' ')[1], /^[A-Za-z0-9_-]+$/, 'the identity field is base64url, nothing else');
    assert.equal(a.digest, `sha256:${sha256Hex(Buffer.from(a.text))}`);
    assert.equal(a.manifests, 2);
    assert.deepEqual(a.lines.map((l) => [l.path, l.versionId]), [['manifest/symposium_session/2026-10-01.jsonl', V1], ['manifest/symposium_session/2026-10-02.jsonl', V2]]);
  });
  it('a changed version changes the line and the digest; the identity is carried as given, never ordered', () => {
    const a = buildSnapshot(entries());
    const e = entries(); e[1].bytes = day1v2; e[1].versionId = 'zzz';
    const b = buildSnapshot(e);
    assert.notEqual(a.digest, b.digest);
    assert.match(b.text, new RegExp(`2026-10-01\\.jsonl ${encodeVersionId('zzz')} sha256:`));
  });
  it('refuses a path listed twice', () => {
    const e = entries(); e.push({ ...e[0] });
    assert.throws(() => buildSnapshot(e), (err) => err instanceof SnapshotError && err.code === 'path_duplicate');
  });
  it('refuses an incomplete read: an entry with no bytes', () => {
    const e = entries(); e[0].bytes = null;
    assert.throws(() => buildSnapshot(e), (err) => err.code === 'read_incomplete' && /incomplete read/.test(err.message));
    const f = entries(); delete f[1].bytes;
    assert.throws(() => buildSnapshot(f), (err) => err.code === 'read_incomplete');
  });
  it('refuses an incomplete manifest: bytes that do not end with a newline (a truncated read or object) never become a commitment', () => {
    const e = entries(); e[1].bytes = day1v1.subarray(0, day1v1.length - 1);
    assert.throws(() => buildSnapshot(e), (err) => err.code === 'manifest_incomplete' && /2026-10-01\.jsonl: the manifest does not end with a newline/.test(err.message));
    const f = entries(); f[0].bytes = Buffer.from('{"key":"x"}');
    assert.throws(() => buildSnapshot(f), (err) => err.code === 'manifest_incomplete');
    const g = entries(); g[0].bytes = Buffer.alloc(0);   // an empty manifest is complete
    assert.equal(buildSnapshot(g).manifests, 2);
  });
  it('refuses a malformed path, a malformed or missing identity, an empty inventory, and non-entries', () => {
    const bad = (mut, code) => { const e = entries(); mut(e); assert.throws(() => buildSnapshot(e), (err) => err.code === code, code); };
    bad((e) => { e[0].path = 'manifest/x/2026-10-02.json'; }, 'path_malformed');
    bad((e) => { e[0].path = '../manifest/x/2026-10-02.jsonl'; }, 'path_malformed');
    bad((e) => { e[0].path = 'manifest/Sym/2026-10-02.jsonl'; }, 'path_malformed');
    bad((e) => { e[0].versionId = ''; }, 'version_malformed');
    bad((e) => { e[0].versionId = 'x'.repeat(VERSION_ID_MAX_BYTES + 1); }, 'version_malformed');
    bad((e) => { delete e[0].versionId; }, 'version_malformed');
    bad((e) => { e[0] = 'nope'; }, 'entry_malformed');
    assert.throws(() => buildSnapshot([]), (err) => err.code === 'empty');
    assert.throws(() => buildSnapshot('x'), (err) => err.code === 'entries_not_array');
  });
});

describe('the snapshot parser', () => {
  it('round-trips what the builder wrote, from text or bytes, decoding the identities', () => {
    const a = buildSnapshot(entries());
    const p = parseSnapshot(a.text);
    assert.deepEqual(p, a);
    assert.deepEqual(parseSnapshot(Buffer.from(a.text)), a);
    assert.equal(p.lines[0].versionId, V1);
    assert.equal(p.lines[1].versionId, V2);
  });
  it('refuses an unterminated, unsorted, duplicated, blank or malformed line, a non-canonical identity, and an empty file', () => {
    const a = buildSnapshot(entries()).text;
    const [l1, l2] = a.split('\n');
    const expect = (text, code) => assert.throws(() => parseSnapshot(text), (err) => err.code === code, `${code}: ${JSON.stringify(text.slice(0, 40))}`);
    expect(a.slice(0, -1), 'unterminated');
    expect(`${l2}\n${l1}\n`, 'unsorted');
    expect(`${l1}\n${l1}\n`, 'path_duplicate');
    expect(`${l1}\n\n${l2}\n`, 'line_malformed');
    expect(`${l1}  extra\n`, 'line_malformed');
    expect(`${l1.replace('sha256:', 'sha1:')}\n`, 'line_malformed');
    expect(`${l1.replace(encodeVersionId(V1), 'Abc.123')}\n`, 'line_malformed');   // a raw identity is not the line form
    expect(`${l1.replace(encodeVersionId(V1), 'a')}\n`, 'version_malformed');       // base64url of an impossible length
    expect('', 'empty');
    assert.throws(() => parseSnapshot(42), (err) => err.code === 'text_not_string');
  });
});

describe('membership, from exact bytes', () => {
  it('lists a manifest only with the witnessed bytes', () => {
    const s = buildSnapshot(entries());
    assert.deepEqual(listsManifest(s, 'manifest/symposium_session/2026-10-01.jsonl', day1v1), { listed: true, versionId: V1 });
    const other = listsManifest(s, 'manifest/symposium_session/2026-10-01.jsonl', day1v2);
    assert.equal(other.listed, false); assert.match(other.reason, /different version/);
    assert.equal(listsManifest(s, 'manifest/symposium_session/2026-10-03.jsonl', day1v1).listed, false);
  });
  it('an index line is present only as a complete line, byte for byte; an incomplete manifest reads nothing', () => {
    assert.deepEqual(manifestHasLine(day1v1, line('a', '1')), { present: true });
    assert.deepEqual(manifestHasLine(day1v1, line('c', '3')), { present: false });
    assert.deepEqual(manifestHasLine(day1v1, line('a', '1').slice(0, -1)), { present: false });
    const truncated = day1v1.subarray(0, day1v1.length - 1);
    const r = manifestHasLine(truncated, line('a', '1'));
    assert.equal(r.present, false); assert.match(r.reason, /incomplete read/);
    assert.throws(() => manifestHasLine(day1v1, 'two\nlines'), (err) => err.code === 'line_malformed');
  });
  it('manifestLines: complete with a trailing newline, incomplete without, empty is complete and has no lines', () => {
    assert.deepEqual(manifestLines(day1v1), { lines: [line('a', '1'), line('b', '2')], complete: true });
    assert.equal(manifestLines(day1v1.subarray(0, 5)).complete, false);
    assert.deepEqual(manifestLines(Buffer.alloc(0)), { lines: [], complete: true });
  });
  // The reader's recheck of the repairs: the comparison is of bytes, never of a decoding.
  it('membership compares bytes: an invalid UTF-8 sequence and the replacement character it decodes to are different lines', () => {
    const invalid = Buffer.concat([Buffer.from('{"key":"'), Buffer.from([0xff]), Buffer.from('"}')]);
    const replaced = Buffer.from(invalid.toString('utf8'), 'utf8');   // the same text once decoded, different bytes
    assert.equal(invalid.toString('utf8'), replaced.toString('utf8'));
    assert.notDeepEqual(invalid, replaced);
    const manifest = Buffer.concat([invalid, Buffer.from('\n'), Buffer.from(line('b', '2') + '\n')]);
    assert.deepEqual(manifestHasLine(manifest, invalid), { present: true });
    assert.deepEqual(manifestHasLine(manifest, replaced), { present: false });
    assert.deepEqual(manifestHasLine(manifest, invalid.toString('utf8')), { present: false }, 'a string is its own UTF-8 bytes, not the invalid ones');
    assert.throws(() => manifestHasLine(manifest, Buffer.from('a\nb')), (e) => e.code === 'line_malformed');
    assert.throws(() => manifestHasLine(manifest, 42), (e) => e.code === 'line_malformed');
  });
  it('the version identity refuses bytes that are not valid UTF-8, since no identity we encode could produce them', () => {
    const invalidEncoded = Buffer.from([0x61, 0xff, 0x62]).toString('base64url');
    assert.throws(() => decodeVersionId(invalidEncoded), (e) => e.code === 'version_malformed' && /not valid UTF-8/.test(e.message));
  });
});
