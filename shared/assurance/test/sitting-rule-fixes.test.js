'use strict';
// The core sitting, steps 2 and 3: the small rule fixes, where the code read its input more loosely
// than the spec says (explorer/docs/build-2026-10/core-sitting/PLAN.md; the spec's known gaps). Each
// gap's conformance vector is in assurance/fixtures/conformance-sitting/ and runs in
// conformance-vectors.test.js; these are the unit tests beside it, one describe per gap.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { reconstructKey } = require('../kernel');

describe('G29: a part of the key that is not text is not reconstructed', () => {
  const record = { artifactType: 'symposium_session', schemaVersion: '1.3.0' };
  it('every part text: the key, with the custody prefix in front', () => {
    assert.equal(reconstructKey({ record, runType: 'runtime', recordFilename: 'r.json', keyPrefix: '' }), 'symposium_session/1.3.0/runtime/r.json');
    assert.equal(reconstructKey({ record, runType: 'runtime', recordFilename: 'r.json', keyPrefix: 'p/' }), 'p/symposium_session/1.3.0/runtime/r.json');
  });
  it('an absent runType, null, a number, or a record part that is not text: no key, never the text "undefined" or "null"', () => {
    for (const runType of [undefined, null, 7, ['runtime']]) assert.equal(reconstructKey({ record, runType, recordFilename: 'r.json' }), null, String(runType));
    assert.equal(reconstructKey({ record: { artifactType: 'symposium_session', schemaVersion: 1.3 }, runType: 'runtime', recordFilename: 'r.json' }), null);
    assert.equal(reconstructKey({ record: { schemaVersion: '1.3.0' }, runType: 'runtime', recordFilename: 'r.json' }), null);
  });
});

describe('G31: a lookup sees a value\'s own members, never the names every object inherits', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const { getPath, firstDiff } = require('../lib/compare');
  const profile = require('../profiles/registry').selectProfile('symposium_session');
  const BASE = path.join(__dirname, '..', '..', '..', 'assurance', 'fixtures', 'historical', 'bundle-v0.2', 'aeiiea-bundle-sym_2026-10-10T17-09-08-522Z_38a0de3f4b469d25');
  const recordFile = fs.readdirSync(path.join(BASE, 'record'))[0];
  const record = () => JSON.parse(fs.readFileSync(path.join(BASE, 'record', recordFile), 'utf8'));
  const snapshot = JSON.parse(fs.readFileSync(path.join(BASE, 'instrument', 'snapshot.json'), 'utf8'));
  const instrument = profile.checks.find((c) => c.id === 'instrument').run;

  it('getPath: an inherited name is absent; an own member of that name, an array index and its length are read', () => {
    for (const p of ['constructor', 'toString', '__proto__', 'a.hasOwnProperty', 'a.b.valueOf']) assert.equal(getPath({ a: { b: {} } }, p), undefined, p);
    assert.equal(getPath(JSON.parse('{"constructor":1,"__proto__":2}'), 'constructor'), 1);
    assert.equal(getPath(JSON.parse('{"constructor":1,"__proto__":2}'), '__proto__'), 2);
    assert.deepEqual([getPath({ a: [5, 6] }, 'a[1]'), getPath({ a: [5, 6] }, 'a.length')], [6, 2]);
  });
  it('firstDiff: a member one side lacks is absent there, even when it is a name every object inherits', () => {
    assert.deepEqual(firstDiff({ m: {} }, { m: { constructor: 1 } }), { path: 'm.constructor', a: undefined, b: 1 });
  });
  it('the instrument check: an auditor named "constructor" is not in the snapshot, said as the auditor\'s key, never compared against a built-in function', () => {
    const r0 = instrument({ record: record(), snapshot, resolution: null });
    assert.equal(r0.status, 'pass', 'the base record matches its snapshot');
    const rec = record(); rec.instrumentVersion.auditor.key = 'constructor';
    const r = instrument({ record: rec, snapshot, resolution: null });
    assert.equal(r.code, 'instrument_mismatch');
    assert.equal(r.detail.diffs[0].field, 'auditor.key');
    assert.ok(Array.isArray(r.detail.diffs[0].snapshot) && !r.detail.diffs[0].snapshot.includes('constructor'), 'the snapshot\'s keys, named');
  });
  it('the request-fallbacks invariant counts a model key named "constructor" or "__proto__" from 0, as any other', () => {
    const inv = profile.invariants.find((i) => i.id === 'request-fallbacks');
    for (const key of ['constructor', '__proto__', 'toString']) {
      const rec = JSON.parse(`{"transcript":[{"modelKey":${JSON.stringify(key)},"requestFallback":"reasoning"},{"modelKey":${JSON.stringify(key)},"requestFallback":"reasoning"},{"modelKey":"other","requestFallback":null}],"diagnostics":{"requestFallbacks":{${JSON.stringify(key)}:2}}}`);
      const r = inv.check(rec);
      assert.ok(r.held && !r.problem, `${key}: ${r.problem || r.held}`);
    }
  });
});

describe('G11: generatedAt in the ECMAScript date-time format, a real day and time', () => {
  const { isDateTime } = require('../lib/datetime');
  it('takes the forms the generator writes, with or without seconds and milliseconds, in UTC or at an offset', () => {
    for (const s of ['2026-10-10T17:20:00.000Z', '2026-10-10T17:20:00Z', '2026-10-10T17:20Z', '2026-10-10T19:20:00.000+02:00', '2024-02-29T00:00:00Z', '0099-01-01T00:00:00Z']) assert.equal(isDateTime(s), true, s);
  });
  it('refuses what Date.parse takes and the format does not: an HTTP date, a date alone, no offset, a slash date, a rolled-over day, hour 24, a leap day in a common year', () => {
    for (const s of ['Sat, 10 Oct 2026 17:20:00 GMT', '2026-10-10', '2026-10-10T17:20:00', '10/10/2026', '2026-02-30T12:00:00.000Z', '2026-10-10T24:00:00Z', '2026-02-29T00:00:00Z', '2026-10-10T17:20:00.1Z', '2026-10-10T17:20:00+25:00', '', null, 1791652800000]) assert.equal(isDateTime(s), false, String(s));
  });
  it('the generator refuses such a generatedAt too', () => {
    const { buildBundle } = require('../bundle');
    assert.throws(() => buildBundle({ recordBytes: Buffer.from('{}'), recordFilename: 'r.json', indexLineBytes: Buffer.from('{}\n'), custody: {}, generatedAt: 'Sat, 10 Oct 2026 17:20:00 GMT' }), /ECMAScript date-time format/);
  });
});

describe('G28: an index line names a day only when its timestamp is a real day and time', () => {
  const { dayOfStamp } = require('../lib/datetime');
  const { utcDateOf, indexFileName } = require('../kernel');
  it('the producer\'s timestamps, and a leap day in a leap year: the first ten characters', () => {
    assert.equal(utcDateOf('2026-10-10T17:11:25.759Z'), '2026-10-10');
    assert.equal(utcDateOf('2024-02-29T23:59:59.999Z'), '2024-02-29');
    assert.equal(indexFileName({ timestamp: '2026-10-11T00:00:00.000Z' }), 'index/2026-10-11.line.jsonl');
  });
  it('a day or a time no calendar has, or no time at all, names no day: the line is refused, never filed under a day that does not exist', () => {
    for (const t of ['2026-02-30T17:11:25.759Z', '2026-02-29T00:00:00Z', '2026-13-01T00:00:00Z', '2026-10-10T25:61:61Z', '2026-10-10T24:00:00Z', '2026-10-10T', '2026-10-10', '', null, undefined, ['2026-10-10T17:11:25.759Z']]) {
      assert.equal(dayOfStamp(t), null, String(t));
      assert.throws(() => utcDateOf(t), /not an ISO date-time naming a real day and time/, String(t));
    }
  });
  it('the generator refuses to make a bundle for such a line', () => {
    const fs = require('node:fs'); const path = require('node:path');
    const { buildBundle } = require('../bundle');
    const PG = path.join(__dirname, '..', '..', '..', 'assurance', 'fixtures', 'proving-ground');
    const file = 'symposium-let-s-sherry-a-black-first-grade-student-534fac0efac34632-2026-10-11T151306451Z.json';
    const line = JSON.parse(fs.readFileSync(path.join(PG, 'manifest-2026-10-11-line-534fac0efac34632.jsonl'), 'utf8'));
    for (const t of ['2026-02-30T15:13:06.561Z', '2026-10-11T15:13:06.561Z[UTC]', '2026-10-11T15:13:06.561+00:00']) {
      line.timestamp = t;
      assert.throws(() => buildBundle({ recordBytes: fs.readFileSync(path.join(PG, file)), recordFilename: file, indexLineBytes: Buffer.from(`${JSON.stringify(line)}\n`), custody: {}, generatedAt: '2026-10-29T12:00:00.000Z', pinned: { map: null, error: 'absent' } }), /real day and time/, t);
    }
  });
  // Stop 5b's outside read (the design session, 22 Nov, design branch 20d6db83; 53): Kimi's checker and
  // ChatGPT's read "names a real day" as the whole timestamp in the line schema's form; the lab's anchored
  // at the start only. The stricter reading decided, in 0.7.0; s88 to s90 hold it.
  it('the whole timestamp, in the line schema\'s form: a real day and time for nineteen characters and anything else after them names no day', () => {
    for (const t of ['2026-10-10T17:11:25.759Z[UTC]', '2026-10-10T17:11:25.759+00:00', '2026-10-10T17:11:25.759', '2026-10-10T17:11:25Zjunk', '2026-10-10T17:11:25.Z', '2026-10-10T17:11:25.759Z\n', ' 2026-10-10T17:11:25.759Z', '2026-10-10T17:11:25.759z', '2026-10-10 17:11:25.759Z']) {
      assert.equal(dayOfStamp(t), null, JSON.stringify(t));
      assert.throws(() => utcDateOf(t), /not an ISO date-time naming a real day and time/, JSON.stringify(t));
    }
  });
  it('every form the line schema allows names its day: seconds alone, or any number of fraction digits, then Z', () => {
    const schema = require('../schemas/published/bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41.json').properties.timestamp.pattern;
    for (const t of ['2026-10-10T17:11:25Z', '2026-10-10T17:11:25.7Z', '2026-10-10T17:11:25.759Z', '2026-10-10T17:11:25.759123456Z']) {
      assert.match(t, new RegExp(schema), t);
      assert.equal(dayOfStamp(t), '2026-10-10', t);
    }
  });
});

describe('G26: a checksum list read as the writer writes it', () => {
  const { parseChecksums, buildChecksums } = require('../lib/hash');
  const h = (c) => c.repeat(64);
  it('what the generator writes: read back whole, the binary marker too', () => {
    const files = new Map([['b.txt', Buffer.from('b')], ['a.txt', Buffer.from('a')], ['A.txt', Buffer.from('A')]]);
    assert.deepEqual(parseChecksums(buildChecksums(files).toString('utf8')).map((e) => e.path), ['A.txt', 'a.txt', 'b.txt'], 'code-unit order: capitals first');
    assert.deepEqual(parseChecksums(`${h('a')} *a.txt\n${h('b')}  b.txt\n`), [{ hex: h('a'), path: 'a.txt' }, { hex: h('b'), path: 'b.txt' }]);
  });
  it('refuses a list out of order, a path twice, no final line break, a blank line, or nothing at all', () => {
    for (const [text, why] of [
      [`${h('b')}  b.txt\n${h('a')}  a.txt\n`, /not sorted by path/],
      [`${h('a')}  a.txt\n${h('a')}  a.txt\n`, /named twice/],
      [`${h('a')}  a.txt\n${h('b')}  b.txt`, /does not end with a line break/],
      [`${h('a')}  a.txt\n\n${h('b')}  b.txt\n`, /malformed checksum line/],
      ['', /empty/],
    ]) assert.throws(() => parseChecksums(text), why);
  });
});

// G32 (the owner, 18 Nov; stop 5b; the spec's §6.2): the checksum list's bytes are read as strictly as
// the JSON files are. Its vector is s58 (the byte FF in one path); these run the real check over the
// base bundle with three kinds of bytes that are not UTF-8, each where 0.6.0, decoding them with U+FFFD,
// read a list naming a file not carried and said checksums_mismatch.
describe('G32: a checksum list whose bytes are not UTF-8 is refused, never decoded with U+FFFD', () => {
  const fs = require('node:fs'); const path = require('node:path');
  const { verifyFiles, readTree } = require('../verify');
  const { CHECKSUMS_FILE } = require('../lib/hash');
  const BASE = path.join(__dirname, '..', '..', '..', 'assurance', 'fixtures', 'historical', 'bundle-v0.2', 'aeiiea-bundle-sym_2026-10-10T17-09-08-522Z_38a0de3f4b469d25');
  const check1 = (files) => verifyFiles(files, { name: 'x', pinned: { map: null, error: 'absent' } }).checks.find((c) => c.id === 'bundle-integrity');
  const withBytes = (bytes) => { const f = readTree(BASE); const was = f.get(CHECKSUMS_FILE); const at = was.indexOf(Buffer.from('  VERIFY.md\n')) + 8; f.set(CHECKSUMS_FILE, Buffer.concat([was.subarray(0, at), bytes, was.subarray(at)])); return f; };
  it('the base\'s own list, valid UTF-8: the check passes', () => assert.equal(check1(readTree(BASE)).status, 'pass'));
  it('a lone FF, a lone continuation byte, and a surrogate written as UTF-8 (CESU): checksums_unreadable, the reason saying it is not valid UTF-8', () => {
    for (const bytes of [[0xff], [0x80], [0xed, 0xa0, 0x80]]) {
      const c = check1(withBytes(Buffer.from(bytes)));
      assert.deepEqual([c.status, c.code], ['fail', 'checksums_unreadable'], bytes.join(' '));
      assert.match(c.reason, /`checksums\.sha256` is not valid UTF-8/, bytes.join(' '));
    }
  });
  it('a character outside ASCII written as UTF-8 is read: the list then names a file not carried, checksums_mismatch, as before', () => {
    const c = check1(withBytes(Buffer.from('é', 'utf8')));
    assert.deepEqual([c.status, c.code], ['fail', 'checksums_mismatch']);
  });
});

describe('G24: the generator writes no path a checksum list cannot hold', () => {
  const { buildChecksums } = require('../lib/hash');
  const { buildBundle } = require('../bundle');
  it('a path with a line break, a control character or a backslash is refused; an ordinary one is written', () => {
    for (const p of ['record/a\nb.json', 'record/a\rb.json', 'record/a\tb.json', 'record/a\\b.json', 'record/a\u007fb.json']) assert.throws(() => buildChecksums(new Map([[p, Buffer.from('x')]])), /cannot hold a line break, a control character or a backslash/, JSON.stringify(p));
    assert.match(buildChecksums(new Map([['record/a b-é.json', Buffer.from('x')]])).toString('utf8'), /^[0-9a-f]{64} {2}record\/a b-é\.json\n$/);
  });
  it('a record filename with a line break is refused before anything is built', () => {
    assert.throws(() => buildBundle({ recordBytes: Buffer.from('{}'), recordFilename: 'a\nb.json', indexLineBytes: Buffer.from('{}\n'), custody: {}, generatedAt: '2026-10-29T12:00:00.000Z' }), /no line break or other control character/);
  });
});

describe('G30: where the contract means an object, a value of another shape is refused by its own file\'s check', () => {
  const { readObject, parseObject, NOT_OBJECT } = require('../lib/json');
  const { parseIndexLine } = require('../kernel');
  it('an object is read; an array, null, a number, a string or true is not an object; bytes that do not parse say so; no bytes are absent', () => {
    assert.deepEqual(readObject(Buffer.from('{"a":1}')), { value: { a: 1 }, error: null });
    for (const t of ['[]', 'null', '7', '"x"', 'true']) assert.deepEqual(readObject(Buffer.from(t)), { value: null, error: NOT_OBJECT }, t);
    assert.notEqual(readObject(Buffer.from('{')).error, NOT_OBJECT);
    assert.deepEqual(readObject(undefined), { value: null, error: 'absent' });
    assert.throws(() => parseObject('[1]'), new RegExp(NOT_OBJECT));
  });
  it('an index line that is not an object is refused as a line, so check 3 says index_line_unparseable', () => {
    for (const t of ['[]\n', 'null\n', '"line"']) assert.throws(() => parseIndexLine(Buffer.from(t)), /the index line is not a JSON object/, t);
    assert.deepEqual(parseIndexLine(Buffer.from('{"key":"k"}\n')), { key: 'k' });
  });
  it('the generator refuses a record or a snapshot that is not an object', () => {
    const { buildBundle } = require('../bundle');
    assert.throws(() => buildBundle({ recordBytes: Buffer.from('[]'), recordFilename: 'r.json', indexLineBytes: Buffer.from('{}\n'), custody: {}, generatedAt: '2026-10-29T12:00:00.000Z' }), /the record is not a JSON object/);
  });
  it('the profile: an instrument block, a snapshot\'s fingerprints or the declared fallback counts that are arrays are absent, never read as objects', () => {
    const profile = require('../profiles/registry').selectProfile('symposium_session');
    const instrument = profile.checks.find((c) => c.id === 'instrument').run;
    assert.equal(instrument({ record: { instrumentVersion: [] }, snapshot: {}, resolution: null }).code, 'instrument_block_absent');
    assert.equal(instrument({ record: { instrumentVersion: {} }, snapshot: { fingerprints: [] }, resolution: null }).code, 'snapshot_malformed');
    const inv = profile.invariants.find((i) => i.id === 'request-fallbacks');
    assert.match(inv.check({ transcript: [], diagnostics: { requestFallbacks: [] } }).problem, /is not an object/);
  });
});

describe('G10: JSON read strictly, decided 28 Oct: not UTF-8, or a member named twice, is refused', () => {
  const { parseObject, readObject, repeatedMember, NOT_UTF8 } = require('../lib/json');
  const { parseIndexLine } = require('../kernel');
  it('a member named twice in one object, at any depth, as JSON reads the names (escapes undone); the same name in two objects is no repeat', () => {
    assert.equal(repeatedMember('{"a":1,"a":2}'), 'a');
    assert.equal(repeatedMember('{"x":{"b":[{"c":1,"c":2}]}}'), 'c');
    assert.equal(repeatedMember('{"a":1,"\\u0061":2}'), 'a');
    assert.equal(repeatedMember('{"a":{"a":1},"b":[{"a":1},{"a":2}],"s":"a\\"a","t":["a","a"]}'), null);
    assert.throws(() => parseObject(Buffer.from('{"intent":"evaluation","intent":"debate"}')), /names the member "intent" twice in one object/);
  });
  it('bytes that are not UTF-8 are refused, never decoded with U+FFFD; a byte-order mark is refused by JSON as before', () => {
    assert.deepEqual(readObject(Buffer.from([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d])), { value: null, error: NOT_UTF8 });
    assert.match(readObject(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{}')])).error, /not valid JSON|Unexpected/);
    assert.deepEqual(parseObject(Buffer.from('{"s":"é ✓ 𝄞"}')), { s: 'é ✓ 𝄞' });
  });
  it('the index line too: not UTF-8, or a member twice, is a line that cannot be read', () => {
    assert.throws(() => parseIndexLine(Buffer.from([0x7b, 0x22, 0x6b, 0x22, 0x3a, 0x22, 0xc3, 0x22, 0x7d, 0x0a])), /the index line is not valid UTF-8/);
    assert.throws(() => parseIndexLine(Buffer.from('{"key":"a","key":"b"}\n')), /the index line names the member "key" twice/);
  });
  it('bundle.json that names a member twice is bundle_json_unreadable', () => {
    const fs = require('node:fs'); const path = require('node:path');
    const { verifyFiles, readTree } = require('../verify');
    const { parseMap } = require('../resolve');
    const { buildChecksums, CHECKSUMS_FILE } = require('../lib/hash');
    const ROOT = path.join(__dirname, '..', '..', '..');
    const files = readTree(path.join(ROOT, 'assurance', 'fixtures', 'historical', 'bundle-v0.2', 'aeiiea-bundle-sym_2026-10-10T17-09-08-522Z_38a0de3f4b469d25'));
    files.set('bundle.json', Buffer.from(files.get('bundle.json').toString('utf8').replace('{\n', '{\n  "bundleVersion": "0.2",\n')));
    files.delete(CHECKSUMS_FILE); files.set(CHECKSUMS_FILE, buildChecksums(files));
    const r = verifyFiles(files, { pinned: parseMap(fs.readFileSync(path.join(ROOT, 'assurance', 'fixtures', 'historical', 'commits-excerpt.json'))) });
    const c = r.checks.find((x) => x.id === 'bundle-integrity');
    assert.equal(c.code, 'bundle_json_unreadable');
    assert.match(c.reason, /names the member "bundleVersion" twice/);
  });
});

// The core sitting, step 3 (the spec's G7): the archive check found no line filed under another day
// than its own (29 Oct), so the check goes in with no named exception.
describe('G7: the index line is carried in its own day\'s file', () => {
  const fs = require('node:fs'); const path = require('node:path');
  const { verifyFiles, readTree } = require('../verify');
  const { parseMap } = require('../resolve');
  const { buildChecksums, CHECKSUMS_FILE } = require('../lib/hash');
  const ROOT = path.join(__dirname, '..', '..', '..');
  const BASE = path.join(ROOT, 'assurance', 'fixtures', 'historical', 'bundle-v0.2', 'aeiiea-bundle-sym_2026-10-10T17-09-08-522Z_38a0de3f4b469d25');
  const pinned = parseMap(fs.readFileSync(path.join(ROOT, 'assurance', 'fixtures', 'historical', 'commits-excerpt.json')));
  const OWN = 'index/2026-10-10.line.jsonl';
  // The base with its line carried under `name`, the checksums written again, so only the name differs.
  const filedAs = (name) => {
    const files = readTree(BASE); const line = files.get(OWN);
    files.delete(OWN); files.set(name, line);
    files.delete(CHECKSUMS_FILE); files.set(CHECKSUMS_FILE, buildChecksums(files));
    return verifyFiles(files, { pinned });
  };
  const check = (r, id) => r.checks.find((c) => c.id === id);

  it('carried as the generator carries it, in the file named for its timestamp\'s UTC day: it passes', () => {
    const r = verifyFiles(readTree(BASE), { pinned });
    assert.equal(r.verdict, 'pass');
    assert.equal(check(r, 'commitment').code, 'ok');
  });
  it('carried under the day before or the day after (a save near midnight), or under a name that is no day: misfiled, said with both names', () => {
    for (const name of ['index/2026-10-09.line.jsonl', 'index/2026-10-11.line.jsonl', 'index/latest.line.jsonl']) {
      const r = filedAs(name);
      assert.equal(r.verdict, 'fail', name);
      const c = check(r, 'commitment');
      assert.deepEqual([c.status, c.code], ['fail', 'index_line_misfiled'], name);
      assert.equal(c.reason, `the index line is dated 2026-10-10 and carried as \`${name}\`, not \`${OWN}\``);
      // The line is still read: what it says is checked as before; only what rests on the commitment fails.
      for (const id of ['bundle-integrity', 'record-bytes', 'identity', 'key', 'projection-consistency', 'schema', 'references']) assert.equal(check(r, id).status, 'pass', `${name}: ${id}`);
      assert.equal(check(r, 'claims').code, 'claim_unsupported', name);
    }
  });
  it('a timestamp that names no real day names no file: the name is left to the derived values, which fail (G28)', () => {
    const r = verifyFiles(readTree(path.join(ROOT, 'assurance', 'fixtures', 'conformance-sitting', 'bundles', 's03-g28-impossible-date')), { pinned });
    assert.equal(check(r, 'commitment').code, 'ok');
    assert.equal(check(r, 'projection-consistency').code, 'kernel_underivable');
  });
});
