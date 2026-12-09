'use strict';
// The fuzz test (stop 5b, unit 5; the design session's answer 6 and addition 4, 21 Nov). Seeded mutations
// of four passing bundles: a debate of the archive (format 0.2), a receipt with three links (0.3), and the
// 1.4.0 debate, with and without a link. Each mutation kind names the rule it breaks and the result that
// rule gives. A mutant is checked against that, and against four rules every result keeps:
// - the checker never throws, and no check says check_threw;
// - every status is one of four, every code a listed one, carried with a status it may carry;
// - the verdict is the checks' own (§6.6);
// - a bundle whose carried bytes changed without its checksum list made again is never a pass.
// Some kinds leave a bundle consistent and valid, made again by the lab's generator. Such a mutant may
// pass, and its kind says what it gives.
//
// In the gate: a fixed seed and a fixed count, every kind the same number of times, about 30 s here. By
// hand, longer, with any seed:
//
//   AEIIEA_FUZZ_SEED=12345 AEIIEA_FUZZ_COUNT=200000 node --test shared/assurance/test/fuzz.test.js
//
// A mutant that breaks a rule fails the test, with its seed, its count, its base, its kind and the files
// written to a folder named in the message, to be made a vector (answer 6: any case found is kept as one).
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { verifyFiles, readTree } = require('../verify');
const { buildBundle } = require('../bundle');
const { parseMap } = require('../resolve');
const { STATUSES, CODES, verdictOf } = require('../lib/result');
const { buildChecksums, CHECKSUMS_FILE } = require('../lib/hash');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const SEED = Number(process.env.AEIIEA_FUZZ_SEED || 20261121);
const COUNT = Number(process.env.AEIIEA_FUZZ_COUNT || 18000);
const MAP = parseMap(fs.readFileSync(path.join(ROOT, 'assurance/fixtures/historical/commits-excerpt.json')));
const VERDICTS = ['pass', 'partial', 'unresolved', 'fail', 'refused'];
const BASES = {
  'p14, a debate of the archive, format 0.2': 'assurance/fixtures/historical/bundle-v0.2/aeiiea-bundle-sym_2026-10-10T17-09-08-522Z_38a0de3f4b469d25',
  's32, a receipt with three links carried, format 0.3': 'assurance/fixtures/conformance-sitting/bundles/s32-g23-browser-receipt-three-originals',
  's47, the 1.4.0 debate': 'assurance/fixtures/conformance-sitting/bundles/s47-g4-debate-1-4-0-sealed-name',
  's49, the 1.4.0 debate with a link carried, format 0.3': 'assurance/fixtures/conformance-sitting/bundles/s49-g4-debate-1-4-0-a-link-carried',
};

// mulberry32: a small seeded generator, the same numbers for the same seed on every machine.
function rngOf(seed) {
  let a = seed >>> 0;
  const next = () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  return { next, int: (n) => Math.floor(next() * n), pick: (xs) => xs[Math.floor(next() * xs.length)] };
}
const copy = (files) => new Map([...files].map(([p, b]) => [p, Buffer.from(b)]));
const resum = (f) => { f.delete(CHECKSUMS_FILE); f.set(CHECKSUMS_FILE, buildChecksums(f)); return f; };
const carried = (f) => [...f.keys()].filter((p) => p !== CHECKSUMS_FILE).sort();
const only = (f, re) => carried(f).find((p) => re.test(p));
const bundleOf = (f) => JSON.parse(f.get('bundle.json').toString('utf8'));
const setBundle = (f, b) => f.set('bundle.json', Buffer.from(`${JSON.stringify(b, null, 2)}\n`, 'utf8'));
const flip = (b, rng) => { const out = Buffer.from(b); const i = rng.int(out.length); out[i] ^= 1 << rng.int(8); return out; };
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

// The bundle made again by the lab's generator from its own record, changed by `edit`, its line sealed
// again: consistent and valid where the change keeps the record valid.
function remade(f, edit) {
  const rp = only(f, /^record\/[^/]+$/); const lp = only(f, /^index\/[^/]+\.line\.jsonl$/);
  const record = JSON.parse(f.get(rp).toString('utf8')); edit(record);
  const recordBytes = Buffer.from(JSON.stringify(record), 'utf8');
  const line = JSON.parse(f.get(lp).toString('utf8')); line.sha256 = `sha256:${sha(recordBytes)}`;
  const b = bundleOf(f);
  const linked = new Map(carried(f).filter((p) => p.startsWith('linked/')).map((p) => [p.slice(7), f.get(p)]));
  return buildBundle({
    recordBytes, recordFilename: path.posix.basename(rp), indexLineBytes: Buffer.from(`${JSON.stringify(line)}\n`, 'utf8'),
    snapshotBytes: f.get('instrument/snapshot.json') || null, custody: JSON.parse(f.get('provenance/custody.json').toString('utf8')),
    generatedAt: b.generatedAt, generatorCommit: b.generatedBy.codeCommit, pinned: MAP, linked,
  }).files;
}

// Each kind: the rule it breaks, which bases it applies to, the mutation, and what the result must be.
// `changedBytes` marks a kind whose carried bytes change under a checksum list not made again.
const check = (r, id) => r.checks.find((c) => c.id === id);
// Check 1's first problem, in the spec's order (§6.4, check 1): bundle.json absent or unreadable, then its
// format unknown, then the checksum list. The JSON is read as strictly as §2.1 says (lib/json.js).
const { readObject } = require('../lib/json');
function check1First(f, otherwise) {
  const b = readObject(f.get('bundle.json'));
  if (b.error) return 'bundle_json_unreadable';
  if (!['0.1', '0.2', '0.3'].includes(b.value.bundleVersion)) return 'bundle_version_unknown';
  return otherwise;
}
const integrity = (r, code) => assert.deepEqual([check(r, 'bundle-integrity').status, check(r, 'bundle-integrity').code], ['fail', code]);
const KINDS = [
  { kind: 'a carried file\'s byte flipped', rule: '§6.2, check 1: every carried file hashes to its line', changedBytes: true,
    mutate: (f, rng) => { const p = rng.pick(carried(f)); f.set(p, flip(f.get(p), rng)); return f; },
    expect: (r, base, f) => integrity(r, check1First(f, 'checksums_mismatch')) },
  { kind: 'a carried file removed', rule: '§6.2, check 1: every listed file is carried', changedBytes: true,
    mutate: (f, rng) => { f.delete(rng.pick(carried(f))); return f; },
    expect: (r, base, f) => integrity(r, f.has('bundle.json') ? check1First(f, 'checksums_mismatch') : 'bundle_json_unreadable') },
  { kind: 'a file added and not listed', rule: '§6.2, check 1: every carried file is listed', changedBytes: true,
    mutate: (f, rng) => { f.set(`notes/added-${rng.int(1e6)}.txt`, Buffer.from('a file the list does not name\n')); return f; },
    expect: (r, base, f) => integrity(r, check1First(f, 'checksums_mismatch')) },
  { kind: 'two lines of the checksum list swapped', rule: '§6.2: sorted by path, in UTF-16 code units (G26)', changedBytes: true,
    mutate: (f, rng) => { const l = f.get(CHECKSUMS_FILE).toString('utf8').slice(0, -1).split('\n'); const i = rng.int(l.length - 1); [l[i], l[i + 1]] = [l[i + 1], l[i]]; f.set(CHECKSUMS_FILE, Buffer.from(`${l.join('\n')}\n`)); return f; },
    expect: (r, base, f) => integrity(r, check1First(f, 'checksums_unreadable')) },
  { kind: 'a hex digit of the checksum list changed', rule: '§6.2, check 1: every carried file hashes to its line', changedBytes: true,
    mutate: (f, rng) => { const t = f.get(CHECKSUMS_FILE).toString('utf8'); const lines = t.split('\n'); const i = rng.int(lines.length - 1); const j = rng.int(64); const d = lines[i][j]; lines[i] = lines[i].slice(0, j) + '0123456789abcdef'.replace(d, '')[rng.int(15)] + lines[i].slice(j + 1); f.set(CHECKSUMS_FILE, Buffer.from(lines.join('\n'))); return f; },
    expect: (r, base, f) => integrity(r, check1First(f, 'checksums_mismatch')) },
  { kind: 'a byte that is not UTF-8 put into the checksum list', rule: '§6.2: its bytes are valid UTF-8 (G32)', changedBytes: true,
    mutate: (f, rng) => { const b = f.get(CHECKSUMS_FILE); const i = 64 + 2 + 1 + rng.int(4); f.set(CHECKSUMS_FILE, Buffer.concat([b.subarray(0, i), Buffer.from([rng.pick([0x80, 0xbf, 0xc0, 0xc1, 0xf5, 0xff])]), b.subarray(i)])); return f; },
    expect: (r, base, f) => integrity(r, check1First(f, 'checksums_unreadable')) },
  { kind: 'the checksum list written with CR LF', rule: '§6.2: every line ends with LF alone', changedBytes: true,
    mutate: (f) => { f.set(CHECKSUMS_FILE, Buffer.from(f.get(CHECKSUMS_FILE).toString('utf8').replace(/\n/g, '\r\n'))); return f; },
    expect: (r, base, f) => integrity(r, check1First(f, 'checksums_unreadable')) },
  { kind: 'a member bundle.json derives changed, the list made again', rule: '§6.4, check 6: bundle.json equals its derivation', changedBytes: false,
    mutate: (f, rng) => { const b = bundleOf(f); const which = rng.pick(['source', 'origin', 'intent', 'createdBy', 'key']); b.record[which] = `${b.record[which]}-changed`; setBundle(f, b); return resum(f); },
    expect: (r) => { assert.deepEqual([check(r, 'projection-consistency').status, check(r, 'projection-consistency').code], ['fail', 'projection_mismatch']); assert.equal(r.verdict, 'fail'); } },
  { kind: 'bundle.json cut short, the list made again', rule: '§6.2, check 1: bundle.json parses', changedBytes: false,
    mutate: (f, rng) => { const b = f.get('bundle.json'); f.set('bundle.json', b.subarray(0, 1 + rng.int(b.length - 2))); return resum(f); },
    expect: (r) => { assert.deepEqual([check(r, 'bundle-integrity').status, check(r, 'bundle-integrity').code], ['fail', 'bundle_json_unreadable']); assert.equal(r.verdict, 'fail'); } },
  { kind: 'a record\'s byte flipped, the list made again', rule: '§6.4, check 3: the record hashes to the seal its line carries', changedBytes: false,
    mutate: (f, rng) => { const p = only(f, /^record\/[^/]+$/); f.set(p, flip(f.get(p), rng)); return resum(f); },
    expect: (r) => { assert.deepEqual([check(r, 'commitment').status, check(r, 'commitment').code], ['fail', 'commitment_mismatch']); assert.equal(r.verdict, 'fail'); } },
  { kind: 'an identity field of the line changed, the list made again', rule: '§6.4, check 4: the record and its line agree', changedBytes: false,
    mutate: (f, rng) => { const p = only(f, /^index\/[^/]+\.line\.jsonl$/); const l = JSON.parse(f.get(p).toString('utf8')); const k = rng.pick(['source', 'origin', 'intent', 'createdBy']); l[k] = `${l[k]}-changed`; f.set(p, Buffer.from(`${JSON.stringify(l)}\n`)); return resum(f); },
    expect: (r) => { assert.deepEqual([check(r, 'identity').status, check(r, 'identity').code], ['fail', 'identity_mismatch']); assert.equal(r.verdict, 'fail'); } },
  { kind: 'a linked target\'s byte flipped, the list made again', rule: '§6.4, check 8, step 9: a carried target hashes to its name', changedBytes: false, applies: (f) => carried(f).some((p) => p.startsWith('linked/')),
    mutate: (f, rng) => { const p = rng.pick(carried(f).filter((x) => x.startsWith('linked/'))); f.set(p, flip(f.get(p), rng)); return resum(f); },
    expect: (r) => { assert.deepEqual([check(r, 'references').status, check(r, 'references').code], ['fail', 'relation_target_mismatch']); assert.equal(r.verdict, 'fail'); } },
  // Consistent and valid: these may pass, and each says what it gives.
  { kind: 'bundle.json written in another layout, the list made again', rule: '§6.4, check 6: bundle.json is compared as a value, not as text', changedBytes: false, consistent: true,
    mutate: (f, rng) => { f.set('bundle.json', Buffer.from(JSON.stringify(bundleOf(f), null, rng.pick([0, 1, 4, '\t'])))); return resum(f); },
    expect: (r, base) => assert.deepEqual(r.checks.map((c) => [c.id, c.status, c.code]), base.checks.map((c) => [c.id, c.status, c.code]), 'the same result as its base') },
  { kind: 'the receipt\'s own words changed, sealed and bundled again by the generator', rule: '§2.1, §6: a record\'s content is its maker\'s; checked by the core alone, it passes if consistent', changedBytes: false, consistent: true, applies: (f) => bundleOf(f).record.artifactType === 'source_capture',
    mutate: (f, rng) => remade(f, (rec) => { rec.madeUp = `${rec.madeUp}; changed for the fuzz test, ${rng.int(1e6)}`; }),
    expect: (r) => assert.equal(r.verdict, 'pass') },
];

describe('the fuzz test (stop 5b, unit 5): seeded mutations, each held to the rule it breaks', () => {
  const bases = Object.entries(BASES).map(([name, rel]) => ({ name, files: readTree(path.join(ROOT, rel)) }));
  it('every base passes as it is', () => {
    for (const b of bases) assert.equal(verifyFiles(b.files, { name: b.name, pinned: MAP }).verdict, 'pass', b.name);
  });
  it(`${COUNT} mutants from seed ${SEED}, every kind the same number of times: none throws, every result keeps its form, changed bytes never pass, and each kind gives what its rule says`, { timeout: 600000 }, () => {
    const rng = rngOf(SEED);
    const baseResult = new Map(bases.map((b) => [b.name, verifyFiles(b.files, { name: b.name, pinned: MAP })]));
    const ran = new Map(KINDS.map((k) => [k.kind, 0]));
    const passed = new Map(KINDS.map((k) => [k.kind, 0]));
    for (let n = 0; n < COUNT; n++) {
      const k = KINDS[n % KINDS.length];
      const fit = bases.filter((b) => !k.applies || k.applies(b.files));
      const base = fit[rng.int(fit.length)];
      const f = k.mutate(copy(base.files), rng);
      let r;
      try {
        r = verifyFiles(f, { name: 'fuzz', pinned: MAP });
        assert.ok(VERDICTS.includes(r.verdict), `a verdict of the five: ${r.verdict}`);
        assert.equal(r.verdict, r.verdict === 'refused' ? 'refused' : verdictOf(r.checks), 'the verdict is the checks\' own');
        for (const c of r.checks) {
          assert.ok(STATUSES.includes(c.status), `${c.id}: status ${c.status}`);
          assert.ok(CODES[c.code] && CODES[c.code].statuses.includes(c.status), `${c.id}: code ${c.code} with ${c.status}`);
          assert.notEqual(c.code, 'check_threw', `${c.id} threw: ${c.reason}`);
        }
        if (k.changedBytes) assert.notEqual(r.verdict, 'pass', 'changed bytes under a checksum list not made again never pass');
        k.expect(r, baseResult.get(base.name), f);
      } catch (e) {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aeiiea-fuzz-found-'));
        for (const [p, b] of f) { fs.mkdirSync(path.dirname(path.join(dir, p)), { recursive: true }); fs.writeFileSync(path.join(dir, p), b); }
        assert.fail(`seed ${SEED}, mutant ${n}, base "${base.name}", kind "${k.kind}" (${k.rule}): ${e.message}; its files are in ${dir}, to be made a vector`);
      }
      ran.set(k.kind, ran.get(k.kind) + 1);
      if (r.verdict === 'pass') passed.set(k.kind, passed.get(k.kind) + 1);
    }
    // Every kind ran; only the consistent kinds ever passed, and the receipt's always did.
    assert.ok([...ran.values()].every((v) => v >= Math.floor(COUNT / KINDS.length)), JSON.stringify([...ran]));
    for (const k of KINDS) if (!k.consistent) assert.equal(passed.get(k.kind), 0, k.kind);
    const words = KINDS.find((k) => k.kind.startsWith('the receipt'));
    assert.equal(passed.get(words.kind), ran.get(words.kind));
  });
});
