'use strict';
// The kinds checked by the core alone, by design (stop 4, unit 4; the design session's answers 1 and 4,
// 14 Nov): source_capture and reading, Atlas/Agora's layers 2 and 3, and model_snapshot, the owner's
// first kind, each a row in the registry of record kinds marked not live, its profile `none` in so many
// words. The checker reads them: a record of one passes when every core check passes, its links
// included, and its result says what that pass establishes (the bytes, the seal, the identity, the
// schema, the links) and what it doesn't (what the record says, about its source or anything else).
// A row that lost its profile is not this: its records stay profile_missing, partial. Each kind's own
// envelope requires the written contract's version from its first record (G4). Nothing else reads the
// three: the writer, the exporter and the Explorer refuse them (kinds.test.js). As revised the same
// day (the design session, after Atlas/Agora's read of the shapes): each kind's schema starts at 0.1.0;
// a capture names the originals it kept, a list by fingerprint, perhaps empty, its links to them
// derivedFrom; a reading links derivedFrom to the receipts it was read from, never to an original.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { buildBundle } = require('../bundle');
const { verifyFiles, CORE_CHECK_IDS } = require('../verify');
const { artifactFilename, artifactKey } = require('../../storage/layout');
const { parseMap } = require('../resolve');
const { buildChecksums, CHECKSUMS_FILE } = require('../lib/hash');
const { OUT, GLOBAL_NAME } = require('../browser/build');
const K = require('../kinds');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
// A stand-in original: the capture's own bytes come in unit 5, with the chain.
const ORIGINAL = Buffer.from('%PDF-1.4\n% a stand-in original, the bytes a capture kept\n');
const AT = '2026-10-23T05:08:08.000Z';

// A record of a kind, its seven identity fields as the kind's tools write them (RECEIPT-SHAPES.md),
// the contract's version, and a body; sealed by its index line.
function sealed(record, { runType, slug, at = AT } = {}) {
  const recordBytes = Buffer.from(JSON.stringify(record));
  const filename = artifactFilename(slug, record.sessionId, at, record.artifactType);
  const key = artifactKey(record.artifactType, record.schemaVersion, runType, filename);
  const line = { timestamp: at, artifactType: record.artifactType, runType, sessionId: record.sessionId, schemaVersion: record.schemaVersion, source: record.source, origin: record.origin, intent: record.intent, createdBy: record.createdBy, key, sha256: `sha256:${sha(recordBytes)}` };
  return { recordBytes, recordFilename: filename, indexLineBytes: Buffer.from(`${JSON.stringify(line)}\n`), snapshotBytes: null, custody: { repository: 'https://github.com/DeMEdPit/personal-lab', record: { key } }, generatedAt: '2026-11-14T12:00:00.000Z' };
}
const capture = (over = {}) => ({
  artifactType: 'source_capture', schemaVersion: '0.1.0', sessionId: `cap_1761196088000_${sha(ORIGINAL).slice(0, 8)}`, source: 'agora', origin: 'organic', intent: 'capture', createdBy: 'crawl',
  contractVersion: '0.3.0',
  capturedFrom: { publisher: { entity: 'example-public-body-1', label: 'Example County Public Schools' }, obtained: 'fetched' },
  originals: [{ sha256: `sha256:${sha(ORIGINAL)}`, size: ORIGINAL.length, detectedFormat: 'pdf' }],
  relations: [{ type: 'derivedFrom', target: { sha256: `sha256:${sha(ORIGINAL)}` } }],
  ...over,
});
const captureBundle = (over = {}) => buildBundle({ ...sealed(capture(over), { runType: 'capture', slug: 'Example County Public Schools' }), linked: new Map([[sha(ORIGINAL), ORIGINAL]]) });
const check = (files, opts = {}) => verifyFiles(files, { name: 'by-design', ...opts });
const ids = (r) => r.checks.map((c) => [c.id, c.status, c.code]);
const PASSED = [...CORE_CHECK_IDS.map((id) => [id, 'pass', 'ok']), ['profile', 'pass', 'core_by_design']];
const edit = (files, apply) => { const out = new Map(files); apply(out); out.delete(CHECKSUMS_FILE); out.set(CHECKSUMS_FILE, buildChecksums(out)); return out; };

describe('a kind checked by the core alone, by design: it passes when every core check passes', () => {
  it('a source_capture record, its original carried: format 0.3, the nine core checks and the profile check passed, that check by its one code; no profile, none missing; bundle.json says pass', () => {
    const b = captureBundle();
    assert.equal(b.bundleJson.bundleVersion, '0.3');
    assert.deepEqual([b.bundleJson.verification.profile, b.bundleJson.verification.verdict, b.bundleJson.verification.codes], [null, 'pass', []]);
    assert.match(b.files.get('VERIFY.md').toString('utf8'), /\| The verification profile \| none, by design: a `source_capture` record is checked by the nine core checks alone \|/);
    const r = check(b.files);
    assert.deepEqual(ids(r), PASSED);
    assert.equal(r.verdict, 'pass');
    assert.equal(r.profile, null); assert.equal(r.profileMissing, null);
    assert.match(r.checks.find((c) => c.id === 'profile').reason, /^a source_capture record is checked by the core alone: its kind's row in the registry of record kinds names no profile, by design/);
    assert.deepEqual(r.contract, { declared: '0.3.0', status: 'known', text: 'Contract version 0.3.0' });
    assert.match(r.checks.find((c) => c.id === 'references').reason, /the record's 1 link\(s\): 1 checked/);
  });

  it('its result says what the pass establishes (the bytes, the seal, the identity, the schema, the links) and what it doesn\'t (what the record says), and no debate kind\'s words', () => {
    const r = check(captureBundle().files);
    const line = r.established.find((t) => t.startsWith('every check a source_capture record is held to'));
    assert.ok(line, r.established.join('\n'));
    for (const w of ['the record\'s bytes and the index line that seals them', 'its identity fields and its storage key', 'its envelope and index line against its kind\'s own schemas', 'its links well formed, and each target carried the very bytes its link names']) assert.ok(line.includes(w), w);
    assert.ok(r.notEstablished.includes('that anything the record says is true, about its source or anything else: a source_capture record is checked by the core alone, by its kind\'s design, and no check reads what it says'));
    assert.ok(r.notEstablished.some((t) => t.startsWith('that every file the record\'s body names by its fingerprint') && t.endsWith('a profile\'s work, and no profile reads a source_capture record')), 'what a body names by fingerprint, linked or not, is a profile\'s to check (the design session, 14 Nov)');
    assert.ok(r.notEstablished.every((t) => !/auditor|instrument/.test(t)), 'no debate kind\'s words (G25)');
    assert.equal(r.notEstablished.length, r.notEstablishedKinds.length);
    assert.ok(r.notEstablishedKinds.every((k) => k === 'limit'), 'a pass: only the standing limits');
  });

  it('each of the three kinds: a reading drawn from a capture, and a model snapshot with no links, bundled in 0.2 as before', () => {
    const cap = captureBundle();
    const capFile = [...cap.files.keys()].find((p) => p.startsWith('record/'));
    const capBytes = cap.files.get(capFile);
    const reading = { artifactType: 'reading', schemaVersion: '0.1.0', sessionId: 'read_1763121600000_0000a001', source: 'atlas', origin: 'synthetic', intent: 'read', createdBy: 'reader', contractVersion: '0.3.0', values: [{ asStated: 'a passage, as the source states it', at: { [`sha256:${sha(capBytes)}`]: { page: 1 } } }], relations: [{ type: 'derivedFrom', target: { sha256: `sha256:${sha(capBytes)}` } }] };
    const rb = buildBundle({ ...sealed(reading, { runType: 'reading', slug: null }), linked: new Map([[sha(capBytes), capBytes]]) });
    let r = check(rb.files);
    assert.deepEqual([r.verdict, ...ids(r)], ['pass', ...PASSED]);
    assert.match(r.checks.find((c) => c.id === 'references').reason, /the record's 1 link\(s\): 1 checked/);
    const snap = { artifactType: 'model_snapshot', schemaVersion: '0.1.0', sessionId: 'msnap_1762689600000_0000a001', source: 'agora', origin: 'organic', intent: 'capture', createdBy: 'snapshot', contractVersion: '0.3.0', capturedFrom: { host: 'huggingface.co', repository: 'Qwen/Qwen3-Reranker-0.6B', revision: 'e61197ed45024b0ed8a2d74b80b4d909f1255473' } };
    const sb = buildBundle(sealed(snap, { runType: 'capture', slug: snap.capturedFrom.repository }));
    assert.equal(sb.bundleJson.bundleVersion, '0.2', 'no links: format 0.2');
    r = check(sb.files);
    assert.deepEqual([r.verdict, ...ids(r)], ['pass', ...PASSED]);
    assert.match([...sb.files.keys()].find((p) => p.startsWith('record/')), /^record\/model-snapshot-qwen-qwen3-reranker-0-6b-0000a001-2026-10-23T050808000Z\.json$/, 'the kind\'s prefix and slug (G6)');
  });

  it('a core check that fails fails it: the verdict fail, and no pass is said established', () => {
    const files = edit(captureBundle().files, (m) => m.set(`linked/${sha(ORIGINAL)}`, Buffer.from('other bytes')));
    const r = check(files);
    assert.equal(r.verdict, 'fail');
    assert.deepEqual(r.checks.find((c) => c.id === 'references').code, 'relation_target_mismatch');
    assert.deepEqual(r.checks.find((c) => c.id === 'profile').code, 'core_by_design', 'the kind is still checked by the core alone');
    assert.ok(!r.established.some((t) => t.startsWith('every check')), 'nothing said of a pass');
  });

  it('its own envelope holds its records: the contract\'s version required (G4), its own source and class, its own sessionId shape, its own type', () => {
    for (const [over, words] of [
      [{ contractVersion: undefined }, /`contractVersion` is absent/],
      [{ source: 'symposium', origin: 'synthetic' }, /source/],
      [{ origin: 'synthetic' }, /origin/],
      [{ sessionId: 'sym_1761196088000_9e69d325' }, /sessionId/],
      [{ contractVersion: 'draft 0.2' }, /contractVersion/],
      [{ originals: undefined }, /`originals` is absent/],
      [{ originals: [{ size: 1 }] }, /originals/],
      [{ relations: [{ type: 'partOf', target: { sha256: `sha256:${sha(ORIGINAL)}` } }] }, /relations/],
    ]) {
      const rec = capture(over); for (const k of Object.keys(rec)) if (rec[k] === undefined) delete rec[k];
      const r = check(buildBundle({ ...sealed(rec, { runType: 'capture', slug: 'x' }), linked: new Map([[sha(ORIGINAL), ORIGINAL]]) }).files);
      const schema = r.checks.find((c) => c.id === 'schema');
      assert.deepEqual([r.verdict, schema.status], ['fail', 'fail'], JSON.stringify(over));
      assert.match(schema.reason, words, JSON.stringify(over));
    }
    // A record whose schemaVersion its kind hasn't published is refused by the builder, as for any kind.
    assert.throws(() => buildBundle(sealed(capture({ schemaVersion: '0.2.0', relations: undefined }), { runType: 'capture', slug: 'x' })), /is not one its kind source_capture has published/);
  });

  it('a capture that kept nothing (a refusal) names no originals, has no links, and is bundled in 0.2; it passes; and a reading must link, derivedFrom only', () => {
    const refusal = capture({ originals: [], relations: [] });
    const b = buildBundle(sealed(refusal, { runType: 'capture', slug: 'Example County Public Schools' }));
    assert.equal(b.bundleJson.bundleVersion, '0.2', 'an empty list of links is no links');
    const r = check(b.files);
    assert.deepEqual([r.verdict, ...ids(r)], ['pass', ...PASSED]);
    const reading = { artifactType: 'reading', schemaVersion: '0.1.0', sessionId: 'read_1763121600000_0000a002', source: 'atlas', origin: 'synthetic', intent: 'read', createdBy: 'reader', contractVersion: '0.3.0', values: [] };
    const none = check(buildBundle(sealed(reading, { runType: 'reading', slug: null })).files);
    assert.match(none.checks.find((c) => c.id === 'schema').reason, /`relations` is absent/, 'a reading is read from something');
    const empty = check(buildBundle(sealed({ ...reading, relations: [] }, { runType: 'reading', slug: null })).files);
    assert.match(empty.checks.find((c) => c.id === 'schema').reason, /`relations`: fewer than 1 item/, 'at least one receipt (minItems 1; the design session, 14 Nov)');
    assert.equal(empty.verdict, 'fail');
    const part = { ...reading, relations: [{ type: 'partOf', target: { sha256: `sha256:${sha(ORIGINAL)}` } }] };
    const p = check(buildBundle({ ...sealed(part, { runType: 'reading', slug: null }), linked: new Map([[sha(ORIGINAL), ORIGINAL]]) }).files);
    assert.equal(p.checks.find((c) => c.id === 'schema').status, 'fail', 'a reading\'s links are derivedFrom');
  });

  it('the core-only checker gives the very checks and verdict: the core is all the kind has', () => {
    const files = captureBundle().files;
    const full = check(files); const core = check(files, { coreOnly: true });
    assert.deepEqual(ids(core), ids(full));
    assert.equal(core.verdict, full.verdict);
    assert.deepEqual([core.coreOnly, core.profileNotRun], [true, null]);
  });

  it('the browser copy gives the same result, passing and failing', () => {
    const sandbox = { TextEncoder, TextDecoder }; vm.createContext(sandbox);
    vm.runInContext(fs.readFileSync(OUT, 'utf8'), sandbox, { filename: 'aeiiea-verify.browser.js' });
    const api = sandbox[GLOBAL_NAME];
    const EXCERPT = fs.readFileSync(path.join(ROOT, 'assurance', 'fixtures', 'historical', 'commits-excerpt.json'));
    const plain = (x) => JSON.parse(JSON.stringify(x));
    const good = captureBundle().files;
    for (const files of [good, edit(good, (m) => m.set(`linked/${sha(ORIGINAL)}`, Buffer.from('other')))]) {
      assert.deepEqual(plain(api.verifyFiles(files, { name: 'b', pinned: api.parseMap(new Uint8Array(EXCERPT)) })), plain(verifyFiles(files, { name: 'b', pinned: parseMap(EXCERPT) })));
    }
  });
});

// The Durham original (stop 4, unit 5): the bytes its name says, kept byte for byte (its lines end CR
// LF), marked not text beside it, so no checkout converts them.
describe('the Durham original, G.S. 115C-242', () => {
  it('is the 7,619 bytes of the fingerprint it is named by, its CR LF line endings kept, and marked not text', () => {
    const hex = 'b87471c4abee2acf437f7d7bd20c45eb19dfa6ad5ad5ef906eaffc33e20f9157';
    const bytes = fs.readFileSync(path.join(ROOT, 'assurance', 'fixtures', 'durham', 'sha256', hex.slice(0, 2), hex));
    assert.equal(sha(bytes), hex); assert.equal(bytes.length, 7619);
    assert.ok(bytes.includes(Buffer.from('\r\n')) && !/[^\r]\n/.test(bytes.toString('latin1')), 'every line ends CR LF');
    assert.match(fs.readFileSync(path.join(ROOT, 'assurance', 'fixtures', 'durham', '.gitattributes'), 'utf8'), /^sha256\/\*\* -text$/m);
    assert.match(fs.readFileSync(path.join(ROOT, 'assurance', 'fixtures', 'conformance-sitting', '.gitattributes'), 'utf8'), /^bundles\/\*\/linked\/\* -text$/m);
  });
});

// A row that lost its profile, in a scratch copy: the source_capture row naming a profile this checker
// doesn't hold. Its records are reported profile_missing, partial, as before (the design session's
// answer 1): only `none`, in so many words, is a pass by design.
describe('a row that lost its profile stays profile_missing, partial', () => {
  let scratch;
  before(() => {
    scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'lost-profile-'));
    fs.cpSync(path.join(ROOT, 'shared'), path.join(scratch, 'shared'), { recursive: true, filter: (src) => !/(^|\/)(node_modules|test)(\/|$)/.test(path.relative(ROOT, src)) });
    const file = path.join(scratch, 'shared', 'assurance', 'kinds.js');
    const src = fs.readFileSync(file, 'utf8');
    const row = /(    type: 'source_capture',\n[\s\S]*?\n    )profile: NO_PROFILE,\n/;
    assert.ok(row.test(src), 'the row as written');
    fs.writeFileSync(file, src.replace(row, "$1profile: Object.freeze({ name: 'source-capture-assurance', version: '0.1.0' }),\n"));
  });
  after(() => { if (scratch) fs.rmSync(scratch, { recursive: true, force: true }); });
  it('the same record, bundled and checked in the scratch copy: the profile not checked, profile_missing, the verdict partial; bundle.json says so too', () => {
    const at = (f) => require(path.join(scratch, 'shared', 'assurance', f));
    assert.equal(at('kinds.js').isCoreOnlyByDesign('source_capture'), false);
    const b = at('bundle.js').buildBundle({ ...sealed(capture(), { runType: 'capture', slug: 'Example County Public Schools' }), linked: new Map([[sha(ORIGINAL), ORIGINAL]]) });
    assert.deepEqual([b.bundleJson.verification.verdict, b.bundleJson.verification.codes], ['partial', ['profile_missing']]);
    const r = at('verify.js').verifyFiles(b.files, { name: 'lost' });
    assert.deepEqual(r.checks.find((c) => c.id === 'profile'), { id: 'profile', status: 'not_checked', code: 'profile_missing', reason: 'no verification profile is registered for artifactType "source_capture"; the nine core checks ran alone' });
    assert.deepEqual(r.checks.filter((c) => c.id !== 'profile').map((c) => c.status), CORE_CHECK_IDS.map(() => 'pass'));
    assert.equal(r.verdict, 'partial');
    assert.ok(!r.established.some((t) => t.startsWith('every check')));
    // The real checker on that bundle: its row says none, so bundle.json's partial is not its derivation.
    assert.equal(check(b.files).checks.find((c) => c.id === 'projection-consistency').status, 'fail');
    assert.equal(K.isCoreOnlyByDesign('source_capture'), true, 'the real row, unchanged');
  });
});
