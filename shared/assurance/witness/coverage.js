'use strict';
// The record-to-witness chain (the witness, Stage 3 step 4, the
// specification's §3, "record covered"): from one record's bytes and its
// verified index line, through the archive's index file for that type and
// day as it was witnessed, to the inventory the timestamp covers. Bytes
// in, a result out; no file, no network, no clock; the same in Node and in
// a page. The archive path is derived from the line's fields by the
// storage contract (shared/storage/layout.js, manifestPath), never from
// the bundle's own naming of the line (index/<date>.line.jsonl). The
// witnessed version of the index file is given to this module by whoever
// fetched it, with the version it was fetched at; this module never
// substitutes a current file for the witnessed one, and says so by name
// when none was given. Four outcomes short of coverage, told apart: not
// covered by this witness (the path not listed; the line absent from the
// witnessed file), refused (a digest, a version or a form that does not
// hold), not checked (the witnessed file not available). Nothing here
// infers when a record was made.
const { sha256Hex } = require('../lib/hash');
const { parseIndexLine, utcDateOf } = require('../kernel');
const { parseSnapshot, listsManifest, manifestHasLine } = require('./snapshot');

const ARTIFACT_TYPE = /^[a-z][a-z0-9_]*$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;

// The storage contract's name for one day's index file; held equal to
// shared/storage/layout.js's manifestPath by test.
function archivePath(artifactType, date) { return `manifest/${artifactType}/${date}.jsonl`; }

// The steps, in order; each ends as ok, refused, not_covered or
// not_checked, and a step never reached is not_checked, never a pass.
const STEP_CODES = Object.freeze(['line_parsed', 'record_digest', 'archive_path', 'inventory_parsed', 'path_listed', 'manifest_available', 'manifest_version', 'manifest_digest', 'line_present']);

const toBuffer = (v) => (Buffer.isBuffer(v) ? v : v instanceof Uint8Array ? Buffer.from(v.buffer, v.byteOffset, v.byteLength) : typeof v === 'string' ? Buffer.from(v, 'utf8') : null);

// coverage({ record, line, inventory, manifest?, manifestVersion?, unavailable? })
//   -> { outcome: 'covered' | 'not_covered' | 'not_checked' | 'refused', code, steps, path, versionId, line, digests }
// record: the record's bytes; line: the index line (bytes or text, with
// or without its newline); inventory: the snapshot's bytes or text;
// manifest: the witnessed index file's bytes, or absent; manifestVersion:
// the version the file was fetched at; unavailable: why no file was
// given, in words, when it was not.
function coverage({ record, line, inventory, manifest, manifestVersion, unavailable } = {}) {
  const steps = [];
  const facts = { path: null, versionId: null, line: null, digests: { record: null, inventory: null, listed: null, manifest: null } };
  const ok = (code, detail) => { steps.push({ code, status: 'ok', detail }); };
  // The chain ends at one step with one status; every later step is not checked.
  const end = (outcome, code, stepCode, status, detail) => {
    if (stepCode) steps.push({ code: stepCode, status, detail });
    const present = new Set(steps.map((s) => s.code));
    for (const c of STEP_CODES) if (!present.has(c)) steps.push({ code: c, status: 'not_checked', detail: 'not checked: an earlier step ended the chain' });
    steps.sort((a, b) => STEP_CODES.indexOf(a.code) - STEP_CODES.indexOf(b.code));
    return { outcome, code, steps, ...facts };
  };
  const refuse = (stepCode, code, detail) => end('refused', code, stepCode, 'refused', detail);

  // 1. The index line, read as the bundle's reader reads it, its fields checked. An input not given, or a
  // file named and not there, is refused at its own step (stop 5b's outside read; the design session, 22
  // Nov): the line here, the record at step 2, the inventory at step 4; the day file is not checked (6).
  const lineBytes = toBuffer(line);
  const recordBytes = toBuffer(record);
  if (!lineBytes) return refuse('line_parsed', 'line_malformed', 'the index line was not given, or the file named is not there');
  let parsed;
  try { parsed = parseIndexLine(lineBytes); } catch (e) { return refuse('line_parsed', 'line_malformed', `the index line does not parse: ${e.message}`); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return refuse('line_parsed', 'line_malformed', 'the index line is not an object');
  if (typeof parsed.artifactType !== 'string' || !ARTIFACT_TYPE.test(parsed.artifactType)) return refuse('line_parsed', 'line_malformed', 'the index line names no artifact type');
  let date;
  try { date = utcDateOf(parsed.timestamp); } catch (e) { return refuse('line_parsed', 'line_malformed', e.message); }
  if (typeof parsed.sha256 !== 'string' || !DIGEST.test(parsed.sha256)) return refuse('line_parsed', 'line_malformed', 'the index line names no digest');
  if (typeof parsed.key !== 'string' || !parsed.key) return refuse('line_parsed', 'line_malformed', 'the index line names no key');
  facts.line = { artifactType: parsed.artifactType, date, key: parsed.key, sha256: parsed.sha256 };
  ok('line_parsed', `${parsed.artifactType}, ${date}, ${parsed.key}`);

  // 2. The record's bytes are the ones the line names.
  if (!recordBytes) return refuse('record_digest', 'record_digest_mismatch', 'the record was not given, or the file named is not there: no bytes hash to the line\'s digest');
  facts.digests.record = `sha256:${sha256Hex(recordBytes)}`;
  if (facts.digests.record !== parsed.sha256) return refuse('record_digest', 'record_digest_mismatch', `the record's bytes hash to ${facts.digests.record}, not the line's ${parsed.sha256}`);
  ok('record_digest', facts.digests.record);

  // 3. The archive's name for the day's index file, by the storage contract.
  facts.path = archivePath(parsed.artifactType, date);
  ok('archive_path', facts.path);

  // 4. The inventory, read strictly.
  const inventoryBytes = toBuffer(inventory);
  if (!inventoryBytes) return refuse('inventory_parsed', 'inventory_malformed', 'the inventory was not given, or the file named is not there');
  let snap;
  try { snap = parseSnapshot(inventoryBytes); } catch (e) { return refuse('inventory_parsed', 'inventory_malformed', `the inventory does not parse: ${e.message}`); }
  facts.digests.inventory = snap.digest;
  ok('inventory_parsed', `${snap.manifests} index files, ${snap.digest}`);

  // 5. The path is listed, or this witness does not cover the record.
  const entry = snap.lines.find((l) => l.path === facts.path);
  if (!entry) return end('not_covered', 'path_not_listed', 'path_listed', 'not_covered', `the witnessed inventory lists no index file at ${facts.path}`);
  facts.versionId = entry.versionId;
  facts.digests.listed = `sha256:${entry.sha256}`;
  ok('path_listed', `listed at version ${entry.versionId}, ${facts.digests.listed}`);

  // 6. The witnessed file was given, or the check cannot go on.
  const manifestBytes = manifest === undefined || manifest === null ? null : toBuffer(manifest);
  if (!manifestBytes) return end('not_checked', 'manifest_unavailable', 'manifest_available', 'not_checked', `the index file as witnessed was not available: ${typeof unavailable === 'string' && unavailable ? unavailable : 'not given'}`);
  ok('manifest_available', `${manifestBytes.length} bytes`);

  // 7. The version it was fetched at is the version the inventory names.
  if (typeof manifestVersion !== 'string' || manifestVersion !== entry.versionId) return refuse('manifest_version', 'manifest_version_mismatch', `the file given is version ${manifestVersion === undefined ? 'unknown' : JSON.stringify(manifestVersion)}, not the witnessed ${entry.versionId}`);
  ok('manifest_version', entry.versionId);

  // 8. Its bytes hash to what the inventory lists.
  facts.digests.manifest = `sha256:${sha256Hex(manifestBytes)}`;
  const listed = listsManifest(snap, facts.path, manifestBytes);
  if (!listed.listed) return refuse('manifest_digest', 'manifest_digest_mismatch', `${listed.reason}: the file given hashes to ${facts.digests.manifest}, the inventory lists ${facts.digests.listed}`);
  ok('manifest_digest', facts.digests.manifest);

  // 9. The record's line is a line of that file, byte for byte.
  const needle = lineBytes[lineBytes.length - 1] === 0x0a ? lineBytes.subarray(0, lineBytes.length - 1) : lineBytes;
  let has;
  try { has = manifestHasLine(manifestBytes, needle); } catch (e) { return refuse('line_present', 'line_malformed', e.message); }
  if (has.present) { ok('line_present', 'the record\'s index line is a line of the witnessed file, byte for byte'); return end('covered', 'covered', null); }
  if (has.reason) return refuse('line_present', 'manifest_incomplete', has.reason);
  return end('not_covered', 'line_absent', 'line_present', 'not_covered', 'the record\'s index line is not a line of the index file as witnessed');
}

module.exports = { coverage, archivePath, STEP_CODES };
