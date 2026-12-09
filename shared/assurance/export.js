'use strict';
// The exporter, v0.1 (IMPLEMENTATION_GATES.md step D's prerequisite; registry
// Q57, "the exporter's shape"): gathers one record's inputs from a read-only
// source, builds the bundle with the generator, verifies it in memory, and
// hands both back. Generic for every artifact type, because storage is one
// contract: find the record's index line in the day's index, fetch the
// exact bytes by the line's key, keep the custody facts of the read. The
// per-type part is the material the type's profile requires (Symposium:
// the instrument snapshot), supplied by providers the caller passes in; a
// new type adds a provider, never a change here.
//
// The source interface (the Explorer supplies one over its StorageReader):
//   source.readRecord(key)             -> { bytes: Buffer, versionId, lastModified }
//   source.readIndex(artifactType, date) -> { text, versionId, lastModified }   (NOT_FOUND when the day has no index)
//   source.locator                     -> a string naming where the bytes live, or absent
// A material provider:
//   materials['instrument/snapshot.json']({ record, line, key }) ->
//     { bytes: Buffer, note? }            carry these bytes
//     { bytes: null, omit: true, note? }  carry nothing, by design: the
//                                         verifier's resolution says why
//     { bytes: null, reason }             the material is unavailable here:
//                                         the export is refused
//
// Reads nothing itself: no file, no storage, no process value.

const path = require('node:path');
const { buildBundle } = require('./bundle');
const { verifyFiles } = require('./verify');
const { selectProfile } = require('./profiles/registry');
const { dayOfStamp } = require('./lib/datetime');

const KINDS = require('./kinds');

// The storage key's shape (the spec's §4.4), its run types every live kind's from the registry (stop 2;
// G2); with one kind live, the very pattern of 11 Oct. The exporter holds a key to more than the shape:
// its type must be a live kind's, and its run type one its own kind names (kinds.isStorageKey). A kind
// registered and not live is the checker's alone (stop 4): the store holds none of it, and no key of it
// is bundled from the store.
const KEY_SHAPE = new RegExp('^[a-z][a-z0-9_]*\\/\\d+\\.\\d+\\.\\d+\\/(' + KINDS.LIVE_RUN_TYPES.join('|') + ')\\/[A-Za-z0-9._-]+\\.json$');
const SNAPSHOT_FILE = 'instrument/snapshot.json';
// The verdicts a bundle is handed out with (§12.5).
const EXPORTABLE = Object.freeze(['pass', 'partial']);

// The day's index path, as shared/storage/layout.js manifestPath builds it
// (held equal by test, so this module stays free of imports outside itself).
function indexPathOf(artifactType, date) {
  return `manifest/${artifactType}/${date}.jsonl`;
}

function utcDateShift(date, days) {
  const d = new Date(`${date}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

// The date in a stored filename ("…-2026-10-11T151306451Z.json"), the first
// place to look for the record's index line; the line's own timestamp (the
// persist time) can fall on the next or the previous UTC day.
function dateFromFilename(filename) {
  const m = /-(\d{4}-\d{2}-\d{2})T\d{9}Z\.json$/.exec(filename);
  return m ? m[1] : null;
}

function notFound(message) {
  const err = new Error(message);
  err.code = 'NOT_FOUND';
  return err;
}

// Find the one line for `key`, verbatim. The day it was indexed on, when the caller knows it (`indexDate`,
// from the line it read: the Explorer's index, the archive check's day file) first; then the day the
// filename suggests, the day after and the day before; then, where the source can list its days
// (`listIndexDates`), every other day, newest first (stop 5a, unit 3; Codex 7). A filename's time is not
// the line's: from 1.4.0 it is the record's own sealed time, and the line may be filed days later.
async function locateIndexLine(source, { artifactType, key, hintDate, indexDate }) {
  const tried = [];
  const seen = new Set();
  const tryDate = async (date) => {
    if (!date || seen.has(date)) return null;
    seen.add(date);
    let idx;
    try {
      idx = await source.readIndex(artifactType, date);
    } catch (e) {
      if (e && e.code === 'NOT_FOUND') { tried.push(date); return null; }
      throw e;
    }
    tried.push(date);
    for (const raw of String(idx.text).split('\n')) {
      if (raw.trim() === '') continue;
      let parsed;
      try { parsed = JSON.parse(raw); } catch { continue; }
      // A row that isn't an object (a JSON null, a number, a list) names no record: passed over.
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
      if (parsed.key === key) {
        return {
          rawLine: raw, line: parsed, date, indexPath: indexPathOf(artifactType, date),
          versionId: idx.versionId === undefined ? null : idx.versionId,
          lastModified: idx.lastModified === undefined ? null : idx.lastModified,
          datesTried: tried,
        };
      }
    }
    return null;
  };
  const first = [indexDate, hintDate, hintDate && utcDateShift(hintDate, 1), hintDate && utcDateShift(hintDate, -1)];
  for (const date of first) {
    const found = await tryDate(date);
    if (found) return found;
  }
  if (typeof source.listIndexDates === 'function') {
    const listed = (await source.listIndexDates(artifactType)) || [];
    for (const date of [...listed].filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d)).sort().reverse()) {
      const found = await tryDate(date);
      if (found) return found;
    }
  }
  throw notFound(`no index line for ${key} in the day's index (dates tried: ${tried.length > 6 ? `${tried.slice(0, 6).join(', ')} and ${tried.length - 6} more` : tried.join(', ')})`);
}

// exportBundle({ source, materials, key, generatedAt?, fetchedAt?, generatorCommit?,
//   repository?, fetchedBy?, keyPrefix?, requireExportable?, pinned?, indexDate? })
//   -> { built, verification, custody }
// With requireExportable (the default) only a bundle that verifies here as
// pass or partial is handed out (HISTORICAL_INSTRUMENTS §12.5): a fail or
// unresolved one is refused with the checks that are not passing named
// (code NOT_VERIFIED), so an exporter never hands out a bundle it cannot
// stand behind; a caller that wants it anyway passes requireExportable:
// false. A partial bundle is labelled partial, with its codes, in its own
// bundle.json and VERIFY.md. `pinned` is the commit-to-snapshot map the
// generator and the verifier resolve with (default: the one shared/assurance
// was released with).
async function exportBundle(options) {
  const {
    source, materials = {}, key, generatorCommit = null, repository = null, fetchedBy = null,
    keyPrefix = '', requireExportable = true, pinned, indexDate = null,
  } = options || {};
  if (indexDate !== null && !(typeof indexDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(indexDate))) throw new TypeError(`indexDate is a day, YYYY-MM-DD: ${JSON.stringify(indexDate)}`);
  const generatedAt = options.generatedAt || new Date().toISOString();
  const fetchedAt = options.fetchedAt || generatedAt;

  if (!source || typeof source.readRecord !== 'function' || typeof source.readIndex !== 'function') {
    throw new TypeError('source must provide readRecord(key) and readIndex(artifactType, date)');
  }
  if (typeof key !== 'string' || !KEY_SHAPE.test(key) || !KINDS.isStorageKey(key)) throw new Error(`key is not a storage key of the layout contract: ${JSON.stringify(key)}`);

  const artifactType = key.split('/')[0];
  const filename = path.posix.basename(key);
  const hintDate = dateFromFilename(filename) || generatedAt.slice(0, 10);
  const found = await locateIndexLine(source, { artifactType, key, hintDate, indexDate });

  const read = await source.readRecord(key);
  if (!read || !Buffer.isBuffer(read.bytes)) throw new TypeError('source.readRecord must return the bytes as a Buffer');
  let record;
  try { record = JSON.parse(read.bytes.toString('utf8')); } catch (e) { throw new Error(`the record at ${key} is not JSON: ${e.message}`); }

  const profile = selectProfile(record.artifactType);
  const material = {};
  const notes = [];
  if (profile) {
    for (const file of profile.materials || profile.requires) {
      const provider = materials[file];
      if (typeof provider !== 'function') {
        const err = new Error(`the profile ${profile.name} requires \`${file}\` and this exporter has no provider for it`);
        err.code = 'MATERIAL_UNAVAILABLE';
        throw err;
      }
      const got = await provider({ record, line: found.line, key });
      if (got && got.bytes === null && got.omit) {
        if (typeof got.note === 'string' && got.note) notes.push(got.note);
        continue;
      }
      if (!got || !Buffer.isBuffer(got.bytes)) {
        const err = new Error(`the profile ${profile.name} requires \`${file}\` and it is not available here${got && got.reason ? `: ${got.reason}` : ''}`);
        err.code = 'MATERIAL_UNAVAILABLE';
        throw err;
      }
      material[file] = got.bytes;
      if (typeof got.note === 'string' && got.note) notes.push(got.note);
    }
  }

  // A line found in another day's file than its own date's is said so (the owner, 30 Oct): the bundle
  // carries it under its own date's name, as every bundle does, so only the custody file, the lab's
  // own word, says where it was read; the archive check counts such lines (G7).
  const own = dayOfStamp(found.line && found.line.timestamp);
  if (own && own !== found.date) notes.push(`the index line is dated ${own} and was found in the day file of ${found.date}, ${found.indexPath}; it is carried under its own date's name`);

  const custody = {
    fetchedAt,
    fetchedBy,
    record: {
      key,
      versionId: read.versionId === undefined ? null : read.versionId,
      lastModified: read.lastModified === undefined ? null : read.lastModified,
    },
    index: {
      path: found.indexPath,
      versionRead: found.versionId,
      lastModified: found.lastModified,
      datesTried: found.datesTried,
      note: 'the day\'s index is rewritten whole on every append and versioning keeps every copy; this line was taken verbatim from the version read',
    },
    keyPrefix,
    repository,
    locator: typeof source.locator === 'string' ? source.locator : null,
    notes,
  };

  const built = buildBundle({
    recordBytes: read.bytes,
    recordFilename: filename,
    indexLineBytes: Buffer.from(found.rawLine + '\n', 'utf8'),
    // v0.1 knows one material; a second (a capture's bytes) generalises the
    // generator's input to a map of carried files.
    snapshotBytes: material[SNAPSHOT_FILE] || null,
    custody,
    generatedAt,
    generatorCommit,
    pinned,
  });
  const verification = verifyFiles(built.files, { name: built.folderName, pinned });
  if (requireExportable && !EXPORTABLE.includes(verification.verdict)) {
    const failing = verification.checks.filter((c) => c.status === 'fail' || c.status === 'unresolved').map((c) => `${c.id}: ${c.reason}`);
    const err = new Error(`the bundle would not verify here (${verification.verdict}): ${failing.join('; ')}`);
    err.code = 'NOT_VERIFIED';
    err.verification = verification;
    err.built = built;
    throw err;
  }
  return { built, verification, custody };
}

module.exports = { exportBundle, locateIndexLine, indexPathOf, dateFromFilename, utcDateShift, KEY_SHAPE, EXPORTABLE };
