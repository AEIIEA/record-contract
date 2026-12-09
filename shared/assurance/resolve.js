'use strict';
// Which instrument a record was made with (assurance/HISTORICAL_INSTRUMENTS.md
// §3, §12.1 to §12.3). A record names the code commit that made it; the
// verifier carries a pinned commit-to-snapshot map
// (shared/assurance/history/commits.json, which promote.sh writes into each
// promotion commit on deploy, and only there); the map says whether that
// commit had an instrument snapshot and, if it did, the snapshot's SHA-256;
// the bundle carries the snapshot's bytes or does not. resolve() compares
// the three and names exactly one state; outcomeOf() turns the state into
// the result of the `source` check and says whether the instrument and
// invariants checks may run. No timestamp enters any step.
//
// resolve() and outcomeOf() are pure. loadPinnedMap() reads one file beside
// this module and nothing else: no network, no Git, no environment. A
// verifier taken from a working branch carries no map, and reports every
// record with a commit as unresolved; one taken from a deploy commit
// resolves every commit that deploy's history reaches.

const fs = require('node:fs');
const path = require('node:path');
const { sha256Hex } = require('./lib/hash');
const { pass, passAs, fail, notChecked, unresolved } = require('./lib/result');
const { parseObject, said } = require('./lib/json');

const PINNED_MAP_FILE = path.join(__dirname, 'history', 'commits.json');
const MAP_VERSION = '0.1';
const SNAPSHOT_PATH = 'symposium/src/instrument-fingerprints.json';
const HEX40 = /^[0-9a-f]{40}$/;
const HEX64 = /^[0-9a-f]{64}$/;

const STATES = Object.freeze([
  'present', 'absent-proven', 'commit-unknown', 'commit-malformed', 'not-covered',
  'required-missing', 'unreadable', 'mismatch', 'not-expected',
]);

const short = (h) => (typeof h === 'string' ? h.slice(0, 8) : String(h));

// The map as scripts/assurance-history.js writes it, or the reason it is
// not one, with the SHA-256 of the exact bytes read (`digest`), so a result
// can say which map it was resolved with. Anything malformed is refused
// whole: a map that is partly right resolves nothing.
function parseMap(bytes) {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(String(bytes), 'utf8');
  const r = parseMapBody(buf);
  return { ...r, digest: sha256Hex(buf) };
}
function parseMapBody(bytes) {
  let m;
  try { m = JSON.parse(bytes.toString('utf8')); } catch (e) { return { map: null, error: `does not parse: ${e.message}` }; }
  if (!m || typeof m !== 'object' || Array.isArray(m)) return { map: null, error: 'is not an object' };
  if (m.mapVersion !== MAP_VERSION) return { map: null, error: `has mapVersion ${JSON.stringify(m.mapVersion)}; this verifier reads ${MAP_VERSION}` };
  if (m.path !== SNAPSHOT_PATH) return { map: null, error: `maps ${JSON.stringify(m.path)}, not ${SNAPSHOT_PATH}` };
  const heads = m.scope && m.scope.heads;
  if (!Array.isArray(heads) || heads.length === 0 || !heads.every((h) => HEX40.test(h))) return { map: null, error: 'has no scope.heads of full commit hashes' };
  if (!m.commits || typeof m.commits !== 'object' || Array.isArray(m.commits)) return { map: null, error: 'has no commits object' };
  for (const [c, v] of Object.entries(m.commits)) {
    if (!HEX40.test(c)) return { map: null, error: `names ${JSON.stringify(c)}, not a full commit hash` };
    if (v !== 'absent' && !(typeof v === 'string' && HEX64.test(v))) return { map: null, error: `maps ${short(c)} to ${JSON.stringify(v)}, neither a SHA-256 nor "absent"` };
  }
  return { map: m, error: null };
}

// The map this verifier was released with: { map, error }, error 'absent'
// when it carries none (a verifier taken from a working branch).
function loadPinnedMap(file = PINNED_MAP_FILE) {
  let bytes;
  try { bytes = fs.readFileSync(file); } catch { return { map: null, error: 'absent' }; }
  return parseMap(bytes);
}

// resolve({ commit, pinned, snapshotBytes }) -> { state, commit, expected,
// carried, reason }. `commit` is the record's value exactly as it stands
// (the profile reads it; undefined when the field is absent); `pinned` is
// loadPinnedMap()'s result; `snapshotBytes` is the carried
// instrument/snapshot.json, or null when the bundle carries none.
//
// The commit contract (the outside reader's code read, F-01): the producer
// has written the field in every record since the instrument layer began
// (2026-02-25), as a full commit or as null when it did not know. null is a
// disclosed gap: commit-unknown, at most partial, and only with no snapshot
// carried, since nothing could tie one to the record. Anything else, the
// field absent, a number, an object, a short or uppercase string, is
// commit-malformed: a failure, never a gap.
function resolve({ commit, pinned, snapshotBytes }) {
  const carried = snapshotBytes == null ? null : sha256Hex(snapshotBytes);
  const out = (state, expected, reason) => ({ state, commit: typeof commit === 'string' ? commit : null, expected, carried, reason });

  if (commit === null) {
    if (carried) return out('not-expected', null, `the record names no code commit, so no instrument snapshot can be tied to it, and the bundle carries one (${short(carried)})`);
    return out('commit-unknown', null, 'the record names no code commit');
  }
  if (commit === undefined) return out('commit-malformed', null, 'the record carries no code commit field (instrumentVersion.codeCommit); its producer has written one, a commit or null, in every record since 2026-02-25');
  if (!(typeof commit === 'string' && HEX40.test(commit))) return out('commit-malformed', null, `the record's code commit is ${JSON.stringify(commit)}: neither 40 lowercase hexadecimal characters nor null`);
  const map = pinned && pinned.map;
  if (!map) {
    const why = !pinned || pinned.error === 'absent'
      ? 'this verifier carries no commit-to-snapshot map (one is written into each deploy commit; a verifier taken from a working branch has none)'
      : `this verifier's commit-to-snapshot map ${pinned.error}`;
    return out('not-covered', null, why);
  }
  if (!Object.prototype.hasOwnProperty.call(map.commits, commit)) {
    return out('not-covered', null, `commit ${short(commit)} is not in this verifier's commit-to-snapshot map, which covers the history of ${map.scope.heads.map(short).join(' and ')}`);
  }
  const expected = map.commits[commit];
  if (expected === 'absent') {
    if (carried) return out('not-expected', 'absent', `the history shows no instrument snapshot at commit ${short(commit)}, and the bundle carries one (${short(carried)})`);
    return out('absent-proven', 'absent', `the history shows no instrument snapshot at commit ${short(commit)}: the file did not exist there`);
  }
  if (!carried) return out('required-missing', expected, `commit ${short(commit)} had instrument snapshot ${short(expected)}, and the bundle does not carry it`);
  try { parseObject(snapshotBytes); } catch (e) {
    return out('unreadable', expected, `the carried instrument snapshot ${said(e.message)}`);
  }
  if (carried !== expected) return out('mismatch', expected, `the carried instrument snapshot is ${short(carried)}; commit ${short(commit)} had ${short(expected)}`);
  return out('present', expected, `the carried instrument snapshot is ${short(expected)}, exactly the one committed at ${short(commit)}`);
}

// The `source` check's result for a resolution, and the result the
// instrument and invariants checks take instead of running (null: they run
// against the carried snapshot). The table of §12.3, one row per state.
function outcomeOf(resolution) {
  const r = resolution;
  const detail = { state: r.state, commit: r.commit, expected: r.expected, carried: r.carried };
  switch (r.state) {
    case 'present':
      return { source: pass(r.reason, detail), material: null };
    case 'absent-proven':
      return {
        source: passAs('historical_snapshot_not_committed', r.reason, detail),
        material: notChecked('historical_snapshot_not_committed', `not checked: ${r.reason}, so there is no instrument to compare against`),
      };
    case 'commit-malformed':
      return {
        source: fail('commit_malformed', r.reason, detail),
        material: notChecked('commit_malformed', 'not checked: the record\'s code commit is malformed, so its instrument cannot be identified'),
      };
    case 'commit-unknown':
      return {
        source: notChecked('producer_commit_unknown', `${r.reason}; attribution to code could not be established`, detail),
        material: notChecked('producer_commit_unknown', 'not checked: the record does not name the code that made it, so its instrument cannot be identified'),
      };
    case 'not-covered':
      return {
        source: unresolved('archive_coverage_unresolved', r.reason, detail),
        material: unresolved('archive_coverage_unresolved', 'unresolved: which instrument applies to this record could not be determined'),
      };
    case 'required-missing':
      return { source: fail('snapshot_missing_required', r.reason, detail), material: notChecked('snapshot_missing_required', 'not checked: the instrument snapshot the record requires is not carried') };
    case 'unreadable':
      return { source: fail('snapshot_unreadable', r.reason, detail), material: notChecked('snapshot_unreadable', 'not checked: the carried instrument snapshot does not parse') };
    case 'mismatch':
      return { source: fail('snapshot_mismatch', r.reason, detail), material: notChecked('snapshot_mismatch', 'not checked: the carried instrument snapshot is not the record\'s') };
    case 'not-expected':
      return { source: fail('snapshot_not_expected', r.reason, detail), material: notChecked('snapshot_not_expected', 'not checked: the bundle carries a snapshot for code that had none') };
    default:
      throw new Error(`unknown resolution state ${JSON.stringify(r.state)}`);
  }
}

module.exports = { STATES, MAP_VERSION, SNAPSHOT_PATH, PINNED_MAP_FILE, parseMap, loadPinnedMap, resolve, outcomeOf };
