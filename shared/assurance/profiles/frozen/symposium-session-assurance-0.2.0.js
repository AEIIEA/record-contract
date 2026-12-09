'use strict';
// symposium-session-assurance 0.2.0, as released with bundle format 0.2 (2026-10-12): what it put in
// bundle.json, frozen (stop 3 of the core sitting; F-28 step 1b): the profile's name and version, the
// flag it carried, where it found the commit, its instrument entry, and the verdict and codes the
// instrument's resolution alone gave. Never edited: the checker's tests pin this file's bytes
// (frozen-derivations.test.js), and hold it to derive exactly what the running 0.2.0 derives. Check 6
// holds a bundle to it only where today's profile derives otherwise and this reproduces bundle.json
// exactly; the verdict is today's checks', always.
const SNAPSHOT_FILE = 'instrument/snapshot.json';

// The results the resolution alone gave under 0.2.0, by its state: the source check's status and code,
// and the instrument check's where one ran (resolve.js, outcomeOf, as it was).
const EXPECTED = Object.freeze({
  present: Object.freeze([['pass', 'ok']]),
  'absent-proven': Object.freeze([['pass', 'historical_snapshot_not_committed'], ['not_checked', 'historical_snapshot_not_committed']]),
  'commit-malformed': Object.freeze([['fail', 'commit_malformed'], ['not_checked', 'commit_malformed']]),
  'commit-unknown': Object.freeze([['not_checked', 'producer_commit_unknown'], ['not_checked', 'producer_commit_unknown']]),
  'not-covered': Object.freeze([['unresolved', 'archive_coverage_unresolved'], ['unresolved', 'archive_coverage_unresolved']]),
  'required-missing': Object.freeze([['fail', 'snapshot_missing_required'], ['not_checked', 'snapshot_missing_required']]),
  unreadable: Object.freeze([['fail', 'snapshot_unreadable'], ['not_checked', 'snapshot_unreadable']]),
  mismatch: Object.freeze([['fail', 'snapshot_mismatch'], ['not_checked', 'snapshot_mismatch']]),
  'not-expected': Object.freeze([['fail', 'snapshot_not_expected'], ['not_checked', 'snapshot_not_expected']]),
});

module.exports = Object.freeze({
  name: 'symposium-session-assurance',
  version: '0.2.0',
  appliesTo: 'symposium_session',
  bundleVersion: '0.2',
  released: '2026-10-12',
  // The instrument was resolved (commit, the verifier's map, the carried snapshot) before deriving.
  resolves: true,
  capabilities: Object.freeze(['instrumentMatch']),
  capabilityCarried(capability, { record, snapshot, resolution }) {
    if (capability === 'instrumentMatch') {
      return Boolean(resolution && resolution.state === 'present' && snapshot && snapshot.fingerprints && record && record.instrumentVersion);
    }
    return false;
  },
  locateCommit(record) {
    const c = record && record.instrumentVersion ? record.instrumentVersion.codeCommit : undefined;
    return typeof c === 'string' ? c : null;
  },
  instrument02({ snapshot, resolution }) {
    return {
      resolution: resolution ? resolution.state : null,
      snapshot: resolution ? resolution.expected : null,
      file: snapshot ? SNAPSHOT_FILE : null,
      note: snapshot && typeof snapshot.note === 'string' ? snapshot.note : null,
    };
  },
  expectedResults(resolution) {
    const e = Object.prototype.hasOwnProperty.call(EXPECTED, resolution.state) ? EXPECTED[resolution.state] : null;
    if (!e) throw new Error(`unknown resolution state ${JSON.stringify(resolution.state)}`);
    return e.map(([status, code]) => ({ status, code }));
  },
});
