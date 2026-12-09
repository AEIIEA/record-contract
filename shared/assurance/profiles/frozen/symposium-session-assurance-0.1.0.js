'use strict';
// symposium-session-assurance 0.1.0, as released with bundle format 0.1 (2026-10-11): what it put in
// bundle.json, frozen (stop 3 of the core sitting; F-28 step 1b). Moved here unchanged from the
// running profile's own copy (AS_IN_0_1, kept since 2026-10-12, when 0.2.0 came in). Never edited: the
// checker's tests pin this file's bytes (frozen-derivations.test.js). A bundle of format 0.1 is held to
// this derivation by check 6; the verdict is today's checks'.
const SNAPSHOT_FILE = 'instrument/snapshot.json';

module.exports = Object.freeze({
  name: 'symposium-session-assurance',
  version: '0.1.0',
  appliesTo: 'symposium_session',
  bundleVersion: '0.1',
  released: '2026-10-11',
  requires: Object.freeze([SNAPSHOT_FILE]),
  capabilities: Object.freeze(['instrumentMatch']),
  capabilityCarried(capability, { record, snapshot }) {
    return capability === 'instrumentMatch' && Boolean(snapshot && snapshot.fingerprints && record && record.instrumentVersion);
  },
  locateCommit(record) {
    const c = record && record.instrumentVersion ? record.instrumentVersion.codeCommit : undefined;
    return typeof c === 'string' ? c : null;
  },
  instrument({ snapshot }) {
    return { file: SNAPSHOT_FILE, note: snapshot && typeof snapshot.note === 'string' ? snapshot.note : null };
  },
});
