'use strict';
// The profile registry: artifact type -> verification profile, with the
// versions this verifier supports and the one it runs. The selection is
// made from the record's artifactType, which sits inside the sealed bytes;
// bundle.json may declare a profile and version for readers, and the
// projection-consistency check confirms the declaration against this
// selection, so an edited bundle.json can never choose a weaker or
// different profile (the outside reader's implementation caution,
// 2026-10-11). Adding a type adds an entry here and a profile module; the
// core engine does not change.

//
// Since the core sitting's stop 2 the types and the profile each runs come
// from the registry of record kinds (../kinds.js), the rows the harness and
// the Explorer read: a kind's row names its profile and version; this file
// names the profile modules the verifier implements. A row whose profile
// this verifier doesn't implement, or implements at another version, or for
// another type, gets no entry, so its records fall to the core's pins and
// are reported as not registered, never checked under a profile that
// doesn't match (kinds.test.js holds every row to its module). A row whose
// profile is NO_PROFILE gets none either: its kind is checked by the core
// alone, by design (stop 4; the design session's answer 1), and the verifier
// reads that from the row itself (verify.js), never from a missing entry here.

const { KINDS, NO_PROFILE } = require('../kinds');
const symposiumSession = require('./symposium-session-assurance');

// The profile modules this verifier implements, by name.
const MODULES = Object.freeze({ [symposiumSession.name]: symposiumSession });

const PROFILE_REGISTRY = Object.freeze(Object.fromEntries(KINDS
  .filter((k) => k.profile !== NO_PROFILE)
  .map((k) => [k, Object.prototype.hasOwnProperty.call(MODULES, k.profile.name) ? MODULES[k.profile.name] : null])
  .filter(([k, m]) => m && m.appliesTo === k.type && m.version === k.profile.version)
  .map(([k, m]) => [k.type, Object.freeze({
    name: m.name,
    current: m.version,
    versions: Object.freeze({ [m.version]: m }),
  })])));

// The profile this verifier runs for a type, or null when no profile is
// registered for it (the core still runs; the profile is reported missing).
// Only the registry's own entries: a type named like an Object property
// ("constructor", "__proto__", "toString") is unregistered, never a crash.
function selectProfile(artifactType) {
  const entry = typeof artifactType === 'string' && Object.prototype.hasOwnProperty.call(PROFILE_REGISTRY, artifactType)
    ? PROFILE_REGISTRY[artifactType]
    : undefined;
  return entry ? entry.versions[entry.current] : null;
}

module.exports = { PROFILE_REGISTRY, MODULES, selectProfile };
