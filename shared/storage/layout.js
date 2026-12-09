// Storage Layout Contract v1
//
// Single source of truth for how artifacts and manifests are organized
// in storage. Both write adapters and read consumers import this module.
//
// Changes here are breaking changes — treat this like an API.
// See EXPLORER_ENGINEERING_PLAN.md §14 for the full contract specification.
//
// Path layout:
//   {artifactType}/{schemaVersion}/{runType}/{filename}.json
//   manifest/{artifactType}/YYYY-MM-DD.jsonl

const LAYOUT_VERSION = 1;

// The registry of record kinds (shared/assurance/kinds.js, the core sitting's stop 2): the kinds that
// exist, each one's filename prefix and slug, and its run types. Read here, never copied.
const KINDS = require('../assurance/kinds');

/**
 * Build a storage key for an artifact.
 * This is the relative path/key used in both local filesystem and S3.
 */
function artifactKey(artifactType, schemaVersion, runType, filename) {
  return `${artifactType}/${schemaVersion}/${runType}/${filename}`;
}

/**
 * Generate the filename for an artifact.
 * Deterministic given the same inputs (except timestamp, which is caller-provided).
 *
 * The filename prefix is the kind's own, as its registry row names it
 * (shared/assurance/kinds.js; the spec's §4.2): "symposium_session" →
 * "symposium-...". For a type no row names, it is derived as before
 * ("web_crawl_session" → "web-crawl-...", omitted → "artifact-..."), so a
 * defensive caller still gets a name; the adapters refuse to write such a
 * type anyway. The slug is the topic given: the adapters take it from the
 * body field the kind's row names (its slugFrom, G6), "session" when none.
 *
 * Backward-compatible: existing symposium_session artifacts on disk keep
 * their "symposium-..." filenames (bytes are immutable). New writes with
 * artifactType="symposium_session" still produce "symposium-..." prefixes.
 */
function artifactFilename(topic, sessionId, timestamp, artifactType) {
  const slug = (topic || 'session').replace(/[^a-z0-9]+/gi, '-').slice(0, 40).toLowerCase();
  const sessionIdHash = sessionId.split('_').pop() || sessionId.slice(-16);
  const ts = timestamp.replace(/[:.]/g, '');
  const kind = KINDS.kindOf(artifactType);
  const prefix = kind
    ? kind.filenamePrefix
    : artifactType
      ? artifactType.replace(/_session$/, '').replace(/_/g, '-')
      : 'artifact';
  return `${prefix}-${slug}-${sessionIdHash}-${ts}.json`;
}

// The filename by the sealed rule, and the sealed time's exact form: the registry's own functions
// (shared/assurance/kinds.js; moved there at stop 5a, unit 3, so the checker's check 5 rebuilds a name
// with the very function the writer names it by).
const { isSealedTime, sealedFilename } = KINDS;

// A filename the writer may store: letters, digits, dots, dashes and underscores, starting with a letter
// or a digit, ending .json, never "..", so it names one object in one folder on every store and every
// reader's disk (F2, the outside read of the write side, 16 Nov). The 5,016 stored records' names all
// are; a save whose name isn't is refused, under either rule.
function isSafeFilename(name) {
  return typeof name === 'string' && name.length <= 200 && /^[A-Za-z0-9][A-Za-z0-9._-]*\.json$/.test(name) && !name.includes('..');
}

/**
 * Build the manifest file path for a given artifact type and date.
 * Returns relative path: manifest/{artifactType}/{dateStr}.jsonl
 */
function manifestPath(artifactType, dateStr) {
  return `manifest/${artifactType}/${dateStr}.jsonl`;
}

/**
 * Build the manifest directory/prefix for listing manifest files.
 * Returns: manifest/{artifactType}/
 */
function manifestPrefix(artifactType) {
  return `manifest/${artifactType}/`;
}

// The artifact types that exist on the live site: the registry's live rows,
// in their order. The harness refuses to write any other type (symposium/
// src/server/storage/adapter.js validateEnvelope) and the Explorer refuses
// to look any other up (explorer/src/routes). Since the core sitting's stop
// 2 the list is the registry's (shared/assurance/kinds.js), where a kind is
// registered with its run types, sources, profile and schemas; this name
// stays, so every reader of it reads the registry. Since stop 4 a kind can
// be registered and not live: the checker reads it, and nothing here does.
const REGISTERED_ARTIFACT_TYPES = KINDS.LIVE_TYPES;

module.exports = {
  LAYOUT_VERSION,
  REGISTERED_ARTIFACT_TYPES,
  artifactKey,
  artifactFilename,
  sealedFilename,
  isSealedTime,
  isSafeFilename,
  manifestPath,
  manifestPrefix,
};
