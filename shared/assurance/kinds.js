'use strict';
// The registry of record kinds (the core sitting's step 4, stop 2; the contract spec's §2.3, gaps G1,
// G2, G5 and G6). One row per kind of record the archive holds. Every place that needs to know which
// kinds exist, or a kind's run types, reads this file: the harness's storage layer (which refuses to
// write any other kind, or a run type its kind doesn't name), the storage layout (the filename's
// prefix and its slug), the exporter's key check, the verifier's profile registry and the schemas it
// applies, and the Explorer's own key check, routes and machine spec. One test holds every remaining
// copy to it (shared/assurance/test/kinds.test.js): the published schemas, which never change, and
// the documents.
//
// A row, as the spec's §2.3 names it:
//   type            the artifactType, plain, as sealed into every record of the kind (the owner, 28 Oct:
//                   plain names; a namespace is weighed when a producer outside AEIIEA registers one);
//                   a name once used is never reused
//   live            whether the kind is on the live site (stop 4; the design session's answers 1 and 4,
//                   14 Nov): true, the harness writes it, the exporter bundles it from the store and the
//                   Explorer serves it; false, a kind the checker reads and nothing else does, until a
//                   stop takes it live. Only the checker reads every row; the writer, the exporter, the
//                   Explorer and the Readout read the live rows (LIVE_TYPES, LIVE_RUN_TYPES, isLive,
//                   isStorageKey)
//   filenamePrefix  the filename's first part (§4.2)
//   slugFrom        the body field the filename's slug comes from, or null for none (G6)
//   runTypes        the kind's own run types (§4.3; G2): the third part of every key of the kind
//   sources         each source that writes the kind, and its origin class
//   profile         the verification profile the kind is checked under, and its version; or NO_PROFILE,
//                   'none', in so many words: the kind is checked by the core alone, by design, and a
//                   record of it passes when every core check passes, its links included (the design
//                   session's answer 1, 14 Nov). A row naming a profile the checker doesn't hold is not
//                   this: its records are reported profile_missing, partial, as before
//   schemaVersions  every schema version the kind has published, each with the two schemas a record
//                   of that version is read by and its bundle carries, by the SHA-256 of their exact
//                   bytes (schemas/store.js publishes them, never edited); a record is read by the
//                   pair its own sealed schemaVersion names, and a version the list doesn't hold is
//                   refused (stop 3; F-28 step 1c). An existing version's pins never change; a new
//                   version adds its own; nothing is removed.
//   sealedKeys      the schema version from which the kind's keys are made from the record itself, and
//                   the field holding its sealed time; or null, every key by the session's rule (stop 5,
//                   the design session's answer 2, 17 Nov). From that version a record's filename is
//                   its prefix, its slug, the first 16 hex of the SHA-256 of its exact bytes and its
//                   sealed time, so the same record saved again is the same key, and check 5 rebuilds the
//                   whole name from the record's bytes; before it, the id's last part and the save's
//                   time, as the 5,016 records stored before it keep. A kind takes one at its go-live
//                   version: the not-live kinds hold none yet. Never moved back once a record is stored.
//   registered      when the kind was registered
//
// A row is never removed, and its pins never change: a change is a new version beside them (§2.3,
// rule 3; the schema-evolution gate, HOW_WE_BUILD.md §4). This file is plain data with no imports, so
// the verifier's browser copy carries it as it is (browser/build.js), and the harness and the Explorer
// read the very rows the verifier reads.

const ORIGINS = Object.freeze(['synthetic', 'organic']);

// A row's profile when its kind is checked by the core alone, by design (the design session's answer 1).
const NO_PROFILE = 'none';

const KINDS = Object.freeze([
  Object.freeze({
    type: 'symposium_session',
    live: true,
    filenamePrefix: 'symposium',
    slugFrom: 'metadata.topic',
    runTypes: Object.freeze(['runtime', 'calibration', 'canonical']),
    sources: Object.freeze({ symposium: 'synthetic' }),
    profile: Object.freeze({ name: 'symposium-session-assurance', version: '0.2.0' }),
    schemaVersions: Object.freeze({
      '1.3.0': Object.freeze({
        'envelope.schema.json': 'sha256:bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b',
        'index-line.schema.json': 'sha256:bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41',
      }),
      // From stop 5a (unit 3, G4): contractVersion and exportedAt required; the line unchanged.
      '1.4.0': Object.freeze({
        'envelope.schema.json': 'sha256:adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43',
        'index-line.schema.json': 'sha256:bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41',
      }),
    }),
    sealedKeys: Object.freeze({ fromVersion: '1.4.0', sealedAt: 'exportedAt' }),
    registered: '2026-03-13',
  }),
  Object.freeze({
    type: 'source_capture',
    live: false,
    filenamePrefix: 'source-capture',
    slugFrom: 'capturedFrom.publisher.label',
    runTypes: Object.freeze(['capture']),
    sources: Object.freeze({ agora: 'organic' }),
    profile: NO_PROFILE,
    schemaVersions: Object.freeze({
      '0.1.0': Object.freeze({
        'envelope.schema.json': 'sha256:80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec',
        'index-line.schema.json': 'sha256:e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86',
      }),
    }),
    sealedKeys: null,
    registered: '2026-11-14',
  }),
  Object.freeze({
    type: 'reading',
    live: false,
    filenamePrefix: 'reading',
    slugFrom: null,
    runTypes: Object.freeze(['reading']),
    sources: Object.freeze({ atlas: 'synthetic' }),
    profile: NO_PROFILE,
    schemaVersions: Object.freeze({
      '0.1.0': Object.freeze({
        'envelope.schema.json': 'sha256:96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2',
        'index-line.schema.json': 'sha256:2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44',
      }),
    }),
    sealedKeys: null,
    registered: '2026-11-14',
  }),
  Object.freeze({
    type: 'model_snapshot',
    live: false,
    filenamePrefix: 'model-snapshot',
    slugFrom: 'capturedFrom.repository',
    runTypes: Object.freeze(['capture']),
    sources: Object.freeze({ agora: 'organic' }),
    profile: NO_PROFILE,
    schemaVersions: Object.freeze({
      '0.1.0': Object.freeze({
        'envelope.schema.json': 'sha256:18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754',
        'index-line.schema.json': 'sha256:bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa',
      }),
    }),
    sealedKeys: null,
    registered: '2026-11-14',
  }),
]);

// Sources mapped to an origin class without a kind of their own (the spec's §2.3): known, so a record
// that names one is held to its class, but nothing of theirs is registered.
const SOURCES_WITHOUT_A_KIND = Object.freeze({ evaluation_engine: 'synthetic' });

const BY_TYPE = Object.freeze(Object.fromEntries(KINDS.map((k) => [k.type, k])));
// Every registered type, live or not: the checker's.
const TYPES = Object.freeze(KINDS.map((k) => k.type));
// The live kinds' types: the writer's, the exporter's and the Explorer's (stop 4).
const LIVE_TYPES = Object.freeze(KINDS.filter((k) => k.live === true).map((k) => k.type));

// The row for a type, or null. Only the registry's own rows: a name an object inherits
// ("constructor", "__proto__") is no kind (G31's lesson).
function kindOf(type) {
  return typeof type === 'string' && Object.prototype.hasOwnProperty.call(BY_TYPE, type) ? BY_TYPE[type] : null;
}

// A kind's run types, or an empty list for a type no row names.
function runTypesOf(type) {
  const k = kindOf(type);
  return k ? k.runTypes : Object.freeze([]);
}

function isRunType(type, runType) {
  return typeof runType === 'string' && runTypesOf(type).includes(runType);
}

// Whether a type is a live kind's: registered, and on the live site.
function isLive(type) {
  const k = kindOf(type);
  return Boolean(k && k.live === true);
}

// Whether a type's row says it is checked by the core alone, by design: its profile NO_PROFILE, in so
// many words. A row naming a profile the checker doesn't hold is not this.
function isCoreOnlyByDesign(type) {
  const k = kindOf(type);
  return Boolean(k && k.profile === NO_PROFILE);
}

// Every run type some live kind names, each once, in the rows' order: the storage keys the writer
// makes, the exporter bundles and the reconcile checker counts. A kind not live adds none.
const LIVE_RUN_TYPES = Object.freeze([...new Set(KINDS.filter((k) => k.live === true).flatMap((k) => k.runTypes))]);

// The origin class a source is held to, or null when the source is unknown (an unknown source is not
// constrained, as the harness always allowed).
function originOfSource(source) {
  if (typeof source !== 'string') return null;
  for (const k of KINDS) if (Object.prototype.hasOwnProperty.call(k.sources, source)) return k.sources[source];
  return Object.prototype.hasOwnProperty.call(SOURCES_WITHOUT_A_KIND, source) ? SOURCES_WITHOUT_A_KIND[source] : null;
}

// Every source the harness may write with its class, the live kinds' first, then those without a kind:
// the writer's source-to-origin map (symposium/src/server/storage/origin.js). A kind not live adds none
// (stop 4): its sources' classes are its own envelope's to fix, and originOfSource knows them.
const SOURCE_ORIGINS = Object.freeze(Object.assign({}, ...KINDS.filter((k) => k.live === true).map((k) => k.sources), SOURCES_WITHOUT_A_KIND));

// The storage key's four parts (shared/storage/layout.js, artifactKey): a registered type, its body
// schema's version, one of that kind's run types, and a filename. The filename's characters are the
// layout's: lowercase type names, and a filename whose ISO time keeps its T and Z.
const KEY_PARTS = /^([a-z][a-z0-9_]*)\/(\d+\.\d+\.\d+)\/([a-z][a-z0-9_]*)\/([A-Za-z0-9._-]+\.json)$/;
function keyParts(key) {
  const m = typeof key === 'string' ? KEY_PARTS.exec(key) : null;
  return m ? { artifactType: m[1], schemaVersion: m[2], runType: m[3], filename: m[4] } : null;
}
// A key of the layout contract: its type a live kind's, and its run type one its own kind names. A key
// of a kind not live is none: the writer makes none, the exporter and the Explorer take none (stop 4).
function isStorageKey(key) {
  const p = keyParts(key);
  return Boolean(p && isLive(p.artifactType) && isRunType(p.artifactType, p.runType));
}

// The body field a kind's filename slug comes from, read from a record: the text it holds; null when
// the kind names none, or the field is absent, null, false, 0 or ""; a TypeError for anything else.
// A dotted path, own members only.
function slugOf(record) {
  const k = kindOf(record && record.artifactType);
  if (!k || !k.slugFrom) return null;
  let v = record;
  for (const part of k.slugFrom.split('.')) {
    if (!v || typeof v !== 'object' || !Object.prototype.hasOwnProperty.call(v, part)) return null;
    v = v[part];
  }
  // Absent, null, false, 0 or "": no slug, so the filename takes "session". Text: the slug. Anything
  // else refuses the save, nothing stored, as the writer did before the registry (24b85490) and as the
  // contract's §4 says (vector f06: a topic that is not a string is refused, a TypeError).
  if (v === undefined || v === null || v === false || v === 0 || v === '') return null;
  if (typeof v === 'string') return v;
  throw new TypeError(`the record's ${k.slugFrom} is not text (${Array.isArray(v) ? 'an array' : typeof v}): the save is refused, nothing stored`);
}

// Which rule names a record's file, by its kind and its own sealed schemaVersion (stop 5): 'sealed' from
// the version the kind's row names in sealedKeys, with the field holding the record's sealed time;
// 'session' before it, or where the row names none; null where no kind is registered for the type, or
// the version is not X.Y.Z.
const SEMVER = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
function atOrAfter(version, from) {
  const a = SEMVER.exec(version); const b = SEMVER.exec(from);
  for (let i = 1; i <= 3; i++) if (Number(a[i]) !== Number(b[i])) return Number(a[i]) > Number(b[i]);
  return true;
}
function keyRuleOf(type, schemaVersion) {
  const k = kindOf(type);
  if (!k || typeof schemaVersion !== 'string' || !SEMVER.test(schemaVersion)) return null;
  if (k.sealedKeys && atOrAfter(schemaVersion, k.sealedKeys.fromVersion)) return { rule: 'sealed', sealedAt: k.sealedKeys.sealedAt };
  return { rule: 'session' };
}

// The filename by the sealed rule (stop 5; the design session's answer 2, 17 Nov), for a record whose
// kind and version name it (shared/assurance/kinds.js, keyRuleOf): the kind's prefix, the slug, the
// first 16 hex of the SHA-256 of the record's exact bytes, and its sealed time, as the record itself
// states it, in the exact form toISOString writes (SEALED_TIME). The same record saved again, by any
// writer at any moment, is the same name; check 5 rebuilds it from the record's bytes (verify.js checkKey), with this very function. The sealed
// time is when the record says it was made; the index line's timestamp, when the archive admitted
// it; the two are different times, and nothing reads a date from a filename.
const SEALED_TIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
function isSealedTime(value) {
  if (typeof value !== 'string' || !SEALED_TIME.test(value)) return false;
  const t = new Date(value);
  return !Number.isNaN(t.getTime()) && t.toISOString() === value;
}
function sealedFilename(topic, sealHex, sealedAt, artifactType) {
  if (typeof sealHex !== 'string' || !/^[0-9a-f]{64}$/.test(sealHex)) throw new TypeError('the seal is the 64 hex of the record\'s SHA-256');
  if (!isSealedTime(sealedAt)) throw new TypeError(`the sealed time ${JSON.stringify(sealedAt)} is not a real instant in the form 2026-11-17T09:30:00.000Z`);
  const slug = (topic || 'session').replace(/[^a-z0-9]+/gi, '-').slice(0, 40).toLowerCase();
  const kind = kindOf(artifactType);
  if (!kind) throw new TypeError(`no kind is registered for ${JSON.stringify(artifactType)}`);
  return `${kind.filenamePrefix}-${slug}-${sealHex.slice(0, 16)}-${sealedAt.replace(/[:.]/g, '')}.json`;
}

// The pinned pair a record of a kind is read by: the one its own sealed schemaVersion names in the
// kind's list, or null where the list doesn't hold that version, or the type no kind (stop 3; F-28
// step 1c). Only the list's own entries: a version an object inherits ("constructor") is none.
function schemasFor(type, schemaVersion) {
  const k = kindOf(type);
  if (!k || typeof schemaVersion !== 'string') return null;
  return Object.prototype.hasOwnProperty.call(k.schemaVersions, schemaVersion) ? k.schemaVersions[schemaVersion] : null;
}

module.exports = {
  ORIGINS, NO_PROFILE, KINDS, TYPES, LIVE_TYPES, SOURCES_WITHOUT_A_KIND, SOURCE_ORIGINS, LIVE_RUN_TYPES,
  kindOf, runTypesOf, isRunType, isLive, isCoreOnlyByDesign, originOfSource, keyParts, isStorageKey, slugOf, schemasFor, keyRuleOf, isSealedTime, sealedFilename,
};
