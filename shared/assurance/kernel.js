'use strict';
// The kernel object of a bundle, derived (assurance/PORTABLE_BUNDLE_V0_1.md
// §4, §6.1 check 6). One deterministic function, used by the generator to
// write bundle.json and by the verifier to recompute it from the carried
// files and compare: bundle.json is a view, never a source. Nothing here
// reads the environment, the clock or the network; every value comes from
// the record bytes, the index line, the snapshot, the custody file, the
// selected profile and, from 0.2, the resolution of the record's instrument.
//
// The projection is frozen per bundle version (assurance/
// HISTORICAL_INSTRUMENTS.md §12.4): 0.1 is the function as it was made on
// 2026-10-11, kept unchanged and held to the committed proving-ground
// bundle.json; 0.2 adds the resolution. bundleVersion chooses only which
// frozen projection bundle.json is compared against, never a check.
// 0.3 (stop 4 of the core sitting, the design session's answer 3, 14 Nov) is 0.2 plus the record's own
// links, derived into bundle.json's relations, and the targets they name carried under linked/; a
// record with no links is bundled in 0.2, byte for byte as before (every debate record).

const { verdictOf } = require('./lib/result');
const { dayOfStamp } = require('./lib/datetime');
const { parseObject, decodeUtf8, said } = require('./lib/json');
const { isCoreOnlyByDesign } = require('./kinds');

const BUNDLE_VERSION = '0.2';
const BUNDLE_VERSIONS = Object.freeze(['0.1', '0.2', '0.3']);

// A record's own links (G23; the design session's answer 2, 14 Nov, revised the same day after
// Atlas/Agora's read of the shapes): `relations`, inside its sealed bytes, each `{ type, target: {
// sha256 } }`, the target named by the SHA-256 of its exact bytes, `sha256:` prefixed, nothing else in
// the target. Two types, both provenance, closed: `derivedFrom` (made from) and `partOf` (belongs to a
// larger whole); any other meaning lives in the kind's own body, versioned with its schema, and a new
// core type is a new contract version. The rule: the contract says how records point at things and how
// a checker confirms the pointer, never what a domain object looks like. The kernel derives the links
// as the record writes them; whether they are well formed is check 8's (verify.js, checkReferences).
const RELATION_TYPES = Object.freeze(['derivedFrom', 'partOf']);
const relationsOf = (record) => (record && Array.isArray(record.relations) ? JSON.parse(JSON.stringify(record.relations)) : []);
// A record carries links when it has the member and it is not an empty list: such a record is bundled
// in 0.3. An empty list and no member mean the same, no links, and either is bundled in 0.2 (the
// design session, 14 Nov, item 6). Anything else under the name (not a list) is check 8's to fail.
const carriesRelations = (record) => !!record && Object.prototype.hasOwnProperty.call(record, 'relations')
  && !(Array.isArray(record.relations) && record.relations.length === 0);
// Why a format 0.3 bundle doesn't carry a link's target, as its maker states it in bundle.json's
// `notCarried` (the design session, 14 Nov, item 5): a statement, shown as such, never checked; the link
// is not checked, never passed. A target the archive should hold and doesn't is a storage fault, the
// archive check's, never a bundle's. No reason says a target never existed (the design session, 14 Nov,
// its follow-up): a link names a fingerprint, so its target's bytes existed; a capture that kept nothing
// (a refusal, a transfer cut off) names no original, and has no link to leave out.
const NOT_CARRIED_REASONS = Object.freeze({ not_servable: 'not servable', too_large: 'too large to carry' });

// The seven identity fields of the artifact contract
// (symposium/docs/corpus/ARTIFACT_CONTRACT.md), in the contract's order.
const IDENTITY_FIELDS = Object.freeze([
  'artifactType', 'schemaVersion', 'sessionId', 'source', 'origin', 'intent', 'createdBy',
]);

// Parse the one index line. The input is the line as it sits in the
// manifest, with or without its trailing newline; anything more than one
// line is refused, and so is a line that is not a JSON object (G30) or not
// read strictly (G10: lib/json.js).
function parseIndexLine(bytes) {
  let text;
  try { text = Buffer.isBuffer(bytes) ? decodeUtf8(bytes) : String(bytes); } catch (e) { throw new Error(`the index line ${e.message}`); }
  const body = text.endsWith('\n') ? text.slice(0, -1) : text;
  if (body.trim() === '') throw new Error('the index input is empty');
  if (body.includes('\n')) throw new Error('the index input must be exactly one line');
  try { return parseObject(body); } catch (e) { throw new Error(`the index line ${e.message}`); }
}

// The UTC date of the line's timestamp, which names the day's index file: its first ten
// characters, when they and the time after them are a real day and time (G28, the core sitting,
// step 2: 2026-02-30T25:61:61Z matched the schema's pattern and named a day no calendar has).
function utcDateOf(timestamp) {
  const day = dayOfStamp(timestamp);
  if (day === null) throw new Error(`the index line's timestamp is not an ISO date-time naming a real day and time: ${JSON.stringify(timestamp)}`);
  return day;
}

// The record, read strictly as an object (G30, G10: lib/json.js); a refusal names the record.
function parseRecord(recordBytes) {
  try { return parseObject(recordBytes); } catch (e) { throw new Error(`the record ${said(e.message)}`); }
}

function indexFileName(line) {
  return `index/${utcDateOf(line.timestamp)}.line.jsonl`;
}

// The storage key as shared/storage/layout.js builds it, from the record's
// fields, the line's runType and the record file's name, with the custody
// prefix in front (empty for the corpus). null when a part is not text:
// an absent runType is not the text "undefined" (the spec's G29, the core
// sitting, step 2).
function reconstructKey({ record, runType, recordFilename, keyPrefix }) {
  const prefix = typeof keyPrefix === 'string' ? keyPrefix : '';
  const parts = [record.artifactType, record.schemaVersion, runType, recordFilename];
  if (!parts.every((p) => typeof p === 'string')) return null;
  return `${prefix}${parts.join('/')}`;
}

// What the 0.1 format fixed for each type is frozen with the type's profile, as the one derivation in
// its \`frozen\` list written with format 0.1 (the debate kind's: profiles/frozen/, the spec's Annex
// A.7; moved there from the profile's own copy at stop 3): the profile's name and version as written then, its one capability and the material
// that carried it, where the commit sits in the record, and the 0.1 projection's instrument member.
// The 0.1 projection reads that frozen description, never the profile the current verifier runs.
function frozenAsIn01(profile) {
  const held = profile && Array.isArray(profile.frozen) ? profile.frozen.filter((f) => f.bundleVersion === '0.1') : [];
  return held.length === 1 ? held[0] : null;
}

// The 0.1 projection, unchanged from 2026-10-11 except that the profile it
// reads is the frozen description above.
function deriveKernel01({ recordBytes, recordFilename, line, snapshot, custody, profile: running }) {
  if (!Buffer.isBuffer(recordBytes)) throw new TypeError('recordBytes must be a Buffer');
  const record = parseRecord(recordBytes);
  // The profile the record's type selects, as frozen in 0.1 (the caller selects it from the record's
  // own type, inside the sealed bytes).
  const profile = running && running.appliesTo === record.artifactType ? frozenAsIn01(running) : null;
  const identity = {};
  for (const f of IDENTITY_FIELDS) identity[f] = record[f] === undefined ? null : record[f];

  const assurance = {
    contentCommitment: typeof line.sha256 === 'string' && /^sha256:[0-9a-f]{64}$/.test(line.sha256),
    publisherSignature: false,
    trustedTimestamp: false,
    externalWitness: false,
    custodyIntegrity: false,
  };
  if (profile) {
    for (const cap of profile.capabilities) assurance[cap] = profile.capabilityCarried(cap, { record, snapshot });
  }

  return {
    bundleVersion: '0.1',
    record: {
      id: identity.sessionId,
      artifactType: identity.artifactType,
      schemaVersion: identity.schemaVersion,
      source: identity.source,
      origin: identity.origin,
      intent: identity.intent,
      createdBy: identity.createdBy,
      runType: line.runType === undefined ? null : line.runType,
      key: line.key === undefined ? null : line.key,
      file: `record/${recordFilename}`,
      bytes: recordBytes.length,
    },
    commitment: {
      algorithm: 'sha256',
      value: line.sha256 === undefined ? null : line.sha256,
      over: 'the exact bytes of record.file',
      carriedIn: indexFileName(line),
    },
    assurance,
    provenance: {
      producer: { source: identity.source, createdBy: identity.createdBy },
      code: {
        repository: custody && typeof custody.repository === 'string' ? custody.repository : null,
        commit: profile ? profile.locateCommit(record) : null,
        carried: false,
      },
      instrument: profile && typeof profile.instrument === 'function' ? profile.instrument({ snapshot }) : null,
      custody: { file: 'provenance/custody.json' },
    },
    relations: [],
    disclosure: typeof record.accessPolicy === 'string' ? record.accessPolicy : 'public',
    verification: {
      procedure: 'VERIFY.md',
      profile: profile ? profile.name : null,
      profileVersion: profile ? profile.version : null,
    },
  };
}

// The verdict a bundle would receive if every check that does not depend on
// the resolution passes, and its reason codes: what a bundle made under
// 0.2 is labelled with. The verifier recomputes it; it is never accepted
// as a declaration (§12.9, point 4). A record of a kind checked by the core alone, by its row's design
// (stop 4; the design session's answer 1), would receive a pass: no profile is missing.
function expectedVerdict({ profile, resolution, coreOnlyByDesign = false }) {
  if (!profile) return coreOnlyByDesign ? { verdict: 'pass', codes: [] } : { verdict: 'partial', codes: ['profile_missing'] };
  if (!resolution) return { verdict: 'pass', codes: [] };
  const results = profile.expectedResults(resolution);
  const codes = [...new Set(results.map((r) => r.code).filter((c) => c !== 'ok'))];
  return { verdict: verdictOf(results), codes };
}

// The 0.2 projection: 0.1's fields, the instrument material as resolved
// (the state, the digest the map records, whether a snapshot is carried),
// and the verdict the resolution gives when every other check passes.
function deriveKernel02({ recordBytes, recordFilename, line, snapshot, custody, profile, resolution }) {
  if (!Buffer.isBuffer(recordBytes)) throw new TypeError('recordBytes must be a Buffer');
  const record = parseRecord(recordBytes);
  const identity = {};
  for (const f of IDENTITY_FIELDS) identity[f] = record[f] === undefined ? null : record[f];

  const assurance = {
    contentCommitment: typeof line.sha256 === 'string' && /^sha256:[0-9a-f]{64}$/.test(line.sha256),
    publisherSignature: false,
    trustedTimestamp: false,
    externalWitness: false,
    custodyIntegrity: false,
  };
  if (profile) {
    for (const cap of profile.capabilities) assurance[cap] = profile.capabilityCarried(cap, { record, snapshot, resolution });
  }
  // A running profile resolves by its resolveMaterial; a frozen derivation says it did (resolves).
  const resolves = Boolean(profile && (typeof profile.resolveMaterial === 'function' || profile.resolves === true));
  const expected = expectedVerdict({ profile, resolution: resolves ? resolution : null, coreOnlyByDesign: !profile && isCoreOnlyByDesign(record.artifactType) });

  return {
    bundleVersion: '0.2',
    record: {
      id: identity.sessionId,
      artifactType: identity.artifactType,
      schemaVersion: identity.schemaVersion,
      source: identity.source,
      origin: identity.origin,
      intent: identity.intent,
      createdBy: identity.createdBy,
      runType: line.runType === undefined ? null : line.runType,
      key: line.key === undefined ? null : line.key,
      file: `record/${recordFilename}`,
      bytes: recordBytes.length,
    },
    commitment: {
      algorithm: 'sha256',
      value: line.sha256 === undefined ? null : line.sha256,
      over: 'the exact bytes of record.file',
      carriedIn: indexFileName(line),
    },
    assurance,
    provenance: {
      producer: { source: identity.source, createdBy: identity.createdBy },
      code: {
        repository: custody && typeof custody.repository === 'string' ? custody.repository : null,
        commit: profile ? profile.locateCommit(record) : null,
        carried: false,
      },
      instrument: resolves ? profile.instrument02({ snapshot, resolution }) : null,
      custody: { file: 'provenance/custody.json' },
    },
    relations: [],
    disclosure: typeof record.accessPolicy === 'string' ? record.accessPolicy : 'public',
    verification: {
      procedure: 'VERIFY.md',
      profile: profile ? profile.name : null,
      profileVersion: profile ? profile.version : null,
      verdict: expected.verdict,
      codes: expected.codes,
    },
  };
}

// deriveKernel({ bundleVersion, recordBytes, recordFilename, line, snapshot,
// custody, profile, resolution }) -> the derived object for that version,
// without the generator's own metadata (generatedAt, generatedBy, the
// verifier's name), which no carried file can yield.
// The 0.3 projection: 0.2's, every member in its place, and the record's own links as its relations.
function deriveKernel03(inputs) {
  const k = deriveKernel02(inputs);
  return { ...k, bundleVersion: '0.3', relations: relationsOf(parseRecord(inputs.recordBytes)) };
}

function deriveKernel(inputs) {
  const v = inputs.bundleVersion || BUNDLE_VERSION;
  if (v === '0.1') return deriveKernel01(inputs);
  if (v === '0.2') return deriveKernel02(inputs);
  if (v === '0.3') return deriveKernel03(inputs);
  throw new Error(`no projection for bundleVersion ${JSON.stringify(v)}`);
}

module.exports = {
  BUNDLE_VERSION, BUNDLE_VERSIONS, IDENTITY_FIELDS, RELATION_TYPES, NOT_CARRIED_REASONS, relationsOf, carriesRelations, deriveKernel03,
  parseIndexLine, utcDateOf, indexFileName, reconstructKey, deriveKernel, deriveKernel01, deriveKernel02, expectedVerdict,
};
