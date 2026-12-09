'use strict';
// The published schemas (the redesign's fix list, U2, 2026-10-16). A bundle
// carries two schemas, schemas/envelope.schema.json and
// schemas/index-line.schema.json, and the verifier holds each copy, byte for
// byte, to the schema it applies. Before U2 it applied one pair, its own, so
// any change to either (registering a second type changes the envelope's
// list of types) would have failed every bundle already made. Now every
// schema ever published is kept in published/, named by the SHA-256 of its
// exact bytes, and never edited or removed; each profile version names the
// fingerprints it applies (its `schemas`); and the verifier selects the
// profile from the record's own artifactType, inside the sealed bytes, so a
// bundle never chooses the schema it is held to. A carried copy that is
// another published version fails like any other copy that differs. A new
// type publishes its own schemas beside these and changes no byte of them.
//
// When no profile is registered for the record's type, CORE_PINS apply: the
// pair published with the first bundle (2026-10-11), under which a type it
// does not list is reported as not registered, as it always was.

const fs = require('node:fs');
const path = require('node:path');
const { sha256Prefixed } = require('../lib/hash');

// The two schemas a bundle carries, in the order they are checked.
const ROLES = Object.freeze(['envelope.schema.json', 'index-line.schema.json']);

// Every published schema: fingerprint -> what it is and when it was
// published. Append only; its file is published/<hex>.json.
const PUBLISHED = Object.freeze({
  'sha256:bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b': Object.freeze({ role: 'envelope.schema.json', title: 'AEIIEA record envelope, v0.1', published: '2026-10-11' }),
  'sha256:bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41': Object.freeze({ role: 'index-line.schema.json', title: 'AEIIEA index line, v0.1', published: '2026-10-11' }),
  // The three kinds the checker reads and nothing else does yet (stop 4, unit 4): each kind's own pair.
  'sha256:80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec': Object.freeze({ role: 'envelope.schema.json', title: 'AEIIEA record envelope, source_capture 0.1.0', published: '2026-11-14' }),
  'sha256:e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86': Object.freeze({ role: 'index-line.schema.json', title: 'AEIIEA index line, source_capture 0.1.0', published: '2026-11-14' }),
  'sha256:96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2': Object.freeze({ role: 'envelope.schema.json', title: 'AEIIEA record envelope, reading 0.1.0', published: '2026-11-14' }),
  'sha256:2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44': Object.freeze({ role: 'index-line.schema.json', title: 'AEIIEA index line, reading 0.1.0', published: '2026-11-14' }),
  'sha256:18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754': Object.freeze({ role: 'envelope.schema.json', title: 'AEIIEA record envelope, model_snapshot 0.1.0', published: '2026-11-14' }),
  'sha256:bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa': Object.freeze({ role: 'index-line.schema.json', title: 'AEIIEA index line, model_snapshot 0.1.0', published: '2026-11-14' }),
  // The debate's 1.4.0 envelope (stop 5a, unit 3, G4): 1.3.0's, with contractVersion and exportedAt
  // required. Its line is unchanged, so 1.4.0's pair names the line published on 2026-10-11.
  'sha256:adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43': Object.freeze({ role: 'envelope.schema.json', title: 'AEIIEA record envelope, symposium_session 1.4.0', published: '2026-11-18' }),
});

const CORE_PINS = Object.freeze({
  'envelope.schema.json': 'sha256:bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b',
  'index-line.schema.json': 'sha256:bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41',
});

const FINGERPRINT = /^sha256:([0-9a-f]{64})$/;

function isPublished(fingerprint) {
  return typeof fingerprint === 'string' && Object.prototype.hasOwnProperty.call(PUBLISHED, fingerprint);
}

// The store's file for a published fingerprint, relative to this folder.
function storeFile(fingerprint) {
  const m = FINGERPRINT.exec(String(fingerprint));
  if (!m || !isPublished(fingerprint)) throw new Error(`${JSON.stringify(fingerprint)} is not a published schema`);
  return `published/${m[1]}.json`;
}

// A published schema's exact bytes, refused unless they hash to its name.
function readPublished(fingerprint) {
  const file = storeFile(fingerprint);
  const bytes = fs.readFileSync(path.join(__dirname, file));
  if (sha256Prefixed(bytes) !== fingerprint) throw new Error(`the schema store's ${file} does not hash to its name`);
  return bytes;
}

// The schemas that apply to a record (stop 3; F-28 step 1c): the pair its own sealed schemaVersion
// names in its kind's list (kinds.js), or null where the list holds no such version, which the
// verifier refuses and the exporter won't pack; CORE_PINS only where no kind is registered for its
// type. Never the profile's: the checks come from the profile, the shape from the record's own version.
function pinsFor(kind, schemaVersion) {
  if (!kind) return CORE_PINS;
  return typeof schemaVersion === 'string' && Object.prototype.hasOwnProperty.call(kind.schemaVersions, schemaVersion) ? kind.schemaVersions[schemaVersion] : null;
}

module.exports = { ROLES, PUBLISHED, CORE_PINS, isPublished, storeFile, readPublished, pinsFor };
