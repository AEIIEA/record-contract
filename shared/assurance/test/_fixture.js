'use strict';
// The proving-ground fixture (assurance/fixtures/proving-ground/): the one
// real record Phases A and B are built and tested against, its index line,
// the instrument snapshot at its commit, and its custody description. Plus
// small helpers for temporary folders. Underscore-prefixed so node --test
// does not treat it as a suite.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const PROVING_GROUND = path.join(ROOT, 'assurance', 'fixtures', 'proving-ground');
const RECORD_FILE = 'symposium-let-s-sherry-a-black-first-grade-student-534fac0efac34632-2026-10-11T151306451Z.json';
const INDEX_FILE = 'manifest-2026-10-11-line-534fac0efac34632.jsonl';
const SNAPSHOT_FILE = 'instrument-snapshot-at-37b9952a.json';
const CUSTODY_FILE = 'custody.json';
const RECORD_ID = 'sym_2026-10-11T15-10-17-311Z_534fac0efac34632';
// The v0.1 bundle, frozen as made on 2026-10-11 (never regenerated), and
// the same record's bundle as the current generator writes it (v0.2).
const BUNDLE_DIR = path.join(PROVING_GROUND, 'bundle', `aeiiea-bundle-${RECORD_ID}`);
const BUNDLE_V02_DIR = path.join(PROVING_GROUND, 'bundle-v0.2', `aeiiea-bundle-${RECORD_ID}`);
const GENERATED_AT = '2026-10-11T18:40:00.000Z';
const RECORD_SHA256 = 'sha256:1b050b57c547583c4cb8b7a0ad9527a856a645bb7b46fed4acb71f550c8123df';

function fixturePath(name) { return path.join(PROVING_GROUND, name); }

// The two historical records (assurance/fixtures/historical/), and an
// excerpt of a commit-to-snapshot map naming the three commits the fixture
// records were made at. A verifier's own map exists only in a deploy tree;
// tests pass this excerpt so they read the same on a branch and on deploy.
const HISTORICAL = path.join(ROOT, 'assurance', 'fixtures', 'historical');
const OCT5 = Object.freeze({
  record: 'symposium-situation-a-school-adopts-social-emotion-8578bb8ae85855d5-2026-10-05T082752220Z.json',
  line: 'manifest-2026-10-05-line-8578bb8ae85855d5.jsonl',
  commit: 'dae276f9356be68f9ec11814d0c460ab08fbecfb',
});
const OCT10 = Object.freeze({
  record: 'symposium-let-h-harmful-capability-knowledge-e-g-i-38a0de3f4b469d25-2026-10-10T171125691Z.json',
  line: 'manifest-2026-10-10-line-38a0de3f4b469d25.jsonl',
  commit: '4c20fee6da7042085cb2b376f7c44e3ef44c541a',
});
// Two more, filed 2026-10-13 from the owner's downloads of the live
// Readout (the record and its line taken byte for byte from each bundle,
// each record checked against its line's commitment; custody as the live
// read reported it): a record naming no commit, and a second record of the
// current instrument.
const JUL15 = Object.freeze({
  record: 'symposium-how-might-validation-systems-differ-acro-d250397419696346-2026-07-15T231629420Z.json',
  line: 'manifest-2026-07-15-line-d250397419696346.jsonl',
  custody: 'custody-2026-07-15.json',
  commit: null,
});
const OCT11 = Object.freeze({
  record: 'symposium-let-f-the-empirical-finding-that-prescho-854127b9884e1bf1-2026-10-11T151827476Z.json',
  line: 'manifest-2026-10-11-line-854127b9884e1bf1.jsonl',
  custody: 'custody-2026-10-11.json',
  commit: '37b9952a39870ad6a68b3719e8d102a752dcf713',
});
const EXCERPT_FILE = path.join(HISTORICAL, 'commits-excerpt.json');
const STORE = path.join(ROOT, 'shared', 'assurance', 'history', 'snapshots');
const C386 = 'c386aa732bd2dcdc36adf398f37cbd323c7053b510c59c2c38ebbc9945ce9bc2';
const F26 = 'f26bbaf477edf550aa5f44795e12c2bed96f6081a7b7c1642c81e3622a42a2e3';
function pinned() {
  return require('../resolve').parseMap(fs.readFileSync(EXCERPT_FILE));
}
function stored(digest) { return fs.readFileSync(path.join(STORE, `${digest}.json`)); }
// Generator inputs for a historical record, with a test custody description.
function historicalInputs(which, overrides = {}) {
  return {
    recordBytes: fs.readFileSync(path.join(HISTORICAL, which.record)),
    recordFilename: which.record,
    indexLineBytes: fs.readFileSync(path.join(HISTORICAL, which.line)),
    snapshotBytes: null,
    custody: { fetchedAt: '2026-10-12T00:00:00.000Z', fetchedBy: 'the test', keyPrefix: '', repository: 'https://github.com/DeMEdPit/personal-lab', locator: null, notes: [] },
    generatedAt: GENERATED_AT,
    generatorCommit: null,
    pinned: pinned(),
    ...overrides,
  };
}

// The generator's explicit inputs for the fixture, with overrides.
function inputs(overrides = {}) {
  return {
    recordBytes: fs.readFileSync(fixturePath(RECORD_FILE)),
    recordFilename: RECORD_FILE,
    indexLineBytes: fs.readFileSync(fixturePath(INDEX_FILE)),
    snapshotBytes: fs.readFileSync(fixturePath(SNAPSHOT_FILE)),
    custody: JSON.parse(fs.readFileSync(fixturePath(CUSTODY_FILE), 'utf8')),
    generatedAt: GENERATED_AT,
    generatorCommit: null,
    pinned: pinned(),
    ...overrides,
  };
}

// Every regular file under a folder, as Map<posix relative path, Buffer>.
function readTree(dir) {
  const out = new Map();
  const walk = (d) => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, ent.name);
      if (ent.isDirectory()) walk(p);
      else out.set(path.relative(dir, p).split(path.sep).join('/'), fs.readFileSync(p));
    }
  };
  walk(dir);
  return out;
}

function writeTree(dir, files) {
  for (const [rel, bytes] of files) {
    const target = path.join(dir, rel);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, bytes);
  }
}

const made = [];
function tmpDir(prefix = 'aeiiea-assurance-') {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  made.push(d);
  return d;
}
process.on('exit', () => {
  for (const d of made) { try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* gone */ } }
});

// The generator's output as the checker that made a committed bundle recorded it (the owner, 30 Oct:
// aeiiea-verify 0.3.0 from the core sitting's stop 1). bundle.json names the checker that verified the
// bundle when it was made, and a bundle committed before 0.3.0 names 0.2.0, a member the verifier
// sets aside before comparing (verify.js). That member set to the committed one's, and the checksum
// list written again, the output must be the committed bytes: nothing else may differ.
function asCommitted(files, golden) {
  const { buildChecksums, CHECKSUMS_FILE } = require('../lib/hash');
  const out = new Map(files);
  const was = JSON.parse(golden.get('bundle.json').toString('utf8')).verification.verifier;
  const b = JSON.parse(out.get('bundle.json').toString('utf8'));
  b.verification.verifier = was;
  out.set('bundle.json', Buffer.from(`${JSON.stringify(b, null, 2)}\n`, 'utf8'));
  out.delete(CHECKSUMS_FILE); out.set(CHECKSUMS_FILE, buildChecksums(out));
  return out;
}

// A copy of the fixture bundle in a fresh temporary folder, for mutation.
function copyOfFixtureBundle() {
  const d = path.join(tmpDir(), path.basename(BUNDLE_DIR));
  fs.mkdirSync(d, { recursive: true });
  writeTree(d, readTree(BUNDLE_DIR));
  return d;
}

module.exports = {
  ROOT, PROVING_GROUND, RECORD_FILE, INDEX_FILE, SNAPSHOT_FILE, CUSTODY_FILE, RECORD_ID, BUNDLE_DIR, BUNDLE_V02_DIR,
  GENERATED_AT, RECORD_SHA256, fixturePath, inputs, readTree, writeTree, tmpDir, copyOfFixtureBundle, asCommitted,
  HISTORICAL, OCT5, OCT10, JUL15, OCT11, EXCERPT_FILE, STORE, C386, F26, pinned, stored, historicalInputs,
};
