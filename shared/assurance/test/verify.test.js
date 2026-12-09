'use strict';
// Phase B, the verifier (IMPLEMENTATION_GATES.md step B; PORTABLE_BUNDLE_V0_1.md
// §6, §7): the fixture passes with the D-029 note; every failure case of §7
// fails with its exact message from a mutated copy; an edited bundle.json is
// caught by projection-consistency and a false flag by claims; a label in
// bundle.json cannot pick another profile; non-participating models are
// ignored; zero network; the hand procedure and the tool agree; the core
// runs alone for an unknown type; the verdict rule; the command's exits.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const dns = require('node:dns');
const tls = require('node:tls');
const F = require('./_fixture');
const { verifyBundle: verifyBundleWith, verdictOf, CORE_CHECK_IDS } = require('../verify');
// Every verification here uses the committed map excerpt unless a test
// names another, so the suite reads the same on a branch (where the
// verifier carries no map) and in a deploy tree (where it carries its own).
const verifyBundle = (dir, options = {}) => verifyBundleWith(dir, { pinned: F.pinned(), ...options });
// A map in which the proving ground's commit had exactly the snapshot a
// mutated copy carries: the instrument comparison itself, as it would run
// had that snapshot been the one committed with the record's code.
const PG_COMMIT = '37b9952a39870ad6a68b3719e8d102a752dcf713';
function pinnedFor(dir) {
  const m = JSON.parse(fs.readFileSync(F.EXCERPT_FILE, 'utf8'));
  m.commits[PG_COMMIT] = require('../lib/hash').sha256Hex(fs.readFileSync(path.join(dir, 'instrument', 'snapshot.json')));
  return require('../resolve').parseMap(Buffer.from(JSON.stringify(m)));
}
const { buildBundle, writeBundle } = require('../bundle');
const { buildChecksums, sha256Prefixed, CHECKSUMS_FILE } = require('../lib/hash');
const { parseIndexLine, IDENTITY_FIELDS } = require('../kernel');
const { CODES } = require('../lib/result');
const { selectProfile } = require('../profiles/registry');

const BIN = path.join(__dirname, '..', 'bin', 'aeiiea-verify.js');
const SRC_DIR = path.join(__dirname, '..');
const EXPECTED_OUTPUT = path.join(F.PROVING_GROUND, 'verify-output.json');
const byId = (r, id) => r.checks.find((c) => c.id === id);
const PROFILE_CHECK_IDS = ['source', 'instrument', 'run', 'invariants'];

// ---- helpers for mutated copies ------------------------------------------------

function regenChecksums(dir) {
  const files = F.readTree(dir);
  files.delete(CHECKSUMS_FILE);
  fs.writeFileSync(path.join(dir, CHECKSUMS_FILE), buildChecksums(files));
}
function editJson(file, fn) {
  const obj = JSON.parse(fs.readFileSync(file, 'utf8'));
  fn(obj);
  fs.writeFileSync(file, JSON.stringify(obj, null, 2) + '\n');
}
function changeOneByte(dir) {
  const rp = path.join(dir, 'record', F.RECORD_FILE);
  const bytes = fs.readFileSync(rp);
  const i = bytes.indexOf('The deficit regime');
  assert.ok(i > 0);
  bytes[i] = 't'.charCodeAt(0);
  fs.writeFileSync(rp, bytes);
  return bytes;
}
// A fresh bundle from the fixture inputs with the record and line altered
// consistently (the seal recomputed, the key rebuilt), written to a temp folder.
function rebuilt({ record: editRecord, line: editLine, runType } = {}) {
  const inputs = F.inputs();
  const record = JSON.parse(inputs.recordBytes.toString('utf8'));
  if (editRecord) editRecord(record);
  const recordBytes = Buffer.from(JSON.stringify(record, null, 2));
  const line = parseIndexLine(inputs.indexLineBytes);
  line.runType = runType || line.runType;
  line.key = `${record.artifactType}/${record.schemaVersion}/${line.runType}/${F.RECORD_FILE}`;
  line.sha256 = sha256Prefixed(recordBytes);
  for (const f of IDENTITY_FIELDS) line[f] = record[f];
  if (editLine) editLine(line);
  const built = { recordBytes, indexLineBytes: Buffer.from(JSON.stringify(line) + '\n') };
  const snapshotBytes = record.artifactType === 'symposium_session' ? inputs.snapshotBytes : null;
  return writeBundle(F.inputs({ ...built, snapshotBytes }), F.tmpDir());
}

// ---- the fixture passes ----------------------------------------------------------

describe('Phase B: the untouched fixture bundle', () => {
  const r = verifyBundle(F.BUNDLE_DIR);
  it('the frozen v0.1 bundle passes under symposium-session-assurance 0.2.0, every one of the thirteen checks performed, the declared pair reported beside the one used', () => {
    assert.equal(r.verdict, 'pass');
    assert.deepEqual(r.profile, { name: 'symposium-session-assurance', version: '0.2.0' });
    assert.deepEqual(r.declared, { bundleVersion: '0.1', profile: 'symposium-session-assurance', profileVersion: '0.1.0' });
    assert.equal(r.profileMissing, null);
    assert.deepEqual(r.checks.map((c) => c.id), [...CORE_CHECK_IDS, ...PROFILE_CHECK_IDS]);
    assert.deepEqual(r.checks.map((c) => c.status), new Array(13).fill('pass'));
    assert.match(byId(r, 'projection-consistency').reason, /under the projection of bundle 0\.1; declared profile 0\.1\.0, verified under 0\.2\.0/);
    assert.match(byId(r, 'source').reason, /exactly the one committed at 37b9952a/);
  });
  it('establishes the commitment and the instrument match, naming the D-029 note', () => {
    assert.equal(r.established[0], `the record's bytes match the carried commitment ${F.RECORD_SHA256}`);
    assert.match(r.established[1], /^the instrument material of this run matches the snapshot the repository called "D-029, repaired after the cold read of 2026-10-10 \(finding 4\)/);
    assert.equal(r.established.length, 2);
  });
  it('names what is not established: authorship, time of existence and custody integrity, among others', () => {
    assert.ok(r.notEstablished.some((s) => /who published the record/.test(s)));
    assert.ok(r.notEstablished.some((s) => /when the record existed/.test(s)));
    assert.ok(r.notEstablished.some((s) => /not rewritten together/.test(s)));
    assert.ok(r.notEstablished.some((s) => /anything the record says is true/.test(s)));
  });
  it('evaluates the assurance flags itself and, for this bundle, agrees with the declared ones', () => {
    assert.deepEqual(r.assurance.evaluated, {
      contentCommitment: true, publisherSignature: false, trustedTimestamp: false, externalWitness: false, custodyIntegrity: false, instrumentMatch: true,
    });
    assert.deepEqual(r.assurance.evaluated, r.assurance.declared);
  });
  it('reports custody and the references without checking them', () => {
    assert.equal(r.custody.record.versionId, 'SBjM6gw38t5iyjrwmCkGVw1rW0VZJyWR');
    assert.equal(r.custody.locator, null);
    assert.match(byId(r, 'references').reason, /^referenced, not carried: the code at commit 37b9952a39870ad6a68b3719e8d102a752dcf713 of https:\/\/github\.com\/DeMEdPit\/personal-lab; the day's index manifest\/symposium_session\/2026-10-11\.jsonl$/);
  });
  it('compared the participating models only and reported what the snapshot does not hold', () => {
    const d = byId(r, 'instrument').detail;
    assert.ok(d.compared.includes('dialogue.models.gemini.requestProfile'));
    assert.ok(d.compared.includes('dialogue.models.mistral.structuralGuidance'));
    assert.ok(!d.compared.some((f) => f.startsWith('dialogue.models.deepseek')));
    assert.ok(d.compared.includes('policies.auditSchedule.final'));
    assert.ok(d.compared.includes('policies.startOrder.defaultOpenerPolicy'));
    assert.ok(d.compared.includes('dialogue.conditions.conditionHash'), 'the conditions block\'s own fingerprint is recomputed and compared');
    assert.ok(d.reported.some((s) => /^narrator model "openai\/gpt-oss-120b"/.test(s)));
    assert.ok(d.reported.some((s) => /operator switches, reported not compared/.test(s)));
  });
  it('the run and invariants checks say what they held', () => {
    assert.equal(byId(r, 'run').reason, 'runType "runtime": the canonical rule (D-026) does not apply; stopReason max_turns');
    assert.match(byId(r, 'invariants').reason, /final audit: note present \(ran true\); request fallbacks: every turn carries requestFallback; diagnostics count \{\}; opener: policy alternate, start "mistral"/);
  });
  it('is deterministic and equals the committed output', () => {
    assert.deepEqual(verifyBundle(F.BUNDLE_DIR), r);
    // The committed output was the 0.2.0 checker's; every value but its own name and number is the
    // same, and two fields have come since: 0.3.1's, the contract version the record names (G4: a
    // debate record names none), and 0.4.0's, the record's history as far as the checker states it
    // (F-28 step 1a): here a 0.1 bundle stating profile 0.1.0, checked under 0.2.0. A 0.1 bundle's
    // check 6 already compares with format 0.1's own derivation, so it lists no differences (1b).
    const committed = JSON.parse(fs.readFileSync(EXPECTED_OUTPUT, 'utf8'));
    assert.deepEqual(committed.verifier, { name: 'aeiiea-verify', version: '0.2.0' });
    assert.deepEqual(r.verifier, { name: 'aeiiea-verify', version: '0.7.0' });
    assert.equal(committed.contract, undefined);
    assert.deepEqual(r.contract, { declared: null, status: 'undeclared', text: 'Contract version: not stated in the record' });
    assert.equal(committed.history, undefined);
    assert.deepEqual(r.history, {
      stated: { by: 'bundle.json', checked: false, bundleVersion: '0.1', profile: 'symposium-session-assurance', profileVersion: '0.1.0' },
      ran: { name: 'symposium-session-assurance', version: '0.2.0' },
      made: 'not_established',
      sentence: 'When the record was made, and which rules it was entitled to, are not established.',
      differences: [],
      claims: [],
    });
    const { contract, history, ...rest } = r;
    assert.deepEqual({ ...committed, verifier: r.verifier }, rest);
  });
  it('the in-memory form gives the same result as the folder form', () => {
    const { verifyFiles, readTree } = require('../verify');
    assert.deepEqual(verifyFiles(readTree(F.BUNDLE_DIR), { name: path.basename(F.BUNDLE_DIR), pinned: F.pinned() }), r);
    assert.equal(verifyFiles('not a map').verdict, 'refused');
  });
});

// ---- every failure case of §7 -------------------------------------------------------

describe('Phase B: the failure cases of document 3 §7, each from a mutated copy', () => {
  it('one byte of the record changed: commitment, with both hashes', () => {
    const dir = F.copyOfFixtureBundle();
    const bytes = changeOneByte(dir);
    const r = verifyBundle(dir);
    assert.equal(r.verdict, 'fail');
    assert.equal(byId(r, 'commitment').reason, `record bytes hash to \`${sha256Prefixed(bytes)}\`, the carried commitment is \`${F.RECORD_SHA256}\``);
    assert.equal(byId(r, 'bundle-integrity').status, 'fail');
    assert.match(byId(r, 'bundle-integrity').reason, /^checksums\.sha256 does not match `record\//);
    assert.ok(r.notEstablished.includes('that the record\'s bytes match the carried commitment'));
    assert.equal(r.assurance.evaluated.contentCommitment, false);
  });
  it('checksums.sha256 regenerated after a record edit: the commitment still disagrees; the checksum file is bookkeeping', () => {
    const dir = F.copyOfFixtureBundle();
    changeOneByte(dir);
    regenChecksums(dir);
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'bundle-integrity').status, 'pass');
    assert.equal(byId(r, 'commitment').status, 'fail');
    assert.equal(byId(r, 'identity').status, 'pass');
    assert.equal(byId(r, 'projection-consistency').status, 'pass', 'the same length, the same derived values');
    assert.equal(byId(r, 'claims').reason, 'the bundle claims `contentCommitment` and the commitment check did not pass');
    assert.equal(r.verdict, 'fail');
  });
  it('the wrong index line packed: key, with both keys', () => {
    const dir = F.copyOfFixtureBundle();
    const idx = path.join(dir, 'index', '2026-10-11.line.jsonl');
    const line = JSON.parse(fs.readFileSync(idx, 'utf8').trim());
    line.key = 'symposium_session/1.3.0/runtime/symposium-another-record-0000000000000000-2026-10-11T000000000Z.json';
    fs.writeFileSync(idx, JSON.stringify(line) + '\n');
    regenChecksums(dir);
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'key').reason, `the index line's key is \`"${line.key}"\`, the record reconstructs to \`symposium_session/1.3.0/runtime/${F.RECORD_FILE}\``);
    assert.equal(byId(r, 'identity').status, 'pass');
    assert.equal(byId(r, 'projection-consistency').status, 'fail', 'bundle.json still carries the right key');
  });
  it('bundle.json edited, an identity field: projection-consistency', () => {
    const dir = F.copyOfFixtureBundle();
    editJson(path.join(dir, 'bundle.json'), (b) => { b.record.source = 'elsewhere'; });
    regenChecksums(dir);
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'bundle-integrity').status, 'pass');
    assert.equal(byId(r, 'projection-consistency').reason, 'bundle.json says `record.source` is "elsewhere"; the carried files say "symposium"');
    assert.equal(r.verdict, 'fail');
  });
  it('bundle.json edited, an assurance flag: projection-consistency and claims', () => {
    const dir = F.copyOfFixtureBundle();
    editJson(path.join(dir, 'bundle.json'), (b) => { b.assurance.publisherSignature = true; });
    regenChecksums(dir);
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'projection-consistency').reason, 'bundle.json says `assurance.publisherSignature` is true; the carried files say false');
    assert.equal(byId(r, 'claims').reason, 'the bundle claims `publisherSignature` and the verifier has no material for it');
    assert.equal(r.assurance.evaluated.publisherSignature, false);
  });
  it('bundle.json edited, an unknown flag: claims', () => {
    const dir = F.copyOfFixtureBundle();
    editJson(path.join(dir, 'bundle.json'), (b) => { b.assurance.onChainAnchor = true; });
    regenChecksums(dir);
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'claims').reason, 'the bundle claims `onChainAnchor`, which no verifier of this profile can establish');
  });
  it('bundle.json edited, the profile label: the profile is still selected from the record\'s type', () => {
    const dir = F.copyOfFixtureBundle();
    editJson(path.join(dir, 'bundle.json'), (b) => { b.verification.profile = 'no-checks-at-all'; b.verification.profileVersion = '0.0.1'; });
    regenChecksums(dir);
    const r = verifyBundle(dir);
    assert.deepEqual(r.profile, { name: 'symposium-session-assurance', version: '0.2.0' });
    assert.deepEqual(r.checks.map((c) => c.id), [...CORE_CHECK_IDS, ...PROFILE_CHECK_IDS], 'the profile\'s checks ran regardless');
    assert.equal(byId(r, 'projection-consistency').reason, 'bundle.json says `verification.profile` is "no-checks-at-all"; the carried files say "symposium-session-assurance"');
    assert.equal(r.verdict, 'fail');
  });
  it('bundle.json edited, a value added outside the allowlist: projection-consistency', () => {
    const dir = F.copyOfFixtureBundle();
    editJson(path.join(dir, 'bundle.json'), (b) => { b.generatedBy.host = 'somewhere'; });
    regenChecksums(dir);
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'projection-consistency').reason, 'bundle.json\'s `generatedBy` carries `host`, which is not in the allowlist (tool, toolVersion, codeCommit)');
  });
  it('a prompt changed in the repository, the old record bundled with the new snapshot: source names the substitution before any comparison', () => {
    const dir = F.copyOfFixtureBundle();
    editJson(path.join(dir, 'instrument', 'snapshot.json'), (s) => { s.fingerprints.auditor.promptHashes.system = `sha256:${'0'.repeat(64)}`; });
    regenChecksums(dir);
    const r = verifyBundle(dir);
    assert.deepEqual([byId(r, 'source').status, byId(r, 'source').code], ['fail', 'snapshot_mismatch']);
    assert.match(byId(r, 'source').reason, /^the carried instrument snapshot is [0-9a-f]{8}; commit 37b9952a had f26bbaf4; resolved with a commit-to-snapshot map supplied by the caller \(sha256:[0-9a-f]{8}\), not this verifier's own$/);
    assert.deepEqual([byId(r, 'instrument').status, byId(r, 'instrument').code], ['not_checked', 'snapshot_mismatch']);
    assert.equal(r.verdict, 'fail');
  });
  it('the same, had that snapshot been the one committed with the record\'s code: instrument names the field', () => {
    const dir = F.copyOfFixtureBundle();
    const snapFile = path.join(dir, 'instrument', 'snapshot.json');
    const original = JSON.parse(fs.readFileSync(snapFile, 'utf8')).fingerprints.auditor.promptHashes.system;
    editJson(snapFile, (s) => { s.fingerprints.auditor.promptHashes.system = `sha256:${'0'.repeat(64)}`; });
    regenChecksums(dir);
    const r = verifyBundle(dir, { pinned: pinnedFor(dir) });
    assert.equal(byId(r, 'source').status, 'pass');
    assert.equal(byId(r, 'instrument').reason, `\`auditor.promptHashes.system\` differs: record "${original}", snapshot "sha256:${'0'.repeat(64)}"`);
    assert.equal(byId(r, 'projection-consistency').status, 'pass', 'the note did not change');
    assert.equal(r.assurance.evaluated.instrumentMatch, false);
    assert.ok(r.notEstablished.includes('that the instrument material of this run matches the carried snapshot'));
  });
  it('a participating model\'s request profile differs from the snapshot: instrument names the leaf', () => {
    const dir = F.copyOfFixtureBundle();
    editJson(path.join(dir, 'instrument', 'snapshot.json'), (s) => { s.fingerprints.dialogue.models.gemini.requestProfile.reasoning.value = 'high'; });
    regenChecksums(dir);
    const r = verifyBundle(dir, { pinned: pinnedFor(dir) });
    assert.equal(byId(r, 'instrument').reason, '`dialogue.models.gemini.requestProfile.reasoning.value` differs: record "low", snapshot "high"');
  });
  it('conditionHash altered alone, everything under it unchanged: instrument, against the recomputation', () => {
    const forged = `sha256:${'f'.repeat(64)}`;
    const dir = rebuilt({ record: (rec) => { rec.instrumentVersion.dialogue.conditions.conditionHash = forged; } });
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'instrument').reason, `\`dialogue.conditions.conditionHash\` differs: record "${forged}", recomputed from the record's own conditions block "sha256:0d678dc55faa6d026382026cb64b91e96a1bd59f376d1a0a8a61868636d34227"`);
    assert.equal(r.verdict, 'fail');
    const under = verifyBundle(rebuilt({ record: (rec) => { rec.instrumentVersion.dialogue.conditions.preset.turns = 16; } }));
    const inst = byId(under, 'instrument');
    assert.match(inst.reason, /^`dialogue\.conditions\.conditionHash` differs: record "sha256:0d678dc5/, 'a condition changed under an unchanged hash is caught by the recomputation first');
    assert.ok(inst.detail.diffs.some((d) => d.field === 'presets.short.turns' && d.record === 16 && d.snapshot === 15), 'and by the snapshot comparison as well');
  });
  it('a model that did not take part altered in the snapshot: the comparison holds; the bytes are still not the committed snapshot\'s', () => {
    const dir = F.copyOfFixtureBundle();
    editJson(path.join(dir, 'instrument', 'snapshot.json'), (s) => {
      s.fingerprints.dialogue.models.deepseek.modelId = 'deepseek-something-else';
      s.fingerprints.dialogue.models.qwen.requestProfile.reasoning.value = 'maximal';
      s.fingerprints.auditors.byKey.v4pro.sampling.maxTokens = 1;
    });
    regenChecksums(dir);
    const r = verifyBundle(dir, { pinned: pinnedFor(dir) });
    assert.equal(r.verdict, 'pass');
    assert.equal(byId(r, 'instrument').status, 'pass');
    assert.equal(byId(verifyBundle(dir), 'source').code, 'snapshot_mismatch', 'under the real map, any byte of the snapshot matters');
  });
  it('the snapshot missing from a symposium bundle whose commit had one: source names it as required', () => {
    for (const regen of [false, true]) {
      const dir = F.copyOfFixtureBundle();
      fs.rmSync(path.join(dir, 'instrument'), { recursive: true });
      if (regen) regenChecksums(dir);
      const r = verifyBundle(dir);
      assert.deepEqual([byId(r, 'source').status, byId(r, 'source').code], ['fail', 'snapshot_missing_required']);
      assert.match(byId(r, 'source').reason, /^commit 37b9952a had instrument snapshot f26bbaf4, and the bundle does not carry it; resolved with a commit-to-snapshot map supplied by the caller/);
      assert.deepEqual([byId(r, 'instrument').status, byId(r, 'instrument').code], ['not_checked', 'snapshot_missing_required']);
      assert.deepEqual([byId(r, 'invariants').status, byId(r, 'invariants').code], ['not_checked', 'snapshot_missing_required']);
      assert.equal(byId(r, 'bundle-integrity').status, regen ? 'pass' : 'fail');
      assert.equal(r.verdict, 'fail');
    }
  });
  it('an identity field blanked: identity and schema', () => {
    const dir = F.copyOfFixtureBundle();
    const rp = path.join(dir, 'record', F.RECORD_FILE);
    const text = fs.readFileSync(rp, 'utf8');
    assert.ok(text.includes('"source": "symposium"'));
    fs.writeFileSync(rp, text.replace('"source": "symposium"', '"source": ""'));
    regenChecksums(dir);
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'identity').reason, '`source` is empty');
    assert.equal(byId(r, 'schema').reason, '`source` is empty');
    assert.equal(byId(r, 'commitment').status, 'fail', 'the bytes changed too');
  });
  it('a type not in the registered list: schema fails; the core ran alone and the missing profile is a check of its own, never an unqualified pass', () => {
    const dir = rebuilt({ record: (rec) => { rec.artifactType = 'web_crawl_session'; } });
    const r = verifyBundle(dir);
    assert.equal(r.profile, null);
    assert.match(r.profileMissing, /^no verification profile is registered for artifactType "web_crawl_session"; the nine core checks ran alone$/);
    assert.deepEqual(r.checks.map((c) => c.id), [...CORE_CHECK_IDS, 'profile']);
    assert.deepEqual([byId(r, 'profile').status, byId(r, 'profile').code], ['not_checked', 'profile_missing']);
    assert.equal(byId(r, 'schema').reason, 'artifactType "web_crawl_session" is not registered');
    assert.equal(byId(r, 'schema').code, 'schema_rejected');
    assert.deepEqual(r.checks.filter((c) => c.status === 'fail').map((c) => c.id), ['schema'], 'nothing else fails for want of a profile');
    assert.equal(r.verdict, 'fail');
    assert.equal(r.established.length, 1, 'the commitment still holds');
  });
  it('a type named like an Object property (constructor, __proto__, toString, hasOwnProperty): unregistered like any other, never a thrown error', () => {
    for (const type of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
      assert.equal(selectProfile(type), null, type);
      const dir = rebuilt({ record: (rec) => { rec.artifactType = type; } });
      const r = verifyBundle(dir);
      assert.equal(r.profile, null, type);
      assert.match(r.profileMissing, new RegExp(`^no verification profile is registered for artifactType "${type}"; the nine core checks ran alone$`), type);
      assert.deepEqual([byId(r, 'profile').status, byId(r, 'profile').code], ['not_checked', 'profile_missing'], type);
      assert.equal(byId(r, 'schema').reason, `artifactType "${type}" is not registered`, type);
      assert.deepEqual(r.checks.filter((c) => c.status === 'fail').map((c) => c.id), ['schema'], type);
      assert.equal(r.verdict, 'fail', type);
    }
  });
  it('runType canonical with a known abnormal ending: run', () => {
    const dir = rebuilt({ record: (rec) => { rec.stopReason = 'run_timeout'; }, runType: 'canonical' });
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'run').reason, 'canonical but `stopReason` is `run_timeout`, which the batch runner never seals canonical (D-026)');
    assert.equal(byId(r, 'instrument').status, 'pass');
    assert.equal(byId(r, 'invariants').status, 'pass');
    assert.equal(r.verdict, 'fail');
  });
  it('runType canonical, settled as exported: run passes and says what it cannot reconstruct', () => {
    const dir = rebuilt({ runType: 'canonical' });
    const r = verifyBundle(dir);
    assert.equal(r.verdict, 'pass');
    assert.match(byId(r, 'run').reason, /^canonical with stopReason max_turns, settled as exported .*cannot be reconstructed from the record beyond these exported snapshots$/);
  });
  it('runType canonical but unsettled as exported: run', () => {
    const dir = rebuilt({ record: (rec) => { rec.summary.narrator.inFlight = 1; }, runType: 'canonical' });
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'run').reason, 'canonical but not settled as exported: summary.narrator.inFlight is 1');
  });
  it('a record under a terminal final-audit policy without the note: invariants', () => {
    const dir = rebuilt({ record: (rec) => { delete rec.diagnostics.finalAudit; } });
    const r = verifyBundle(dir);
    assert.equal(byId(r, 'invariants').reason, 'the snapshot\'s final-audit policy is `terminal` and the record has no final-audit note');
    assert.equal(byId(r, 'instrument').status, 'pass', 'an absent note is not compared');
  });
  it('a record whose fallback count disagrees with its transcript: invariants', () => {
    const dir = rebuilt({ record: (rec) => { rec.transcript[3].requestFallback = 'generationConfig.thinkingConfig.thinkingLevel'; } });
    const r = verifyBundle(dir);
    assert.match(byId(r, 'invariants').reason, /^`diagnostics\.requestFallbacks` does not count the transcript's fallbacks: \{\} against \{"gemini":1\}$/);
  });
  it('the verifier handed a URL, or no folder: refuses before any check', () => {
    // The storage locator put together from pieces, so that no file holds one a secret scanner matches.
    for (const target of ['https://explorer.example/bundle', ['s3', '://', 'some-bucket/some/key'].join(''), 'ftp://x/y']) {
      const r = verifyBundle(target);
      assert.equal(r.verdict, 'refused');
      assert.equal(r.reason, 'offline only: give me a folder');
      assert.deepEqual(r.checks, []);
    }
    assert.equal(verifyBundle(path.join(F.tmpDir(), 'nowhere')).verdict, 'refused');
    assert.equal(verifyBundle(F.fixturePath(F.RECORD_FILE)).verdict, 'refused', 'a single file is not a bundle');
  });
  it('an empty folder and a stray file are failures of bundle-integrity', () => {
    const empty = F.tmpDir();
    assert.equal(byId(verifyBundle(empty), 'bundle-integrity').reason, 'the folder is empty');
    const dir = F.copyOfFixtureBundle();
    fs.writeFileSync(path.join(dir, 'notes.txt'), 'added later');
    assert.equal(byId(verifyBundle(dir), 'bundle-integrity').reason, '`notes.txt` is not named in checksums.sha256');
  });
});

// ---- zero network -----------------------------------------------------------------------

describe('Phase B: the verifier touches no network', () => {
  it('imports no network, process or environment capability', () => {
    const files = ['verify.js', 'kernel.js', 'bundle.js', 'bin/aeiiea-verify.js', 'profiles/registry.js', 'profiles/symposium-session-assurance.js', 'lib/hash.js', 'lib/compare.js', 'lib/json-schema-subset.js', 'lib/result.js', 'resolve.js'];
    for (const f of files) {
      const src = fs.readFileSync(path.join(SRC_DIR, f), 'utf8');
      assert.doesNotMatch(src, /require\((['"])(node:)?(http|https|http2|net|dns|tls|dgram|child_process|worker_threads|os)\1\)/, `${f} imports a capability the verifier must not have`);
      assert.ok(!src.includes('fetch('), `${f} calls fetch`);
      assert.ok(!src.includes('process.env'), `${f} reads the environment`);
    }
  });
  it('makes no call with fetch and the network modules stubbed', () => {
    const calls = [];
    const saved = [];
    const stub = (obj, name) => {
      saved.push([obj, name, obj[name]]);
      obj[name] = (...a) => { calls.push(`${name}`); throw new Error(`network call ${name}`); };
    };
    const savedFetch = globalThis.fetch;
    globalThis.fetch = (...a) => { calls.push('fetch'); throw new Error('network call fetch'); };
    for (const [m, names] of [[http, ['request', 'get']], [https, ['request', 'get']], [net, ['connect', 'createConnection']], [dns, ['lookup', 'resolve', 'resolve4']], [tls, ['connect']]]) {
      for (const n of names) stub(m, n);
    }
    stub(net.Socket.prototype, 'connect');
    try {
      const r = verifyBundle(F.BUNDLE_DIR);
      assert.equal(r.verdict, 'pass');
      const dir = F.copyOfFixtureBundle();
      changeOneByte(dir);
      assert.equal(verifyBundle(dir).verdict, 'fail');
      assert.deepEqual(calls, []);
    } finally {
      globalThis.fetch = savedFetch;
      for (const [obj, name, fn] of saved) obj[name] = fn;
    }
  });
});

// ---- the hand procedure agrees with the tool ------------------------------------------------

describe('Phase B: the hand procedure in VERIFY.md and the tool agree', () => {
  const shBlocks = (md) => [...md.matchAll(/```sh\n([\s\S]*?)```/g)].map((m) => m[1].trim().split('\n'));
  function byHand(dir) {
    const blocks = shBlocks(fs.readFileSync(path.join(dir, 'VERIFY.md'), 'utf8'));
    const sh = (cmd) => spawnSync('sh', ['-c', cmd], { cwd: dir, encoding: 'utf8' });
    const integrity = sh(blocks[0][0]).status === 0;
    const computed = sh(blocks[1][0]).stdout.trim().split(/\s+/)[0];
    const carriedMatch = /sha256:([0-9a-f]{64})/.exec(sh(blocks[1][1]).stdout);
    const commitment = Boolean(carriedMatch) && computed === carriedMatch[1];
    const recordRel = fs.readdirSync(path.join(dir, 'record'))[0];
    const indexRel = fs.readdirSync(path.join(dir, 'index'))[0];
    const record = JSON.parse(fs.readFileSync(path.join(dir, 'record', recordRel), 'utf8'));
    const line = JSON.parse(fs.readFileSync(path.join(dir, 'index', indexRel), 'utf8').trim());
    const identity = IDENTITY_FIELDS.every((f) => typeof record[f] === 'string' && record[f] !== '' && record[f] === line[f]);
    return { integrity, commitment, identity };
  }
  const toolView = (r) => ({
    integrity: byId(r, 'bundle-integrity').status === 'pass',
    commitment: byId(r, 'commitment').status === 'pass',
    identity: byId(r, 'identity').status === 'pass',
  });
  it('on the fixture: the three hand results equal checks 1, 3 and 4', () => {
    assert.deepEqual(byHand(F.BUNDLE_DIR), { integrity: true, commitment: true, identity: true });
    assert.deepEqual(byHand(F.BUNDLE_DIR), toolView(verifyBundle(F.BUNDLE_DIR)));
  });
  it('on a copy with one byte changed: both say the folder is not intact and the commitment fails, and identity still agrees', () => {
    const dir = F.copyOfFixtureBundle();
    changeOneByte(dir);
    assert.deepEqual(byHand(dir), { integrity: false, commitment: false, identity: true });
    assert.deepEqual(byHand(dir), toolView(verifyBundle(dir)));
  });
  it('VERIFY.md says the hand check covers three of the twelve checks and names what it does not run', () => {
    const md = fs.readFileSync(path.join(F.BUNDLE_DIR, 'VERIFY.md'), 'utf8');
    assert.match(md, /independently reproduce the central evidence behind three of the twelve verifier checks/);
    assert.match(md, /do not execute those checks in their full programmatic form/, 'the hand commands are not the checks themselves');
    assert.doesNotMatch(md, /establish three of the/);
    assert.match(md, /does not run the key reconstruction, the projection check/);
    assert.match(md, /the files currently carried agree with the checksum manifest currently carried/, 'the checksum claim is no stronger than a manifest carried in the same folder');
    assert.match(md, /the manifest lives in the same folder/);
    assert.doesNotMatch(md, /has not changed since it was made/);
    assert.match(md, /refuses a URL: offline only/);
  });
});

// ---- the verdict rule and the command --------------------------------------------------------

describe('the verdict rule (HISTORICAL_INSTRUMENTS §12.3)', () => {
  it('fail beats unresolved beats partial beats pass', () => {
    assert.equal(verdictOf([{ status: 'pass' }, { status: 'pass' }]), 'pass');
    assert.equal(verdictOf([{ status: 'pass' }, { status: 'not_checked' }]), 'partial');
    assert.equal(verdictOf([{ status: 'not_checked' }, { status: 'fail' }]), 'fail');
    assert.equal(verdictOf([{ status: 'unresolved' }, { status: 'fail' }]), 'fail');
    assert.equal(verdictOf([{ status: 'not_checked' }, { status: 'unresolved' }]), 'unresolved');
    assert.equal(verdictOf([]), 'pass');
  });
});

describe('every result carries a code from the fixed vocabulary, with a status that code allows', () => {
  const cases = {
    'the fixture': () => F.BUNDLE_DIR,
    'the v0.2 fixture': () => F.BUNDLE_V02_DIR,
    'the fixture with no map': () => ({ dir: F.BUNDLE_DIR, pinned: { map: null, error: 'absent' } }),
    'a prompt changed, under a map naming that snapshot': () => { const d = F.copyOfFixtureBundle(); editJson(path.join(d, 'instrument', 'snapshot.json'), (x) => { x.fingerprints.auditor.promptHashes.system = `sha256:${'0'.repeat(64)}`; }); regenChecksums(d); return { dir: d, pinned: pinnedFor(d) }; },
    'one byte changed': () => { const d = F.copyOfFixtureBundle(); changeOneByte(d); return d; },
    'checksums regenerated after the change': () => { const d = F.copyOfFixtureBundle(); changeOneByte(d); regenChecksums(d); return d; },
    'the snapshot removed': () => { const d = F.copyOfFixtureBundle(); fs.rmSync(path.join(d, 'instrument'), { recursive: true }); regenChecksums(d); return d; },
    'a flag claimed': () => { const d = F.copyOfFixtureBundle(); editJson(path.join(d, 'bundle.json'), (b) => { b.assurance.publisherSignature = true; }); regenChecksums(d); return d; },
    'an unknown type': () => rebuilt({ record: (rec) => { rec.artifactType = 'web_crawl_session'; } }),
    'canonical, timed out': () => rebuilt({ record: (rec) => { rec.stopReason = 'run_timeout'; }, runType: 'canonical' }),
    'no final-audit note': () => rebuilt({ record: (rec) => { delete rec.diagnostics.finalAudit; } }),
    'a prompt changed in the snapshot': () => { const d = F.copyOfFixtureBundle(); editJson(path.join(d, 'instrument', 'snapshot.json'), (x) => { x.fingerprints.auditor.promptHashes.system = `sha256:${'0'.repeat(64)}`; }); regenChecksums(d); return d; },
    'an empty folder': () => F.tmpDir(),
  };
  const expected = {
    'one byte changed': { commitment: 'commitment_mismatch', 'bundle-integrity': 'checksums_mismatch', claims: 'claim_unsupported' },
    'the snapshot removed': { source: 'snapshot_missing_required', instrument: 'snapshot_missing_required', invariants: 'snapshot_missing_required', 'projection-consistency': 'projection_mismatch' },
    'the fixture with no map': { source: 'archive_coverage_unresolved', instrument: 'archive_coverage_unresolved', invariants: 'archive_coverage_unresolved' },
    'a prompt changed, under a map naming that snapshot': { source: 'ok', instrument: 'instrument_mismatch' },
    'a flag claimed': { 'projection-consistency': 'projection_mismatch', claims: 'claim_unsupported' },
    'an unknown type': { schema: 'schema_rejected', profile: 'profile_missing' },
    'canonical, timed out': { run: 'canonical_abnormal_ending' },
    'no final-audit note': { invariants: 'invariant_violated' },
    'a prompt changed in the snapshot': { source: 'snapshot_mismatch', instrument: 'snapshot_mismatch' },
    'an empty folder': { 'bundle-integrity': 'folder_empty', 'record-bytes': 'record_file_missing', commitment: 'inputs_unavailable' },
  };
  for (const [name, make] of Object.entries(cases)) {
    it(name, () => {
      const made = make();
      const r = typeof made === 'string' ? verifyBundle(made) : verifyBundle(made.dir, { pinned: made.pinned });
      for (const c of r.checks) {
        assert.ok(CODES[c.code], `${c.id}: unknown code ${c.code}`);
        assert.ok(CODES[c.code].statuses.includes(c.status), `${c.id}: code ${c.code} with status ${c.status}`);
        if (c.status === 'pass') assert.equal(c.code, 'ok', c.id);
      }
      for (const [id, code] of Object.entries(expected[name] || {})) assert.equal(byId(r, id).code, code, `${name}: ${id}`);
    });
  }
});

describe('Phase B: the command', () => {
  const run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8' });
  it('exit 0 and the JSON result on the fixture, with the map given', () => {
    const r = run('--map', F.EXCERPT_FILE, F.BUNDLE_DIR);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(JSON.parse(r.stdout).verdict, 'pass');
  });
  it('with its own map only: pass in a deploy tree, whose map covers the commit; exit 3 and unresolved on a working branch, which has none', () => {
    const own = require('../resolve').loadPinnedMap();
    const r = run(F.BUNDLE_DIR);
    if (own.map) { assert.equal(r.status, 0, r.stderr); assert.equal(JSON.parse(r.stdout).verdict, 'pass'); }
    else { assert.equal(r.status, 3, r.stderr); assert.equal(JSON.parse(r.stdout).verdict, 'unresolved'); }
  });
  it('exit 64 on a map that is not one', () => {
    const bad = path.join(F.tmpDir(), 'm.json');
    fs.writeFileSync(bad, '{}');
    assert.equal(run('--map', bad, F.BUNDLE_DIR).status, 64);
  });
  it('exit 1 on a failing copy', () => {
    const dir = F.copyOfFixtureBundle();
    changeOneByte(dir);
    const r = run(dir);
    assert.equal(r.status, 1);
    assert.equal(JSON.parse(r.stdout).verdict, 'fail');
  });
  it('exit 64 on a URL, with the refusal, and with no argument', () => {
    const r = run('https://explorer.example/bundle');
    assert.equal(r.status, 64);
    assert.equal(JSON.parse(r.stdout).reason, 'offline only: give me a folder');
    assert.equal(run().status, 64);
  });
});

// The record's history, as far as the checker states it (F-28 step 1a; stop 3): what bundle.json
// says, as its statement, never checked as true; the rules these checks ran under; and that when the
// record was made, and which rules it was entitled to, are not established. Beside the verdict.
describe('the record\'s history (F-28 step 1a)', () => {
  const { verifyFiles, readTree, HISTORY_NOT_ESTABLISHED } = require('../verify');
  it('a format 0.2 bundle made under the profile that ran: the same rules stated and run', () => {
    const r = verifyBundle(F.BUNDLE_V02_DIR);
    assert.deepEqual(r.history.stated, { by: 'bundle.json', checked: false, bundleVersion: '0.2', profile: 'symposium-session-assurance', profileVersion: '0.2.0' });
    assert.deepEqual(r.history.ran, { name: 'symposium-session-assurance', version: '0.2.0' });
    assert.equal(r.history.made, 'not_established'); assert.equal(r.history.sentence, HISTORY_NOT_ESTABLISHED);
    assert.deepEqual(r.history.claims, []);
  });
  it('the core-only checker: no profile ran, and it says so; what bundle.json states is reported all the same', () => {
    const r = verifyFiles(readTree(F.BUNDLE_V02_DIR), { name: path.basename(F.BUNDLE_V02_DIR), coreOnly: true });
    assert.equal(r.history.ran, null);
    assert.equal(r.history.stated.profileVersion, '0.2.0');
  });
  it('a bundle.json that does not read: nothing stated, the sentence all the same, and the verdict the checks give', () => {
    const files = readTree(F.BUNDLE_V02_DIR);
    files.set('bundle.json', Buffer.from('not json'));
    const r = verifyFiles(files, { name: 'unreadable' });
    assert.equal(r.history.stated, null);
    assert.equal(r.history.sentence, HISTORY_NOT_ESTABLISHED);
    assert.notEqual(r.verdict, 'pass');
  });
  // A refusal reaches no rules (stop 4, unit 1; the outside read of stop 3, fresh Codex 4 and ChatGPT
  // S3-01): its entry says nothing was stated and nothing ran, as an explicit entry, never an absent one.
  it('a refused input carries its own entry: nothing stated, nothing ran, the refusal\'s sentence, every way the checker refuses', () => {
    const { HISTORY_REFUSED } = require('../verify');
    const refused = [verifyBundle('https://explorer.example/bundle'), verifyBundle(path.join(F.tmpDir(), 'nowhere')), verifyBundle(F.fixturePath(F.RECORD_FILE)), verifyFiles('not a map')];
    for (const r of refused) {
      assert.equal(r.verdict, 'refused');
      assert.deepEqual(r.history, { stated: null, ran: null, made: 'not_established', sentence: HISTORY_REFUSED, differences: [], claims: [] });
    }
    assert.match(HISTORY_REFUSED, /^Refused before any check ran: no rules were reached\. /);
    assert.ok(HISTORY_REFUSED.endsWith(HISTORY_NOT_ESTABLISHED), 'and the same words on when it was made');
  });
  it('never changes the verdict: the verdict is the checks\' alone, with or without the entry', () => {
    const { verdictOf } = require('../verify');
    for (const dir of [F.BUNDLE_DIR, F.BUNDLE_V02_DIR]) {
      const r = verifyBundle(dir);
      assert.equal(r.verdict, verdictOf(r.checks), dir);
    }
  });
});

// A record is read by its own sealed schemaVersion, from its kind's list (F-28 step 1c; stop 3): the
// pair the version names, in the full checker, the core-only checker and the exporter alike; a version
// the list doesn't hold is refused at the schema check, with its own code, and never packed.
describe('a record read by its own schema version (F-28 step 1c)', () => {
  const { verifyFiles, readTree } = require('../verify');
  const { buildBundle } = require('../bundle');
  const { parseMap } = require('../resolve');
  const N32 = path.join(__dirname, '..', '..', '..', 'assurance', 'fixtures', 'conformance-v0.1', 'bundles', 'n32-schema-version-not-semver');
  const EXCERPT = parseMap(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'assurance', 'fixtures', 'historical', 'commits-excerpt.json')));
  const schemaOf = (r) => r.checks.find((c) => c.id === 'schema');
  it('a version the kind lists is read by its pair: every fixture of 1.3.0 passes the schema check', () => {
    for (const dir of [F.BUNDLE_DIR, F.BUNDLE_V02_DIR]) assert.equal(schemaOf(verifyBundle(dir)).status, 'pass', dir);
  });
  it('a version the list doesn\'t hold is refused, schema_version_unlisted, by the full and the core-only checker alike', () => {
    for (const coreOnly of [false, true]) {
      const r = verifyFiles(readTree(N32), { name: 'n32', pinned: EXCERPT, coreOnly });
      assert.deepEqual([schemaOf(r).status, schemaOf(r).code], ['fail', 'schema_version_unlisted'], `coreOnly ${coreOnly}`);
      assert.match(schemaOf(r).reason, /the record's schemaVersion is "1\.3", which its kind symposium_session has not published \(its versions: 1\.3\.0, 1\.4\.0\)/);
      assert.equal(r.verdict, 'fail');
    }
  });
  it('the exporter packs a record by its own version\'s pair, and refuses one its kind hasn\'t published, a well-formed 1.5.0 among them (1.4.0 listed from stop 5a, unit 3)', () => {
    const inputs = F.inputs();
    const built = buildBundle(inputs);
    assert.ok(built.files.get('schemas/envelope.schema.json'));
    for (const v of ['1.5.0', '1.3', 'constructor']) {
      const record = JSON.parse(inputs.recordBytes.toString('utf8')); record.schemaVersion = v;
      assert.throws(() => buildBundle({ ...inputs, recordBytes: Buffer.from(JSON.stringify(record)) }), /is not one its kind symposium_session has published: nothing packed/, v);
    }
  });
});

