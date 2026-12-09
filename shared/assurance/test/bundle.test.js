'use strict';
// Phase A, the generator (IMPLEMENTATION_GATES.md step A), writing bundle
// version 0.2 since 2026-10-12 (HISTORICAL_INSTRUMENTS.md §12.4): reproduces
// the committed v0.2 fixture bundle byte for byte (the v0.1 bundle beside it
// is frozen as made and never regenerated); checksums cover every file and sha256sum -c
// passes; the metadata is an allowlist and no process value reaches the
// output; the custody locator never enters the repository; the inputs it
// refuses.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const F = require('./_fixture');
const { buildBundle, writeBundle, insideGitWorkTree, GENERATOR, VERIFIER } = require('../bundle');
const { parseChecksums, sha256Hex, sha256Prefixed, CHECKSUMS_FILE } = require('../lib/hash');
const { deriveKernel, parseIndexLine } = require('../kernel');
const { verifyFiles } = require('../verify');
const { selectProfile } = require('../profiles/registry');

const BIN = path.join(__dirname, '..', 'bin', 'aeiiea-bundle.js');
const SRC_DIR = path.join(__dirname, '..');
// Decoy secrets and locators are put together from pieces at run time (below).
const joined = (...parts) => parts.join('');

describe('Phase A: the generator reproduces the fixture bundle', () => {
  it('byte for byte, given the fixed generatedAt and the map excerpt', () => {
    const built = buildBundle(F.inputs());
    const golden = F.readTree(F.BUNDLE_V02_DIR);
    assert.equal(built.folderName, path.basename(F.BUNDLE_V02_DIR));
    assert.deepEqual([...built.files.keys()].sort(), [...golden.keys()].sort());
    // bundle.json names the checker that verified it, 0.7.0 now; the committed one was made by 0.2.0.
    assert.deepEqual(JSON.parse(built.files.get('bundle.json')).verification.verifier, { name: 'aeiiea-verify', version: '0.7.0' });
    const same = F.asCommitted(built.files, golden);
    for (const [rel, bytes] of golden) assert.ok(same.get(rel).equals(bytes), `${rel} differs from the committed bundle`);
  });
  it('the same twice', () => {
    const a = buildBundle(F.inputs());
    const b = buildBundle(F.inputs());
    for (const [rel, bytes] of a.files) assert.ok(b.files.get(rel).equals(bytes), rel);
  });
  it('carries the record and the index line exactly as given', () => {
    const inputs = F.inputs();
    const built = buildBundle(inputs);
    assert.ok(built.files.get(`record/${F.RECORD_FILE}`).equals(inputs.recordBytes));
    assert.ok(built.files.get('index/2026-10-11.line.jsonl').equals(inputs.indexLineBytes));
    assert.equal(sha256Prefixed(built.files.get(`record/${F.RECORD_FILE}`)), F.RECORD_SHA256);
    assert.ok(built.files.get('instrument/snapshot.json').equals(inputs.snapshotBytes));
  });
  it('adds the delimiting newline when the line is given without one, and nothing else', () => {
    const inputs = F.inputs();
    const bare = inputs.indexLineBytes.subarray(0, inputs.indexLineBytes.length - 1);
    assert.notEqual(bare[bare.length - 1], 0x0a);
    const built = buildBundle(F.inputs({ indexLineBytes: bare }));
    assert.ok(built.files.get('index/2026-10-11.line.jsonl').equals(inputs.indexLineBytes));
  });
  it('checksums.sha256 names every other file and nothing else, in sha256sum form, and sha256sum -c passes', () => {
    const built = buildBundle(F.inputs());
    const entries = parseChecksums(built.files.get(CHECKSUMS_FILE).toString('utf8'));
    assert.deepEqual(entries.map((e) => e.path), [...built.files.keys()].filter((p) => p !== CHECKSUMS_FILE).sort());
    for (const e of entries) assert.equal(e.hex, sha256Hex(built.files.get(e.path)), e.path);
    const dir = writeBundle(F.inputs(), F.tmpDir());
    const r = spawnSync('sha256sum', ['-c', CHECKSUMS_FILE], { cwd: dir, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal((r.stdout.match(/: OK$/gm) || []).length, entries.length);
  });
  it('bundle.json is the derived kernel plus the allowlisted metadata, and names the profile the registry selected', () => {
    const inputs = F.inputs();
    const built = buildBundle(inputs);
    const line = parseIndexLine(inputs.indexLineBytes);
    const profile = selectProfile('symposium_session');
    const resolution = profile.resolveMaterial({ record: JSON.parse(inputs.recordBytes.toString('utf8')), snapshotBytes: inputs.snapshotBytes, pinned: F.pinned() });
    const kernel = deriveKernel({
      bundleVersion: '0.2', recordBytes: inputs.recordBytes, recordFilename: F.RECORD_FILE, line,
      snapshot: JSON.parse(inputs.snapshotBytes.toString('utf8')), custody: { ...inputs.custody, locator: null },
      profile, resolution,
    });
    const { generatedAt, generatedBy, verification, ...rest } = built.bundleJson;
    const { verification: kv, ...krest } = kernel;
    assert.deepEqual(rest, krest);
    assert.deepEqual(verification, { ...kv, procedure: 'VERIFY.md', verifier: { ...VERIFIER }, profile: 'symposium-session-assurance', profileVersion: '0.2.0', verdict: 'pass', codes: [] });
    assert.equal(built.bundleJson.bundleVersion, '0.2');
    assert.deepEqual(built.bundleJson.provenance.instrument, {
      resolution: 'present', snapshot: F.F26, file: 'instrument/snapshot.json', note: JSON.parse(inputs.snapshotBytes.toString('utf8')).note,
    });
    assert.equal(generatedAt, F.GENERATED_AT);
    assert.deepEqual(generatedBy, { tool: GENERATOR.tool, toolVersion: GENERATOR.toolVersion, codeCommit: null });
    assert.equal(built.bundleJson.record.bytes, 62388);
    assert.equal(built.bundleJson.commitment.value, F.RECORD_SHA256);
    assert.equal(built.bundleJson.provenance.code.commit, '37b9952a39870ad6a68b3719e8d102a752dcf713');
    assert.equal(built.bundleJson.assurance.instrumentMatch, true);
    assert.equal(built.bundleJson.disclosure, 'public');
  });
});

describe('Phase A: the generator\'s metadata is an allowlist', () => {
  it('generatedBy has the tool, its version and the caller\'s commit, nothing else', () => {
    const built = buildBundle(F.inputs({ generatorCommit: 'a'.repeat(40) }));
    assert.deepEqual(Object.keys(built.bundleJson.generatedBy), ['tool', 'toolVersion', 'codeCommit']);
    assert.equal(built.bundleJson.generatedBy.codeCommit, 'a'.repeat(40));
  });
  it('the generator, the kernel, the profiles and the command read no process value', () => {
    const files = ['bundle.js', 'kernel.js', 'resolve.js', 'bin/aeiiea-bundle.js', 'profiles/registry.js', 'profiles/symposium-session-assurance.js', 'lib/hash.js', 'lib/compare.js', 'lib/json-schema-subset.js', 'lib/result.js'];
    for (const f of files) {
      const src = fs.readFileSync(path.join(SRC_DIR, f), 'utf8');
      for (const forbidden of ['process.env', 'child_process', 'os.hostname', 'os.userInfo', 'require(\'node:os\')', 'require("node:os")', 'fetch(']) {
        assert.ok(!src.includes(forbidden), `${f} contains ${forbidden}`);
      }
    }
  });
  it('run with decoy secrets in the environment, the output contains none of them and equals the committed bundle', () => {
    // Each decoy is put together here from pieces, so that no file holds a literal a secret scanner
    // matches (the design session, 8 Dec, for the public repository); the values are as before.
    const decoys = {
      AUTH_TOKEN: joined('decoy-operator-', 'token-', '5f1c0d8e2b7a4c9e'),
      AWS_SECRET_ACCESS_KEY: joined('decoy-aws-', 'secret-', 'Zq9xT2vL8mN4pR6s'),
      AWS_ACCESS_KEY_ID: joined('AK', 'IA', 'DECOY'.repeat(3), '1'),
      S3_BUCKET: joined('decoy-bucket-name-', '0'.repeat(12)),
      CODE_COMMIT: 'deadbeef'.repeat(5),
      HOSTNAME: 'decoy-host.example.invalid',
    };
    const out = F.tmpDir();
    execFileSync(process.execPath, [
      BIN, '--record', F.fixturePath(F.RECORD_FILE), '--index', F.fixturePath(F.INDEX_FILE),
      '--snapshot', F.fixturePath(F.SNAPSHOT_FILE), '--custody', F.fixturePath(F.CUSTODY_FILE),
      '--out', out, '--generated-at', F.GENERATED_AT, '--map', F.EXCERPT_FILE,
    ], { env: { ...decoys, PATH: process.env.PATH }, encoding: 'utf8' });
    const tree = F.readTree(path.join(out, path.basename(F.BUNDLE_V02_DIR)));
    const golden = F.readTree(F.BUNDLE_V02_DIR);
    assert.deepEqual([...tree.keys()].sort(), [...golden.keys()].sort());
    const same = F.asCommitted(tree, golden);
    for (const [rel, bytes] of tree) {
      for (const v of Object.values(decoys)) assert.ok(!bytes.includes(v), `${rel} carries the decoy ${v}`);
      assert.ok(same.get(rel).equals(golden.get(rel)), `${rel} differs from the committed bundle`);
    }
  });
});

describe('Phase A: custody and the locator', () => {
  // A storage locator, put together from pieces (the decoys' reason, above).
  const LOCATOR = joined('s3', '://', 'decoy-bucket-name/some/key');
  const custodyWithLocator = () => ({ ...F.inputs().custody, locator: LOCATOR });
  it('drops the locator unless asked, and keeps every other custody fact as given', () => {
    const built = buildBundle(F.inputs({ custody: custodyWithLocator() }));
    const written = JSON.parse(built.files.get('provenance/custody.json').toString('utf8'));
    assert.equal(written.locator, null);
    const { locator, ...rest } = custodyWithLocator();
    const { locator: l2, ...restWritten } = written;
    assert.deepEqual(restWritten, rest);
    assert.ok(!built.files.get('provenance/custody.json').includes('decoy-bucket-name'));
    const kept = buildBundle(F.inputs({ custody: custodyWithLocator(), includeLocator: true }));
    assert.equal(JSON.parse(kept.files.get('provenance/custody.json').toString('utf8')).locator, LOCATOR);
  });
  it('never writes a locator inside a git work tree', (t) => {
    assert.equal(insideGitWorkTree(F.ROOT), true);
    // The control needs a temporary folder outside every git work tree; a machine with a .git above its
    // temporary folder has none (Codex 14 of stop 5a's outside read: a /tmp/.git), and the control is
    // skipped there, by name. The refusal below is checked either way.
    const outside = F.tmpDir();
    if (insideGitWorkTree(outside)) t.diagnostic(`not checked here: this machine's temporary folder ${outside} is inside a git work tree`);
    else assert.equal(insideGitWorkTree(outside), false);
    const underRepo = fs.mkdtempSync(path.join(__dirname, '.tmp-locator-'));
    try {
      assert.throws(() => writeBundle(F.inputs({ custody: custodyWithLocator(), includeLocator: true }), underRepo), /never enters the repository/);
      assert.deepEqual(fs.readdirSync(underRepo), [], 'nothing was written');
    } finally {
      fs.rmSync(underRepo, { recursive: true, force: true });
    }
  });
});

describe('Phase A: what the generator refuses', () => {
  it('a record that is not a Buffer, a bad filename, a missing custody object', () => {
    assert.throws(() => buildBundle(F.inputs({ recordBytes: '{}' })), /must be a Buffer/);
    assert.throws(() => buildBundle(F.inputs({ recordFilename: 'dir/x.json' })), /bare filename/);
    assert.throws(() => buildBundle(F.inputs({ custody: null })), /custody must be an object/);
  });
  it('nothing about the snapshot: it builds what it is given and labels it with the resolution, which the verifier recomputes', () => {
    const missing = buildBundle(F.inputs({ snapshotBytes: null }));
    assert.equal(missing.resolution.state, 'required-missing');
    assert.deepEqual([missing.bundleJson.verification.verdict, missing.bundleJson.verification.codes], ['fail', ['snapshot_missing_required']]);
    assert.ok(!missing.files.has('instrument/snapshot.json'));
    const r = verifyFiles(missing.files, { pinned: F.pinned() });
    assert.equal(r.verdict, 'fail');
    assert.equal(r.checks.find((c) => c.id === 'source').code, 'snapshot_missing_required');
    assert.equal(r.checks.find((c) => c.id === 'projection-consistency').status, 'pass', 'the label is the verifier\'s own recomputation');
  });
  it('an index line for another record, unless forced', () => {
    const line = parseIndexLine(F.inputs().indexLineBytes);
    line.sessionId = 'sym_other';
    const other = Buffer.from(JSON.stringify(line) + '\n');
    assert.throws(() => buildBundle(F.inputs({ indexLineBytes: other })), /the index line is for "sym_other"/);
    assert.ok(buildBundle(F.inputs({ indexLineBytes: other, force: true })).files.has('bundle.json'));
  });
  it('more than one line, or an empty one', () => {
    const two = Buffer.concat([F.inputs().indexLineBytes, F.inputs().indexLineBytes]);
    assert.throws(() => buildBundle(F.inputs({ indexLineBytes: two })), /exactly one line/);
    assert.throws(() => buildBundle(F.inputs({ indexLineBytes: Buffer.from('\n') })), /empty/);
  });
  it('a malformed generatedAt or generator commit', () => {
    assert.throws(() => buildBundle(F.inputs({ generatedAt: 'yesterday' })), /generatedAt/);
    assert.throws(() => buildBundle(F.inputs({ generatedAt: undefined })), /generatedAt/);
    assert.throws(() => buildBundle(F.inputs({ generatorCommit: '37b9952a' })), /40 lowercase hex/);
  });
  it('writing over an existing bundle', () => {
    const root = F.tmpDir();
    writeBundle(F.inputs(), root);
    assert.throws(() => writeBundle(F.inputs(), root), /never written over another/);
  });
});

describe('Phase A: an unknown artifact type bundles under the core alone', () => {
  it('no profile, no snapshot required, no instrumentMatch flag, labelled partial with profile_missing, and VERIFY.md counts nine checks', () => {
    const inputs = F.inputs();
    const record = JSON.parse(inputs.recordBytes.toString('utf8'));
    record.artifactType = 'web_crawl_session';
    const recordBytes = Buffer.from(JSON.stringify(record, null, 2));
    const line = parseIndexLine(inputs.indexLineBytes);
    line.artifactType = 'web_crawl_session';
    line.sha256 = sha256Prefixed(recordBytes);
    line.key = `web_crawl_session/1.3.0/runtime/${F.RECORD_FILE}`;
    const built = buildBundle(F.inputs({ recordBytes, indexLineBytes: Buffer.from(JSON.stringify(line) + '\n'), snapshotBytes: null }));
    assert.equal(built.bundleJson.verification.profile, null);
    assert.equal(built.bundleJson.verification.profileVersion, null);
    assert.ok(!('instrumentMatch' in built.bundleJson.assurance));
    assert.ok(!built.files.has('instrument/snapshot.json'));
    assert.equal(built.bundleJson.provenance.instrument, null);
    assert.equal(built.bundleJson.provenance.code.commit, null);
    assert.match(built.files.get('VERIFY.md').toString('utf8'), /three of the nine verifier checks/);
    assert.deepEqual([built.bundleJson.verification.verdict, built.bundleJson.verification.codes], ['partial', ['profile_missing']]);
  });
});
