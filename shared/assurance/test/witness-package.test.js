'use strict';
// The portable evidence package (witness/package.js, bin/witness-package.js;
// assurance/PLAN-2026-10-15-witness-stage-3.md draft 2), over the
// repository's own preserved evidence and over a forged package from a
// disposable local authority: every file in a built package equals its
// source byte for byte; the checksums verify; the reference tool and the
// decision command pass under the repository's policy; check() is
// integrity and structure and says so; a tampered byte anywhere is caught;
// the realistic adversary (a cryptographically valid token under an
// unauthorized root, packaged with its own root and a policy pinning it)
// passes under its own policy and fails root_not_pinned under the
// recipient's; unsafe paths, duplicates, extra and missing files, a
// modified checksum file and an unknown format version are refused; two
// builds give identical archives; the sources write only where told,
// send nothing and read no environment variable.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { execFileSync, spawnSync } = require('node:child_process');
const pkg = require('../witness/package');
const ref = require('../witness/reference');
const { establish } = require('../witness/establish');
const { buildReceiptSet } = require('../witness/receipts');
const { sha256Hex, parseChecksums } = require('../lib/hash');
const { tar } = require('../lib/tar');
const { tarNames, readTarGz } = require('../bin/witness-package');

const REPO = path.join(__dirname, '..', '..', '..');
const WITNESS = path.join(REPO, 'assurance', 'witness');
const BIN = path.join(__dirname, '..', 'bin', 'witness-package.js');
const ARCHIVE = '2e9a579b683d45e1687badea672696beebe76a5d606183a99cf52d9629e2b440';
const SYNTHETIC = '60d98ca15975bfbf02b0914da446fa220e205849dee927f97de445aaa507b550';
const openssl = ref.available();
const run = (args, cwd) => { const r = spawnSync(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8', env: { PATH: process.env.PATH } }); return { status: r.status, out: r.stdout || '', err: r.stderr || '' }; };
const sh = (args, cwd) => execFileSync('openssl', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
const writeMap = (dir, files) => { for (const [p, b] of files) { fs.mkdirSync(path.dirname(path.join(dir, p)), { recursive: true }); fs.writeFileSync(path.join(dir, p), b); } };

describe('the portable evidence package', () => {
  let tmp;
  before(() => { tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-package-')); });
  after(() => { fs.rmSync(tmp, { recursive: true, force: true }); });

  it('builds the archive snapshot\'s package from the repository\'s preserved files, every file byte for byte its source, the inventory and the checksums exact, and check() passes while saying what it did not establish', () => {
    const out = path.join(tmp, 'archive');
    const r = run(['build', '--snapshot', ARCHIVE, '--witness', WITNESS, '--out', out, '--commit', 'abcdef12']);
    assert.equal(r.status, 0, r.err + r.out);
    const meta = JSON.parse(fs.readFileSync(path.join(out, 'PACKAGE.json'), 'utf8'));
    assert.equal(meta.formatVersion, 2, 'built today: format 2 (the by-hand step reads the signed token alone)'); assert.deepEqual([...pkg.KNOWN_FORMATS], [1, 2]); assert.equal(meta.snapshot, `sha256:${ARCHIVE}`); assert.equal(meta.manifests, 84);
    assert.deepEqual(meta.authorities, ['digicert']); assert.equal(meta.proofs.length, 1);
    assert.equal(meta.builtFrom.repositoryCommit, 'abcdef12'); assert.match(meta.builtFrom.note, /provenance only.*never which verifier to trust/);
    for (const f of meta.files) {
      const src = fs.readFileSync(path.join(WITNESS, f.path)); const got = fs.readFileSync(path.join(out, f.path));
      assert.ok(got.equals(src), `${f.path}: byte for byte its source`); assert.equal(sha256Hex(got), f.sha256); assert.equal(got.length, f.bytes);
    }
    const expected = ['policy/digicert.json', `proofs/${meta.proofs[0].digest}.json`, `proofs/${meta.proofs[0].digest}.tsr`, `proofs/req-${meta.proofs[0].request}.tsq`, `receipts/${ARCHIVE}.json`, `snapshots/${ARCHIVE}.txt`];
    const trust = fs.readdirSync(path.join(WITNESS, 'trust', 'digicert')).sort().map((n) => `trust/digicert/${n}`);
    assert.deepEqual(meta.files.map((f) => f.path), [...expected, ...trust].sort());
    const sums = parseChecksums(fs.readFileSync(path.join(out, 'checksums.sha256'), 'utf8'));
    assert.deepEqual(sums.map((e) => e.path).sort(), [...meta.files.map((f) => f.path), 'PACKAGE.json', 'VERIFY.md'].sort(), 'the checksums cover every file but themselves');
    for (const e of sums) assert.equal(sha256Hex(fs.readFileSync(path.join(out, e.path))), e.hex);
    const verify = fs.readFileSync(path.join(out, 'VERIFY.md'), 'utf8');
    assert.match(verify, /never a statement of which verifier you should trust/); assert.match(verify, /## 4b\. By hand, with OpenSSL alone/); assert.match(verify, /-token_out -out token\.der`, read it, `openssl ts -reply -in token\.der -token_in -text`/, 'by hand, the fields are read from the signed token alone (V1)'); assert.doesNotMatch(verify, /\.tsr -text`/, 'never from the whole reply'); assert.match(verify, /It is not authenticity, trust or time/);
    const c = run(['check', out]);
    assert.equal(c.status, 0, c.err + c.out); assert.match(c.out, /^witness package check: ok; \d+ file\(s\)/); assert.match(c.out, /not checked: authenticity, trust or time/);
    assert.match(r.out, /built from repository commit abcdef12: provenance, never a trust anchor/);
    const again = run(['build', '--snapshot', ARCHIVE, '--witness', WITNESS, '--out', out]);
    assert.equal(again.status, 2, 'an existing folder is never written over'); assert.match(again.err, /exists; a package is never written over anything/);
  });
  it('format 1 keeps its own words, so the package built on 2026-10-15 still rebuilds byte for byte; format 2 reads the token\'s fields from the signed token alone (V1); the two differ in that step and nowhere else', () => {
    const out = path.join(tmp, 'archive');
    const meta = JSON.parse(fs.readFileSync(path.join(out, 'PACKAGE.json'), 'utf8'));
    const files = new Map(); for (const f of [...meta.files.map((x) => x.path), 'PACKAGE.json']) files.set(f, fs.readFileSync(path.join(out, f)));
    const one = pkg.renderVerify({ ...meta, formatVersion: 1 }, files);
    const two = pkg.renderVerify({ ...meta, formatVersion: 2 }, files);
    assert.match(one, /Read the token, `openssl ts -reply -in proofs\/[0-9a-f]{64}\.tsr -text`, and compare its `Policy OID`/);
    assert.doesNotMatch(one, /token_in/);
    assert.match(two, /-token_out -out token\.der`, read it, `openssl ts -reply -in token\.der -token_in -text`, and under `TST info` compare its `Policy OID`/);
    assert.doesNotMatch(two, /\.tsr -text`/);
    const others = (s) => s.split('\n').filter((l) => !l.startsWith('If you cannot run Node')).join('\n');
    assert.equal(others(one), others(two));
  });
  it('the recipient\'s replay passes from the package alone with the reference tool, and the decision under the repository\'s policy is established', { skip: openssl ? false : 'openssl absent' }, () => {
    const out = path.join(tmp, 'archive');
    const meta = JSON.parse(fs.readFileSync(path.join(out, 'PACKAGE.json'), 'utf8'));
    const p = meta.proofs[0];
    const root = meta.files.map((f) => f.path).find((f) => /^trust\/digicert\/root-/.test(f)); const chain = meta.files.map((f) => f.path).find((f) => /^trust\/digicert\/chain-/.test(f));
    const v = spawnSync('openssl', ['ts', '-verify', '-queryfile', `proofs/req-${p.request}.tsq`, '-in', `proofs/${p.digest}.tsr`, '-CAfile', root, '-untrusted', chain], { cwd: out, encoding: 'utf8' });
    assert.match(v.stdout, /Verification: OK/, v.stderr);
    const d = establish({ snapshot: path.join(out, `snapshots/${ARCHIVE}.txt`), tsq: path.join(out, `proofs/req-${p.request}.tsq`), tsr: path.join(out, `proofs/${p.digest}.tsr`), caFile: path.join(out, root), untrusted: path.join(out, chain), policy: JSON.parse(fs.readFileSync(path.join(WITNESS, 'policy', 'digicert.json'), 'utf8')) });
    assert.equal(d.established, true, d.reasons.join('; '));
  });
  it('a tampered byte in any file is caught by check(), and a tampered snapshot, request, response or root fails the decision at a named step', { skip: openssl ? false : 'openssl absent' }, () => {
    const out = path.join(tmp, 'archive');
    const meta = JSON.parse(fs.readFileSync(path.join(out, 'PACKAGE.json'), 'utf8'));
    const files = new Map(); for (const f of [...meta.files.map((x) => x.path), 'PACKAGE.json', 'VERIFY.md', 'checksums.sha256']) files.set(f, fs.readFileSync(path.join(out, f)));
    for (const f of meta.files.map((x) => x.path)) {
      const copy = new Map(files); const b = Buffer.from(copy.get(f)); b[b.length - 1] ^= 1; copy.set(f, b);
      const c = pkg.check(copy); assert.equal(c.ok, false, f); assert.ok(c.errors.some((e) => e.startsWith('checksums_mismatch') || e.startsWith('inventory_digest_mismatch')), `${f}: ${c.errors.join('; ')}`);
    }
    const p = meta.proofs[0]; const root = meta.files.map((f) => f.path).find((f) => /^trust\/digicert\/root-/.test(f));
    const policy = JSON.parse(fs.readFileSync(path.join(WITNESS, 'policy', 'digicert.json'), 'utf8'));
    const tampered = (rel) => { const dir = fs.mkdtempSync(path.join(tmp, 'tamper-')); for (const [k, b] of files) { fs.mkdirSync(path.dirname(path.join(dir, k)), { recursive: true }); const bytes = Buffer.from(b); if (k === rel) bytes[bytes.length - 2] ^= 1; fs.writeFileSync(path.join(dir, k), bytes); } return dir; };
    const args = (dir) => ({ snapshot: path.join(dir, `snapshots/${ARCHIVE}.txt`), tsq: path.join(dir, `proofs/req-${p.request}.tsq`), tsr: path.join(dir, `proofs/${p.digest}.tsr`), caFile: path.join(dir, root), policy });
    const s = establish(args(tampered(`snapshots/${ARCHIVE}.txt`))); assert.equal(s.established, false); assert.ok(s.reasons.some((x) => /^chain: the (snapshot|request's imprint|token's imprint)/.test(x)), s.reasons.join('; '));
    const q = establish(args(tampered(`proofs/req-${p.request}.tsq`))); assert.equal(q.established, false);
    const t = establish(args(tampered(`proofs/${p.digest}.tsr`))); assert.equal(t.established, false);
    const rt = establish(args(tampered(root))); assert.equal(rt.established, false);
  });
  it('the realistic adversary: a cryptographically valid token from a disposable authority under an unauthorized root, packaged with that root and a policy pinning it, passes check(), passes under its own policy, and fails root_not_pinned under the recipient\'s policy', { skip: openssl ? false : 'openssl absent' }, () => {
    const dir = fs.mkdtempSync(path.join(tmp, 'forged-'));
    // The disposable authority, as the reference test makes one; never trusted by anything of ours.
    sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=Forged Witness Test CA (never trusted)'], dir);
    fs.writeFileSync(path.join(dir, 'tsa.cnf'), '[req]\ndistinguished_name=dn\n[dn]\n[ext]\nextendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n');
    sh(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'tsa.key', '-out', 'tsa.csr', '-subj', '/CN=Forged Witness Test TSA (never trusted)', '-config', 'tsa.cnf'], dir);
    sh(['x509', '-req', '-in', 'tsa.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'tsa.pem', '-days', '2', '-extfile', 'tsa.cnf', '-extensions', 'ext'], dir);
    fs.writeFileSync(path.join(dir, 'ts.cnf'), '[tsa]\ndefault_tsa=t\n[t]\ndir=.\nserial=serial.txt\ncrypto_device=builtin\nsigner_cert=tsa.pem\ncerts=ca.pem\nsigner_key=tsa.key\nsigner_digest=sha256\ndefault_policy=1.3.6.1.4.1.99999.1\ndigests=sha256\naccuracy=secs:1\nordering=no\ntsa_name=yes\ness_cert_id_chain=no\ness_cert_id_alg=sha256\n');
    fs.writeFileSync(path.join(dir, 'serial.txt'), '01\n');
    // A valid request over the real archive snapshot's digest, and a valid token under the forged root.
    sh(['ts', '-query', '-digest', ARCHIVE, '-sha256', '-cert', '-out', 'forged.tsq'], dir);
    const r = spawnSync('openssl', ['ts', '-reply', '-config', 'ts.cnf', '-queryfile', 'forged.tsq', '-out', 'forged.tsr'], { cwd: dir, encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr);
    const tsq = fs.readFileSync(path.join(dir, 'forged.tsq')); const tsr = fs.readFileSync(path.join(dir, 'forged.tsr'));
    const reqDigest = sha256Hex(tsq); const tsrDigest = sha256Hex(tsr);
    // A forged witness directory: the real snapshot, the forged proof, the forged root and chain, a policy pinning the forged root.
    const w = path.join(dir, 'witness');
    const forgedFp = ref.rootFingerprint(path.join(dir, 'ca.pem')).fingerprint;
    const sidecar = { kind: 'rfc3161', authority: 'forged-local', snapshot: `sha256:${ARCHIVE}`, formatVersion: 1, request: reqDigest, obtainedAt: '2026-10-15T00:00:00Z' };
    const forgedPolicy = { formatVersion: 1, authority: 'forged-local', kind: 'rfc3161', trustAnchors: [{ fingerprint: forgedFp, subject: 'CN=Forged Witness Test CA (never trusted)' }], acceptedPolicies: ['1.3.6.1.4.1.99999.1'], acceptedAlgorithms: { digest: ['sha256'], signature: ['ecdsa-with-SHA256'], publicKey: ['id-ecPublicKey'] }, notes: 'a forger\'s policy, pinning the forger\'s root; never the recipient\'s' };
    writeMap(w, new Map([
      [`snapshots/${ARCHIVE}.txt`, fs.readFileSync(path.join(WITNESS, 'snapshots', `${ARCHIVE}.txt`))],
      [`proofs/req-${reqDigest}.tsq`, tsq], [`proofs/${tsrDigest}.tsr`, tsr], [`proofs/${tsrDigest}.json`, Buffer.from(JSON.stringify(sidecar, null, 2) + '\n')],
      [`receipts/${ARCHIVE}.json`, Buffer.from(JSON.stringify(buildReceiptSet(`sha256:${ARCHIVE}`, [{ digest: tsrDigest, snapshot: `sha256:${ARCHIVE}` }]), null, 2) + '\n')],
      ['trust/forged-local/root-2026-10-15.pem', fs.readFileSync(path.join(dir, 'ca.pem'))], ['trust/forged-local/chain-2026-10-15.pem', fs.readFileSync(path.join(dir, 'tsa.pem'))],
      ['trust/forged-local/CAPTURE-2026-10-15.txt', Buffer.from('a forger\'s capture note\n')],
      ['policy/forged-local.json', Buffer.from(JSON.stringify(forgedPolicy, null, 2) + '\n')],
    ]));
    const out = path.join(dir, 'package');
    const b = run(['build', '--snapshot', ARCHIVE, '--witness', w, '--out', out]);
    assert.equal(b.status, 0, b.err + b.out);
    const c = run(['check', out]); assert.equal(c.status, 0, 'check is integrity and structure: the forged package is internally consistent, and check says that is all it checked');
    assert.match(c.out, /not checked: authenticity, trust or time/);
    const files = { snapshot: path.join(out, `snapshots/${ARCHIVE}.txt`), tsq: path.join(out, `proofs/req-${reqDigest}.tsq`), tsr: path.join(out, `proofs/${tsrDigest}.tsr`), caFile: path.join(out, 'trust/forged-local/root-2026-10-15.pem'), untrusted: path.join(out, 'trust/forged-local/chain-2026-10-15.pem') };
    const own = establish({ ...files, policy: JSON.parse(fs.readFileSync(path.join(out, 'policy/forged-local.json'), 'utf8')) });
    assert.equal(own.established, true, 'under the package\'s own policy the forgery passes, which is why the package\'s policy is never the recipient\'s');
    const recipient = establish({ ...files, policy: JSON.parse(fs.readFileSync(path.join(WITNESS, 'policy', 'digicert.json'), 'utf8')) });
    assert.equal(recipient.established, false); assert.ok(recipient.reasons.some((x) => /^policy: root_not_pinned/.test(x)), recipient.reasons.join('; '));
    assert.equal(recipient.chain.ok, true, 'the cryptography holds; the trust does not, and that is the boundary');
  });
  it('check() refuses an unsafe path, a duplicate inventory entry, a file the inventory does not name, a missing named file, a modified checksum file and an unknown format version, each by name', () => {
    const out = path.join(tmp, 'archive');
    const meta = JSON.parse(fs.readFileSync(path.join(out, 'PACKAGE.json'), 'utf8'));
    const base = new Map(); for (const f of [...meta.files.map((x) => x.path), 'PACKAGE.json', 'VERIFY.md', 'checksums.sha256']) base.set(f, fs.readFileSync(path.join(out, f)));
    const withMeta = (m) => { const copy = new Map(base); copy.set('PACKAGE.json', Buffer.from(JSON.stringify(m))); return copy; };
    assert.ok(pkg.check(base).ok);
    for (const bad of ['../escape', '/abs', 'a\\b', 'x/../y', 'bad\u0000name']) { const copy = new Map(base); copy.set(bad, Buffer.from('x')); const c = pkg.check(copy); assert.equal(c.ok, false); assert.ok(c.errors.some((e) => e.startsWith('unsafe_path')), `${bad}: ${c.errors.join('; ')}`); }
    const dup = withMeta({ ...meta, files: [...meta.files, meta.files[0]] }); assert.ok(pkg.check(dup).errors.some((e) => e.startsWith('inventory_duplicate')));
    const extra = new Map(base); extra.set('extra.txt', Buffer.from('not named')); assert.ok(pkg.check(extra).errors.some((e) => e === 'file_not_in_inventory: extra.txt'));
    const missing = new Map(base); missing.delete(meta.files[0].path); assert.ok(pkg.check(missing).errors.some((e) => e === `inventory_file_missing: ${meta.files[0].path}`));
    const sums = new Map(base); sums.set('checksums.sha256', Buffer.from(base.get('checksums.sha256').toString('utf8').replace(/^[0-9a-f]/, (c) => (c === '0' ? '1' : '0')))); assert.ok(pkg.check(sums).errors.some((e) => e.startsWith('checksums_mismatch')));
    const version = withMeta({ ...meta, formatVersion: 3 }); assert.ok(pkg.check(version).errors.some((e) => e.startsWith('format_version_unknown: 3 (this checker knows 1 and 2)')));
    const noMeta = new Map(base); noMeta.delete('PACKAGE.json'); assert.ok(pkg.check(noMeta).errors.includes('package_json_missing'));
    assert.deepEqual(pkg.check('nope').ok, false);
  });
  it('writes a reproducible .tar.gz that reads back as the same package, two builds giving identical bytes; a duplicate entry in an archive is refused by name', () => {
    const t1 = path.join(tmp, 'one.tar.gz'); const t2 = path.join(tmp, 'two.tar.gz');
    const a = run(['build', '--snapshot', SYNTHETIC, '--witness', WITNESS, '--out', path.join(tmp, 'syn1'), '--tar', t1, '--commit', 'abcdef12']);
    assert.equal(a.status, 0, a.err + a.out); assert.match(a.out, /archive: .*one\.tar\.gz \(\d+ bytes; sha256:[0-9a-f]{64}; reproducible/);
    const b = run(['build', '--snapshot', SYNTHETIC, '--witness', WITNESS, '--out', path.join(tmp, 'syn2'), '--tar', t2, '--commit', 'abcdef12']);
    assert.equal(b.status, 0, b.err + b.out);
    assert.ok(fs.readFileSync(t1).equals(fs.readFileSync(t2)), 'two builds, identical archives');
    const files = readTarGz(t1);
    assert.deepEqual(pkg.check(files), { ...pkg.check(files), ok: true });
    const c = run(['check', t1]); assert.equal(c.status, 0, c.err + c.out);
    // An archive with the same entry twice: two single-file tars spliced (the first without its end-of-archive blocks).
    const one = tar(new Map([['PACKAGE.json', Buffer.from('{}')]]), { mtime: 0 }); const body = one.subarray(0, one.length - 1024);
    const spliced = Buffer.concat([body, one]);
    assert.deepEqual(tarNames(spliced), ['PACKAGE.json', 'PACKAGE.json']);
    const dupFile = path.join(tmp, 'dup.tar.gz'); fs.writeFileSync(dupFile, zlib.gzipSync(spliced));
    assert.throws(() => readTarGz(dupFile), /duplicate entry in the archive: PACKAGE\.json/);
    const d = run(['check', dupFile]); assert.equal(d.status, 2); assert.match(d.err, /duplicate entry/);
  });
  it('a reduced but self-consistent package, missing a file its own claims need, is refused by name as incomplete (the reader\'s P3-02); the real package passes; a disagreeing sidecar or receipt set is refused', () => {
    const { buildChecksums } = require('../lib/hash');
    const out = path.join(tmp, 'archive');
    const meta = JSON.parse(fs.readFileSync(path.join(out, 'PACKAGE.json'), 'utf8'));
    const base = new Map(); for (const f of [...meta.files.map((x) => x.path), 'PACKAGE.json', 'VERIFY.md', 'checksums.sha256']) base.set(f, fs.readFileSync(path.join(out, f)));
    // A package rebuilt around whatever is left: the inventory and the
    // checksums regenerated, so every other check passes.
    const consistent = (files, metaPatch = {}) => {
      const copy = new Map([...files].filter(([p]) => !pkg.META_FILES.includes(p)));
      const inventory = [...copy.keys()].sort().map((p) => ({ path: p, sha256: sha256Hex(copy.get(p)), bytes: copy.get(p).length }));
      const m = { ...meta, ...metaPatch, files: inventory };
      copy.set('PACKAGE.json', Buffer.from(JSON.stringify(m, null, 2) + '\n')); copy.set('VERIFY.md', files.get('VERIFY.md')); copy.set('checksums.sha256', buildChecksums(copy));
      return copy;
    };
    const onlyClaims = (c) => c.errors.every((e) => /^(claim|claims_|receipt_set|policy_names|authority_)/.test(e));
    assert.ok(pkg.check(consistent(base)).ok, 'the real package, regenerated, still passes');
    const p0 = meta.proofs[0]; const a0 = meta.authorities[0]; const snapHex = meta.snapshot.slice('sha256:'.length);
    const rootName = [...base.keys()].find((k) => k.startsWith(`trust/${a0}/root-`));
    for (const [rel, expect] of [
      [`proofs/${p0.digest}.tsr`, `claim_needs_file_missing: proofs/${p0.digest}.tsr`],
      [`proofs/${p0.digest}.json`, `claim_needs_file_missing: proofs/${p0.digest}.json`],
      [`proofs/req-${p0.request}.tsq`, `claim_needs_file_missing: proofs/req-${p0.request}.tsq`],
      [`receipts/${snapHex}.json`, `claim_needs_file_missing: receipts/${snapHex}.json`],
      [`policy/${a0}.json`, `claim_needs_file_missing: policy/${a0}.json`],
      [rootName, `claim_needs_file_missing: trust/${a0}/root-<date>.pem`],
    ]) {
      const reduced = new Map(base); reduced.delete(rel);
      const c = pkg.check(consistent(reduced));
      assert.equal(c.ok, false, rel);
      assert.ok(c.errors.includes(expect), `${rel}: ${c.errors.join('; ')}`);
      assert.ok(onlyClaims(c), `${rel}: self-consistent apart from the claim: ${c.errors.join('; ')}`);
    }
    // The claims themselves emptied: nothing could establish a time.
    const none = pkg.check(consistent(base, { proofs: [] })); assert.ok(none.errors.some((e) => e.startsWith('claims_no_proof')));
    const noAuth = pkg.check(consistent(base, { authorities: [] })); assert.ok(noAuth.errors.some((e) => e.startsWith('claims_no_authority')) && noAuth.errors.includes(`claim_authority_not_declared: ${a0}`));
    // A sidecar that names another request, or a receipt set that lists another proof, disagrees with the claims.
    const sidecar = JSON.parse(base.get(`proofs/${p0.digest}.json`).toString('utf8'));
    const turned = new Map(base); turned.set(`proofs/${p0.digest}.json`, Buffer.from(JSON.stringify({ ...sidecar, request: 'f'.repeat(64) })));
    assert.ok(pkg.check(consistent(turned)).errors.includes(`claim_sidecar_disagrees: proofs/${p0.digest}.json`));
    const otherSet = new Map(base); otherSet.set(`receipts/${snapHex}.json`, Buffer.from(JSON.stringify({ snapshot: meta.snapshot, proofs: ['e'.repeat(64)] })));
    assert.ok(pkg.check(consistent(otherSet)).errors.includes(`receipt_set_disagrees: receipts/${snapHex}.json`));
    const otherPolicy = new Map(base); otherPolicy.set(`policy/${a0}.json`, Buffer.from(JSON.stringify({ ...JSON.parse(base.get(`policy/${a0}.json`).toString('utf8')), authority: 'someone-else' })));
    assert.ok(pkg.check(consistent(otherPolicy)).errors.includes(`policy_names_other_authority: policy/${a0}.json`));
    // The note says what this is and is not.
    const c = pkg.check(base);
    assert.ok(c.notes[0].includes('the files the package\'s own claims need are present'));
    assert.ok(c.notes[1].startsWith('not checked: authenticity, trust or time'));
  });
  it('an untrusted archive is refused before it is parsed when its file or its unpacked bytes exceed the ceilings (the reader\'s P3-01), and the real archive still reads', () => {
    const { ARCHIVE_CEILINGS } = require('../bin/witness-package');
    assert.ok(ARCHIVE_CEILINGS.compressed < ARCHIVE_CEILINGS.unpacked);
    const { LIMITS } = require('../lib/untar');
    assert.ok(ARCHIVE_CEILINGS.unpacked <= LIMITS.bytes, 'zlib refuses before the tar reader would have to');
    // A small file that unpacks to more than the ceiling: zeros compress about a thousand to one.
    const bomb = path.join(tmp, 'bomb.tar.gz');
    fs.writeFileSync(bomb, zlib.gzipSync(Buffer.alloc(ARCHIVE_CEILINGS.unpacked + 1024 * 1024)));
    assert.ok(fs.statSync(bomb).size < ARCHIVE_CEILINGS.compressed, 'the file itself is small');
    assert.throws(() => readTarGz(bomb), /refused: the archive unpacks to more than \d+ bytes; a witness package is well under a megabyte/);
    const b = run(['check', bomb]); assert.equal(b.status, 2); assert.match(b.err, /unpacks to more than/);
    // A file larger than the compressed ceiling is refused by its size, unread.
    const big = path.join(tmp, 'big.tar.gz');
    fs.writeFileSync(big, Buffer.alloc(ARCHIVE_CEILINGS.compressed + 1));
    assert.throws(() => readTarGz(big), /refused: the archive is \d+ bytes, more than \d+; a witness package is well under a megabyte/);
    const g = run(['check', big]); assert.equal(g.status, 2); assert.match(g.err, /more than/);
    // The committed archive is far under both and reads as before.
    const real = path.join(WITNESS, 'packages', `${ARCHIVE}.tar.gz`);
    assert.ok(fs.statSync(real).size < 1024 * 1024);
    assert.ok(pkg.check(readTarGz(real)).ok);
  });
  it('the module and the command read no environment variable, have no network module, and write only under --out and --tar', () => {
    const mod = fs.readFileSync(path.join(__dirname, '..', 'witness', 'package.js'), 'utf8');
    const bin = fs.readFileSync(BIN, 'utf8');
    for (const src of [mod, bin]) assert.doesNotMatch(src, /process\.env|require\(['"](node:)?(http|https|net|dns|tls|dgram|child_process)['"]\)|fetch\(/);
    assert.doesNotMatch(mod, /writeFile|mkdir|appendFile|rmSync|unlink/, 'the module never writes');
    assert.equal((bin.match(/writeFileSync\(/g) || []).length, 2, 'the command writes exactly twice: the folder\'s files and the archive');
    assert.match(bin, /flag: 'wx'/);
  });
});
