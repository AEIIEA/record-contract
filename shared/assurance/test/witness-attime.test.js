'use strict';
// The explicit verification time (Stage 3 step 3, the reader's S3-R02):
// the reference wrapper and the one acceptance decision take `at`, hand
// it to the tool as -attime for the timestamp verification and for the
// path verification alike, and record it in the result; absent, the
// tool's own clock decides, as before. Over the preserved DigiCert
// evidence: OK at 2026-10-15 00:00 UTC, FAILED at 2040-01-01 on the
// expired certificates, as the reader showed on their own machine. Over a
// throwaway authority: a signer valid one day, checked three days on, is
// refused. A malformed time is a TypeError from the wrapper and "not
// checked" from the decision, never a silent fall-back to the clock.
// Skipped, and said so, where openssl is absent.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const ref = require('../witness/reference');
const { establish } = require('../witness/establish');
const { buildSnapshot } = require('../witness/snapshot');
const { main: establishMain } = require('../bin/witness-establish');

const W = path.join(__dirname, '..', '..', '..', 'assurance', 'witness');
const REQUEST = path.join(__dirname, '..', 'bin', 'witness-request.js');
const skip = ref.available() ? false : 'openssl is not available here; the reference procedure is exercised where it is';
const NOW = '2026-10-15T00:00:00Z';
const LATER = '2040-01-01T00:00:00Z';
const list = (dir, re) => fs.readdirSync(dir).filter((f) => re.test(f)).sort();

describe('the explicit verification time, over the preserved DigiCert evidence (S3-R02)', { skip }, () => {
  const proofs = list(path.join(W, 'proofs'), /^[0-9a-f]{64}\.tsr$/);
  const caFile = path.join(W, 'trust', 'digicert', 'root-2026-10-14.pem');
  const untrusted = path.join(W, 'trust', 'digicert', 'chain-2026-10-14.pem');
  const policy = JSON.parse(fs.readFileSync(path.join(W, 'policy', 'digicert.json'), 'utf8'));
  const inputsOf = (f) => {
    const sidecar = JSON.parse(fs.readFileSync(path.join(W, 'proofs', f.replace(/\.tsr$/, '.json')), 'utf8'));
    return { snapshot: path.join(W, 'snapshots', sidecar.snapshot.slice('sha256:'.length) + '.txt'), tsq: path.join(W, 'proofs', `req-${sidecar.request}.tsq`), tsr: path.join(W, 'proofs', f), caFile, untrusted };
  };

  it('holds at least one preserved proof to check', () => { assert.ok(proofs.length >= 1); });

  it('verify: OK at the recorded 2026 time, FAILED at 2040 with the tool\'s own reason, the command carrying -attime', () => {
    for (const f of proofs) {
      const i = inputsOf(f);
      const ok = ref.verify({ ...i, at: NOW });
      assert.equal(ok.ok, true, `${f} at ${NOW}: ${ok.reason}`);
      assert.ok(ok.command.includes('-attime') && ok.command.includes(String(Math.floor(Date.parse(NOW) / 1000))), 'the command carries the time as seconds');
      const later = ref.verify({ ...i, at: LATER });
      assert.equal(later.ok, false, `${f} at ${LATER} must fail`);
      assert.match(later.reason, /certificate verify error|expired|certificate/i);
      const dated = ref.verify({ ...i, at: new Date(NOW) });
      assert.equal(dated.ok, true, 'a Date is accepted as well as a string');
    }
  });

  it('verifyChain: every step holds at 2026 and the result records the time; at 2040 the path verification and the final verification fail at that same recorded time, the imprint and nonce bindings untouched', () => {
    for (const f of proofs) {
      const i = inputsOf(f);
      const now = ref.verifyChain({ ...i, at: NOW });
      assert.equal(now.ok, true, now.steps.filter((s) => !s.ok).map((s) => `${s.step}: ${s.detail}`).join('; '));
      assert.equal(now.at, new Date(NOW).toISOString());
      assert.ok(now.steps.some((s) => s.ok && /at the recorded time 2026-10-15T00:00:00\.000Z/.test(s.step)), 'the final step names the recorded time');
      const later = ref.verifyChain({ ...i, at: LATER });
      assert.equal(later.ok, false);
      assert.equal(later.at, new Date(LATER).toISOString());
      const failing = later.steps.filter((s) => !s.ok).map((s) => s.step);
      assert.ok(failing.some((s) => /verifies against the request and the trust anchor/.test(s)), 'the final verification fails at 2040');
      assert.ok(failing.some((s) => /algorithms are read and named/.test(s)), 'the path the tool verifies at 2040 is not found, so the algorithms along it are not named');
      for (const s of later.steps) if (/imprint is the snapshot|nonce is the request|token is granted|parses strictly/.test(s.step)) assert.equal(s.ok, true, `${s.step} does not depend on the time`);
      const clock = ref.verifyChain(i);
      assert.equal(clock.at, null, 'no time given: the result says so');
    }
  });

  it('establish: established at 2026 under the pinned policy, with the time in the result; not established at 2040, the chain named in the reasons, the policy half still judged where it can be', () => {
    for (const f of proofs) {
      const i = inputsOf(f);
      const now = establish({ ...i, policy, at: NOW });
      assert.equal(now.established, true, now.reasons.join('; '));
      assert.equal(now.at, new Date(NOW).toISOString());
      const later = establish({ ...i, policy, at: LATER });
      assert.equal(later.established, false);
      assert.equal(later.outcome, 'not_established');
      assert.equal(later.at, new Date(LATER).toISOString());
      assert.ok(later.reasons.some((r) => /^chain: .*verifies against the request and the trust anchor/.test(r)), later.reasons.join('; '));
    }
  });

  it('a malformed time is refused, never read as "now": the wrapper throws a TypeError, the decision is not checked and says why', () => {
    const i = inputsOf(proofs[0]);
    assert.throws(() => ref.verify({ ...i, at: 'yesterday' }), TypeError);
    assert.throws(() => ref.verifyChain({ ...i, at: 42 }), TypeError);
    const r = establish({ ...i, policy, at: 'yesterday' });
    assert.equal(r.outcome, 'not_checked');
    assert.ok(r.reasons.some((x) => /not checked: the chain could not be verified: the verification time/.test(x)), r.reasons.join('; '));
  });

  it('the command takes --at, prints the recorded time, and refuses a malformed one', () => {
    const i = inputsOf(proofs[0]);
    const policyFile = path.join(W, 'policy', 'digicert.json');
    const args = ['--snapshot', i.snapshot, '--request', i.tsq, '--response', i.tsr, '--trust', caFile, '--untrusted', untrusted, '--policy', policyFile];
    const now = establishMain([...args, '--at', NOW]);
    assert.equal(now.exit, 0);
    assert.ok(now.lines.some((l) => /verification time: 2026-10-15T00:00:00\.000Z, given explicitly/.test(l)));
    const later = establishMain([...args, '--at', LATER]);
    assert.equal(later.exit, 1);
    const clock = establishMain(args);
    assert.ok(clock.lines.some((l) => /verification time: the tool's own clock \(none given\)/.test(l)));
    assert.throws(() => establishMain([...args, '--at', 'yesterday']), /--at is an ISO date-time/);
  });
});

describe('the explicit verification time, over a throwaway authority whose signer lives one day', { skip }, () => {
  let dir; let tsq; let tsr; let ca; let snapshotFile;
  const sh = (args, cwd) => execFileSync('openssl', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-attime-'));
    const proofs = path.join(dir, 'proofs');
    const snap = buildSnapshot([{ path: 'manifest/symposium_session/2026-10-01.jsonl', versionId: 'null', bytes: Buffer.from('{"key":"a"}\n') }]);
    snapshotFile = path.join(dir, 'snapshot.txt');
    fs.writeFileSync(snapshotFile, snap.text);
    execFileSync(process.execPath, [REQUEST, '--snapshot', snapshotFile, '--out', proofs], { encoding: 'utf8' });
    tsq = path.join(proofs, fs.readdirSync(proofs).find((f) => /^req-[0-9a-f]{64}\.tsq$/.test(f)));
    sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=Throwaway Attime Test CA (never trusted)'], dir);
    fs.writeFileSync(path.join(dir, 'tsa.cnf'), '[req]\ndistinguished_name=dn\n[dn]\n[ext]\nextendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n');
    sh(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'tsa.key', '-out', 'tsa.csr', '-subj', '/CN=Throwaway Attime Test TSA (never trusted)', '-config', 'tsa.cnf'], dir);
    sh(['x509', '-req', '-in', 'tsa.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'tsa.pem', '-days', '1', '-extfile', 'tsa.cnf', '-extensions', 'ext'], dir);
    fs.writeFileSync(path.join(dir, 'ts.cnf'), '[tsa]\ndefault_tsa=t\n[t]\ndir=.\nserial=serial.txt\ncrypto_device=builtin\nsigner_cert=tsa.pem\ncerts=ca.pem\nsigner_key=tsa.key\nsigner_digest=sha256\ndefault_policy=1.3.6.1.4.1.99999.1\ndigests=sha256\naccuracy=secs:1\nordering=no\ntsa_name=yes\ness_cert_id_chain=no\ness_cert_id_alg=sha256\n');
    fs.writeFileSync(path.join(dir, 'serial.txt'), '01\n');
    tsr = path.join(proofs, 'response.tsr');
    const r = spawnSync('openssl', ['ts', '-reply', '-config', 'ts.cnf', '-queryfile', tsq, '-out', tsr], { cwd: dir, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    ca = path.join(dir, 'ca.pem');
  });
  after(() => { fs.rmSync(dir, { recursive: true, force: true }); });

  it('verifies now, and is refused three days on at the signer\'s expiry, the refusal carrying the tool\'s reason', () => {
    const now = ref.verify({ tsr, tsq, caFile: ca, at: new Date() });
    assert.equal(now.ok, true, now.reason);
    const later = ref.verify({ tsr, tsq, caFile: ca, at: new Date(Date.now() + 3 * 86400000) });
    assert.equal(later.ok, false);
    const chain = ref.verifyChain({ snapshot: snapshotFile, tsq, tsr, caFile: ca, at: new Date(Date.now() + 3 * 86400000) });
    assert.equal(chain.ok, false);
    assert.ok(chain.steps.some((s) => !s.ok && /verifies against the request and the trust anchor/.test(s.step)));
  });
});
