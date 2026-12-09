'use strict';
// An outside review of October 2026, its finding V1 (15 Oct):
// a timestamp reply's status text lies outside the authority's signature,
// and OpenSSL prints it, line breaks and all, before the signed token. The
// reference reading took each field from the first matching line of the
// whole reply's printout, so a copy of a real reply with a status text
// such as "Time stamp: Jan 1 00:00:00 2019 GMT" still verified, and the
// decision printed the forged time and judged a forged policy identifier.
// Here, over the real DigiCert reply: the forged copy still verifies with
// the tool (which is why the fields must come from the token), every field
// reads as the signed token's, the decision and its printout are the real
// reply's, a forged identifier no longer passes a policy that approves only
// it, and a reply with no token still reads its own status. The preserved
// files are read, never written; the forged copies live in a temporary
// directory. Skipped, and said so, where openssl is absent.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const ref = require('../witness/reference');
const { establish } = require('../witness/establish');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const W = path.join(ROOT, 'assurance', 'witness');
const BIN = path.join(__dirname, '..', 'bin', 'witness-establish.js');
const skip = ref.available() ? false : 'openssl is not available here';
const AT = '2026-10-15T12:00:00Z';

// DER, as far as a reply's status needs: a reply is SEQUENCE { status
// SEQUENCE { INTEGER, statusString SEQUENCE OF UTF8String OPTIONAL, ... },
// token OPTIONAL }.
function readTL(buf, off) { let len = buf[off + 1]; let hdr = 2; if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + buf[off + 2 + i]; hdr = 2 + n; } return { tag: buf[off], hdr, end: off + hdr + len }; }
function encLen(n) { if (n < 128) return Buffer.from([n]); const b = []; while (n) { b.unshift(n & 0xff); n = Math.floor(n / 256); } return Buffer.from([0x80 | b.length, ...b]); }
const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), encLen(body.length), body]);
function withStatusText(reply, text) {
  const outer = readTL(reply, 0); const status = readTL(reply, outer.hdr);
  const code = reply.subarray(outer.hdr + status.hdr, status.end);
  assert.equal(code.toString('hex'), '020100', 'the preserved reply carries the bare granted status, no text');
  const free = tlv(0x30, tlv(0x0c, Buffer.from(text, 'utf8')));
  return tlv(0x30, Buffer.concat([tlv(0x30, Buffer.concat([code, free])), reply.subarray(status.end, outer.end)]));
}

describe('the reference reading takes every token field from the signed token, never from the reply\'s status text (V1)', { skip }, () => {
  let dir; let real; let forged; let forgedPolicy; let refusal; let files; let policy;
  before(() => {
    // The archive's answer of 14 Oct, whose signed time and serial this test names: by its name, never
    // the first file name in order (stop 2's answer of 10 Nov, 09bc7e54…, sorts before it).
    const proof = '39c521c8987ef54d0afd3478c168d923cf669947f1d5a72f5f598befd3c85c16.tsr';
    const sidecar = JSON.parse(fs.readFileSync(path.join(W, 'proofs', proof.replace(/\.tsr$/, '.json')), 'utf8'));
    const trustDir = path.join(W, 'trust', sidecar.authority);
    const pick = (re) => fs.readdirSync(trustDir).filter((f) => re.test(f)).sort().pop();
    files = {
      snapshot: path.join(W, 'snapshots', `${sidecar.snapshot.slice('sha256:'.length)}.txt`),
      tsq: path.join(W, 'proofs', `req-${sidecar.request}.tsq`),
      caFile: path.join(trustDir, pick(/^root-\d{4}-\d{2}-\d{2}\.pem$/)),
      untrusted: path.join(trustDir, pick(/^chain-\d{4}-\d{2}-\d{2}\.pem$/)),
    };
    policy = JSON.parse(fs.readFileSync(path.join(W, 'policy', `${sidecar.authority}.json`), 'utf8'));
    real = path.join(W, 'proofs', proof);
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-v1-'));
    const bytes = fs.readFileSync(real);
    forged = path.join(dir, 'forged-time.tsr');
    fs.writeFileSync(forged, withStatusText(bytes, 'ok\nPolicy OID: 1.2.3.4.5\nSerial number: 0x01\nTime stamp: Jan  1 00:00:00 2019 GMT\nTSA: DirName:/CN=Forged'));
    forgedPolicy = path.join(dir, 'forged-policy.tsr');
    fs.writeFileSync(forgedPolicy, withStatusText(bytes, 'ok\nPolicy OID: 1.2.3.4.5'));
    refusal = path.join(dir, 'refusal.tsr');
    fs.writeFileSync(refusal, tlv(0x30, tlv(0x30, Buffer.from('020102', 'hex'))));
  });
  after(() => { if (dir) fs.rmSync(dir, { recursive: true, force: true }); });

  it('the forged copy still verifies with the tool: the status text is outside the signature, so the tool cannot be what keeps it out', () => {
    const v = ref.verify({ tsr: forged, tsq: files.tsq, caFile: files.caFile, untrusted: files.untrusted, at: AT });
    assert.equal(v.ok, true, v.reason);
    const printed = spawnSync('openssl', ['ts', '-reply', '-in', forged, '-text'], { encoding: 'utf8' }).stdout;
    assert.ok(printed.indexOf('Time stamp: Jan  1 00:00:00 2019 GMT') < printed.indexOf('TST info:'), 'the tool prints the forged line before the token');
  });
  it('every field reads as the signed token\'s: the time, the policy, the serial, the authority\'s name, the imprint, the nonce, the digest; the status is the reply\'s own', () => {
    const a = ref.inspectToken(real); const b = ref.inspectToken(forged);
    assert.ok(a.ok && b.ok, a.error || b.error);
    for (const k of ['status', 'policy', 'hash', 'imprint', 'serial', 'time', 'accuracy', 'nonce', 'tsa']) assert.equal(b[k], a[k], k);
    assert.equal(a.time, 'Oct 14 22:24:41 2026 GMT');
    assert.equal(a.policy, '2.16.840.1.114412.7.1');
    assert.equal(a.status, 'Granted.');
    assert.match(b.tokenText, /^TST info:\n/);
    assert.doesNotMatch(b.tokenText, /2019|Forged|1\.2\.3\.4\.5/, 'the reading never sees the reply\'s status text');
  });
  it('the decision over the forged copy is the real reply\'s, and so is its printout: the signed time, never the forged one', () => {
    const r = establish({ ...files, tsr: real, policy, at: AT });
    const f = establish({ ...files, tsr: forged, policy, at: AT });
    assert.equal(r.established, true, r.reasons.join('; '));
    assert.equal(f.established, true, f.reasons.join('; '));
    assert.deepEqual(f.chain.token, r.chain.token);
    const out = spawnSync(process.execPath, [BIN, '--snapshot', files.snapshot, '--request', files.tsq, '--response', forged, '--trust', files.caFile, '--untrusted', files.untrusted, '--policy', path.join(W, 'policy', 'digicert.json'), '--at', AT], { encoding: 'utf8' });
    assert.equal(out.status, 0, out.stderr + out.stdout);
    assert.match(out.stdout, /time Oct 14 22:24:41 2026 GMT; serial 0x29CA9BF72E6004773B052305496DE972/);
    assert.doesNotMatch(out.stdout, /2019|Forged/);
  });
  it('a forged identifier no longer passes a policy that approves only it: the signed identifier is the one judged (the reverse case)', () => {
    const onlyForged = { ...policy, acceptedPolicies: ['1.2.3.4.5'] };
    const f = establish({ ...files, tsr: forgedPolicy, policy: onlyForged, at: AT });
    assert.equal(f.established, false);
    assert.ok(f.reasons.some((x) => /policy_identifier_not_approved/.test(x)), f.reasons.join('; '));
    assert.equal(f.chain.token.policy, '2.16.840.1.114412.7.1');
  });
  it('a reply with no token, a refusal, still reads its own status and no token field', () => {
    const t = ref.inspectToken(refusal);
    assert.equal(t.ok, true, t.error);
    assert.equal(t.status, 'Rejected.', 'the tool\'s word for status 2');
    for (const k of ['policy', 'imprint', 'time', 'nonce', 'tsa', 'serial']) assert.equal(t[k], null, k);
    assert.equal(t.tokenText, null);
  });
});
