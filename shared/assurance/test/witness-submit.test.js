'use strict';
// Stage 2B's two commands (witness/PROCEDURE.md §3, §6), exercised against
// a local stub authority that answers with the throwaway timestamp
// authority of the reference test (never trusted, never pinned, deleted
// after): bin/witness-submit.js sends one preserved request exactly once
// with the procedure's hygiene, keeps a granted response under its own
// digest with a sidecar naming its request, captures the published trust
// material as served, and preserves every failed attempt whole and never
// as a proof; bin/witness-establish.js makes the one acceptance decision
// offline over the preserved files. Skipped, and said so, where openssl
// or curl is absent. Nothing here contacts anything beyond the loopback.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFileSync, spawnSync, spawn } = require('node:child_process');
const { buildSnapshot } = require('../witness/snapshot');
const ref = require('../witness/reference');
const { validateProof } = require('../witness/receipts');
const { sha256Hex } = require('../lib/hash');

const REQUEST = path.join(__dirname, '..', 'bin', 'witness-request.js');
const SUBMIT = path.join(__dirname, '..', 'bin', 'witness-submit.js');
const ESTABLISH = path.join(__dirname, '..', 'bin', 'witness-establish.js');
const curlAvailable = () => { try { return /^curl /.test(execFileSync('curl', ['--version'], { encoding: 'utf8' })); } catch { return false; } };
const skip = ref.available() && curlAvailable() ? false : 'openssl or curl is not available here; the submission commands are exercised where they are';

function sh(args, cwd) { return execFileSync('openssl', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); }
// The commands under test get a bare environment: a path to find curl and openssl, and the loopback kept off any proxy; nothing else.
// They run asynchronously, since the stub authority lives in this process and must keep answering while they run.
function run(script, args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [script, ...args], { env: { PATH: process.env.PATH, no_proxy: '127.0.0.1,localhost', NO_PROXY: '127.0.0.1,localhost' } });
    let out = ''; let err = '';
    child.stdout.on('data', (d) => { out += d; }); child.stderr.on('data', (d) => { err += d; });
    child.on('close', (status) => resolve({ status, out, err }));
  });
}
const today = () => new Date().toISOString().slice(0, 10);
const proofFiles = (dir) => fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => /^[0-9a-f]{64}\.tsr$/.test(f)).sort() : [];

describe('the submission and the decision, against a local stub authority', { skip }, () => {
  let dir; let proofs; let trust; let snapshotFile; let digest; let tsq; let ca; let server; let base; const seen = [];
  const tsaReply = (cfg, tsqBytes) => {
    const q = path.join(dir, `q-${seen.length}-${Math.random().toString(36).slice(2)}.tsq`);
    fs.writeFileSync(q, tsqBytes);
    const o = q.replace(/\.tsq$/, '.tsr');
    const r = spawnSync('openssl', ['ts', '-reply', '-config', cfg, '-queryfile', q, '-out', o], { cwd: dir, encoding: 'utf8' });
    if (!fs.existsSync(o)) throw new Error(r.stderr);
    return fs.readFileSync(o);
  };
  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-submit-test-'));
    proofs = path.join(dir, 'proofs'); trust = path.join(dir, 'trust');
    const snap = buildSnapshot([{ path: 'manifest/synthetic_test/2026-10-14.jsonl', versionId: 'synthetic-test-v1', bytes: Buffer.from('{"synthetic":true}\n') }]);
    snapshotFile = path.join(dir, 'snapshot.txt'); fs.writeFileSync(snapshotFile, snap.text);
    digest = snap.digest.slice('sha256:'.length);
    execFileSync(process.execPath, [REQUEST, '--snapshot', snapshotFile, '--out', proofs], { encoding: 'utf8' });
    tsq = path.join(proofs, fs.readdirSync(proofs).find((f) => /^req-[0-9a-f]{64}\.tsq$/.test(f)));
    // The throwaway authority, as in the reference test; a second configuration that rejects every sha256 request.
    sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=Throwaway Witness Test CA (never trusted)'], dir);
    fs.writeFileSync(path.join(dir, 'tsa.cnf'), '[req]\ndistinguished_name=dn\n[dn]\n[ext]\nextendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n');
    sh(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'tsa.key', '-out', 'tsa.csr', '-subj', '/CN=Throwaway Witness Test TSA (never trusted)', '-config', 'tsa.cnf'], dir);
    sh(['x509', '-req', '-in', 'tsa.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'tsa.pem', '-days', '2', '-extfile', 'tsa.cnf', '-extensions', 'ext'], dir);
    const cnf = (digests) => `[tsa]\ndefault_tsa=t\n[t]\ndir=.\nserial=serial.txt\ncrypto_device=builtin\nsigner_cert=tsa.pem\ncerts=ca.pem\nsigner_key=tsa.key\nsigner_digest=sha256\ndefault_policy=1.3.6.1.4.1.99999.1\ndigests=${digests}\naccuracy=secs:1\nordering=no\ntsa_name=yes\ness_cert_id_chain=no\ness_cert_id_alg=sha256\n`;
    fs.writeFileSync(path.join(dir, 'ts.cnf'), cnf('sha256'));
    fs.writeFileSync(path.join(dir, 'ts512.cnf'), cnf('sha512'));
    fs.writeFileSync(path.join(dir, 'serial.txt'), '01\n');
    ca = path.join(dir, 'ca.pem');
    const der = execFileSync('openssl', ['x509', '-in', ca, '-outform', 'DER'], { stdio: ['ignore', 'pipe', 'pipe'] });
    server = http.createServer((req, res) => {
      const chunks = []; req.on('data', (c) => chunks.push(c)); req.on('end', async () => {
        const body = Buffer.concat(chunks);
        seen.push({ method: req.method, url: req.url, type: req.headers['content-type'] || null, body });
        const reply = (code, type, bytes) => { res.writeHead(code, { 'Content-Type': type, 'Content-Length': bytes.length }); res.end(bytes); };
        try {
          switch (req.url) {
            case '/tsa': return reply(200, 'application/timestamp-reply', tsaReply('ts.cnf', body));
            case '/rejected': return reply(200, 'application/timestamp-reply', tsaReply('ts512.cnf', body));
            case '/other-nonce': { const o = path.join(dir, `other-${seen.length}.tsq`); sh(['ts', '-query', '-digest', digest, '-sha256', '-cert', '-out', o], dir); return reply(200, 'application/timestamp-reply', tsaReply('ts.cnf', fs.readFileSync(o))); }
            case '/error': return reply(500, 'text/plain', Buffer.from('the authority says no, and this body must be kept'));
            case '/wrong-type': return reply(200, 'text/html', Buffer.from('<html>not a token</html>'));
            case '/not-a-token': return reply(200, 'application/timestamp-reply', Buffer.from('definitely not DER'));
            case '/root.der': return reply(200, 'application/pkix-cert', der);
            case '/root.pem': return reply(200, 'application/x-pem-file', fs.readFileSync(ca));
            case '/chain.pem': return reply(200, 'application/x-pem-file', fs.readFileSync(path.join(dir, 'tsa.pem')));
            default: return reply(404, 'text/plain', Buffer.from('no such thing'));
          }
        } catch (e) { return reply(500, 'text/plain', Buffer.from(String(e.message))); }
      });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;
  });
  after(async () => { await new Promise((resolve) => server.close(resolve)); fs.rmSync(dir, { recursive: true, force: true }); });

  it('sends the preserved request exactly once with the procedure\'s hygiene, keeps the granted response under its digest with a sidecar naming the request, captures the published root and chain as served, and shows the reference chain under the captured root as the tool\'s result', async () => {
    const r = await run(SUBMIT, ['--request', tsq, '--snapshot', snapshotFile, '--authority', 'throwaway-local', '--url', `${base}/tsa`, '--out', proofs, '--trust', trust, '--root-url', `${base}/root.der`, '--chain-url', `${base}/chain.pem`]);
    assert.equal(r.status, 0, r.err + r.out);
    const posts = seen.filter((s) => s.method === 'POST');
    assert.equal(posts.length, 1, 'exactly one submission');
    assert.equal(posts[0].url, '/tsa'); assert.equal(posts[0].type, 'application/timestamp-query');
    assert.ok(posts[0].body.equals(fs.readFileSync(tsq)), 'the request bytes as preserved');
    const files = proofFiles(proofs); assert.equal(files.length, 1);
    const bytes = fs.readFileSync(path.join(proofs, files[0]));
    assert.equal(files[0], `${sha256Hex(bytes)}.tsr`, 'named by its own digest');
    const sidecar = JSON.parse(fs.readFileSync(path.join(proofs, files[0].replace(/\.tsr$/, '.json')), 'utf8'));
    const reqDigest = sha256Hex(fs.readFileSync(tsq));
    assert.deepEqual({ ...sidecar, obtainedAt: undefined }, { kind: 'rfc3161', authority: 'throwaway-local', snapshot: `sha256:${digest}`, formatVersion: 1, request: reqDigest, obtainedAt: undefined });
    assert.ok(!Number.isNaN(Date.parse(sidecar.obtainedAt)), 'obtainedAt informational');
    const p = validateProof({ digest: sha256Hex(bytes), bytes, request: fs.readFileSync(tsq), sidecar });
    assert.ok(p.ok, p.errors.join('; ')); assert.equal(p.proof.request, reqDigest);
    // The trust material: the root served as DER written as PEM, the chain, and the capture note with the digests as served.
    const rootFile = path.join(trust, `root-${today()}.pem`); const chainFile = path.join(trust, `chain-${today()}.pem`);
    assert.ok(fs.existsSync(rootFile) && fs.existsSync(chainFile));
    assert.equal(ref.rootFingerprint(rootFile).fingerprint, ref.rootFingerprint(ca).fingerprint);
    assert.deepEqual(ref.trustFile(rootFile), { ok: true, certificates: 1, others: 0, error: null });
    const note = fs.readFileSync(path.join(trust, `CAPTURE-${today()}.txt`), 'utf8');
    const der = execFileSync('openssl', ['x509', '-in', ca, '-outform', 'DER'], { stdio: ['ignore', 'pipe', 'pipe'] });
    assert.ok(note.includes(`capture ${base}/root.der: http 200; ${der.length} bytes as served, sha256:${sha256Hex(der)}`), note);
    assert.ok(note.includes(`capture ${base}/chain.pem: http 200`));
    assert.match(r.out, new RegExp(`root fingerprint: ${ref.rootFingerprint(ca).fingerprint} \\(to be pinned in the policy by a reviewed decision, never by this run\\)`));
    assert.match(r.out, /token: Granted\. policy 1\.3\.6\.1\.4\.1\.99999\.1 \(observed, not approved\); time .*; accuracy .*; serial .*; TSA .*Throwaway/);
    assert.match(r.out, /reference chain under the captured root \(the tool's result, not establishment\): every step holds/);
    assert.match(r.out, /establishment is a separate decision under the reviewed policy/);
    assert.doesNotMatch(r.out, /established:|decision: established/);
  });
  it('a second run is a second submission and a second preserved response; the first is untouched; a capture that fails is reported and the run goes on without the reference chain', async () => {
    const first = proofFiles(proofs)[0]; const firstBytes = fs.readFileSync(path.join(proofs, first));
    const r = await run(SUBMIT, ['--request', tsq, '--snapshot', snapshotFile, '--authority', 'throwaway-local', '--url', `${base}/tsa`, '--out', proofs, '--trust', trust, '--root-url', `${base}/missing`]);
    assert.equal(r.status, 0, r.err + r.out);
    assert.equal(proofFiles(proofs).length, 2);
    assert.ok(fs.readFileSync(path.join(proofs, first)).equals(firstBytes));
    assert.match(r.out, new RegExp(`capture ${base}/missing: FAILED \\(curl exit 22, http 404\\)`));
    assert.match(r.out, /reference chain not run here: no root captured/);
  });
  it('a failed attempt is preserved whole under proofs/failed and never as a proof: an HTTP error with its body kept, a wrong content type, a body that is not a token, a rejected status, another request\'s nonce', async () => {
    const count = proofFiles(proofs).length;
    const reqDigest = sha256Hex(fs.readFileSync(tsq));
    const cases = [
      ['/error', /HTTP success required; got 500 \(curl exit 22\)/, 'the authority says no, and this body must be kept'],
      ['/wrong-type', /the response is not application\/timestamp-reply \(text\/html\)/, '<html>not a token</html>'],
      ['/not-a-token', /the reference tool could not read the response as a token/, 'definitely not DER'],
      ['/rejected', /the token's status is "Rejected\.", not "Granted\."/, null],
      ['/other-nonce', /the token's nonce \(0x[0-9A-F]+\) is not the request's \(0x[0-9A-F]+\)/, null],
    ];
    const dirsBefore = fs.existsSync(path.join(proofs, 'failed')) ? fs.readdirSync(path.join(proofs, 'failed')).length : 0;
    for (const [url, reason, bodyText] of cases) {
      const r = await run(SUBMIT, ['--request', tsq, '--authority', 'throwaway-local', '--url', `${base}${url}`, '--out', proofs]);
      assert.equal(r.status, 3, `${url}: ${r.err}${r.out}`);
      assert.match(r.out, /FAILED ATTEMPT: /); assert.match(r.out, reason); assert.match(r.out, /not a proof; a retry is a new request/);
      const m = /preserved under (\S+);/.exec(r.out); assert.ok(m, r.out);
      const attempt = fs.readFileSync(path.join(m[1], 'attempt.txt'), 'utf8');
      assert.ok(attempt.startsWith('failed attempt, not a proof\n')); assert.ok(attempt.includes(`request: sha256:${reqDigest}`));
      if (bodyText) assert.equal(fs.readFileSync(path.join(m[1], 'response.bin'), 'utf8'), bodyText, `${url}: the body is kept, --fail-with-body`);
      assert.ok(fs.existsSync(path.join(m[1], 'response.headers')));
    }
    assert.equal(proofFiles(proofs).length, count, 'no proof written by any failed attempt');
    assert.equal(fs.readdirSync(path.join(proofs, 'failed')).length, dirsBefore + cases.length, 'one directory per attempt, none overwritten');
  });
  it('refuses before anything is sent: a request not named by its digest, a snapshot that is not the request\'s, a malformed authority or address, a capture address without a trust directory', async () => {
    const posts = seen.filter((s) => s.method === 'POST').length;
    const renamed = path.join(dir, 'req-' + '0'.repeat(64) + '.tsq'); fs.copyFileSync(tsq, renamed);
    const a = await run(SUBMIT, ['--request', renamed, '--authority', 'throwaway-local', '--url', `${base}/tsa`, '--out', proofs]);
    assert.equal(a.status, 2); assert.match(a.err, /not named by its own digest/);
    const otherSnap = path.join(dir, 'other-snapshot.txt'); fs.writeFileSync(otherSnap, buildSnapshot([{ path: 'manifest/synthetic_test/2026-10-15.jsonl', versionId: 'v', bytes: Buffer.from('{"b":1}\n') }]).text);
    const b = await run(SUBMIT, ['--request', tsq, '--snapshot', otherSnap, '--authority', 'throwaway-local', '--url', `${base}/tsa`, '--out', proofs]);
    assert.equal(b.status, 2); assert.match(b.err, /is not the request's imprint .*; refused before anything was sent/);
    assert.equal((await run(SUBMIT, ['--request', tsq, '--authority', 'Not Valid', '--url', `${base}/tsa`, '--out', proofs])).status, 2);
    assert.equal((await run(SUBMIT, ['--request', tsq, '--authority', 'throwaway-local', '--url', 'ftp://x', '--out', proofs])).status, 2);
    assert.equal((await run(SUBMIT, ['--request', tsq, '--authority', 'throwaway-local', '--url', `${base}/tsa`, '--out', proofs, '--root-url', `${base}/root.pem`])).status, 2);
    assert.equal(seen.filter((s) => s.method === 'POST').length, posts, 'nothing was sent');
  });
  it('the establish command decides offline over the preserved files: established under a policy that pins the captured root and approves the observed identifier; not established with the identifier unapproved or under another root; not checked with a file missing', async () => {
    const tsr = path.join(proofs, proofFiles(proofs)[0]);
    const rootFile = path.join(trust, `root-${today()}.pem`); const chainFile = path.join(trust, `chain-${today()}.pem`);
    const fp = ref.rootFingerprint(rootFile).fingerprint;
    const policyFile = path.join(dir, 'policy.json');
    const write = (p) => fs.writeFileSync(policyFile, JSON.stringify(p));
    write({ formatVersion: 1, authority: 'throwaway-local', kind: 'rfc3161', trustAnchors: [{ fingerprint: fp, subject: 'CN=Throwaway Witness Test CA (never trusted)' }], acceptedPolicies: ['1.3.6.1.4.1.99999.1'], acceptedAlgorithms: { digest: ['sha256'], signature: ['ecdsa-with-SHA256'], publicKey: ['id-ecPublicKey'] } });
    const good = await run(ESTABLISH, ['--snapshot', snapshotFile, '--request', tsq, '--response', tsr, '--trust', rootFile, '--untrusted', chainFile, '--policy', policyFile]);
    assert.equal(good.status, 0, good.err + good.out);
    assert.match(good.out, /decision: established: the token binds this snapshot's digest and this request's nonce, was signed under the pinned root with algorithms the policy accepts, and carries the time shown, under the approved policy; nothing more/);
    assert.match(good.out, /policy \(throwaway-local, format 1\): the root is pinned, the identifier approved and every algorithm met accepted/);
    assert.match(good.out, /algorithms: imprint sha256; the token signed with sha256 and ecdsa-with-SHA256; certificate signatures ecdsa-with-SHA256; keys id-ecPublicKey 256 bit; the path the tool verified: CN = Throwaway Witness Test TSA \(never trusted\) -> CN = Throwaway Witness Test CA \(never trusted\)/, 'the algorithms met are printed, read from the evidence and the tool');
    assert.equal((good.out.match(/^  ok /gm) || []).length, 10, 'every step shown, the algorithms step among them');
    write({ formatVersion: 1, authority: 'throwaway-local', kind: 'rfc3161', trustAnchors: [{ fingerprint: fp }], acceptedPolicies: [], acceptedAlgorithms: { digest: ['sha256'], signature: ['ecdsa-with-SHA256'], publicKey: ['id-ecPublicKey'] } });
    const unapproved = await run(ESTABLISH, ['--snapshot', snapshotFile, '--request', tsq, '--response', tsr, '--trust', rootFile, '--untrusted', chainFile, '--policy', policyFile]);
    assert.equal(unapproved.status, 1); assert.match(unapproved.out, /decision: not established$/m); assert.match(unapproved.out, /reason: policy: policy_identifier_not_yet_approved/);
    sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'other.key', '-out', 'other.pem', '-days', '2', '-subj', '/CN=Some Other Root'], dir);
    write({ formatVersion: 1, authority: 'throwaway-local', kind: 'rfc3161', trustAnchors: [{ fingerprint: ref.rootFingerprint(path.join(dir, 'other.pem')).fingerprint }], acceptedPolicies: ['1.3.6.1.4.1.99999.1'], acceptedAlgorithms: { digest: ['sha256'], signature: ['ecdsa-with-SHA256'], publicKey: ['id-ecPublicKey'] } });
    const otherRoot = await run(ESTABLISH, ['--snapshot', snapshotFile, '--request', tsq, '--response', tsr, '--trust', path.join(dir, 'other.pem'), '--policy', policyFile]);
    assert.equal(otherRoot.status, 1); assert.match(otherRoot.out, /certificate verify error/); assert.match(otherRoot.out, /decision: not established$/m);
    const missing = await run(ESTABLISH, ['--snapshot', snapshotFile, '--request', tsq, '--response', path.join(dir, 'none.tsr'), '--trust', rootFile, '--policy', policyFile]);
    assert.equal(missing.status, 1); assert.match(missing.out, /reason: chain: the token reads back: missing file/);
    const unreadable = await run(ESTABLISH, ['--snapshot', snapshotFile, '--request', tsq, '--response', tsr, '--trust', rootFile, '--policy', path.join(dir, 'none.json')]);
    assert.equal(unreadable.status, 2); assert.match(unreadable.err, /the policy could not be read/);
  });
  it('the submit command reads no environment variable and starts only curl and openssl; the establish command starts nothing itself, has no network module and reads no environment variable', async () => {
    const submit = fs.readFileSync(SUBMIT, 'utf8');
    assert.doesNotMatch(submit, /process\.env|require\(['"](node:)?(http|https|net|dns|tls|dgram)['"]\)|fetch\(|@aws-sdk/);
    assert.deepEqual([...new Set([...submit.matchAll(/(?:execFileSync|spawnSync)\('([^']+)'/g)].map((m) => m[1]))].sort(), ['curl', 'openssl']);
    assert.match(submit, /'--fail-with-body', '--max-time', '30', '-sS'/, 'the procedure\'s hygiene, in every curl call');
    const est = fs.readFileSync(ESTABLISH, 'utf8');
    assert.doesNotMatch(est, /process\.env|require\(['"](node:)?(http|https|net|dns|tls|dgram|child_process)['"]\)|fetch\(/);
  });
});
