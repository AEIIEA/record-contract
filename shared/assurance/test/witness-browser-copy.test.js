'use strict';
// The witness in the browser copy equals Node's (the step 4 specification's
// browser composition): the copy carries witness/native/reading.js,
// witness/coverage.js, witness/snapshot.js and witness/receipts.js
// unchanged, and over the preserved DigiCert proofs, at the recorded time
// and at 2040, with a swapped snapshot, a malformed time and a policy
// pinning another root, the reading in a bare context equals Node's in
// every field; the record-to-witness chain, in each of its five outcomes,
// equals Node's step for step; the inventories parse to the same lines and
// identities, and the identity encoding refuses exactly what Node refuses.
// Then in a real Chromium, when one is installed (CI has none; the test
// says so and skips): the loader refuses a runtime whose bytes do not match
// the committed hash and a module whose bytes do not hash to it before
// anything runs, loads the committed checker by its hashes, and the page's
// decision and chain equal Node's.
const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const http = require('node:http');
const F = require('./_fixture');
const { OUT, GLOBAL_NAME } = require('../browser/build');
const { loadNativeModule, WASM, RUNTIME } = require('../witness/native/load-node');
const { nativeRead, STEP_CODES: READING_STEP_CODES, ALIASES } = require('../witness/native/reading');
const { coverage, STEP_CODES: COVERAGE_STEP_CODES, archivePath } = require('../witness/coverage');
const { buildSnapshot, parseSnapshot } = require('../witness/snapshot');
const { findChromium, withPage } = require('./_chromium');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const W = path.join(ROOT, 'assurance', 'witness');
const NATIVE = path.join(__dirname, '..', 'witness', 'native');
const LOADER = path.join(NATIVE, 'load-browser.js');
const HASHES = JSON.parse(fs.readFileSync(path.join(NATIVE, 'HASHES.json'), 'utf8'));
const NOW = '2026-10-15T00:00:00Z';
const LATER = '2040-01-01T00:00:00Z';
const plain = (x) => JSON.parse(JSON.stringify(x));
const u8 = (b) => new Uint8Array(b);

// The preserved inputs, as the native reading's test takes them.
const proofs = fs.readdirSync(path.join(W, 'proofs')).filter((f) => /^[0-9a-f]{64}\.tsr$/.test(f)).sort();
const trustPem = fs.readFileSync(path.join(W, 'trust', 'digicert', 'root-2026-10-14.pem'), 'utf8');
const untrustedPem = fs.readFileSync(path.join(W, 'trust', 'digicert', 'chain-2026-10-14.pem'), 'utf8');
const policy = JSON.parse(fs.readFileSync(path.join(W, 'policy', 'digicert.json'), 'utf8'));
const inputsOf = (f) => {
  const sidecar = JSON.parse(fs.readFileSync(path.join(W, 'proofs', f.replace(/\.tsr$/, '.json')), 'utf8'));
  return { snapshot: fs.readFileSync(path.join(W, 'snapshots', sidecar.snapshot.slice('sha256:'.length) + '.txt')), request: fs.readFileSync(path.join(W, 'proofs', `req-${sidecar.request}.tsq`)), response: fs.readFileSync(path.join(W, 'proofs', f)), trustPem, untrustedPem, policy };
};
const otherRootPolicy = { ...policy, trustAnchors: [{ ...policy.trustAnchors[0], fingerprint: 'sha256:' + 'f'.repeat(64) }] };
const READINGS = [];
for (const f of proofs) {
  const i = inputsOf(f);
  // The other proof over another inventory: two answers may share one (stop 2's closing answered
  // over stop 1's inventory of 2 Nov again), and a swap to the same bytes swaps nothing.
  const other = proofs.find((g) => g !== f && !inputsOf(g).snapshot.equals(i.snapshot));
  READINGS.push({ name: `${f} at the recorded time`, args: { ...i, at: NOW }, outcome: 'established' });
  READINGS.push({ name: `${f} at 2040`, args: { ...i, at: LATER }, outcome: 'not_established' });
  if (other) READINGS.push({ name: `${f} with the other proof's snapshot`, args: { ...i, snapshot: inputsOf(other).snapshot, at: NOW }, outcome: 'not_established' });
  READINGS.push({ name: `${f} at a malformed time`, args: { ...i, at: 'yesterday' }, outcome: 'not_checked' });
  READINGS.push({ name: `${f} under a policy pinning another root`, args: { ...i, policy: otherRootPolicy, at: NOW }, outcome: 'not_established' });
}

// The chain's inputs, as the coverage test takes them: the proving-ground
// record and its line, a synthetic witnessed file holding the line.
const record = fs.readFileSync(F.fixturePath(F.RECORD_FILE));
const line = fs.readFileSync(F.fixturePath(F.INDEX_FILE));
const otherLine = Buffer.from(JSON.stringify({ timestamp: '2026-10-11T09:00:00.000Z', artifactType: 'symposium_session', runType: 'runtime', sessionId: 'sym_other', schemaVersion: '1.3.0', source: 'symposium', origin: 'synthetic', key: 'symposium_session/1.3.0/runtime/other.json', sha256: 'sha256:' + 'a'.repeat(64) }) + '\n');
const PATH = 'manifest/symposium_session/2026-10-11.jsonl';
const manifest = Buffer.concat([otherLine, line]);
const inventory = Buffer.from(buildSnapshot([{ path: PATH, versionId: 'v-witnessed', bytes: manifest }]).text, 'utf8');
const CHAINS = [
  { name: 'covered', args: { record, line, inventory, manifest, manifestVersion: 'v-witnessed' }, outcome: 'covered' },
  { name: 'not checked, the witnessed file not available', args: { record, line, inventory, unavailable: 'versioned reads are not available here' }, outcome: 'not_checked' },
  { name: 'refused, a file at another version', args: { record, line, inventory, manifest, manifestVersion: 'v-current' }, outcome: 'refused' },
  { name: 'not covered, the day not listed', args: { record, line, inventory: Buffer.from(buildSnapshot([{ path: 'manifest/symposium_session/2026-10-10.jsonl', versionId: 'v', bytes: Buffer.from('{}\n') }]).text) }, outcome: 'not_covered' },
  { name: 'not covered, the line absent', args: { record, line, inventory: Buffer.from(buildSnapshot([{ path: PATH, versionId: 'v2', bytes: otherLine }]).text), manifest: otherLine, manifestVersion: 'v2' }, outcome: 'not_covered' },
  { name: 'refused, the record\'s bytes not the line\'s', args: { record: Buffer.concat([record, Buffer.from(' ')]), line, inventory, manifest, manifestVersion: 'v-witnessed' }, outcome: 'refused' },
];
const BYTE_FIELDS = ['snapshot', 'request', 'response', 'record', 'line', 'inventory', 'manifest'];
// The same arguments with every byte field as a plain Uint8Array of this realm, as a page would hold them.
const asPage = (args) => { const out = { ...args }; for (const k of BYTE_FIELDS) if (Buffer.isBuffer(out[k])) out[k] = u8(out[k]); return out; };

function loadBrowserCopy() {
  const sandbox = { TextEncoder, TextDecoder };
  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(OUT, 'utf8'), sandbox, { filename: 'aeiiea-verify.browser.js' });
  return sandbox[GLOBAL_NAME];
}

describe('the witness in the browser copy, in a bare context', () => {
  const api = loadBrowserCopy();
  let read;
  before(async () => { ({ read } = await loadNativeModule()); });

  it('exposes the witness api with the same step codes and aliases as the sources', () => {
    assert.ok(api.witness, 'api.witness');
    for (const fn of ['nativeRead', 'coverage', 'parseSnapshot', 'manifestHasLine', 'checkPolicy', 'archivePath']) assert.equal(typeof api.witness[fn], 'function', fn);
    assert.deepEqual([...api.witness.READING_STEP_CODES], [...READING_STEP_CODES]);
    assert.deepEqual(plain(api.witness.READING_ALIASES), plain(ALIASES));
    assert.deepEqual([...api.witness.COVERAGE_STEP_CODES], [...COVERAGE_STEP_CODES]);
    assert.equal(api.witness.archivePath('symposium_session', '2026-10-11'), archivePath('symposium_session', '2026-10-11'));
    assert.ok(READINGS.length >= 4 && proofs.length >= 1, 'the preserved proofs are there');
  });

  it('the native reading over the preserved proofs: the same decision as Node\'s in every field, at the recorded time, at 2040, with a swapped snapshot, a malformed time, a policy pinning another root', () => {
    for (const c of READINGS) {
      const node = plain(nativeRead({ read, ...c.args }));
      const browser = plain(api.witness.nativeRead({ read, ...asPage(c.args) }));
      assert.deepEqual(browser, node, c.name);
      assert.equal(node.outcome, c.outcome, c.name);
    }
  });

  it('the record-to-witness chain: each of its outcomes the same as Node\'s, step for step', () => {
    for (const c of CHAINS) {
      const node = plain(coverage(c.args));
      const browser = plain(api.witness.coverage(asPage(c.args)));
      assert.deepEqual(browser, node, c.name);
      assert.equal(node.outcome, c.outcome, c.name);
    }
    assert.deepEqual(plain(api.witness.coverage()), plain(coverage()), 'nothing given');
    assert.equal(api.witness.manifestHasLine(u8(manifest), u8(line.subarray(0, line.length - 1))).present, true);
  });

  it('the preserved inventories parse to the same digest, lines and version identities; the identity encoding round-trips and refuses exactly what Node refuses', () => {
    const files = fs.readdirSync(path.join(W, 'snapshots')).filter((f) => /^[0-9a-f]{64}\.txt$/.test(f));
    assert.ok(files.length >= 2);
    for (const f of files) {
      const bytes = fs.readFileSync(path.join(W, 'snapshots', f));
      assert.deepEqual(plain(api.witness.parseSnapshot(u8(bytes))), plain(parseSnapshot(bytes)), f);
      assert.deepEqual(plain(api.witness.parseSnapshot(bytes.toString('utf8'))), plain(parseSnapshot(bytes)), `${f} as text`);
    }
    const lineFor = (encoded) => `manifest/symposium_session/2026-10-11.jsonl ${encoded} sha256:${'a'.repeat(64)}\n`;
    for (const encoded of ['QQ', 'QUI', 'QUJD', 'aGVsbG8gd29ybGQ', 'Pz8_Pw', 'QR', 'QUE', 'Q', 'QQ==', '_-', 'QQ-', '4pyT', '4pyT4pyT', 'wA', '-A']) {
      let node; let browser;
      try { node = { ok: parseSnapshot(lineFor(encoded)).lines[0].versionId }; } catch (e) { node = { error: e.code, message: e.message }; }
      try { browser = { ok: api.witness.parseSnapshot(lineFor(encoded)).lines[0].versionId }; } catch (e) { browser = { error: e.code, message: e.message }; }
      assert.deepEqual(browser, node, encoded);
    }
  });
});

describe('the witness in Chromium', () => {
  const binary = findChromium();
  it('the loader refuses a runtime and a module whose bytes do not match the committed hashes, loads the committed checker, and the page\'s decision and chain equal Node\'s', { skip: binary ? false : 'no Chromium binary found (set CHROMIUM_PATH); the bare-context equivalence above still ran' }, async () => {
    const { read } = await loadNativeModule();
    const wrongWasm = Buffer.from(fs.readFileSync(WASM)); wrongWasm[wrongWasm.length - 100] ^= 1;
    const page = Buffer.from('<!doctype html><html><head><meta charset="utf-8"><title>witness</title></head><body><script src="/aeiiea-verify.browser.js"></script><script src="/load-browser.js"></script></body></html>');
    const files = new Map([
      ['/', { type: 'text/html; charset=utf-8', bytes: page }],
      ['/aeiiea-verify.browser.js', { type: 'text/javascript; charset=utf-8', bytes: fs.readFileSync(OUT) }],
      ['/load-browser.js', { type: 'text/javascript; charset=utf-8', bytes: fs.readFileSync(LOADER) }],
      [`/witness/native/wasm_exec-${HASHES.runtime.sha256}.js`, { type: 'text/javascript; charset=utf-8', bytes: fs.readFileSync(RUNTIME) }],
      [`/witness/native/wasm_exec-${'0'.repeat(64)}.js`, { type: 'text/javascript; charset=utf-8', bytes: fs.readFileSync(RUNTIME) }],
      [`/witness/native/verify-${HASHES.module.sha256}.wasm`, { type: 'application/wasm', bytes: fs.readFileSync(WASM) }],
      ['/wrong.wasm', { type: 'application/wasm', bytes: wrongWasm }],
    ]);
    const requests = [];
    const server = http.createServer((req, res) => {
      requests.push(req.url);
      const f = files.get(req.url);
      if (!f) { res.statusCode = 404; return res.end('not here'); }
      res.setHeader('Content-Type', f.type);
      res.end(f.bytes);
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${server.address().port}`;
    const b64 = (b) => Buffer.from(b).toString('base64');
    const ship = (args) => { const out = { ...args }; for (const k of BYTE_FIELDS) if (Buffer.isBuffer(out[k])) out[k] = { b64: b64(out[k]) }; return out; };
    const payload = JSON.stringify({ readings: READINGS.map((c) => ship(c.args)), chains: CHAINS.map((c) => ship(c.args)) });
    try {
      const got = await withPage(`${base}/`, async ({ evaluate }) => evaluate(`(async () => {
        const H = ${JSON.stringify(HASHES)};
        const I = ${payload};
        const open = (o) => { const out = { ...o }; for (const k of Object.keys(out)) if (out[k] && typeof out[k] === 'object' && typeof out[k].b64 === 'string') out[k] = Uint8Array.from(atob(out[k].b64), (c) => c.charCodeAt(0)); return out; };
        const good = { moduleUrl: '/witness/native/verify-' + H.module.sha256 + '.wasm', runtimeUrl: '/witness/native/wasm_exec-' + H.runtime.sha256 + '.js', sha256: { module: H.module.sha256, runtime: H.runtime.sha256 } };
        let refusedRuntime = null, refusedModule = null;
        // 1. a runtime whose bytes do not match the hash the page expects: the browser refuses the script (Go never appears)
        try { await AeiieaWitnessNative.load({ ...good, runtimeUrl: '/witness/native/wasm_exec-' + '0'.repeat(64) + '.js', sha256: { module: H.module.sha256, runtime: '0'.repeat(64) } }); } catch (e) { refusedRuntime = e.message; }
        const goAfterRefusal = typeof globalThis.Go;
        // 2. a module whose bytes do not hash to the committed value: refused before anything is instantiated
        try { await AeiieaWitnessNative.load({ ...good, moduleUrl: '/wrong.wasm' }); } catch (e) { refusedModule = e.message; }
        const readAfterRefusal = typeof globalThis.aeieaNativeRead;
        // 3. the committed checker
        const loaded = await AeiieaWitnessNative.load(good);
        const Wt = ${GLOBAL_NAME}.witness;
        const readings = I.readings.map((r) => Wt.nativeRead({ read: loaded.read, ...open(r) }));
        const chains = I.chains.map((c) => Wt.coverage(open(c)));
        return { secure: isSecureContext, refusedRuntime, goAfterRefusal, refusedModule, readAfterRefusal, bytes: loaded.bytes, sha256: loaded.sha256, readings, chains };
      })()`), { binary });
      assert.equal(got.secure, true, 'a secure context (crypto.subtle)');
      assert.match(got.refusedRuntime, /refused or could not be fetched/, 'the runtime under a wrong hash');
      assert.equal(got.goAfterRefusal, 'undefined', 'the refused runtime never ran');
      assert.match(got.refusedModule, /do not hash to the committed value; not run/, 'the module under a wrong hash');
      assert.equal(got.readAfterRefusal, 'undefined', 'the refused module never ran');
      assert.equal(got.sha256, HASHES.module.sha256);
      assert.equal(got.bytes, HASHES.module.bytes);
      assert.equal(got.readings.length, READINGS.length);
      READINGS.forEach((c, i) => { assert.deepEqual(got.readings[i], plain(nativeRead({ read, ...c.args })), c.name); });
      CHAINS.forEach((c, i) => { assert.deepEqual(got.chains[i], plain(coverage(c.args)), c.name); });
      assert.ok(requests.includes(`/witness/native/verify-${HASHES.module.sha256}.wasm`), 'the module was fetched at its hashed path');
    } finally {
      await new Promise((r) => server.close(r));
    }
  });
});
