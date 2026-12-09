'use strict';
// Loads the committed module bytes in Node through the pinned runtime
// script, in a bare context with only what a page would offer (no fs, no
// process), and returns the module's one function. The bytes loaded are
// exactly the committed ones a page would load; the equivalence harness
// measures these and no other build. Node only: fs, path and vm are used
// here and not in the reading.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const { createHash } = require('node:crypto');

const NATIVE = __dirname;
const WASM = path.join(NATIVE, 'verify.wasm');
const RUNTIME = path.join(NATIVE, 'wasm_exec.js');
const HASHES = path.join(NATIVE, 'HASHES.json');

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
// The committed hashes (HASHES.json), each read where it is used.
function pinned() { const h = JSON.parse(fs.readFileSync(HASHES, 'utf8')); return { module: h.module.sha256, runtime: h.runtime.sha256 }; }

// loadNativeModule({ wasmPath?, runtimePath? }) -> Promise<{ read, bytes, sha256 }>
// The module and its runtime script are each hashed before anything runs, and refused, not run, where
// either differs from its committed hash, as the page's loader does (load-browser.js; the design
// session, 8 Dec, for the public repository: this loader worked the module's hash out and never
// compared it).
async function loadNativeModule({ wasmPath = WASM, runtimePath = RUNTIME } = {}) {
  const want = pinned();
  const bytes = fs.readFileSync(wasmPath);
  const runtimeBytes = fs.readFileSync(runtimePath);
  if (sha256(runtimeBytes) !== want.runtime) throw new Error('the runtime script\'s bytes do not hash to the committed value; not run');
  const moduleSha = sha256(bytes);
  if (moduleSha !== want.module) throw new Error('the checker\'s bytes do not hash to the committed value; not run');
  const runtime = runtimeBytes.toString('utf8');
  // What a page offers and nothing else; the runtime script's own stubs
  // stand in for fs and process, so the module can read no file.
  const sandbox = { TextEncoder, TextDecoder, crypto: globalThis.crypto, performance, setTimeout, clearTimeout, console };
  vm.createContext(sandbox);
  vm.runInContext(runtime, sandbox, { filename: 'wasm_exec.js' });
  const go = new sandbox.Go();
  // Bytes and the instance must belong to the module's realm: the runtime
  // checks what it is handed by instance, and copies bytes it recognises.
  const toRealm = vm.runInContext('(b) => new Uint8Array(b)', sandbox);
  const instantiate = vm.runInContext('(bytes, imports) => WebAssembly.instantiate(bytes, imports)', sandbox);
  const { instance } = await instantiate(toRealm(bytes), go.importObject);
  go.run(instance);
  // The function appears once the program has started; it waits forever after.
  for (let i = 0; i < 2000 && typeof sandbox.aeieaNativeRead !== 'function'; i++) await new Promise((r) => setTimeout(r, 1));
  if (typeof sandbox.aeieaNativeRead !== 'function') throw new Error('the module did not offer aeieaNativeRead');
  const read = (request, response, trustPem, untrustedPem, snapshotDigest, at) => sandbox.aeieaNativeRead(toRealm(request), toRealm(response), trustPem, untrustedPem, snapshotDigest, at);
  return { read, bytes: bytes.length, sha256: moduleSha };
}

module.exports = { loadNativeModule, WASM, RUNTIME, HASHES };
